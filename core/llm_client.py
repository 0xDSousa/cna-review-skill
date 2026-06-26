import json
import logging
import os
from typing import Any

from openai import APIConnectionError, APIError, APITimeoutError, OpenAI
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from core.catalog_retrieval import CandidateSets, candidate_id_sets, retrieve_candidates
from core.finding import SEVERITY_INFO_USEFULNESS, Finding
from core.models import LLMReviewResult, ProposedEdit
from core.prompt_builder import build_system_prompt, build_user_prompt, get_retry_reminder

logger = logging.getLogger("cna-review.llm")

_DEFAULT_BASE_URL = "http://localhost:11434/v1"
_DEFAULT_MODEL = "qwen2.5:14b-instruct-q5_K_M"
_DEFAULT_TIMEOUT = 300
_DEFAULT_MAX_TOKENS = 4096
_DEFAULT_TEMPERATURE = 0.1


class LLMResponse(BaseModel):
    """Pydantic model for parsing the LLM's JSON response. This is the
    boundary where untrusted JSON enters the typed domain, so it validates
    and normalizes the structure into the project's typed models."""

    findings: list[Finding] = Field(default_factory=list)
    proposed_edits: list[ProposedEdit] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _downgrade_blocking(cls, data: Any) -> Any:
        """Downgrade any BLOCKING severity in the LLM response to INFO-usefulness.

        The LLM must never escalate to blocking — that's the deterministic
        checker's job. This ensures LLM-produced BLOCKING findings are
        silently downgraded before validation.
        """
        if not isinstance(data, dict):
            return data
        raw_findings = data.get("findings")
        if not isinstance(raw_findings, list):
            return data
        # Build a new list of new dicts so the caller's input is not mutated.
        new_findings = []
        for f in raw_findings:
            if isinstance(f, dict) and f.get("severity") == "BLOCKING":
                f = {**f, "severity": SEVERITY_INFO_USEFULNESS}
            new_findings.append(f)
        return {**data, "findings": new_findings}

    @model_validator(mode="before")
    @classmethod
    def _reject_non_conforming_schema(cls, data: Any) -> Any:
        """Reject responses that omit both 'findings' and 'proposed_edits'.

        Some models invent their own ad-hoc JSON shape (e.g. keys like
        'cweAssignment' or 'capecAddition') instead of the required schema.
        With both fields defaulting to empty lists, such a response would
        silently parse as an empty result and the LLM's work would be lost.
        Raising here routes it through the retry path so the reminder (which
        re-states the required schema) is sent. A response that explicitly
        provides both keys (even as empty lists) is accepted.
        """
        if not isinstance(data, dict):
            return data
        if "findings" not in data and "proposed_edits" not in data:
            raise ValueError(
                "LLM response omitted both 'findings' and 'proposed_edits' — "
                "likely a non-conforming schema (invented keys)."
            )
        return data

    @field_validator("findings", mode="before")
    @classmethod
    def _filter_findings(cls, findings: Any) -> list:
        """Filter the findings list, dropping non-dict entries."""
        if not isinstance(findings, list):
            return []
        return [f for f in findings if isinstance(f, dict)]

    @field_validator("proposed_edits", mode="before")
    @classmethod
    def _filter_edits(cls, edits: Any) -> list:
        """Filter proposed edits, keeping only valid 'replace'/'add' ops with a path."""
        if not isinstance(edits, list):
            return []
        kept = []
        for e in edits:
            if not isinstance(e, dict):
                continue
            op = e.get("op", "")
            path = e.get("path", "")
            if op in ("replace", "add") and path:
                kept.append(e)
        return kept


def _get_config() -> dict:
    """Build the LLM client config from environment variables with defaults.

    Reads CNA_LLM_BASE_URL, CNA_LLM_MODEL, CNA_LLM_TIMEOUT, CNA_LLM_MAX_TOKENS,
    and CNA_LLM_API_KEY (falling back to OPENAI_API_KEY, then 'local').
    Invalid values fall back to defaults with a warning.
    """

    def _env_int(key: str, default: int) -> int:
        """Parse an env var as int, falling back to default on ValueError."""
        raw = os.environ.get(key, str(default))
        try:
            return int(raw)
        except ValueError:
            logger.warning("Invalid %s='%s', using default %d", key, raw, default)
            return default

    def _env_nonempty_str(key: str, default: str) -> str:
        """Read an env var as str, falling back to default if empty."""
        raw = os.environ.get(key, default)
        if not raw:
            logger.warning("%s is empty, using default %r", key, default)
            return default
        return raw

    def _env_positive_int(key: str, default: int) -> int:
        """Parse an env var as a positive int, falling back to default if <= 0."""
        val = _env_int(key, default)
        if val <= 0:
            logger.warning("%s=%d is not positive, using default %d", key, val, default)
            return default
        return val

    return {
        "base_url": _env_nonempty_str("CNA_LLM_BASE_URL", _DEFAULT_BASE_URL),
        "model": _env_nonempty_str("CNA_LLM_MODEL", _DEFAULT_MODEL),
        "timeout": _env_positive_int("CNA_LLM_TIMEOUT", _DEFAULT_TIMEOUT),
        "max_tokens": _env_positive_int("CNA_LLM_MAX_TOKENS", _DEFAULT_MAX_TOKENS),
        "api_key": os.environ.get("CNA_LLM_API_KEY", os.environ.get("OPENAI_API_KEY", "local")),
    }


def _create_client(config: dict) -> OpenAI:
    """Create an OpenAI client instance from the config dict."""
    return OpenAI(
        base_url=config["base_url"],
        api_key=config["api_key"],
        timeout=config["timeout"],
    )


def _send(
    client: OpenAI, model: str, system_prompt: str, user_prompt: str, max_tokens: int
) -> str | None:
    """Send a chat completion request to the LLM.

    Tries JSON mode first; if the backend doesn't support response_format,
    retries without it. Returns the response text, or None on API error,
    empty choices, or parsing failure.
    """
    try:
        try:
            response = client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=_DEFAULT_TEMPERATURE,
                max_tokens=max_tokens,
                response_format={"type": "json_object"},
            )
        except (APIError, APIConnectionError, APITimeoutError) as e:
            if _is_json_mode_unsupported(e):
                logger.warning(
                    "response_format json_object not supported by backend, retrying without it."
                )
                response = client.chat.completions.create(
                    model=model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=_DEFAULT_TEMPERATURE,
                    max_tokens=max_tokens,
                )
            else:
                raise
        if not response.choices:
            logger.warning("LLM returned empty choices array")
            return None
        return response.choices[0].message.content
    except (APIError, APIConnectionError, APITimeoutError) as e:
        logger.error("LLM API error: %s", e)
        return None
    except (IndexError, AttributeError) as e:
        logger.error("LLM response parsing error: %s", e)
        return None


def _is_json_mode_unsupported(error: Exception) -> bool:
    """Return True if the error indicates the backend doesn't support response_format."""
    err_str = str(error).lower()
    return any(
        marker in err_str
        for marker in [
            "response_format",
            "json_object",
            "unsupported",
            "unrecognized",
            "unknown argument",
        ]
    )


def _parse_response(text: str) -> tuple[list[Finding], list[ProposedEdit]] | None:
    """Parse the LLM's text response into findings and proposed edits.

    Strips markdown fences, parses JSON, and validates against LLMResponse.
    Returns (findings, proposed_edits) on success, or None if the response
    is not valid JSON or fails validation.
    """
    text = text.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None

    if not isinstance(data, dict):
        return None

    try:
        parsed = LLMResponse.model_validate(data)
    except ValidationError as e:
        logger.warning("LLM response failed validation: %s", e)
        return None

    return parsed.findings, parsed.proposed_edits


def _attempt_llm_call(
    client: OpenAI,
    config: dict,
    system_prompt: str,
    user_prompt: str,
) -> tuple[list[Finding] | None, list[ProposedEdit] | None, str | None]:
    """Send one LLM request and parse the response.

    Returns (findings, proposed_edits, raw_response_text). On failure
    (no response or unparseable JSON) the first two elements are None and
    raw_response_text is either the unparseable text or None.
    """
    response_text = _send(client, config["model"], system_prompt, user_prompt, config["max_tokens"])
    if response_text is None:
        return None, None, None

    parsed = _parse_response(response_text)
    if parsed is None:
        return None, None, response_text

    findings, edits = parsed
    return findings, edits, response_text


def review(
    stripped_cna: dict,
    deterministic_findings: list[Finding],
    candidate_sets: CandidateSets | None = None,
) -> LLMReviewResult:
    """Run the LLM review pipeline: send prompt, parse response, retry once if unparseable.

    Returns an LLMReviewResult with findings, proposed edits, and debug info
    (prompts and raw responses for --debug). On failure (client creation error,
    endpoint unavailable, or unparseable output after retry), returns an
    error result with a descriptive error message.

    Args:
        stripped_cna: the privacy-stripped CNA container dict.
        deterministic_findings: findings from the deterministic checks, passed
            so the LLM does not repeat them.
        candidate_sets: optional CWE/CAPEC shortlists retrieved from the
            catalogs. When None, retrieval is performed here from
            stripped_cna. Pass an explicit value when the caller has already
            retrieved (e.g. the pipeline's Catalog retrieval stage) to avoid
            duplicate work.
    """
    config = _get_config()
    if candidate_sets is None:
        candidate_sets = retrieve_candidates(stripped_cna)
    candidate_ids = candidate_id_sets(candidate_sets)
    system_prompt = build_system_prompt()
    user_prompt = build_user_prompt(stripped_cna, deterministic_findings, candidate_sets)
    raw_responses: list[str] = []

    logger.info(
        "Sending LLM request to %s (model: %s, max_tokens: %d)",
        config["base_url"],
        config["model"],
        config["max_tokens"],
    )

    try:
        client = _create_client(config)
    except Exception as e:
        logger.error("Could not create LLM client: %s", e)
        return _build_error_result(
            system_prompt,
            user_prompt,
            raw_responses,
            f"Could not create LLM client: {e}",
        )

    # --- First attempt ---
    findings, edits, response_text = _attempt_llm_call(
        client,
        config,
        system_prompt,
        user_prompt,
    )
    if response_text is not None:
        raw_responses.append(response_text)

    if findings is not None and edits is not None:
        logger.info(
            "LLM response parsed: %d findings, %d proposed edits",
            len(findings),
            len(edits),
        )
        return LLMReviewResult(
            findings=findings,
            proposed_edits=edits,
            debug_system_prompt=system_prompt,
            debug_user_prompt=user_prompt,
            debug_raw_responses=raw_responses,
            candidate_ids=candidate_ids,
        )

    if response_text is None:
        logger.warning("LLM endpoint returned no response")
        return _build_error_result(
            system_prompt,
            user_prompt,
            raw_responses,
            "LLM endpoint unavailable — check that the local model server is running.",
            candidate_ids=candidate_ids,
        )

    # --- Retry with reminder ---
    logger.warning("First LLM response was unparseable, retrying with reminder.")
    findings, edits, retry_text = _attempt_llm_call(
        client,
        config,
        system_prompt,
        get_retry_reminder(),
    )
    if retry_text is not None:
        raw_responses.append(retry_text)

    if findings is not None and edits is not None:
        logger.info(
            "LLM retry response parsed: %d findings, %d proposed edits",
            len(findings),
            len(edits),
        )
        return LLMReviewResult(
            findings=findings,
            proposed_edits=edits,
            debug_system_prompt=system_prompt,
            debug_user_prompt=user_prompt,
            debug_raw_responses=raw_responses,
            candidate_ids=candidate_ids,
        )

    logger.error("LLM output unparseable after retry")
    return _build_error_result(
        system_prompt,
        user_prompt,
        raw_responses,
        "LLM output unparseable after retry.",
        include_unparseable_finding=True,
        candidate_ids=candidate_ids,
    )


def _build_error_result(
    system_prompt: str,
    user_prompt: str,
    raw_responses: list[str],
    error: str,
    include_unparseable_finding: bool = False,
    candidate_ids: dict[str, set[str]] | None = None,
) -> LLMReviewResult:
    """Construct an LLMReviewResult for an error path.

    Centralizes the 3 error-return sites that previously duplicated the
    LLMReviewResult(...) construction with the same debug_* fields.
    """
    findings: list[Finding] = []
    if include_unparseable_finding:
        findings.append(
            Finding(
                severity=SEVERITY_INFO_USEFULNESS,
                category="llm-error",
                field="(root)",
                message="LLM returned unparseable output after retry. Manual review of semantic quality is recommended.",
            )
        )
    return LLMReviewResult(
        findings=findings,
        proposed_edits=[],
        error=error,
        debug_system_prompt=system_prompt,
        debug_user_prompt=user_prompt,
        debug_raw_responses=list(raw_responses),
        candidate_ids=candidate_ids,
    )
