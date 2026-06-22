import os
import json
import logging
from typing import Any, Optional

from openai import OpenAI, APIError, APIConnectionError, APITimeoutError
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator
from pydantic.dataclasses import dataclass

from core.finding import Finding, SEVERITY_INFO_USEFULNESS
from core.prompt_builder import build_system_prompt, build_user_prompt, get_retry_reminder

logger = logging.getLogger("cna-review.llm")

_DEFAULT_BASE_URL = "http://localhost:11434/v1"
_DEFAULT_MODEL = "qwen2.5:14b-instruct-q5_K_M"
_DEFAULT_TIMEOUT = 300
_DEFAULT_MAX_TOKENS = 4096
_DEFAULT_TEMPERATURE = 0.1


@dataclass
class ProposedEdit:
    op: str
    path: str
    value: Any = None

    @field_validator("op", "path", mode="before")
    @classmethod
    def _coerce_str(cls, v):
        if v is None:
            return ""
        if isinstance(v, str):
            return v
        return str(v)


@dataclass
class LLMReviewResult:
    findings: list[Finding]
    proposed_edits: list[ProposedEdit]
    error: Optional[str] = None
    debug_system_prompt: Optional[str] = None
    debug_user_prompt: Optional[str] = None
    debug_raw_responses: Optional[list[str]] = None


class LLMResponse(BaseModel):
    """Pydantic model for parsing the LLM's JSON response. This is the
    boundary where untrusted JSON enters the typed domain, so it validates
    and normalizes the structure into the project's typed models."""

    findings: list[Finding] = Field(default_factory=list)
    proposed_edits: list[ProposedEdit] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _downgrade_blocking(cls, data: Any) -> Any:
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

    @field_validator("findings", mode="before")
    @classmethod
    def _filter_findings(cls, findings: Any) -> list:
        if not isinstance(findings, list):
            return []
        return [f for f in findings if isinstance(f, dict)]

    @field_validator("proposed_edits", mode="before")
    @classmethod
    def _filter_edits(cls, edits: Any) -> list:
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
    def _env_int(key: str, default: int) -> int:
        raw = os.environ.get(key, str(default))
        try:
            return int(raw)
        except ValueError:
            logger.warning("Invalid %s='%s', using default %d", key, raw, default)
            return default

    def _env_nonempty_str(key: str, default: str) -> str:
        raw = os.environ.get(key, default)
        if not raw:
            logger.warning("%s is empty, using default %r", key, default)
            return default
        return raw

    def _env_positive_int(key: str, default: int) -> int:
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
    return OpenAI(
        base_url=config["base_url"],
        api_key=config["api_key"],
        timeout=config["timeout"],
    )


def _send(client: OpenAI, model: str, system_prompt: str, user_prompt: str,
          max_tokens: int) -> Optional[str]:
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
                    "response_format json_object not supported by backend, "
                    "retrying without it."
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
        logger.error(f"LLM API error: {e}")
        return None
    except (IndexError, AttributeError) as e:
        logger.error(f"LLM response parsing error: {e}")
        return None


def _is_json_mode_unsupported(error: Exception) -> bool:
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


def _parse_response(text: str) -> Optional[tuple[list[Finding], list[ProposedEdit]]]:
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


def review(
    stripped_cna: dict, deterministic_findings: list[Finding]
) -> LLMReviewResult:
    config = _get_config()
    system_prompt = build_system_prompt()
    user_prompt = build_user_prompt(stripped_cna, deterministic_findings)
    raw_responses: list[str] = []

    logger.info(
        "Sending LLM request to %s (model: %s, max_tokens: %d)",
        config["base_url"], config["model"], config["max_tokens"],
    )

    try:
        client = _create_client(config)
    except Exception as e:
        logger.error("Could not create LLM client: %s", e)
        return LLMReviewResult(
            findings=[],
            proposed_edits=[],
            error=f"Could not create LLM client: {e}",
            debug_system_prompt=system_prompt,
            debug_user_prompt=user_prompt,
            debug_raw_responses=raw_responses,
        )

    response_text = _send(
        client, config["model"], system_prompt, user_prompt, config["max_tokens"]
    )
    if response_text is None:
        logger.warning("LLM endpoint returned no response")
        return LLMReviewResult(
            findings=[],
            proposed_edits=[],
            error="LLM endpoint unavailable — check that the local model server is running.",
            debug_system_prompt=system_prompt,
            debug_user_prompt=user_prompt,
            debug_raw_responses=raw_responses,
        )

    raw_responses.append(response_text)
    logger.info("LLM response received (%d chars)", len(response_text))

    parsed = _parse_response(response_text)
    if parsed is not None:
        logger.info(
            "LLM response parsed: %d findings, %d proposed edits",
            len(parsed[0]), len(parsed[1]),
        )
        return LLMReviewResult(
            findings=parsed[0],
            proposed_edits=parsed[1],
            debug_system_prompt=system_prompt,
            debug_user_prompt=user_prompt,
            debug_raw_responses=raw_responses,
        )

    logger.warning("First LLM response was unparseable, retrying with reminder.")
    retry_text = _send(
        client, config["model"], system_prompt,
        get_retry_reminder(), config["max_tokens"],
    )
    if retry_text is not None:
        raw_responses.append(retry_text)
        logger.info("LLM retry response received (%d chars)", len(retry_text))
        parsed_retry = _parse_response(retry_text)
        if parsed_retry is not None:
            logger.info(
                "LLM retry response parsed: %d findings, %d proposed edits",
                len(parsed_retry[0]), len(parsed_retry[1]),
            )
            return LLMReviewResult(
                findings=parsed_retry[0],
                proposed_edits=parsed_retry[1],
                debug_system_prompt=system_prompt,
                debug_user_prompt=user_prompt,
                debug_raw_responses=raw_responses,
            )

    logger.error("LLM output unparseable after retry")
    return LLMReviewResult(
        findings=[
            Finding(
                severity=SEVERITY_INFO_USEFULNESS,
                category="llm-error",
                field="(root)",
                message="LLM returned unparseable output after retry. Manual review of semantic quality is recommended.",
            )
        ],
        proposed_edits=[],
        error="LLM output unparseable after retry.",
        debug_system_prompt=system_prompt,
        debug_user_prompt=user_prompt,
        debug_raw_responses=raw_responses,
    )
