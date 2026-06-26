"""Shared domain types used across the LLM and post-processing pipeline.

These types previously lived in core.llm_client, which forced every module
that referenced a ProposedEdit or LLMReviewResult (catalog_validator,
reviewed_writer, cve_tool) to transitively import the openai SDK. Moving
them here breaks that coupling: llm_client imports them, not the reverse.
"""

from typing import Any

from pydantic import field_validator
from pydantic.dataclasses import dataclass

from core.finding import Finding


@dataclass
class ProposedEdit:
    """A single JSON-Patch-style edit proposed by the LLM.

    op    : "replace" or "add"
    path  : JSON Pointer (RFC 6901) to the target location, e.g. "/title"
            or "/affected/0/versions/-"
    value : the new value to set or insert
    """

    op: str
    path: str
    value: Any = None

    @field_validator("op", "path", mode="before")
    @classmethod
    def _coerce_str(cls, v):
        """Coerce op/path to str, converting None to empty string."""
        if v is None:
            return ""
        if isinstance(v, str):
            return v
        return str(v)


@dataclass
class LLMReviewResult:
    """The full result of an LLM review pass.

    findings and proposed_edits are always lists (possibly empty). error is
    set when the LLM could not produce a usable result. The debug_* fields
    capture the prompts and raw responses so the CLI can surface them via
    --debug.
    """

    findings: list[Finding]
    proposed_edits: list[ProposedEdit]
    error: str | None = None
    debug_system_prompt: str | None = None
    debug_user_prompt: str | None = None
    debug_raw_responses: list[str] | None = None
    #: CWE/CAPEC ID sets presented to the LLM in the user prompt, threaded
    #: through to the catalog validator for the out-of-shortlist soft check.
    #: None when no retrieval was performed (e.g. catalog unavailable).
    candidate_ids: dict[str, set[str]] | None = None
