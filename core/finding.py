from dataclasses import asdict
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic.dataclasses import dataclass

SEVERITY_BLOCKING = "BLOCKING"
SEVERITY_INFO_SCORECARD = "INFO-scorecard"
SEVERITY_INFO_USEFULNESS = "INFO-usefulness"

# Finding.kind values. The first three mirror the severity buckets; "fill_in"
# is a sub-class of usefulness for low-value "consider adding if available"
# findings. Producers set kind="fill_in" explicitly — no string-sniffing.
KIND_BLOCKING = "blocking"
KIND_SCORECARD = "scorecard"
KIND_USEFULNESS = "usefulness"
KIND_FILL_IN = "fill_in"

Kind = Literal["blocking", "scorecard", "usefulness", "fill_in"]

# Derives the default kind from severity when the producer does not set it.
_SEVERITY_TO_KIND: dict[str, str] = {
    SEVERITY_BLOCKING: KIND_BLOCKING,
    SEVERITY_INFO_SCORECARD: KIND_SCORECARD,
    SEVERITY_INFO_USEFULNESS: KIND_USEFULNESS,
}


@dataclass
class Finding:
    severity: str = SEVERITY_INFO_USEFULNESS
    category: str = "llm"
    field: str = ""
    message: str = ""
    suggested_fix: str | None = None
    kind: Kind | None = None

    @field_validator("severity", "category", "field", "message", mode="before")
    @classmethod
    def _coerce_str_field(cls, v):
        """Coerce a field value to str, rejecting None."""
        if v is None:
            raise ValueError("field is required, got None")
        if isinstance(v, str):
            return v
        return str(v)

    @field_validator("suggested_fix", mode="before")
    @classmethod
    def _coerce_suggested_fix(cls, v):
        """Coerce suggested_fix: None stays None, str passes through, list is joined with '; '."""
        if v is None:
            return None
        if isinstance(v, str):
            return v
        if isinstance(v, list):
            parts = [str(s) for s in v if s is not None]
            return "; ".join(parts) if parts else None
        return str(v)

    @model_validator(mode="after")
    def _default_kind_from_severity(self):
        """Derive kind from severity when not explicitly set by the producer."""
        if self.kind is None:
            derived = _SEVERITY_TO_KIND.get(self.severity, KIND_USEFULNESS)
            object.__setattr__(self, "kind", derived)
        return self

    def to_dict(self) -> dict:
        """Serialize the Finding to a plain dict (for JSON sidecar output)."""
        return asdict(self)

    @property
    def is_blocking(self) -> bool:
        """Return True if this finding's severity is BLOCKING."""
        return self.severity == SEVERITY_BLOCKING


def format_json_path(path_segments: list) -> str:
    """Format a list of path segments as a JSON-path-style string.

    String segments are joined with '.', integer segments use '[N]' notation.
    Example: ['descriptions', 0, 'value'] -> 'descriptions[0].value'
    """
    parts = []
    for seg in path_segments:
        if isinstance(seg, int):
            parts.append(f"[{seg}]")
        else:
            if parts:
                parts.append(f".{seg}")
            else:
                parts.append(str(seg))
    return "".join(parts) if parts else "(root)"
