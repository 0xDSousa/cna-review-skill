from dataclasses import asdict
from typing import Optional

from pydantic import field_validator
from pydantic.dataclasses import dataclass


SEVERITY_BLOCKING = "BLOCKING"
SEVERITY_INFO_SCORECARD = "INFO-scorecard"
SEVERITY_INFO_USEFULNESS = "INFO-usefulness"


@dataclass
class Finding:
    severity: str = SEVERITY_INFO_USEFULNESS
    category: str = "llm"
    field: str = ""
    message: str = ""
    suggested_fix: Optional[str] = None

    @field_validator("severity", "category", "field", "message", mode="before")
    @classmethod
    def _coerce_str_field(cls, v):
        if v is None:
            raise ValueError("field is required, got None")
        if isinstance(v, str):
            return v
        return str(v)

    @field_validator("suggested_fix", mode="before")
    @classmethod
    def _coerce_suggested_fix(cls, v):
        if v is None:
            return None
        if isinstance(v, str):
            return v
        if isinstance(v, list):
            parts = [str(s) for s in v if s is not None]
            return "; ".join(parts) if parts else None
        return str(v)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def is_blocking(self) -> bool:
        return self.severity == SEVERITY_BLOCKING


def format_json_path(path_segments: list) -> str:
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
