import json
import logging
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, field_validator

logger = logging.getLogger("cna-review.loader")


class LoadedRecord(BaseModel):
    """A loaded CVE record.

    The loader does manual structural validation before constructing this
    model. Fields are typed ``Any`` (with runtime ``isinstance`` checks
    below) so pydantic does not deep-copy the dicts — this preserves
    ``original_record is cna_container`` identity for bare records, which
    tests and downstream code rely on.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True)

    cna_container: Any
    original_record: Any
    shape: Literal["envelope", "bare"]
    file_path: str

    @field_validator("cna_container", "original_record")
    @classmethod
    def _must_be_dict(cls, v):
        """Validate that the field is a dict (preserves object identity for bare records)."""
        if not isinstance(v, dict):
            raise ValueError(f"expected dict, got {type(v).__name__}")
        return v


class LoaderError(Exception):
    pass


def load(file_path: str) -> LoadedRecord:
    """Load a CVE record from a JSON file.

    Detects the record shape (envelope with containers.cna, or bare CNA
    container) and returns a LoadedRecord with both the CNA container and
    the original record. Raises LoaderError on file or JSON errors.
    """
    try:
        with open(file_path, encoding="utf-8") as f:
            raw_text = f.read()
    except FileNotFoundError:
        raise LoaderError(f"File not found: {file_path}") from None
    except PermissionError:
        raise LoaderError(f"Permission denied: {file_path}") from None

    try:
        record = json.loads(raw_text)
    except json.JSONDecodeError as e:
        raise LoaderError(f"Invalid JSON: {e}") from e

    if not isinstance(record, dict):
        raise LoaderError(f"Expected a JSON object at top level, got {type(record).__name__}")

    if "containers" in record and isinstance(record["containers"], dict):
        cna = record["containers"].get("cna")
        if cna is None:
            raise LoaderError("Envelope detected but 'containers.cna' is missing or null.")
        if not isinstance(cna, dict):
            raise LoaderError(f"'containers.cna' must be an object, got {type(cna).__name__}")
        return LoadedRecord(
            cna_container=cna,
            original_record=record,
            shape="envelope",
            file_path=file_path,
        )

    if "providerMetadata" in record or "descriptions" in record or "affected" in record:
        return LoadedRecord(
            cna_container=record,
            original_record=record,
            shape="bare",
            file_path=file_path,
        )

    raise LoaderError(
        "Could not detect record shape: no 'containers' key (envelope) and no "
        "'providerMetadata'/'descriptions'/'affected' keys (bare CNA container)."
    )
