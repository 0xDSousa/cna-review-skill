import copy
import json
import logging
import os
from typing import Optional

from core.llm_client import ProposedEdit
from core.loader import LoadedRecord
from core.schema_validator import validate as validate_schema
from core.finding import Finding, SEVERITY_INFO_USEFULNESS

logger = logging.getLogger("cna-review.reviewed_writer")


def apply_edits(
    loaded: LoadedRecord, proposed_edits: list[ProposedEdit]
) -> tuple[Optional[dict], list[Finding]]:
    if not proposed_edits:
        logger.info("No proposed edits to apply")
        return None, []

    applied_edits: list[ProposedEdit] = []
    dropped_findings: list[Finding] = []
    logger.info("Validating %d proposed edits against schema", len(proposed_edits))

    for edit in proposed_edits:
        candidate = copy.deepcopy(loaded.original_record)
        if loaded.shape == "envelope":
            candidate_cna = candidate.get("containers", {}).get("cna", {})
        else:
            candidate_cna = candidate

        for prev_edit in applied_edits:
            _apply_edit(candidate_cna, prev_edit)
        applied_ok = _apply_edit(candidate_cna, edit)

        if not applied_ok:
            dropped_findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="reviewed-edit",
                    field=edit.path,
                    message=(
                        f"LLM proposed edit at '{edit.path}' was dropped because "
                        f"the target path does not exist (for 'replace') or "
                        f"could not be reached."
                    ),
                    suggested_fix="Apply this edit manually after verifying the path is correct.",
                )
            )
            logger.warning(
                "Dropping edit %s %s — path not reachable",
                edit.op, edit.path,
            )
            continue

        violations = validate_schema(candidate_cna)
        if violations:
            dropped_findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="reviewed-edit",
                    field=edit.path,
                    message=(
                        f"LLM proposed edit at '{edit.path}' was dropped because "
                        f"it would introduce a schema violation: "
                        f"{violations[0].message}"
                    ),
                    suggested_fix="Apply this edit manually after verifying correctness.",
                )
            )
            logger.warning(
                "Dropping edit %s %s — causes schema violation: %s",
                edit.op, edit.path, violations[0].message,
            )
        else:
            applied_edits.append(edit)

    if not applied_edits:
        return None, dropped_findings

    record = copy.deepcopy(loaded.original_record)
    if loaded.shape == "envelope":
        record_cna = record.get("containers", {}).get("cna", {})
    else:
        record_cna = record

    for edit in applied_edits:
        _apply_edit(record_cna, edit)

    if loaded.shape == "envelope":
        record["containers"]["cna"] = record_cna

    return record, dropped_findings


def write(
    loaded: LoadedRecord, proposed_edits: list[ProposedEdit]
) -> tuple[Optional[str], list[Finding]]:
    if not proposed_edits:
        return None, []

    record, dropped_findings = apply_edits(loaded, proposed_edits)
    if record is None:
        return None, dropped_findings

    base, ext = os.path.splitext(loaded.file_path)
    out_path = f"{base}.reviewed{ext or '.json'}"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2, ensure_ascii=False)
        f.write("\n")

    return out_path, dropped_findings


def _unescape_pointer_token(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def _apply_edit(container: dict, edit: ProposedEdit) -> bool:
    """Apply a single JSON Pointer edit to the container.

    Returns True if the edit was applied, False if it could not be applied
    (missing intermediate path, invalid index, etc.).
    """
    if not edit.path or not edit.path.startswith("/"):
        return False

    tokens = edit.path.split("/")[1:]
    if not tokens:
        return False

    current = container
    for i, raw_token in enumerate(tokens):
        token = _unescape_pointer_token(raw_token)
        is_last = i == len(tokens) - 1

        if is_last:
            if edit.op == "replace":
                if isinstance(current, list):
                    try:
                        idx = int(token)
                    except ValueError:
                        return False
                    if 0 <= idx < len(current):
                        current[idx] = edit.value
                        return True
                    return False
                elif isinstance(current, dict):
                    if token not in current:
                        return False
                    current[token] = edit.value
                    return True
            elif edit.op == "add":
                if isinstance(current, list):
                    if token == "-":
                        current.append(edit.value)
                        return True
                    try:
                        idx = int(token)
                    except ValueError:
                        return False
                    if 0 <= idx <= len(current):
                        current.insert(idx, edit.value)
                        return True
                    return False
                elif isinstance(current, dict):
                    current[token] = edit.value
                    return True
            return False
        else:
            if isinstance(current, list):
                try:
                    idx = int(token)
                except ValueError:
                    return False
                if 0 <= idx < len(current):
                    current = current[idx]
                else:
                    return False
            elif isinstance(current, dict):
                if token not in current:
                    return False
                current = current[token]
            else:
                return False

    return False
