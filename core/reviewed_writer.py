import copy
import json
import logging
import os

import jsonpatch
from jsonpointer import JsonPointerException

from core.finding import SEVERITY_INFO_USEFULNESS, Finding
from core.loader import LoadedRecord
from core.models import ProposedEdit
from core.schema_validator import validate as validate_schema

logger = logging.getLogger("cna-review.reviewed_writer")


def apply_edits(
    loaded: LoadedRecord, proposed_edits: list[ProposedEdit]
) -> tuple[dict | None, list[Finding]]:
    """Apply LLM-proposed edits to the record, validating each against the schema.

    Uses a single deep copy of the original record as a working copy. Each
    edit is applied in place; if it fails schema validation, it is rolled
    back and a finding is emitted. Returns the modified record (or None if
    no edits were applied) and a list of dropped-edit findings.
    """
    if not proposed_edits:
        logger.info("No proposed edits to apply")
        return None, []

    applied_edits: list[ProposedEdit] = []
    dropped_findings: list[Finding] = []
    logger.info("Validating %d proposed edits against schema", len(proposed_edits))

    # Single deep copy of the original record. Edits are applied cumulatively
    # to this working copy; each new edit is validated against the cumulative
    # result of all previously-applied (accepted) edits. This is O(N) in edits
    # rather than the previous O(N^2) which deep-copied and replayed all prior
    # edits for every new edit.
    candidate = copy.deepcopy(loaded.original_record)
    if loaded.shape == "envelope":
        candidate_cna = candidate.get("containers", {}).get("cna", {})
    else:
        candidate_cna = candidate

    for edit in proposed_edits:
        # Snapshot the value at the target path before applying so we can
        # roll back if the edit fails schema validation. This is O(1) per edit
        # (one pointer resolution) and avoids the previous O(N^2) approach
        # which deep-copied the entire record and replayed all prior edits.
        prior_value, had_prior = _resolve_value(candidate_cna, edit.path)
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
                edit.op,
                edit.path,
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
                edit.op,
                edit.path,
                violations[0].message,
            )
            # Rollback: restore the prior value so the working copy stays
            # clean for subsequent edits. If the path didn't exist before
            # (e.g. an 'add' of a new key), remove the key we just added.
            _rollback_edit(candidate_cna, edit, prior_value, had_prior)
        else:
            applied_edits.append(edit)

    if not applied_edits:
        return None, dropped_findings

    # The working copy already has all applied edits — return it directly.
    # No second deep copy needed (the previous implementation deep-copied the
    # original again and replayed all accepted edits; that was the second half
    # of the O(N^2) cost).
    if loaded.shape == "envelope":
        candidate["containers"]["cna"] = candidate_cna

    return candidate, dropped_findings


def write(
    loaded: LoadedRecord, proposed_edits: list[ProposedEdit]
) -> tuple[str | None, list[Finding]]:
    """Apply edits and write the reviewed record to <input>.reviewed.json.

    Returns (out_path, dropped_findings). If no edits were applied,
    returns (None, dropped_findings).
    """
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


def _resolve_value(container: dict, path: str) -> tuple[object, bool]:
    """Resolve the value at the given JSON Pointer path before an edit.

    Returns (prior_value, had_prior). had_prior is False if the path
    did not exist (e.g. an 'add' of a new key).
    """
    try:
        from jsonpointer import resolve_pointer

        value = resolve_pointer(container, path)
        return value, True
    except (JsonPointerException, KeyError, IndexError):
        return None, False


def _apply_edit(container: dict, edit: ProposedEdit) -> bool:
    """Apply a single JSON Pointer edit to the container in place.

    Uses the jsonpatch library (RFC 6902) for correct pointer parsing,
    escape handling (~0 → ~, ~1 → /), list-index validation, and the
    '-' append sentinel. Returns True if applied, False if the path
    was unreachable or the op was invalid for the target.
    """
    if not edit.path or not edit.path.startswith("/"):
        return False

    try:
        patch = jsonpatch.JsonPatch([{"op": edit.op, "path": edit.path, "value": edit.value}])
        patch.apply(container, in_place=True)
        return True
    except (jsonpatch.JsonPatchException, JsonPointerException, ValueError, IndexError):
        return False


def _rollback_edit(
    container: dict,
    edit: ProposedEdit,
    prior_value: object,
    had_prior: bool,
) -> None:
    """Undo an edit that failed schema validation, restoring the prior state.

    If the path existed before the edit (had_prior=True), we restore the
    prior value with a 'replace'. If it didn't exist (an 'add' of a new
    key), we 'remove' the added value. If rollback fails, the working copy
    is dirty — the edit is still dropped and subsequent edits are validated
    against the current state (conservative), but we log a warning so the
    dirty state is diagnosable.
    """
    try:
        if had_prior:
            patch = jsonpatch.JsonPatch(
                [{"op": "replace", "path": edit.path, "value": prior_value}]
            )
        else:
            patch = jsonpatch.JsonPatch([{"op": "remove", "path": edit.path}])
        patch.apply(container, in_place=True)
    except (jsonpatch.JsonPatchException, JsonPointerException) as e:
        logger.warning(
            "Rollback failed for edit at path '%s' (op=%s); the working copy "
            "may be dirty. Subsequent edits will validate against the current "
            "state. Error: %s",
            edit.path,
            edit.op,
            e,
        )
