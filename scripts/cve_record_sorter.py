"""Sort a draft CVE JSON record's keys in place to match the CVE JSON schema.

The sorter reorders the keys of every object in a draft CVE record so they
follow the declared ``properties`` order of the official CVE Record Format
JSON schema (5.x). This lets an analyst place two records side by side and
see the same keys in the same general location, regardless of how each
draft was authored.

Design rules (see the skill's review plan for the full rationale):

- **Only error when the record is malformed.** Malformed means: file not
  found, permission denied, invalid JSON, a non-object root, or an
  unrecognized record shape. Content-level schema violations are *not*
  errors — the sorter is not a validator.
- **Sort what it can.** A non-dict value where the schema expects an object
  is left untouched (silent passthrough) and the rest of the record is still
  sorted.
- **Keys not in the schema** are appended after the known keys: ``x_*``
  extensions alphabetically, then other unknowns in their original
  insertion order.
- **Arrays are traversed, never reordered.** Each object element has its
  keys canonicalized; the array's element sequence is preserved exactly.
- **Output formatting is preserved.** The input file's indent (2/4 spaces
  or tab) and trailing-newline state are detected and reused, so a sort
  produces only key-move diffs, not re-indentation noise.
- **Idempotent.** If the record is already in canonical key order, the file
  is not rewritten (mtime preserved).
- **Atomic write.** Output is written to a temp file then ``os.replace``-d
  into place, so a crash mid-write cannot corrupt the draft.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from typing import Any, Literal

__all__ = ["SorterError", "SortResult", "sort", "main"]

# Location of the CVE schema bundle, relative to this file (scripts/).
_SCHEMAS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "schemas")
_MAIN_SCHEMA_FILE = "CVE_Record_Format.json"

# Sub-schema files referenced from the main schema via ``file:`` URIs.
# The CVSS sub-schemas describe object properties (vector fields) and must
# be loaded so those nested objects get sorted; the tag sub-schemas resolve
# to string enums (no object keys) but are loaded for completeness.
_SUB_SCHEMA_FILES = [
    "imports/cvss/cvss-v2.0.json",
    "imports/cvss/cvss-v3.0.json",
    "imports/cvss/cvss-v3.1.json",
    "imports/cvss/cvss-v4.0.json",
    "tags/reference-tags.json",
    "tags/cna-tags.json",
    "tags/adp-tags.json",
]

# Fallback indent when the input file has no indented lines (e.g. a
# single-line compact record).
_DEFAULT_INDENT = "  "


class SorterError(Exception):
    """Raised when a draft CVE record cannot be sorted because it is malformed.

    This is intentionally narrow: only file/JSON/shape problems abort the
    sort. Content-level schema violations do not raise — the sorter is not a
    validator.
    """


@dataclass
class SortResult:
    """Outcome of a sort operation.

    Attributes:
        path: Path of the file that was sorted.
        moved_count: Number of object keys whose position changed across the
            whole record. Zero when the record was already canonical.
        was_written: True if the file was rewritten on disk. False when the
            record was already in canonical order (idempotent no-op).
    """

    path: str
    moved_count: int
    was_written: bool


def sort(file_path: str) -> SortResult:
    """Sort a draft CVE JSON file's keys in place.

    Loads the record, reorders every object's keys to match the CVE schema's
    declared ``properties`` order, and writes the result back atomically.
    If the record is already canonical, the file is left untouched.

    Args:
        file_path: Path to the draft CVE JSON file to sort.

    Returns:
        A SortResult describing what happened.

    Raises:
        SorterError: If the file cannot be read, is not valid JSON, is not a
            JSON object, or has an unrecognized record shape.
    """
    raw_text = _read_file(file_path)
    record = _parse_json(raw_text)
    if not isinstance(record, dict):
        raise SorterError(f"Expected a JSON object at top level, got {type(record).__name__}.")

    shape = _detect_shape(record)
    schema, sub_schemas = _load_schema(_SCHEMAS_DIR)
    root_schema = _root_schema_for_shape(shape, record, schema)

    sorted_record = _reorder_value(record, root_schema, schema, sub_schemas)

    moved_count = _count_key_moves(record, sorted_record)
    if moved_count == 0:
        return SortResult(path=file_path, moved_count=0, was_written=False)

    indent = _detect_indent(raw_text)
    trailing_newline = raw_text.endswith("\n")
    new_text = json.dumps(sorted_record, indent=indent, ensure_ascii=False)
    if trailing_newline:
        new_text += "\n"

    _write_atomic(file_path, new_text)
    return SortResult(path=file_path, moved_count=moved_count, was_written=True)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the ``cve-record-sorter`` console script.

    Args:
        argv: Optional argument list (defaults to ``sys.argv[1:]``).

    Returns:
        Exit code: ``0`` if the file was sorted or was already canonical,
        ``1`` if the record was malformed.
    """
    parser = argparse.ArgumentParser(
        prog="cve-record-sorter",
        description="Sort a draft CVE JSON file's keys in place to match the "
        "CVE schema's declared property order.",
    )
    parser.add_argument(
        "file",
        help="Path to the draft CVE JSON file to sort in place.",
    )
    args = parser.parse_args(argv)

    try:
        result = sort(args.file)
    except SorterError as exc:
        print(f"{args.file}: error — {exc}", file=sys.stderr)
        return 1

    if result.was_written:
        print(f"{result.path}: sorted ({result.moved_count} keys moved)")
    else:
        print(f"{result.path}: already in schema order")
    return 0


# ---------------------------------------------------------------------------
# Loading & shape detection
# ---------------------------------------------------------------------------


def _read_file(file_path: str) -> str:
    """Read a file's text, raising SorterError on file-system problems.

    Args:
        file_path: Path to the file to read.

    Returns:
        The raw file text.

    Raises:
        SorterError: If the file is not found, is not readable, or cannot be
            decoded as UTF-8.
    """
    try:
        with open(file_path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        raise SorterError(f"File not found: {file_path}") from None
    except PermissionError:
        raise SorterError(f"Permission denied: {file_path}") from None
    except UnicodeDecodeError as exc:
        raise SorterError(f"File is not valid UTF-8: {exc}") from exc


def _parse_json(raw_text: str) -> Any:
    """Parse JSON text, raising SorterError on decode failure.

    Args:
        raw_text: The JSON text to parse.

    Returns:
        The parsed Python object (dict, list, etc.).

    Raises:
        SorterError: If the text is not valid JSON.
    """
    try:
        return json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise SorterError(f"Invalid JSON: {exc}") from exc


def _detect_shape(record: dict) -> Literal["envelope", "bare"]:
    """Detect whether a record is a full envelope or a bare CNA container.

    An *envelope* has a top-level ``containers`` object (which may or may
    not contain a well-formed ``cna`` object — a non-dict ``cna`` is left
    for the silent-passthrough path, not treated as a shape error). A
    *bare* record is a CNA container at the root, recognized by the
    presence of any of ``providerMetadata``, ``descriptions``, or
    ``affected``.

    Args:
        record: The parsed top-level JSON object.

    Returns:
        ``"envelope"`` or ``"bare"``.

    Raises:
        SorterError: If the record matches neither shape.
    """
    containers = record.get("containers")
    if "containers" in record and isinstance(containers, dict):
        return "envelope"
    if "providerMetadata" in record or "descriptions" in record or "affected" in record:
        return "bare"
    raise SorterError(
        "Could not detect record shape: no 'containers' key (envelope) and no "
        "'providerMetadata'/'descriptions'/'affected' keys (bare CNA container)."
    )


def _root_schema_for_shape(
    shape: Literal["envelope", "bare"], record: dict, schema: dict
) -> dict | Any:
    """Return the schema node describing the record's root for its shape.

    For an envelope, the root is the main schema whose top-level ``oneOf``
    (Published/Rejected) is resolved by value during the walk. For a bare
    record, the root is a ``$ref`` to the appropriate CNA container
    definition — ``cnaRejectedContainer`` when ``rejectedReasons`` is
    present, otherwise ``cnaPublishedContainer`` (the common draft case).

    Args:
        shape: The detected record shape.
        record: The parsed top-level JSON object.
        schema: The loaded main CVE schema.

    Returns:
        A schema node (dict) describing the record root.
    """
    if shape == "envelope":
        return schema
    if "rejectedReasons" in record:
        return {"$ref": "#/definitions/cnaRejectedContainer"}
    return {"$ref": "#/definitions/cnaPublishedContainer"}


def _load_schema(schema_dir: str) -> tuple[dict, dict[str, dict]]:
    """Load the main CVE schema and its ``file:``-referenced sub-schemas.

    Args:
        schema_dir: Directory containing ``CVE_Record_Format.json`` and the
            ``imports/`` and ``tags/`` sub-schema files.

    Returns:
        A tuple ``(main_schema, sub_schemas)`` where ``sub_schemas`` maps
        each ``file:`` URI (e.g. ``"file:imports/cvss/cvss-v3.1.json"``) to
        its parsed schema object.

    Raises:
        SorterError: If the main schema file is missing.
    """
    main_path = os.path.join(schema_dir, _MAIN_SCHEMA_FILE)
    if not os.path.exists(main_path):
        raise SorterError(
            f"CVE schema file not found: {main_path}. Run 'cna-review sync-schemas' to download it."
        )
    with open(main_path, encoding="utf-8") as f:
        schema = json.load(f)

    sub_schemas: dict[str, dict] = {}
    for rel_path in _SUB_SCHEMA_FILES:
        full_path = os.path.join(schema_dir, rel_path)
        if os.path.exists(full_path):
            with open(full_path, encoding="utf-8") as f:
                sub_schemas[f"file:{rel_path}"] = json.load(f)
    return schema, sub_schemas


# ---------------------------------------------------------------------------
# Schema walking: reference resolution, branch selection, key collection
# ---------------------------------------------------------------------------


def _resolve_ref(node: Any, schema: dict, sub_schemas: dict[str, dict]) -> dict:
    """Resolve a ``$ref`` in a schema node, returning the referenced schema.

    Handles in-document refs (``#/definitions/<name>`` or any ``#/...``
    JSON pointer) and external ``file:`` refs (loaded by ``_load_schema``).
    A node without ``$ref`` is returned unchanged. Missing refs resolve to
    an empty dict so the caller can treat them as "no schema info."

    Args:
        node: The schema node (or a non-dict value).
        schema: The main CVE schema (for ``#/`` refs).
        sub_schemas: The ``file:`` URI → schema map.

    Returns:
        The resolved schema node as a dict.
    """
    if not isinstance(node, dict) or "$ref" not in node:
        return node if isinstance(node, dict) else {}
    ref = node["$ref"]
    if ref.startswith("#/"):
        target: Any = schema
        for part in ref[2:].split("/"):
            if not isinstance(target, dict) or part not in target:
                return {}
            target = target[part]
        return target if isinstance(target, dict) else {}
    if ref.startswith("file:"):
        return sub_schemas.get(ref, {})
    return {}


def _has_enum_constraint(schema_node: dict) -> bool:
    """Return True if a schema node carries a ``const`` or ``enum`` constraint."""
    return "const" in schema_node or "enum" in schema_node


def _value_matches_constraint(value: Any, schema_node: dict) -> bool:
    """Check whether a value satisfies a schema node's const/enum constraint.

    Args:
        value: The data value to check.
        schema_node: A schema node that has ``const`` and/or ``enum``.

    Returns:
        True if the value matches the constraint.
    """
    if "const" in schema_node and value == schema_node["const"]:
        return True
    if "enum" in schema_node and value in schema_node["enum"]:
        return True
    return False


def _branch_matches_value(
    branch: dict, data: dict, schema: dict, sub_schemas: dict[str, dict]
) -> bool:
    """Test whether a oneOf/anyOf branch is consistent with the data by value.

    A branch "matches by value" when every const/enum constraint it declares
    — both directly on its properties and one level deeper inside object-typed
    properties — is satisfied by the corresponding data. This is what lets the
    walker pick the Published vs Rejected top-level branch via
    ``cveMetadata.state``. A branch with no const/enum constraints matches
    vacuously (required-coverage in ``_select_branch`` then disambiguates).

    Args:
        branch: A oneOf/anyOf branch schema node.
        data: The data object being reordered.
        schema: The main CVE schema.
        sub_schemas: The ``file:`` URI → schema map.

    Returns:
        True if all of the branch's const/enum constraints hold for the data.
    """
    resolved = _resolve_ref(branch, schema, sub_schemas)
    for prop_name, prop_schema in resolved.get("properties", {}).items():
        prop_schema = _resolve_ref(prop_schema, schema, sub_schemas)
        if _has_enum_constraint(prop_schema):
            if not _value_matches_constraint(data.get(prop_name), prop_schema):
                return False
        # One level deeper: object-typed properties may carry a discriminating
        # enum on a sub-property (e.g. cveMetadata.state).
        for sub_name, sub_schema in prop_schema.get("properties", {}).items():
            sub_schema = _resolve_ref(sub_schema, schema, sub_schemas)
            if _has_enum_constraint(sub_schema):
                sub_data = data.get(prop_name)
                if not isinstance(sub_data, dict) or not _value_matches_constraint(
                    sub_data.get(sub_name), sub_schema
                ):
                    return False
    return True


def _select_branch(
    branches: list[dict],
    data: dict,
    schema: dict,
    sub_schemas: dict[str, dict],
) -> dict:
    """Select the best-matching branch from a oneOf/anyOf list for the data.

    Selection strategy, in priority order:

    1. **Value match** — the first branch whose const/enum constraints all
       hold for the data (see ``_branch_matches_value``). This picks the
       correct Published/Rejected branch via ``cveMetadata.state``.
    2. **Required coverage** — among branches whose ``required`` keys are all
       present in the data, the one with the most required keys.
    3. **Fallback** — the first branch.

    Args:
        branches: The list of branch schema nodes.
        data: The data object being reordered.
        schema: The main CVE schema.
        sub_schemas: The ``file:`` URI → schema map.

    Returns:
        The selected branch schema node.
    """
    for branch in branches:
        if _branch_matches_value(branch, data, schema, sub_schemas):
            return branch
    best: dict | None = None
    best_score = -1
    for branch in branches:
        resolved = _resolve_ref(branch, schema, sub_schemas)
        required = resolved.get("required", [])
        if all(req in data for req in required):
            score = len(required)
            if score > best_score:
                best_score = score
                best = branch
    return best if best is not None else branches[0]


def _collect_ordered_keys(
    node: dict,
    data: dict,
    schema: dict,
    sub_schemas: dict[str, dict],
) -> dict[str, dict]:
    """Compute the canonical key order for an object described by a schema node.

    The ordered key list is a merge of:

    1. The node's own ``properties`` (in declared order).
    2. Keys contributed by each ``allOf`` member (recursively resolved).
    3. Keys contributed by the selected ``oneOf``/``anyOf`` branch.

    De-duplication preserves first-seen order. This merge rule is what makes
    constraint-only combinators (e.g. ``product.allOf`` whose members carry
    only ``required``/``anyOf``, with the real keys in the parent
    ``properties``) work correctly — the parent properties provide the keys
    and the combinators add none.

    Args:
        node: The schema node describing the object.
        data: The data object being reordered (used for branch selection).
        schema: The main CVE schema.
        sub_schemas: The ``file:`` URI → schema map.

    Returns:
        An ordered dict mapping each known key to its property schema.
    """
    resolved = _resolve_ref(node, schema, sub_schemas)
    ordered: dict[str, dict] = {}

    def add(key: str, prop_schema: dict) -> None:
        if key not in ordered:
            ordered[key] = prop_schema

    for key, prop_schema in resolved.get("properties", {}).items():
        add(key, prop_schema)

    for member in resolved.get("allOf", []):
        for key, prop_schema in _collect_ordered_keys(member, data, schema, sub_schemas).items():
            add(key, prop_schema)

    for combinator in ("oneOf", "anyOf"):
        if combinator in resolved:
            branch = _select_branch(resolved[combinator], data, schema, sub_schemas)
            for key, prop_schema in _collect_ordered_keys(
                branch, data, schema, sub_schemas
            ).items():
                add(key, prop_schema)

    return ordered


# ---------------------------------------------------------------------------
# Reordering
# ---------------------------------------------------------------------------


def _reorder_value(
    value: Any,
    node_schema: Any,
    schema: dict,
    sub_schemas: dict[str, dict],
) -> Any:
    """Recursively reorder a JSON value according to its schema node.

    Objects have their keys canonicalized (known keys in schema order, then
    ``x_*`` extensions alphabetically, then other unknowns in insertion
    order) and each value is recursively reordered. Lists are traversed
    element-by-element without altering element order; each object element
    is reordered. A non-dict value where the schema expects an object, or
    any leaf value, is passed through unchanged (silent passthrough).

    Args:
        value: The JSON value to reorder.
        node_schema: The schema node describing the value.
        schema: The main CVE schema.
        sub_schemas: The ``file:`` URI → schema map.

    Returns:
        The reordered value (a new object for dicts; the same scalar for
        leaves; a new list with reordered elements for lists).
    """
    resolved = _resolve_ref(node_schema, schema, sub_schemas)
    if isinstance(value, dict):
        return _reorder_object(value, resolved, schema, sub_schemas)
    if isinstance(value, list):
        item_schema = resolved.get("items", {})
        return [_reorder_value(item, item_schema, schema, sub_schemas) for item in value]
    return value


def _reorder_object(
    obj: dict,
    node: dict,
    schema: dict,
    sub_schemas: dict[str, dict],
) -> dict:
    """Reorder a JSON object's keys to canonical schema order.

    Known keys (present in the schema) come first in schema-declared order,
    each recursively reordered. Then ``x_*`` extension keys are appended
    alphabetically. Finally, any remaining unknown keys are appended in
    their original insertion order. Unknown-key values are passed through
    as-is (there is no schema to recurse with).

    Args:
        obj: The JSON object to reorder.
        node: The resolved schema node describing the object.
        schema: The main CVE schema.
        sub_schemas: The ``file:`` URI → schema map.

    Returns:
        A new dict with keys in canonical order.
    """
    ordered = _collect_ordered_keys(node, obj, schema, sub_schemas)

    result: dict[str, Any] = {}
    for key, prop_schema in ordered.items():
        if key in obj:
            result[key] = _reorder_value(obj[key], prop_schema, schema, sub_schemas)

    x_keys = sorted(k for k in obj if k not in ordered and k.startswith("x_"))
    other_keys = [k for k in obj if k not in ordered and not k.startswith("x_")]

    for key in x_keys:
        result[key] = obj[key]
    for key in other_keys:
        result[key] = obj[key]

    return result


def _count_key_moves(original: Any, sorted_value: Any) -> int:
    """Count the number of object keys whose position changed after sorting.

    A key "moved" if its index in its containing object differs between the
    original and the sorted value. The count is summed recursively over all
    objects (and through list elements). Zero means the record was already
    canonical at every level.

    Args:
        original: The original parsed value.
        sorted_value: The reordered value.

    Returns:
        The total number of keys whose position changed.
    """
    moves = 0
    if isinstance(original, dict) and isinstance(sorted_value, dict):
        sorted_pos = {key: i for i, key in enumerate(sorted_value.keys())}
        for i, key in enumerate(original.keys()):
            if key in sorted_pos and sorted_pos[key] != i:
                moves += 1
        for key in original:
            if key in sorted_value:
                moves += _count_key_moves(original[key], sorted_value[key])
    elif isinstance(original, list) and isinstance(sorted_value, list):
        for a, b in zip(original, sorted_value, strict=False):
            moves += _count_key_moves(a, b)
    return moves


# ---------------------------------------------------------------------------
# Formatting & atomic write
# ---------------------------------------------------------------------------


def _detect_indent(text: str) -> str:
    """Detect the indent unit of a JSON document from its first indented line.

    Scans lines for the first that begins with leading whitespace before
    non-whitespace content and returns that leading whitespace. Falls back
    to a two-space indent when no indented line is found (e.g. a compact
    single-line record).

    Args:
        text: The raw file text.

    Returns:
        The indent string (e.g. ``"  "``, ``"    "``, or ``"\\t"``).
    """
    for line in text.splitlines():
        stripped = line.lstrip()
        if not stripped or stripped == line:
            continue
        leading = line[: len(line) - len(stripped)]
        if leading:
            return leading
    return _DEFAULT_INDENT


def _write_atomic(path: str, content: str) -> None:
    """Write content to ``path`` atomically via a temp file + ``os.replace``.

    The content is first written to ``<path>.cve-sort.tmp``; on success the
    temp file is renamed over the target (atomic on POSIX). On any error the
    temp file is removed and the original target is left untouched.

    Args:
        path: The final destination path.
        content: The text to write.

    Raises:
        SorterError: If the temp file cannot be written or renamed.
    """
    tmp_path = f"{path}.cve-sort.tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp_path, path)
    except OSError as exc:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise SorterError(f"Failed to write {path}: {exc}") from exc


if __name__ == "__main__":
    sys.exit(main())
