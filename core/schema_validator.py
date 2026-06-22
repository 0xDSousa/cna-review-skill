import json
import os
from typing import Optional

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from core.finding import Finding, SEVERITY_BLOCKING, format_json_path

_SCHEMA_DIR = os.path.join(os.path.dirname(__file__), "..", "schemas")
_SCHEMA_FILE = os.path.join(_SCHEMA_DIR, "CVE_Record_Format.json")
_SUB_SCHEMAS = {
    "file:tags/reference-tags.json": "tags/reference-tags.json",
    "file:tags/cna-tags.json": "tags/cna-tags.json",
    "file:tags/adp-tags.json": "tags/adp-tags.json",
    "file:imports/cvss/cvss-v2.0.json": "imports/cvss/cvss-v2.0.json",
    "file:imports/cvss/cvss-v3.0.json": "imports/cvss/cvss-v3.0.json",
    "file:imports/cvss/cvss-v3.1.json": "imports/cvss/cvss-v3.1.json",
    "file:imports/cvss/cvss-v4.0.json": "imports/cvss/cvss-v4.0.json",
}

_CNA_CONTAINER_DEF = "cnaPublishedContainer"

_schema_cache: Optional[dict] = None
_registry_cache: Optional[Registry] = None
_validator_cache: Optional[Draft7Validator] = None


class SchemaError(Exception):
    pass


def _load_schema() -> dict:
    global _schema_cache
    if _schema_cache is not None:
        return _schema_cache
    if not os.path.exists(_SCHEMA_FILE):
        raise SchemaError(
            f"CVE schema file not found: {_SCHEMA_FILE}. "
            "Run 'cna-review --sync-schemas' to download it."
        )
    with open(_SCHEMA_FILE, "r", encoding="utf-8") as f:
        _schema_cache = json.load(f)
    return _schema_cache


def _build_registry() -> Registry:
    global _registry_cache
    if _registry_cache is not None:
        return _registry_cache
    registry = Registry()
    for uri, rel_path in _SUB_SCHEMAS.items():
        sub_path = os.path.join(_SCHEMA_DIR, rel_path)
        if not os.path.exists(sub_path):
            raise SchemaError(
                f"Sub-schema file not found: {sub_path}. "
                "Run 'cna-review --sync-schemas' to download it."
            )
        with open(sub_path, "r", encoding="utf-8") as f:
            sub_schema = json.load(f)
        registry = registry.with_resource(uri, Resource.from_contents(sub_schema))
    _registry_cache = registry
    return registry


def _get_validator() -> Draft7Validator:
    global _validator_cache
    if _validator_cache is not None:
        return _validator_cache
    root_schema = _load_schema()
    registry = _build_registry()
    bare_schema = {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "definitions": root_schema["definitions"],
        "$ref": f"#/definitions/{_CNA_CONTAINER_DEF}",
    }
    _validator_cache = Draft7Validator(bare_schema, registry=registry)
    return _validator_cache


def validate(cna_container: dict) -> list[Finding]:
    try:
        validator = _get_validator()
    except SchemaError as e:
        return [
            Finding(
                severity=SEVERITY_BLOCKING,
                category="schema",
                field="(root)",
                message=f"Schema infrastructure error: {e}",
            )
        ]

    findings: list[Finding] = []
    for error in sorted(validator.iter_errors(cna_container), key=lambda e: [str(p) for p in e.path]):
        field_path = format_json_path(list(error.path))
        findings.append(
            Finding(
                severity=SEVERITY_BLOCKING,
                category="schema",
                field=field_path,
                message=error.message,
            )
        )
    return findings
