import json
import os

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from core.finding import SEVERITY_BLOCKING, Finding, format_json_path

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


class SchemaError(Exception):
    """Raised when the CVE schema files are missing or unreadable."""

    pass


class SchemaValidator:
    """Lazy-loading, instance-scoped CVE schema validator.

    Replaces the previous module-level globals (_schema_cache, _registry_cache,
    _validator_cache) which leaked state across tests and were not thread-safe.
    Each instance owns its own caches; tests can construct a fresh instance to
    get a cold cache, and concurrent reviews no longer race on shared dicts.
    """

    def __init__(self, schema_dir: str = _SCHEMA_DIR):
        """Initialize the validator with an optional custom schema directory."""
        self._schema_dir = schema_dir
        self._schema_file = os.path.join(schema_dir, "CVE_Record_Format.json")
        self._schema_cache: dict | None = None
        self._registry_cache: Registry | None = None
        self._validator_cache: Draft7Validator | None = None

    def _load_schema(self) -> dict:
        """Lazy-load the CVE schema JSON from disk, caching the result."""
        if self._schema_cache is not None:
            return self._schema_cache
        if not os.path.exists(self._schema_file):
            raise SchemaError(
                f"CVE schema file not found: {self._schema_file}. "
                "Run 'cna-review --sync-schemas' to download it."
            )
        with open(self._schema_file, encoding="utf-8") as f:
            self._schema_cache = json.load(f)
        return self._schema_cache

    def _build_registry(self) -> Registry:
        """Build the referencing Registry from sub-schema files, caching the result."""
        if self._registry_cache is not None:
            return self._registry_cache
        registry = Registry()
        for uri, rel_path in _SUB_SCHEMAS.items():
            sub_path = os.path.join(self._schema_dir, rel_path)
            if not os.path.exists(sub_path):
                raise SchemaError(
                    f"Sub-schema file not found: {sub_path}. "
                    "Run 'cna-review --sync-schemas' to download it."
                )
            with open(sub_path, encoding="utf-8") as f:
                sub_schema = json.load(f)
            registry = registry.with_resource(uri, Resource.from_contents(sub_schema))
        self._registry_cache = registry
        return registry

    def _get_validator(self) -> Draft7Validator:
        """Lazy-build and cache the Draft7Validator for the CNA container schema."""
        if self._validator_cache is not None:
            return self._validator_cache
        root_schema = self._load_schema()
        registry = self._build_registry()
        bare_schema = {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "definitions": root_schema["definitions"],
            "$ref": f"#/definitions/{_CNA_CONTAINER_DEF}",
        }
        self._validator_cache = Draft7Validator(bare_schema, registry=registry)
        return self._validator_cache

    def validate(self, cna_container: dict) -> list[Finding]:
        """Validate the CNA container against the CVE schema.

        Returns a list of BLOCKING findings for each schema violation, sorted
        by JSON path. If the schema files are missing, returns a single
        infrastructure-error finding.
        """
        try:
            validator = self._get_validator()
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
        for error in sorted(
            validator.iter_errors(cna_container),
            key=lambda e: [str(p) for p in e.path],
        ):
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


# Module-level default instance for backward compatibility with existing
# callers that use the module-level validate() function. Tests that need a
# cold cache can construct their own SchemaValidator() instance.
_default_validator: SchemaValidator | None = None


def get_validator() -> SchemaValidator:
    """Return the module-level default SchemaValidator instance.

    Lazy-initialized on first call. Tests can call reset_default_validator()
    to force re-creation on the next call.
    """
    global _default_validator
    if _default_validator is None:
        _default_validator = SchemaValidator()
    return _default_validator


def reset_default_validator() -> None:
    """Reset the module-level default validator.

    For test isolation: clears the cached instance so the next get_validator()
    call creates a fresh one with cold caches.
    """
    global _default_validator
    _default_validator = None


def validate(cna_container: dict) -> list[Finding]:
    """Validate a CNA container against the CVE schema.

    Module-level convenience function that delegates to the default
    SchemaValidator instance. Prefer constructing SchemaValidator() directly
    in new code for instance-scoped caching.
    """
    return get_validator().validate(cna_container)
