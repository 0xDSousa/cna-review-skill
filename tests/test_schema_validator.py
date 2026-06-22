import os

from core.finding import SEVERITY_BLOCKING
from core.loader import load
from core.schema_validator import (
    SchemaValidator,
    get_validator,
    reset_default_validator,
    validate,
)
from tests.conftest import FIXTURES_DIR


def _fixture(name: str) -> str:
    return os.path.join(FIXTURES_DIR, name)


def test_validate_passing_record():
    record = load(_fixture("sample_passing_bare.json"))
    findings = validate(record.cna_container)
    assert findings == [], f"Expected no findings, got: {[f.message for f in findings]}"


def test_validate_bad_tag():
    record = load(_fixture("schema_violation_bad_tag.json"))
    findings = validate(record.cna_container)
    assert len(findings) >= 1
    assert all(f.severity == SEVERITY_BLOCKING for f in findings)
    assert any("not-a-real-tag" in f.message for f in findings)


def test_validate_missing_required_field():
    record = load(_fixture("schema_violation_missing_references.json"))
    findings = validate(record.cna_container)
    assert len(findings) >= 1
    assert any("references" in f.message and "required" in f.message for f in findings)


def test_validate_passing_envelope_cna_matches_bare():
    env = load(_fixture("sample_passing_envelope.json"))
    bare = load(_fixture("sample_passing_bare.json"))
    env_findings = validate(env.cna_container)
    bare_findings = validate(bare.cna_container)
    assert env_findings == []
    assert bare_findings == []


def test_validate_both_lessThan_and_lessThanOrEqual():
    cna = {
        "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
        "descriptions": [{"lang": "en", "value": "test"}],
        "affected": [
            {
                "vendor": "T",
                "product": "T",
                "versions": [
                    {
                        "version": "1.0",
                        "status": "affected",
                        "versionType": "semver",
                        "lessThan": "2.0",
                        "lessThanOrEqual": "1.5",
                    }
                ],
            }
        ],
        "problemTypes": [
            {
                "descriptions": [
                    {"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}
                ]
            }
        ],
        "references": [{"url": "https://example.com"}],
    }
    findings = validate(cna)
    assert len(findings) >= 1
    assert any(
        "lessThan" in f.message or "lessThanOrEqual" in f.message or "oneOf" in f.message
        for f in findings
    )


# ---------------------------------------------------------------------------
# SchemaValidator instance-scoped caching verification — proves the module-level
# globals are gone. Each instance owns its own caches; tests can construct a
# fresh instance for a cold cache.
# ---------------------------------------------------------------------------


class TestSchemaValidatorInstanceCaching:
    def test_fresh_instance_has_cold_cache(self):
        v = SchemaValidator()
        assert v._schema_cache is None
        assert v._registry_cache is None
        assert v._validator_cache is None

    def test_two_instances_have_independent_caches(self):
        v1 = SchemaValidator()
        v2 = SchemaValidator()

        # v1 loads and caches
        record = load(_fixture("sample_passing_bare.json"))
        v1.validate(record.cna_container)
        assert v1._validator_cache is not None

        # v2 has not loaded yet — cold cache
        assert v2._validator_cache is None

    def test_reset_default_validator_clears_cache(self):
        reset_default_validator()
        v1 = get_validator()
        assert get_validator() is v1  # same instance

        reset_default_validator()
        v2 = get_validator()
        assert v2 is not v1  # fresh instance after reset

        reset_default_validator()  # cleanup

    def test_no_module_level_globals_exist(self):
        """The old module-level _schema_cache, _registry_cache, _validator_cache
        globals must no longer exist."""
        import core.schema_validator as sv

        assert not hasattr(sv, "_schema_cache")
        assert not hasattr(sv, "_registry_cache")
        assert not hasattr(sv, "_validator_cache")
