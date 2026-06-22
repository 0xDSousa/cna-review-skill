import os
import json
import pytest

from core.schema_validator import validate, SchemaError
from core.finding import SEVERITY_BLOCKING
from core.loader import load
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
        "affected": [{
            "vendor": "T", "product": "T",
            "versions": [{
                "version": "1.0", "status": "affected",
                "versionType": "semver",
                "lessThan": "2.0",
                "lessThanOrEqual": "1.5"
            }]
        }],
        "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}]}],
        "references": [{"url": "https://example.com"}]
    }
    findings = validate(cna)
    assert len(findings) >= 1
    assert any("lessThan" in f.message or "lessThanOrEqual" in f.message or "oneOf" in f.message for f in findings)
