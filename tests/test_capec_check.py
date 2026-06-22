import copy
import pytest

from core.capec_check import check
from core.finding import SEVERITY_INFO_USEFULNESS

_BASE = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
    "descriptions": [{"lang": "en", "value": "test"}],
    "affected": [{"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}],
    "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-89", "cweId": "CWE-89", "type": "CWE"}]}],
    "references": [{"url": "https://example.com"}],
}


def test_no_capec_usefulness():
    findings = check(copy.deepcopy(_BASE))
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_USEFULNESS
    assert "CAPEC" in findings[0].message


def test_valid_capec_passes():
    cna = copy.deepcopy(_BASE)
    cna["taxonomyMappings"] = [{
        "taxonomyName": "CAPEC",
        "taxonomyVersion": "3.9",
        "taxonomyRelations": [
            {"taxonomyId": "CAPEC-66", "relationshipName": "relies-on", "relationshipValue": "CVE-2024-1"}
        ]
    }]
    findings = check(cna)
    assert findings == []


def test_hallucinated_capec_usefulness():
    cna = copy.deepcopy(_BASE)
    cna["taxonomyMappings"] = [{
        "taxonomyName": "CAPEC",
        "taxonomyVersion": "3.9",
        "taxonomyRelations": [
            {"taxonomyId": "CAPEC-9999", "relationshipName": "relies-on", "relationshipValue": "CVE-2024-1"}
        ]
    }]
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_USEFULNESS
    assert "not found" in findings[0].message.lower() or "hallucinated" in findings[0].message.lower()


def test_non_capec_taxonomy_ignored():
    cna = copy.deepcopy(_BASE)
    cna["taxonomyMappings"] = [{
        "taxonomyName": "ATT&CK",
        "taxonomyVersion": "13.1",
        "taxonomyRelations": [
            {"taxonomyId": "T1190", "relationshipName": "relies-on", "relationshipValue": "CVE-2024-1"}
        ]
    }]
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_USEFULNESS
