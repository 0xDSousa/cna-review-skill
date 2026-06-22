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

_VALID_CAPEC_66_DESC = (
    "SQL Injection (CAPEC-66): This attack exploits target software that "
    "constructs SQL statements based on user input."
)


def _impact(capec_id: str, description: str = _VALID_CAPEC_66_DESC) -> dict:
    return {
        "capecId": capec_id,
        "descriptions": [{"lang": "en", "value": description}],
    }


def test_no_capec_usefulness():
    findings = check(copy.deepcopy(_BASE))
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_USEFULNESS
    assert "CAPEC" in findings[0].message
    assert findings[0].field == "impacts"


def test_valid_capec_passes():
    cna = copy.deepcopy(_BASE)
    cna["impacts"] = [_impact("CAPEC-66")]
    findings = check(cna)
    assert findings == []


def test_hallucinated_capec_usefulness():
    cna = copy.deepcopy(_BASE)
    cna["impacts"] = [_impact("CAPEC-9999")]
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_USEFULNESS
    assert "not found" in findings[0].message.lower() or "hallucinated" in findings[0].message.lower()


def test_mismatched_description_flagged():
    """capecId is valid but the prose does not mention the CAPEC's name."""
    cna = copy.deepcopy(_BASE)
    cna["impacts"] = [_impact("CAPEC-66", description="Buffer overflow allows RCE.")]
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].category == "capec"
    assert "does not appear" in findings[0].message or "does not match" in findings[0].message


def test_empty_impacts_treated_as_missing():
    cna = copy.deepcopy(_BASE)
    cna["impacts"] = []
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].field == "impacts"
