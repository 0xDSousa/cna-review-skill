import copy
import pytest

from core.credits_check import check
from core.finding import SEVERITY_INFO_USEFULNESS

_BASE = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
    "descriptions": [{"lang": "en", "value": "test"}],
    "affected": [{"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}],
    "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-89", "cweId": "CWE-89", "type": "CWE"}]}],
    "references": [{"url": "https://example.com"}],
}


def test_no_credits_usefulness():
    findings = check(copy.deepcopy(_BASE))
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_USEFULNESS
    assert "No credits" in findings[0].message


def test_both_roles_present_passes():
    cna = copy.deepcopy(_BASE)
    cna["credits"] = [
        {"lang": "en", "value": "Jane Doe found it.", "type": "finder"},
        {"lang": "en", "value": "John Smith fixed it.", "type": "remediation developer"},
    ]
    findings = check(cna)
    assert findings == []


def test_missing_finder_usefulness():
    cna = copy.deepcopy(_BASE)
    cna["credits"] = [
        {"lang": "en", "value": "John Smith fixed it.", "type": "remediation developer"},
    ]
    findings = check(cna)
    assert len(findings) == 1
    assert "finder" in findings[0].message
    assert findings[0].severity == SEVERITY_INFO_USEFULNESS


def test_missing_remediation_developer_usefulness():
    cna = copy.deepcopy(_BASE)
    cna["credits"] = [
        {"lang": "en", "value": "Jane Doe found it.", "type": "finder"},
    ]
    findings = check(cna)
    assert len(findings) == 1
    assert "remediation developer" in findings[0].message


def test_both_roles_missing_two_findings():
    cna = copy.deepcopy(_BASE)
    cna["credits"] = [
        {"lang": "en", "value": "Some analyst.", "type": "analyst"},
    ]
    findings = check(cna)
    assert len(findings) == 2
    roles_mentioned = " ".join(f.message for f in findings)
    assert "finder" in roles_mentioned
    assert "remediation developer" in roles_mentioned
