import copy
import pytest

from core.cwe_check import check
from core.finding import SEVERITY_INFO_SCORECARD

_BASE = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
    "descriptions": [{"lang": "en", "value": "test"}],
    "affected": [{"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}],
    "problemTypes": [],
    "references": [{"url": "https://example.com"}],
}


def test_no_cwe_scorecard():
    cna = copy.deepcopy(_BASE)
    cna["problemTypes"] = [{"descriptions": [{"lang": "en", "description": "A weakness"}]}]
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
    assert "15 pts" in findings[0].message


def test_valid_cwe_passes():
    cna = copy.deepcopy(_BASE)
    cna["problemTypes"] = [{"descriptions": [{"lang": "en", "description": "CWE-89: SQL Injection", "cweId": "CWE-89", "type": "CWE"}]}]
    findings = check(cna)
    assert findings == []


def test_hallucinated_cwe_scorecard():
    cna = copy.deepcopy(_BASE)
    cna["problemTypes"] = [{"descriptions": [{"lang": "en", "description": "CWE-9999", "cweId": "CWE-9999", "type": "CWE"}]}]
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
    assert "not found" in findings[0].message.lower() or "hallucinated" in findings[0].message.lower()


def test_cwe_in_description_text_extracted():
    cna = copy.deepcopy(_BASE)
    cna["problemTypes"] = [{"descriptions": [{"lang": "en", "description": "CWE-79: Cross-site Scripting"}]}]
    findings = check(cna)
    assert findings == []


def test_cwe_in_description_text_hallucinated():
    cna = copy.deepcopy(_BASE)
    cna["problemTypes"] = [{"descriptions": [{"lang": "en", "description": "CWE-88888 is the issue"}]}]
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
