import copy
import pytest

from core.cpe_check import check
from core.finding import SEVERITY_INFO_SCORECARD

_BASE = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
    "descriptions": [{"lang": "en", "value": "test"}],
    "affected": [{"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}],
    "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}]}],
    "references": [{"url": "https://example.com"}],
}


def test_no_cpe_scorecard():
    findings = check(copy.deepcopy(_BASE))
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
    assert "10 pts" in findings[0].message


def test_cpe_in_affected_passes():
    cna = copy.deepcopy(_BASE)
    cna["affected"][0]["cpes"] = ["cpe:2.3:a:testco:testapp:1.0:*:*:*:*:*:*:*"]
    findings = check(cna)
    assert findings == []


def test_cpe_applicability_passes():
    cna = copy.deepcopy(_BASE)
    cna["cpeApplicability"] = [{
        "nodes": [{
            "operator": "OR",
            "cpeMatch": [{
                "vulnerable": True,
                "criteria": "cpe:2.3:a:testco:testapp:1.0:*:*:*:*:*:*:*",
            }]
        }]
    }]
    findings = check(cna)
    assert findings == []


def test_empty_cpes_scorecard():
    cna = copy.deepcopy(_BASE)
    cna["affected"][0]["cpes"] = []
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
