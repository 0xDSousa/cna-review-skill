import copy
import pytest

from core.cvss_check import check
from core.finding import SEVERITY_INFO_SCORECARD

_BASE = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
    "descriptions": [{"lang": "en", "value": "test"}],
    "affected": [{"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}],
    "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}]}],
    "references": [{"url": "https://example.com"}],
}


def test_no_metrics_scorecard():
    findings = check(copy.deepcopy(_BASE))
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
    assert "15 pts" in findings[0].message


def test_only_cvss_v2_scorecard():
    cna = copy.deepcopy(_BASE)
    cna["metrics"] = [{"cvssV2_0": {"version": "2.0", "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "baseScore": 7.5}}]
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD


def test_cvss_v3_with_vector_passes():
    cna = copy.deepcopy(_BASE)
    cna["metrics"] = [{"cvssV3_1": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]
    findings = check(cna)
    assert findings == []


def test_cvss_v4_with_vector_passes():
    cna = copy.deepcopy(_BASE)
    cna["metrics"] = [{"cvssV4_0": {"version": "4.0", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H", "baseScore": 9.0, "baseSeverity": "CRITICAL"}}]
    findings = check(cna)
    assert findings == []


def test_cvss_v3_without_vector_string_scorecard():
    cna = copy.deepcopy(_BASE)
    cna["metrics"] = [{"cvssV3_1": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD


def test_empty_metrics_scorecard():
    cna = copy.deepcopy(_BASE)
    cna["metrics"] = []
    findings = check(cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
