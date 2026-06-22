import copy
import pytest

from core.references_check import check
from core.finding import SEVERITY_INFO_SCORECARD, SEVERITY_INFO_USEFULNESS

_BASE = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
    "descriptions": [{"lang": "en", "value": "test"}],
    "affected": [{"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}],
    "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}]}],
    "references": [],
}


def test_no_patch_ref_scorecard():
    cna = copy.deepcopy(_BASE)
    cna["references"] = [{"url": "https://example.com/advisory", "tags": ["vendor-advisory"]}]
    findings = check(cna)
    patch_findings = [f for f in findings if f.category == "references" and "patch" in f.message.lower()]
    assert len(patch_findings) == 1
    assert patch_findings[0].severity == SEVERITY_INFO_SCORECARD
    assert "10 pts" in patch_findings[0].message


def test_patch_ref_present_passes():
    cna = copy.deepcopy(_BASE)
    cna["references"] = [
        {"url": "https://example.com/patch", "tags": ["patch"]},
        {"url": "https://example.com/advisory", "tags": ["vendor-advisory"]},
    ]
    findings = check(cna)
    assert findings == []


def test_no_advisory_source_usefulness():
    cna = copy.deepcopy(_BASE)
    cna["references"] = [{"url": "https://example.com/patch", "tags": ["patch"]}]
    findings = check(cna)
    advisory_findings = [f for f in findings if "advisory" in f.message.lower()]
    assert len(advisory_findings) == 1
    assert advisory_findings[0].severity == SEVERITY_INFO_USEFULNESS


def test_issue_tracking_satisfies_advisory():
    cna = copy.deepcopy(_BASE)
    cna["references"] = [
        {"url": "https://example.com/patch", "tags": ["patch"]},
        {"url": "https://github.com/repo/issues/1", "tags": ["issue-tracking"]},
    ]
    findings = check(cna)
    assert findings == []


def test_third_party_advisory_satisfies():
    cna = copy.deepcopy(_BASE)
    cna["references"] = [
        {"url": "https://example.com/patch", "tags": ["patch"]},
        {"url": "https://third-party.com/advisory", "tags": ["third-party-advisory"]},
    ]
    findings = check(cna)
    assert findings == []


def test_patch_tag_case_insensitive():
    cna = copy.deepcopy(_BASE)
    cna["references"] = [
        {"url": "https://example.com/fix", "tags": ["Patch"]},
        {"url": "https://example.com/advisory", "tags": ["vendor-advisory"]},
    ]
    findings = check(cna)
    assert findings == []
