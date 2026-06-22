from core.credits_check import check
from core.finding import SEVERITY_INFO_USEFULNESS


def test_no_credits_usefulness(base_cna):
    findings = check(base_cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_USEFULNESS
    assert "No credits" in findings[0].message


def test_both_roles_present_passes(base_cna):
    base_cna["credits"] = [
        {"lang": "en", "value": "Jane Doe found it.", "type": "finder"},
        {"lang": "en", "value": "John Smith fixed it.", "type": "remediation developer"},
    ]
    findings = check(base_cna)
    assert findings == []


def test_missing_finder_usefulness(base_cna):
    base_cna["credits"] = [
        {"lang": "en", "value": "John Smith fixed it.", "type": "remediation developer"},
    ]
    findings = check(base_cna)
    assert len(findings) == 1
    assert "finder" in findings[0].message
    assert findings[0].severity == SEVERITY_INFO_USEFULNESS


def test_missing_remediation_developer_usefulness(base_cna):
    base_cna["credits"] = [
        {"lang": "en", "value": "Jane Doe found it.", "type": "finder"},
    ]
    findings = check(base_cna)
    assert len(findings) == 1
    assert "remediation developer" in findings[0].message


def test_both_roles_missing_two_findings(base_cna):
    base_cna["credits"] = [
        {"lang": "en", "value": "Some analyst.", "type": "analyst"},
    ]
    findings = check(base_cna)
    assert len(findings) == 2
    roles_mentioned = " ".join(f.message for f in findings)
    assert "finder" in roles_mentioned
    assert "remediation developer" in roles_mentioned
