from core.cvss_check import check
from core.finding import SEVERITY_INFO_SCORECARD


def test_no_metrics_scorecard(base_cna):
    findings = check(base_cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
    assert "15 pts" in findings[0].message


def test_only_cvss_v2_scorecard(base_cna):
    base_cna["metrics"] = [
        {
            "cvssV2_0": {
                "version": "2.0",
                "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
                "baseScore": 7.5,
            }
        }
    ]
    findings = check(base_cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD


def test_cvss_v3_with_vector_passes(base_cna):
    base_cna["metrics"] = [
        {
            "cvssV3_1": {
                "version": "3.1",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "baseScore": 9.8,
                "baseSeverity": "CRITICAL",
            }
        }
    ]
    findings = check(base_cna)
    assert findings == []


def test_cvss_v4_with_vector_passes(base_cna):
    base_cna["metrics"] = [
        {
            "cvssV4_0": {
                "version": "4.0",
                "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",
                "baseScore": 9.0,
                "baseSeverity": "CRITICAL",
            }
        }
    ]
    findings = check(base_cna)
    assert findings == []


def test_cvss_v3_without_vector_string_scorecard(base_cna):
    base_cna["metrics"] = [
        {"cvssV3_1": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}}
    ]
    findings = check(base_cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD


def test_empty_metrics_scorecard(base_cna):
    base_cna["metrics"] = []
    findings = check(base_cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
