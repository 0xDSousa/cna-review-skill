from core.cpe_check import check
from core.finding import SEVERITY_INFO_SCORECARD


def test_no_cpe_scorecard(base_cna):
    findings = check(base_cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
    assert "10 pts" in findings[0].message


def test_cpe_in_affected_passes(base_cna):
    base_cna["affected"][0]["cpes"] = ["cpe:2.3:a:testco:testapp:1.0:*:*:*:*:*:*:*"]
    findings = check(base_cna)
    assert findings == []


def test_cpe_applicability_passes(base_cna):
    base_cna["cpeApplicability"] = [
        {
            "nodes": [
                {
                    "operator": "OR",
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:testco:testapp:1.0:*:*:*:*:*:*:*",
                        }
                    ],
                }
            ]
        }
    ]
    findings = check(base_cna)
    assert findings == []


def test_empty_cpes_scorecard(base_cna):
    base_cna["affected"][0]["cpes"] = []
    findings = check(base_cna)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
