"""
Regression tests for the bugs found in the original cve_tool.py.

1. Schema filename bug: the old code looked for 'cve_record_5.1.1.json'
   but the file was named 'CVE_Record_Format.json'. The schema validator
   should load the correct file and not silently skip validation.

2. CVSS key bug: the old code checked for 'cvssV3'/'cvssV4' keys, but the
   real CVE 5.x schema keys are 'cvssV3_0', 'cvssV3_1', 'cvssV4_0'. The
   old check always returned False on real records.

3. Silent skip bug: the old code used os.path.exists() and silently skipped
   validation if the schema file was missing, returning PASSED on garbage.
   The new code should return a BLOCKING finding if the schema is missing.

4. jq dependency: the old code used subprocess to call jq. The new code
   uses pure Python json.
"""

from core.cvss_check import check as check_cvss
from core.finding import SEVERITY_BLOCKING, SEVERITY_INFO_SCORECARD
from core.schema_validator import _SCHEMA_FILE, validate


def test_schema_filename_is_correct():
    """The schema validator should reference CVE_Record_Format.json, not cve_record_5.1.1.json."""
    assert "CVE_Record_Format.json" in _SCHEMA_FILE
    assert "cve_record_5.1.1.json" not in _SCHEMA_FILE


def test_schema_validator_does_not_silently_skip():
    """If the schema file is missing, the validator should return a BLOCKING finding, not silently pass."""
    findings = validate({"descriptions": [{"lang": "en", "value": "test"}]})
    assert len(findings) > 0
    assert all(f.severity == SEVERITY_BLOCKING for f in findings)


def test_cvss_uses_correct_keys():
    """The CVSS check should recognize cvssV3_0, cvssV3_1, cvssV4_0 — not cvssV3/cvssV4."""
    cna_with_v3_1 = {
        "metrics": [
            {
                "cvssV3_1": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseScore": 9.8,
                    "baseSeverity": "CRITICAL",
                }
            }
        ]
    }
    findings = check_cvss(cna_with_v3_1)
    assert findings == [], (
        f"cvssV3_1 with vectorString should pass, got: {[f.message for f in findings]}"
    )


def test_cvss_wrong_key_cvssV3_flagged():
    """A record using the old wrong key 'cvssV3' (not a real schema key) should be flagged."""
    cna_with_wrong_key = {
        "metrics": [
            {
                "cvssV3": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseScore": 9.8,
                }
            }
        ]
    }
    findings = check_cvss(cna_with_wrong_key)
    assert len(findings) == 1
    assert findings[0].severity == SEVERITY_INFO_SCORECARD
    assert "15 pts" in findings[0].message


def test_no_jq_dependency():
    """The loader should use pure Python json, not subprocess jq."""
    import inspect

    import core.loader as loader

    source = inspect.getsource(loader)
    assert "subprocess" not in source
    assert "jq" not in source.lower()
