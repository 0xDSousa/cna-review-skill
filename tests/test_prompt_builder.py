from core.finding import SEVERITY_BLOCKING, SEVERITY_INFO_SCORECARD, Finding
from core.prompt_builder import build_system_prompt, build_user_prompt, get_retry_reminder

_SAMPLE_CNA = {
    "descriptions": [{"lang": "en", "value": "A test."}],
    "affected": [
        {"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}
    ],
}


def test_system_prompt_contains_rules():
    prompt = build_system_prompt()
    assert "CNA Rules" in prompt
    assert "PROBLEMTYPE" in prompt
    assert "proposed_edits" in prompt
    assert "BLOCKING" in prompt
    assert "INFO-usefulness" in prompt


def test_user_prompt_contains_cna_json():
    findings = [
        Finding(
            severity=SEVERITY_BLOCKING, category="schema", field="test", message="A blocking issue"
        ),
        Finding(
            severity=SEVERITY_INFO_SCORECARD, category="cwe", field="problemTypes", message="No CWE"
        ),
    ]
    prompt = build_user_prompt(_SAMPLE_CNA, findings)
    assert "A test." in prompt
    assert "A blocking issue" in prompt
    assert "No CWE" in prompt
    assert "descriptions" in prompt


def test_user_prompt_no_findings():
    prompt = build_user_prompt(_SAMPLE_CNA, [])
    assert "(none)" in prompt


def test_retry_reminder_mentions_json():
    reminder = get_retry_reminder()
    assert "JSON" in reminder
    assert "findings" in reminder
    assert "proposed_edits" in reminder
