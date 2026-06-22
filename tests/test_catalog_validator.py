from core.catalog_validator import validate
from core.finding import SEVERITY_INFO_USEFULNESS, Finding
from core.models import LLMReviewResult, ProposedEdit


def test_valid_cwe_edit_passes():
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(op="add", path="/problemTypes/0/descriptions/0/cweId", value="CWE-89")
        ],
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 1
    assert validated.proposed_edits[0].value == "CWE-89"


def test_invalid_cwe_edit_dropped():
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(op="add", path="/problemTypes/0/descriptions/0/cweId", value="CWE-9999")
        ],
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 0
    assert len(validated.findings) == 1
    assert "CWE-9999" in validated.findings[0].message
    assert "dropped" in validated.findings[0].message.lower()


def test_valid_capec_edit_passes():
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(
                op="add",
                path="/impacts/-",
                value={
                    "capecId": "CAPEC-66",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "SQL Injection (CAPEC-66): exploits SQL input handling.",
                        }
                    ],
                },
            )
        ],
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 1


def test_invalid_capec_edit_dropped():
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(
                op="add",
                path="/impacts/-",
                value={
                    "capecId": "CAPEC-9999",
                    "descriptions": [{"lang": "en", "value": "anything"}],
                },
            )
        ],
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 0
    assert len(validated.findings) == 1
    assert "CAPEC-9999" in validated.findings[0].message


def test_capec_edit_with_mismatched_description_dropped():
    """capecId is valid, but the bundled description does not mention the
    CAPEC's canonical name — should be dropped as a likely wrong-CAPEC."""
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(
                op="add",
                path="/impacts/-",
                value={
                    "capecId": "CAPEC-66",
                    "descriptions": [{"lang": "en", "value": "Buffer overflow enables RCE."}],
                },
            )
        ],
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 0
    assert len(validated.findings) == 1
    assert "mismatch" in validated.findings[0].message.lower()


def test_mixed_valid_invalid_edits():
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(op="add", path="/problemTypes/0/descriptions/0/cweId", value="CWE-79"),
            ProposedEdit(op="add", path="/problemTypes/0/descriptions/0/cweId", value="CWE-88888"),
            ProposedEdit(op="replace", path="/descriptions/0/value", value="A better description"),
        ],
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 2
    edit_values = [e.value for e in validated.proposed_edits]
    assert "CWE-79" in edit_values
    assert "CWE-88888" not in edit_values
    assert "A better description" in edit_values


def test_existing_findings_preserved():
    original_finding = Finding(
        severity=SEVERITY_INFO_USEFULNESS,
        category="prose",
        field="descriptions[0].value",
        message="Bad prose",
    )
    result = LLMReviewResult(
        findings=[original_finding],
        proposed_edits=[ProposedEdit(op="add", path="/x", value="CWE-9999")],
    )
    validated = validate(result)
    assert len(validated.findings) == 2
    assert validated.findings[0] is original_finding


def test_empty_input_returns_empty():
    result = LLMReviewResult(findings=[], proposed_edits=[])
    validated = validate(result)
    assert validated.findings == []
    assert validated.proposed_edits == []


def test_edit_with_none_value_passes():
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[ProposedEdit(op="add", path="/title", value=None)],
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 1
    assert validated.proposed_edits[0].value is None


def test_multiple_invalid_cwes_in_one_edit():
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(
                op="add", path="/problemTypes/0/descriptions/0/cweId", value="CWE-9999 and CWE-8888"
            )
        ],
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 0
    assert len(validated.findings) == 2
    cwe_ids_in_messages = [f.message for f in validated.findings]
    assert any("CWE-9999" in m for m in cwe_ids_in_messages)
    assert any("CWE-8888" in m for m in cwe_ids_in_messages)


def test_debug_fields_forwarded():
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[ProposedEdit(op="add", path="/x", value="CWE-9999")],
        debug_system_prompt="system prompt",
        debug_user_prompt="user prompt",
        debug_raw_responses=["raw response 1", "raw response 2"],
    )
    validated = validate(result)
    assert validated.debug_system_prompt == "system prompt"
    assert validated.debug_user_prompt == "user prompt"
    assert validated.debug_raw_responses == ["raw response 1", "raw response 2"]


def test_error_forwarded():
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[],
        error="LLM endpoint unavailable",
    )
    validated = validate(result)
    assert validated.error == "LLM endpoint unavailable"
