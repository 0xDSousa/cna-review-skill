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


# --- Out-of-shortlist soft warning ---
# These tests cover the non-blocking finding emitted when the LLM proposes a
# CWE/CAPEC ID that was not among the candidates injected into its prompt.
# The edit is retained (warn-but-allow).


def test_out_of_shortlist_cwe_warns_but_keeps_edit():
    """A valid CWE not in the shortlist is kept, with an INFO-usefulness finding."""
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(op="add", path="/problemTypes/0/descriptions/0/cweId", value="CWE-89")
        ],
        candidate_ids={"cwe": {"CWE-79", "CWE-20"}, "capec": set()},
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 1, "out-of-shortlist edit must be retained"
    assert validated.proposed_edits[0].value == "CWE-89"
    oos = [f for f in validated.findings if "not among" in f.message]
    assert len(oos) == 1
    assert "CWE-89" in oos[0].message
    assert oos[0].severity == SEVERITY_INFO_USEFULNESS


def test_in_shortlist_cwe_no_warning():
    """A CWE that IS in the shortlist triggers no out-of-shortlist finding."""
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(op="add", path="/problemTypes/0/descriptions/0/cweId", value="CWE-89")
        ],
        candidate_ids={"cwe": {"CWE-89"}, "capec": set()},
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 1
    assert not [f for f in validated.findings if "not among" in f.message]


def test_out_of_shortlist_capec_warns_but_keeps_edit():
    """A valid CAPEC not in the shortlist is kept, with a warning finding."""
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(
                op="add",
                path="/impacts/-",
                value={
                    "capecId": "CAPEC-66",
                    "descriptions": [
                        {"lang": "en", "value": "SQL Injection (CAPEC-66): exploits SQL."}
                    ],
                },
            )
        ],
        candidate_ids={"cwe": set(), "capec": {"CAPEC-1", "CAPEC-2"}},
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 1, "out-of-shortlist edit must be retained"
    oos = [f for f in validated.findings if "not among" in f.message]
    assert len(oos) == 1
    assert "CAPEC-66" in oos[0].message
    assert oos[0].category == "capec"


def test_no_candidate_ids_no_out_of_shortlist_check():
    """When candidate_ids is None (no retrieval), no out-of-shortlist findings."""
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(op="add", path="/problemTypes/0/descriptions/0/cweId", value="CWE-89")
        ],
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 1
    assert not [f for f in validated.findings if "not among" in f.message]


def test_out_of_shortlist_skipped_for_dropped_edits():
    """An invalid CWE (dropped) must not also emit an out-of-shortlist finding."""
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[
            ProposedEdit(op="add", path="/problemTypes/0/descriptions/0/cweId", value="CWE-9999")
        ],
        candidate_ids={"cwe": {"CWE-89"}, "capec": set()},
    )
    validated = validate(result)
    assert len(validated.proposed_edits) == 0
    # Only the "not found in catalog" finding, no "not among" finding.
    assert not [f for f in validated.findings if "not among" in f.message]
    assert [f for f in validated.findings if "not found in catalog" in f.message]


def test_candidate_ids_forwarded_through_validate():
    """validate preserves candidate_ids on the returned result for downstream use."""
    result = LLMReviewResult(
        findings=[],
        proposed_edits=[],
        candidate_ids={"cwe": {"CWE-89"}, "capec": {"CAPEC-66"}},
    )
    validated = validate(result)
    assert validated.candidate_ids == {"cwe": {"CWE-89"}, "capec": {"CAPEC-66"}}
