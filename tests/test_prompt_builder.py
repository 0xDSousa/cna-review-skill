from core.catalog_retrieval import CandidateEntry, CandidateSets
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


def test_user_prompt_without_candidates_has_no_candidate_section():
    """Default call (no candidate_sets) preserves the pre-retrieval prompt shape."""
    prompt = build_user_prompt(_SAMPLE_CNA, [])
    assert "CWE candidates" not in prompt
    assert "CAPEC candidates" not in prompt


def test_user_prompt_with_candidates_injects_sections():
    """Candidate sets are rendered into the prompt as bulleted shortlists."""
    cands = CandidateSets(
        cwe=[
            CandidateEntry(id="CWE-89", name="SQL Injection", description="Injects SQL."),
            CandidateEntry(id="CWE-79", name="XSS", description="Cross site scripting."),
        ],
        capec=[CandidateEntry(id="CAPEC-66", name="SQL Injection", description="Attacks SQL.")],
    )
    prompt = build_user_prompt(_SAMPLE_CNA, [], cands)
    assert "CWE candidates" in prompt
    assert "CAPEC candidates" in prompt
    assert "CWE-89" in prompt
    assert "SQL Injection" in prompt
    assert "CAPEC-66" in prompt
    assert "Prefer candidates" in prompt


def test_user_prompt_specialization_source_label():
    """Specialization candidate sets carry the parent CWE label."""
    cands = CandidateSets(
        cwe=[CandidateEntry(id="CWE-862", name="Missing Authorization", description="authz.")],
        cwe_source="specializations",
        cwe_specialization_of="CWE-284",
    )
    prompt = build_user_prompt(_SAMPLE_CNA, [], cands)
    assert "specializations of CWE-284" in prompt


def test_user_prompt_description_match_source_label():
    cands = CandidateSets(cwe=[CandidateEntry(id="CWE-89", name="SQL Injection", description="d.")])
    prompt = build_user_prompt(_SAMPLE_CNA, [], cands)
    assert "description match" in prompt


def test_user_prompt_empty_candidate_sets_omits_section():
    """When both shortlists are empty, no candidate block is emitted."""
    cands = CandidateSets()
    prompt = build_user_prompt(_SAMPLE_CNA, [], cands)
    assert "CWE candidates" not in prompt
    assert "CAPEC candidates" not in prompt


def test_candidate_description_is_truncated():
    """Long descriptions are truncated to bound the prompt token budget."""
    long_desc = "A " + ("very " * 200) + "long description."
    cands = CandidateSets(
        cwe=[CandidateEntry(id="CWE-89", name="SQL Injection", description=long_desc)]
    )
    prompt = build_user_prompt(_SAMPLE_CNA, [], cands)
    # The injected line must be far shorter than the full long_desc.
    assert "CWE-89" in prompt
    assert len(long_desc) > 500
    assert prompt.count("very") < 200


def test_retry_reminder_mentions_json():
    reminder = get_retry_reminder()
    assert "JSON" in reminder
    assert "findings" in reminder
    assert "proposed_edits" in reminder
