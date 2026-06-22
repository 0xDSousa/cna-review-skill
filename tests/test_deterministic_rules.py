import copy
import pytest

from core.deterministic_rules import check
from core.finding import SEVERITY_BLOCKING, SEVERITY_INFO_USEFULNESS

_BASE = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
    "descriptions": [{"lang": "en", "value": "A test description."}],
    "affected": [{
        "vendor": "TestCo", "product": "TestApp",
        "versions": [{"version": "1.0", "status": "affected"}],
    }],
    "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}]}],
    "references": [{"url": "https://example.com", "tags": ["vendor-advisory"]}],
}


def test_passing_record_no_blocking():
    findings = check(copy.deepcopy(_BASE))
    blocking = [f for f in findings if f.severity == SEVERITY_BLOCKING]
    assert blocking == [], f"Unexpected blocking findings: {[f.message for f in blocking]}"


def test_missing_problem_types_blocking():
    cna = copy.deepcopy(_BASE)
    del cna["problemTypes"]
    findings = check(cna)
    blocking = [f for f in findings if f.severity == SEVERITY_BLOCKING and f.category == "cna-rules"]
    assert len(blocking) == 1
    assert "problemTypes" in blocking[0].message


def test_no_affected_version_blocking():
    cna = copy.deepcopy(_BASE)
    cna["affected"][0]["versions"][0]["status"] = "unaffected"
    findings = check(cna)
    blocking = [f for f in findings if f.severity == SEVERITY_BLOCKING and f.category == "cna-rules"]
    assert len(blocking) == 1
    assert "affected" in blocking[0].message.lower()


def test_default_status_affected_satisfies_check():
    cna = copy.deepcopy(_BASE)
    cna["affected"][0]["versions"][0]["status"] = "unaffected"
    cna["affected"][0]["defaultStatus"] = "affected"
    findings = check(cna)
    blocking = [f for f in findings if f.severity == SEVERITY_BLOCKING and f.category == "cna-rules"]
    assert all("affected" not in f.message.lower() for f in blocking)


def test_usefulness_fields_reported_as_info():
    findings = check(copy.deepcopy(_BASE))
    info_fields = {f.field for f in findings if f.severity == SEVERITY_INFO_USEFULNESS}
    assert "title" in info_fields
    assert "datePublic" in info_fields
    assert "solutions" in info_fields
    assert "impacts" in info_fields


def test_usefulness_fields_silent_when_present():
    cna = copy.deepcopy(_BASE)
    cna["title"] = "A title"
    cna["datePublic"] = "2024-01-01T00:00:00.000Z"
    cna["solutions"] = [{"lang": "en", "value": "Upgrade."}]
    cna["impacts"] = [{"lang": "en", "value": "Impact."}]
    findings = check(cna)
    info_fields = {f.field for f in findings if f.severity == SEVERITY_INFO_USEFULNESS}
    assert "title" not in info_fields
    assert "datePublic" not in info_fields
    assert "solutions" not in info_fields
    assert "impacts" not in info_fields


def test_multi_language_description_check():
    findings = check(copy.deepcopy(_BASE))
    multi_lang = [f for f in findings if f.severity == SEVERITY_INFO_USEFULNESS and f.field == "descriptions"]
    assert len(multi_lang) == 1

    cna = copy.deepcopy(_BASE)
    cna["descriptions"].append({"lang": "es", "value": "Una descripción de prueba."})
    findings2 = check(cna)
    multi_lang2 = [f for f in findings2 if f.severity == SEVERITY_INFO_USEFULNESS and f.field == "descriptions"]
    assert multi_lang2 == []


def test_affected_usefulness_fields():
    findings = check(copy.deepcopy(_BASE))
    info_fields = {f.field for f in findings if f.severity == SEVERITY_INFO_USEFULNESS}
    assert "affected.platforms" in info_fields
    assert "affected.repo" in info_fields
    assert "affected.defaultStatus" in info_fields


def test_supporting_media_identical_to_plain_text_flagged():
    cna = copy.deepcopy(_BASE)
    cna["descriptions"][0]["supportingMedia"] = [
        {"type": "text/html", "value": "A test description.", "base64": False}
    ]
    findings = check(cna)
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert len(dup_findings) == 1
    assert "descriptions[0].supportingMedia[0]" in dup_findings[0].field
    assert "identical" in dup_findings[0].message.lower()


def test_supporting_media_html_identical_after_stripping_tags_flagged():
    cna = copy.deepcopy(_BASE)
    cna["descriptions"][0]["supportingMedia"] = [
        {"type": "text/html", "value": "<p>A test description.</p>", "base64": False}
    ]
    findings = check(cna)
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert len(dup_findings) == 1
    assert "identical" in dup_findings[0].message.lower()


def test_supporting_media_different_content_not_flagged():
    cna = copy.deepcopy(_BASE)
    cna["descriptions"][0]["supportingMedia"] = [
        {"type": "text/html", "value": "<p>A more detailed description with extra context.</p>", "base64": False}
    ]
    findings = check(cna)
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert dup_findings == []


def test_supporting_media_no_plain_value_not_flagged():
    cna = copy.deepcopy(_BASE)
    del cna["descriptions"][0]["value"]
    cna["descriptions"][0]["supportingMedia"] = [
        {"type": "text/html", "value": "Some content", "base64": False}
    ]
    findings = check(cna)
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert dup_findings == []


def test_supporting_media_no_media_not_flagged():
    findings = check(copy.deepcopy(_BASE))
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert dup_findings == []


def test_source_unknown_flagged():
    cna = copy.deepcopy(_BASE)
    cna["source"] = {"CNA_chain": [{"type": "UNKNOWN"}]}
    findings = check(cna)
    source_findings = [f for f in findings if f.field == "source" and "UNKNOWN" in f.message]
    assert len(source_findings) == 1
    assert source_findings[0].severity == SEVERITY_INFO_USEFULNESS


def test_source_with_real_data_not_flagged():
    cna = copy.deepcopy(_BASE)
    cna["source"] = {"CNA_chain": [{"type": "Primary", "role": "Discoverer", "name": "Jane Doe"}]}
    findings = check(cna)
    source_findings = [f for f in findings if f.field == "source" and "UNKNOWN" in f.message]
    assert source_findings == []


def test_source_missing_not_flagged():
    findings = check(copy.deepcopy(_BASE))
    source_unknown = [f for f in findings if f.field == "source" and "UNKNOWN" in f.message]
    assert source_unknown == []
