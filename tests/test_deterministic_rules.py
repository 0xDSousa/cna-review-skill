from core.deterministic_rules import check
from core.finding import KIND_FILL_IN, SEVERITY_BLOCKING, SEVERITY_INFO_USEFULNESS, Finding


def test_passing_record_no_blocking(base_cna):
    findings = check(base_cna)
    blocking = [f for f in findings if f.severity == SEVERITY_BLOCKING]
    assert blocking == [], f"Unexpected blocking findings: {[f.message for f in blocking]}"


def test_missing_problem_types_blocking(base_cna):
    del base_cna["problemTypes"]
    findings = check(base_cna)
    blocking = [
        f for f in findings if f.severity == SEVERITY_BLOCKING and f.category == "cna-rules"
    ]
    assert len(blocking) == 1
    assert "problemTypes" in blocking[0].message


def test_no_affected_version_blocking(base_cna):
    base_cna["affected"][0]["versions"][0]["status"] = "unaffected"
    findings = check(base_cna)
    blocking = [
        f for f in findings if f.severity == SEVERITY_BLOCKING and f.category == "cna-rules"
    ]
    assert len(blocking) == 1
    assert "affected" in blocking[0].message.lower()


def test_default_status_affected_satisfies_check(base_cna):
    base_cna["affected"][0]["versions"][0]["status"] = "unaffected"
    base_cna["affected"][0]["defaultStatus"] = "affected"
    findings = check(base_cna)
    blocking = [
        f for f in findings if f.severity == SEVERITY_BLOCKING and f.category == "cna-rules"
    ]
    all("affected" not in f.message.lower() for f in blocking)


def test_usefulness_fields_reported_as_info(base_cna):
    findings = check(base_cna)
    info_fields = {f.field for f in findings if f.severity == SEVERITY_INFO_USEFULNESS}
    assert "title" in info_fields
    assert "datePublic" not in info_fields  # datePublic is NOT scored (per domain decision)
    assert "solutions" in info_fields
    assert "impacts" in info_fields


def test_usefulness_fields_silent_when_present(base_cna):
    base_cna["title"] = "A title"
    base_cna["datePublic"] = "2024-01-01T00:00:00.000Z"
    base_cna["solutions"] = [{"lang": "en", "value": "Upgrade."}]
    base_cna["impacts"] = [{"lang": "en", "value": "Impact."}]
    findings = check(base_cna)
    info_fields = {f.field for f in findings if f.severity == SEVERITY_INFO_USEFULNESS}
    assert "title" not in info_fields
    assert "solutions" not in info_fields
    assert "impacts" not in info_fields
    # datePublic may appear as a hint finding (not a fill_in "consider adding")
    # — that's expected and tested separately in TestDatePublicHint.


def test_multi_language_description_check(base_cna):
    findings = check(base_cna)
    multi_lang = [
        f for f in findings if f.severity == SEVERITY_INFO_USEFULNESS and f.field == "descriptions"
    ]
    assert len(multi_lang) == 1

    base_cna["descriptions"].append({"lang": "es", "value": "Una descripción de prueba."})
    findings2 = check(base_cna)
    multi_lang2 = [
        f for f in findings2 if f.severity == SEVERITY_INFO_USEFULNESS and f.field == "descriptions"
    ]
    assert multi_lang2 == []


def test_affected_usefulness_fields(base_cna):
    findings = check(base_cna)
    info_fields = {f.field for f in findings if f.severity == SEVERITY_INFO_USEFULNESS}
    assert "affected.platforms" in info_fields
    assert "affected.repo" in info_fields
    assert "affected.defaultStatus" in info_fields


def test_supporting_media_identical_to_plain_text_flagged(base_cna):
    base_cna["descriptions"][0]["supportingMedia"] = [
        {"type": "text/html", "value": "A test description.", "base64": False}
    ]
    findings = check(base_cna)
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert len(dup_findings) == 1
    assert "descriptions[0].supportingMedia[0]" in dup_findings[0].field
    assert "identical" in dup_findings[0].message.lower()


def test_supporting_media_html_identical_after_stripping_tags_flagged(base_cna):
    base_cna["descriptions"][0]["supportingMedia"] = [
        {"type": "text/html", "value": "<p>A test description.</p>", "base64": False}
    ]
    findings = check(base_cna)
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert len(dup_findings) == 1
    assert "identical" in dup_findings[0].message.lower()


def test_supporting_media_different_content_not_flagged(base_cna):
    base_cna["descriptions"][0]["supportingMedia"] = [
        {
            "type": "text/html",
            "value": "<p>A more detailed description with extra context.</p>",
            "base64": False,
        }
    ]
    findings = check(base_cna)
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert dup_findings == []


def test_supporting_media_no_plain_value_not_flagged(base_cna):
    del base_cna["descriptions"][0]["value"]
    base_cna["descriptions"][0]["supportingMedia"] = [
        {"type": "text/html", "value": "Some content", "base64": False}
    ]
    findings = check(base_cna)
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert dup_findings == []


def test_supporting_media_no_media_not_flagged(base_cna):
    findings = check(base_cna)
    dup_findings = [f for f in findings if f.category == "duplication"]
    assert dup_findings == []


def test_source_unknown_flagged(base_cna):
    base_cna["source"] = {"CNA_chain": [{"type": "UNKNOWN"}]}
    findings = check(base_cna)
    source_findings = [f for f in findings if f.field == "source" and "UNKNOWN" in f.message]
    assert len(source_findings) == 1
    assert source_findings[0].severity == SEVERITY_INFO_USEFULNESS


def test_source_with_real_data_not_flagged(base_cna):
    base_cna["source"] = {
        "CNA_chain": [{"type": "Primary", "role": "Discoverer", "name": "Jane Doe"}]
    }
    findings = check(base_cna)
    source_findings = [f for f in findings if f.field == "source" and "UNKNOWN" in f.message]
    assert source_findings == []


def test_source_with_unknown_substring_not_flagged(base_cna):
    """A legitimate value containing the substring 'unknown' must not be flagged."""
    base_cna["source"] = {
        "CNA_chain": [{"type": "Primary", "role": "Discoverer", "name": "Unknown Smith"}]
    }
    findings = check(base_cna)
    source_findings = [f for f in findings if f.field == "source" and "UNKNOWN" in f.message]
    assert source_findings == []


def test_source_missing_not_flagged(base_cna):
    findings = check(base_cna)
    source_unknown = [f for f in findings if f.field == "source" and "UNKNOWN" in f.message]
    assert source_unknown == []


# ---------------------------------------------------------------------------
# Registry verification — proves check() iterates _SUBCHECKS rather than
# hardcoding each sub-check call. Adding a sub-check must not require editing
# check()'s body.
# ---------------------------------------------------------------------------


def test_subchecks_registry_is_populated():
    """_SUBCHECKS must list every _check_* function exactly once."""
    from core.deterministic_rules import _SUBCHECKS

    assert len(_SUBCHECKS) == 6
    names = {fn.__name__ for fn in _SUBCHECKS}
    assert names == {
        "_check_problem_types",
        "_check_affected_quality",
        "_check_usefulness_fields",
        "_check_supporting_media_duplication",
        "_check_source_unknown",
        "_check_date_public_hint",
    }


def test_check_iterates_registry(monkeypatch):
    """check() must call every function in _SUBCHECKS and aggregate results."""
    import core.deterministic_rules as dr

    # Capture the real sub-check names BEFORE monkeypatching
    real_names = [fn.__name__ for fn in dr._SUBCHECKS]

    sentinel = [
        Finding(severity=SEVERITY_INFO_USEFULNESS, category="test", field="x", message="sentinel")
    ]

    calls: list[str] = []
    fake_subs = []
    for real_fn in dr._SUBCHECKS:

        def make_stub(real=real_fn):
            def stub(cna):
                calls.append(real.__name__)
                return sentinel

            return stub

        fake_subs.append(make_stub())

    monkeypatch.setattr(dr, "_SUBCHECKS", fake_subs)

    findings = check({})

    # Each sub-check was called exactly once, in registry order
    assert calls == real_names
    # Findings from every sub-check were aggregated
    assert len(findings) == 6 * len(sentinel)


# ---------------------------------------------------------------------------
# Finding.kind assignment — "consider adding if available" findings must be
# explicitly tagged KIND_FILL_IN by the producer (no string-sniffing in
# report.py).
# ---------------------------------------------------------------------------


class TestFillInKindTagging:
    """Every finding produced by _check_usefulness_fields that suggests
    'Consider adding ... if available' must carry kind=KIND_FILL_IN."""

    def test_top_level_missing_fields_are_fill_in(self, base_cna):
        # Remove a top-level usefulness field so the check fires
        findings = check(base_cna)
        top_level_fill_in = [f for f in findings if f.kind == KIND_FILL_IN and "." not in f.field]
        # base_cna lacks title, impacts, configurations, workarounds, solutions,
        # exploits, timeline, tags, datePublic — all should be KIND_FILL_IN
        assert len(top_level_fill_in) >= 5
        for f in top_level_fill_in:
            assert f.suggested_fix is not None
            assert "Consider adding" in f.suggested_fix

    def test_affected_missing_fields_are_fill_in(self, base_cna):
        findings = check(base_cna)
        affected_fill_in = [
            f for f in findings if f.kind == KIND_FILL_IN and f.field.startswith("affected.")
        ]
        # base_cna affected[] has no platforms, repo, programFiles, programRoutines
        assert len(affected_fill_in) >= 3
        for f in affected_fill_in:
            assert "Consider adding" in f.suggested_fix

    def test_single_language_finding_is_fill_in(self, base_cna):
        # base_cna has only one description lang="en"
        findings = check(base_cna)
        lang_findings = [f for f in findings if f.field == "descriptions"]
        assert len(lang_findings) >= 1
        # The "only one language" finding should be KIND_FILL_IN
        fill_in_lang = [f for f in lang_findings if f.kind == KIND_FILL_IN]
        assert len(fill_in_lang) >= 1

    def test_blocking_findings_not_tagged_fill_in(self, base_cna):
        """Blocking findings must never carry kind=KIND_FILL_IN."""
        del base_cna["problemTypes"]
        findings = check(base_cna)
        blocking = [f for f in findings if f.severity == SEVERITY_BLOCKING]
        assert len(blocking) >= 1
        for f in blocking:
            assert f.kind != KIND_FILL_IN


# ---------------------------------------------------------------------------
# datePublic domain rule — NOT scored, but emits a hint if present.
# ---------------------------------------------------------------------------


class TestDatePublicHint:
    """Per domain decision: datePublic is NOT scored for usefulness (removed
    from _USEFULNESS_TOP_LEVEL, kept in privacy._PRIVATE_TOP_LEVEL so the
    model never sees it for scoring). If present in the original record,
    emit a non-blocking INFO hint that it may be superseded by the CVE
    publication date when the CNA pushes the record from the tool."""

    def test_date_public_present_emits_hint(self, base_cna):
        base_cna["datePublic"] = "2024-05-15T00:00:00.000Z"
        findings = check(base_cna)
        date_public_findings = [f for f in findings if f.field == "datePublic"]
        assert len(date_public_findings) == 1
        assert date_public_findings[0].severity == SEVERITY_INFO_USEFULNESS
        assert "superseded" in date_public_findings[0].message.lower()
        assert "publication date" in date_public_findings[0].message.lower()

    def test_date_public_absent_no_hint(self, base_cna):
        """A record without datePublic must produce zero datePublic findings."""
        assert "datePublic" not in base_cna
        findings = check(base_cna)
        date_public_findings = [f for f in findings if f.field == "datePublic"]
        assert date_public_findings == []

    def test_date_public_not_in_usefulness_findings(self, base_cna):
        """datePublic must NOT appear as a 'consider adding' fill_in finding."""
        findings = check(base_cna)
        fill_in_date_public = [
            f for f in findings if f.field == "datePublic" and f.kind == KIND_FILL_IN
        ]
        assert fill_in_date_public == []

    def test_date_public_hint_not_blocking(self, base_cna):
        base_cna["datePublic"] = "2024-05-15T00:00:00.000Z"
        findings = check(base_cna)
        date_public_findings = [f for f in findings if f.field == "datePublic"]
        assert len(date_public_findings) == 1
        assert not date_public_findings[0].is_blocking
