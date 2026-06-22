from core.finding import SEVERITY_INFO_SCORECARD, SEVERITY_INFO_USEFULNESS
from core.references_check import check


def test_no_patch_ref_scorecard(base_cna):
    base_cna["references"] = [{"url": "https://example.com/advisory", "tags": ["vendor-advisory"]}]
    findings = check(base_cna)
    patch_findings = [
        f for f in findings if f.category == "references" and "patch" in f.message.lower()
    ]
    assert len(patch_findings) == 1
    assert patch_findings[0].severity == SEVERITY_INFO_SCORECARD
    assert "10 pts" in patch_findings[0].message


def test_patch_ref_present_passes(base_cna):
    base_cna["references"] = [
        {"url": "https://example.com/patch", "tags": ["patch"]},
        {"url": "https://example.com/advisory", "tags": ["vendor-advisory"]},
    ]
    findings = check(base_cna)
    assert findings == []


def test_no_advisory_source_usefulness(base_cna):
    base_cna["references"] = [{"url": "https://example.com/patch", "tags": ["patch"]}]
    findings = check(base_cna)
    advisory_findings = [f for f in findings if "advisory" in f.message.lower()]
    assert len(advisory_findings) == 1
    assert advisory_findings[0].severity == SEVERITY_INFO_USEFULNESS


def test_issue_tracking_satisfies_advisory(base_cna):
    base_cna["references"] = [
        {"url": "https://example.com/patch", "tags": ["patch"]},
        {"url": "https://github.com/repo/issues/1", "tags": ["issue-tracking"]},
    ]
    findings = check(base_cna)
    assert findings == []


def test_third_party_advisory_satisfies(base_cna):
    base_cna["references"] = [
        {"url": "https://example.com/patch", "tags": ["patch"]},
        {"url": "https://third-party.com/advisory", "tags": ["third-party-advisory"]},
    ]
    findings = check(base_cna)
    assert findings == []


def test_patch_tag_case_insensitive(base_cna):
    base_cna["references"] = [
        {"url": "https://example.com/fix", "tags": ["Patch"]},
        {"url": "https://example.com/advisory", "tags": ["vendor-advisory"]},
    ]
    findings = check(base_cna)
    assert findings == []


# ---------------------------------------------------------------------------
# _has_ref_with_tag_predicate verification — proves the two near-identical
# sub-checks now share a single helper instead of duplicating the loop.
# ---------------------------------------------------------------------------


class TestHasRefWithTagPredicate:
    def test_patch_predicate_matches(self):
        from core.references_check import _has_ref_with_tag_predicate

        refs = [{"url": "x", "tags": ["patch"]}]
        assert _has_ref_with_tag_predicate(refs, lambda t: "patch" in t.lower()) is True

    def test_patch_predicate_no_match(self):
        from core.references_check import _has_ref_with_tag_predicate

        refs = [{"url": "x", "tags": ["vendor-advisory"]}]
        assert _has_ref_with_tag_predicate(refs, lambda t: "patch" in t.lower()) is False

    def test_advisory_predicate_matches(self):
        from core.references_check import _ADVISORY_TAGS, _has_ref_with_tag_predicate

        refs = [{"url": "x", "tags": ["issue-tracking"]}]
        assert _has_ref_with_tag_predicate(refs, lambda t: t.lower() in _ADVISORY_TAGS) is True

    def test_empty_references(self):
        from core.references_check import _has_ref_with_tag_predicate

        assert _has_ref_with_tag_predicate([], lambda t: True) is False

    def test_non_dict_refs_ignored(self):
        from core.references_check import _has_ref_with_tag_predicate

        refs = ["not a dict", 42, None]
        assert _has_ref_with_tag_predicate(refs, lambda t: True) is False

    def test_tags_not_list_ignored(self):
        from core.references_check import _has_ref_with_tag_predicate

        refs = [{"url": "x", "tags": "not-a-list"}]
        assert _has_ref_with_tag_predicate(refs, lambda t: True) is False
