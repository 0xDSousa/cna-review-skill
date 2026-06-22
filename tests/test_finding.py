import pytest
from pydantic import ValidationError

from core.finding import (
    SEVERITY_BLOCKING,
    SEVERITY_INFO_SCORECARD,
    SEVERITY_INFO_USEFULNESS,
    Finding,
    format_json_path,
)


class TestFindingConstruction:
    def test_positional_construction(self):
        f = Finding(SEVERITY_BLOCKING, "schema", "references", "msg")
        assert f.severity == SEVERITY_BLOCKING
        assert f.category == "schema"
        assert f.field == "references"
        assert f.message == "msg"
        assert f.suggested_fix is None

    def test_keyword_construction(self):
        f = Finding(
            severity=SEVERITY_INFO_SCORECARD,
            category="cwe",
            field="problemTypes",
            message="No CWE",
            suggested_fix="Add CWE-79",
        )
        assert f.suggested_fix == "Add CWE-79"

    def test_defaults(self):
        f = Finding()
        assert f.severity == SEVERITY_INFO_USEFULNESS
        assert f.category == "llm"
        assert f.field == ""
        assert f.message == ""
        assert f.suggested_fix is None


class TestStrFieldCoercion:
    @pytest.mark.parametrize("field", ["severity", "category", "field", "message"])
    def test_none_rejected(self, field):
        with pytest.raises(ValidationError, match="field is required"):
            Finding(**{field: None})

    @pytest.mark.parametrize("field", ["severity", "category", "field", "message"])
    def test_non_string_coerced(self, field):
        f = Finding(**{field: 12345})
        assert getattr(f, field) == "12345"

    @pytest.mark.parametrize("field", ["severity", "category", "field", "message"])
    def test_string_passthrough(self, field):
        f = Finding(**{field: "hello"})
        assert getattr(f, field) == "hello"


class TestSuggestedFixCoercion:
    def test_none_stays_none(self):
        assert Finding().suggested_fix is None
        assert Finding(suggested_fix=None).suggested_fix is None

    def test_string_passthrough(self):
        assert Finding(suggested_fix="fix it").suggested_fix == "fix it"

    def test_list_joined_with_semicolon(self):
        f = Finding(suggested_fix=["fix1", "fix2"])
        assert f.suggested_fix == "fix1; fix2"

    def test_empty_list_becomes_none(self):
        f = Finding(suggested_fix=[])
        assert f.suggested_fix is None

    def test_list_with_none_elements_filtered(self):
        f = Finding(suggested_fix=["a", None, "b"])
        assert f.suggested_fix == "a; b"

    def test_list_all_none_becomes_none(self):
        f = Finding(suggested_fix=[None, None])
        assert f.suggested_fix is None

    def test_non_string_non_list_coerced(self):
        f = Finding(suggested_fix=42)
        assert f.suggested_fix == "42"


class TestIsBlocking:
    def test_blocking_severity(self):
        assert Finding(severity=SEVERITY_BLOCKING).is_blocking is True

    @pytest.mark.parametrize(
        "severity",
        [SEVERITY_INFO_SCORECARD, SEVERITY_INFO_USEFULNESS, "OTHER"],
    )
    def test_non_blocking_severity(self, severity):
        assert Finding(severity=severity).is_blocking is False


class TestToDict:
    def test_round_trip_keys(self):
        f = Finding(
            severity=SEVERITY_BLOCKING,
            category="schema",
            field="references",
            message="Missing",
            suggested_fix="Add references",
        )
        d = f.to_dict()
        assert set(d.keys()) == {
            "severity",
            "category",
            "field",
            "message",
            "suggested_fix",
            "kind",
        }
        assert d["severity"] == SEVERITY_BLOCKING
        assert d["suggested_fix"] == "Add references"
        assert d["kind"] == "blocking"

    def test_suggested_fix_none_in_dict(self):
        d = Finding().to_dict()
        assert d["suggested_fix"] is None

    def test_list_suggested_fix_serialized_as_string(self):
        d = Finding(suggested_fix=["a", "b"]).to_dict()
        assert d["suggested_fix"] == "a; b"
        assert isinstance(d["suggested_fix"], str)


class TestEquality:
    def test_equal_findings(self):
        f1 = Finding(SEVERITY_BLOCKING, "c", "f", "m")
        f2 = Finding(SEVERITY_BLOCKING, "c", "f", "m")
        assert f1 == f2

    def test_unequal_findings(self):
        f1 = Finding(SEVERITY_BLOCKING, "c", "f", "m")
        f2 = Finding(SEVERITY_INFO_USEFULNESS, "c", "f", "m")
        assert f1 != f2


class TestKind:
    """kind is the explicit classification field. It defaults from severity
    but producers can override it (e.g. to KIND_FILL_IN)."""

    def test_blocking_severity_defaults_to_blocking_kind(self):
        assert Finding(severity=SEVERITY_BLOCKING).kind == "blocking"

    def test_scorecard_severity_defaults_to_scorecard_kind(self):
        assert Finding(severity=SEVERITY_INFO_SCORECARD).kind == "scorecard"

    def test_usefulness_severity_defaults_to_usefulness_kind(self):
        assert Finding(severity=SEVERITY_INFO_USEFULNESS).kind == "usefulness"

    def test_default_finding_kind(self):
        # Default severity is SEVERITY_INFO_USEFULNESS
        assert Finding().kind == "usefulness"

    def test_kind_can_be_overridden_to_fill_in(self):
        f = Finding(severity=SEVERITY_INFO_USEFULNESS, kind="fill_in")
        assert f.kind == "fill_in"

    def test_kind_can_be_overridden_to_blocking(self):
        # Even if severity is usefulness, kind can be set explicitly
        f = Finding(severity=SEVERITY_INFO_USEFULNESS, kind="blocking")
        assert f.kind == "blocking"

    def test_kind_round_trips_in_to_dict(self):
        f = Finding(severity=SEVERITY_INFO_USEFULNESS, kind="fill_in")
        d = f.to_dict()
        assert d["kind"] == "fill_in"

    def test_unknown_severity_falls_back_to_usefulness(self):
        # Defensive: a severity we don't recognize defaults to usefulness kind
        f = Finding(severity="WEIRD")
        assert f.kind == "usefulness"


class TestFormatJsonPath:
    def test_empty_returns_root(self):
        assert format_json_path([]) == "(root)"

    def test_single_string_segment(self):
        assert format_json_path(["title"]) == "title"

    def test_nested_string_segments(self):
        assert format_json_path(["descriptions", "value"]) == "descriptions.value"

    def test_integer_index(self):
        assert format_json_path([0]) == "[0]"

    def test_mixed_segments(self):
        assert format_json_path(["descriptions", 0, "value"]) == "descriptions[0].value"

    def test_multiple_indices(self):
        assert format_json_path(["affected", 0, "versions", 1]) == "affected[0].versions[1]"
