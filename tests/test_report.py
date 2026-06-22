import json
import os
import tempfile
import pytest

from core.report import assemble, _is_fill_in_if_able
from core.finding import Finding, SEVERITY_BLOCKING, SEVERITY_INFO_SCORECARD, SEVERITY_INFO_USEFULNESS


def test_assemble_passing_report(tmp_path):
    input_path = str(tmp_path / "draft.json")
    with open(input_path, "w") as f:
        f.write("{}")

    report = assemble(input_path, [], None, None)

    assert report.exit_code == 0
    assert not report.has_blocking
    assert "PASS" in report.markdown
    assert "BLOCKING" in report.markdown


def test_assemble_blocking_report(tmp_path):
    input_path = str(tmp_path / "draft.json")
    with open(input_path, "w") as f:
        f.write("{}")

    findings = [
        Finding(SEVERITY_BLOCKING, "schema", "references", "'references' is a required property"),
    ]
    report = assemble(input_path, findings, None, None)

    assert report.exit_code == 1
    assert report.has_blocking
    assert "FAIL" in report.markdown
    assert "required property" in report.markdown


def test_assemble_tiered_findings(tmp_path):
    input_path = str(tmp_path / "draft.json")
    with open(input_path, "w") as f:
        f.write("{}")

    findings = [
        Finding(SEVERITY_BLOCKING, "schema", "affected", "Missing affected"),
        Finding(SEVERITY_INFO_SCORECARD, "cvss", "metrics", "Costs 15 pts"),
        Finding(SEVERITY_INFO_USEFULNESS, "usefulness", "title", "Missing title"),
    ]
    report = assemble(input_path, findings, None, None)

    assert report.exit_code == 1
    assert "INFO-scorecard" in report.markdown
    assert "INFO-usefulness" in report.markdown
    assert "15 pts" in report.markdown


def test_json_sidecar_written(tmp_path):
    input_path = str(tmp_path / "draft.json")
    with open(input_path, "w") as f:
        f.write("{}")

    findings = [
        Finding(SEVERITY_INFO_SCORECARD, "cwe", "problemTypes", "No CWE"),
    ]
    report = assemble(input_path, findings, "/path/to/reviewed.json", None)

    sidecar_path = str(tmp_path / "draft.review.json")
    assert os.path.exists(sidecar_path)

    with open(sidecar_path) as f:
        data = json.load(f)

    assert data["blocking_count"] == 0
    assert data["info_scorecard_count"] == 1
    assert data["info_usefulness_count"] == 0
    assert data["reviewed_written"] == "/path/to/reviewed.json"
    assert len(data["findings"]) == 1


def test_llm_error_in_report(tmp_path):
    input_path = str(tmp_path / "draft.json")
    with open(input_path, "w") as f:
        f.write("{}")

    report = assemble(input_path, [], None, "LLM endpoint unavailable")
    assert "LLM endpoint unavailable" in report.markdown


# ---------------------------------------------------------------------------
# _is_fill_in_if_able branch coverage
# ---------------------------------------------------------------------------

class TestIsFillInIfAble:
    def test_consider_adding_prefix(self):
        f = Finding(
            SEVERITY_INFO_USEFULNESS, "usefulness", "title", "Missing",
            suggested_fix="Consider adding 'title' if information is available.",
        )
        assert _is_fill_in_if_able(f) is True

    def test_concrete_suggested_fix(self):
        f = Finding(
            SEVERITY_INFO_USEFULNESS, "cwe", "problemTypes", "No CWE",
            suggested_fix="Add CWE-79 to problemTypes[].",
        )
        assert _is_fill_in_if_able(f) is False

    def test_is_not_populated_message_no_suggested_fix(self):
        f = Finding(
            SEVERITY_INFO_USEFULNESS, "usefulness", "title", "title is not populated.",
        )
        assert _is_fill_in_if_able(f) is True

    def test_is_not_populated_message_with_consider_adding(self):
        f = Finding(
            SEVERITY_INFO_USEFULNESS, "usefulness", "title", "title is not populated.",
            suggested_fix="Consider adding 'title'.",
        )
        assert _is_fill_in_if_able(f) is True

    def test_is_not_populated_message_with_concrete_fix(self):
        f = Finding(
            SEVERITY_INFO_USEFULNESS, "usefulness", "title", "title is not populated.",
            suggested_fix="Set title to 'SQL injection in TestApp'.",
        )
        assert _is_fill_in_if_able(f) is False

    def test_normal_finding_not_fill_in(self):
        f = Finding(
            SEVERITY_INFO_USEFULNESS, "prose", "descriptions[0].value", "Bad prose.",
            suggested_fix="Rewrite the description.",
        )
        assert _is_fill_in_if_able(f) is False


# ---------------------------------------------------------------------------
# Sidecar round-trip tests
# ---------------------------------------------------------------------------

class TestSidecarRoundTrip:
    def test_findings_contents_in_sidecar(self, tmp_path):
        input_path = str(tmp_path / "draft.json")
        with open(input_path, "w") as f:
            f.write("{}")

        findings = [
            Finding(
                SEVERITY_INFO_SCORECARD, "cwe", "problemTypes", "No CWE",
                suggested_fix="Add CWE-79.",
            ),
            Finding(SEVERITY_INFO_USEFULNESS, "usefulness", "title", "Missing title"),
        ]
        assemble(input_path, findings, None, None)

        with open(str(tmp_path / "draft.review.json")) as f:
            data = json.load(f)

        assert len(data["findings"]) == 2
        f0 = data["findings"][0]
        assert f0["severity"] == SEVERITY_INFO_SCORECARD
        assert f0["category"] == "cwe"
        assert f0["field"] == "problemTypes"
        assert f0["message"] == "No CWE"
        assert f0["suggested_fix"] == "Add CWE-79."

    def test_suggested_fix_null_round_trips(self, tmp_path):
        input_path = str(tmp_path / "draft.json")
        with open(input_path, "w") as f:
            f.write("{}")

        findings = [
            Finding(SEVERITY_INFO_USEFULNESS, "usefulness", "title", "Missing", suggested_fix=None),
        ]
        assemble(input_path, findings, None, None)

        with open(str(tmp_path / "draft.review.json")) as f:
            data = json.load(f)

        assert data["findings"][0]["suggested_fix"] is None

    def test_llm_error_serialized_in_sidecar(self, tmp_path):
        input_path = str(tmp_path / "draft.json")
        with open(input_path, "w") as f:
            f.write("{}")

        assemble(input_path, [], None, "LLM endpoint unavailable")

        with open(str(tmp_path / "draft.review.json")) as f:
            data = json.load(f)

        assert data["llm_error"] == "LLM endpoint unavailable"

    def test_reviewed_path_in_sidecar(self, tmp_path):
        input_path = str(tmp_path / "draft.json")
        with open(input_path, "w") as f:
            f.write("{}")

        assemble(input_path, [], "/path/to/reviewed.json", None)

        with open(str(tmp_path / "draft.review.json")) as f:
            data = json.load(f)

        assert data["reviewed_written"] == "/path/to/reviewed.json"


# ---------------------------------------------------------------------------
# ReviewReport field defaults
# ---------------------------------------------------------------------------

class TestReviewReportDefaults:
    def test_debug_fields_default_to_none(self, tmp_path):
        input_path = str(tmp_path / "draft.json")
        with open(input_path, "w") as f:
            f.write("{}")

        report = assemble(input_path, [], None, None)
        assert report.debug_system_prompt is None
        assert report.debug_user_prompt is None
        assert report.debug_raw_responses is None

    def test_has_blocking_false_for_no_findings(self, tmp_path):
        input_path = str(tmp_path / "draft.json")
        with open(input_path, "w") as f:
            f.write("{}")

        report = assemble(input_path, [], None, None)
        assert report.has_blocking is False

    def test_has_blocking_true_with_blocking_finding(self, tmp_path):
        input_path = str(tmp_path / "draft.json")
        with open(input_path, "w") as f:
            f.write("{}")

        findings = [Finding(SEVERITY_BLOCKING, "schema", "references", "Missing")]
        report = assemble(input_path, findings, None, None)
        assert report.has_blocking is True

    def test_has_blocking_false_with_only_info_findings(self, tmp_path):
        input_path = str(tmp_path / "draft.json")
        with open(input_path, "w") as f:
            f.write("{}")

        findings = [
            Finding(SEVERITY_INFO_SCORECARD, "cwe", "problemTypes", "No CWE"),
            Finding(SEVERITY_INFO_USEFULNESS, "usefulness", "title", "Missing"),
        ]
        report = assemble(input_path, findings, None, None)
        assert report.has_blocking is False
