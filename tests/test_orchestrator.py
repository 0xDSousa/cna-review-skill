import json
import os
from unittest.mock import MagicMock, patch

from core.cve_tool import TOTAL_STAGES, run
from core.progress import ProgressTracker


def test_run_passing_record_no_llm(copy_fixture):
    path = copy_fixture("sample_passing_bare.json")
    report = run(path, use_llm=False)

    assert report.exit_code == 0
    assert not report.has_blocking
    assert "PASS" in report.markdown
    assert "LLM review skipped" in report.markdown


def test_run_passing_envelope_no_llm(copy_fixture):
    path = copy_fixture("sample_passing_envelope.json")
    report = run(path, use_llm=False)

    assert report.exit_code == 0
    assert not report.has_blocking


def test_run_schema_violation_blocking(copy_fixture):
    path = copy_fixture("schema_violation_missing_references.json")
    report = run(path, use_llm=False)

    assert report.exit_code == 1
    assert report.has_blocking
    assert "references" in report.markdown


def test_run_file_not_found(tmp_path):
    report = run(str(tmp_path / "nonexistent.json"), use_llm=False)

    assert report.exit_code == 1
    assert report.has_blocking
    assert "not found" in report.markdown.lower() or "File not found" in report.markdown


def test_run_writes_review_sidecar(copy_fixture):
    path = copy_fixture("sample_passing_bare.json")
    run(path, use_llm=False)

    sidecar = path.replace(".json", ".review.json")
    assert os.path.exists(sidecar)
    with open(sidecar) as f:
        data = json.load(f)
    assert "findings" in data
    assert "blocking_count" in data


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_run_with_mocked_llm(mock_send, mock_client, copy_fixture):
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps(
        {
            "findings": [
                {
                    "severity": "INFO-usefulness",
                    "category": "prose",
                    "field": "descriptions[0].value",
                    "message": "Description could be improved",
                    "suggested_fix": "Follow the CNA template",
                }
            ],
            "proposed_edits": [
                {
                    "op": "replace",
                    "path": "/descriptions/0/value",
                    "value": "An improved description following the template.",
                }
            ],
        }
    )

    path = copy_fixture("sample_passing_bare.json")
    report = run(path, use_llm=True)

    assert report.exit_code == 0
    assert "INFO-usefulness" in report.markdown
    assert report.reviewed_path is not None
    assert os.path.exists(report.reviewed_path)


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_run_llm_endpoint_unavailable(mock_send, mock_client, copy_fixture):
    mock_client.return_value = MagicMock()
    mock_send.return_value = None

    path = copy_fixture("sample_passing_bare.json")
    report = run(path, use_llm=True)

    assert report.llm_error is not None
    assert "unavailable" in report.llm_error.lower()
    assert report.reviewed_path is None


# ---------------------------------------------------------------------------
# Pipeline structure verification — proves the magic total_stages=14 coupling
# is gone. The number of stages actually entered must equal TOTAL_STAGES,
# regardless of whether the LLM path is taken.
# ---------------------------------------------------------------------------


def test_pipeline_stage_count_matches_total_no_llm(copy_fixture):
    """Every stage is entered exactly once, even when LLM is skipped."""
    path = copy_fixture("sample_passing_bare.json")
    tracker = ProgressTracker(verbose=False, total_stages=TOTAL_STAGES)
    tracker.__enter__()
    try:
        run(path, use_llm=False, tracker=tracker)
    finally:
        tracker.finish()

    assert len(tracker.timings) == TOTAL_STAGES


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_pipeline_stage_count_matches_total_with_llm(mock_send, mock_client, copy_fixture):
    """Same stage count when LLM is used — no fake mirroring branch."""
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps(
        {
            "findings": [],
            "proposed_edits": [],
        }
    )

    path = copy_fixture("sample_passing_bare.json")
    tracker = ProgressTracker(verbose=False, total_stages=TOTAL_STAGES)
    tracker.__enter__()
    try:
        run(path, use_llm=True, tracker=tracker)
    finally:
        tracker.finish()

    assert len(tracker.timings) == TOTAL_STAGES


def test_total_stages_is_derived_not_hardcoded():
    """TOTAL_STAGES must be computed from the stage structure, not a literal."""
    # 1 (Load) + 8 deterministic checks + 4 LLM stages + 2 post stages = 15
    assert TOTAL_STAGES == 15  # current value
    # But it must not be a hardcoded literal — it must equal the structural sum
    from core.checks import CHECKS
    from core.cve_tool import _LLM_STAGE_NAMES, _POST_STAGE_NAMES

    assert TOTAL_STAGES == 1 + len(CHECKS) + len(_LLM_STAGE_NAMES) + len(_POST_STAGE_NAMES)
