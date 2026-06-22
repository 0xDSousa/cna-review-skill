import json
import os
import pytest
from unittest.mock import patch, MagicMock

from core.cve_tool import run
from core.finding import SEVERITY_BLOCKING

_FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def _fixture(name):
    return os.path.join(_FIXTURES, name)


def test_run_passing_record_no_llm(tmp_path):
    path = _fixture("sample_passing_bare.json")
    report = run(path, use_llm=False)

    assert report.exit_code == 0
    assert not report.has_blocking
    assert "PASS" in report.markdown
    assert "LLM review skipped" in report.markdown


def test_run_passing_envelope_no_llm(tmp_path):
    path = _fixture("sample_passing_envelope.json")
    report = run(path, use_llm=False)

    assert report.exit_code == 0
    assert not report.has_blocking


def test_run_schema_violation_blocking(tmp_path):
    path = _fixture("schema_violation_missing_references.json")
    report = run(path, use_llm=False)

    assert report.exit_code == 1
    assert report.has_blocking
    assert "references" in report.markdown


def test_run_file_not_found(tmp_path):
    report = run("/nonexistent/file.json", use_llm=False)

    assert report.exit_code == 1
    assert report.has_blocking
    assert "not found" in report.markdown.lower() or "File not found" in report.markdown


def test_run_writes_review_sidecar(tmp_path):
    path = _fixture("sample_passing_bare.json")
    report = run(path, use_llm=False)

    sidecar = path.replace(".json", ".review.json")
    assert os.path.exists(sidecar)
    with open(sidecar) as f:
        data = json.load(f)
    assert "findings" in data
    assert "blocking_count" in data


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_run_with_mocked_llm(mock_send, mock_client):
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps({
        "findings": [
            {"severity": "INFO-usefulness", "category": "prose", "field": "descriptions[0].value", "message": "Description could be improved", "suggested_fix": "Follow the CNA template"}
        ],
        "proposed_edits": [
            {"op": "replace", "path": "/descriptions/0/value", "value": "An improved description following the template."}
        ]
    })

    path = _fixture("sample_passing_bare.json")
    report = run(path, use_llm=True)

    assert report.exit_code == 0
    assert "INFO-usefulness" in report.markdown
    assert report.reviewed_path is not None
    assert os.path.exists(report.reviewed_path)


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_run_llm_endpoint_unavailable(mock_send, mock_client):
    mock_client.return_value = MagicMock()
    mock_send.return_value = None

    path = _fixture("sample_passing_bare.json")
    report = run(path, use_llm=True)

    assert report.llm_error is not None
    assert "unavailable" in report.llm_error.lower()
    assert report.reviewed_path is None
