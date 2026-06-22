"""
Integration tests for the LLM proposal → catalog validation → reviewed writer flow.
These mock the LLM transport and verify the full pipeline.
"""

import json
import os
from unittest.mock import MagicMock, patch

from core.cve_tool import run

_FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def _fixture(name):
    return os.path.join(_FIXTURES, name)


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_llm_proposes_valid_cwe_applied_to_reviewed(mock_send, mock_client):
    """LLM proposes a valid CWE → edit passes catalog validation → appears in reviewed.json."""
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps(
        {
            "findings": [
                {
                    "severity": "INFO-scorecard",
                    "category": "cwe",
                    "field": "problemTypes",
                    "message": "Consider a more specific CWE",
                    "suggested_fix": "Use CWE-89 for SQL injection",
                }
            ],
            "proposed_edits": [
                {"op": "replace", "path": "/problemTypes/0/descriptions/0/cweId", "value": "CWE-89"}
            ],
        }
    )

    path = _fixture("sample_passing_bare.json")
    report = run(path, use_llm=True)

    assert report.exit_code == 0
    assert report.reviewed_path is not None
    assert os.path.exists(report.reviewed_path)

    with open(report.reviewed_path) as f:
        reviewed = json.load(f)
    assert reviewed["problemTypes"][0]["descriptions"][0]["cweId"] == "CWE-89"


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_llm_proposes_hallucinated_cwe_dropped(mock_send, mock_client):
    """LLM proposes CWE-9999 → catalog validation drops it → no reviewed.json written."""
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps(
        {
            "findings": [
                {
                    "severity": "INFO-usefulness",
                    "category": "cwe",
                    "field": "problemTypes",
                    "message": "Consider CWE-9999",
                    "suggested_fix": "Add CWE-9999",
                }
            ],
            "proposed_edits": [
                {
                    "op": "replace",
                    "path": "/problemTypes/0/descriptions/0/cweId",
                    "value": "CWE-9999",
                }
            ],
        }
    )

    path = _fixture("sample_passing_bare.json")
    report = run(path, use_llm=True)

    assert report.exit_code == 0
    assert report.reviewed_path is None

    catalog_findings = [
        f for f in report.findings if "CWE-9999" in f.message and "dropped" in f.message.lower()
    ]
    assert len(catalog_findings) == 1


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_llm_proposes_valid_capec_applied(mock_send, mock_client):
    """LLM proposes a valid CAPEC under impacts[] → edit passes catalog + schema validation → appears in reviewed.json."""
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps(
        {
            "findings": [],
            "proposed_edits": [
                {
                    "op": "add",
                    "path": "/impacts/-",
                    "value": {
                        "capecId": "CAPEC-100",
                        "descriptions": [
                            {
                                "lang": "en",
                                "value": "Overflow Buffers (CAPEC-100): the attacker overflows a buffer to alter process state.",
                            }
                        ],
                    },
                }
            ],
        }
    )

    path = _fixture("sample_passing_bare.json")
    report = run(path, use_llm=True)

    assert report.reviewed_path is not None
    with open(report.reviewed_path) as f:
        reviewed = json.load(f)
    capec_ids = [imp.get("capecId") for imp in reviewed.get("impacts", [])]
    assert "CAPEC-100" in capec_ids


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_llm_proposes_solution_text_applied(mock_send, mock_client):
    """LLM drafts a solution → edit applied → appears in reviewed.json."""
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps(
        {
            "findings": [],
            "proposed_edits": [
                {
                    "op": "replace",
                    "path": "/solutions/0/value",
                    "value": "Upgrade TestCo TestApp to version 1.1 or later.",
                }
            ],
        }
    )

    path = _fixture("sample_passing_bare.json")
    report = run(path, use_llm=True)

    assert report.reviewed_path is not None
    with open(report.reviewed_path) as f:
        reviewed = json.load(f)
    assert reviewed["solutions"][0]["value"] == "Upgrade TestCo TestApp to version 1.1 or later."


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_envelope_reviewed_preserves_private_metadata(mock_send, mock_client):
    """The reviewed.json for an envelope input should preserve all private metadata from the original."""
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps(
        {
            "findings": [],
            "proposed_edits": [
                {
                    "op": "replace",
                    "path": "/descriptions/0/value",
                    "value": "Rewritten description.",
                }
            ],
        }
    )

    path = _fixture("sample_passing_envelope.json")
    report = run(path, use_llm=True)

    assert report.reviewed_path is not None
    with open(report.reviewed_path) as f:
        reviewed = json.load(f)

    assert reviewed["dataType"] == "CVE_RECORD"
    assert reviewed["cveMetadata"]["cveId"] == "CVE-2024-12345"
    assert reviewed["containers"]["cna"]["providerMetadata"]["shortName"] == "test-cna"
    assert (
        reviewed["containers"]["cna"]["providerMetadata"]["dateUpdated"]
        == "2024-06-01T12:00:00.000Z"
    )
    assert reviewed["containers"]["cna"]["dateAssigned"] == "2024-01-01T00:00:00.000Z"
    assert reviewed["containers"]["cna"]["descriptions"][0]["value"] == "Rewritten description."


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_privacy_strip_prevents_private_fields_reaching_llm(mock_send, mock_client):
    """The LLM should never receive private field values (shortName, dateAssigned, etc.)."""
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps({"findings": [], "proposed_edits": []})

    path = _fixture("sample_passing_envelope.json")
    run(path, use_llm=True)

    assert mock_send.call_count >= 1
    user_prompt = mock_send.call_args[0][3]

    assert "test-cna" not in user_prompt, "providerMetadata.shortName leaked to LLM"
    assert "2024-01-01T00:00:00.000Z" not in user_prompt, "dateAssigned value leaked to LLM"
    assert "2024-06-01T12:00:00.000Z" not in user_prompt, (
        "providerMetadata.dateUpdated leaked to LLM"
    )

    assert "An SQL injection vulnerability" in user_prompt, (
        "vulnerability content should be present"
    )
