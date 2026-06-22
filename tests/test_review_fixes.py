"""
Tests for code review fixes: packaging, env var validation, API key,
schema sort, reviewed_writer path handling, empty choices, case normalization.
"""
import os
import json
import pytest
from unittest.mock import patch, MagicMock

from core.llm_client import _get_config, _send, LLMReviewResult, ProposedEdit
from core.schema_validator import validate
from core.reviewed_writer import _apply_edit
from core.cwe_check import check as check_cwe
from core.capec_check import check as check_capec
from core.finding import Finding, SEVERITY_INFO_SCORECARD


def test_get_config_handles_bad_timeout():
    with patch.dict(os.environ, {"CNA_LLM_TIMEOUT": "not-a-number"}):
        config = _get_config()
        assert config["timeout"] == 300


def test_get_config_handles_bad_max_tokens():
    with patch.dict(os.environ, {"CNA_LLM_MAX_TOKENS": "abc"}):
        config = _get_config()
        assert config["max_tokens"] == 4096


def test_get_config_reads_api_key_from_env():
    with patch.dict(os.environ, {"CNA_LLM_API_KEY": "sk-test-key"}):
        config = _get_config()
        assert config["api_key"] == "sk-test-key"


def test_get_config_falls_back_to_openai_api_key():
    env = {"OPENAI_API_KEY": "sk-openai-key"}
    env.pop("CNA_LLM_API_KEY", None)
    with patch.dict(os.environ, env, clear=False):
        os.environ.pop("CNA_LLM_API_KEY", None)
        config = _get_config()
        assert config["api_key"] == "sk-openai-key"


def test_get_config_defaults_to_local():
    env = {}
    env.pop("CNA_LLM_API_KEY", None)
    env.pop("OPENAI_API_KEY", None)
    with patch.dict(os.environ, {}, clear=True):
        config = _get_config()
        assert config["api_key"] == "local"


def test_schema_validator_sorts_mixed_type_paths():
    """Schema errors with mixed str/int path segments should not crash."""
    cna = {
        "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
        "descriptions": [{"lang": "en", "value": "test"}],
        "affected": [{"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}],
        "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}]}],
        "references": [{"url": "https://example.com"}],
        "title": 12345,
    }
    findings = validate(cna)
    assert isinstance(findings, list)
    assert len(findings) > 0


def test_apply_edit_returns_false_on_missing_intermediate_path():
    container = {"descriptions": [{"lang": "en", "value": "test"}]}
    edit = ProposedEdit(op="replace", path="/nonexistent/0/value", value="new")
    result = _apply_edit(container, edit)
    assert result is False


def test_apply_edit_returns_false_on_missing_replace_target():
    container = {"descriptions": [{"lang": "en", "value": "test"}]}
    edit = ProposedEdit(op="replace", path="/title", value="New Title")
    result = _apply_edit(container, edit)
    assert result is False


def test_apply_edit_returns_true_on_successful_replace():
    container = {"descriptions": [{"lang": "en", "value": "test"}]}
    edit = ProposedEdit(op="replace", path="/descriptions/0/value", value="new")
    result = _apply_edit(container, edit)
    assert result is True
    assert container["descriptions"][0]["value"] == "new"


def test_apply_edit_returns_true_on_successful_add():
    container = {"descriptions": [{"lang": "en", "value": "test"}]}
    edit = ProposedEdit(op="add", path="/title", value="A title")
    result = _apply_edit(container, edit)
    assert result is True
    assert container["title"] == "A title"


def test_apply_edit_returns_false_on_replace_nonexistent_dict_key():
    container = {"descriptions": []}
    edit = ProposedEdit(op="replace", path="/solutions/0/value", value="test")
    result = _apply_edit(container, edit)
    assert result is False


def test_send_handles_empty_choices():
    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.choices = []
    mock_client.chat.completions.create.return_value = mock_response
    result = _send(mock_client, "model", "system", "user", 100)
    assert result is None


def test_cwe_check_lowercase_cwe_id_normalized():
    cna = {
        "problemTypes": [{
            "descriptions": [{
                "lang": "en",
                "description": "cwe-79: xss",
                "cweId": "cwe-79",
                "type": "CWE"
            }]
        }]
    }
    findings = check_cwe(cna)
    hallucinated = [f for f in findings if "not found" in f.message.lower()]
    assert hallucinated == [], f"Lowercase CWE should be normalized, got: {[f.message for f in hallucinated]}"


def test_capec_check_lowercase_capec_id_normalized():
    cna = {
        "taxonomyMappings": [{
            "taxonomyName": "CAPEC",
            "taxonomyVersion": "3.9",
            "taxonomyRelations": [
                {"taxonomyId": "capec-66", "relationshipName": "relies-on", "relationshipValue": "CVE-2024-1"}
            ]
        }]
    }
    findings = check_capec(cna)
    hallucinated = [f for f in findings if "not found" in f.message.lower()]
    assert hallucinated == [], f"Lowercase CAPEC should be normalized, got: {[f.message for f in hallucinated]}"


def test_console_script_importable():
    """Verify the installed entry point can import without error."""
    from cna_review.__main__ import cli
    assert callable(cli)


def test_sync_scripts_importable():
    """Verify sync modules are importable from the installed package."""
    from scripts.sync_schemas import sync as sync_schemas
    from scripts.sync_cwe import sync as sync_cwe
    from scripts.sync_capec import sync as sync_capec
    assert callable(sync_schemas)
    assert callable(sync_cwe)
    assert callable(sync_capec)
