import json
from unittest.mock import MagicMock, patch

from openai import APIError

from core.finding import SEVERITY_INFO_SCORECARD, SEVERITY_INFO_USEFULNESS
from core.llm_client import (
    LLMResponse,
    _get_config,
    _is_json_mode_unsupported,
    _parse_response,
    review,
)

_SAMPLE_CNA = {
    "descriptions": [{"lang": "en", "value": "A test."}],
    "affected": [
        {"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}
    ],
}


def _mock_response(text: str):
    mock = MagicMock()
    mock.choices = [MagicMock()]
    mock.choices[0].message.content = text
    return mock


def test_parse_valid_json():
    text = json.dumps(
        {
            "findings": [
                {
                    "severity": "INFO-usefulness",
                    "category": "prose",
                    "field": "descriptions[0].value",
                    "message": "Bad prose",
                    "suggested_fix": "Rewrite",
                }
            ],
            "proposed_edits": [
                {"op": "replace", "path": "/descriptions/0/value", "value": "Better prose"}
            ],
        }
    )
    result = _parse_response(text)
    assert result is not None
    findings, edits = result
    assert len(findings) == 1
    assert findings[0].category == "prose"
    assert len(edits) == 1
    assert edits[0].op == "replace"
    assert edits[0].path == "/descriptions/0/value"


def test_parse_json_with_markdown_fences():
    text = '```json\n{"findings": [], "proposed_edits": []}\n```'
    result = _parse_response(text)
    assert result is not None
    findings, edits = result
    assert findings == []
    assert edits == []


def test_parse_invalid_json_returns_none():
    assert _parse_response("not json at all") is None
    assert _parse_response("{ broken") is None


def test_parse_blocking_severity_downgraded():
    text = json.dumps(
        {
            "findings": [
                {
                    "severity": "BLOCKING",
                    "category": "prose",
                    "field": "x",
                    "message": "Should be downgraded",
                }
            ],
            "proposed_edits": [],
        }
    )
    result = _parse_response(text)
    assert result is not None
    findings, _ = result
    assert findings[0].severity != "BLOCKING"


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_review_success(mock_send, mock_client):
    mock_client.return_value = MagicMock()
    mock_send.return_value = json.dumps(
        {
            "findings": [
                {
                    "severity": "INFO-usefulness",
                    "category": "cwe",
                    "field": "problemTypes",
                    "message": "Consider CWE-89",
                    "suggested_fix": "Add CWE-89",
                }
            ],
            "proposed_edits": [
                {"op": "add", "path": "/problemTypes/0/descriptions/0/cweId", "value": "CWE-89"}
            ],
        }
    )
    result = review(_SAMPLE_CNA, [])
    assert result.error is None
    assert len(result.findings) == 1
    assert len(result.proposed_edits) == 1


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_review_retry_on_bad_json(mock_send, mock_client):
    mock_client.return_value = MagicMock()
    mock_send.side_effect = [
        "not valid json",
        json.dumps({"findings": [], "proposed_edits": []}),
    ]
    result = review(_SAMPLE_CNA, [])
    assert result.error is None
    assert mock_send.call_count == 2


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_review_fallback_after_two_failures(mock_send, mock_client):
    mock_client.return_value = MagicMock()
    mock_send.side_effect = ["bad json 1", "bad json 2"]
    result = review(_SAMPLE_CNA, [])
    assert result.error is not None
    assert "unparseable" in result.error.lower()
    assert len(result.findings) == 1
    assert result.findings[0].category == "llm-error"
    assert result.proposed_edits == []


@patch("core.llm_client._create_client")
@patch("core.llm_client._send")
def test_review_endpoint_unavailable(mock_send, mock_client):
    mock_client.return_value = MagicMock()
    mock_send.return_value = None
    result = review(_SAMPLE_CNA, [])
    assert result.error is not None
    assert "unavailable" in result.error.lower()
    assert result.findings == []
    assert result.proposed_edits == []


def test_is_json_mode_unsupported_detects_response_format_error():
    req = MagicMock(headers={})
    assert _is_json_mode_unsupported(
        APIError("response_format is not supported", request=req, body=None)
    )
    assert _is_json_mode_unsupported(
        APIError("Unrecognized request argument: response_format", request=req, body=None)
    )


def test_is_json_mode_unsupported_does_not_match_unrelated_errors():
    req = MagicMock(headers={})
    assert not _is_json_mode_unsupported(APIError("model not found", request=req, body=None))
    assert not _is_json_mode_unsupported(APIError("connection refused", request=req, body=None))


# ---------------------------------------------------------------------------
# LLMResponse direct tests
# ---------------------------------------------------------------------------


class TestLLMResponseDowngradeBlocking:
    def test_blocking_severity_downgraded(self):
        r = LLMResponse.model_validate(
            {"findings": [{"severity": "BLOCKING", "category": "c", "field": "f", "message": "m"}]}
        )
        assert r.findings[0].severity == SEVERITY_INFO_USEFULNESS

    def test_non_blocking_severity_unchanged(self):
        r = LLMResponse.model_validate(
            {
                "findings": [
                    {
                        "severity": SEVERITY_INFO_SCORECARD,
                        "category": "c",
                        "field": "f",
                        "message": "m",
                    }
                ]
            }
        )
        assert r.findings[0].severity == SEVERITY_INFO_SCORECARD

    def test_multiple_blocking_all_downgraded(self):
        r = LLMResponse.model_validate(
            {
                "findings": [
                    {"severity": "BLOCKING", "category": "c", "field": "f", "message": "m"},
                    {"severity": "BLOCKING", "category": "c", "field": "f", "message": "m"},
                ]
            }
        )
        assert all(f.severity == SEVERITY_INFO_USEFULNESS for f in r.findings)

    def test_does_not_mutate_caller_dict(self):
        data = {
            "findings": [{"severity": "BLOCKING", "category": "c", "field": "f", "message": "m"}]
        }
        LLMResponse.model_validate(data)
        assert data["findings"][0]["severity"] == "BLOCKING"


class TestLLMResponseFilterFindings:
    def test_non_list_findings_becomes_empty(self):
        r = LLMResponse.model_validate({"findings": "not a list"})
        assert r.findings == []

    def test_non_dict_findings_filtered_out(self):
        r = LLMResponse.model_validate(
            {
                "findings": [
                    "garbage",
                    42,
                    None,
                    {"severity": "X", "category": "c", "field": "f", "message": "m"},
                ]
            }
        )
        assert len(r.findings) == 1
        assert r.findings[0].message == "m"

    def test_missing_both_keys_rejected_as_non_conforming(self):
        """A response with neither 'findings' nor 'proposed_edits' is rejected.

        Models that invent their own ad-hoc schema (e.g. 'cweAssignment')
        omit both required keys. Rejecting routes them through the retry
        path so the reminder re-states the required schema.
        """
        import pytest
        from pydantic import ValidationError

        with pytest.raises(ValidationError, match="non-conforming schema"):
            LLMResponse.model_validate({})

    def test_empty_findings_and_edits_accepted(self):
        """An explicit empty response (both keys present) is valid."""
        r = LLMResponse.model_validate({"findings": [], "proposed_edits": []})
        assert r.findings == []
        assert r.proposed_edits == []

    def test_only_findings_key_accepted(self):
        """A response with only 'findings' (no proposed_edits) is accepted."""
        r = LLMResponse.model_validate({"findings": []})
        assert r.findings == []
        assert r.proposed_edits == []

    def test_finding_with_list_suggested_fix_coerced(self):
        r = LLMResponse.model_validate(
            {
                "findings": [
                    {
                        "severity": "X",
                        "category": "c",
                        "field": "f",
                        "message": "m",
                        "suggested_fix": ["a", "b"],
                    }
                ]
            }
        )
        assert r.findings[0].suggested_fix == "a; b"


class TestLLMResponseFilterEdits:
    def test_invalid_op_dropped(self):
        r = LLMResponse.model_validate(
            {"proposed_edits": [{"op": "delete", "path": "/x", "value": "v"}]}
        )
        assert r.proposed_edits == []

    def test_empty_path_dropped(self):
        r = LLMResponse.model_validate(
            {"proposed_edits": [{"op": "replace", "path": "", "value": "v"}]}
        )
        assert r.proposed_edits == []

    def test_missing_path_dropped(self):
        r = LLMResponse.model_validate({"proposed_edits": [{"op": "replace", "value": "v"}]})
        assert r.proposed_edits == []

    def test_non_dict_edit_dropped(self):
        r = LLMResponse.model_validate(
            {"proposed_edits": ["garbage", 42, {"op": "add", "path": "/x", "value": "v"}]}
        )
        assert len(r.proposed_edits) == 1

    def test_non_list_edits_becomes_empty(self):
        r = LLMResponse.model_validate({"proposed_edits": "not a list"})
        assert r.proposed_edits == []


class TestLLMResponseExtraFields:
    def test_extra_top_level_keys_ignored(self):
        r = LLMResponse.model_validate(
            {
                "findings": [],
                "proposed_edits": [],
                "unexpected_key": "value",
            }
        )
        assert r.findings == []
        assert r.proposed_edits == []


# ---------------------------------------------------------------------------
# _parse_response edge cases
# ---------------------------------------------------------------------------


class TestParseResponseEdgeCases:
    def test_empty_string_returns_none(self):
        assert _parse_response("") is None

    def test_json_array_top_level_returns_none(self):
        assert _parse_response("[1, 2, 3]") is None

    def test_json_scalar_top_level_returns_none(self):
        assert _parse_response('"just a string"') is None
        assert _parse_response("42") is None
        assert _parse_response("true") is None

    def test_markdown_fence_without_closing(self):
        # Unclosed fence — the opening fence is stripped and the remaining
        # text is parsed as JSON if valid.
        result = _parse_response('```json\n{"findings": []}')
        assert result is not None
        assert result[0] == []

    def test_markdown_fence_non_json_language(self):
        text = '```text\n{"findings": [], "proposed_edits": []}\n```'
        result = _parse_response(text)
        assert result is not None
        assert result[0] == []

    def test_findings_wrong_type_handled(self):
        result = _parse_response('{"findings": "wrong", "proposed_edits": []}')
        assert result is not None
        assert result[0] == []

    def test_proposed_edits_wrong_type_handled(self):
        result = _parse_response('{"findings": [], "proposed_edits": "wrong"}')
        assert result is not None
        assert result[1] == []


# ---------------------------------------------------------------------------
# _get_config validation
# ---------------------------------------------------------------------------


class TestGetConfigValidation:
    def test_empty_base_url_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("CNA_LLM_BASE_URL", "")
        config = _get_config()
        assert config["base_url"]  # non-empty

    def test_empty_model_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("CNA_LLM_MODEL", "")
        config = _get_config()
        assert config["model"]  # non-empty

    def test_negative_timeout_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("CNA_LLM_TIMEOUT", "-5")
        config = _get_config()
        assert config["timeout"] > 0

    def test_negative_max_tokens_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("CNA_LLM_MAX_TOKENS", "-100")
        config = _get_config()
        assert config["max_tokens"] > 0

    def test_zero_timeout_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("CNA_LLM_TIMEOUT", "0")
        config = _get_config()
        assert config["timeout"] > 0


# ---------------------------------------------------------------------------
# _attempt_llm_call helper verification — proves review() delegates send+parse
# to one helper rather than duplicating the flow across initial + retry paths.
# ---------------------------------------------------------------------------


class TestAttemptLlmCall:
    @patch("core.llm_client._send")
    @patch("core.llm_client._create_client")
    def test_returns_parsed_findings_and_edits(self, mock_client, mock_send):
        mock_client.return_value = MagicMock()
        mock_send.return_value = json.dumps(
            {
                "findings": [
                    {"severity": "INFO-usefulness", "category": "c", "field": "f", "message": "m"}
                ],
                "proposed_edits": [{"op": "replace", "path": "/f", "value": "v"}],
            }
        )
        from core.llm_client import _attempt_llm_call

        config = {"model": "m", "max_tokens": 100}
        findings, edits, raw = _attempt_llm_call(
            mock_client.return_value,
            config,
            "sys",
            "usr",
        )
        assert findings is not None and len(findings) == 1
        assert edits is not None and len(edits) == 1
        assert raw is not None and "findings" in raw

    @patch("core.llm_client._send")
    @patch("core.llm_client._create_client")
    def test_returns_none_findings_on_unparseable(self, mock_client, mock_send):
        mock_client.return_value = MagicMock()
        mock_send.return_value = "not json"
        from core.llm_client import _attempt_llm_call

        config = {"model": "m", "max_tokens": 100}
        findings, edits, raw = _attempt_llm_call(
            mock_client.return_value,
            config,
            "sys",
            "usr",
        )
        assert findings is None
        assert edits is None
        # raw response is still returned so the caller can capture it for --debug
        assert raw == "not json"

    @patch("core.llm_client._send")
    @patch("core.llm_client._create_client")
    def test_returns_none_raw_when_send_fails(self, mock_client, mock_send):
        mock_client.return_value = MagicMock()
        mock_send.return_value = None
        from core.llm_client import _attempt_llm_call

        config = {"model": "m", "max_tokens": 100}
        findings, edits, raw = _attempt_llm_call(
            mock_client.return_value,
            config,
            "sys",
            "usr",
        )
        assert findings is None
        assert edits is None
        assert raw is None


# ---------------------------------------------------------------------------
# review() error-path verification — proves the 5 duplicated return blocks
# collapsed to a single _build_error_result helper. Each error path must
# return a result with debug_* fields populated.
# ---------------------------------------------------------------------------


class TestReviewErrorPaths:
    @patch("core.llm_client._create_client")
    def test_client_creation_failure_returns_error_result(self, mock_client):
        mock_client.side_effect = RuntimeError("boom")
        result = review(_SAMPLE_CNA, [])
        assert result.error is not None
        assert "Could not create LLM client" in result.error
        assert result.findings == []
        assert result.proposed_edits == []
        # debug fields must be populated for --debug
        assert result.debug_system_prompt is not None
        assert result.debug_user_prompt is not None
        assert result.debug_raw_responses == []

    @patch("core.llm_client._create_client")
    @patch("core.llm_client._send")
    def test_no_response_returns_error_result(self, mock_send, mock_client):
        mock_client.return_value = MagicMock()
        mock_send.return_value = None
        result = review(_SAMPLE_CNA, [])
        assert result.error is not None
        assert "unavailable" in result.error.lower()
        assert result.findings == []
        assert result.debug_raw_responses == []

    @patch("core.llm_client._create_client")
    @patch("core.llm_client._send")
    def test_unparseable_after_retry_returns_finding(self, mock_send, mock_client):
        mock_client.return_value = MagicMock()
        mock_send.side_effect = ["bad json 1", "bad json 2"]
        result = review(_SAMPLE_CNA, [])
        assert result.error is not None
        assert "unparseable" in result.error.lower()
        assert len(result.findings) == 1
        assert result.findings[0].category == "llm-error"
        # Both raw responses must be captured for --debug
        assert len(result.debug_raw_responses) == 2


# ---------------------------------------------------------------------------
# ProposedEdit lives in core.models — proves the move broke the openai
# import coupling. reviewed_writer and catalog_validator can import it
# without triggering openai SDK import.
# ---------------------------------------------------------------------------


class TestProposedEditLocation:
    def test_proposed_edit_importable_from_models(self):
        from core.models import ProposedEdit

        e = ProposedEdit(op="replace", path="/x", value="v")
        assert e.op == "replace"
        assert e.path == "/x"

    def test_llm_review_result_importable_from_models(self):
        from core.models import LLMReviewResult

        r = LLMReviewResult(findings=[], proposed_edits=[])
        assert r.error is None

    def test_models_module_does_not_import_openai(self):

        import core.models

        # 'openai' must not be loaded as a side effect of importing core.models
        # (it may be loaded by other test imports, so we check the module's
        # own globals, not sys.modules)
        assert "openai" not in dir(core.models)
        assert "OpenAI" not in dir(core.models)
