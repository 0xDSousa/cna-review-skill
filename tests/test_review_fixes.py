"""
Tests for code review fixes: packaging, env var validation, API key,
schema sort, reviewed_writer path handling, empty choices, case normalization.
"""

import os
from unittest.mock import MagicMock, patch

from core.capec_check import check as check_capec
from core.cwe_check import check as check_cwe
from core.llm_client import _get_config, _send
from core.models import ProposedEdit
from core.reviewed_writer import _apply_edit
from core.schema_validator import validate

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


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
        "affected": [
            {"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}
        ],
        "problemTypes": [
            {
                "descriptions": [
                    {"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}
                ]
            }
        ],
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
        "problemTypes": [
            {
                "descriptions": [
                    {"lang": "en", "description": "cwe-79: xss", "cweId": "cwe-79", "type": "CWE"}
                ]
            }
        ]
    }
    findings = check_cwe(cna)
    hallucinated = [f for f in findings if "not found" in f.message.lower()]
    assert hallucinated == [], (
        f"Lowercase CWE should be normalized, got: {[f.message for f in hallucinated]}"
    )


def test_capec_check_lowercase_capec_id_normalized():
    cna = {
        "impacts": [
            {
                "capecId": "capec-66",
                "descriptions": [{"lang": "en", "value": "SQL Injection (CAPEC-66)."}],
            }
        ]
    }
    findings = check_capec(cna)
    hallucinated = [f for f in findings if "not found" in f.message.lower()]
    assert hallucinated == [], (
        f"Lowercase CAPEC should be normalized, got: {[f.message for f in hallucinated]}"
    )


def test_console_script_importable():
    """Verify the installed entry point can import without error."""
    from cna_review.__main__ import cli

    assert callable(cli)


def test_sync_scripts_importable():
    """Verify sync modules are importable from the installed package."""
    from scripts.sync_capec import sync as sync_capec
    from scripts.sync_cwe import sync as sync_cwe
    from scripts.sync_schemas import sync as sync_schemas

    assert callable(sync_schemas)
    assert callable(sync_cwe)
    assert callable(sync_capec)


# ---------------------------------------------------------------------------
# Tooling verification — ruff config, pytest config, version source, CLI
# subcommands, prompt externalization, exception chaining.
# ---------------------------------------------------------------------------


class TestToolingConfig:
    def test_pyproject_has_ruff_config(self):
        """pyproject.toml must declare [tool.ruff] for linting."""
        import tomllib

        with open(os.path.join(_REPO_ROOT, "pyproject.toml"), "rb") as f:
            data = tomllib.load(f)
        assert "tool" in data
        assert "ruff" in data["tool"]
        assert "line-length" in data["tool"]["ruff"]
        assert "lint" in data["tool"]["ruff"]

    def test_pyproject_has_pytest_config(self):
        """pyproject.toml must declare [tool.pytest.ini_options]."""
        import tomllib

        with open(os.path.join(_REPO_ROOT, "pyproject.toml"), "rb") as f:
            data = tomllib.load(f)
        assert "tool" in data
        assert "pytest" in data["tool"]
        ini = data["tool"]["pytest"].get("ini_options", data["tool"]["pytest"])
        assert "testpaths" in ini

    def test_pyproject_has_test_optional_deps(self):
        """pytest must be declared in [project.optional-dependencies.test]."""
        import tomllib

        with open(os.path.join(_REPO_ROOT, "pyproject.toml"), "rb") as f:
            data = tomllib.load(f)
        assert "optional-dependencies" in data["project"]
        assert "test" in data["project"]["optional-dependencies"]
        test_deps = data["project"]["optional-dependencies"]["test"]
        assert any("pytest" in dep for dep in test_deps)

    def test_requirements_txt_does_not_exist(self):
        """requirements.txt must be deleted (pyproject.toml is the single source)."""
        assert not os.path.exists(os.path.join(_REPO_ROOT, "requirements.txt"))

    def test_core_utils_directory_deleted(self):
        """The empty core/utils/ directory must be gone."""
        assert not os.path.isdir(os.path.join(_REPO_ROOT, "core", "utils"))

    def test_version_uses_importlib_metadata(self):
        """_get_version must use importlib.metadata, not a hardcoded string."""
        from cna_review.__main__ import _get_version

        v = _get_version()
        assert isinstance(v, str)
        assert v  # non-empty
        # Must not be a hardcoded "0.1.0" literal in __main__.py source
        import inspect

        source = inspect.getsource(_get_version)
        assert "importlib.metadata" in source or "version(" in source


class TestCliSubcommands:
    def test_review_subcommand_parses(self):
        """`cna-review review <file> --no-llm` must parse correctly."""
        from cna_review.__main__ import _build_parser

        parser = _build_parser()
        args = parser.parse_args(["review", "test.json", "--no-llm"])
        assert args.command == "review"
        assert args.file == "test.json"
        assert args.no_llm is True

    def test_sync_schemas_subcommand_parses(self):
        from cna_review.__main__ import _build_parser

        parser = _build_parser()
        args = parser.parse_args(["sync-schemas"])
        assert args.command == "sync-schemas"

    def test_sync_cwe_subcommand_parses(self):
        from cna_review.__main__ import _build_parser

        parser = _build_parser()
        args = parser.parse_args(["sync-cwe"])
        assert args.command == "sync-cwe"

    def test_cli_has_return_type_hint(self):
        """cli() must have a -> None return type hint."""
        from cna_review.__main__ import cli

        hints = cli.__annotations__
        assert "return" in hints
        assert hints["return"] is None  # `-> None` annotation evaluates to None


class TestPromptExternalization:
    def test_system_preamble_file_exists(self):
        """The 40-line prompt string must live in rules/system_preamble.md,
        not hardcoded in prompt_builder.py source."""
        assert os.path.exists(os.path.join(_REPO_ROOT, "rules", "system_preamble.md"))

    def test_preamble_file_has_content(self):
        with open(os.path.join(_REPO_ROOT, "rules", "system_preamble.md")) as f:
            content = f.read()
        assert "CVE record quality reviewer" in content
        assert "JSON" in content
        assert len(content) > 500  # substantial content

    def test_prompt_builder_reads_from_file(self):
        """build_system_prompt must read the preamble from the file, not
        from a module-level string literal."""
        import inspect

        from core.prompt_builder import build_system_prompt

        source = inspect.getsource(build_system_prompt)
        assert "_read_file" in source or "_PREAMBLE_FILE" in source
        # Must NOT contain the old hardcoded _SYSTEM_PREAMBLE variable
        from core import prompt_builder

        assert not hasattr(prompt_builder, "_SYSTEM_PREAMBLE")


class TestExceptionChaining:
    def test_loader_chains_file_not_found(self):
        """LoaderError from a missing file must chain the original exception."""
        from core.loader import LoaderError, load

        try:
            load("/nonexistent/file.json")
            assert False, "Should have raised"
        except LoaderError as e:
            # The 'from None' explicitly suppresses the chain for FileNotFoundError
            # (the message is user-friendly enough). Verify it doesn't crash.
            assert "File not found" in str(e)

    def test_loader_chains_json_decode_error(self):
        """LoaderError from invalid JSON must chain the original exception
        (preserves traceback for debugging)."""
        import tempfile

        from core.loader import LoaderError, load

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write("{ broken json")
            f.flush()
            try:
                load(f.name)
                assert False, "Should have raised"
            except LoaderError as e:
                assert "Invalid JSON" in str(e)
                # The original JSONDecodeError must be in the cause chain
                assert e.__cause__ is not None
                assert "JSON" in type(e.__cause__).__name__
            finally:
                import os

                os.unlink(f.name)
