import json
import os

import pytest

from core.loader import LoadedRecord, LoaderError, load
from tests.conftest import FIXTURES_DIR


def _fixture(name: str) -> str:
    return os.path.join(FIXTURES_DIR, name)


def test_load_envelope():
    result = load(_fixture("sample_passing_envelope.json"))
    assert isinstance(result, LoadedRecord)
    assert result.shape == "envelope"
    assert "providerMetadata" in result.cna_container
    assert "containers" in result.original_record


def test_load_bare():
    result = load(_fixture("sample_passing_bare.json"))
    assert isinstance(result, LoadedRecord)
    assert result.shape == "bare"
    assert "providerMetadata" in result.cna_container
    assert result.original_record is result.cna_container


def test_load_file_not_found():
    with pytest.raises(LoaderError, match="File not found"):
        load("/nonexistent/path/to/file.json")


def test_load_invalid_json(tmp_path):
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{ this is not valid json")
    with pytest.raises(LoaderError, match="Invalid JSON"):
        load(str(bad_file))


def test_load_envelope_missing_cna(tmp_path):
    record = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2.0",
        "cveMetadata": {"cveId": "CVE-2024-1", "assignerOrgId": "0" * 36, "state": "PUBLISHED"},
        "containers": {"adp": []},
    }
    f = tmp_path / "no_cna.json"
    f.write_text(json.dumps(record))
    with pytest.raises(LoaderError, match="containers.cna.*missing"):
        load(str(f))


def test_load_bare_cna_with_envelope_cna_extracted_correctly():
    env = load(_fixture("sample_passing_envelope.json"))
    bare = load(_fixture("sample_passing_bare.json"))
    assert env.cna_container == bare.cna_container


def test_load_top_level_json_array_rejected(tmp_path):
    f = tmp_path / "array.json"
    f.write_text("[1, 2, 3]")
    with pytest.raises(LoaderError, match="Expected a JSON object"):
        load(str(f))


def test_load_top_level_json_scalar_rejected(tmp_path):
    f = tmp_path / "scalar.json"
    f.write_text('"just a string"')
    with pytest.raises(LoaderError, match="Expected a JSON object"):
        load(str(f))


def test_load_envelope_with_list_cna_rejected(tmp_path):
    record = {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2.0",
        "cveMetadata": {"cveId": "CVE-2024-1", "assignerOrgId": "0" * 36, "state": "PUBLISHED"},
        "containers": {"cna": []},
    }
    f = tmp_path / "list_cna.json"
    f.write_text(json.dumps(record))
    with pytest.raises(LoaderError, match="must be an object"):
        load(str(f))


def test_load_permission_denied(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("cannot test permission denied as root")
    f = tmp_path / "noperm.json"
    f.write_text("{}")
    os.chmod(str(f), 0o000)
    try:
        with pytest.raises(LoaderError, match="Permission denied"):
            load(str(f))
    finally:
        os.chmod(str(f), 0o644)


class TestLoadedRecordValidation:
    def test_shape_literal_enforced(self):
        from pydantic import ValidationError

        from core.loader import LoadedRecord

        with pytest.raises(ValidationError):
            LoadedRecord(cna_container={}, original_record={}, shape="wrong", file_path="x")

    def test_none_container_rejected(self):
        from pydantic import ValidationError

        from core.loader import LoadedRecord

        with pytest.raises(ValidationError):
            LoadedRecord(cna_container=None, original_record={}, shape="bare", file_path="x")

    def test_bare_preserves_dict_identity(self):
        result = load(_fixture("sample_passing_bare.json"))
        assert result.original_record is result.cna_container
