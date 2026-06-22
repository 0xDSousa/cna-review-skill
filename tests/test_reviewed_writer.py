import json
import os
import pytest

from core.loader import load
from core.llm_client import ProposedEdit
from core.reviewed_writer import write, apply_edits, _apply_edit


def _write_fixture(tmp_path, record, name="draft.json"):
    path = tmp_path / name
    path.write_text(json.dumps(record))
    return str(path)


_BARE_CNA = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000", "shortName": "test"},
    "descriptions": [{"lang": "en", "value": "A test description."}],
    "affected": [{"vendor": "T", "product": "T", "versions": [{"version": "1.0", "status": "affected"}]}],
    "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}]}],
    "references": [{"url": "https://example.com"}],
}

_ENVELOPE = {
    "dataType": "CVE_RECORD",
    "dataVersion": "5.2.0",
    "cveMetadata": {"cveId": "CVE-2024-1", "assignerOrgId": "00000000-0000-4000-8000-000000000000", "state": "PUBLISHED"},
    "containers": {"cna": _BARE_CNA},
}


def test_no_edits_returns_none(tmp_path):
    path = _write_fixture(tmp_path, _BARE_CNA)
    loaded = load(path)
    out_path, dropped = write(loaded, [])
    assert out_path is None
    assert dropped == []


def test_replace_edit_bare(tmp_path):
    path = _write_fixture(tmp_path, _BARE_CNA)
    loaded = load(path)
    edits = [
        ProposedEdit(op="replace", path="/descriptions/0/value", value="A better description."),
    ]
    out_path, dropped = write(loaded, edits)
    assert out_path is not None
    assert dropped == []
    assert os.path.exists(out_path)

    with open(out_path) as f:
        record = json.load(f)
    assert record["descriptions"][0]["value"] == "A better description."


def test_replace_edit_envelope_preserves_metadata(tmp_path):
    path = _write_fixture(tmp_path, _ENVELOPE)
    loaded = load(path)
    edits = [
        ProposedEdit(op="replace", path="/descriptions/0/value", value="Rewritten description."),
    ]
    out_path, dropped = write(loaded, edits)
    assert out_path is not None
    assert dropped == []

    with open(out_path) as f:
        record = json.load(f)

    assert record["dataType"] == "CVE_RECORD"
    assert record["cveMetadata"]["cveId"] == "CVE-2024-1"
    assert record["containers"]["cna"]["descriptions"][0]["value"] == "Rewritten description."
    assert record["containers"]["cna"]["providerMetadata"]["shortName"] == "test"


def test_add_edit_new_field(tmp_path):
    path = _write_fixture(tmp_path, _BARE_CNA)
    loaded = load(path)
    edits = [
        ProposedEdit(op="add", path="/title", value="A new title"),
    ]
    out_path, dropped = write(loaded, edits)
    assert out_path is not None
    assert dropped == []

    with open(out_path) as f:
        record = json.load(f)
    assert record["title"] == "A new title"


def test_add_edit_append_to_array(tmp_path):
    path = _write_fixture(tmp_path, _BARE_CNA)
    loaded = load(path)
    edits = [
        ProposedEdit(op="add", path="/references/-", value={"url": "https://example.com/patch", "tags": ["patch"]}),
    ]
    out_path, dropped = write(loaded, edits)
    assert out_path is not None
    assert dropped == []

    with open(out_path) as f:
        record = json.load(f)
    assert len(record["references"]) == 2
    assert record["references"][1]["url"] == "https://example.com/patch"


def test_original_not_mutated(tmp_path):
    path = _write_fixture(tmp_path, _BARE_CNA)
    loaded = load(path)
    edits = [
        ProposedEdit(op="replace", path="/descriptions/0/value", value="Changed."),
    ]
    write(loaded, edits)

    with open(path) as f:
        original = json.load(f)
    assert original["descriptions"][0]["value"] == "A test description."


def test_reviewed_file_naming(tmp_path):
    path = _write_fixture(tmp_path, _BARE_CNA, name="my-cve.json")
    loaded = load(path)
    edits = [ProposedEdit(op="add", path="/title", value="Title")]
    out_path, _ = write(loaded, edits)
    assert "my-cve.reviewed.json" in out_path


def test_schema_violating_edit_dropped(tmp_path):
    path = _write_fixture(tmp_path, _BARE_CNA)
    loaded = load(path)
    edits = [
        ProposedEdit(op="replace", path="/descriptions/0/lang", value="not-a-valid-lang"),
    ]
    out_path, dropped = write(loaded, edits)
    assert out_path is None
    assert len(dropped) == 1
    assert "dropped" in dropped[0].message.lower()
    assert "schema violation" in dropped[0].message.lower()


def test_valid_edit_kept_and_invalid_dropped(tmp_path):
    path = _write_fixture(tmp_path, _BARE_CNA)
    loaded = load(path)
    edits = [
        ProposedEdit(op="replace", path="/descriptions/0/value", value="A valid description."),
        ProposedEdit(op="add", path="/title", value="A valid title"),
        ProposedEdit(op="replace", path="/descriptions/0/lang", value="INVALID"),
    ]
    out_path, dropped = write(loaded, edits)
    assert out_path is not None
    assert len(dropped) == 1
    assert "lang" in dropped[0].field or "lang" in dropped[0].message

    with open(out_path) as f:
        record = json.load(f)
    assert record["descriptions"][0]["value"] == "A valid description."
    assert record["title"] == "A valid title"
    assert record["descriptions"][0]["lang"] == "en"


def test_all_edits_invalid_returns_none(tmp_path):
    path = _write_fixture(tmp_path, _BARE_CNA)
    loaded = load(path)
    edits = [
        ProposedEdit(op="replace", path="/descriptions/0/lang", value="BAD1"),
        ProposedEdit(op="replace", path="/affected/0/vendor", value=""),
    ]
    out_path, dropped = write(loaded, edits)
    assert out_path is None
    assert len(dropped) == 2


# ---------------------------------------------------------------------------
# _apply_edit branch coverage
# ---------------------------------------------------------------------------

class TestApplyEditReplaceOnList:
    def test_replace_valid_index(self):
        container = {"items": ["a", "b", "c"]}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/items/1", value="X"))
        assert ok is True
        assert container["items"] == ["a", "X", "c"]

    def test_replace_out_of_range_index(self):
        container = {"items": ["a", "b"]}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/items/5", value="X"))
        assert ok is False
        assert container["items"] == ["a", "b"]

    def test_replace_non_integer_token_on_list(self):
        container = {"items": ["a", "b"]}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/items/abc", value="X"))
        assert ok is False

    def test_replace_negative_index_rejected(self):
        container = {"items": ["a", "b"]}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/items/-1", value="X"))
        assert ok is False


class TestApplyEditReplaceOnDict:
    def test_replace_existing_key(self):
        container = {"title": "old"}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/title", value="new"))
        assert ok is True
        assert container["title"] == "new"

    def test_replace_missing_key(self):
        container = {"title": "old"}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/nonexistent", value="x"))
        assert ok is False


class TestApplyEditAddOnList:
    def test_add_with_dash_appends(self):
        container = {"items": ["a"]}
        ok = _apply_edit(container, ProposedEdit(op="add", path="/items/-", value="b"))
        assert ok is True
        assert container["items"] == ["a", "b"]

    def test_add_at_boundary_index_equals_length(self):
        container = {"items": ["a", "b"]}
        ok = _apply_edit(container, ProposedEdit(op="add", path="/items/2", value="c"))
        assert ok is True
        assert container["items"] == ["a", "b", "c"]

    def test_add_beyond_length_rejected(self):
        container = {"items": ["a"]}
        ok = _apply_edit(container, ProposedEdit(op="add", path="/items/5", value="x"))
        assert ok is False
        assert container["items"] == ["a"]

    def test_add_negative_index_rejected(self):
        container = {"items": ["a", "b"]}
        ok = _apply_edit(container, ProposedEdit(op="add", path="/items/-1", value="x"))
        assert ok is False
        assert container["items"] == ["a", "b"]

    def test_add_non_integer_token_rejected(self):
        container = {"items": ["a"]}
        ok = _apply_edit(container, ProposedEdit(op="add", path="/items/abc", value="x"))
        assert ok is False


class TestApplyEditAddOnDict:
    def test_add_new_key(self):
        container = {}
        ok = _apply_edit(container, ProposedEdit(op="add", path="/title", value="New"))
        assert ok is True
        assert container["title"] == "New"

    def test_add_overwrites_existing_key(self):
        container = {"title": "old"}
        ok = _apply_edit(container, ProposedEdit(op="add", path="/title", value="new"))
        assert ok is True
        assert container["title"] == "new"


class TestApplyEditPathHandling:
    def test_empty_path_rejected(self):
        container = {"a": 1}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="", value="x"))
        assert ok is False

    def test_path_not_starting_with_slash_rejected(self):
        container = {"a": 1}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="a", value="x"))
        assert ok is False

    def test_path_slash_only_rejected(self):
        container = {"a": 1}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/", value="x"))
        assert ok is False

    def test_intermediate_missing_key_rejected(self):
        container = {"a": {"b": 1}}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/a/nonexistent/c", value="x"))
        assert ok is False

    def test_intermediate_list_out_of_range_rejected(self):
        container = {"a": [{"b": 1}]}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/a/5/b", value="x"))
        assert ok is False

    def test_intermediate_non_dict_non_list_rejected(self):
        container = {"a": "string"}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/a/b", value="x"))
        assert ok is False


class TestApplyEditJsonPointerEscapes:
    def test_tilde_zero_escapes_to_tilde(self):
        container = {"key~name": "old"}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/key~0name", value="new"))
        assert ok is True
        assert container["key~name"] == "new"

    def test_tilde_one_escapes_to_slash(self):
        container = {"key/name": "old"}
        ok = _apply_edit(container, ProposedEdit(op="replace", path="/key~1name", value="new"))
        assert ok is True
        assert container["key/name"] == "new"
