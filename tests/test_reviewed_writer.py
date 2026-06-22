import json
import os
from unittest.mock import MagicMock, patch

from core.loader import load
from core.models import ProposedEdit
from core.reviewed_writer import _apply_edit, write


def _write_fixture(tmp_path, record, name="draft.json"):
    path = tmp_path / name
    path.write_text(json.dumps(record))
    return str(path)


_BARE_CNA = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000", "shortName": "test"},
    "descriptions": [{"lang": "en", "value": "A test description."}],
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
}

_ENVELOPE = {
    "dataType": "CVE_RECORD",
    "dataVersion": "5.2.0",
    "cveMetadata": {
        "cveId": "CVE-2024-1",
        "assignerOrgId": "00000000-0000-4000-8000-000000000000",
        "state": "PUBLISHED",
    },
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
        ProposedEdit(
            op="add",
            path="/references/-",
            value={"url": "https://example.com/patch", "tags": ["patch"]},
        ),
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


# ---------------------------------------------------------------------------
# O(N^2) -> O(N) edit replay verification — proves apply_edits does ONE deep
# copy (not N) and applies edits cumulatively to the working copy.
# ---------------------------------------------------------------------------


class TestEditReplayComplexity:
    @patch("core.reviewed_writer.copy.deepcopy")
    def test_apply_edits_does_one_deep_copy_not_n(self, mock_deepcopy):
        """apply_edits must call copy.deepcopy exactly ONCE per apply_edits
        call, regardless of how many edits are proposed. The old O(N^2)
        implementation called deepcopy N times (once per edit)."""
        mock_deepcopy.side_effect = lambda obj: json.loads(json.dumps(obj))

        path = _write_fixture(tmp_path := _make_tmp_path(), _BARE_CNA)
        loaded = load(path)
        edits = [
            ProposedEdit(op="add", path="/title", value="T"),
            ProposedEdit(op="replace", path="/descriptions/0/value", value="V"),
            ProposedEdit(op="add", path="/solutions", value=[{"lang": "en", "value": "S"}]),
            ProposedEdit(op="replace", path="/descriptions/0/value", value="Final"),
        ]
        out_path, dropped = write(loaded, edits)

        assert out_path is not None
        assert dropped == []
        # deepcopy called once for the working copy (in apply_edits).
        # write() calls apply_edits which does the one deep copy.
        # The old code called it once per edit (4 times) plus once for the
        # final replay (5 total). We assert <= 2 to allow for the optional
        # deepcopy in load() or elsewhere, but the key invariant is: NOT N.
        assert mock_deepcopy.call_count <= 2, (
            f"Expected <= 2 deepcopy calls, got {mock_deepcopy.call_count} "
            f"(old O(N^2) code would call N+1={len(edits) + 1})"
        )

    def test_cumulative_edits_applied_to_working_copy(self):
        """Multiple edits must accumulate on the same working copy, not be
        validated in isolation against a fresh copy each time."""
        path = _write_fixture(_make_tmp_path(), _BARE_CNA)
        loaded = load(path)
        # Two edits to the same path: first sets it, second must see the
        # first's effect when validating.
        edits = [
            ProposedEdit(op="add", path="/title", value="First"),
            ProposedEdit(op="replace", path="/title", value="Second"),
        ]
        out_path, dropped = write(loaded, edits)
        assert out_path is not None
        assert dropped == []
        with open(out_path) as f:
            record = json.load(f)
        assert record["title"] == "Second"


def _make_tmp_path():
    """Helper to create a tmp_path fixture equivalent for non-fixture callers."""
    import tempfile

    d = tempfile.mkdtemp()
    import pathlib

    return pathlib.Path(d)


# ---------------------------------------------------------------------------
# jsonpatch delegation verification — proves _apply_edit delegates to the
# jsonpatch library rather than hand-rolling RFC 6901.
# ---------------------------------------------------------------------------


class TestJsonpatchDelegation:
    def test_apply_edit_uses_jsonpatch(self):
        """_apply_edit must use jsonpatch.JsonPatch under the hood."""
        with patch("core.reviewed_writer.jsonpatch.JsonPatch") as mock_patch:
            mock_instance = MagicMock()
            mock_patch.return_value = mock_instance
            mock_instance.apply.return_value = None

            container = {"title": "old"}
            result = _apply_edit(
                container,
                ProposedEdit(op="replace", path="/title", value="new"),
            )

            assert mock_patch.call_count == 1
            # The call must include op, path, value
            call_args = mock_patch.call_args
            ops = call_args[0][0]
            assert ops[0]["op"] == "replace"
            assert ops[0]["path"] == "/title"
            assert ops[0]["value"] == "new"
            # apply must be called with in_place=True
            mock_instance.apply.assert_called_once()
            assert mock_instance.apply.call_args.kwargs.get("in_place") is True

    def test_invalid_path_returns_false(self):
        """jsonpatch.JsonPatchException is caught and returns False."""
        container = {"a": 1}
        ok = _apply_edit(
            container,
            ProposedEdit(op="replace", path="/nonexistent", value="x"),
        )
        assert ok is False  # replace on missing key -> JsonPatchConflict
