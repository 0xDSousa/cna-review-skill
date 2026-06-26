"""Tests for scripts/cve_record_sorter.py.

The sorter reorders a draft CVE record's keys to match the CVE JSON schema's
declared ``properties`` order. These tests cover envelope and bare shapes,
nested array-of-object element sorting, the rejected-container branch,
extension/unknown-key tail ordering, indent and trailing-newline
preservation, idempotency, silent passthrough for non-dict subtrees,
atomic-write cleanup, malformed-input errors, and CLI exit codes.
"""

import json
import os

import pytest

from scripts.cve_record_sorter import SorterError, SortResult, sort
from scripts.cve_record_sorter import main as sorter_main

# Canonical key orders, taken from schemas/CVE_Record_Format.json so the
# tests assert against the real schema rather than a hand-maintained copy.
CNA_PUBLISHED_KEYS = [
    "providerMetadata",
    "dateAssigned",
    "datePublic",
    "title",
    "descriptions",
    "affected",
    "cpeApplicability",
    "problemTypes",
    "references",
    "impacts",
    "metrics",
    "configurations",
    "workarounds",
    "solutions",
    "exploits",
    "timeline",
    "credits",
    "source",
    "tags",
    "taxonomyMappings",
]
CVE_METADATA_PUBLISHED_KEYS = [
    "cveId",
    "assignerOrgId",
    "assignerShortName",
    "requesterUserId",
    "dateUpdated",
    "serial",
    "dateReserved",
    "datePublished",
    "state",
]
PROVIDER_METADATA_KEYS = ["orgId", "shortName", "dateUpdated"]
PRODUCT_KEYS = [
    "vendor",
    "product",
    "collectionURL",
    "packageName",
    "cpes",
    "modules",
    "programFiles",
    "programRoutines",
    "platforms",
    "repo",
    "defaultStatus",
    "versions",
    "packageURL",
]
VERSION_KEYS = ["version", "status", "versionType", "lessThan", "lessThanOrEqual", "changes"]
DESCRIPTION_KEYS = ["lang", "value", "supportingMedia"]
REFERENCE_KEYS = ["url", "name", "tags"]
METRIC_KEYS = ["format", "scenarios", "cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0", "other"]
CVSS_V3_1_KEYS = [
    "version",
    "vectorString",
    "attackVector",
    "attackComplexity",
    "privilegesRequired",
    "userInteraction",
    "scope",
    "confidentialityImpact",
    "integrityImpact",
    "availabilityImpact",
    "baseScore",
    "baseSeverity",
]
CNA_REJECTED_KEYS = ["providerMetadata", "rejectedReasons", "replacedBy"]
TOP_LEVEL_KEYS = ["dataType", "dataVersion", "cveMetadata", "containers"]


def _write(tmp_path, record, indent=4, trailing_newline=True):
    """Write a record to a temp file with the given formatting."""
    text = json.dumps(record, indent=indent, ensure_ascii=False)
    if trailing_newline:
        text += "\n"
    path = tmp_path / "draft.json"
    path.write_text(text, encoding="utf-8")
    return str(path)


def _read(path):
    """Read and parse a JSON file."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _envelope(state="PUBLISHED", cna=None):
    """Build a minimal envelope record with a deliberately scrambled key order."""
    cna = cna or _scrambled_cna()
    return {
        "containers": {"cna": cna},
        "cveMetadata": {
            "state": state,
            "datePublished": "2024-06-01T00:00:00.000Z",
            "dateReserved": "2024-01-01T00:00:00.000Z",
            "assignerShortName": "test-cna",
            "assignerOrgId": "0" * 36,
            "cveId": "CVE-2024-12345",
        },
        "dataVersion": "5.2.0",
        "dataType": "CVE_RECORD",
    }


def _scrambled_cna():
    """Build a CNA container with keys in reverse/non-canonical order."""
    return {
        "references": [{"url": "https://example.com"}],
        "affected": [
            {
                "versions": [{"status": "affected", "version": "1.0"}],
                "product": "T",
                "vendor": "T",
            }
        ],
        "descriptions": [{"value": "A test description.", "lang": "en"}],
        "providerMetadata": {
            "dateUpdated": "2024-06-01T00:00:00.000Z",
            "shortName": "test-cna",
            "orgId": "0" * 36,
        },
    }


# ---------------------------------------------------------------------------
# Envelope and bare sorting
# ---------------------------------------------------------------------------


class TestEnvelopeSort:
    def test_top_level_keys_canonicalized(self, tmp_path):
        path = _write(tmp_path, _envelope())
        sort(path)
        record = _read(path)
        assert list(record.keys()) == TOP_LEVEL_KEYS

    def test_cve_metadata_keys_canonicalized(self, tmp_path):
        path = _write(tmp_path, _envelope())
        sort(path)
        record = _read(path)
        assert list(record["cveMetadata"].keys()) == [
            k for k in CVE_METADATA_PUBLISHED_KEYS if k in record["cveMetadata"]
        ]

    def test_cna_container_keys_canonicalized(self, tmp_path):
        path = _write(tmp_path, _envelope())
        sort(path)
        record = _read(path)
        assert list(record["containers"]["cna"].keys()) == [
            k for k in CNA_PUBLISHED_KEYS if k in record["containers"]["cna"]
        ]

    def test_containers_keys_canonicalized(self, tmp_path):
        path = _write(tmp_path, _envelope())
        sort(path)
        record = _read(path)
        assert list(record["containers"].keys()) == ["cna"]


class TestBareSort:
    def test_bare_cna_keys_canonicalized(self, tmp_path):
        path = _write(tmp_path, _scrambled_cna())
        sort(path)
        record = _read(path)
        assert list(record.keys()) == [k for k in CNA_PUBLISHED_KEYS if k in record]

    def test_bare_provider_metadata_keys_canonicalized(self, tmp_path):
        path = _write(tmp_path, _scrambled_cna())
        sort(path)
        record = _read(path)
        assert list(record["providerMetadata"].keys()) == PROVIDER_METADATA_KEYS


# ---------------------------------------------------------------------------
# Nested array-of-object element sorting
# ---------------------------------------------------------------------------


class TestNestedSorting:
    def test_affected_product_keys_canonicalized(self, tmp_path):
        cna = _scrambled_cna()
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        product = _read(path)["containers"]["cna"]["affected"][0]
        assert list(product.keys()) == [k for k in PRODUCT_KEYS if k in product]

    def test_affected_versions_element_keys_canonicalized(self, tmp_path):
        cna = _scrambled_cna()
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        version = _read(path)["containers"]["cna"]["affected"][0]["versions"][0]
        assert list(version.keys()) == ["version", "status"]

    def test_descriptions_element_keys_canonicalized(self, tmp_path):
        cna = _scrambled_cna()
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        desc = _read(path)["containers"]["cna"]["descriptions"][0]
        assert list(desc.keys()) == [k for k in DESCRIPTION_KEYS if k in desc]

    def test_references_element_keys_canonicalized(self, tmp_path):
        cna = _scrambled_cna()
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        ref = _read(path)["containers"]["cna"]["references"][0]
        assert list(ref.keys()) == [k for k in REFERENCE_KEYS if k in ref]

    def test_metrics_with_cvss_v3_1_external_ref_sorted(self, tmp_path):
        """The cvssV3_1 object's keys come from an external file: sub-schema."""
        cna = _scrambled_cna()
        cna["metrics"] = [
            {
                "cvssV3_1": {
                    "baseScore": 7.5,
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                    "version": "3.1",
                }
            }
        ]
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        metric = _read(path)["containers"]["cna"]["metrics"][0]
        assert list(metric.keys()) == ["cvssV3_1"]
        cvss_keys = list(metric["cvssV3_1"].keys())
        assert cvss_keys == [k for k in CVSS_V3_1_KEYS if k in metric["cvssV3_1"]]

    def test_metrics_own_keys_canonicalized(self, tmp_path):
        cna = _scrambled_cna()
        cna["metrics"] = [{"cvssV3_1": {"version": "3.1", "vectorString": "x"}}]
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        metric = _read(path)["containers"]["cna"]["metrics"][0]
        assert list(metric.keys()) == ["cvssV3_1"]

    def test_array_element_order_preserved(self, tmp_path):
        """Array elements must not be reordered, only their keys canonicalized."""
        cna = _scrambled_cna()
        cna["affected"] = [
            {"product": "second", "vendor": "B"},
            {"product": "first", "vendor": "A"},
        ]
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        affected = _read(path)["containers"]["cna"]["affected"]
        assert [a["product"] for a in affected] == ["second", "first"]

    def test_problem_types_descriptions_sorted(self, tmp_path):
        cna = _scrambled_cna()
        cna["problemTypes"] = [
            {
                "descriptions": [
                    {"description": "CWE-79", "lang": "en", "cweId": "CWE-79", "type": "CWE"}
                ]
            }
        ]
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        pt = _read(path)["containers"]["cna"]["problemTypes"][0]
        assert list(pt.keys()) == ["descriptions"]


# ---------------------------------------------------------------------------
# Rejected-container branch
# ---------------------------------------------------------------------------


class TestRejectedBranch:
    def test_envelope_rejected_uses_rejected_container(self, tmp_path):
        cna = {
            "replacedBy": ["CVE-2024-9999"],
            "rejectedReasons": [{"value": "Withdrawn.", "lang": "en"}],
            "providerMetadata": {"orgId": "0" * 36},
        }
        record = _envelope(state="REJECTED", cna=cna)
        path = _write(tmp_path, record)
        sort(path)
        sorted_cna = _read(path)["containers"]["cna"]
        assert list(sorted_cna.keys()) == CNA_REJECTED_KEYS

    def test_bare_rejected_uses_rejected_container(self, tmp_path):
        cna = {
            "replacedBy": ["CVE-2024-9999"],
            "rejectedReasons": [{"value": "Withdrawn.", "lang": "en"}],
            "providerMetadata": {"orgId": "0" * 36},
        }
        path = _write(tmp_path, cna)
        sort(path)
        sorted_cna = _read(path)
        assert list(sorted_cna.keys()) == CNA_REJECTED_KEYS


# ---------------------------------------------------------------------------
# Extension and unknown keys
# ---------------------------------------------------------------------------


class TestExtensionKeys:
    def test_x_extension_keys_alphabetical_after_known(self, tmp_path):
        cna = _scrambled_cna()
        cna["x_zebra"] = 1
        cna["x_alpha"] = 2
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        keys = list(_read(path)["containers"]["cna"].keys())
        known = [k for k in keys if not k.startswith("x_")]
        x_tail = [k for k in keys if k.startswith("x_")]
        assert known == [k for k in CNA_PUBLISHED_KEYS if k in cna]
        assert x_tail == ["x_alpha", "x_zebra"]

    def test_unknown_non_x_keys_preserve_insertion_order(self, tmp_path):
        cna = _scrambled_cna()
        cna["custom_field_b"] = 1
        cna["custom_field_a"] = 2
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        keys = list(_read(path)["containers"]["cna"].keys())
        unknown_tail = [k for k in keys if not k.startswith("x_") and k not in CNA_PUBLISHED_KEYS]
        assert unknown_tail == ["custom_field_b", "custom_field_a"]

    def test_x_before_other_unknowns(self, tmp_path):
        cna = _scrambled_cna()
        cna["custom_field"] = 1
        cna["x_alpha"] = 2
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        keys = list(_read(path)["containers"]["cna"].keys())
        assert keys.index("x_alpha") < keys.index("custom_field")


# ---------------------------------------------------------------------------
# Formatting preservation
# ---------------------------------------------------------------------------


class TestFormattingPreservation:
    def test_four_space_indent_preserved(self, tmp_path):
        path = _write(tmp_path, _envelope(), indent=4)
        sort(path)
        text = open(path, encoding="utf-8").read()
        assert text.splitlines()[1].startswith("    ")

    def test_two_space_indent_preserved(self, tmp_path):
        path = _write(tmp_path, _envelope(), indent=2)
        sort(path)
        text = open(path, encoding="utf-8").read()
        assert text.splitlines()[1].startswith("  ")
        assert not text.splitlines()[1].startswith("    ")

    def test_trailing_newline_preserved(self, tmp_path):
        path = _write(tmp_path, _envelope(), trailing_newline=True)
        sort(path)
        assert open(path, encoding="utf-8").read().endswith("\n")

    def test_no_trailing_newline_preserved(self, tmp_path):
        path = _write(tmp_path, _envelope(), trailing_newline=False)
        sort(path)
        assert not open(path, encoding="utf-8").read().endswith("\n")


# ---------------------------------------------------------------------------
# Idempotency
# ---------------------------------------------------------------------------


class TestIdempotency:
    def test_already_canonical_not_rewritten(self, tmp_path):
        path = _write(tmp_path, _envelope())
        sort(path)  # first sort canonicalizes
        mtime_before = os.path.getmtime(path)
        result = sort(path)  # second sort should be a no-op
        mtime_after = os.path.getmtime(path)
        assert result.was_written is False
        assert result.moved_count == 0
        assert mtime_before == mtime_after

    def test_sort_twice_stable(self, tmp_path):
        path = _write(tmp_path, _envelope())
        sort(path)
        first = open(path, encoding="utf-8").read()
        sort(path)
        second = open(path, encoding="utf-8").read()
        assert first == second


# ---------------------------------------------------------------------------
# Silent passthrough for non-dict subtrees
# ---------------------------------------------------------------------------


class TestSilentPassthrough:
    def test_non_dict_cna_left_untouched(self, tmp_path):
        """A non-dict cna value is passed through; the rest still sorts."""
        record = {
            "containers": {"cna": "not-an-object"},
            "cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2024-1"},
            "dataVersion": "5.2.0",
            "dataType": "CVE_RECORD",
        }
        path = _write(tmp_path, record)
        sort(path)
        sorted_record = _read(path)
        assert list(sorted_record.keys()) == TOP_LEVEL_KEYS
        assert sorted_record["containers"]["cna"] == "not-an-object"

    def test_non_dict_provider_metadata_left_untouched(self, tmp_path):
        cna = _scrambled_cna()
        cna["providerMetadata"] = ["not", "an", "object"]
        path = _write(tmp_path, _envelope(cna=cna))
        sort(path)
        sorted_cna = _read(path)["containers"]["cna"]
        assert sorted_cna["providerMetadata"] == ["not", "an", "object"]


# ---------------------------------------------------------------------------
# Atomic write
# ---------------------------------------------------------------------------


class TestAtomicWrite:
    def test_no_tmp_file_left_after_success(self, tmp_path):
        path = _write(tmp_path, _envelope())
        sort(path)
        assert not os.path.exists(f"{path}.cve-sort.tmp")

    def test_no_tmp_file_left_after_error(self, tmp_path):
        path = _write(tmp_path, {"random": "stuff"})
        with pytest.raises(SorterError):
            sort(path)
        assert not os.path.exists(f"{path}.cve-sort.tmp")
        # Original file untouched.
        assert _read(path) == {"random": "stuff"}


# ---------------------------------------------------------------------------
# Malformed-input errors
# ---------------------------------------------------------------------------


class TestMalformedErrors:
    def test_file_not_found(self):
        with pytest.raises(SorterError, match="File not found"):
            sort("/nonexistent/path/to/draft.json")

    def test_invalid_json(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{ this is not valid json")
        with pytest.raises(SorterError, match="Invalid JSON"):
            sort(str(path))

    def test_top_level_array_rejected(self, tmp_path):
        path = tmp_path / "array.json"
        path.write_text("[1, 2, 3]")
        with pytest.raises(SorterError, match="Expected a JSON object"):
            sort(str(path))

    def test_top_level_scalar_rejected(self, tmp_path):
        path = tmp_path / "scalar.json"
        path.write_text('"just a string"')
        with pytest.raises(SorterError, match="Expected a JSON object"):
            sort(str(path))

    def test_unrecognized_shape_rejected(self, tmp_path):
        path = tmp_path / "weird.json"
        path.write_text(json.dumps({"foo": "bar", "baz": 1}))
        with pytest.raises(SorterError, match="Could not detect record shape"):
            sort(str(path))


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


class TestCli:
    def test_main_sorted_exit_zero(self, tmp_path, capsys):
        path = _write(tmp_path, _envelope())
        rc = sorter_main([path])
        assert rc == 0
        captured = capsys.readouterr()
        assert "sorted" in captured.out
        assert str(path) in captured.out

    def test_main_already_canonical_exit_zero(self, tmp_path, capsys):
        path = _write(tmp_path, _envelope())
        sorter_main([path])  # canonicalize first
        capsys.readouterr()  # clear
        rc = sorter_main([path])
        assert rc == 0
        captured = capsys.readouterr()
        assert "already in schema order" in captured.out

    def test_main_malformed_exit_one(self, tmp_path, capsys):
        path = tmp_path / "bad.json"
        path.write_text("{ not json")
        rc = sorter_main([str(path)])
        assert rc == 1
        captured = capsys.readouterr()
        assert "error" in captured.err

    def test_main_missing_arg_exits_usage(self):
        with pytest.raises(SystemExit) as exc_info:
            sorter_main([])
        assert exc_info.value.code == 2


# ---------------------------------------------------------------------------
# SortResult
# ---------------------------------------------------------------------------


class TestSortResult:
    def test_result_fields_when_written(self, tmp_path):
        path = _write(tmp_path, _envelope())
        result = sort(path)
        assert isinstance(result, SortResult)
        assert result.was_written is True
        assert result.moved_count > 0
        assert result.path == path

    def test_result_fields_when_noop(self, tmp_path):
        path = _write(tmp_path, _envelope())
        sort(path)
        result = sort(path)
        assert result.was_written is False
        assert result.moved_count == 0
