"""Tests for core.catalogs — verifies the instance-scoped CatalogStore class
replaces the old module-level globals, and the one-shot missing-file warning.
"""

import json
from unittest.mock import patch

from core import catalogs
from core.catalogs import CatalogStore, get_store, reset_default_store


class TestCatalogStoreInstance:
    """CatalogStore owns its own caches. Multiple instances don't share state."""

    def test_fresh_instance_has_cold_cache(self, tmp_path):
        store = CatalogStore(
            cwe_catalog_file=str(tmp_path / "cwe.json"),
            capec_catalog_file=str(tmp_path / "capec.json"),
        )
        assert store._cwe_cache is None
        assert store._capec_cache is None
        assert store._cwe_missing_warned is False
        assert store._capec_missing_warned is False

    def test_two_instances_have_independent_caches(self, tmp_path):
        cwe_file = tmp_path / "cwe.json"
        cwe_file.write_text(json.dumps({"CWE-79": True}))

        store1 = CatalogStore(cwe_catalog_file=str(cwe_file))
        store2 = CatalogStore(cwe_catalog_file=str(cwe_file))

        # store1 loads and caches
        assert store1.load_cwe_catalog() == {"CWE-79": True}
        assert store1._cwe_cache is not None

        # store2 has not loaded yet — cold cache
        assert store2._cwe_cache is None
        assert store2.load_cwe_catalog() == {"CWE-79": True}

    def test_caches_after_first_load(self, tmp_path):
        catalog_file = tmp_path / "cwe_catalog.json"
        catalog_file.write_text(json.dumps({"CWE-79": True}))

        store = CatalogStore(cwe_catalog_file=str(catalog_file))
        result1 = store.load_cwe_catalog()
        assert result1 == {"CWE-79": True}

        # Delete the file — the cached result must still be returned
        catalog_file.unlink()
        result2 = store.load_cwe_catalog()
        assert result2 == {"CWE-79": True}

    def test_missing_file_returns_empty_and_warns_once(self, tmp_path, caplog):
        store = CatalogStore(
            cwe_catalog_file=str(tmp_path / "nonexistent.json"),
            capec_catalog_file=str(tmp_path / "nonexistent_capec.json"),
        )

        import logging

        with caplog.at_level(logging.WARNING):
            result1 = store.load_cwe_catalog()
            result2 = store.load_cwe_catalog()

        assert result1 == {}
        assert result2 == {}
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert len(warnings) == 1
        assert "CWE catalog not found" in warnings[0].message

    def test_no_global_state_leaks_between_default_instances(self, monkeypatch):
        """reset_default_store() clears the module-level default so the next
        get_store() call creates a fresh instance with cold caches."""
        reset_default_store()
        store1 = get_store()
        assert get_store() is store1  # same instance returned

        reset_default_store()
        store2 = get_store()
        assert store2 is not store1  # fresh instance after reset

        reset_default_store()  # cleanup


class TestCatalogStoreCweLookup:
    """cwe_lookup normalizes the enriched dict shape and the legacy bare-string shape."""

    def test_dict_entry_rich_shape(self, tmp_path):
        store = CatalogStore(cwe_catalog_file=str(tmp_path / "c.json"))
        store._cwe_cache = {
            "CWE-862": {
                "name": "Missing Authorization",
                "description": "No authz check.",
                "extended_description": "Longer text.",
                "type": "Weakness",
                "parents": ["CWE-284"],
                "children": ["CWE-863"],
            }
        }
        result = store.cwe_lookup("CWE-862")
        assert result == {
            "name": "Missing Authorization",
            "description": "No authz check.",
            "extended_description": "Longer text.",
            "type": "Weakness",
            "parents": ["CWE-284"],
            "children": ["CWE-863"],
        }

    def test_string_entry_legacy(self, tmp_path):
        store = CatalogStore(cwe_catalog_file=str(tmp_path / "c.json"))
        store._cwe_cache = {"CWE-79": "XSS"}
        result = store.cwe_lookup("CWE-79")
        assert result == {
            "name": "XSS",
            "description": "",
            "extended_description": "",
            "type": "Weakness",
            "parents": [],
            "children": [],
        }

    def test_missing_entry_returns_none(self, tmp_path):
        store = CatalogStore(cwe_catalog_file=str(tmp_path / "c.json"))
        store._cwe_cache = {}
        assert store.cwe_lookup("CWE-999") is None

    def test_cwe_accessors(self, tmp_path):
        store = CatalogStore(cwe_catalog_file=str(tmp_path / "c.json"))
        store._cwe_cache = {
            "CWE-862": {
                "name": "Missing Authorization",
                "description": "desc",
                "extended_description": "ext",
                "type": "Weakness",
                "parents": ["CWE-284"],
                "children": ["CWE-863"],
            }
        }
        assert store.cwe_name("CWE-862") == "Missing Authorization"
        assert store.cwe_description("CWE-862") == "desc"
        assert store.cwe_extended_description("CWE-862") == "ext"
        assert store.cwe_type("CWE-862") == "Weakness"
        assert store.cwe_parents("CWE-862") == ["CWE-284"]
        assert store.cwe_children("CWE-862") == ["CWE-863"]

    def test_cwe_accessors_missing_return_empty(self):
        store = CatalogStore(cwe_catalog_file="/dev/null")
        store._cwe_cache = {}
        assert store.cwe_name("CWE-999") == ""
        assert store.cwe_description("CWE-999") == ""
        assert store.cwe_extended_description("CWE-999") == ""
        assert store.cwe_type("CWE-999") == ""
        assert store.cwe_parents("CWE-999") == []
        assert store.cwe_children("CWE-999") == []

    def test_cwe_partial_dict_defaults_missing_fields(self, tmp_path):
        """A dict entry missing optional fields gets safe defaults, not KeyError."""
        store = CatalogStore(cwe_catalog_file=str(tmp_path / "c.json"))
        store._cwe_cache = {"CWE-79": {"name": "XSS"}}  # only name
        result = store.cwe_lookup("CWE-79")
        assert result["name"] == "XSS"
        assert result["description"] == ""
        assert result["type"] == "Weakness"
        assert result["children"] == []


class TestCatalogStoreCapecLookup:
    def test_dict_entry(self, tmp_path):
        store = CatalogStore(capec_catalog_file=str(tmp_path / "c.json"))
        store._capec_cache = {"CAPEC-100": {"name": "X", "description": "D"}}
        result = store.capec_lookup("CAPEC-100")
        assert result == {"name": "X", "description": "D"}

    def test_string_entry_legacy(self, tmp_path):
        store = CatalogStore(capec_catalog_file=str(tmp_path / "c.json"))
        store._capec_cache = {"CAPEC-100": "Legacy Name"}
        result = store.capec_lookup("CAPEC-100")
        assert result == {"name": "Legacy Name", "description": ""}

    def test_missing_entry_returns_none(self, tmp_path):
        store = CatalogStore(capec_catalog_file=str(tmp_path / "c.json"))
        store._capec_cache = {}
        assert store.capec_lookup("CAPEC-999") is None

    def test_capec_name_and_description(self, tmp_path):
        store = CatalogStore(capec_catalog_file=str(tmp_path / "c.json"))
        store._capec_cache = {"CAPEC-100": {"name": "X", "description": "D"}}
        assert store.capec_name("CAPEC-100") == "X"
        assert store.capec_description("CAPEC-100") == "D"

    def test_capec_name_missing_returns_empty_string(self):
        """capec_name on a missing ID must return '', not crash with TypeError.

        Previously capec_lookup returned None for missing IDs, then
        capec_name did None['name'] -> TypeError. Now it returns ''.
        """
        store = CatalogStore(capec_catalog_file="/dev/null")
        store._capec_cache = {}
        assert store.capec_name("CAPEC-999") == ""
        assert store.capec_description("CAPEC-999") == ""

    def test_capec_name_missing_with_empty_cache(self):
        """Even with an empty (not None) cache, missing ID returns ''."""
        store = CatalogStore(capec_catalog_file="/dev/null")
        store._capec_cache = None
        store._capec_missing_warned = True  # suppress warning
        # capec_lookup will return {} -> .get() returns None -> capec_name returns ''
        # But load_capec_catalog with /dev/null returns {} (file exists, empty JSON)
        # Actually /dev/null is not valid JSON. Use a real empty dict cache.
        store._capec_cache = {}
        assert store.capec_name("CAPEC-999") == ""
        assert store.capec_description("CAPEC-999") == ""


class TestBackwardCompatModuleFunctions:
    """The module-level functions (cwe_exists, capec_lookup, etc.) delegate
    to the default CatalogStore instance for backward compatibility."""

    def test_module_functions_delegate_to_default_store(self):
        reset_default_store()
        store = get_store()
        with patch.object(store, "cwe_exists", return_value=True) as mock:
            assert catalogs.cwe_exists("CWE-79") is True
            mock.assert_called_once_with("CWE-79")
        reset_default_store()

    def test_module_capec_lookup_delegates(self):
        reset_default_store()
        store = get_store()
        store._capec_cache = {"CAPEC-100": {"name": "X", "description": "D"}}
        assert catalogs.capec_lookup("CAPEC-100") == {"name": "X", "description": "D"}
        reset_default_store()
