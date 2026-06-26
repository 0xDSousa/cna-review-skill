import json
import logging
import os

logger = logging.getLogger("cna-review.catalogs")

_SCHEMA_DIR = os.path.join(os.path.dirname(__file__), "..", "schemas")
_CWE_CATALOG_FILE = os.path.join(_SCHEMA_DIR, "cwe_catalog.json")
_CAPEC_CATALOG_FILE = os.path.join(_SCHEMA_DIR, "capec_catalog.json")


class CatalogStore:
    """Lazy-loading, instance-scoped CWE and CAPEC catalog store.

    Replaces the previous module-level globals (_cwe_cache, _capec_cache,
    _cwe_missing_warned, _capec_missing_warned) which leaked state across
    tests and were not thread-safe. Each instance owns its own caches and
    one-shot warning flags.
    """

    def __init__(
        self,
        cwe_catalog_file: str = _CWE_CATALOG_FILE,
        capec_catalog_file: str = _CAPEC_CATALOG_FILE,
    ):
        """Initialize the catalog store with optional custom catalog file paths."""
        self._cwe_catalog_file = cwe_catalog_file
        self._capec_catalog_file = capec_catalog_file
        self._cwe_cache: dict | None = None
        self._capec_cache: dict | None = None
        self._cwe_missing_warned = False
        self._capec_missing_warned = False

    def _load_catalog(
        self,
        file_path: str,
        cache_ref_name: str,
        warned_ref_name: str,
        display_name: str,
    ) -> dict:
        """Lazy-load a JSON catalog from disk with caching and one-shot warning."""
        cache = getattr(self, cache_ref_name)
        if cache is not None:
            return cache
        if not os.path.exists(file_path):
            warned = getattr(self, warned_ref_name)
            if not warned:
                logger.warning(
                    "%s catalog not found at %s — %s lookups will be empty. "
                    "Run `cna-review --sync-%s` to fetch it.",
                    display_name,
                    file_path,
                    display_name.lower(),
                    display_name.lower(),
                )
                setattr(self, warned_ref_name, True)
            return {}
        with open(file_path, encoding="utf-8") as f:
            loaded = json.load(f)
        setattr(self, cache_ref_name, loaded)
        return loaded

    def load_cwe_catalog(self) -> dict:
        """Load and cache the CWE catalog, returning an empty dict if missing."""
        return self._load_catalog(
            self._cwe_catalog_file, "_cwe_cache", "_cwe_missing_warned", "CWE"
        )

    def load_capec_catalog(self) -> dict:
        """Load and cache the CAPEC catalog, returning an empty dict if missing."""
        return self._load_catalog(
            self._capec_catalog_file, "_capec_cache", "_capec_missing_warned", "CAPEC"
        )

    def cwe_exists(self, cwe_id: str) -> bool:
        """Return True if the CWE ID exists in the loaded CWE catalog."""
        return cwe_id in self.load_cwe_catalog()

    def cwe_lookup(self, cwe_id: str) -> dict | None:
        """Return the catalog entry for a CWE ID, normalized to a dict.

        The enriched catalog stores entries as dicts with name, description,
        extended_description, type, parents, and children. Older catalogs
        (pre-enrichment sync) stored a bare name string; both shapes are
        handled here so a stale catalog file does not crash callers. Missing
        optional fields default to sensible empties ("" for strings, [] for
        lists, "Weakness" for type).
        """
        entry = self.load_cwe_catalog().get(cwe_id)
        if entry is None:
            return None
        if isinstance(entry, str):
            return {
                "name": entry,
                "description": "",
                "extended_description": "",
                "type": "Weakness",
                "parents": [],
                "children": [],
            }
        if isinstance(entry, dict):
            return {
                "name": entry.get("name", "") or "",
                "description": entry.get("description", "") or "",
                "extended_description": entry.get("extended_description", "") or "",
                "type": entry.get("type", "Weakness") or "Weakness",
                "parents": list(entry.get("parents", []) or []),
                "children": list(entry.get("children", []) or []),
            }
        return {
            "name": str(entry),
            "description": "",
            "extended_description": "",
            "type": "Weakness",
            "parents": [],
            "children": [],
        }

    def cwe_name(self, cwe_id: str) -> str:
        """Return the canonical name for a CWE ID, or '' if not found."""
        entry = self.cwe_lookup(cwe_id)
        return entry["name"] if entry is not None else ""

    def cwe_description(self, cwe_id: str) -> str:
        """Return the concise description for a CWE ID, or '' if not found."""
        entry = self.cwe_lookup(cwe_id)
        return entry["description"] if entry is not None else ""

    def cwe_extended_description(self, cwe_id: str) -> str:
        """Return the extended description for a CWE ID, or '' if not found."""
        entry = self.cwe_lookup(cwe_id)
        return entry["extended_description"] if entry is not None else ""

    def cwe_type(self, cwe_id: str) -> str:
        """Return the entry type ('Weakness' or 'Category'), or '' if not found."""
        entry = self.cwe_lookup(cwe_id)
        return entry["type"] if entry is not None else ""

    def cwe_children(self, cwe_id: str) -> list[str]:
        """Return the sorted list of direct child CWE IDs, or [] if not found."""
        entry = self.cwe_lookup(cwe_id)
        return entry["children"] if entry is not None else []

    def cwe_parents(self, cwe_id: str) -> list[str]:
        """Return the list of direct parent CWE IDs, or [] if not found."""
        entry = self.cwe_lookup(cwe_id)
        return entry["parents"] if entry is not None else []

    def capec_exists(self, capec_id: str) -> bool:
        """Return True if the CAPEC ID exists in the loaded CAPEC catalog."""
        return capec_id in self.load_capec_catalog()

    def capec_lookup(self, capec_id: str) -> dict | None:
        """Return the catalog entry for a CAPEC ID.

        The catalog stores entries as ``{"name": ..., "description": ...}``. Older
        catalogs (pre-description sync) stored a bare name string; both shapes are
        handled here so a stale catalog file does not crash the checker.
        """
        entry = self.load_capec_catalog().get(capec_id)
        if entry is None:
            return None
        if isinstance(entry, str):
            return {"name": entry, "description": ""}
        if isinstance(entry, dict):
            return {
                "name": entry.get("name", "") or "",
                "description": entry.get("description", "") or "",
            }
        return {"name": str(entry), "description": ""}

    def capec_name(self, capec_id: str) -> str:
        """Return the canonical name for a CAPEC ID, or '' if not found."""
        entry = self.capec_lookup(capec_id)
        return entry["name"] if entry is not None else ""

    def capec_description(self, capec_id: str) -> str:
        """Return the description for a CAPEC ID, or '' if not found."""
        entry = self.capec_lookup(capec_id)
        return entry["description"] if entry is not None else ""


# Module-level default instance for backward compatibility with existing
# callers that use the module-level functions. Tests that need a cold cache
# can construct their own CatalogStore() instance.
_default_store: CatalogStore | None = None


def get_store() -> CatalogStore:
    """Return the module-level default CatalogStore instance."""
    global _default_store
    if _default_store is None:
        _default_store = CatalogStore()
    return _default_store


def reset_default_store() -> None:
    """Reset the module-level default CatalogStore.

    For test isolation: clears the cached instance so the next get_store()
    call creates a fresh one with cold caches.
    """
    global _default_store
    _default_store = None


# Backward-compatible module-level functions that delegate to the default
# CatalogStore instance. Each is a thin wrapper; see the corresponding
# CatalogStore method for documentation.
def load_cwe_catalog() -> dict:
    """Load the CWE catalog via the default CatalogStore instance."""
    return get_store().load_cwe_catalog()


def load_capec_catalog() -> dict:
    """Load the CAPEC catalog via the default CatalogStore instance."""
    return get_store().load_capec_catalog()


def cwe_exists(cwe_id: str) -> bool:
    """Check if a CWE ID exists via the default CatalogStore instance."""
    return get_store().cwe_exists(cwe_id)


def cwe_lookup(cwe_id: str) -> dict | None:
    """Look up a CWE ID via the default CatalogStore instance."""
    return get_store().cwe_lookup(cwe_id)


def cwe_name(cwe_id: str) -> str:
    """Return the canonical name for a CWE ID via the default store."""
    return get_store().cwe_name(cwe_id)


def cwe_description(cwe_id: str) -> str:
    """Return the concise description for a CWE ID via the default store."""
    return get_store().cwe_description(cwe_id)


def cwe_extended_description(cwe_id: str) -> str:
    """Return the extended description for a CWE ID via the default store."""
    return get_store().cwe_extended_description(cwe_id)


def cwe_type(cwe_id: str) -> str:
    """Return the entry type for a CWE ID via the default store."""
    return get_store().cwe_type(cwe_id)


def cwe_children(cwe_id: str) -> list[str]:
    """Return the direct child CWE IDs via the default store."""
    return get_store().cwe_children(cwe_id)


def cwe_parents(cwe_id: str) -> list[str]:
    """Return the direct parent CWE IDs via the default store."""
    return get_store().cwe_parents(cwe_id)


def capec_exists(capec_id: str) -> bool:
    """Check if a CAPEC ID exists via the default CatalogStore instance."""
    return get_store().capec_exists(capec_id)


def capec_lookup(capec_id: str) -> dict | None:
    """Look up a CAPEC ID via the default CatalogStore instance."""
    return get_store().capec_lookup(capec_id)


def capec_name(capec_id: str) -> str:
    """Return the canonical name for a CAPEC ID via the default store."""
    return get_store().capec_name(capec_id)


def capec_description(capec_id: str) -> str:
    """Return the description for a CAPEC ID via the default store."""
    return get_store().capec_description(capec_id)
