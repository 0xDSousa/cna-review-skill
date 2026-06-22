import json
import logging
import os
from typing import Optional

logger = logging.getLogger("cna-review.catalogs")

_SCHEMA_DIR = os.path.join(os.path.dirname(__file__), "..", "schemas")
_CWE_CATALOG_FILE = os.path.join(_SCHEMA_DIR, "cwe_catalog.json")
_CAPEC_CATALOG_FILE = os.path.join(_SCHEMA_DIR, "capec_catalog.json")

_cwe_cache: Optional[dict] = None
_capec_cache: Optional[dict] = None
_cwe_missing_warned = False
_capec_missing_warned = False


def load_cwe_catalog() -> dict:
    global _cwe_cache, _cwe_missing_warned
    if _cwe_cache is not None:
        return _cwe_cache
    if not os.path.exists(_CWE_CATALOG_FILE):
        if not _cwe_missing_warned:
            logger.warning(
                "CWE catalog not found at %s — CWE lookups will be empty. "
                "Run `cna-review --sync-cwe` to fetch it.",
                _CWE_CATALOG_FILE,
            )
            _cwe_missing_warned = True
        return {}
    with open(_CWE_CATALOG_FILE, "r", encoding="utf-8") as f:
        _cwe_cache = json.load(f)
    return _cwe_cache


def load_capec_catalog() -> dict:
    global _capec_cache, _capec_missing_warned
    if _capec_cache is not None:
        return _capec_cache
    if not os.path.exists(_CAPEC_CATALOG_FILE):
        if not _capec_missing_warned:
            logger.warning(
                "CAPEC catalog not found at %s — CAPEC lookups will be empty. "
                "Run `cna-review --sync-capec` to fetch it.",
                _CAPEC_CATALOG_FILE,
            )
            _capec_missing_warned = True
        return {}
    with open(_CAPEC_CATALOG_FILE, "r", encoding="utf-8") as f:
        _capec_cache = json.load(f)
    return _capec_cache


def cwe_exists(cwe_id: str) -> bool:
    return cwe_id in load_cwe_catalog()


def capec_exists(capec_id: str) -> bool:
    return capec_id in load_capec_catalog()
