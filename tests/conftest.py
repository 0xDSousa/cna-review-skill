import copy
import os
import shutil
from pathlib import Path

import pytest

FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


@pytest.fixture
def copy_fixture(tmp_path: Path):
    """Return a helper that copies a fixture JSON into tmp_path.

    Keeps tests/fixtures/ free of generated .review.json/.reviewed.json sidecars.
    """

    def _copy(name: str) -> str:
        dst = tmp_path / name
        shutil.copy2(os.path.join(FIXTURES_DIR, name), dst)
        return str(dst)

    return _copy


_BASE_CNA = {
    "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
    "descriptions": [{"lang": "en", "value": "A test description."}],
    "affected": [
        {
            "vendor": "T",
            "product": "T",
            "versions": [{"version": "1.0", "status": "affected"}],
        }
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


@pytest.fixture
def base_cna() -> dict:
    """Return a fresh deep copy of a minimal valid CNA container.

    Each test gets its own independent copy so mutations are isolated.
    Tests that need different field values (e.g. empty problemTypes or
    specific CWE ids) can freely modify the returned dict.
    """
    return copy.deepcopy(_BASE_CNA)
