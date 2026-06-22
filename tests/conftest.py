import copy
import os

import pytest

FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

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
