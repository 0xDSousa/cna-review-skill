"""Tests for core.catalog_retrieval — BM25 candidate retrieval.

These run against the real catalogs under schemas/. Tests that depend on
the catalog contents use well-known entries (CWE-89 SQL Injection,
CWE-79 XSS, CAPEC-664 SSRF) and assert ranking quality, not exact order,
so minor catalog drift does not flake them.
"""

import pytest

from core.catalog_retrieval import (
    CandidateEntry,
    CandidateSets,
    candidate_id_sets,
    reset_index_cache,
    retrieve_candidates,
    retrieve_capec_candidates,
    retrieve_cwe_candidates,
    retrieve_cwe_specializations,
)


@pytest.fixture(autouse=True)
def _fresh_index():
    """Ensure each test builds its index against the current default store."""
    reset_index_cache()
    yield
    reset_index_cache()


def test_cwe_sql_injection_ranks_cwe_89_highly():
    """A SQL-injection query must surface CWE-89 near the top."""
    ranked = retrieve_cwe_candidates(
        "SQL injection allows executing arbitrary SQL queries on the database", k=20
    )
    ids = [e.id for e in ranked]
    assert "CWE-89" in ids
    assert ids.index("CWE-89") <= 3


def test_cwe_xss_ranks_cwe_79_highly():
    """An XSS query must surface CWE-79 near the top."""
    ranked = retrieve_cwe_candidates(
        "Cross-site scripting allows injecting malicious scripts into web pages", k=10
    )
    ids = [e.id for e in ranked]
    assert "CWE-79" in ids
    assert ids.index("CWE-79") <= 2


def test_cwe_candidates_exclude_categories():
    """No returned candidate may be a Category (groupings, not assignable)."""
    from core.catalogs import cwe_type

    ranked = retrieve_cwe_candidates("buffer overflow memory corruption", k=10)
    assert ranked, "expected non-empty result against the real catalog"
    for entry in ranked:
        assert cwe_type(entry.id) == "Weakness", f"{entry.id} is a Category, not a Weakness"


def test_cwe_candidates_respect_k_limit():
    ranked = retrieve_cwe_candidates("buffer overflow", k=5)
    assert len(ranked) <= 5


def test_cwe_candidates_with_empty_query_returns_nothing():
    ranked = retrieve_cwe_candidates("", k=10)
    assert ranked == []


def test_capec_ssrf_ranks_capec_664_highly():
    ranked = retrieve_capec_candidates(
        "Server-Side Request Forgery lets attacker reach internal network via crafted URL",
        k=20,
    )
    ids = [e.id for e in ranked]
    assert "CAPEC-664" in ids
    assert ids.index("CAPEC-664") <= 2


def test_capec_candidates_respect_k_limit():
    ranked = retrieve_capec_candidates("denial of service flood", k=4)
    assert len(ranked) <= 4


def test_cwe_specializations_return_children_of_assigned_cwe():
    """Specializations of CWE-862 must be drawn from its catalog children."""
    from core.catalogs import cwe_children

    specs = retrieve_cwe_specializations(
        "CWE-862", "privilege escalation bypass authorization", k=10
    )
    children = set(cwe_children("CWE-862"))
    assert specs, "CWE-862 has children in the real catalog; expected specializations"
    for entry in specs:
        assert entry.id in children


def test_cwe_specializations_unknown_cwe_returns_empty():
    assert retrieve_cwe_specializations("CWE-999999", "anything", k=10) == []


def test_cwe_specializations_childless_cwe_returns_empty():
    """A CWE with no children yields an empty specialization list."""
    from core.catalogs import cwe_children, get_store

    catalog = get_store().load_cwe_catalog()
    leaf = next(
        (
            cid
            for cid, e in catalog.items()
            if isinstance(e, dict) and e.get("type") == "Weakness" and not e.get("children")
        ),
        None,
    )
    if leaf is None:
        pytest.skip("no leaf weakness found in catalog")
    assert not cwe_children(leaf)
    assert retrieve_cwe_specializations(leaf, "anything", k=10) == []


def test_retrieve_candidates_with_assigned_cwe_uses_specializations():
    """When problemTypes has a cweId with children, cwe_source is specializations."""
    cna = {
        "title": "Privilege escalation via policy bypass",
        "descriptions": [{"lang": "en", "value": "Operator bypasses authorization to gain root."}],
        "problemTypes": [{"descriptions": [{"cweId": "CWE-862"}]}],
    }
    cands = retrieve_candidates(cna)
    assert cands.cwe_source == "specializations"
    assert cands.cwe_specialization_of == "CWE-862"
    assert len(cands.cwe) > 0
    assert len(cands.capec) > 0


def test_retrieve_candidates_without_cwe_uses_description_match():
    """When no cweId is assigned, cwe_source falls back to description-match."""
    cna = {
        "title": "SQL injection in login form",
        "descriptions": [{"lang": "en", "value": "Attacker injects SQL to read the database."}],
        "problemTypes": [{"descriptions": [{"description": "no cwe yet"}]}],
    }
    cands = retrieve_candidates(cna)
    assert cands.cwe_source == "description-match"
    assert cands.cwe_specialization_of is None
    assert len(cands.cwe) > 0


def test_retrieve_candidates_falls_back_when_assigned_cwe_has_no_children():
    """An assigned CWE with no children falls back to whole-catalog match."""
    from core.catalogs import get_store

    catalog = get_store().load_cwe_catalog()
    leaf = next(
        (
            cid
            for cid, e in catalog.items()
            if isinstance(e, dict) and e.get("type") == "Weakness" and not e.get("children")
        ),
        None,
    )
    if leaf is None:
        pytest.skip("no leaf weakness found in catalog")
    cna = {
        "title": "SQL injection",
        "descriptions": [{"lang": "en", "value": "Attacker injects SQL queries."}],
        "problemTypes": [{"descriptions": [{"cweId": leaf}]}],
    }
    cands = retrieve_candidates(cna)
    # The leaf has no children -> fallback to description-match, not specializations.
    assert cands.cwe_source == "description-match"
    assert cands.cwe_specialization_of is None


def test_retrieve_candidates_uses_english_description_and_title():
    """Non-English descriptions are ignored when an English one exists."""
    cna = {
        "title": "SQL injection",
        "descriptions": [
            {"lang": "fr", "value": "injection SQL francaise ignored"},
            {"lang": "en", "value": "Attacker injects SQL to read the database."},
        ],
    }
    cands = retrieve_candidates(cna)
    # English description drives ranking; CWE-89 should appear.
    assert any(e.id == "CWE-89" for e in cands.cwe)


def test_retrieve_candidates_falls_back_to_non_english_when_no_english():
    """When no English description exists, any available description is used."""
    cna = {
        "title": "SQL injection",
        "descriptions": [
            {"lang": "fr", "value": "injection SQL execution requete base de donnees"}
        ],
    }
    cands = retrieve_candidates(cna)
    assert any(e.id == "CWE-89" for e in cands.cwe)


def test_retrieve_candidates_title_only_when_no_descriptions():
    cna = {"title": "SQL injection vulnerability"}
    cands = retrieve_candidates(cna)
    assert any(e.id == "CWE-89" for e in cands.cwe)


def test_candidate_id_sets_extracts_ids():
    cands = CandidateSets(
        cwe=[CandidateEntry(id="CWE-89", name="x", description="y")],
        capec=[CandidateEntry(id="CAPEC-66", name="x", description="y")],
    )
    ids = candidate_id_sets(cands)
    assert ids == {"cwe": {"CWE-89"}, "capec": {"CAPEC-66"}}


def test_candidate_entries_carry_name_and_description():
    ranked = retrieve_cwe_candidates("SQL injection", k=3)
    for entry in ranked:
        assert entry.id.startswith("CWE-")
        assert entry.name
        # Description may be empty for a handful of catalog entries, but the
        # field must be a string.
        assert isinstance(entry.description, str)
