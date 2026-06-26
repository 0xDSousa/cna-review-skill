"""Catalog retrieval for LLM CWE/CAPEC suggestions.

Ranks CWE and CAPEC catalog entries against the vulnerability title and
English description using a pure-Python BM25 index, and returns a grounded
shortlist of candidates that the LLM prompt can present. Two CWE modes are
supported: whole-catalog description match (for missing CWEs) and
specialization retrieval via the CWE parent/child hierarchy (for the
"generic CWE -> suggest more specific" case).

No third-party ML dependencies; the index is built lazily from the loaded
catalogs and cached for the lifetime of the process. Test isolation is
provided by reset_index_cache(), mirroring catalogs.reset_default_store().
"""

import logging
import math
import re
from dataclasses import dataclass, field

from core.catalogs import (
    capec_description,
    capec_name,
    cwe_children,
    cwe_description,
    cwe_exists,
    cwe_name,
    cwe_type,
    get_store,
)

logger = logging.getLogger("cna-review.retrieval")

#: Default shortlist sizes injected into the LLM prompt.
DEFAULT_CWE_K = 10
DEFAULT_CAPEC_K = 8

#: BM25 term-frequency saturation and length-normalization parameters.
_BM25_K1 = 1.5
_BM25_B = 0.75

#: A small English stopword set to keep the index focused on discriminating
#: terms (vendor/weakness/impact vocabulary) rather than function words.
_STOPWORDS = frozenset(
    """
    a an the and or but if then else of in on at to for from by with without
    is are was were be been being this that these those it its their our your
    as not no can could should would may might must will shall do does did done
    has have had having which who whom whose what when where why how via via
    allows allow allows to into over under between within about above below
    """.split()
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")


@dataclass
class CandidateEntry:
    """A single CWE or CAPEC candidate returned to the LLM prompt builder."""

    id: str
    name: str
    description: str


@dataclass
class CandidateSets:
    """The retrieved CWE and CAPEC shortlists for one vulnerability."""

    cwe: list[CandidateEntry] = field(default_factory=list)
    capec: list[CandidateEntry] = field(default_factory=list)
    cwe_source: str = "description-match"
    cwe_specialization_of: str | None = None


def retrieve_candidates(stripped_cna: dict) -> CandidateSets:
    """Build CWE and CAPEC candidate shortlists for a CNA container.

    The query is the vulnerability title plus the English description(s).
    CWE retrieval selects specializations of an already-assigned CWE when
    one is present (and has children), otherwise whole-catalog description
    match. CAPEC retrieval always uses whole-catalog description match.

    Args:
        stripped_cna: the privacy-stripped CNA container dict.

    Returns:
        CandidateSets with up to DEFAULT_CWE_K CWE and DEFAULT_CAPEC_K
        CAPEC entries. Never raises; on any catalog problem returns a
        CandidateSets with empty lists.
    """
    query = _build_query(stripped_cna)
    assigned_cwe = _extract_assigned_cwe(stripped_cna)

    cwe_entries: list[CandidateEntry] = []
    cwe_source = "description-match"
    specialization_of: str | None = None

    if assigned_cwe is not None:
        specs = retrieve_cwe_specializations(assigned_cwe, query, DEFAULT_CWE_K)
        if specs:
            cwe_entries = specs
            cwe_source = "specializations"
            specialization_of = assigned_cwe
    if not cwe_entries:
        cwe_entries = retrieve_cwe_candidates(query, DEFAULT_CWE_K)

    capec_entries = retrieve_capec_candidates(query, DEFAULT_CAPEC_K)
    return CandidateSets(
        cwe=cwe_entries,
        capec=capec_entries,
        cwe_source=cwe_source,
        cwe_specialization_of=specialization_of,
    )


def retrieve_cwe_candidates(query: str, k: int = DEFAULT_CWE_K) -> list[CandidateEntry]:
    """Rank the whole CWE catalog by BM25 against the query.

    Category entries (groupings, not assignable weaknesses) are excluded
    from the candidate list, though they remain in the index for IDF.

    Args:
        query: free-text query (typically title + description).
        k: maximum number of candidates to return.

    Returns:
        Up to k CandidateEntry objects, best match first.
    """
    index = _get_cwe_index()
    ranked = index.rank(_tokenize(query), k=k)
    return [_to_cwe_entry(cwe_id) for cwe_id, _ in ranked if cwe_type(cwe_id) != "Category"]


def retrieve_capec_candidates(query: str, k: int = DEFAULT_CAPEC_K) -> list[CandidateEntry]:
    """Rank the whole CAPEC catalog by BM25 against the query.

    Args:
        query: free-text query (typically title + description).
        k: maximum number of candidates to return.

    Returns:
        Up to k CandidateEntry objects, best match first.
    """
    index = _get_capec_index()
    ranked = index.rank(_tokenize(query), k=k)
    return [_to_capec_entry(capec_id) for capec_id, _ in ranked]


def retrieve_cwe_specializations(
    cwe_id: str, query: str, k: int = DEFAULT_CWE_K
) -> list[CandidateEntry]:
    """Rank the direct children of a CWE by BM25 against the query.

    Used for the "generic CWE -> suggest a more specific CWE" case: the
    children of the currently-assigned CWE are the natural pool of more
    specific alternatives. Categories among the children are excluded.

    Args:
        cwe_id: the currently-assigned CWE ID (e.g. "CWE-862").
        query: free-text query.
        k: maximum number of candidates to return.

    Returns:
        Up to k CandidateEntry objects, best match first. Empty if the
        CWE is unknown or has no children.
    """
    normalized = cwe_id.upper()
    if not cwe_exists(normalized):
        return []
    children = cwe_children(normalized)
    if not children:
        return []
    index = _get_cwe_index()
    ranked = index.rank(_tokenize(query), candidate_ids=children, k=k)
    return [_to_cwe_entry(cwe_id) for cwe_id, _ in ranked if cwe_type(cwe_id) != "Category"]


def candidate_id_sets(cands: CandidateSets) -> dict[str, set[str]]:
    """Extract the CWE and CAPEC ID sets from a CandidateSets.

    Convenience for callers (e.g. the validator) that only need to know
    which IDs were presented to the LLM.
    """
    return {
        "cwe": {e.id for e in cands.cwe},
        "capec": {e.id for e in cands.capec},
    }


def reset_index_cache() -> None:
    """Drop the cached BM25 indexes.

    For test isolation: the next retrieval rebuilds from the current
    catalogs. Call alongside catalogs.reset_default_store() when a test
    swaps the catalog files.
    """
    global _cwe_index, _capec_index
    _cwe_index = None
    _capec_index = None


# ---------------------------------------------------------------------------
# Query assembly and CWE extraction from the CNA container
# ---------------------------------------------------------------------------


def _build_query(stripped_cna: dict) -> str:
    """Assemble the retrieval query: title + English description value(s).

    Falls back to all description values when none are English, then to the
    title alone when descriptions are absent.
    """
    parts: list[str] = []
    title = stripped_cna.get("title")
    if isinstance(title, str) and title.strip():
        parts.append(title.strip())

    descriptions = stripped_cna.get("descriptions", [])
    english_values: list[str] = []
    any_values: list[str] = []
    if isinstance(descriptions, list):
        for desc in descriptions:
            if not isinstance(desc, dict):
                continue
            value = desc.get("value")
            if not isinstance(value, str):
                continue
            any_values.append(value)
            lang = desc.get("lang")
            if isinstance(lang, str) and lang.lower().startswith("en"):
                english_values.append(value)

    chosen = english_values or any_values
    parts.extend(chosen)
    return " ".join(parts).strip()


def _extract_assigned_cwe(stripped_cna: dict) -> str | None:
    """Return the first structured cweId in problemTypes, or None.

    Only the explicit cweId field is consulted (not free-text description
    fields), since specializations are only meaningful against an assigned
    CWE identifier.
    """
    problem_types = stripped_cna.get("problemTypes", [])
    if not isinstance(problem_types, list):
        return None
    for pt in problem_types:
        if not isinstance(pt, dict):
            continue
        descriptions = pt.get("descriptions", [])
        if not isinstance(descriptions, list):
            continue
        for desc in descriptions:
            if not isinstance(desc, dict):
                continue
            cwe_id = desc.get("cweId")
            if isinstance(cwe_id, str) and _CWE_ID_RE.match(cwe_id):
                return cwe_id.upper()
    return None


_CWE_ID_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Tokenization
# ---------------------------------------------------------------------------


def _tokenize(text: str) -> list[str]:
    """Lowercase, split on non-alphanumerics, drop stopwords and 1-char tokens."""
    tokens = _TOKEN_RE.findall(text.lower())
    return [t for t in tokens if len(t) > 1 and t not in _STOPWORDS]


# ---------------------------------------------------------------------------
# BM25 index
# ---------------------------------------------------------------------------


@dataclass
class _BM25Index:
    """An in-memory BM25 index over a set of documents.

    Built once per catalog and cached at module level. Documents are
    (id, text) pairs; the index stores term frequencies, document
    frequencies (for IDF), and document lengths (for length normalization).
    """

    doc_ids: list[str]
    doc_index: dict[str, int]
    term_freqs: list[dict[str, int]]
    doc_lens: list[int]
    avgdl: float
    idf: dict[str, float]

    def score(self, query_tokens: list[str], doc_idx: int) -> float:
        """Score one document against the query tokens (BM25)."""
        tf = self.term_freqs[doc_idx]
        dl = self.doc_lens[doc_idx]
        denom_norm = _BM25_K1 * (1 - _BM25_B + _BM25_B * (dl / self.avgdl if self.avgdl else 0.0))
        s = 0.0
        for term in query_tokens:
            if term not in tf:
                continue
            idf = self.idf.get(term, 0.0)
            f = tf[term]
            s += idf * (f * (_BM25_K1 + 1)) / (f + denom_norm)
        return s

    def rank(
        self,
        query_tokens: list[str],
        candidate_ids: list[str] | None = None,
        k: int = 10,
    ) -> list[tuple[str, float]]:
        """Rank documents by BM25 score, returning up to k (id, score) pairs.

        Args:
            query_tokens: pre-tokenized query.
            candidate_ids: optional restrictor; only these doc ids are
                scored. Unknown ids are silently skipped.
            k: maximum number of results.

        Returns:
            List of (doc_id, score) descending; zero-score docs are excluded.
        """
        if not query_tokens or not self.doc_ids:
            return []
        if candidate_ids is None:
            indices = range(len(self.doc_ids))
        else:
            indices = [self.doc_index[c] for c in candidate_ids if c in self.doc_index]
        scored: list[tuple[str, float]] = []
        for idx in indices:
            s = self.score(query_tokens, idx)
            if s > 0.0:
                scored.append((self.doc_ids[idx], s))
        scored.sort(key=lambda pair: pair[1], reverse=True)
        return scored[:k]


def _build_bm25_index(docs: list[tuple[str, str]]) -> _BM25Index:
    """Construct a BM25 index from (doc_id, text) pairs.

    Args:
        docs: list of (id, text) tuples; ids must be unique.

    Returns:
        A populated _BM25Index ready for scoring.
    """
    doc_ids: list[str] = []
    doc_index: dict[str, int] = {}
    term_freqs: list[dict[str, int]] = []
    doc_lens: list[int] = []
    df: dict[str, int] = {}

    for idx, (doc_id, text) in enumerate(docs):
        doc_ids.append(doc_id)
        doc_index[doc_id] = idx
        tokens = _tokenize(text)
        doc_lens.append(len(tokens))
        tf: dict[str, int] = {}
        for tok in tokens:
            tf[tok] = tf.get(tok, 0) + 1
        term_freqs.append(tf)
        for term in tf:
            df[term] = df.get(term, 0) + 1

    n = len(doc_ids)
    avgdl = (sum(doc_lens) / n) if n else 0.0
    idf = {term: _idf_value(n, d) for term, d in df.items()}
    return _BM25Index(
        doc_ids=doc_ids,
        doc_index=doc_index,
        term_freqs=term_freqs,
        doc_lens=doc_lens,
        avgdl=avgdl,
        idf=idf,
    )


def _idf_value(n_docs: int, doc_freq: int) -> float:
    """Compute BM25 IDF with the +1 smoothing that keeps it non-negative."""
    return math.log((n_docs - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0)


# ---------------------------------------------------------------------------
# Index construction and caching
# ---------------------------------------------------------------------------

_cwe_index: _BM25Index | None = None
_capec_index: _BM25Index | None = None


def _get_cwe_index() -> _BM25Index:
    """Return the cached CWE BM25 index, building it lazily on first use."""
    global _cwe_index
    if _cwe_index is None:
        _cwe_index = _build_cwe_index()
    return _cwe_index


def _get_capec_index() -> _BM25Index:
    """Return the cached CAPEC BM25 index, building it lazily on first use."""
    global _capec_index
    if _capec_index is None:
        _capec_index = _build_capec_index()
    return _capec_index


def _build_cwe_index() -> _BM25Index:
    """Build the CWE BM25 index from name + description + extended_description."""
    catalog = get_store().load_cwe_catalog()
    docs: list[tuple[str, str]] = []
    for cwe_id, entry in catalog.items():
        name, desc, ext = _cwe_entry_texts(cwe_id, entry)
        docs.append((cwe_id, " ".join(t for t in (name, desc, ext) if t)))
    logger.info("Built CWE BM25 index over %d entries", len(docs))
    return _build_bm25_index(docs)


def _build_capec_index() -> _BM25Index:
    """Build the CAPEC BM25 index from name + description."""
    catalog = get_store().load_capec_catalog()
    docs: list[tuple[str, str]] = []
    for capec_id, entry in catalog.items():
        name, desc = _capec_entry_texts(capec_id, entry)
        docs.append((capec_id, " ".join(t for t in (name, desc) if t)))
    logger.info("Built CAPEC BM25 index over %d entries", len(docs))
    return _build_bm25_index(docs)


def _cwe_entry_texts(cwe_id: str, entry) -> tuple[str, str, str]:
    """Extract (name, description, extended_description) from a catalog entry.

    Handles both the enriched dict shape and the legacy bare-string shape.
    """
    if isinstance(entry, str):
        return entry, "", ""
    if isinstance(entry, dict):
        return (
            entry.get("name", "") or "",
            entry.get("description", "") or "",
            entry.get("extended_description", "") or "",
        )
    return str(entry), "", ""


def _capec_entry_texts(capec_id: str, entry) -> tuple[str, str]:
    """Extract (name, description) from a CAPEC catalog entry.

    Handles both the enriched dict shape and the legacy bare-string shape.
    """
    if isinstance(entry, str):
        return entry, ""
    if isinstance(entry, dict):
        return entry.get("name", "") or "", entry.get("description", "") or ""
    return str(entry), ""


# ---------------------------------------------------------------------------
# CandidateEntry assembly
# ---------------------------------------------------------------------------


def _to_cwe_entry(cwe_id: str) -> CandidateEntry:
    """Build a CandidateEntry for a CWE ID from the catalog."""
    return CandidateEntry(
        id=cwe_id,
        name=cwe_name(cwe_id),
        description=cwe_description(cwe_id),
    )


def _to_capec_entry(capec_id: str) -> CandidateEntry:
    """Build a CandidateEntry for a CAPEC ID from the catalog."""
    return CandidateEntry(
        id=capec_id,
        name=capec_name(capec_id),
        description=capec_description(capec_id),
    )
