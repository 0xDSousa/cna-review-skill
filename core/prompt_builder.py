import json
import os

from core.catalog_retrieval import CandidateSets
from core.finding import Finding

_RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "rules")
_RULES_FILE = os.path.join(_RULES_DIR, "cna_rules_excerpt.md")
_PREAMBLE_FILE = os.path.join(_RULES_DIR, "system_preamble.md")

_REMINDER = """\
Your previous response was not valid JSON. Please respond with ONLY the JSON
object, no markdown fences, no commentary. The JSON must have "findings" (array)
and "proposed_edits" (array) keys. Try again."""

#: Maximum length of an injected candidate description, to bound the prompt
#: token budget. Descriptions are truncated at this character count.
_MAX_CANDIDATE_DESC = 200


def _read_file(path: str) -> str:
    """Read a text file, returning empty string if not found."""
    norm_path = os.path.normpath(path)
    if not os.path.exists(norm_path):
        return ""
    with open(norm_path, encoding="utf-8") as f:
        return f.read()


def build_system_prompt() -> str:
    """Build the LLM system prompt by concatenating the preamble and rules files."""
    preamble = _read_file(_PREAMBLE_FILE)
    rules_text = _read_file(_RULES_FILE)
    return preamble + "\n" + rules_text


def build_user_prompt(
    stripped_cna: dict,
    deterministic_findings: list[Finding],
    candidate_sets: CandidateSets | None = None,
) -> str:
    """Build the LLM user prompt.

    Includes the CNA container JSON, a summary of deterministic findings (so
    the LLM does not repeat them), and — when candidate_sets is provided — a
    grounded shortlist of CWE and CAPEC candidates retrieved from the MITRE
    catalogs. The candidate shortlist is the LLM's primary source for CWE/CAPEC
    suggestions; proposing an ID outside the shortlist is allowed but should be
    justified.

    Args:
        stripped_cna: the privacy-stripped CNA container dict.
        deterministic_findings: findings already produced by the deterministic
            checks; the LLM is told not to repeat these.
        candidate_sets: optional CWE/CAPEC candidate shortlists from the
            catalog retriever. When None, no candidate section is emitted
            (preserves the pre-retrieval prompt shape).

    Returns:
        The assembled user prompt string.
    """
    findings_text = _format_findings(deterministic_findings)
    candidate_section = _format_candidate_section(candidate_sets) if candidate_sets else ""

    return (
        "Review the following CNA container (private metadata has been stripped).\n"
        "The deterministic checker has already found these issues:\n"
        f"{findings_text}\n\n"
        "Do NOT repeat these deterministic findings. Focus on semantic quality:\n"
        "1. Does the description follow the CNA Rules prose template?\n"
        "2. What CWE should be assigned (if missing or could be improved)?\n"
        "3. What CAPEC should be added under impacts[] (if applicable)?\n"
        "4. Should a solution be drafted (if solutions[] is missing)?\n"
        "5. Does affected[] match what the description says?\n"
        f"{candidate_section}"
        "CNA container JSON:\n"
        f"{json.dumps(stripped_cna, indent=2)}\n\n"
        "Respond with ONLY the JSON object."
    )


def _format_findings(findings: list[Finding]) -> str:
    """Format deterministic findings as a bulleted summary, or '(none)'."""
    if not findings:
        return "(none)"
    lines = [f"- [{f.severity}] {f.category}: {f.field} — {f.message}" for f in findings]
    return "\n".join(lines)


def _format_candidate_section(cands: CandidateSets) -> str:
    """Build the CWE/CAPEC candidate shortlist block for the user prompt.

    Each candidate is rendered as "ID — name" plus a truncated description.
    BM25 scores are intentionally not shown (to avoid anchoring the LLM on
    the top-1 result). Returns a string ending in a blank line, or an empty
    string when both shortlists are empty.
    """
    cwe_block = _build_cwe_candidate_block(cands)
    capec_block = _build_capec_candidate_block(cands)
    if not cwe_block and not capec_block:
        return ""
    parts = ["Catalog candidates retrieved by BM25 against the title + description:\n"]
    if cwe_block:
        parts.append(cwe_block)
    if capec_block:
        parts.append(capec_block)
    parts.append(
        "Prefer candidates from the lists above; if you propose an ID not listed, "
        "justify why it fits better than every candidate.\n\n"
    )
    return "\n".join(parts)


def _build_cwe_candidate_block(cands: CandidateSets) -> str:
    """Render the CWE candidate list with a source label.

    The source label distinguishes specializations of an already-assigned CWE
    (the generic->specific case) from a whole-catalog description match.
    """
    if not cands.cwe:
        return ""
    if cands.cwe_source == "specializations" and cands.cwe_specialization_of:
        header = f"CWE candidates (specializations of {cands.cwe_specialization_of}):\n"
    else:
        header = "CWE candidates (description match):\n"
    lines = [header]
    for entry in cands.cwe:
        lines.append(f"- {entry.id} — {entry.name}: {_truncate(entry.description)}")
    return "\n".join(lines) + "\n"


def _build_capec_candidate_block(cands: CandidateSets) -> str:
    """Render the CAPEC candidate list (always whole-catalog description match)."""
    if not cands.capec:
        return ""
    lines = ["CAPEC candidates (description match):"]
    for entry in cands.capec:
        lines.append(f"- {entry.id} — {entry.name}: {_truncate(entry.description)}")
    return "\n".join(lines) + "\n"


def _truncate(text: str, limit: int = _MAX_CANDIDATE_DESC) -> str:
    """Truncate text to at most `limit` characters on a sentence boundary.

    Cuts at the first sentence terminator at or before the limit; if none is
    found, falls back to a hard cut with an ellipsis.
    """
    if len(text) <= limit:
        return text
    chunk = text[:limit]
    for sep in (". ", "! ", "? "):
        idx = chunk.rfind(sep)
        if idx != -1:
            return chunk[: idx + 1].strip()
    return chunk.rstrip() + "..."


def get_retry_reminder() -> str:
    """Return the reminder text sent when the LLM's first response is unparseable."""
    return _REMINDER
