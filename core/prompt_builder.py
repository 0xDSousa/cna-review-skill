import json
import os

from core.finding import Finding

_RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "rules")
_RULES_FILE = os.path.join(_RULES_DIR, "cna_rules_excerpt.md")
_PREAMBLE_FILE = os.path.join(_RULES_DIR, "system_preamble.md")

_REMINDER = """\
Your previous response was not valid JSON. Please respond with ONLY the JSON
object, no markdown fences, no commentary. The JSON must have "findings" (array)
and "proposed_edits" (array) keys. Try again."""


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


def build_user_prompt(stripped_cna: dict, deterministic_findings: list[Finding]) -> str:
    """Build the LLM user prompt with the stripped CNA container and deterministic findings.

    Includes the CNA container JSON and a summary of deterministic findings
    so the LLM doesn't repeat them. Focuses the LLM on semantic quality.
    """
    findings_summary = []
    for f in deterministic_findings:
        findings_summary.append(f"- [{f.severity}] {f.category}: {f.field} — {f.message}")

    findings_text = "\n".join(findings_summary) if findings_summary else "(none)"

    return (
        "Review the following CNA container (private metadata has been stripped).\n"
        "The deterministic checker has already found these issues:\n"
        f"{findings_text}\n\n"
        "Do NOT repeat these deterministic findings. Focus on semantic quality:\n"
        "1. Does the description follow the CNA Rules prose template?\n"
        "2. What CWE should be assigned (if missing or could be improved)?\n"
        "3. What CAPEC should be added under impacts[] (if applicable)?\n"
        "4. Should a solution be drafted (if solutions[] is missing)?\n"
        "5. Does affected[] match what the description says?\n\n"
        "CNA container JSON:\n"
        f"{json.dumps(stripped_cna, indent=2)}\n\n"
        "Respond with ONLY the JSON object."
    )


def get_retry_reminder() -> str:
    """Return the reminder text sent when the LLM's first response is unparseable."""
    return _REMINDER
