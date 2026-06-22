import json
import os
from typing import Optional

from core.finding import Finding

_RULES_FILE = os.path.join(
    os.path.dirname(__file__), "..", "rules", "cna_rules_excerpt.md"
)

_SYSTEM_PREAMBLE = """\
You are a CVE record quality reviewer for a CVE Numbering Authority (CNA).
Your job is to review a draft CNA container before publication and produce
a structured JSON report with findings and proposed edits.

You MUST respond with ONLY valid JSON — no markdown fences, no commentary,
no prose before or after the JSON object. The JSON must match this schema:

{
  "findings": [
    {
      "severity": "INFO-usefulness" | "INFO-scorecard",
      "category": "prose" | "cwe" | "capec" | "solution" | "consistency",
      "field": "<JSON path to the field, e.g. 'descriptions[0].value'>",
      "message": "<human-readable description of the issue>",
      "suggested_fix": "<specific suggestion or proposed value>"
    }
  ],
  "proposed_edits": [
    {
      "op": "replace" | "add",
      "path": "<JSON Pointer path, e.g. '/descriptions/0/value'>",
      "value": "<the proposed value>"
    }
  ]
}

Rules:
- NEVER use severity "BLOCKING" — blocking issues are found by the deterministic checker.
- Your findings must be INFO-usefulness or INFO-scorecard only.
- For CWE proposals: suggest the most specific valid CWE (format CWE-NNNN) and place it under problemTypes[].descriptions[].cweId.
- For CAPEC proposals: CAPEC belongs under impacts[], NOT taxonomyMappings. Add an impacts[] entry with `capecId` (format CAPEC-NNN) and a `descriptions[]` entry whose `value` references the CAPEC's canonical name and summarizes the CAPEC's description from the MITRE CAPEC catalog. Edits whose description does not mention the canonical CAPEC name will be dropped.
- For description prose: check if it follows the CNA Rules template and propose a rewrite if not.
- For solutions: if solutions[] is missing, draft a generic solution based on affected[] data.
- For affected[] cross-check: verify product/vendor/version in affected[] matches the description.
- Flag redundant supportingMedia: if a descriptions[].supportingMedia[] entry has content identical to the plain-text value, it is useless duplication.
- Flag placeholder "UNKNOWN" in the source field: if source contains "UNKNOWN", it should be removed or replaced with real data.
- Each proposed edit must use a valid JSON Pointer path relative to the CNA container root.
- If you have no findings or edits, return {"findings": [], "proposed_edits": []}.
"""

_REMINDER = """\
Your previous response was not valid JSON. Please respond with ONLY the JSON
object, no markdown fences, no commentary. The JSON must have "findings" (array)
and "proposed_edits" (array) keys. Try again."""


def build_system_prompt() -> str:
    rules_text = ""
    rules_path = os.path.normpath(_RULES_FILE)
    if os.path.exists(rules_path):
        with open(rules_path, "r", encoding="utf-8") as f:
            rules_text = f.read()
    return _SYSTEM_PREAMBLE + "\n" + rules_text


def build_user_prompt(
    stripped_cna: dict, deterministic_findings: list[Finding]
) -> str:
    findings_summary = []
    for f in deterministic_findings:
        findings_summary.append(
            f"- [{f.severity}] {f.category}: {f.field} — {f.message}"
        )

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
    return _REMINDER
