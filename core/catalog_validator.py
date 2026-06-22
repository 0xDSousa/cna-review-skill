import re
from typing import Optional

from core.finding import Finding, SEVERITY_INFO_USEFULNESS
from core.llm_client import LLMReviewResult, ProposedEdit
from core.catalogs import cwe_exists, capec_exists, capec_lookup

_CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)
_CAPEC_PATTERN = re.compile(r"CAPEC-\d+", re.IGNORECASE)


def validate(result: LLMReviewResult) -> LLMReviewResult:
    validated_edits: list[ProposedEdit] = []
    extra_findings: list[Finding] = []

    for edit in result.proposed_edits:
        value_str = str(edit.value) if edit.value is not None else ""

        proposed_cwes = _CWE_PATTERN.findall(value_str)
        proposed_capecs = _CAPEC_PATTERN.findall(value_str)

        has_invalid_cwe = any(not cwe_exists(cwe) for cwe in proposed_cwes)
        has_invalid_capec = any(not capec_exists(capec) for capec in proposed_capecs)

        if has_invalid_cwe:
            for cwe in proposed_cwes:
                if not cwe_exists(cwe):
                    extra_findings.append(
                        Finding(
                            severity=SEVERITY_INFO_USEFULNESS,
                            category="cwe",
                            field=edit.path,
                            message=f"LLM proposed CWE '{cwe}' not found in catalog — edit dropped.",
                            suggested_fix=f"Verify {cwe} at https://cwe.mitre.org and apply manually if valid.",
                        )
                    )
            continue

        if has_invalid_capec:
            for capec in proposed_capecs:
                if not capec_exists(capec):
                    extra_findings.append(
                        Finding(
                            severity=SEVERITY_INFO_USEFULNESS,
                            category="capec",
                            field=edit.path,
                            message=f"LLM proposed CAPEC '{capec}' not found in catalog — edit dropped.",
                            suggested_fix=f"Verify {capec} at https://capec.mitre.org and apply manually if valid.",
                        )
                    )
            continue

        # For CAPEC proposals under impacts[], verify the proposed description
        # actually references the canonical CAPEC name. This catches the case
        # where the LLM picks a CAPEC ID whose description does not match the
        # prose it wrote — i.e. the wrong CAPEC for the impact.
        mismatch = _capec_description_mismatch(edit)
        if mismatch is not None:
            capec_id, catalog_name = mismatch
            extra_findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="capec",
                    field=edit.path,
                    message=(
                        f"LLM proposed CAPEC '{capec_id}' ({catalog_name}) but the "
                        "accompanying description does not reference that CAPEC's "
                        "canonical name — likely a mismatched CAPEC. Edit dropped."
                    ),
                    suggested_fix=(
                        f"Verify {capec_id} matches the described impact and "
                        f"that impacts[].descriptions[] mentions '{catalog_name}'."
                    ),
                )
            )
            continue

        validated_edits.append(edit)

    return LLMReviewResult(
        findings=result.findings + extra_findings,
        proposed_edits=validated_edits,
        error=result.error,
        debug_system_prompt=result.debug_system_prompt,
        debug_user_prompt=result.debug_user_prompt,
        debug_raw_responses=result.debug_raw_responses,
    )


def _capec_description_mismatch(edit: ProposedEdit) -> Optional[tuple[str, str]]:
    """If edit adds/replaces an impacts[] entry carrying a capecId, verify the
    bundled descriptions[].value mentions the CAPEC's canonical name.

    Returns (capec_id, catalog_name) when a mismatch is detected, else None.
    Only applies to edits whose value is a dict (an impacts[] item).
    """
    if not isinstance(edit.value, dict):
        return None
    capec_id = edit.value.get("capecId")
    if not isinstance(capec_id, str):
        return None
    match = _CAPEC_PATTERN.match(capec_id)
    if not match:
        return None
    normalized = match.group(0).upper()
    entry = capec_lookup(normalized) or {}
    catalog_name = (entry.get("name") or "").strip()
    if not catalog_name:
        return None
    descriptions = edit.value.get("descriptions")
    if not isinstance(descriptions, list):
        return None
    needle = catalog_name.lower()
    for desc in descriptions:
        if not isinstance(desc, dict):
            continue
        value = desc.get("value")
        if isinstance(value, str) and needle in value.lower():
            return None
    return (normalized, catalog_name)
