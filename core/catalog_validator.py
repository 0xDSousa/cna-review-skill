from core.catalogs import capec_exists, capec_lookup, cwe_exists
from core.finding import SEVERITY_INFO_USEFULNESS, Finding
from core.models import LLMReviewResult, ProposedEdit
from core.patterns import CAPEC_PATTERN as _CAPEC_PATTERN
from core.patterns import CWE_PATTERN as _CWE_PATTERN


def validate(result: LLMReviewResult) -> LLMReviewResult:
    """Validate LLM-proposed edits against CWE/CAPEC catalogs.

    Drops edits that reference invalid CWE or CAPEC IDs, or where a CAPEC
    proposal's description does not mention the canonical CAPEC name. Emits a
    non-blocking INFO-usefulness finding (without dropping) for any CWE/CAPEC
    ID the LLM proposed that was not among the candidates injected into its
    prompt, so reviewers can spot out-of-shortlist proposals. Returns a new
    LLMReviewResult with the validated edits and any extra findings
    describing why edits were dropped or flagged.
    """
    validated_edits: list[ProposedEdit] = []
    extra_findings: list[Finding] = []
    candidate_ids = result.candidate_ids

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

        # Soft out-of-shortlist check: the edit is valid, but if it proposes a
        # CWE/CAPEC ID that was not among the candidates injected into the LLM
        # prompt, flag it for reviewer attention. The edit is retained (the
        # LLM may legitimately know a better fit than the top-k retrievals).
        extra_findings.extend(_check_out_of_shortlist(edit, candidate_ids))

        validated_edits.append(edit)

    return LLMReviewResult(
        findings=result.findings + extra_findings,
        proposed_edits=validated_edits,
        error=result.error,
        debug_system_prompt=result.debug_system_prompt,
        debug_user_prompt=result.debug_user_prompt,
        debug_raw_responses=result.debug_raw_responses,
        candidate_ids=result.candidate_ids,
    )


def _capec_description_mismatch(edit: ProposedEdit) -> tuple[str, str] | None:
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


def _check_out_of_shortlist(
    edit: ProposedEdit,
    candidate_ids: dict[str, set[str]] | None,
) -> list[Finding]:
    """Emit non-blocking findings for CWE/CAPEC IDs not in the prompt shortlist.

    The edit is retained (the LLM may legitimately know a better fit than the
    top-k retrievals); this only surfaces the proposal for reviewer attention.
    Returns an empty list when no candidate sets were provided (e.g. LLM run
    without retrieval, or catalog unavailable).
    """
    if not candidate_ids:
        return []
    findings: list[Finding] = []
    value_str = str(edit.value) if edit.value is not None else ""
    cwe_shortlist = candidate_ids.get("cwe", set())
    capec_shortlist = candidate_ids.get("capec", set())

    # Dedupe per unique ID: a CAPEC ID may appear both in `capecId` and in
    # the accompanying description text, but should yield at most one finding.
    seen_cwe: set[str] = set()
    seen_capec: set[str] = set()
    for cwe in _CWE_PATTERN.findall(value_str):
        upper = cwe.upper()
        if upper in seen_cwe:
            continue
        seen_cwe.add(upper)
        if cwe_shortlist and upper not in cwe_shortlist:
            findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="cwe",
                    field=edit.path,
                    message=(
                        f"LLM proposed CWE '{upper}' that was not among the "
                        f"{len(cwe_shortlist)} candidates retrieved for this record. "
                        "Verify it is a better fit than the suggested candidates."
                    ),
                    suggested_fix=(
                        f"Confirm {upper} at https://cwe.mitre.org is more specific "
                        "and accurate than the retrieved candidates, or pick from the list."
                    ),
                )
            )
    for capec in _CAPEC_PATTERN.findall(value_str):
        upper = capec.upper()
        if upper in seen_capec:
            continue
        seen_capec.add(upper)
        if capec_shortlist and upper not in capec_shortlist:
            findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="capec",
                    field=edit.path,
                    message=(
                        f"LLM proposed CAPEC '{upper}' that was not among the "
                        f"{len(capec_shortlist)} candidates retrieved for this record. "
                        "Verify it is a better fit than the suggested candidates."
                    ),
                    suggested_fix=(
                        f"Confirm {upper} at https://capec.mitre.org is more "
                        "accurate than the retrieved candidates, or pick from the list."
                    ),
                )
            )
    return findings
