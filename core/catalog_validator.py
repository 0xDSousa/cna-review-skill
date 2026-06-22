import re
from typing import Optional

from core.finding import Finding, SEVERITY_INFO_USEFULNESS
from core.llm_client import LLMReviewResult, ProposedEdit
from core.catalogs import cwe_exists, capec_exists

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

        validated_edits.append(edit)

    return LLMReviewResult(
        findings=result.findings + extra_findings,
        proposed_edits=validated_edits,
        error=result.error,
        debug_system_prompt=result.debug_system_prompt,
        debug_user_prompt=result.debug_user_prompt,
        debug_raw_responses=result.debug_raw_responses,
    )
