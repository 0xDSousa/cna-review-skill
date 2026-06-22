from core.catalogs import cwe_exists
from core.finding import SEVERITY_INFO_SCORECARD, Finding
from core.patterns import CWE_PATTERN as _CWE_PATTERN
from core.scorecard import format_scorecard_message


def check(cna_container: dict) -> list[Finding]:
    """Check for CWE identifiers in problemTypes[].

    Emits a scorecard finding if no CWE is found. Validates each CWE ID
    against the catalog and flags IDs not present in the CWE catalog
    (possibly hallucinated or deprecated).
    """
    cwe_ids = _extract_cwe_ids(cna_container)

    if not cwe_ids:
        return [
            Finding(
                severity=SEVERITY_INFO_SCORECARD,
                category="cwe",
                field="problemTypes",
                message=format_scorecard_message("has_cwe", "No CWE identifier found"),
                suggested_fix=(
                    "Add a CWE identifier to problemTypes[].descriptions[].cweId "
                    "that best describes the root cause weakness."
                ),
            )
        ]

    findings: list[Finding] = []
    for cwe_id, field_path in cwe_ids:
        normalized_id = cwe_id.upper()
        if not cwe_exists(normalized_id):
            findings.append(
                Finding(
                    severity=SEVERITY_INFO_SCORECARD,
                    category="cwe",
                    field=field_path,
                    message=(
                        f"CWE identifier '{cwe_id}' not found in the CWE catalog "
                        "— may be hallucinated or deprecated."
                    ),
                    suggested_fix=(
                        f"Verify that {normalized_id} is a valid CWE at https://cwe.mitre.org. "
                        "If it doesn't exist, replace it with a valid CWE."
                    ),
                )
            )
    return findings


def _extract_cwe_ids(cna_container: dict) -> list[tuple[str, str]]:
    """Extract CWE IDs from problemTypes[].descriptions[].

    Returns a list of (cwe_id, field_path) tuples. Checks both the
    structured cweId field and the free-text description field.
    """
    results: list[tuple[str, str]] = []
    problem_types = cna_container.get("problemTypes", [])
    if not isinstance(problem_types, list):
        return results

    for pt_idx, pt in enumerate(problem_types):
        if not isinstance(pt, dict):
            continue
        descriptions = pt.get("descriptions", [])
        if not isinstance(descriptions, list):
            continue
        for desc_idx, desc in enumerate(descriptions):
            if not isinstance(desc, dict):
                continue
            field_path = f"problemTypes[{pt_idx}].descriptions[{desc_idx}]"

            cwe_id = desc.get("cweId")
            if cwe_id and _CWE_PATTERN.match(str(cwe_id)):
                results.append((str(cwe_id), f"{field_path}.cweId"))
                continue

            desc_text = desc.get("description", "")
            if desc_text:
                match = _CWE_PATTERN.search(str(desc_text))
                if match:
                    results.append((match.group(0), f"{field_path}.description"))

    return results
