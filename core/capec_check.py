import re

from core.finding import Finding, SEVERITY_INFO_USEFULNESS
from core.catalogs import capec_exists

_CAPEC_PATTERN = re.compile(r"CAPEC-\d+", re.IGNORECASE)


def check(cna_container: dict) -> list[Finding]:
    capec_entries = _extract_capec_entries(cna_container)

    if not capec_entries:
        return [
            Finding(
                severity=SEVERITY_INFO_USEFULNESS,
                category="capec",
                field="taxonomyMappings",
                message=(
                    "No CAPEC identifiers found in taxonomyMappings. "
                    "Adding CAPEC attack patterns improves record usefulness "
                    "for defenders and threat modelers."
                ),
                suggested_fix=(
                    "Add a taxonomyMappings[] entry with taxonomyName='CAPEC' "
                    "and a taxonomyRelations[] entry for the relevant attack pattern."
                ),
            )
        ]

    findings: list[Finding] = []
    for capec_id, field_path in capec_entries:
        normalized_id = capec_id.upper()
        if not capec_exists(normalized_id):
            findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="capec",
                    field=field_path,
                    message=(
                        f"CAPEC identifier '{capec_id}' not found in the CAPEC catalog "
                        "— may be hallucinated or deprecated."
                    ),
                    suggested_fix=(
                        f"Verify that {normalized_id} is a valid CAPEC at "
                        "https://capec.mitre.org. If it doesn't exist, replace it."
                    ),
                )
            )
    return findings


def _extract_capec_entries(cna_container: dict) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    taxonomy_mappings = cna_container.get("taxonomyMappings", [])
    if not isinstance(taxonomy_mappings, list):
        return results

    for tm_idx, tm in enumerate(taxonomy_mappings):
        if not isinstance(tm, dict):
            continue
        if tm.get("taxonomyName") != "CAPEC":
            continue
        relations = tm.get("taxonomyRelations", [])
        if not isinstance(relations, list):
            continue
        for rel_idx, rel in enumerate(relations):
            if not isinstance(rel, dict):
                continue
            taxonomy_id = rel.get("taxonomyId", "")
            field_path = (
                f"taxonomyMappings[{tm_idx}].taxonomyRelations[{rel_idx}].taxonomyId"
            )
            match = _CAPEC_PATTERN.match(str(taxonomy_id))
            if match:
                results.append((match.group(0), field_path))

    return results
