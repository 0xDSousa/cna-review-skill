from core.catalogs import capec_exists, capec_lookup
from core.finding import SEVERITY_INFO_USEFULNESS, Finding
from core.patterns import CAPEC_PATTERN as _CAPEC_PATTERN


def check(cna_container: dict) -> list[Finding]:
    """Check CAPEC entries in impacts[] for validity and description quality.

    Verifies that each capecId exists in the CAPEC catalog and that the
    accompanying description mentions the CAPEC's canonical name. Emits
    a finding encouraging CAPEC addition if no impacts[] entries are found.
    """
    impacts = cna_container.get("impacts", [])
    capec_entries = _extract_capec_entries(impacts)

    if not capec_entries:
        return [
            Finding(
                severity=SEVERITY_INFO_USEFULNESS,
                category="capec",
                field="impacts",
                message=(
                    "No CAPEC identifiers found in impacts[]. "
                    "Adding CAPEC attack patterns improves record usefulness "
                    "for defenders and threat modelers."
                ),
                suggested_fix=(
                    "Add an impacts[] entry with a capecId (format CAPEC-NNN) "
                    "and a descriptions[] entry containing the CAPEC's name and "
                    "description from the MITRE CAPEC catalog."
                ),
            )
        ]

    findings: list[Finding] = []
    for capec_id, descriptions, field_path in capec_entries:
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
            continue

        # Verify the impact description actually matches the CAPEC on file.
        # The CVE schema requires impacts[].descriptions[] to carry, at a
        # minimum, the description given by CAPEC. If the prose does not
        # mention the CAPEC's canonical name, the wrong CAPEC may have been
        # picked — flag it so the analyst can correct the mapping.
        catalog_entry = capec_lookup(normalized_id) or {}
        catalog_name = (catalog_entry.get("name") or "").strip()
        if catalog_name and not _description_mentions(descriptions, catalog_name):
            findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="capec",
                    field=field_path,
                    message=(
                        f"CAPEC '{normalized_id}' ({catalog_name}) description "
                        "does not appear in impacts[].descriptions[]. The "
                        "impact prose may not match the chosen attack pattern."
                    ),
                    suggested_fix=(
                        f"Either replace {normalized_id} with the CAPEC that "
                        "matches the described impact, or update "
                        f"impacts[].descriptions[] to reference '{catalog_name}' "
                        "and summarize the CAPEC's description."
                    ),
                )
            )
    return findings


def _description_mentions(descriptions: list[str], name: str) -> bool:
    """Return True if any description string mentions the given name (case-insensitive)."""
    if not descriptions:
        return False
    needle = name.lower()
    return any(needle in str(d).lower() for d in descriptions)


def _extract_capec_entries(impacts) -> list[tuple[str, list[str], str]]:
    """Extract (capec_id, description_values, field_path) tuples from impacts[]."""
    results: list[tuple[str, list[str], str]] = []
    if not isinstance(impacts, list):
        return results

    for idx, impact in enumerate(impacts):
        if not isinstance(impact, dict):
            continue
        capec_id = impact.get("capecId")
        if not capec_id:
            continue
        match = _CAPEC_PATTERN.match(str(capec_id))
        if not match:
            continue
        field_path = f"impacts[{idx}].capecId"

        description_values: list[str] = []
        descriptions = impact.get("descriptions")
        if isinstance(descriptions, list):
            for d_idx, desc in enumerate(descriptions):
                if not isinstance(desc, dict):
                    continue
                value = desc.get("value")
                if isinstance(value, str) and value:
                    description_values.append(value)
        results.append((match.group(0), description_values, field_path))

    return results
