from core.finding import SEVERITY_INFO_SCORECARD, Finding
from core.scorecard import format_scorecard_message


def check(cna_container: dict) -> list[Finding]:
    """Check for CPE identifiers in affected[].cpes or cpeApplicability.

    Emits a scorecard finding if no CPE identifiers are found anywhere
    in the record.
    """
    if _has_cpe(cna_container):
        return []
    return [
        Finding(
            severity=SEVERITY_INFO_SCORECARD,
            category="cpe",
            field="affected.cpes",
            message=format_scorecard_message("has_cpe", "No CPE identifiers found"),
            suggested_fix=(
                "Add CPE identifiers to affected[].cpes[] or define a "
                "cpeApplicability block. Note: CPEs may not exist for all packages."
            ),
        )
    ]


def _has_cpe(cna_container: dict) -> bool:
    """Return True if the record contains any CPE identifiers.

    Checks affected[].cpes[] lists and cpeApplicability[].nodes[].cpeMatch[]
    entries for a non-empty 'criteria' field.
    """
    affected = cna_container.get("affected", [])
    if isinstance(affected, list) and any(
        isinstance(p, dict) and isinstance(cpes := p.get("cpes"), list) and len(cpes) > 0
        for p in affected
    ):
        return True

    cpe_applicability = cna_container.get("cpeApplicability")
    if isinstance(cpe_applicability, list) and any(
        isinstance(item, dict)
        and any(
            isinstance(node, dict)
            and any(
                isinstance(match, dict) and match.get("criteria")
                for match in node.get("cpeMatch", [])
            )
            for node in item.get("nodes", [])
        )
        for item in cpe_applicability
    ):
        return True

    return False
