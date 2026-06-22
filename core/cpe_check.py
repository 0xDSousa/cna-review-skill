from core.finding import Finding, SEVERITY_INFO_SCORECARD


def check(cna_container: dict) -> list[Finding]:
    if _has_cpe(cna_container):
        return []
    return [
        Finding(
            severity=SEVERITY_INFO_SCORECARD,
            category="cpe",
            field="affected.cpes",
            message=(
                "No CPE identifiers found — costs 10 pts on cnascorecard.org "
                "(Software Identification category)."
            ),
            suggested_fix=(
                "Add CPE identifiers to affected[].cpes[] or define a "
                "cpeApplicability block. Note: CPEs may not exist for all packages."
            ),
        )
    ]


def _has_cpe(cna_container: dict) -> bool:
    affected = cna_container.get("affected", [])
    if isinstance(affected, list):
        for product in affected:
            if not isinstance(product, dict):
                continue
            cpes = product.get("cpes")
            if isinstance(cpes, list) and len(cpes) > 0:
                return True

    cpe_applicability = cna_container.get("cpeApplicability")
    if isinstance(cpe_applicability, list):
        for item in cpe_applicability:
            if not isinstance(item, dict):
                continue
            for node in item.get("nodes", []):
                if not isinstance(node, dict):
                    continue
                for match in node.get("cpeMatch", []):
                    if isinstance(match, dict) and match.get("criteria"):
                        return True

    return False
