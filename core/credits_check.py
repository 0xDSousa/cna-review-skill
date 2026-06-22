from core.finding import SEVERITY_INFO_USEFULNESS, Finding

_REQUIRED_ROLES = {
    "finder": "whoever found/discovered the vulnerability",
    "remediation developer": "whoever developed the fix/remediation",
}


def check(cna_container: dict) -> list[Finding]:
    """Check credits[] for required roles (finder, remediation developer).

    Emits a finding if no credits block exists, or if specific required
    roles are missing from the credits[] entries.
    """
    credits = cna_container.get("credits")
    if not credits or not isinstance(credits, list):
        return [
            Finding(
                severity=SEVERITY_INFO_USEFULNESS,
                category="credits",
                field="credits",
                message="No credits block found.",
                suggested_fix=(
                    "Add a credits[] entry acknowledging at minimum the finder "
                    "and the remediation developer."
                ),
            )
        ]

    present_roles: set[str] = set()
    for credit in credits:
        if isinstance(credit, dict) and credit.get("type"):
            present_roles.add(credit["type"])

    findings: list[Finding] = []
    for role, description in _REQUIRED_ROLES.items():
        if role not in present_roles:
            findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="credits",
                    field="credits",
                    message=(
                        f"No credit entry with type '{role}' ({description}). "
                        "CNA policy requires crediting both the finder and the "
                        "remediation developer when known."
                    ),
                    suggested_fix=(
                        f"Add a credits[] entry with type='{role}' for {description}, if known."
                    ),
                )
            )

    return findings
