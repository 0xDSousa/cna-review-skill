from core.finding import Finding, SEVERITY_INFO_SCORECARD, SEVERITY_INFO_USEFULNESS

_ADVISORY_TAGS = {"vendor-advisory", "third-party-advisory", "issue-tracking"}


def check(cna_container: dict) -> list[Finding]:
    findings: list[Finding] = []

    references = cna_container.get("references", [])
    if not isinstance(references, list):
        references = []

    findings.extend(_check_patch_reference(references))
    findings.extend(_check_advisory_source(references))

    return findings


def _check_patch_reference(references: list) -> list[Finding]:
    has_patch_ref = False
    for ref in references:
        if not isinstance(ref, dict):
            continue
        tags = ref.get("tags", [])
        if not isinstance(tags, list):
            continue
        for tag in tags:
            if isinstance(tag, str) and "patch" in tag.lower():
                has_patch_ref = True
                break
        if has_patch_ref:
            break

    if not has_patch_ref:
        return [
            Finding(
                severity=SEVERITY_INFO_SCORECARD,
                category="references",
                field="references",
                message=(
                    "No reference tagged 'patch' found — costs 10 pts on "
                    "cnascorecard.org (Patch Info category)."
                ),
                suggested_fix=(
                    "Add a reference to the patch/fix URL and tag it with 'patch', "
                    "or tag an existing fix reference with 'patch'."
                ),
            )
        ]
    return []


def _check_advisory_source(references: list) -> list[Finding]:
    has_advisory = False
    for ref in references:
        if not isinstance(ref, dict):
            continue
        tags = ref.get("tags", [])
        if not isinstance(tags, list):
            continue
        string_tags = {t for t in tags if isinstance(t, str)}
        if _ADVISORY_TAGS.intersection(string_tags):
            has_advisory = True
            break

    if not has_advisory:
        return [
            Finding(
                severity=SEVERITY_INFO_USEFULNESS,
                category="references",
                field="references",
                message=(
                    "No reference tagged as an advisory source "
                    "(vendor-advisory, third-party-advisory, or issue-tracking) found. "
                    "Defenders expect at least one authoritative source."
                ),
                suggested_fix=(
                    "Add a vendor advisory, third-party advisory, or issue-tracking "
                    "reference and tag it appropriately."
                ),
            )
        ]
    return []
