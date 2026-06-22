from core.finding import SEVERITY_INFO_SCORECARD, SEVERITY_INFO_USEFULNESS, Finding
from core.scorecard import format_scorecard_message

_ADVISORY_TAGS = {"vendor-advisory", "third-party-advisory", "issue-tracking"}


def check(cna_container: dict) -> list[Finding]:
    """Check references[] for patch tags and advisory source tags.

    Emits a scorecard finding if no reference is tagged 'patch', and a
    usefulness finding if no reference is tagged as an advisory source.
    """
    findings: list[Finding] = []

    references = cna_container.get("references", [])
    if not isinstance(references, list):
        references = []

    findings.extend(_check_patch_reference(references))
    findings.extend(_check_advisory_source(references))

    return findings


def _has_ref_with_tag_predicate(references: list, predicate) -> bool:
    """Return True if any reference has a tag matching predicate.

    Centralizes the loop-over-refs-and-check-tags pattern previously
    duplicated between _check_patch_reference and _check_advisory_source.
    Replaces the loop-and-flag antipattern with a single any() generator.
    """
    return any(
        isinstance(ref, dict)
        and isinstance(tags := ref.get("tags", []), list)
        and any(isinstance(t, str) and predicate(t) for t in tags)
        for ref in references
    )


def _check_patch_reference(references: list) -> list[Finding]:
    """Emit a scorecard finding if no reference has a 'patch' tag."""
    if _has_ref_with_tag_predicate(references, lambda t: "patch" in t.lower()):
        return []
    return [
        Finding(
            severity=SEVERITY_INFO_SCORECARD,
            category="references",
            field="references",
            message=format_scorecard_message("has_patch_ref", "No reference tagged 'patch' found"),
            suggested_fix=(
                "Add a reference to the patch/fix URL and tag it with 'patch', "
                "or tag an existing fix reference with 'patch'."
            ),
        )
    ]


def _check_advisory_source(references: list) -> list[Finding]:
    """Emit a usefulness finding if no reference has an advisory tag."""
    if _has_ref_with_tag_predicate(references, lambda t: t.lower() in _ADVISORY_TAGS):
        return []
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
