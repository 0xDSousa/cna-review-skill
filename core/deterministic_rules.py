import re
from collections.abc import Callable

from core.finding import (
    KIND_FILL_IN,
    SEVERITY_BLOCKING,
    SEVERITY_INFO_USEFULNESS,
    Finding,
)

# Sub-check registry: each entry is a callable taking the CNA container dict
# and returning a list of Finding objects. check() iterates this list. Add a
# new CNA-Rules sub-check by defining it and appending a reference here.
_SUBCHECKS: list[Callable[[dict], list[Finding]]] = []


def check(cna_container: dict) -> list[Finding]:
    """Run all CNA Rules sub-checks against the CNA container.

    Iterates the _SUBCHECKS registry, calling each sub-check function
    and aggregating findings.
    """
    findings: list[Finding] = []
    for fn in _SUBCHECKS:
        findings.extend(fn(cna_container))
    return findings


def _check_problem_types(cna_container: dict) -> list[Finding]:
    """Verify problemTypes[] exists and contains at least one entry (CNA Rules §5.1)."""
    problem_types = cna_container.get("problemTypes")
    if not problem_types:
        return [
            Finding(
                severity=SEVERITY_BLOCKING,
                category="cna-rules",
                field="problemTypes",
                message=(
                    "Missing 'problemTypes' — required by CNA Rules §5.1. "
                    "At least one problem type (e.g. CWE) must be specified."
                ),
                suggested_fix="Add a problemTypes[] entry with a CWE identifier.",
            )
        ]
    return []


def _check_affected_quality(cna_container: dict) -> list[Finding]:
    """Verify at least one affected version has status 'affected' or defaultStatus is 'affected'."""
    affected = cna_container.get("affected", [])
    has_affected_version = False
    for product in affected:
        if not isinstance(product, dict):
            continue
        if product.get("defaultStatus") == "affected":
            has_affected_version = True
            break
        for version in product.get("versions", []):
            if isinstance(version, dict) and version.get("status") == "affected":
                has_affected_version = True
                break
        if has_affected_version:
            break

    if not has_affected_version:
        return [
            Finding(
                severity=SEVERITY_BLOCKING,
                category="cna-rules",
                field="affected",
                message=(
                    "No version with status 'affected' found and no "
                    "defaultStatus set to 'affected'. The record must clearly "
                    "identify which versions are affected by the vulnerability."
                ),
                suggested_fix=(
                    "Add a version entry with status 'affected' to affected[].versions, "
                    "or set affected[].defaultStatus to 'affected'."
                ),
            )
        ]
    return []


_USEFULNESS_TOP_LEVEL = [
    "title",
    "impacts",
    "configurations",
    "workarounds",
    "solutions",
    "exploits",
    "timeline",
    "tags",
]

_USEFULNESS_AFFECTED = [
    "platforms",
    "repo",
    "programFiles",
    "programRoutines",
    "defaultStatus",
]


def _check_usefulness_fields(cna_container: dict) -> list[Finding]:
    """Check for missing recommended fields (title, impacts, configurations, etc.).

    Also checks affected[] sub-fields (platforms, repo, programFiles) and
    whether multi-language descriptions are present. Findings for missing
    fields are tagged kind=KIND_FILL_IN.
    """
    findings: list[Finding] = []

    for field in _USEFULNESS_TOP_LEVEL:
        value = cna_container.get(field)
        if value is None or value == [] or value == {}:
            findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="usefulness",
                    field=field,
                    message=f"Field '{field}' is not populated.",
                    suggested_fix=f"Consider adding '{field}' if the information is available.",
                    kind=KIND_FILL_IN,
                )
            )

    affected = cna_container.get("affected", [])
    for field in _USEFULNESS_AFFECTED:
        any_product_has_it = any(isinstance(p, dict) and p.get(field) for p in affected)
        if not any_product_has_it:
            findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="usefulness",
                    field=f"affected.{field}",
                    message=f"No affected[] entry has '{field}' populated.",
                    suggested_fix=f"Consider adding '{field}' to affected[] entries if applicable.",
                    kind=KIND_FILL_IN,
                )
            )

    descriptions = cna_container.get("descriptions", [])
    languages = set()
    for desc in descriptions:
        if isinstance(desc, dict) and desc.get("lang"):
            languages.add(desc["lang"])
    if len(languages) == 0:
        findings.append(
            Finding(
                severity=SEVERITY_INFO_USEFULNESS,
                category="usefulness",
                field="descriptions",
                message="No language descriptions found with a 'lang' field.",
                suggested_fix="Ensure each description entry has a 'lang' field set.",
                kind=KIND_FILL_IN,
            )
        )
    elif len(languages) == 1:
        findings.append(
            Finding(
                severity=SEVERITY_INFO_USEFULNESS,
                category="usefulness",
                field="descriptions",
                message="Only one language description found. Multi-language descriptions improve accessibility.",
                suggested_fix="Consider adding translated descriptions for non-English-speaking defenders.",
                kind=KIND_FILL_IN,
            )
        )

    return findings


_HTML_TAG_PATTERN = re.compile(r"<[^>]+>")


def _strip_html(text: str) -> str:
    """Remove HTML tags from text, returning the plain-text content."""
    return _HTML_TAG_PATTERN.sub("", text).strip()


def _check_supporting_media_duplication(cna_container: dict) -> list[Finding]:
    """Flag supportingMedia entries whose content is identical to the plain-text description value."""
    findings: list[Finding] = []
    descriptions = cna_container.get("descriptions", [])
    if not isinstance(descriptions, list):
        return findings

    for i, desc in enumerate(descriptions):
        if not isinstance(desc, dict):
            continue
        plain_value = desc.get("value", "")
        if not plain_value:
            continue

        media_list = desc.get("supportingMedia", [])
        if not isinstance(media_list, list):
            continue

        for j, media in enumerate(media_list):
            if not isinstance(media, dict):
                continue
            media_type = media.get("type", "")
            media_value = media.get("value", "")
            if not media_value:
                continue

            comparable_value = media_value
            if media_type.startswith("text/html"):
                comparable_value = _strip_html(media_value)

            if comparable_value.strip() == plain_value.strip():
                field_path = f"descriptions[{i}].supportingMedia[{j}]"
                findings.append(
                    Finding(
                        severity=SEVERITY_INFO_USEFULNESS,
                        category="duplication",
                        field=field_path,
                        message=(
                            f"supportingMedia entry (type '{media_type}') has content "
                            f"identical to the plain-text description value — this is "
                            f"redundant duplication that adds no information."
                        ),
                        suggested_fix=(
                            "Either remove the redundant supportingMedia entry, or use it "
                            "to provide genuinely different content (e.g. richer formatting, "
                            "diagrams, or additional context not in the plain text)."
                        ),
                    )
                )

    return findings


def _contains_unknown_placeholder(value) -> bool:
    """Recursively check whether any string value equals 'UNKNOWN' (case-insensitive).

    Walks dicts, lists, and scalars. Only exact string equality is flagged so
    legitimate values containing the substring 'unknown' (e.g. a researcher
    named 'Unknown Smith') are not false-positive.
    """
    if isinstance(value, str):
        return value.strip().upper() == "UNKNOWN"
    if isinstance(value, dict):
        return any(_contains_unknown_placeholder(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_unknown_placeholder(item) for item in value)
    return False


def _check_source_unknown(cna_container: dict) -> list[Finding]:
    """Flag the 'source' field if it contains the placeholder 'UNKNOWN'."""
    findings: list[Finding] = []
    source = cna_container.get("source")
    if not source or not isinstance(source, dict):
        return findings

    if _contains_unknown_placeholder(source):
        findings.append(
            Finding(
                severity=SEVERITY_INFO_USEFULNESS,
                category="usefulness",
                field="source",
                message=(
                    "The 'source' field contains 'UNKNOWN' — if the source is truly "
                    "unknown, the field should be omitted rather than populated with a "
                    "placeholder. Including 'UNKNOWN' adds no value for consumers."
                ),
                suggested_fix=(
                    "Remove the 'source' field if the source is unknown, or replace "
                    "'UNKNOWN' with the actual source information (e.g. researcher name, "
                    "organization, or CNA chain)."
                ),
            )
        )

    return findings


def _check_date_public_hint(cna_container: dict) -> list[Finding]:
    """Emit a non-blocking hint if datePublic is present.

    Per domain decision: datePublic is NOT scored for usefulness (it's
    stripped by privacy.strip before LLM review and not in
    _USEFULNESS_TOP_LEVEL). However, if present in the original record,
    it may be superseded by the CVE publication date when the CNA pushes
    the record from the tool. This hint alerts the reviewer to verify.
    """
    date_public = cna_container.get("datePublic")
    if not date_public:
        return []
    return [
        Finding(
            severity=SEVERITY_INFO_USEFULNESS,
            category="usefulness",
            field="datePublic",
            message=(
                f"datePublic is set to '{date_public}'. This value may be "
                f"superseded by the CVE publication date when the record is "
                f"published from the tool."
            ),
            suggested_fix=(
                "Verify the datePublic value matches the intended publication "
                "date, or remove it if the publication date will be set "
                "automatically."
            ),
        )
    ]


# Populate the sub-check registry. Defined at module load after all _check_*
# functions exist. To add a sub-check: define the function and append it here.
_SUBCHECKS.extend(
    [
        _check_problem_types,
        _check_affected_quality,
        _check_usefulness_fields,
        _check_supporting_media_duplication,
        _check_source_unknown,
        _check_date_public_hint,
    ]
)
