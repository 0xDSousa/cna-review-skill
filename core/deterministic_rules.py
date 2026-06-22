import re

from core.finding import (
    Finding,
    SEVERITY_BLOCKING,
    SEVERITY_INFO_USEFULNESS,
)


def check(cna_container: dict) -> list[Finding]:
    findings = []

    findings.extend(_check_problem_types(cna_container))
    findings.extend(_check_affected_quality(cna_container))
    findings.extend(_check_usefulness_fields(cna_container))
    findings.extend(_check_supporting_media_duplication(cna_container))
    findings.extend(_check_source_unknown(cna_container))

    return findings


def _check_problem_types(cna_container: dict) -> list[Finding]:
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
    "datePublic",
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
                )
            )

    affected = cna_container.get("affected", [])
    for field in _USEFULNESS_AFFECTED:
        any_product_has_it = any(
            isinstance(p, dict) and p.get(field)
            for p in affected
        )
        if not any_product_has_it:
            findings.append(
                Finding(
                    severity=SEVERITY_INFO_USEFULNESS,
                    category="usefulness",
                    field=f"affected.{field}",
                    message=f"No affected[] entry has '{field}' populated.",
                    suggested_fix=f"Consider adding '{field}' to affected[] entries if applicable.",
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
            )
        )

    return findings


_HTML_TAG_PATTERN = re.compile(r"<[^>]+>")


def _strip_html(text: str) -> str:
    return _HTML_TAG_PATTERN.sub("", text).strip()


def _check_supporting_media_duplication(cna_container: dict) -> list[Finding]:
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


def _check_source_unknown(cna_container: dict) -> list[Finding]:
    findings: list[Finding] = []
    source = cna_container.get("source")
    if not source or not isinstance(source, dict):
        return findings

    source_str = str(source).upper()
    if "UNKNOWN" in source_str:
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
