from core.finding import Finding, SEVERITY_INFO_SCORECARD

_CVSS_VERSION_KEYS = ["cvssV4_0", "cvssV3_1", "cvssV3_0"]


def check(cna_container: dict) -> list[Finding]:
    metrics = cna_container.get("metrics")
    if not metrics or not isinstance(metrics, list):
        return [
            Finding(
                severity=SEVERITY_INFO_SCORECARD,
                category="cvss",
                field="metrics",
                message=(
                    "Missing CVSS metrics — costs 15 pts on cnascorecard.org "
                    "(Severity & Impact Context category)."
                ),
                suggested_fix="Add a CVSS v3.1 or v4.0 vector to metrics[].",
            )
        ]

    has_v3v4_with_vector = False
    for metric in metrics:
        if not isinstance(metric, dict):
            continue
        for key in _CVSS_VERSION_KEYS:
            cvss_data = metric.get(key)
            if isinstance(cvss_data, dict) and cvss_data.get("vectorString"):
                has_v3v4_with_vector = True
                break
        if has_v3v4_with_vector:
            break

    if not has_v3v4_with_vector:
        return [
            Finding(
                severity=SEVERITY_INFO_SCORECARD,
                category="cvss",
                field="metrics",
                message=(
                    "No CVSS v3/v4 vector string found — costs 15 pts on "
                    "cnascorecard.org (Severity & Impact Context category). "
                    "Only CVSS v2 or 'other' metrics are present."
                ),
                suggested_fix="Add a cvssV3_1 or cvssV4_0 block with a vectorString.",
            )
        ]

    return []
