from core.finding import SEVERITY_INFO_SCORECARD, Finding
from core.scorecard import format_scorecard_message

_CVSS_VERSION_KEYS = ("cvssV4_0", "cvssV3_1", "cvssV3_0")


def check(cna_container: dict) -> list[Finding]:
    """Check for CVSS v3/v4 vector strings in metrics[].

    Emits a scorecard finding if metrics[] is missing entirely, or if
    no CVSS v3.0/v3.1/v4.0 entry with a vectorString is present.
    """
    metrics = cna_container.get("metrics")
    if not metrics or not isinstance(metrics, list):
        return [
            Finding(
                severity=SEVERITY_INFO_SCORECARD,
                category="cvss",
                field="metrics",
                message=format_scorecard_message("has_cvss", "Missing CVSS metrics"),
                suggested_fix="Add a CVSS v3.1 or v4.0 vector to metrics[].",
            )
        ]

    has_v3v4_with_vector = any(
        isinstance(metric, dict)
        and any(
            isinstance(cvss_data := metric.get(key), dict) and cvss_data.get("vectorString")
            for key in _CVSS_VERSION_KEYS
        )
        for metric in metrics
    )

    if not has_v3v4_with_vector:
        return [
            Finding(
                severity=SEVERITY_INFO_SCORECARD,
                category="cvss",
                field="metrics",
                message=format_scorecard_message(
                    "has_cvss",
                    "No CVSS v3/v4 vector string found. "
                    "Only CVSS v2 or 'other' metrics are present.",
                ),
                suggested_fix="Add a cvssV3_1 or cvssV4_0 block with a vectorString.",
            )
        ]

    return []
