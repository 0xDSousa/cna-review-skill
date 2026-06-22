"""Scorecard weight constants for cnascorecard.org impact scoring.

Previously the point values ("10 pts", "15 pts") and category names were
scattered as English prose in Finding messages across cpe_check, cvss_check,
cwe_check, and references_check. If cnascorecard.org changed its scoring,
every message had to be grepped and edited by hand.

This module is the single source of truth. Each entry maps a scorecard
check key to (points, category_name). Findings reference the key; the
renderer formats the message.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class ScorecardWeight:
    """Weight of a scorecard check on cnascorecard.org.

    points: the point value deducted when this check fails.
    category: the cnascorecard.org category name (e.g. "Software Identification").
    """

    points: int
    category: str


SCORECARD_WEIGHTS: dict[str, ScorecardWeight] = {
    "has_cpe": ScorecardWeight(points=10, category="Software Identification"),
    "has_cvss": ScorecardWeight(points=15, category="Severity & Impact Context"),
    "has_cwe": ScorecardWeight(points=15, category="Root Cause Analysis"),
    "has_patch_ref": ScorecardWeight(points=10, category="Patch Info"),
}


def format_scorecard_message(check_key: str, description: str) -> str:
    """Format a scorecard finding message.

    description is the human-readable part (e.g. "No CWE identifier found").
    The points and category are appended from SCORECARD_WEIGHTS so the
    message is always consistent with the weight table.
    """
    weight = SCORECARD_WEIGHTS[check_key]
    return (
        f"{description} — costs {weight.points} pts on cnascorecard.org "
        f"({weight.category} category)."
    )
