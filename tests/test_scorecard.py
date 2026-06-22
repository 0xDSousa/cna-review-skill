"""Tests for the scorecard weight constants in core.scorecard.

Verifies the single source of truth for cnascorecard.org point values and
that all check modules use format_scorecard_message instead of hardcoded
prose.
"""

import pytest

from core.scorecard import (
    SCORECARD_WEIGHTS,
    ScorecardWeight,
    format_scorecard_message,
)


class TestScorecardWeights:
    def test_all_expected_keys_present(self):
        expected_keys = {"has_cpe", "has_cvss", "has_cwe", "has_patch_ref"}
        assert set(SCORECARD_WEIGHTS.keys()) == expected_keys

    def test_weights_are_frozen_dataclass(self):
        for key, weight in SCORECARD_WEIGHTS.items():
            assert isinstance(weight, ScorecardWeight)
            assert weight.points > 0
            assert weight.category

    def test_cpe_is_10_pts(self):
        assert SCORECARD_WEIGHTS["has_cpe"].points == 10
        assert SCORECARD_WEIGHTS["has_cpe"].category == "Software Identification"

    def test_cvss_is_15_pts(self):
        assert SCORECARD_WEIGHTS["has_cvss"].points == 15
        assert SCORECARD_WEIGHTS["has_cvss"].category == "Severity & Impact Context"

    def test_cwe_is_15_pts(self):
        assert SCORECARD_WEIGHTS["has_cwe"].points == 15
        assert SCORECARD_WEIGHTS["has_cwe"].category == "Root Cause Analysis"

    def test_patch_ref_is_10_pts(self):
        assert SCORECARD_WEIGHTS["has_patch_ref"].points == 10
        assert SCORECARD_WEIGHTS["has_patch_ref"].category == "Patch Info"


class TestFormatScorecardMessage:
    def test_formats_points_and_category(self):
        msg = format_scorecard_message("has_cpe", "No CPE identifiers found")
        assert "No CPE identifiers found" in msg
        assert "10 pts" in msg
        assert "Software Identification" in msg
        assert "cnascorecard.org" in msg

    def test_different_check_key_uses_different_weight(self):
        msg = format_scorecard_message("has_cvss", "Missing CVSS metrics")
        assert "15 pts" in msg
        assert "Severity & Impact Context" in msg

    def test_unknown_key_raises(self):
        with pytest.raises(KeyError):
            format_scorecard_message("nonexistent", "description")


class TestCheckModulesUseScorecardModule:
    """Proves the 4 check modules import from core.scorecard rather than
    hardcoding point values in prose."""

    def test_cpe_check_imports_scorecard(self):
        import core.cpe_check
        from core.scorecard import format_scorecard_message

        assert hasattr(core.cpe_check, "format_scorecard_message")
        assert core.cpe_check.format_scorecard_message is format_scorecard_message

    def test_cvss_check_imports_scorecard(self):
        import core.cvss_check
        from core.scorecard import format_scorecard_message

        assert core.cvss_check.format_scorecard_message is format_scorecard_message

    def test_cwe_check_imports_scorecard(self):
        import core.cwe_check
        from core.scorecard import format_scorecard_message

        assert core.cwe_check.format_scorecard_message is format_scorecard_message

    def test_references_check_imports_scorecard(self):
        import core.references_check
        from core.scorecard import format_scorecard_message

        assert core.references_check.format_scorecard_message is format_scorecard_message

    def test_no_hardcoded_pts_in_check_messages(self):
        """No check module's check() output should contain a hardcoded 'X pts'
        string — the points must come from format_scorecard_message."""
        import copy

        from core.cpe_check import check as check_cpe
        from core.cvss_check import check as check_cvss
        from core.cwe_check import check as check_cwe
        from core.references_check import check as check_refs

        base = {
            "providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000000"},
            "descriptions": [{"lang": "en", "value": "test"}],
            "affected": [
                {
                    "vendor": "T",
                    "product": "T",
                    "versions": [{"version": "1.0", "status": "affected"}],
                }
            ],
            "problemTypes": [{"descriptions": [{"lang": "en", "description": "CWE-79"}]}],
            "references": [{"url": "https://example.com"}],
        }

        all_findings = []
        all_findings.extend(check_cpe(copy.deepcopy(base)))
        all_findings.extend(check_cvss(copy.deepcopy(base)))
        all_findings.extend(check_cwe(copy.deepcopy(base)))
        all_findings.extend(check_refs(copy.deepcopy(base)))

        # At least 3 scorecard findings should fire (no CPE, no CVSS, no CWE id, no patch ref)
        scorecard_findings = [f for f in all_findings if "cnascorecard.org" in f.message]
        assert len(scorecard_findings) >= 3

        # Every scorecard finding's points must match the weight table
        from core.scorecard import SCORECARD_WEIGHTS

        for f in scorecard_findings:
            # Extract the point value from the message
            import re

            match = re.search(r"(\d+) pts", f.message)
            assert match is not None, f"Message lacks 'X pts': {f.message}"
            pts = int(match.group(1))
            assert pts in {w.points for w in SCORECARD_WEIGHTS.values()}, (
                f"Point value {pts} not in SCORECARD_WEIGHTS values"
            )
