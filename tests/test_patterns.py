"""Tests for the shared compiled regex patterns in core.patterns."""

from core.patterns import CAPEC_PATTERN, CWE_PATTERN


class TestCwePattern:
    def test_matches_standard_cwe_id(self):
        assert CWE_PATTERN.match("CWE-79")
        assert CWE_PATTERN.match("CWE-1003")

    def test_matches_case_insensitive(self):
        assert CWE_PATTERN.match("cwe-79")
        assert CWE_PATTERN.match("Cwe-79")

    def test_findall_extracts_from_text(self):
        text = "See CWE-79 and CWE-89 for details."
        matches = CWE_PATTERN.findall(text)
        assert matches == ["CWE-79", "CWE-89"]

    def test_does_not_match_non_cwe(self):
        assert not CWE_PATTERN.match("CAPEC-79")
        assert not CWE_PATTERN.match("CVE-2024-12345")


class TestCapecPattern:
    def test_matches_standard_capec_id(self):
        assert CAPEC_PATTERN.match("CAPEC-100")
        assert CAPEC_PATTERN.match("CAPEC-9999")

    def test_matches_case_insensitive(self):
        assert CAPEC_PATTERN.match("capec-100")
        assert CAPEC_PATTERN.match("Capec-100")

    def test_findall_extracts_from_text(self):
        text = "Related: CAPEC-100 and CAPEC-242."
        matches = CAPEC_PATTERN.findall(text)
        assert matches == ["CAPEC-100", "CAPEC-242"]

    def test_does_not_match_non_capec(self):
        assert not CAPEC_PATTERN.match("CWE-79")


class TestPatternsAreShared:
    """Proves the patterns are defined once in core.patterns and imported
    by the three consumers (catalog_validator, capec_check, cwe_check)."""

    def test_catalog_validator_imports_from_patterns(self):
        import core.catalog_validator as cv
        from core.patterns import CAPEC_PATTERN, CWE_PATTERN

        assert cv._CWE_PATTERN is CWE_PATTERN
        assert cv._CAPEC_PATTERN is CAPEC_PATTERN

    def test_capec_check_imports_from_patterns(self):
        import core.capec_check as ac
        from core.patterns import CAPEC_PATTERN

        assert ac._CAPEC_PATTERN is CAPEC_PATTERN

    def test_cwe_check_imports_from_patterns(self):
        import core.cwe_check as cc
        from core.patterns import CWE_PATTERN

        assert cc._CWE_PATTERN is CWE_PATTERN

    def test_no_local_pattern_definitions_in_consumers(self):
        """None of the three consumer modules should define their own
        re.compile() for CWE/CAPEC — they must import from core.patterns."""
        import core.capec_check as ac
        import core.catalog_validator as cv
        import core.cwe_check as cc

        # Check that the modules don't have their own re.compile calls by
        # verifying _CWE_PATTERN / _CAPEC_PATTERN are the SAME objects
        # as the ones in core.patterns (identity check, not equality).
        from core.patterns import CAPEC_PATTERN, CWE_PATTERN

        assert cv._CWE_PATTERN is CWE_PATTERN
        assert cv._CAPEC_PATTERN is CAPEC_PATTERN
        assert ac._CAPEC_PATTERN is CAPEC_PATTERN
        assert cc._CWE_PATTERN is CWE_PATTERN
