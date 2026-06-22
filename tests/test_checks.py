"""Tests for the top-level check registry in core.checks.

These verify that CHECKS is a non-empty list of (name, fn) tuples with the
expected shape, and that adding a check requires no edits to cve_tool.
"""

from core.checks import CHECKS


def test_checks_is_non_empty_list_of_pairs():
    assert isinstance(CHECKS, list)
    assert len(CHECKS) >= 8
    for entry in CHECKS:
        assert isinstance(entry, tuple)
        assert len(entry) == 2
        name, fn = entry
        assert isinstance(name, str) and name
        assert callable(fn)


def test_check_fn_signature_matches():
    """Every registered check must accept one positional arg (the container)."""
    import inspect

    for _name, fn in CHECKS:
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        assert len(params) >= 1, f"{fn.__name__} must accept a container arg"
        # First param must be positional (not keyword-only)
        assert params[0].kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ), f"{fn.__name__}'s first param must be positional"


def test_check_names_are_unique():
    names = [name for name, _ in CHECKS]
    assert len(names) == len(set(names)), f"Duplicate stage names: {names}"


def test_total_stages_uses_len_checks():
    """cve_tool.TOTAL_STAGES must be derived from len(CHECKS), not a literal."""
    from core.cve_tool import _LLM_STAGE_NAMES, _POST_STAGE_NAMES, TOTAL_STAGES

    assert TOTAL_STAGES == 1 + len(CHECKS) + len(_LLM_STAGE_NAMES) + len(_POST_STAGE_NAMES)
