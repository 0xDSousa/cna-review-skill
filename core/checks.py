"""Registry of deterministic checks run by the cna-review pipeline.

A check is a callable taking the CNA container dict and returning a list of
Finding objects. Each entry in CHECKS pairs a human-readable stage name with
its check callable. The pipeline (core.cve_tool) iterates this list to drive
both the progress tracker and the findings aggregation.

To add a new top-level check: implement it (typically in its own
core/<name>_check.py module) and append a (stage_name, check_fn) tuple to
CHECKS. No other file needs editing — TOTAL_STAGES in cve_tool is derived
from len(CHECKS), and the progress bar updates automatically.
"""

from collections.abc import Callable

from core.capec_check import check as check_capec
from core.cpe_check import check as check_cpe
from core.credits_check import check as check_credits
from core.cvss_check import check as check_cvss
from core.cwe_check import check as check_cwe
from core.deterministic_rules import check as check_rules
from core.finding import Finding
from core.references_check import check as check_references
from core.schema_validator import validate as validate_schema

CheckFn = Callable[[dict], list[Finding]]


CHECKS: list[tuple[str, CheckFn]] = [
    ("Schema validation", validate_schema),
    ("CNA Rules check", check_rules),
    ("CVSS check", check_cvss),
    ("References check", check_references),
    ("CPE check", check_cpe),
    ("CWE check", check_cwe),
    ("CAPEC check", check_capec),
    ("Credits check", check_credits),
]
