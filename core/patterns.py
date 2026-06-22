"""Shared compiled regex patterns for CVE record field extraction.

Previously _CWE_PATTERN and _CAPEC_PATTERN were duplicated across three
modules (catalog_validator, capec_check, cwe_check). Changing the pattern
(e.g. to support a new ID format) required editing three files. Centralizing
here makes the patterns a single source of truth.
"""

import re

#: Matches "CWE-<digits>" case-insensitively. Used to extract CWE IDs from
#: free-text fields like problemTypes[].descriptions[].description.
CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)

#: Matches "CAPEC-<digits>" case-insensitively. Used to extract CAPEC IDs
#: from impacts[].descriptions and to validate capecId fields.
CAPEC_PATTERN = re.compile(r"CAPEC-\d+", re.IGNORECASE)
