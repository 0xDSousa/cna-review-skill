import copy
import re

_PRIVATE_TOP_LEVEL = {"providerMetadata", "dateAssigned", "datePublic", "source"}
_X_EXTENSION_PATTERN = re.compile(r"^x_[^.]*$")


def strip(cna_container: dict) -> dict:
    """Return a deep copy of the CNA container with private fields removed.

    Strips providerMetadata, dateAssigned, datePublic, source, and
    top-level x_ extensions (keys matching ^x_[^.]*$). The original
    dict is not mutated.
    """
    stripped = copy.deepcopy(cna_container)
    for key in list(stripped.keys()):
        if key in _PRIVATE_TOP_LEVEL:
            del stripped[key]
        elif _X_EXTENSION_PATTERN.match(key):
            del stripped[key]
    return stripped
