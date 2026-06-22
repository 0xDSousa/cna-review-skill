import copy
import re

_PRIVATE_TOP_LEVEL = {"providerMetadata", "dateAssigned", "datePublic", "source"}
_X_EXTENSION_PATTERN = re.compile(r"^x_[^.]*$")


def strip(cna_container: dict) -> dict:
    stripped = copy.deepcopy(cna_container)
    for key in list(stripped.keys()):
        if key in _PRIVATE_TOP_LEVEL:
            del stripped[key]
        elif _X_EXTENSION_PATTERN.match(key):
            del stripped[key]
    return stripped
