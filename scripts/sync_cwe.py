import io
import json
import os
import zipfile
from collections import defaultdict

import requests
from defusedxml import ElementTree as ET

_CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
_CATALOG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "schemas", "cwe_catalog.json"
)


def _text_or_none(elem) -> str | None:
    """Concatenate all text of an element, stripping whitespace.

    ET.text only returns text before the first child; itertext() captures
    mixed content (e.g. <Extended_Description> with nested <block> tags).
    Returns None when the element is absent or empty.
    """
    if elem is None:
        return None
    parts = [t for t in elem.itertext() if t]
    return " ".join(part.strip() for part in parts).strip() or None


def _parse_entry(elem, ns: str, tag_name: str) -> tuple[str, dict] | None:
    """Parse one <Weakness> or <Category> element into a (cwe_id, entry) pair.

    Captures name, concise Description, Extended_Description, and the entry
    type ("Weakness" or "Category"). Returns None when the element lacks an
    ID or Name. Relationships are parsed separately by _parse_relationships.
    """
    cwe_id = elem.get("ID")
    name = elem.get("Name")
    if not cwe_id or not name:
        return None
    description = _text_or_none(elem.find(f"{{{ns}}}Description"))
    extended = _text_or_none(elem.find(f"{{{ns}}}Extended_Description"))
    return (
        f"CWE-{cwe_id}",
        {
            "name": name,
            "description": description or "",
            "extended_description": extended or "",
            "type": tag_name,
        },
    )


def _parse_relationships(elem, ns: str) -> tuple[list[str], list[str]]:
    """Extract parent and child CWE IDs from a weakness's Related_Weaknesses.

    Reads <Related_Weakness Nature="..." CWE_ID="..."/> entries. "ChildOf"
    means CWE_ID is a parent of this entry; "ParentOf" means CWE_ID is a
    child. Other natures (CanAlsoBe, PeerOf, etc.) are ignored for the
    hierarchy. Returns (parents, explicit_children).
    """
    parents: list[str] = []
    explicit_children: list[str] = []
    related = elem.find(f"{{{ns}}}Related_Weaknesses")
    if related is None:
        return parents, explicit_children
    for rw in related.findall(f"{{{ns}}}Related_Weakness"):
        nature = rw.get("Nature", "")
        target = rw.get("CWE_ID")
        if not target:
            continue
        target_id = f"CWE-{target}"
        if nature == "ChildOf":
            parents.append(target_id)
        elif nature == "ParentOf":
            explicit_children.append(target_id)
    return parents, explicit_children


def _build_children_index(entries: dict[str, dict]) -> None:
    """Populate a 'children' list on each entry from the reverse of parents.

    For every entry E that lists P as a parent (ChildOf), E is appended to
    P's children. Explicit ParentOf children (already collected during
    parsing) are merged in. Each entry gets a sorted, de-duplicated
    'children' list. Categories are skipped as children sources since the
    hierarchy retrieval targets weakness specializations.
    """
    # Accumulate children-by-parent from the ChildOf reverse index.
    children_of: dict[str, set[str]] = defaultdict(set)
    for cwe_id, entry in entries.items():
        if entry.get("type") == "Category":
            continue
        for parent_id in entry.get("parents", []):
            children_of[parent_id].add(cwe_id)
        for child_id in entry.get("children", []):
            children_of[cwe_id].add(child_id)
    for cwe_id, entry in entries.items():
        entry["children"] = sorted(children_of.get(cwe_id, set()))


def _parse_catalog(root, ns: str) -> dict[str, dict]:
    """Parse the CWE XML root into a catalog dict of rich entries."""
    catalog: dict[str, dict] = {}
    for tag_name in ("Weakness", "Category"):
        for elem in root.findall(f".//{{{ns}}}{tag_name}"):
            parsed = _parse_entry(elem, ns, tag_name)
            if parsed is None:
                continue
            cwe_id, entry = parsed
            parents, explicit_children = _parse_relationships(elem, ns)
            entry["parents"] = parents
            entry["children"] = explicit_children
            catalog[cwe_id] = entry
    _build_children_index(catalog)
    return catalog


def sync():
    """Download the latest CWE XML from MITRE and rebuild the enriched catalog."""
    print("Syncing CWE catalog from MITRE...")
    try:
        resp = requests.get(_CWE_URL, timeout=120)
        resp.raise_for_status()
    except requests.RequestException as e:
        print(f"  FAIL: Could not download CWE data — {e}")
        return

    try:
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            xml_filename = next((n for n in zf.namelist() if n.endswith(".xml")), None)
            if xml_filename is None:
                print("  FAIL: No XML file found in the downloaded zip.")
                return
            xml_data = zf.read(xml_filename)
    except zipfile.BadZipFile as e:
        print(f"  FAIL: Bad zip file — {e}")
        return

    try:
        root = ET.fromstring(xml_data)
        ns = root.tag.split("}")[0].lstrip("{")
        catalog = _parse_catalog(root, ns)
    except ET.ParseError as e:
        print(f"  FAIL: XML parse error — {e}")
        return

    with open(_CATALOG_PATH, "w", encoding="utf-8") as f:
        json.dump(catalog, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(f"  OK: {len(catalog)} CWE entries saved to {os.path.relpath(_CATALOG_PATH)}")
