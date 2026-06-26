"""Tests for scripts.sync_cwe — parsing of the enriched CWE catalog.

Uses a small crafted CWE XML fragment (no network) to verify that
description, extended_description, type, and the ChildOf/ParentOf
hierarchy are captured and that the children reverse-index is built.
"""

from defusedxml import ElementTree as ET

from scripts.sync_cwe import (
    _build_children_index,
    _parse_catalog,
    _parse_entry,
    _parse_relationships,
)

_NS = "http://cwe.mitre.org/cwe-7"


def _weakness_xml():
    """Return a minimal Weakness_Catalog root with two weaknesses + a category.

    Hierarchy modeled:
      CWE-284 (Improper Access Control)  -- no Related_Weaknesses
        ^ child: CWE-862 (Missing Authorization) via ChildOf CWE-284
      CWE-862 also declares ParentOf CWE-999 (an explicit child)
      CWE-19 (Category) -- a grouping, not a weakness
    """
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns="{_NS}" Name="Test" Version="1.0">
  <Weaknesses>
    <Weakness ID="284" Name="Improper Access Control">
      <Description>The product does not restrict access to a resource.</Description>
    </Weakness>
    <Weakness ID="862" Name="Missing Authorization">
      <Description>The product does not perform an authorization check.</Description>
      <Extended_Description>Longer discussion of the weakness.</Extended_Description>
      <Related_Weaknesses>
        <Related_Weakness Nature="ChildOf" CWE_ID="284" View_ID="1000" Ordinal="Primary"/>
        <Related_Weakness Nature="ParentOf" CWE_ID="999" View_ID="1000"/>
        <Related_Weakness Nature="CanAlsoBe" CWE_ID="123" View_ID="1000"/>
      </Related_Weaknesses>
    </Weakness>
    <Weakness ID="999" Name="Leaf Child">
      <Description>A child weakness.</Description>
    </Weakness>
  </Weaknesses>
  <Categories>
    <Category ID="19" Name="Data Processing Errors">
      <Description>A category grouping.</Description>
    </Category>
  </Categories>
</Weakness_Catalog>"""


def _root():
    return ET.fromstring(_weakness_xml())


def test_parse_entry_captures_name_description_type():
    root = _root()
    w862 = root.find(f".//{{{_NS}}}Weakness[@ID='862']")
    cwe_id, entry = _parse_entry(w862, _NS, "Weakness")
    assert cwe_id == "CWE-862"
    assert entry["name"] == "Missing Authorization"
    assert entry["description"].startswith("The product does not perform")
    assert entry["extended_description"] == "Longer discussion of the weakness."
    assert entry["type"] == "Weakness"


def test_parse_entry_for_category_records_type():
    root = _root()
    cat = root.find(f".//{{{_NS}}}Category[@ID='19']")
    cwe_id, entry = _parse_entry(cat, _NS, "Category")
    assert cwe_id == "CWE-19"
    assert entry["type"] == "Category"
    assert entry["name"] == "Data Processing Errors"


def test_parse_entry_missing_id_returns_none():
    root = _root()
    # An element with no ID attribute -> None
    elem = root.find(f".//{{{_NS}}}Weaknesses")
    assert _parse_entry(elem, _NS, "Weakness") is None


def test_parse_relationships_extracts_childof_and_parentof():
    root = _root()
    w862 = root.find(f".//{{{_NS}}}Weakness[@ID='862']")
    parents, explicit_children = _parse_relationships(w862, _NS)
    assert parents == ["CWE-284"]
    assert explicit_children == ["CWE-999"]


def test_parse_relationships_ignores_other_natures():
    """CanAlsoBe (peer) must not appear in parents or children."""
    root = _root()
    w862 = root.find(f".//{{{_NS}}}Weakness[@ID='862']")
    parents, explicit_children = _parse_relationships(w862, _NS)
    assert "CWE-123" not in parents
    assert "CWE-123" not in explicit_children


def test_parse_relationships_none_when_absent():
    root = _root()
    w284 = root.find(f".//{{{_NS}}}Weakness[@ID='284']")
    assert _parse_relationships(w284, _NS) == ([], [])


def test_parse_catalog_builds_full_entries():
    root = _root()
    catalog = _parse_catalog(root, _NS)
    assert set(catalog) == {"CWE-284", "CWE-862", "CWE-999", "CWE-19"}
    assert catalog["CWE-862"]["parents"] == ["CWE-284"]
    assert catalog["CWE-19"]["type"] == "Category"


def test_build_children_index_reverse_of_childof():
    """CWE-862 declares ChildOf CWE-284 -> 284's children includes 862."""
    root = _root()
    catalog = _parse_catalog(root, _NS)
    # 284 gains 862 as a child via the ChildOf reverse index.
    assert "CWE-862" in catalog["CWE-284"]["children"]
    # 862 gains 999 via the explicit ParentOf declaration.
    assert "CWE-999" in catalog["CWE-862"]["children"]


def test_build_children_index_dedupes_and_sorts():
    """A child declared both as ParentOf and via ChildOf reverse appears once."""
    entries = {
        "CWE-1": {
            "name": "P",
            "description": "",
            "extended_description": "",
            "type": "Weakness",
            "parents": ["CWE-2"],
            "children": ["CWE-3"],  # explicit ParentOf CWE-3
        },
        "CWE-2": {
            "name": "Q",
            "description": "",
            "extended_description": "",
            "type": "Weakness",
            "parents": [],
            "children": [],
        },
        "CWE-3": {
            "name": "R",
            "description": "",
            "extended_description": "",
            "type": "Weakness",
            "parents": ["CWE-1"],
            "children": [],
        },  # also ChildOf CWE-1
    }
    _build_children_index(entries)
    # CWE-1 should have CWE-3 as a child exactly once (from both signals).
    assert entries["CWE-1"]["children"] == ["CWE-3"]
    # CWE-2 gains CWE-1 as a child via the ChildOf reverse index.
    assert entries["CWE-2"]["children"] == ["CWE-1"]


def test_build_children_index_skips_categories_as_children_sources():
    """A Category entry listing parents must not contribute to children index."""
    entries = {
        "CWE-1": {
            "name": "W",
            "description": "",
            "extended_description": "",
            "type": "Weakness",
            "parents": [],
            "children": [],
        },
        "CWE-2": {
            "name": "C",
            "description": "",
            "extended_description": "",
            "type": "Category",
            "parents": ["CWE-1"],
            "children": [],
        },
    }
    _build_children_index(entries)
    # CWE-1 must NOT gain the Category CWE-2 as a child.
    assert entries["CWE-1"]["children"] == []
    # But the Category still gets its own children slot (empty here).
    assert entries["CWE-2"]["children"] == []
