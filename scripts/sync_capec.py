import json
import os

import requests
from defusedxml import ElementTree as ET

_CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
_CATALOG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "schemas", "capec_catalog.json"
)


def _text_or_none(elem) -> str:
    if elem is None:
        return None
    # Concatenate all text, stripping whitespace. ET.text only returns the
    # text before the first child; use itertext() to capture mixed content.
    parts = [t for t in elem.itertext() if t]
    return " ".join(part.strip() for part in parts).strip() or None


def sync():
    print("Syncing CAPEC catalog from MITRE...")
    try:
        resp = requests.get(_CAPEC_URL, timeout=120)
        resp.raise_for_status()
    except requests.RequestException as e:
        print(f"  FAIL: Could not download CAPEC data — {e}")
        return

    catalog = {}
    try:
        root = ET.fromstring(resp.content)
        ns_uri = root.tag.split("}")[0].lstrip("{")

        for tag_name in ("Attack_Pattern", "Category"):
            for elem in root.findall(f".//{{{ns_uri}}}{tag_name}"):
                capec_id = elem.get("ID")
                name = elem.get("Name")
                if not capec_id or not name:
                    continue
                # Attack_Patterns carry <Description>; Categories carry <Summary>.
                description = _text_or_none(elem.find(f"{{{ns_uri}}}Description"))
                if description is None:
                    description = _text_or_none(elem.find(f"{{{ns_uri}}}Summary"))
                catalog[f"CAPEC-{capec_id}"] = {
                    "name": name,
                    "description": description or "",
                }
    except ET.ParseError as e:
        print(f"  FAIL: XML parse error — {e}")
        return

    with open(_CATALOG_PATH, "w", encoding="utf-8") as f:
        json.dump(catalog, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(f"  OK: {len(catalog)} CAPEC entries saved to {os.path.relpath(_CATALOG_PATH)}")
