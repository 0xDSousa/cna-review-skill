import json
import os
import xml.etree.ElementTree as ET

import requests

_CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
_CATALOG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "schemas", "capec_catalog.json"
)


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

        for tag_name in ["Attack_Pattern", "Category"]:
            for elem in root.findall(f".//{{*}}{tag_name}"):
                capec_id = elem.get("ID")
                name = elem.get("Name")
                if capec_id and name:
                    catalog[f"CAPEC-{capec_id}"] = name
    except ET.ParseError as e:
        print(f"  FAIL: XML parse error — {e}")
        return

    with open(_CATALOG_PATH, "w", encoding="utf-8") as f:
        json.dump(catalog, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(f"  OK: {len(catalog)} CAPEC entries saved to {os.path.relpath(_CATALOG_PATH)}")
