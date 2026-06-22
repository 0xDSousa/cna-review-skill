import io
import json
import os
import xml.etree.ElementTree as ET
import zipfile

import requests

_CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
_CATALOG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "schemas", "cwe_catalog.json"
)


def sync():
    print("Syncing CWE catalog from MITRE...")
    try:
        resp = requests.get(_CWE_URL, timeout=120)
        resp.raise_for_status()
    except requests.RequestException as e:
        print(f"  FAIL: Could not download CWE data — {e}")
        return

    try:
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            xml_filename = next(
                (n for n in zf.namelist() if n.endswith(".xml")), None
            )
            if xml_filename is None:
                print("  FAIL: No XML file found in the downloaded zip.")
                return
            xml_data = zf.read(xml_filename)
    except zipfile.BadZipFile as e:
        print(f"  FAIL: Bad zip file — {e}")
        return

    catalog = {}
    try:
        root = ET.fromstring(xml_data)

        for tag_name in ["Weakness", "Category"]:
            for elem in root.findall(f".//{{*}}{tag_name}"):
                cwe_id = elem.get("ID")
                name = elem.get("Name")
                if cwe_id and name:
                    catalog[f"CWE-{cwe_id}"] = name
    except ET.ParseError as e:
        print(f"  FAIL: XML parse error — {e}")
        return

    with open(_CATALOG_PATH, "w", encoding="utf-8") as f:
        json.dump(catalog, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(f"  OK: {len(catalog)} CWE entries saved to {os.path.relpath(_CATALOG_PATH)}")
