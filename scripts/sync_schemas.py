import os

import requests

_BASE_URL = "https://raw.githubusercontent.com/CVEProject/cve-schema/main/schema"

_FILES = {
    "CVE_Record_Format.json": "CVE_Record_Format.json",
    "tags/reference-tags.json": "tags/reference-tags.json",
    "tags/cna-tags.json": "tags/cna-tags.json",
    "tags/adp-tags.json": "tags/adp-tags.json",
    "imports/cvss/cvss-v2.0.json": "imports/cvss/cvss-v2.0.json",
    "imports/cvss/cvss-v3.0.json": "imports/cvss/cvss-v3.0.json",
    "imports/cvss/cvss-v3.1.json": "imports/cvss/cvss-v3.1.json",
    "imports/cvss/cvss-v4.0.json": "imports/cvss/cvss-v4.0.json",
}

_SCHEMA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "schemas")


def sync():
    print("Syncing CVE schemas from CVEProject/cve-schema...")
    success = 0
    failures = []

    for remote_path, local_path in _FILES.items():
        url = f"{_BASE_URL}/{remote_path}"
        dest = os.path.join(_SCHEMA_DIR, local_path)
        os.makedirs(os.path.dirname(dest), exist_ok=True)

        try:
            resp = requests.get(url, timeout=30)
            resp.raise_for_status()
            with open(dest, "w", encoding="utf-8") as f:
                f.write(resp.text)
            print(f"  OK: {local_path}")
            success += 1
        except requests.RequestException as e:
            print(f"  FAIL: {local_path} — {e}")
            failures.append(local_path)

    print(f"\nDone: {success} files synced, {len(failures)} failures.")
    if failures:
        print("Failed files:", ", ".join(failures))
