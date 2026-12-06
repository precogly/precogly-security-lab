"""Rewrite app/src/web/lib/cwe-names.json from MITRE's CWE list at VERSION.

The app labels a CWE id with its name and links it to MITRE's page. The store
holds bare ids (`CWE-79`): Trivy reports no names, and lab strips Semgrep's so
the same weakness keeps one spelling. This table supplies the names.

Weaknesses and groupings both, since Trivy reports grouping ids too (CWE-264,
CWE-399 on 2026-12-06); CWE 5.0 calls what earlier versions called categories
groupings. Views are left out: no scanner reports one.

    python3 -I app/scripts/refresh_cwe_names.py
"""

from __future__ import annotations

import io
import json
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

# The release the table was built from. A newer release only adds names, so
# moving this up changes no label the app already shows.
VERSION = "5.0"
URL = f"https://cwe.mitre.org/data/xml/cwec_v{VERSION}.xml.zip"
OUTPUT = Path(__file__).resolve().parents[1] / "src" / "web" / "lib" / "cwe-names.json"
KINDS = ("Weakness", "Grouping")


def main() -> None:
    with urllib.request.urlopen(URL, timeout=120) as response:
        archive = zipfile.ZipFile(io.BytesIO(response.read()))
    (member,) = [n for n in archive.namelist() if n.endswith(".xml")]
    root = ET.fromstring(archive.read(member))
    namespace = root.tag.split("}")[0] + "}"
    if root.get("Version") != VERSION:
        raise SystemExit(f"{URL} holds version {root.get('Version')}, not {VERSION}")

    names = {
        element.get("ID"): element.get("Name")
        for kind in KINDS
        for element in root.iter(namespace + kind)
    }
    table = {
        "version": VERSION,
        "date": root.get("Date"),
        "names": dict(sorted(names.items(), key=lambda item: int(item[0]))),
    }
    OUTPUT.write_text(json.dumps(table, indent=0, ensure_ascii=False) + "\n")
    print(f"{len(names)} names from CWE {VERSION} into {OUTPUT}")


if __name__ == "__main__":
    main()
