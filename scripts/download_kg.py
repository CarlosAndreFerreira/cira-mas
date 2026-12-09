"""Download the knowledge graph sources into data/kg/raw.

    python scripts/download_kg.py

- MITRE ATT&CK Enterprise STIX bundle (latest; the build records its version)
- CISA Known Exploited Vulnerabilities catalog
- CTID Mappings Explorer, KEV -> ATT&CK 16.1
"""
from __future__ import annotations

import shutil
import urllib.request
from pathlib import Path

RAW = Path(__file__).resolve().parents[1] / "data" / "kg" / "raw"
SOURCES = {
    "enterprise-attack.json":
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "kev.json":
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "ctid_kev_attack16.1.json":
        "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/"
        "mappings/kev/attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.json",
}


def main() -> int:
    RAW.mkdir(parents=True, exist_ok=True)
    for name, url in SOURCES.items():
        dest = RAW / name
        if dest.exists():
            print("have", name)
            continue
        print("get ", name, flush=True)
        req = urllib.request.Request(url, headers={"User-Agent": "research-client"})
        tmp = dest.with_suffix(dest.suffix + ".part")
        with urllib.request.urlopen(req, timeout=300) as resp, open(tmp, "wb") as fh:
            shutil.copyfileobj(resp, fh, 1 << 20)
        tmp.replace(dest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
