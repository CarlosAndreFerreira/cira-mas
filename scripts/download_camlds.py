"""Download CAM-LDS run archives from Zenodo (record 18861762, CC BY 4.0).

    python scripts/download_camlds.py --split dev      # families 1, 4, 5 (~3.5 GB)
    python scripts/download_camlds.py --split test     # families 2, 3, 6, 7 (~3 GB)
    python scripts/download_camlds.py --only 7 2_cron  # named runs

Existing files are kept. The full set is about 6.5 GB.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import urllib.request
from pathlib import Path

RECORD = "https://zenodo.org/api/records/18861762"
LABELS = "https://raw.githubusercontent.com/ait-aecid/attack-manifestations-interpretation/main/"
ROOT = Path(__file__).resolve().parents[1] / "data" / "camlds"


def fetch(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "research-client"})
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as fh:
        shutil.copyfileobj(resp, fh, 1 << 20)
    tmp.replace(dest)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--split", choices=["dev", "test", "all"])
    ap.add_argument("--only", nargs="*", default=[])
    args = ap.parse_args()

    ROOT.mkdir(parents=True, exist_ok=True)
    for name in ("labels.json", "attack_times.csv"):  # ground truth, from the dataset authors' repository
        if not (ROOT / name).exists():
            print("get ", name, flush=True)
            fetch(LABELS + name, ROOT / name)

    runs = sorted({r["scenario_variant"] for r in json.loads((ROOT / "labels.json").read_text(encoding="utf-8")).values()})
    if args.only:
        runs = [r for r in runs if r in args.only]
    elif args.split and args.split != "all":
        fams = set(json.loads((ROOT / "splits.json").read_text(encoding="utf-8"))[args.split])
        runs = [r for r in runs if r.split("_", 1)[0] in fams]
    elif not args.split:
        ap.error("give --split or --only")

    raw = ROOT / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    for run in runs:
        name = f"scenario_{run}.zip"
        dest = raw / name
        if dest.exists():
            print("have", name)
            continue
        print("get ", name, flush=True)
        fetch(f"{RECORD}/files/{name}/content", dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
