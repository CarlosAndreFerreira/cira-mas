"""Measure the graph and its tools against CAM-LDS (dev split only).

    python -m cira_mas.kg_report

Questions, each with its own recall:
- technique lookup: is every technique the dataset labels in the graph,
  active, with the same tactics?
- CVE -> technique: for the CVEs the dataset's scenarios exploit, does the
  graph return the technique the dataset labels for that step?
- text -> technique: given only a detection rule's description, does lexical
  search return the technique that rule is tagged with?
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path

from . import camlds
from .evaluate import select
from .kg_tools import Graph
from .schema import parent

# CVEs named in the dataset description for dev-split scenarios, with the
# techniques the dataset labels on the exploiting step.
DATASET_CVES = {
    "CVE-2023-26035": {"T1190"},          # ZoneMinder snapshots RCE (scenario 1 initial access)
    "CVE-2021-4034": {"T1068"},           # PwnKit (scenario 1 privilege escalation)
}


def _timed(fn, *args, **kwargs):
    t0 = time.perf_counter()
    out = fn(*args, **kwargs)
    return out, (time.perf_counter() - t0) * 1000


def report(data: Path) -> dict:
    labels = data / "labels.json"
    gold_tactics = camlds.tactic_map(labels)
    dev = [i for i in select(camlds.load_incidents(data), data, "dev")]
    lat: dict[str, list[float]] = {}
    out: dict = {}

    with Graph() as g:
        # technique lookup, all 34 runs' labels (labels are not test inputs)
        missing, inactive, tactic_mismatch = [], [], []
        for tid, tactics in sorted(gold_tactics.items()):
            res, ms = _timed(g.technique, tid)
            lat.setdefault("technique", []).append(ms)
            if not res["found"]:
                missing.append(tid)
                continue
            row = res["results"][0]
            if row["revoked"] or row["deprecated"]:
                inactive.append(tid)
            if not tactics <= set(row["tactics"]):
                tactic_mismatch.append({"technique": tid, "dataset": sorted(tactics), "graph": row["tactics"]})
        out["technique_lookup"] = {"asked": len(gold_tactics), "found": len(gold_tactics) - len(missing),
                                   "missing": missing, "revoked_or_deprecated": inactive,
                                   "tactic_mismatch": tactic_mismatch}

        cve_rows = {}
        for cve, expected in DATASET_CVES.items():
            res, ms = _timed(g.techniques_for_cve, cve)
            lat.setdefault("techniques_for_cve", []).append(ms)
            got = {r["technique"] for r in res["results"]}
            cve_rows[cve] = {"found": res["found"], "reason": res["reason"], "returned": sorted(got),
                             "expected": sorted(expected), "hit": bool(got & expected),
                             "curated": sorted({r["technique"] for r in res["results"] if r["curated"]})}
        out["cve_to_technique"] = cve_rows

        # text -> technique, from rules that fired in dev and carry a tag
        rules: dict[tuple[str, str], set[str]] = {}
        for inc in dev:
            for a in inc.alerts:
                if a.rule_techniques:
                    rules.setdefault((a.rule_id, a.description), set()).update(a.rule_techniques)
        hits = {1: 0, 5: 0, 10: 0}
        parent_hits = {1: 0, 5: 0, 10: 0}
        misses = []
        for (rule_id, desc), tagged in sorted(rules.items()):
            res, ms = _timed(g.search_techniques, desc, 10)
            lat.setdefault("search_techniques", []).append(ms)
            ranked = [r["technique"] for r in res["results"]]
            for k in hits:
                hits[k] += bool(set(ranked[:k]) & tagged)
                parent_hits[k] += bool({parent(t) for t in ranked[:k]} & {parent(t) for t in tagged})
            if not set(ranked[:10]) & tagged:
                misses.append({"rule": rule_id, "text": desc, "tagged": sorted(tagged), "top3": ranked[:3]})
        n = len(rules)
        out["text_to_technique"] = {
            "queries": n,
            "recall_exact": {f"top{k}": round(v / n, 3) for k, v in hits.items()} if n else {},
            "recall_parent": {f"top{k}": round(v / n, 3) for k, v in parent_hits.items()} if n else {},
            "example_misses": misses[:8],
            "note": "queries are Wazuh rule descriptions from dev; the 'truth' is the rule author's tag, not ground truth",
        }

        gold = sorted(dev[0].gold_techniques) if dev else []
        for name, call in (("actors_for_techniques", lambda: g.actors_for_techniques(gold[:12])),
                           ("co_used_techniques", lambda: g.co_used_techniques(["T1190", "T1068"], "persistence")),
                           ("detections_for_technique", lambda: g.detections_for_technique("T1190", "Linux"))):
            for _ in range(5):
                res, ms = _timed(call)
                lat.setdefault(name, []).append(ms)
            out[name + "_example"] = {"found": res["found"], "n": len(res["results"]),
                                      "first": res["results"][:2]}

    out["latency_ms_median"] = {k: round(statistics.median(v), 1) for k, v in lat.items()}
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", type=Path, default=Path("data/camlds"))
    args = ap.parse_args(argv)
    print(json.dumps(report(args.data), indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
