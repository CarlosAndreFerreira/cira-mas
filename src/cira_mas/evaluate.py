"""Run a no-model baseline over CAM-LDS and print the phase 0 table.

    python -m cira_mas.evaluate --data data/camlds --split test
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Callable

from . import baselines, camlds, metrics
from .schema import Incident, Prediction


def evaluate(
    incidents: list[Incident],
    system: Callable[[Incident], Prediction],
    tactics: metrics.TacticMap | None = None,
) -> dict:
    rows, ia_scores = {}, {}
    for inc in incidents:
        pred = system(inc)
        rows[inc.incident_id] = (pred, metrics.score_chain(pred, inc, tactics))
        ia = metrics.initial_access_credit(pred, inc, tactics)
        if ia is not None:
            ia_scores[inc.incident_id] = ia

    family = {i.incident_id: i.family for i in incidents}
    out: dict = {"n_incidents": len(incidents), "n_families": len(set(family.values()))}
    for name in ("f1", "exact_f1", "order", "grounded"):
        vals = {k: getattr(score, name) for k, (_, score) in rows.items()}
        mean, lo, hi = metrics.cluster_bootstrap(vals, family, n_boot=2000)
        out[name] = {"mean": round(mean, 3), "ci95": [round(lo, 3), round(hi, 3)]}

    exact = sum(1 for v in ia_scores.values() if v == metrics.EXACT)
    lo, hi = metrics.clopper_pearson(exact, len(ia_scores))
    out["initial_access_exact"] = {
        "correct": exact,
        "scorable": len(ia_scores),
        "ci95": [round(lo, 3), round(hi, 3)],
        "note": "interval treats runs as independent; with few families it is optimistic",
    }
    out["escalated"] = sum(1 for pred, _ in rows.values() if pred.escalated)
    out["per_incident"] = {
        k: {"alerts": len(next(i for i in incidents if i.incident_id == k).alerts),
            "predicted": len(pred.chain), "f1": round(score.f1, 3),
            "exact_f1": round(score.exact_f1, 3), "order": round(score.order, 3)}
        for k, (pred, score) in sorted(rows.items())
    }
    return out


def select(incidents: dict[str, Incident], data_dir: Path, split: str) -> list[Incident]:
    chosen = list(incidents.values())
    if split != "all":
        families = set(json.loads((data_dir / "splits.json").read_text(encoding="utf-8"))[split])
        chosen = [i for i in chosen if i.family in families]
    return chosen


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", type=Path, default=Path("data/camlds"))
    ap.add_argument("--split", choices=["dev", "test", "all"], default="dev")
    args = ap.parse_args(argv)

    incidents = select(camlds.load_incidents(args.data), args.data, args.split)
    have = [i for i in incidents if (args.data / "raw" / f"scenario_{i.incident_id}.zip").exists()]
    missing = sorted(i.incident_id for i in incidents if i not in have)
    if not have:
        print("No archives under", args.data / "raw", "- run scripts/download_camlds.py first.", file=sys.stderr)
        return 1
    result = evaluate(have, baselines.trivial, camlds.tactic_map(args.data / "labels.json"))
    result["system"] = "trivial (rule ATT&CK tags in time order)"
    result["missing_archives"] = missing
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
