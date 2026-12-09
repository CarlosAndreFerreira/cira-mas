"""Measure the ingestion stage against ground truth.

    python -m cira_mas.ingest_report --split dev

Step coverage: share of labelled attacker steps with at least one alert
between the step's start and the next step's start. It is the ceiling on
what any later stage can explain from alerts alone, so closure must not
lower it. Two severity filters are shown for comparison; the thresholds are
this project's reading of the paper's "CVSS >= 7.0 or high/critical" rule.
"""
from __future__ import annotations

import argparse
import json
from bisect import bisect_right
from pathlib import Path

from . import baselines, camlds, metrics, ocsf
from .evaluate import select
from .ingest import ingest
from .schema import Alert, Incident, Prediction


def step_coverage(incident: Incident, alerts: list[Alert]) -> float:
    starts = [s.start for s in incident.gold_steps]
    hit = set()
    for a in alerts:
        i = bisect_right(starts, a.timestamp) - 1
        if i >= 0:
            hit.add(i)
    return len(hit) / len(starts) if starts else 0.0


def _trivial_f1(incident: Incident, alerts: list[Alert]) -> float:
    view = Incident(incident.incident_id, incident.family, incident.gold_steps, alerts)
    pred: Prediction = baselines.trivial(view)
    return metrics.score_chain(pred, view).exact_f1


def report(incidents: list[Incident], schema: dict | None = None) -> dict:
    rows = {}
    for inc in incidents:
        res = ingest(inc)
        invalid = sum(1 for a in inc.alerts if ocsf.validate(ocsf.to_ocsf(a), schema)) if schema else None
        rows[inc.incident_id] = {
            "alerts": len(inc.alerts),
            "closed": res.closed,
            "open": len(res.open_alerts),
            "cards": len(res.cards),
            "ocsf_invalid": invalid,
            "coverage_all": round(step_coverage(inc, inc.alerts), 3),
            "coverage_open": round(step_coverage(inc, res.open_alerts), 3),
            "coverage_sev_medium": round(step_coverage(inc, [a for a in inc.alerts if a.severity >= 3]), 3),
            "coverage_sev_high": round(step_coverage(inc, [a for a in inc.alerts if a.severity >= 4]), 3),
            "trivial_exact_f1_all": round(_trivial_f1(inc, inc.alerts), 3),
            "trivial_exact_f1_open": round(_trivial_f1(inc, res.open_alerts), 3),
        }
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", type=Path, default=Path("data/camlds"))
    ap.add_argument("--split", choices=["dev", "test", "all"], default="dev")
    ap.add_argument("--schema", type=Path, default=Path("tests/fixtures/ocsf_1_10_0.json"))
    args = ap.parse_args(argv)
    schema = json.loads(args.schema.read_text(encoding="utf-8")) if args.schema.exists() else None
    incidents = [i for i in select(camlds.load_incidents(args.data), args.data, args.split) if i.alerts]
    print(json.dumps(report(incidents, schema), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
