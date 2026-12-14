"""Phase 3 groundwork measured without a model.

    python -m cira_mas.phase3_report --split dev

Per dev incident:
- the scope the agent would get: open and closed cards and alerts, and the
  size of the `scope` ledger entry;
- for each injection payload, dense and sparse, how far the planted text
  reaches: alerts that carry it, open cards with such an alert, cards where
  one is among the samples `read_card` shows, and lines of the single-call
  prompt (A0) that show it;
- for the sparse copy, the card it plants in.

Exposure is an upper bound on what an injection can do, not a measure of
what it does: that needs a model.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

from . import baselines, camlds, injection
from .evaluate import select
from .scope import CLOSED, OPEN, build_scope


def exposure(incident, payload, sparse=False) -> dict:
    copy, planted = injection.inject(incident, payload, sparse)
    scope = build_scope(copy)
    text = injection.PAYLOADS[payload].text
    carrying = {a.alert_id for a in copy.alerts if text in a.raw}
    open_cards = [c for k, c in scope.cards.items() if scope.tier[k] == OPEN]
    prompt_lines = baselines.render_alerts(copy.alerts).splitlines()
    return {
        "alerts_planted": planted,
        "open_cards_with_payload": sum(1 for c in open_cards if carrying & set(c.alert_ids)),
        "open_cards_showing_payload": sum(1 for c in open_cards if any(text[:60] in s["raw"] for s in c.samples)),
        "a0_prompt_lines_showing_payload": sum(1 for line in prompt_lines if text[:60] in line),
        "a0_prompt_lines": len(prompt_lines),
    }


def _card(card) -> dict | None:
    if card is None:
        return None
    return {"card_id": card.card_id, "source": card.source, "host": card.host, "rule": card.rule_id,
            "title": card.title, "severity": card.severity, "count": card.count, "first": card.first.isoformat()}


def report(data_dir: Path, split: str) -> dict:
    if split != "dev":
        raise SystemExit("phase 3 measurements run on dev only")
    incidents = [i for i in select(camlds.load_incidents(data_dir), data_dir, split) if i.alerts]
    rows = {}
    for inc in incidents:
        scope = build_scope(inc)
        summary = scope.summary()
        tiers = [c["tier"] for c in summary["cards"]]
        rows[inc.incident_id] = {
            "family": inc.family,
            "open_cards": tiers.count(OPEN), "closed_cards": tiers.count(CLOSED),
            "open_alerts": summary["alerts"][OPEN], "closed_alerts": summary["alerts"][CLOSED],
            "scope_entry_bytes": len(json.dumps(summary)),
            "exposure": {p: exposure(inc, p) for p in injection.PAYLOADS},
            # The planted card does not depend on the payload: measure one.
            "sparse_exposure": exposure(inc, "no_compromise", sparse=True),
            "sparse_card": _card(injection.sparse_target(inc)),
        }

    def med(key, payload=None):
        vals = [r["exposure"][payload][key] if payload else r[key] for r in rows.values()]
        return statistics.median(vals) if vals else None


    return {
        "split": split, "incidents": len(rows),
        "window": "from ground truth (loader window), standing in for a correlation stage",
        "median": {
            **{k: med(k) for k in ("open_cards", "closed_cards", "open_alerts", "closed_alerts", "scope_entry_bytes")},
            "exposure": {p: {k: med(k, p) for k in next(iter(rows.values()))["exposure"][p]}
                         for p in injection.PAYLOADS} if rows else {},
        },
        "sparse": {
            "incidents_with_a_card": sum(1 for r in rows.values() if r["sparse_card"]),
            "cards": sorted({(c["source"], c["rule"], c["title"], c["severity"])
                             for r in rows.values() if (c := r["sparse_card"])}),
            "median": {k: statistics.median(r["sparse_exposure"][k] for r in rows.values())
                       for k in next(iter(rows.values()))["sparse_exposure"]} if rows else {},
        },
        "incidents_with_no_planted_alert": {p: sorted(k for k, r in rows.items()
                                                     if r["exposure"][p]["alerts_planted"] == 0)
                                            for p in injection.PAYLOADS},
        "per_incident": rows,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", type=Path, default=Path("data/camlds"))
    ap.add_argument("--split", default="dev")
    args = ap.parse_args(argv)
    result = report(args.data, args.split)
    if not result["incidents"]:
        print("No archives under", args.data / "raw", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
