"""Deterministic ingestion: closure of known-benign alerts, then evidence cards.

No model on this path. Closure rules name a reason and are counted; closed
alerts are summarised in the ledger, never silently dropped.
"""
from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Callable

from .ledger import Ledger
from .schema import Alert, Incident

BURST_GAP = timedelta(minutes=5)

# --- cheap benign closure --------------------------------------------------
# Each rule closes alerts that are not evidence about an attacker, for a
# reason that can be stated without looking at the incident. Severity is
# deliberately not a closure rule: see ingest_report for what a severity
# filter would cost.


def _ids_copy(a: Alert) -> bool:
    # Wazuh re-reading Suricata's fast.log: the same detections arrive with
    # full fields through eve.json.
    return a.source == "wazuh" and a.origin.endswith("suricata/fast.log")


def _engine_event(a: Alert) -> bool:
    # Suricata sids 2200000-2299999 are decoder/stream/app-layer anomalies
    # raised by the engine itself, not signatures.
    return a.source == "suricata" and a.rule_id.isdigit() and 2_200_000 <= int(a.rule_id) < 2_300_000


def _config_assessment(a: Alert) -> bool:
    return a.source == "wazuh" and (a.origin in ("sca", "rootcheck") or "sca" in a.groups)


def _monitoring_health(a: Alert) -> bool:
    return a.source == "wazuh" and a.origin.startswith("wazuh-")


CLOSURE_RULES: tuple[tuple[str, Callable[[Alert], bool]], ...] = (
    ("ids_copy", _ids_copy),
    ("suricata_engine_event", _engine_event),
    ("config_assessment", _config_assessment),
    ("monitoring_health", _monitoring_health),
)


def closure_reason(alert: Alert) -> str | None:
    return next((name for name, rule in CLOSURE_RULES if rule(alert)), None)


# --- evidence cards ---------------------------------------------------------


@dataclass
class Card:
    """One burst of one detection rule on one host: what a reader needs to
    cite it, without the repeats."""

    card_id: str
    source: str
    host: str
    rule_id: str
    title: str
    severity: int
    techniques: tuple[str, ...]
    first: datetime
    last: datetime
    count: int
    entities: dict[str, list[tuple[str, int]]] = field(default_factory=dict)  # kind -> top values
    samples: list[dict] = field(default_factory=list)  # up to 3 alerts, id + raw
    alert_ids: tuple[str, ...] = ()

    def to_json(self) -> dict:
        out = asdict(self)
        out["first"], out["last"] = self.first.isoformat(), self.last.isoformat()
        del out["alert_ids"]  # ids stay resolvable through the samples and the raw archive
        return out


def _card(group: list[Alert], top: int = 5, samples: int = 3) -> Card:
    a = group[0]
    key = f"{a.source}|{a.host}|{a.rule_id}|{a.timestamp.isoformat()}"
    values: dict[str, Counter] = {}
    for alert in group:
        for kind, value in alert.entities:
            values.setdefault(kind, Counter())[value] += 1
    step = max(1, len(group) // samples)
    return Card(
        card_id="card:" + hashlib.sha1(key.encode()).hexdigest()[:12],
        source=a.source, host=a.host, rule_id=a.rule_id, title=a.description,
        severity=max(x.severity for x in group),
        techniques=tuple(dict.fromkeys(t for x in group for t in x.rule_techniques)),
        first=a.timestamp, last=group[-1].timestamp, count=len(group),
        entities={k: c.most_common(top) for k, c in values.items()},
        samples=[{"alert_id": x.alert_id, "raw": x.raw[:400]} for x in group[::step][:samples]],
        alert_ids=tuple(x.alert_id for x in group),
    )


def build_cards(alerts: list[Alert], gap: timedelta = BURST_GAP) -> list[Card]:
    """Group by (source, host, rule); split a group where the rule is silent
    for longer than `gap`, so a rule that fires during reconnaissance and
    again an hour later yields two cards and the timeline survives."""
    groups: dict[tuple[str, str, str], list[list[Alert]]] = {}
    for a in sorted(alerts, key=lambda x: (x.timestamp, x.alert_id)):
        bursts = groups.setdefault((a.source, a.host, a.rule_id), [])
        if bursts and a.timestamp - bursts[-1][-1].timestamp <= gap:
            bursts[-1].append(a)
        else:
            bursts.append([a])
    cards = [_card(b) for bursts in groups.values() for b in bursts]
    return sorted(cards, key=lambda c: (c.first, c.card_id))


@dataclass
class IngestResult:
    cards: list[Card]
    open_alerts: list[Alert]
    closed: dict[str, int]  # reason -> alerts closed
    # Closed is not deleted: a later stage may still look these up by
    # endpoint (an engine anomaly on port 4444 is weak evidence, not none).
    closed_alerts: list[Alert] = field(default_factory=list)

    @property
    def n_closed(self) -> int:
        return sum(self.closed.values())


def ingest(incident: Incident, ledger: Ledger | None = None) -> IngestResult:
    closed: Counter = Counter()
    closed_rules: dict[str, Counter] = {}
    open_alerts, closed_alerts = [], []
    for a in incident.alerts:
        reason = closure_reason(a)
        if reason:
            closed[reason] += 1
            closed_rules.setdefault(reason, Counter())[f"{a.source}:{a.rule_id}"] += 1
            closed_alerts.append(a)
        else:
            open_alerts.append(a)
    result = IngestResult(build_cards(open_alerts), open_alerts, dict(closed), closed_alerts)
    if ledger:
        at = incident.alerts[-1].timestamp if incident.alerts else None
        ledger.append("ingest.summary", {
            "incident": incident.incident_id, "alerts": len(incident.alerts),
            "open": len(open_alerts), "cards": len(result.cards),
            "closed": {r: {"alerts": n, "rules": dict(closed_rules[r].most_common(20))}
                       for r, n in closed.items()},
        }, at)
        for card in result.cards:
            ledger.append("ingest.card", card.to_json(), card.last)
    return result
