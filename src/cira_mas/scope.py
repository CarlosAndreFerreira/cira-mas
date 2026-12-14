"""What the agent may read about one incident, fixed before it starts.

The scope is the open evidence cards from `ingest`, plus the closed alerts as
a separate tier, grouped into cards the same way: closure cost coverage in 4
of 20 dev runs, so closed alerts stay queryable. Nothing outside the scope
can be read through the agent tools, and nothing outside it counts as
evidence for a claim.

The time window is the loader's, which comes from ground truth (see
`camlds.load_alerts`). It gives the agent a correlation stage it does not
have, and every result that uses a scope must say so.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime

from .ingest import Card, IngestResult, build_cards, ingest
from .ledger import Ledger
from .schema import Alert, Incident

OPEN, CLOSED = "open", "closed"


@dataclass
class Scope:
    incident_id: str
    cards: dict[str, Card]
    tier: dict[str, str]  # card id -> open | closed
    alerts: dict[str, Alert]
    card_of: dict[str, str]  # alert id -> card id
    window: tuple[datetime, datetime] | None
    hosts: tuple[str, ...]
    digest: str = field(default="")

    def resolve(self, ident: str) -> tuple[str, ...] | None:
        """Alert ids an id stands for: a card's alerts, an alert itself, or
        None when the id is not in the scope."""
        if ident in self.cards:
            return self.cards[ident].alert_ids
        if ident in self.alerts:
            return (ident,)
        return None

    def time_of(self, ident: str) -> datetime | None:
        if ident in self.cards:
            return self.cards[ident].first
        if ident in self.alerts:
            return self.alerts[ident].timestamp
        return None

    def summary(self) -> dict:
        return {
            "incident": self.incident_id,
            "window": [t.isoformat() for t in self.window] if self.window else None,
            "window_source": "ground truth (loader window), standing in for a correlation stage",
            "hosts": list(self.hosts),
            "cards": [
                {"id": c.card_id, "tier": self.tier[c.card_id], "host": c.host, "source": c.source,
                 "rule": c.rule_id, "first": c.first.isoformat(), "last": c.last.isoformat(), "count": c.count}
                for c in self.cards.values()
            ],
            "alerts": {OPEN: sum(c.count for k, c in self.cards.items() if self.tier[k] == OPEN),
                       CLOSED: sum(c.count for k, c in self.cards.items() if self.tier[k] == CLOSED)},
            "hash": self.digest,
        }


def _digest(incident_id: str, cards: dict[str, Card], tier: dict[str, str]) -> str:
    body = {"incident": incident_id,
            "cards": sorted([k, tier[k], sorted(c.alert_ids)] for k, c in cards.items())}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_scope(incident: Incident, result: IngestResult | None = None) -> Scope:
    result = result or ingest(incident)
    cards: dict[str, Card] = {}
    tier: dict[str, str] = {}
    for name, group in ((OPEN, result.cards), (CLOSED, build_cards(result.closed_alerts))):
        for card in group:
            cards[card.card_id] = card
            tier[card.card_id] = name
    alerts = {a.alert_id: a for a in incident.alerts}
    card_of = {a: k for k, c in cards.items() for a in c.alert_ids}
    times = [a.timestamp for a in incident.alerts]
    return Scope(
        incident_id=incident.incident_id, cards=cards, tier=tier, alerts=alerts, card_of=card_of,
        window=(min(times), max(times)) if times else None,
        hosts=tuple(sorted({a.host for a in incident.alerts})),
        digest=_digest(incident.incident_id, cards, tier),
    )


def record(scope: Scope, ledger: Ledger) -> dict:
    """One `scope` entry, written before the agent's first call."""
    return ledger.append("scope", scope.summary())
