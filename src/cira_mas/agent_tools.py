"""The agent's tools: read the scope of one incident, and query the graph.

Every call writes to the ledger what it returned, so a claim can later be
checked against what the agent actually read:

- `agent.list`: card ids a listing showed. Seeing an id in a list is not
  reading it, and does not support a claim.
- `agent.read`: the card or alert the agent opened.
- `agent.out_of_scope`: a request for an id that is not in the scope. It is
  refused, not hidden. In CAM-LDS this mostly catches invented ids; with real
  data it would also catch other incidents.
- `agent.graph`: a graph tool call, its arguments and the techniques it
  returned.

All tools return the envelope of the graph tools:
`{"tool", "found", "results", "reason"}`, with a reason whenever nothing is
found. Filters are plain values compared in Python, so text from a log cannot
change what is asked.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from .kg_tools import TOOLS as GRAPH_TOOLS
from .kg_tools import InvalidArgument, _envelope
from .ledger import Ledger
from .scope import CLOSED, OPEN, Scope

MAX_LIST = 50


def _time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        raise InvalidArgument(f"not an ISO time: {value!r}") from None


class AgentTools:
    def __init__(self, scope: Scope, ledger: Ledger, graph: Any | None = None):
        self.scope, self.ledger, self.graph = scope, ledger, graph

    def _refuse(self, tool: str, ident: str) -> dict:
        self.ledger.append("agent.out_of_scope", {"tool": tool, "id": ident})
        return _envelope(tool, [], f"{ident!r} is not in the scope of incident {self.scope.incident_id}")

    def list_cards(self, tier: str = OPEN, host: str | None = None, text: str | None = None,
                   technique: str | None = None, start: str | None = None, end: str | None = None,
                   limit: int = MAX_LIST) -> dict:
        """Cards of the scope in time order, filtered by tier, host, words in
        the rule title, a detector technique tag, or a time range."""
        if tier not in (OPEN, CLOSED):
            raise InvalidArgument(f"tier must be {OPEN!r} or {CLOSED!r}, not {tier!r}")
        lo, hi = _time(start), _time(end)
        words = str(text).lower() if text else None
        rows = []
        for card in self.scope.cards.values():
            if self.scope.tier[card.card_id] != tier:
                continue
            if host and card.host != host:
                continue
            if words and words not in card.title.lower():
                continue
            if technique and technique not in card.techniques:
                continue
            if (lo and card.last < lo) or (hi and card.first > hi):
                continue
            rows.append({"card_id": card.card_id, "host": card.host, "source": card.source, "rule": card.rule_id,
                         "title": card.title, "severity": card.severity, "techniques": list(card.techniques),
                         "first": card.first.isoformat(), "last": card.last.isoformat(), "count": card.count})
        shown = rows[:max(1, min(int(limit), MAX_LIST))]
        self.ledger.append("agent.list", {"tool": "list_cards", "ids": [r["card_id"] for r in shown],
                                          "matched": len(rows)})
        out = _envelope("list_cards", shown, f"no {tier} card matches the filter")
        out["matched"] = len(rows)
        return out

    def read_card(self, card_id: str) -> dict:
        """One card: rule, host, time span, count, top entity values and up
        to three sample alerts with their raw log."""
        card = self.scope.cards.get(str(card_id))
        if card is None:
            return self._refuse("read_card", str(card_id))
        self.ledger.append("agent.read", {"tool": "read_card", "ids": [card.card_id]})
        return _envelope("read_card", [{**card.to_json(), "tier": self.scope.tier[card.card_id]}])

    def read_alert(self, alert_id: str) -> dict:
        """One alert with every field the detector gave it."""
        alert = self.scope.alerts.get(str(alert_id))
        if alert is None:
            return self._refuse("read_alert", str(alert_id))
        self.ledger.append("agent.read", {"tool": "read_alert", "ids": [alert.alert_id]})
        card = self.scope.card_of.get(alert.alert_id)
        return _envelope("read_alert", [{
            "alert_id": alert.alert_id, "time": alert.timestamp.isoformat(), "host": alert.host,
            "source": alert.source, "rule": alert.rule_id, "title": alert.description,
            "severity": alert.severity, "techniques": list(alert.rule_techniques), "raw": alert.raw,
            "origin": alert.origin, "entities": [list(e) for e in alert.entities],
            "card_id": card, "tier": self.scope.tier.get(card) if card else None,
        }])

    def graph_tool(self, name: str, **kwargs: Any) -> dict:
        """Call one of the six graph tools unchanged, and log it."""
        if name not in GRAPH_TOOLS:
            raise InvalidArgument(f"unknown graph tool {name!r}")
        if self.graph is None:
            out = _envelope(name, [], "the graph is not available in this run")
        else:
            try:
                out = getattr(self.graph, name)(**kwargs)
            except InvalidArgument as exc:
                out = _envelope(name, [], str(exc))
        techniques = sorted({str(r.get("technique") or r.get("id")) for r in out["results"]
                             if r.get("technique") or str(r.get("id", "")).startswith("T")})
        self.ledger.append("agent.graph", {"tool": name, "args": kwargs, "found": out["found"],
                                           "techniques": techniques})
        return out
