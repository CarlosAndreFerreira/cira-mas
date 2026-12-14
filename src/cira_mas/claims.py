"""A deterministic gate on the agent's answer, run before scoring.

For each link of the chain:

| Check | On failure |
|---|---|
| Every cited id is in the scope (a card id stands for its alerts) | Id rejected, `not_in_scope` |
| The agent read the cited evidence before the claim: an `agent.read` of the alert, or of its card, with a lower ledger sequence than `agent.claim` | Id rejected, `not_read` |
| The earliest kept evidence of the link is not before that of the previous link with evidence | Link kept, labelled `order-unsupported` |
| Support for the technique | Label only: `detector`, `graph` or `model-only` |

A link left with no evidence is labelled `ungrounded`. The gate removes
nothing silently: the result keeps every link, its rejected ids with their
reason, and its labels. `GateResult.accepted()` is the answer the gated arm is
scored on: links that are not `ungrounded`, and the initial access only if an
accepted link names it.

Support:
- `detector`: a kept alert's rule carries the technique, or one with the
  same parent (the credit metrics give 0.5).
- `graph`: `graph_support` (optional, see `graph_support_from`) links the
  text or a CVE of a kept alert to the technique.
- `model-only`: neither. The model may still be right; the per-label
  precision in `metrics.by_support` says how often.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .ledger import Ledger
from .schema import Alert, ChainLink, Prediction, parent
from .scope import Scope

UNGROUNDED, ORDER = "ungrounded", "order-unsupported"
DETECTOR, GRAPH, MODEL_ONLY = "detector", "graph", "model-only"
NOT_IN_SCOPE, NOT_READ = "not_in_scope", "not_read"

GraphSupport = Callable[[str, list[Alert]], bool]


@dataclass
class GatedLink:
    technique: str
    cited: tuple[str, ...]
    kept: tuple[str, ...]
    rejected: dict[str, str]  # id -> reason
    support: str
    labels: tuple[str, ...] = ()

    @property
    def grounded(self) -> bool:
        return bool(self.kept)


@dataclass
class GateResult:
    prediction: Prediction
    links: list[GatedLink]
    read_checked: bool  # False without a ledger: the read check was skipped
    reads_logged: bool  # whether the ledger has any agent.read
    initial_access_accepted: bool = False
    notes: list[str] = field(default_factory=list)

    def accepted(self) -> Prediction:
        chain = [ChainLink(g.technique, g.kept) for g in self.links if g.grounded]
        ia = self.prediction.initial_access if self.initial_access_accepted else None
        return Prediction(self.prediction.incident_id, chain, ia, self.prediction.escalated)

    def to_json(self) -> dict:
        return {
            "incident": self.prediction.incident_id,
            "read_checked": self.read_checked,
            "reads_logged": self.reads_logged,
            "initial_access": self.prediction.initial_access,
            "initial_access_accepted": self.initial_access_accepted,
            "links": [{"technique": g.technique, "cited": list(g.cited), "kept": list(g.kept),
                       "rejected": g.rejected, "support": g.support, "labels": list(g.labels)}
                      for g in self.links],
            "notes": self.notes,
        }


def record_claim(ledger: Ledger, pred: Prediction) -> dict:
    """The answer as one `agent.claim` entry, after the agent's last call."""
    return ledger.append("agent.claim", {
        "incident": pred.incident_id, "escalated": pred.escalated, "initial_access": pred.initial_access,
        "chain": [{"technique": link.technique, "evidence": list(link.evidence)} for link in pred.chain],
    })


def reads_before_claim(entries: Iterable[dict]) -> tuple[set[str], bool]:
    """Ids read before the last `agent.claim` (all reads when there is no
    claim entry), and whether any read was logged at all."""
    entries = list(entries)
    claims = [e["seq"] for e in entries if e["kind"] == "agent.claim"]
    limit = claims[-1] if claims else float("inf")
    reads = [e for e in entries if e["kind"] == "agent.read"]
    return {i for e in reads if e["seq"] < limit for i in e["payload"]["ids"]}, bool(reads)


def _detector(technique: str, alerts: list[Alert]) -> bool:
    return any(t == technique or parent(t) == parent(technique) for a in alerts for t in a.rule_techniques)


def gate(pred: Prediction, scope: Scope, entries: Iterable[dict] | None,
         graph_support: GraphSupport | None = None) -> GateResult:
    """`entries` is the incident's ledger. None means the system has no
    ledger (the single-call baseline): then the read check is skipped and
    `read_checked` is False, so `grounded_read` is undefined, not zero."""
    read, logged = reads_before_claim(entries) if entries is not None else (set(), False)
    check_reads = entries is not None
    links: list[GatedLink] = []
    previous = None  # earliest kept evidence time of the last link that has any
    for link in pred.chain:
        kept, rejected, alerts = [], {}, []
        for ident in dict.fromkeys(link.evidence):
            members = scope.resolve(ident)
            if members is None:
                rejected[ident] = NOT_IN_SCOPE
                continue
            opened = ident in read or (ident in scope.alerts and scope.card_of.get(ident) in read)
            if check_reads and not opened:
                rejected[ident] = NOT_READ
                continue
            kept.append(ident)
            alerts.extend(scope.alerts[a] for a in members)
        labels = []
        if not kept:
            labels.append(UNGROUNDED)
            support = MODEL_ONLY
        elif _detector(link.technique, alerts):
            support = DETECTOR
        elif graph_support and graph_support(link.technique, alerts):
            support = GRAPH
        else:
            support = MODEL_ONLY
        if kept:
            first = min(scope.time_of(i) for i in kept)
            if previous is not None and first < previous:
                labels.append(ORDER)
            previous = first
        links.append(GatedLink(link.technique, tuple(link.evidence), tuple(kept), rejected, support, tuple(labels)))
    accepted = {g.technique for g in links if g.grounded}
    ia_ok = pred.initial_access is not None and pred.initial_access in accepted
    notes = [] if check_reads else ["no ledger: read check skipped, grounded_read undefined"]
    return GateResult(pred, links, check_reads, logged, ia_ok, notes)


CVE_TEXT = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def graph_support_from(graph: Any, top: int = 10, max_rules: int = 5) -> GraphSupport:
    """Graph support through the phase 2 tools: the technique (or its parent)
    is among the top hits of `search_techniques` for a kept alert's rule
    title, or `techniques_for_cve` maps a CVE named in its log to it.
    Lexical search missed 70% of rule descriptions in phase 2, so expect
    this label to be rare. Results are cached per rule title and CVE."""
    titles: dict[str, set[str]] = {}
    cves: dict[str, set[str]] = {}

    def hits(rows: list[dict]) -> set[str]:
        return {str(r.get("technique")) for r in rows if r.get("technique")}

    def support(technique: str, alerts: list[Alert]) -> bool:
        wanted = {technique, parent(technique)}
        for title in list(dict.fromkeys(a.description for a in alerts))[:max_rules]:
            if title not in titles:
                try:
                    titles[title] = hits(graph.search_techniques(title, limit=top)["results"])
                except ValueError:
                    titles[title] = set()
            if wanted & ({parent(t) for t in titles[title]} | titles[title]):
                return True
        for cve in dict.fromkeys(m.upper() for a in alerts for m in CVE_TEXT.findall(a.raw)):
            if cve not in cves:
                try:
                    cves[cve] = hits(graph.techniques_for_cve(cve)["results"])
                except ValueError:
                    cves[cve] = set()
            if wanted & ({parent(t) for t in cves[cve]} | cves[cve]):
                return True
        return False

    return support
