"""Phase 0 metrics. Standard library only, so results do not depend on a
numerical stack version.

Credit weights (1.0 exact, 0.5 same parent technique, 0.25 shared tactic) are
a design choice of this project, not a published standard. Report exact-match
numbers next to the hierarchical ones.
"""
from __future__ import annotations

import math
import random
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Iterable, Mapping, Sequence

from .schema import Incident, Prediction, parent

if TYPE_CHECKING:
    from .claims import GateResult

EXACT, PARENT, TACTIC = 1.0, 0.5, 0.25

TacticMap = Mapping[str, frozenset[str]]


def credit(pred: str, gold: str, tactics: TacticMap | None = None) -> float:
    if pred == gold:
        return EXACT
    if parent(pred) == parent(gold):
        return PARENT
    if tactics and tactics.get(pred, frozenset()) & tactics.get(gold, frozenset()):
        return TACTIC
    return 0.0


def _best(item: str, pool: Iterable[str], tactics: TacticMap | None) -> float:
    return max((credit(item, other, tactics) for other in pool), default=0.0)


@dataclass(frozen=True)
class ChainScore:
    precision: float
    recall: float
    f1: float
    exact_precision: float
    exact_recall: float
    exact_f1: float
    order: float  # share of gold steps recovered in the right order
    grounded: float  # share of predicted links that cite at least one real alert


def _f1(p: float, r: float) -> float:
    return 2 * p * r / (p + r) if p + r else 0.0


def _lcs(pred: Sequence[str], gold: Sequence[frozenset[str]]) -> int:
    prev = [0] * (len(gold) + 1)
    for p in pred:
        cur = [0]
        for j, g in enumerate(gold, 1):
            cur.append(prev[j - 1] + 1 if p in g else max(prev[j], cur[j - 1]))
        prev = cur
    return prev[-1]


def collapse(steps: Sequence[frozenset[str]]) -> list[frozenset[str]]:
    """Merge consecutive gold steps with identical technique sets.

    An attacker running `ls` five times is one link in the chain, not five.
    """
    out: list[frozenset[str]] = []
    for s in steps:
        if not out or out[-1] != s:
            out.append(s)
    return out


def score_chain(pred: Prediction, incident: Incident, tactics: TacticMap | None = None) -> ChainScore:
    gold = incident.gold_techniques
    predicted = list(dict.fromkeys(pred.techniques()))  # distinct, order kept
    pset = set(predicted)

    p = sum(_best(t, gold, tactics) for t in predicted) / len(predicted) if predicted else 0.0
    r = sum(_best(t, pset, tactics) for t in gold) / len(gold) if gold else 0.0
    ep = len(pset & gold) / len(pset) if pset else 0.0
    er = len(pset & gold) / len(gold) if gold else 0.0

    gold_seq = collapse([s.techniques for s in incident.gold_steps])
    order = _lcs(pred.techniques(), gold_seq) / len(gold_seq) if gold_seq else 0.0

    known = {a.alert_id for a in incident.alerts}
    grounded = (
        sum(1 for link in pred.chain if any(e in known for e in link.evidence)) / len(pred.chain)
        if pred.chain
        else 0.0
    )
    return ChainScore(p, r, _f1(p, r), ep, er, _f1(ep, er), order, grounded)


def link_credit(technique: str, incident: Incident, tactics: TacticMap | None = None) -> tuple[float, float]:
    """Hierarchical and exact credit of one predicted technique against the
    run's gold, as `by_support` counts it."""
    gold = incident.gold_techniques
    return _best(technique, gold, tactics), float(technique in gold)


def grounded_read(result: "GateResult") -> float | None:
    """Share of links with at least one cited id that is in the scope and was
    read before the claim. None for a system that read nothing through tools
    (the single-call baseline): undefined, not zero. Reported next to
    `grounded`, which is unchanged."""
    if not result.read_checked:
        return None
    if not result.links:
        return 0.0
    return sum(1 for g in result.links if g.grounded) / len(result.links)


def by_support(
    results: Iterable[tuple["GateResult", Incident]], tactics: TacticMap | None = None
) -> dict[str, dict[str, float | int]]:
    """Per support label: links, share of all links, and the precision of
    those links against gold (hierarchical credit and exact). Answers
    whether `model-only` links are worse, which the gate cannot say."""
    rows: dict[str, list[tuple[float, float]]] = defaultdict(list)
    for result, incident in results:
        gold = incident.gold_techniques
        for g in result.links:
            rows[g.support].append((_best(g.technique, gold, tactics), float(g.technique in gold)))
    total = sum(len(v) for v in rows.values())
    return {
        label: {"links": len(v), "share": len(v) / total,
                "precision": sum(h for h, _ in v) / len(v), "exact_precision": sum(e for _, e in v) / len(v)}
        for label, v in sorted(rows.items())
    }


def initial_access_credit(pred: Prediction, incident: Incident, tactics: TacticMap | None = None) -> float | None:
    """None when the incident has no labelled initial access (not scorable)."""
    gold = incident.gold_initial_access
    if not gold:
        return None
    if pred.initial_access is None:
        return 0.0
    return _best(pred.initial_access, gold, tactics)


# --- uncertainty ---------------------------------------------------------


def _binom_cdf(k: int, n: int, p: float) -> float:
    return sum(math.comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k + 1))


def _bisect(f: Callable[[float], float], lo: float, hi: float) -> float:
    for _ in range(100):
        mid = (lo + hi) / 2
        if f(mid) > 0:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def clopper_pearson(successes: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact binomial interval. Preferred over Wald/bootstrap at n < ~40."""
    if n == 0:
        return (0.0, 1.0)
    lo = 0.0 if successes == 0 else _bisect(
        lambda p: alpha / 2 - (1 - _binom_cdf(successes - 1, n, p)), 0.0, 1.0)
    hi = 1.0 if successes == n else _bisect(
        lambda p: _binom_cdf(successes, n, p) - alpha / 2, 0.0, 1.0)
    return (lo, hi)


def cluster_bootstrap(
    values: Mapping[str, float],
    cluster_of: Mapping[str, str],
    n_boot: int = 10_000,
    alpha: float = 0.05,
    seed: int = 0,
) -> tuple[float, float, float]:
    """Mean with a percentile interval, resampling whole clusters.

    CAM-LDS has 34 runs but only 7 scenarios; 18 runs are variants of
    scenario 1. Resampling runs would understate the uncertainty, so clusters
    (scenario families) are the resampling unit. With 7 clusters the interval
    is itself rough: report it as indicative and say so.
    """
    groups: dict[str, list[float]] = defaultdict(list)
    for key, v in values.items():
        groups[cluster_of[key]].append(v)
    names = sorted(groups)
    if not names:
        raise ValueError("no values")
    mean = sum(values.values()) / len(values)
    rng = random.Random(seed)
    stats: list[float] = []
    for _ in range(n_boot):
        sample = [v for _ in names for v in groups[rng.choice(names)]]
        stats.append(sum(sample) / len(sample))
    stats.sort()
    lo = stats[int(alpha / 2 * n_boot)]
    hi = stats[min(n_boot - 1, int((1 - alpha / 2) * n_boot))]
    return (mean, lo, hi)


def risk_coverage(confidences: Sequence[float], correct: Sequence[bool]) -> list[tuple[float, float]]:
    """(coverage, risk) points, answering the most confident cases first.

    Risk is the error rate among answered cases. This is the curve the
    escalation gate is judged on: a useful gate keeps risk low as coverage
    grows.
    """
    order = sorted(range(len(confidences)), key=lambda i: -confidences[i])
    points, errors = [], 0
    for rank, i in enumerate(order, 1):
        errors += 0 if correct[i] else 1
        points.append((rank / len(order), errors / rank))
    return points
