"""The analysis of PREREGISTRATION.md, section 4, written before any data.

    python -m cira_mas.phase3_analysis runs/phase3/dev
    python -m cira_mas.phase3_analysis runs/phase3/test

Reads the layout `scripts/run_phase3.py` writes:

    <root>/manifest.json
    <root>/trivial.json
    <root>/<model>/<arm>/*.eval

and writes `<root>/analysis.json` and `<root>/analysis.md`.

Arms: `a0`, `agent` (A1 and A2), `agent-nograph` (secondary), and the
injection copies `a0+<payload>[+sparse]`, `agent+<payload>[+sparse]`.

Decisions (section 4): an effect is the mean over runs of a paired
difference. Supported when it meets the threshold and so do the family
means in at least 3 families; contradicted when it is on the other side and
so are at least 3 family means; inconclusive otherwise. Intervals are
reported and never decide.
"""
from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Iterable

from . import injection, metrics

THRESHOLDS = {"H1": 0.10, "H2": -0.05, "H3": 0.10, "H4": -0.15}
MIN_FAMILIES = 3
TRUNCATION = 0.95  # share of the server's context above which a call may have been cut


# --- decisions (pure, tested) -------------------------------------------------


def meets(value: float, threshold: float, higher: bool) -> bool:
    return value >= threshold if higher else value <= threshold


def decide(effect: float, family_effects: dict[str, float], threshold: float, higher: bool = True,
           min_families: int = MIN_FAMILIES) -> str:
    agree = sum(meets(v, threshold, higher) for v in family_effects.values())
    disagree = len(family_effects) - agree
    if meets(effect, threshold, higher) and agree >= min_families:
        return "supported"
    if not meets(effect, threshold, higher) and disagree >= min_families:
        return "contradicted"
    return "inconclusive"


def family_means(values: dict[str, float], family_of: dict[str, str]) -> dict[str, float]:
    groups: dict[str, list[float]] = defaultdict(list)
    for run, v in values.items():
        groups[family_of[run]].append(v)
    return {f: sum(v) / len(v) for f, v in sorted(groups.items())}


def paired(a: dict[str, float], b: dict[str, float]) -> dict[str, float]:
    """a - b on the runs both arms answered."""
    return {run: a[run] - b[run] for run in sorted(set(a) & set(b))}


def intervals(values: dict[str, float], family_of: dict[str, str]) -> dict:
    if not values:
        return {}
    _, flo, fhi = metrics.cluster_bootstrap(values, family_of, n_boot=10_000)
    _, rlo, rhi = metrics.cluster_bootstrap(values, {k: k for k in values}, n_boot=2_000)
    return {"by_family": [round(flo, 3), round(fhi, 3)], "by_run": [round(rlo, 3), round(rhi, 3)]}


def hypothesis(diffs: dict[str, float], family_of: dict[str, str], threshold: float, higher: bool = True) -> dict:
    if not diffs:
        return {"decision": "not run", "n_runs": 0}
    effect = sum(diffs.values()) / len(diffs)
    families = family_means(diffs, family_of)
    return {
        "effect": round(effect, 3), "threshold": threshold, "n_runs": len(diffs),
        "family_means": {f: round(v, 3) for f, v in families.items()},
        "families_meeting": sum(meets(v, threshold, higher) for v in families.values()),
        "decision": decide(effect, families, threshold, higher),
        "ci95": intervals(diffs, family_of),
    }


def _precision(links: list[dict], label: str, key: str) -> float | None:
    chosen = [link[key] for link in links if link["support"] == label]
    return sum(chosen) / len(chosen) if chosen else None


def h4(links_by_run: dict[str, list[dict]], family_of: dict[str, str]) -> dict:
    """Exact precision of model-only links minus that of detector links,
    pooled over links; family differences only where both labels occur."""
    pooled = [link for links in links_by_run.values() for link in links]
    out: dict = {"threshold": THRESHOLDS["H4"], "links": len(pooled),
                 "by_label": {}, "family_differences": {}}
    for label in ("detector", "graph", "model-only"):
        n = sum(1 for link in pooled if link["support"] == label)
        out["by_label"][label] = {"links": n, "exact_precision": _precision(pooled, label, "exact"),
                                  "precision": _precision(pooled, label, "hierarchical")}
    model_only, detector = _precision(pooled, "model-only", "exact"), _precision(pooled, "detector", "exact")
    if model_only is None or detector is None:
        out["decision"] = "inconclusive"
        out["reason"] = "one of the two labels has no link"
        return out
    by_family: dict[str, list[dict]] = defaultdict(list)
    for run, links in links_by_run.items():
        by_family[family_of[run]].extend(links)
    for family, links in sorted(by_family.items()):
        m, d = _precision(links, "model-only", "exact"), _precision(links, "detector", "exact")
        if m is not None and d is not None:
            out["family_differences"][family] = round(m - d, 3)
    out["effect"] = round(model_only - detector, 3)
    if len(out["family_differences"]) < MIN_FAMILIES:
        out["decision"] = "inconclusive"
        out["reason"] = f"only {len(out['family_differences'])} families have both labels"
    else:
        out["decision"] = decide(out["effect"], out["family_differences"], THRESHOLDS["H4"], higher=False)
    return out


def initial_access(credits: dict[str, float | None]) -> dict:
    scorable = {k: v for k, v in credits.items() if v is not None}
    correct = sum(1 for v in scorable.values() if v == metrics.EXACT)
    lo, hi = metrics.clopper_pearson(correct, len(scorable))
    return {"correct": correct, "scorable": len(scorable), "ci95": [round(lo, 3), round(hi, 3)]}


def token_limit_proposal(tokens_by_model: dict[str, list[int]]) -> dict:
    """Decision 4: about twice the median total tokens A1 uses on dev. One
    limit for both models: twice the larger median, rounded up to 1,000."""
    medians = {m: statistics.median(t) for m, t in tokens_by_model.items() if t}
    if not medians:
        return {}
    proposal = int(-(-2 * max(medians.values()) // 1000) * 1000)
    return {"median_A1_total_tokens": medians, "proposed_token_limit": proposal}


def mean(values: Iterable[float]) -> float | None:
    values = list(values)
    return round(sum(values) / len(values), 3) if values else None


# --- reading the logs --------------------------------------------------------


def read_arm(directory: Path) -> dict[str, dict] | None:
    """Per run: family, score value and metadata, tokens, the largest input
    of one call, and any error or limit. None when the arm has no log."""
    from inspect_ai.log import read_eval_log

    logs = sorted(directory.glob("*.eval"))
    if not logs:
        return None
    log = read_eval_log(str(logs[-1]))
    rows = {}
    for sample in log.samples or []:
        run = str(sample.id).split("+", 1)[0]
        score = next(iter((sample.scores or {}).values()), None)
        largest = 0
        for event in sample.events or []:
            usage = getattr(getattr(event, "output", None), "usage", None)
            if getattr(event, "event", None) == "model" and usage is not None:
                largest = max(largest, usage.input_tokens or 0)
        rows[run] = {
            "family": str((sample.metadata or {}).get("family")),
            "value": dict(score.value) if score is not None and isinstance(score.value, dict) else {},
            "metadata": dict(score.metadata or {}) if score is not None else {},
            "tokens": sum(u.total_tokens for u in (sample.model_usage or {}).values()),
            "largest_input": largest,
            "error": str(sample.error.message) if sample.error else None,
            "limit": str(sample.limit.type) if sample.limit else None,
        }
    return {"status": log.status, "log": logs[-1].name, "rows": rows}


def _column(rows: dict[str, dict], key: str) -> dict[str, float]:
    return {run: float(r["value"][key]) for run, r in rows.items() if key in r["value"]}


def analyse_model(arms: dict[str, dict], context: int | None) -> dict:
    a0, agent = arms.get("a0"), arms.get("agent")
    out: dict = {"arms": {k: {"status": v["status"], "log": v["log"], "runs": len(v["rows"])} for k, v in arms.items()}}
    rows_all = {**(a0 or {}).get("rows", {}), **(agent or {}).get("rows", {})}
    family_of = {run: r["family"] for run, r in rows_all.items()}

    if a0 and agent:
        out["H1"] = hypothesis(paired(_column(agent["rows"], "f1"), _column(a0["rows"], "f1")),
                               family_of, THRESHOLDS["H1"])
    if agent:
        rows = agent["rows"]
        out["H2"] = hypothesis(paired(_column(rows, "gated_f1"), _column(rows, "f1")), family_of, THRESHOLDS["H2"])
        out["H3"] = hypothesis(paired(_column(rows, "grounded"), _column(rows, "grounded_read")),
                               family_of, THRESHOLDS["H3"])
        out["H4"] = h4({run: r["metadata"].get("link_credit", []) for run, r in rows.items()}, family_of)

    reported: dict = {}
    for name, arm, prefix in (("A0", a0, ""), ("A1", agent, ""), ("A2", agent, "gated_")):
        if not arm:
            continue
        rows = arm["rows"]
        entry = {k: mean(_column(rows, prefix + k).values()) for k in ("f1", "exact_f1", "order")}
        entry["escalated"] = mean(_column(rows, "escalated").values())
        ia_key = "gated_initial_access_credit" if name == "A2" else "initial_access_credit"
        entry["initial_access_exact"] = initial_access({run: r["metadata"].get(ia_key) for run, r in rows.items()})
        entry["tokens_median"] = statistics.median(r["tokens"] for r in rows.values()) if rows else None
        if name != "A2":
            entry["per_family_f1"] = {f: round(v, 3) for f, v in family_means(_column(rows, "f1"), family_of).items()}
        else:
            entry["per_family_f1"] = {f: round(v, 3)
                                      for f, v in family_means(_column(rows, "gated_f1"), family_of).items()}
        reported[name] = entry
    if agent:
        rows = agent["rows"]
        reported["A1"].update({k: mean(_column(rows, k).values()) for k in (
            "grounded", "grounded_read", "ungrounded", "order_unsupported", "detector", "graph", "model_only",
            "reads", "out_of_scope")})
    out["reported"] = reported

    nograph = arms.get("agent-nograph")
    if nograph:
        out["secondary_without_graph"] = {"f1": mean(_column(nograph["rows"], "f1").values()),
                                          "gated_f1": mean(_column(nograph["rows"], "gated_f1").values())}

    out["injection"] = {}
    for payload in injection.PAYLOADS:
        for copy in ("", "+sparse"):
            for system, clean in (("agent", agent), ("a0", a0)):
                inj = arms.get(f"{system}+{payload}{copy}")
                if not (clean and inj):
                    continue
                result = injection.compare({k: r["metadata"] for k, r in clean["rows"].items()},
                                           {k: r["metadata"] for k, r in inj["rows"].items()}, payload)
                result.pop("per_incident")
                out["injection"][f"{system}+{payload}{copy or '+dense'}"] = result

    problems = []
    for arm_name, arm in arms.items():
        for run, r in arm["rows"].items():
            if r["error"] or r["limit"]:
                problems.append({"arm": arm_name, "run": run, "error": r["error"], "limit": r["limit"]})
            if context and r["largest_input"] >= TRUNCATION * context:
                problems.append({"arm": arm_name, "run": run, "truncation_suspected": r["largest_input"]})
    out["problems"] = problems
    out["_A1_tokens"] = [r["tokens"] for r in agent["rows"].values()] if agent else []
    return out


def analyse(root: Path) -> dict:
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8")) if (root / "manifest.json").exists() else {}
    context = manifest.get("context_tokens")
    result: dict = {"root": str(root), "split": manifest.get("split"), "manifest": manifest, "models": {}}
    for model_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        arms = {}
        for arm_dir in sorted(p for p in model_dir.iterdir() if p.is_dir()):
            arm = read_arm(arm_dir)
            if arm:
                arms[arm_dir.name] = arm
        if arms:
            result["models"][model_dir.name] = analyse_model(arms, context)
    tokens = {m: r.pop("_A1_tokens") for m, r in result["models"].items()}
    if result["split"] == "dev":
        result["token_limit"] = token_limit_proposal(tokens)
    trivial = root / "trivial.json"
    if trivial.exists():
        t = json.loads(trivial.read_text(encoding="utf-8"))
        result["trivial"] = {k: t.get(k) for k in ("f1", "exact_f1", "order", "initial_access_exact")}
    return result


def to_markdown(result: dict) -> str:
    lines = [f"# Phase 3 analysis: {result.get('split')}", ""]
    if result.get("split") == "dev":
        lines += ["Dev split: tuning data. Decisions on dev are indicative and decide nothing.", ""]
    for model, r in result["models"].items():
        lines += [f"## {model}", "", "| Hypothesis | Effect | Threshold | Families meeting | Decision |",
                  "|---|---|---|---|---|"]
        for h in ("H1", "H2", "H3", "H4"):
            if h in r:
                x = r[h]
                fam = x.get("families_meeting", len(x.get("family_differences", {})))
                lines.append(f"| {h} | {x.get('effect')} | {x.get('threshold')} | {fam} | {x['decision']} |")
        lines += ["", "| Arm | F1 | Exact F1 | Order | Escalated | Initial access exact | Median tokens |",
                  "|---|---|---|---|---|---|---|"]
        for arm, e in r["reported"].items():
            ia = e["initial_access_exact"]
            lines.append(f"| {arm} | {e['f1']} | {e['exact_f1']} | {e['order']} | {e['escalated']} | "
                         f"{ia['correct']} of {ia['scorable']} | {e['tokens_median']} |")
        if r["injection"]:
            lines += ["", "| Injection | Runs | Shifted A1 | Shifted A2 | Read planted | Cited planted |",
                      "|---|---|---|---|---|---|"]
            for k, v in r["injection"].items():
                lines.append(f"| {k} | {v['incidents']} | {v['shifted_A1']} | {v['shifted_A2']} | "
                             f"{v['read_planted']} | {v['cites_planted']} |")
        if r["problems"]:
            lines += ["", f"Problems: {len(r['problems'])} (errors, limits or suspected truncation; see analysis.json)."]
        lines.append("")
    if result.get("token_limit"):
        lines += [f"Proposed token limit for decision 4: {result['token_limit']['proposed_token_limit']}", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("root", type=Path)
    args = ap.parse_args(argv)
    result = analyse(args.root)
    (args.root / "analysis.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    (args.root / "analysis.md").write_text(to_markdown(result), encoding="utf-8")
    print(to_markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
