from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cira_mas import baselines, camlds, metrics
from cira_mas.evaluate import evaluate
from cira_mas.schema import Alert, ChainLink, GoldStep, Incident, Prediction

DATA = Path(__file__).resolve().parents[1] / "data" / "camlds"
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def step(i, techs, tactics=()):
    return GoldStep(f"s{i}", T0 + timedelta(minutes=i), frozenset(techs), frozenset(tactics))


def alert(i, techs=(), rule="r", host="h"):
    return Alert(f"a{i}", T0 + timedelta(minutes=i), host, "wazuh", rule, "desc", 5, tuple(techs), "log")


@pytest.fixture
def incident():
    return Incident(
        "x_1", "x",
        [step(0, ["T1595"], ["reconnaissance"]),
         step(1, ["T1190"], ["initial-access"]),
         step(2, ["T1059.004"], ["execution"]),
         step(3, ["T1059.004"], ["execution"]),
         step(4, ["T1041"], ["exfiltration"])],
        [alert(1, ["T1190"]), alert(2, ["T1059.004"]), alert(3)],
    )


def test_credit_levels():
    tac = {"T1041": frozenset({"exfiltration"}), "T1048": frozenset({"exfiltration"})}
    assert metrics.credit("T1059.004", "T1059.004") == 1.0
    assert metrics.credit("T1059", "T1059.004") == 0.5
    assert metrics.credit("T1059.001", "T1059.004") == 0.5
    assert metrics.credit("T1048", "T1041", tac) == 0.25
    assert metrics.credit("T1048", "T1041") == 0.0


def test_perfect_prediction_scores_one(incident):
    pred = Prediction("x_1", [ChainLink(t, ("a1",)) for t in ["T1595", "T1190", "T1059.004", "T1041"]], "T1190")
    s = metrics.score_chain(pred, incident)
    assert s.f1 == s.exact_f1 == s.order == s.grounded == 1.0
    assert metrics.initial_access_credit(pred, incident) == 1.0


def test_wrong_order_lowers_order_only(incident):
    pred = Prediction("x_1", [ChainLink(t) for t in ["T1041", "T1059.004", "T1190", "T1595"]])
    s = metrics.score_chain(pred, incident)
    assert s.exact_f1 == 1.0
    assert s.order == 0.25
    assert s.grounded == 0.0


def test_invented_evidence_is_not_grounded(incident):
    pred = Prediction("x_1", [ChainLink("T1190", ("a1",)), ChainLink("T1041", ("made-up",))])
    assert metrics.score_chain(pred, incident).grounded == 0.5


def test_empty_prediction_scores_zero(incident):
    s = metrics.score_chain(Prediction("x_1", []), incident)
    assert (s.f1, s.order, s.grounded) == (0.0, 0.0, 0.0)
    assert metrics.initial_access_credit(Prediction("x_1", []), incident) == 0.0


def test_initial_access_not_scorable_without_label():
    inc = Incident("y", "y", [step(0, ["T1082"], ["discovery"])])
    assert metrics.initial_access_credit(Prediction("y", [], "T1190"), inc) is None


def test_clopper_pearson_known_values():
    lo, hi = metrics.clopper_pearson(0, 10)
    assert lo == 0.0 and hi == pytest.approx(0.3085, abs=1e-3)
    lo, hi = metrics.clopper_pearson(5, 10)
    assert lo == pytest.approx(0.1871, abs=1e-3) and hi == pytest.approx(0.8129, abs=1e-3)
    assert metrics.clopper_pearson(10, 10)[1] == 1.0


def test_cluster_bootstrap_is_wider_than_naive():
    vals = {f"a{i}": 1.0 for i in range(18)} | {"b": 0.0, "c": 0.0}
    by_cluster = {k: k[0] for k in vals}
    by_run = {k: k for k in vals}
    _, lo_c, hi_c = metrics.cluster_bootstrap(vals, by_cluster, n_boot=2000)
    _, lo_r, hi_r = metrics.cluster_bootstrap(vals, by_run, n_boot=2000)
    assert (hi_c - lo_c) > (hi_r - lo_r)


def test_risk_coverage():
    pts = metrics.risk_coverage([0.9, 0.8, 0.2], [True, True, False])
    assert pts == [(pytest.approx(1 / 3), 0.0), (pytest.approx(2 / 3), 0.0), (1.0, pytest.approx(1 / 3))]


def test_trivial_baseline(incident):
    pred = baselines.trivial(incident)
    assert pred.techniques() == ["T1190", "T1059.004"]
    assert pred.chain[0].evidence == ("a1",)
    assert baselines.trivial(Incident("z", "z", incident.gold_steps, [alert(1)])).chain == []


def test_prompt_never_contains_gold(incident):
    incident.gold_steps.append(GoldStep("s9", T0, frozenset({"T1486"}), frozenset({"impact"}), "SECRET-CMD"))
    prompt = baselines.build_prompt(incident)
    assert "T1486" not in prompt and "SECRET-CMD" not in prompt
    assert "a1" in prompt


def test_render_collapses_repeats():
    text = baselines.render_alerts([alert(i, rule="same") for i in range(50)])
    assert text.count("\n") == 0 and '"count": 50' in text


def test_parse_answer():
    good = 'noise {"chain":[{"technique":"T1190","evidence":["a1"]},{"technique":"bogus"}],"initial_access":"T1190","escalate":false}'
    p = baselines.parse_answer("x", good)
    assert p.techniques() == ["T1190"] and p.initial_access == "T1190" and not p.escalated
    for bad in ["", "not json", "{broken", "[1,2]"]:
        q = baselines.parse_answer("x", bad)
        assert q.chain == [] and q.escalated


def test_evaluate_runs(incident):
    out = evaluate([incident], baselines.trivial)
    assert out["initial_access_exact"]["correct"] == 1  # first tagged alert is T1190, the gold initial access
    assert out["n_incidents"] == 1


# --- real data (skipped if not downloaded) --------------------------------

needs_labels = pytest.mark.skipif(not (DATA / "labels.json").exists(), reason="labels.json missing")


@needs_labels
def test_gold_shape():
    inc = camlds.load_gold(DATA / "labels.json", DATA / "attack_times.csv")
    assert len(inc) == 34
    assert len({i.family for i in inc.values()}) == 7
    for i in inc.values():
        starts = [s.start for s in i.gold_steps]
        assert starts == sorted(starts)
        assert all(s.start.tzinfo for s in i.gold_steps)


@needs_labels
def test_split_is_by_family_and_complete():
    import json
    sp = json.loads((DATA / "splits.json").read_text(encoding="utf-8"))
    assert not set(sp["dev"]) & set(sp["test"])
    fams = {i.family for i in camlds.load_gold(DATA / "labels.json").values()}
    assert set(sp["dev"]) | set(sp["test"]) == fams


@pytest.mark.skipif(not (DATA / "raw" / "scenario_7.zip").exists(), reason="scenario 7 archive missing")
def test_alerts_inside_window():
    inc = camlds.load_incidents(DATA)["7"]
    assert inc.alerts
    lo, hi = inc.gold_steps[0].start - camlds.PRE, inc.gold_steps[-1].start + camlds.POST
    assert all(lo <= a.timestamp <= hi for a in inc.alerts)
    assert len({a.alert_id for a in inc.alerts}) == len(inc.alerts)
