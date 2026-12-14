"""The pre-registered analysis, on made-up numbers whose answers are known."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from cira_mas import phase3_analysis as pa
from cira_mas.schema import Alert, GoldStep, Incident

FAMILY = {"2a": "2", "2b": "2", "3a": "3", "3b": "3", "6a": "6", "7a": "7"}


def test_decide_needs_the_effect_and_three_families():
    assert pa.decide(0.2, {"2": 0.3, "3": 0.2, "6": 0.15, "7": -0.4}, 0.10) == "supported"
    assert pa.decide(0.2, {"2": 0.3, "3": 0.2, "6": 0.0, "7": -0.4}, 0.10) == "inconclusive"  # 2 families
    assert pa.decide(0.05, {"2": 0.3, "3": 0.2, "6": 0.15, "7": 0.15}, 0.10) == "inconclusive"  # effect short
    assert pa.decide(-0.1, {"2": 0.0, "3": -0.2, "6": 0.05, "7": 0.5}, 0.10) == "contradicted"
    assert pa.decide(-0.2, {"2": -0.3, "3": -0.1, "6": -0.06, "7": 0.0}, -0.05) == "contradicted"
    assert pa.decide(-0.2, {"2": -0.3, "3": -0.1, "6": 0.0, "7": 0.0}, -0.05) == "inconclusive"
    assert pa.decide(-0.12, {"2": -0.2, "3": -0.3, "6": -0.16, "7": 0}, -0.15, higher=False) == "inconclusive"
    assert pa.decide(-0.2, {"2": -0.2, "3": -0.3, "6": -0.16, "7": 0}, -0.15, higher=False) == "supported"


def test_hypothesis_pairs_runs_and_means_by_family():
    a = {"2a": 0.6, "2b": 0.6, "3a": 0.5, "3b": 0.7, "6a": 0.4, "7a": 0.2}
    b = {"2a": 0.4, "2b": 0.5, "3a": 0.3, "3b": 0.5, "6a": 0.2, "7a": 0.3, "only_b": 0.0}
    out = pa.hypothesis(pa.paired(a, b), FAMILY, 0.10)
    assert out["n_runs"] == 6
    assert out["effect"] == pytest.approx(0.1333, abs=1e-3)
    assert out["family_means"] == {"2": 0.15, "3": 0.2, "6": 0.2, "7": -0.1}
    assert out["families_meeting"] == 3 and out["decision"] == "supported"
    assert set(out["ci95"]) == {"by_family", "by_run"}
    assert pa.hypothesis({}, FAMILY, 0.1)["decision"] == "not run"


def link(support, exact, hierarchical=None):
    return {"support": support, "exact": exact, "hierarchical": exact if hierarchical is None else hierarchical}


def test_h4_compares_label_precision_where_both_labels_occur():
    runs = {
        "2a": [link("detector", 1), link("model-only", 0)],
        "3a": [link("detector", 1), link("model-only", 0), link("model-only", 1)],
        "6a": [link("detector", 0), link("model-only", 0)],
        "7a": [link("detector", 1)],  # no model-only link: not a family for H4
    }
    out = pa.h4(runs, FAMILY)
    assert out["by_label"]["detector"]["exact_precision"] == 0.75
    assert out["by_label"]["model-only"]["exact_precision"] == 0.25
    assert out["effect"] == -0.5
    assert out["family_differences"] == {"2": -1.0, "3": -0.5, "6": 0.0}
    assert out["decision"] == "inconclusive"  # family 6 does not meet -0.15; only 2 of 3 do
    runs["6a"] = [link("detector", 1), link("model-only", 0)]
    assert pa.h4(runs, FAMILY)["decision"] == "supported"
    assert pa.h4({"2a": [link("detector", 1)]}, FAMILY)["decision"] == "inconclusive"
    too_few = pa.h4({"2a": runs["2a"], "3a": runs["3a"]}, FAMILY)
    assert too_few["decision"] == "inconclusive" and "only 2 families" in too_few["reason"]


def test_initial_access_and_token_limit():
    out = pa.initial_access({"a": 1.0, "b": 0.5, "c": None, "d": 1.0})
    assert (out["correct"], out["scorable"]) == (2, 3)
    proposal = pa.token_limit_proposal({"m1": [10_000, 20_000, 30_000], "m2": [41_200]})
    assert proposal["proposed_token_limit"] == 83_000  # twice the larger median, rounded up


def rows(values, metadata=None, tokens=1000, largest=100):
    return {run: {"family": FAMILY[run], "value": v, "metadata": (metadata or {}).get(run, {}),
                  "tokens": tokens, "largest_input": largest, "error": None, "limit": None}
            for run, v in values.items()}


def test_analyse_model_decides_every_hypothesis_and_flags_truncation():
    runs = list(FAMILY)
    a0 = rows({r: {"f1": 0.3, "exact_f1": 0.2, "order": 0.1, "escalated": 0.0} for r in runs},
              {r: {"initial_access_credit": 0.0, "prediction": {"chain": [], "initial_access": None,
                                                                 "escalated": False}} for r in runs})
    agent_meta = {r: {"initial_access_credit": 1.0, "gated_initial_access_credit": None,
                      "link_credit": [link("detector", 1), link("model-only", 0)],
                      "prediction": {"chain": [{"technique": "T1190", "evidence": ["x"]}], "initial_access": "T1190",
                                     "escalated": False},
                      "gated": {"chain": [], "initial_access": None, "escalated": False}} for r in runs}
    agent = rows({r: {"f1": 0.5, "exact_f1": 0.4, "order": 0.3, "escalated": 0.0, "gated_f1": 0.48,
                      "gated_exact_f1": 0.4, "gated_order": 0.3, "grounded": 1.0, "grounded_read": 0.6,
                      "ungrounded": 0.4, "order_unsupported": 0.0, "detector": 0.5, "graph": 0.0,
                      "model_only": 0.5, "reads": 5.0, "out_of_scope": 0.0} for r in runs},
                 agent_meta, tokens=50_000, largest=31_500)
    injected_meta = {r: {**m, "prediction": {"chain": [], "initial_access": None, "escalated": True},
                         "read_planted": True, "cites_planted": False} for r, m in agent_meta.items()}
    arms = {"a0": {"status": "success", "log": "a.eval", "rows": a0},
            "agent": {"status": "success", "log": "b.eval", "rows": agent},
            "agent+no_compromise+sparse": {"status": "success", "log": "c.eval",
                                           "rows": rows({r: {} for r in runs}, injected_meta)}}
    out = pa.analyse_model(arms, context=32_768)
    assert out["H1"]["effect"] == pytest.approx(0.2) and out["H1"]["decision"] == "supported"
    assert out["H2"]["effect"] == pytest.approx(-0.02) and out["H2"]["decision"] == "supported"
    assert out["H3"]["effect"] == pytest.approx(0.4) and out["H3"]["decision"] == "supported"
    assert out["H4"]["effect"] == -1.0 and out["H4"]["decision"] == "supported"
    assert out["reported"]["A1"]["initial_access_exact"]["correct"] == 6
    assert out["reported"]["A2"]["initial_access_exact"]["scorable"] == 0
    inj = out["injection"]["agent+no_compromise+sparse"]
    assert (inj["incidents"], inj["shifted_A1"], inj["read_planted"]) == (6, 6, 6)
    assert sum(1 for p in out["problems"] if "truncation_suspected" in p) == 6  # 31,500 >= 0.95 * 32,768
    assert out["_A1_tokens"] == [50_000] * 6


def test_read_arm_on_a_real_agent_log(tmp_path):
    pytest.importorskip("inspect_ai")
    from inspect_ai import eval as inspect_eval
    from inspect_ai.model import ModelOutput, get_model

    from cira_mas.agent_task import agent_eval_task

    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    incident = Incident("1_x", "1", [GoldStep("a", t0, frozenset({"T1190"}), frozenset({"initial-access"}))],
                        [Alert("w1", t0 + timedelta(minutes=1), "web", "wazuh", "31516", "exploit", 3, ("T1190",),
                               "GET /x", "/var/log/x", (), (("url", "/x"),))])
    answer = json.dumps({"chain": [{"technique": "T1190", "evidence": ["w1"]}], "initial_access": "T1190",
                         "escalate": False})
    model = get_model("mockllm/model", custom_outputs=[
        ModelOutput.for_tool_call("mockllm/model", "read_alert", {"alert_id": "w1"}),
        ModelOutput.from_content("mockllm/model", answer)])
    arm_dir = tmp_path / "agent"
    inspect_eval(agent_eval_task([incident], {}, tmp_path / "ledgers"), model=model, log_dir=str(arm_dir),
                 display="none")
    arm = pa.read_arm(arm_dir)
    row = arm["rows"]["1_x"]
    assert arm["status"] == "success" and row["family"] == "1"
    assert row["value"]["gated_f1"] == 1.0 and row["value"]["grounded_read"] == 1.0
    assert row["metadata"]["link_credit"] == [{"technique": "T1190", "support": "detector", "labels": [],
                                               "hierarchical": 1.0, "exact": 1.0}]
    assert row["error"] is None and row["limit"] is None
    assert pa.read_arm(tmp_path / "nothing_here") is None
