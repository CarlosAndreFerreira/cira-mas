"""Single-call baseline as an Inspect AI task.

    inspect eval src/cira_mas/inspect_task.py -T split=dev --model ollama/<model>
    inspect eval src/cira_mas/inspect_task.py -T split=dev --model mockllm/model   # wiring check, no model

One model call per incident over the rendered alerts. No tools, no graph, no
retries. This is the floor every agentic variant has to clear at equal budget.
"""
from __future__ import annotations

from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import GenerateConfig
from inspect_ai.scorer import Score, Target, mean, scorer
from inspect_ai.solver import TaskState, generate

from cira_mas import baselines, camlds, metrics
from cira_mas.evaluate import select

DEFAULT_DATA = Path(__file__).resolve().parents[2] / "data" / "camlds"


@scorer(metrics={"f1": [mean()], "exact_f1": [mean()], "order": [mean()],
                 "grounded": [mean()], "escalated": [mean()]})
def chain_scorer(data: str):
    data_dir = Path(data)
    incidents = camlds.load_incidents(data_dir)
    tactics = camlds.tactic_map(data_dir / "labels.json")

    async def score(state: TaskState, target: Target) -> Score:
        incident = incidents[str(state.sample_id)]
        pred = baselines.parse_answer(incident.incident_id, state.output.completion)
        s = metrics.score_chain(pred, incident, tactics)
        ia = metrics.initial_access_credit(pred, incident, tactics)
        return Score(
            value={"f1": s.f1, "exact_f1": s.exact_f1, "order": s.order,
                   "grounded": s.grounded, "escalated": float(pred.escalated)},
            answer=" > ".join(pred.techniques()),
            # Per-run means here are not the headline numbers: aggregate with
            # metrics.cluster_bootstrap by family, and initial access with
            # metrics.clopper_pearson over scorable incidents only.
            metadata={"family": incident.family, "initial_access_credit": ia,
                      "predicted_initial_access": pred.initial_access},
        )

    return score


@task
def single_call(split: str = "dev", data: str = str(DEFAULT_DATA)) -> Task:
    data_dir = Path(data)
    incidents = [i for i in select(camlds.load_incidents(data_dir), data_dir, split) if i.alerts]
    return Task(
        dataset=[
            # target is deliberately empty: gold stays in the scorer and can
            # never reach the prompt through a template.
            Sample(id=i.incident_id, input=baselines.build_prompt(i), target="",
                   metadata={"family": i.family, "n_alerts": len(i.alerts)})
            for i in incidents
        ],
        solver=generate(),
        scorer=chain_scorer(str(data_dir)),
        config=GenerateConfig(temperature=0.0, max_tokens=1024),
    )
