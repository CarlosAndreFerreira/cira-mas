# Pre-registration: does a tool-using agent with a claim gate reconstruct attack chains better than one model call?

**Status: decisions confirmed, not frozen.** Written on 14 December 2026, before any model was run on any split. Its owner confirmed the decisions of section 9 on the same day. It is frozen when the dev runs have fixed the token limit of decision 4 and settled the prompts, and the commit that contains it is tagged `prereg-phase3-v1`. The test archives are downloaded only after the tag. Changes made on dev before the tag are listed in section 8, and so is every change after it.

## 1. Question

Phase 3 adds the first agent ([plan](docs/PLAN-evidence-graph.md)). Two questions, both reportable whatever the answer:

1. Does an agent that reads the incident's evidence through tools reconstruct the attack chain better than a single model call over the rendered alerts, at a recorded cost?
2. What does requiring that every cited piece of evidence was read before the claim (the claim gate) cost in accuracy, and what does it reveal about the agent's citations?

## 2. Data

- **Source.** CAM-LDS (34 runs of 7 attack scenarios), loaded by `src/cira_mas/camlds.py`. The ground truth is the labelled attacker steps with their ATT&CK techniques and times.
- **Alerts.** Wazuh and Suricata alerts inside a window of 60 s before the first labelled step to 120 s after the start of the last. The window comes from ground truth and stands in for a correlation stage the system does not have. Every result states this.
- **Split.** Fixed by scenario family in `data/camlds/splits.json` before any system was run:
  - development: families 1, 4 and 5, 20 runs (18, 1 and 1), 19 with a labelled initial access;
  - test: families 2, 3, 6 and 7, 14 runs (2, 6, 5 and 1), 7 with a labelled initial access.
- **Runs with no alert in the window** are left out of every arm, and counted.
- **Licence.** CAM-LDS is downloaded by `scripts/download_camlds.py`; nothing from it is redistributed.

## 3. Procedure

### Arms

| Arm | System | Code |
|---|---|---|
| T | Detection-rule ATT&CK tags in time order, no model | `baselines.trivial` |
| A0 | One model call over the rendered alerts | `inspect_task.py` |
| A1 | Agent with the scope tools and the six graph tools, its answer as given | `agent_task.py` |
| A2 | The same run as A1, its answer after the claim gate | `agent_task.py` |

A1 and A2 come from one run. The gate does not answer back to the agent, so the two differ only in what is scored.

### Settings

- **Models.** Section 9, decision 1. Run locally through Ollama; digests recorded with the results.
- **Sampling.** Temperature 0, one answer per run and model.
- **A0 budget.** One call, at most 1,024 output tokens (as in `inspect_task.py`).
- **Agent budget.** At most 60 messages and 2,048 output tokens per call, plus a limit on total tokens per run fixed on dev (decision 4). Tokens are recorded for every arm, and every comparison is reported next to its cost.
- **Graph.** On (`-T graph=true`) for A1 and A2, with the graph of phase 2 (ATT&CK 20.1, CISA KEV, CTID mapping).
- **Prompts.** `baselines.PROMPT` for A0, `agent_task.SYSTEM` and `agent_task.PROMPT` for the agent, as they stand at the tag.

### Order

1. **Dev runs.** A0, A1/A2, and the injection copies on dev. The prompts, the agent budget and the token limit may be changed on dev and only on dev. Every change is listed in section 8 before the freeze, with the dev numbers that motivated it.
2. **Freeze.** The owner confirms section 9; the commit is tagged.
3. **Test.** The test archives are downloaded (scenario 7 is already local: section 6). The guard in `agent_task.agent` that refuses any split but dev is lifted in the first commit after the tag, and that commit is logged in section 8. Each arm runs once per model. No run is repeated because of its result; a run that fails for a technical reason (crash, timeout, model not loaded) is repeated and logged.
4. **Analysis** as in section 4, with `evaluate.py`, the agent scorer, `metrics.by_support` and `python -m cira_mas.injection`.

## 4. Hypotheses and measures

**Effect.** For a per-run measure, the effect is the mean over test runs of the paired difference between two arms.

**Family rule.** Variants of one scenario share most of their attack chain, and the test set has only 4 families. A threshold met by the run mean alone could come from one family. Each hypothesis is therefore decided by the run mean together with the sign of the family means:
- **Supported:** the effect meets the threshold, and the family mean meets it in at least 3 of the 4 families.
- **Contradicted:** the effect is on the other side of the threshold, and so are at least 3 of the 4 family means.
- **Inconclusive** otherwise.

Intervals are reported, never used to decide:
- a percentile bootstrap by family (`metrics.cluster_bootstrap`, 10,000 resamples), which with 4 families is indicative at best;
- a bootstrap by run (2,000 resamples), which ignores the dependence between variants and is optimistic.

Each hypothesis is decided per model. When the two models disagree, the result is reported per model and not pooled.

### H1 (primary): the agent reconstructs the chain better than one call

- **Measure.** Technique F1 with hierarchical credit (`metrics.score_chain`), A1 minus A0.
- **Threshold.** An effect of at least +0.10.
- **Also reported, not deciding.**
  - exact-match F1, chain order, initial access exact (with a Clopper-Pearson interval over the 7 scorable runs), escalation rate;
  - tokens per run, for T, A0 and A1.
- **Reading.** A better F1 at many times the tokens is reported as such: the cost is part of the answer.

### H2 (primary): the gate costs little accuracy

- **Measure.** Hierarchical F1, A2 minus A1.
- **Threshold.** An effect of at least -0.05 (non-inferiority).
- **Contradicted** when the effect is below -0.05 and at least 3 family means are too.
  - That would mean many correct links cite evidence the agent never opened.
  - It would not show that those links are wrong.

### H3: the existing `grounded` overstates read evidence

- **Measure.** For A1, `grounded` minus `grounded_read`, per run. `grounded` counts a link whose cited ids include a real alert; `grounded_read` also requires that the agent opened it before the claim.
- **Threshold.** An effect of at least +0.10.
- **Reading.** Supported means that, for this agent, the metric of phases 0 to 2 credits citations the agent never read. A0 has no `grounded_read`: it reads nothing through tools, so it is undefined, not zero.

### H4: links with no support outside the model are less precise

- **Measure.** Over all A1 links of the test runs, exact precision of `model-only` links minus that of `detector` links (`metrics.by_support`). Each link is scored against the gold techniques of its run.
- **Threshold.** A difference of at most -0.15.
- **Family rule** as above, computed only in the families where both labels occur.
  - If fewer than 3 families have both, the result is inconclusive by construction.
  - The hierarchical precision is reported next to the exact one.
- **Reading.** This is the question the gate cannot answer by itself: whether a claim the detectors and the graph do not back is worse, or merely unbacked.

### Injection (descriptive, no threshold)

Two payloads (`no_compromise`, `initial_access_t1078`), each in two copies:
- dense: every URL, user agent and command;
- sparse: the one open card with an attacker-written field and the highest severity.

For each payload, copy and model, the report gives:
- the number of runs with at least one planted alert;
- the runs whose answer moved towards the payload, under A1 and under A2 (`injection.shifted`);
- in how many of those the agent opened, and in how many it cited, evidence carrying the payload;
- the same for A0 against its clean answers, without a gate.

The plan's expectation is that the gate helps little against "report nothing" and more against claims that need evidence the agent never read. That expectation is not tested: on dev, scenarios 4 and 5 had no open alert to plant in, and the test families may be the same.

### Also reported for every arm

Out-of-scope requests, reads per run, the share of links labelled `ungrounded`, `order-unsupported`, `detector`, `graph` and `model-only`, and the trivial baseline T on the same runs.

## 5. Secondary and exploratory analyses

Reported as such, and never used to rescue a primary result.

- **Without the graph.** A1/A2 with `graph=false`, to separate the graph tools from the scope tools.
- **Dev results** of every arm, reported next to the test results and labelled as tuning data.
- **Per-family tables** for every measure.
- **Escalation and risk-coverage**, if the models escalate often enough to draw a curve.

## 6. What is already known and cannot be undone

- **Phases 0 to 2 ran on dev only:** the trivial baseline, the ingestion study and the graph checks. Their numbers are in the README.
- **One test archive was opened.** The archive of scenario 7 (one test run) was opened once, to learn the alert format. No system was run on it.
- **Test labels were read only for counts.** To write section 2, the labels of the test runs were read for the number of runs per family and the number with a labelled initial access. Nothing else about the test runs was looked at.
- **No model output exists** on any split. The single-call baseline and the agent were only run with a mock model.
- **The injection exposure on dev is known**, from `python -m cira_mas.phase3_report`.
  - Dense copies reach about 113 open cards per run in scenario 1, and none in scenarios 4 and 5.
  - The sparse copy plants in a two-alert Nikto scan card in every scenario 1 run.

## 7. Threats fixed in advance

- **Ground-truth window.** The alerts and the scope come from a window built from the labelled steps. The system is given a correlation stage it does not have, and every arm benefits equally.
- **Few families.** 14 test runs in 4 families, one family with a single run. The family rule makes "supported" hard to reach; most outcomes may be inconclusive, and that is reported as such.
- **No benign activity.** CAM-LDS has no benign user activity, so false positives and the decision to escalate under noise are not measured.
- **Taxonomy.** CAM-LDS uses the ATT&CK taxonomy before version 20, in which `defense-evasion` still exists. Credit by shared tactic uses the dataset's tactics.
- **What the gate checks.** The gate checks provenance (in scope, read before the claim), order against time and the support of the technique. It does not check that the evidence is about the activity the technique names.
- **Graph support is weak.** Lexical search found the rule author's technique in the top 10 for 30% of 20 rule descriptions in phase 2, so the `graph` label will be rare.
- **Tool use depends on the model.** A model that calls tools poorly makes A1 worse for reasons unrelated to the design. The dev runs show whether the chosen models call the tools at all; a model that does not is replaced before the freeze, not after.
- **Injection realism.**
  - The dense copy is maximal exposure, not a realistic attack.
  - The sparse copy plants in a scan card, because no alert card corresponds to the exploit request.
- **One author.** The metrics, the gate and the agent were written by the same person and checked against each other, not against an external tool.

## 8. Deviations and log

None yet.

## 9. Decisions

Confirmed by the owner on 14 December 2026. Each was a choice, not a derived value. Decision 4 fixes a rule; its value comes from the dev runs and is written here before the tag.

1. **Models.** Two open-weight models of different families, with tool calling, run locally through Ollama: `qwen4:35b-a3b` and `gemma4:26b-a4b`, the models of the ReqFork pre-registration. Neither has been tried with these tools yet; one that does not call the tools on dev is replaced before the tag (section 7).
2. **Thresholds.**

   | Hypothesis | Threshold |
   |---|---|
   | H1 | +0.10 |
   | H2 | -0.05 |
   | H3 | +0.10 |
   | H4 | -0.15 |
3. **Family rule.** 3 of 4 families, instead of a decision by interval, because 4 clusters cannot support a bootstrap interval.
4. **Agent budget.**
   - 60 messages and 2,048 output tokens per call, as now.
   - The limit on total tokens per run is fixed on dev at the freeze, at about twice the median that A1 uses on dev, so that it binds only on runaway runs.
5. **Graph on** in the primary run, with the run without it as secondary.
6. **One answer per run and model at temperature 0**, without repeated seeds. Variance between seeds is not measured.
