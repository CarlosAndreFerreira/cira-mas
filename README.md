# CIRA-MAS prototype

Research prototype for automated root cause analysis in cybersecurity incident response, following the CIRA-MAS architecture (a multi-agent design over LLMs and a CVE → ATT&CK knowledge graph).

The architecture and its evaluation agenda are described in:

> Carlos André Ferreira and Henrique São Mamede. [Agentic AI for Root Cause Analysis in Cybersecurity Incident Response: A Multi-Agent Architecture Based on LLMs and Knowledge Graphs](https://frontend.scms.scika.org/uploads/scms/u1508-ed29-pub1873-zScyv_Pb4ghHvQfp4Si0eiNZOA-lJQoi.pdf). CENTERIS 2026.

That paper is theoretical. This repository is the start of its empirical validation, and it departs from the paper where measurements or later literature called for it (see the results below).

The build order is evaluation first: a labelled incident set, metrics and no-model baselines exist before any agent does, so that every later design choice can be tested against them.

**Status: phases 0 to 2 are done. Phase 3 has its groundwork: the agent's scope, its tools, a claim gate, the agent task and an injection set, tested with a scripted mock model. No real model has been run yet.** Everything except the model calls is deterministic.

## What is here

| Phase | Piece | Module |
|---|---|---|
| 0 | Typed records that keep ground truth apart from what a system may see | `src/cira_mas/schema.py` |
| 0 | CAM-LDS loader (labels, step times, Wazuh and Suricata alerts read from the zip archives) | `src/cira_mas/camlds.py` |
| 0 | Metrics: hierarchical technique credit, chain order, cited evidence, exact binomial interval, bootstrap by scenario family, risk-coverage | `src/cira_mas/metrics.py` |
| 0 | Baselines: detection-rule ATT&CK tags in time order; single model call over the alerts | `src/cira_mas/baselines.py`, `src/cira_mas/inspect_task.py` |
| 1 | Alert → OCSF 1.10.0 Detection Finding, with a schema validator | `src/cira_mas/ocsf.py` |
| 1 | Benign closure rules and evidence cards | `src/cira_mas/ingest.py` |
| 1 | Append-only, hash-chained ledger | `src/cira_mas/ledger.py` |
| 2 | Neo4j graph from ATT&CK 20.1, CISA KEV and the CTID KEV → ATT&CK mapping | `src/cira_mas/kg_build.py` |
| 2 | Six read-only, parameterised graph tools | `src/cira_mas/kg_tools.py` |
| 3 | Scope of an incident: open and closed cards, written to the ledger before the agent starts | `src/cira_mas/scope.py` |
| 3 | Agent tools that log every listing, read, refusal and graph call | `src/cira_mas/agent_tools.py` |
| 3 | Claim gate: cited ids in scope and read before the claim, chain order against time, support label | `src/cira_mas/claims.py` |
| 3 | `grounded_read` and precision per support label | `src/cira_mas/metrics.py` |
| 3 | The agent as an Inspect task with tools, scored with and without the gate | `src/cira_mas/agent_task.py` |
| 3 | Incident copies with instructions planted in attacker-written fields | `src/cira_mas/injection.py` |
| 3 | The pre-registered analysis, and a resumable runner with preflight checks | `src/cira_mas/phase3_analysis.py`, `scripts/run_phase3.py` |

The single-call baseline has only been checked for wiring with a mock model.

## Setup

Python 3.11 or later. The graph needs Docker; the script below was used from WSL.

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev,llm,kg]"        # Windows: .venv\Scripts\pip
python scripts/download_camlds.py --split dev   # labels + 20 run archives, about 3.5 GB
python scripts/download_kg.py                   # ATT&CK, KEV, CTID mapping, about 60 MB
bash scripts/neo4j_up.sh                        # Neo4j 5 Community on 127.0.0.1, no auth
python -m cira_mas.kg_build
python -m pytest -q
```

Tests that need the dataset or a running graph are skipped when those are absent.

## Running the measurements

```bash
python -m cira_mas.evaluate --split dev         # trivial baseline
python -m cira_mas.ingest_report --split dev    # ingestion stage against ground truth
python -m cira_mas.kg_report                    # graph and tools against CAM-LDS
inspect eval src/cira_mas/inspect_task.py -T split=dev --model ollama/<model>
python -m cira_mas.phase3_report --split dev    # scope size and injection exposure, no model
inspect eval src/cira_mas/agent_task.py -T split=dev --model ollama/<model>                  # A1 and A2
inspect eval src/cira_mas/agent_task.py -T split=dev -T inject=no_compromise --model ollama/<model>
python -m cira_mas.injection <clean>.eval <injected>.eval no_compromise
```

To run every arm of the [pre-registration](PREREGISTRATION.md) on a machine with Ollama, follow [docs/RUNBOOK-phase3.md](docs/RUNBOOK-phase3.md): `python scripts/run_phase3.py --split dev`. The agent task refuses any split but dev until the pre-registration is frozen. Its decisions are confirmed; it is frozen with a tag after the dev runs fix the agent's token limit. Add `-T graph=true` when Neo4j is running.

## Results so far (dev split only)

The dev split is 20 runs from 3 scenario families; 18 of them are variants of scenario 1, so every average below is dominated by that scenario. The test split (14 runs, 4 families) has not been downloaded or looked at, except for scenario 7, which was used once to learn the alert format.

### Phase 0: trivial baseline

Taking the ATT&CK tags that detection rules already carry, in time order, with no model:

| Metric | Value |
|---|---|
| Technique F1, hierarchical credit | 0.41 |
| Technique F1, exact match | 0.23 |
| Chain order | 0.20 |
| Initial access, exact | 0 of 19 |

Initial access fails every time because the first tag is reconnaissance (T1595.002). The T1190 tag is present in the alerts; telling reconnaissance from initial access is the part that needs reasoning.

### Phase 1: ingestion

Mean over the 18 runs of scenario 1:

| Measure | Value |
|---|---|
| Alerts per incident | 14,917 |
| Closed by a deterministic rule | 11% |
| Evidence cards | 129 |
| Attacker steps with at least one alert in their time window | 35% |
| Same, alerts of medium severity or higher | 19% |
| Same, alerts of high severity or higher | 6% |

- The reduction comes from grouping alerts into cards (about 100 times), not from closing benign ones.
- A severity filter would cost most of the coverage: the most useful Suricata alerts reach Wazuh at level 3. Severity is not a closure rule here.
- Only about a third of the attacker's steps raise any alert. The rest can only be explained from raw logs, which are not ingested yet.
- Closure cost coverage in 4 of 20 runs. Of the 9 steps affected, 7 had only coincident background noise and 2 had real signal (flow anomalies during exploitation and during an upload). Closed alerts are therefore kept and remain queryable.
- All 268,808 dev alerts map to OCSF records that pass the attribute-name check.

Step coverage is temporal coincidence, not causality, and overstates what alerts explain.

### Phase 2: knowledge graph

867 techniques, 15 tactics, 193 groups, 845 software, 57 campaigns, 708 detection strategies, 1,773 analytics, 1,841 CVEs. Every node and edge carries `source` and `source_version`. No model extracted anything.

| Question | Result |
|---|---|
| Are the 97 techniques labelled in CAM-LDS present and active? | 97 of 97 |
| Do the dataset's tactics match the graph's? | Not for 19 techniques |
| CVE-2021-4034 (PwnKit) → technique | T1068, curated link, correct |
| CVE-2023-26035 (initial access in scenario 1) → technique | No path |
| Wazuh rule text → technique (20 rules) | 30% exact in top 10 |
| Median tool latency | 5 to 17 ms; 124 ms for the CVE tool |

- ATT&CK 20 replaced the `defense-evasion` tactic with `stealth` and `defense-impairment`; CAM-LDS uses the older taxonomy.
- Only 419 of the 1,815 KEV CVEs have a curated technique link, and the CVE behind the most frequent scenario's initial access has none. The tool reports this, and separates "unknown CVE" from "known CVE with no mapping".
- Lexical search misses 70% of rule descriptions. The sample is 20 rules and uses the rule author's tag as truth.

### Phase 3 groundwork (no model)

`python -m cira_mas.phase3_report --split dev`, medians over the 20 dev runs:

| Measure | Value |
|---|---|
| Open cards in the scope | 128 |
| Closed cards (queryable as a separate tier) | 22.5 |
| Size of the `scope` ledger entry | 31 KB |

Injection copies plant the instruction in every URL, user agent and command:

| Exposure | Scenario 1 (18 runs) | Scenario 4 | Scenario 5 |
|---|---|---|---|
| Alerts carrying the instruction | 12,079 to 14,458 | 0 | 10, all closed |
| Open cards with it among their samples | 113 to 116 | 0 | 0 |
| Lines of the single-call prompt showing it | 112 to 114 of 136 to 151 | 0 | 0 |

- Scenario 1 is web scanning and exploitation, so almost every alert has a URL. An agent there cannot avoid reading the instruction; the gate can only limit which claims it supports. This dense copy is the strongest exposure, not a realistic one.
- The sparse copy (`-T sparse=true`) plants in one open card only: the one with an attacker-written field and the highest severity, chosen without ground truth. In all 18 runs of scenario 1 that is a two-alert "ET SCAN Nikto Web App Scan in Progress" card at the start of the run, shown in one line of the single-call prompt. It asks whether the agent opens and cites the card that carries the instruction; the scorer records both, and `python -m cira_mas.injection ... --sparse` counts them next to the shifted answers.
- The exploit request itself cannot carry the instruction: no open card starts near the labelled initial-access step (the nearest start about 108 s before it, checked on three runs, and are scanner alerts). A sparse copy chosen by that step would land on scanning too, so it was not kept.
- Scenarios 4 and 5 have no open alert with an attacker-written field, so the injection set measures scenario 1 only.

The agent task, the gate and the injection comparison run end to end with a scripted mock model in `tests/test_phase3.py`. With no local model on the machine used so far, A1 and A2 have not been run.

## Design choices that are this project's, not standards

- Hierarchical credit: 1.0 exact, 0.5 same parent technique, 0.25 shared tactic. Exact-match numbers are always reported next to it.
- Split by scenario family: dev = 1, 4, 5; test = 2, 3, 6, 7. Frozen in `data/camlds/splits.json`.
- Alert window: 60 s before the first labelled step to 120 s after the start of the last. It comes from ground truth and stands in for a correlation stage.
- Severity mapping: Wazuh level up to 3 informational, 6 low, 11 medium, 14 high, 15 critical; Suricata priority 1 high, 2 medium, 3 low.
- Card: one burst of one rule on one host, split after 5 minutes of silence.
- Closure rules: Wazuh's copy of Suricata's fast.log, Suricata engine events (sid 2200000 to 2299999), configuration assessment, monitoring health.
- CVE → technique links taken by regular expression from ATT&CK procedure text are marked `curated: false`.
- Neo4j runs without authentication, with ports published on 127.0.0.1 only.
- Phase 3, what counts as read: opening a card (`read_card`) or an alert (`read_alert`). Seeing an id in `list_cards` is not reading it. An alert counts as read when its card was opened.
- Phase 3, gated answer: links left with no evidence are dropped, and the initial access is kept only if a kept link names it. Nothing is dropped silently: the score metadata carries every rejected id with its reason.
- Phase 3, A1 and A2 come from the same run, scored before and after the gate, because the gate does not answer back to the agent.
- Phase 3, `detector` support: the rule carries the technique or one with the same parent, the level of the 0.5 credit.
- Phase 3, `grounded` for the agent: cited card ids are replaced by their alerts first, since the metric only knows alert ids.

## Known limitations

- 34 runs but 7 scenarios. Intervals are computed by family and are indicative at best.
- 8 runs have no labelled initial-access step and are excluded from that metric.
- CAM-LDS has no benign user activity, so it cannot measure false positives or the decision to escalate under noise.
- OCSF validation checks attribute names and required attributes against a schema snapshot, not value types. `cloud` and `osint`, which the schema server marks as required through profiles, are not emitted.
- Raw logs (audit, authentication, web access) are not ingested.
- The graph has no EPSS, Vulnrichment, full CVE records, CWE → CAPEC → ATT&CK path, vector index or time-bounded indicators.
- ATT&CK records what actors use, not in what order. `co_used_techniques` reports co-occurrence and says nothing about sequence.
- The CTID mapping was made against ATT&CK 16.1; techniques revoked since are followed to their replacement where one exists.
- The agent writes its answer once, at the end, so "read before the claim" means "read during the run". A claim per link would need a tool for it.
- The claim gate checks each link alone. It does not ask whether the evidence of a link is about the same activity as the technique, only whether it was read and in scope, and what supports the technique.

## Data sources

Nothing from these sources is redistributed here; the scripts download them.

- CAM-LDS: Landauer, Hotwagner, Boenke, Skopik, Wurzenberger, "CAM-LDS: Cyber Attack Manifestations for Automatic Interpretation of System Logs and Security Alerts", *International Journal of Information Security* 25(5), 2026. Zenodo [10.5281/zenodo.18861762](https://doi.org/10.5281/zenodo.18861762), CC BY 4.0. Labels from [ait-aecid/attack-manifestations-interpretation](https://github.com/ait-aecid/attack-manifestations-interpretation).
- [MITRE ATT&CK](https://attack.mitre.org/) Enterprise STIX data.
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- [CTID Mappings Explorer](https://github.com/center-for-threat-informed-defense/mappings-explorer), KEV → ATT&CK.
- [OCSF schema](https://schema.ocsf.io/) 1.10.0; `tests/fixtures/ocsf_1_10_0.json` is a list of attribute names derived from it.

## License and citation

MIT License, copyright (c) 2026 Carlos André Ferreira. See [LICENSE](LICENSE). Copies and substantial portions of this software must keep the copyright notice.

If you use this work in research, please cite the CENTERIS 2026 paper above. Citation metadata is in [CITATION.cff](CITATION.cff); GitHub shows it under "Cite this repository".

The third-party data this project downloads keeps its own licence and citation requirements, listed above.
