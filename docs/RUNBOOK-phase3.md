# Runbook: phase 3 runs on a local machine

What to do, in order, to run [PREREGISTRATION.md](../PREREGISTRATION.md) on a machine with Ollama. Everything the analysis decides is already in code (`src/cira_mas/phase3_analysis.py`); this file is only about running it.

Commands are for Linux. On Windows, use WSL for Neo4j (as in the README), and replace `.venv/bin/` with `.venv\Scripts\`.

## 1. Set up the machine

```bash
git clone https://github.com/CarlosAndreFerreira/cira-mas.git && cd cira-mas
python3 -m venv .venv
.venv/bin/pip install -e ".[dev,llm,kg]"
.venv/bin/python scripts/download_camlds.py --split dev   # about 3.5 GB; not the test split yet
.venv/bin/python scripts/download_kg.py
bash scripts/neo4j_up.sh
.venv/bin/python -m cira_mas.kg_build
.venv/bin/python -m pytest -q
```

## 2. Ollama, with a context large enough

Inspect talks to Ollama through its OpenAI-compatible API, which cannot set the context window. Ollama then uses the server's default and **cuts longer prompts without an error**. The single-call prompt of a scenario 1 run is about 50,000 characters (roughly 12,000 to 13,000 tokens), and the agent's conversation grows with every card it reads. Set the context on the server:

- **Linux (systemd).** Run `sudo systemctl edit ollama`, add the lines below, then `sudo systemctl restart ollama`:

  ```
  [Service]
  Environment="OLLAMA_CONTEXT_LENGTH=32768"
  ```

- **Windows.** Run `setx OLLAMA_CONTEXT_LENGTH 32768`, then quit Ollama from the tray and start it again.

Then pull the two models of decision 1:

```bash
ollama pull qwen4:35b-a3b
ollama pull gemma4:26b-a4b
```

32,768 is the runner's default (`--context`). If the machine has memory for more, use a larger value on the server and pass the same value to `--context`. The analysis flags every call whose input reached 95% of it as possibly cut.

## 3. Preflight

```bash
.venv/bin/python scripts/run_phase3.py --split dev --check-only
```

It stops with the fix to apply when:
- Neo4j or an archive is missing;
- a model is not installed;
- a prompt of about 24,000 tokens arrives shorter than it was sent: the context is too small.

It warns when a model does not call a tool when asked. Such a model is replaced on dev, before the tag (section 7 of the pre-registration).

## 4. Dev runs

```bash
.venv/bin/python scripts/run_phase3.py --split dev
```

Per model, it runs these arms:

| Arm | What |
|---|---|
| `a0` | Single call |
| `agent` | A1 and A2 |
| Injection copies | Each payload, dense and sparse, for the agent and for A0 |
| `agent-nograph` | Secondary |

It also runs the trivial baseline once, and then the analysis.

The runs are long, and the script can be stopped and started again: an arm with a successful log is skipped. Results go to `runs/phase3/dev/`, in particular `analysis.md`, `analysis.json` and `manifest.json` (commit, model digests, versions).

To try one thing quickly, add `--no-injection --no-secondary`.

## 5. Read the dev results, decide what the tag fixes

In `runs/phase3/dev/analysis.md` and `analysis.json`:

- **Problems.** Errors, message or token limits, and suspected truncation, per run. Truncation means the context was too small for that run: raise it (step 2) and run the arm again, by deleting its folder.
- **Tool use.** `reads` of A1, and the tool warning of the preflight. A model that does not read cards is replaced before the tag.
- **Proposed token limit.** Twice the larger median of A1's total tokens, as decision 4 says.
- **The hypotheses on dev.** Indicative only, and they decide nothing.

Things the pre-registration leaves to dev, each to be written in its section 8 before the tag:

1. **The token limit** (decision 4): the proposed value, or another one with the reason.
2. **Reasoning.** Whether the models think before answering is the server default and was not fixed in the pre-registration. Record what was used. If it is turned off or on, record why, and what changed on dev.
3. **Output tokens per call** (2,048 for the agent, 1,024 for A0). If answers are cut on dev, raise them, and record it.
4. **Any change to a prompt**, with the dev numbers that motivated it, and any model replaced.

## 6. Freeze

1. In `PREREGISTRATION.md`:
   - set the status line to "frozen";
   - write the token limit in decision 4;
   - list the changes of step 5 in section 8.
2. Commit, tag and push:

```bash
git add PREREGISTRATION.md && git commit -m "Freeze the phase 3 pre-registration"
git tag -a prereg-phase3-v1 -m "Phase 3 pre-registration, frozen before the test split"
git push origin main prereg-phase3-v1
```

3. Lift the guard in `src/cira_mas/agent_task.py`: remove the two lines that refuse any split but dev. Commit, and add the commit to section 8 as the first entry after the tag.

## 7. Test runs

```bash
.venv/bin/python scripts/download_camlds.py --split test
.venv/bin/python scripts/run_phase3.py --split test --token-limit <the value of decision 4>
```

The runner refuses the test split without the tag, and without `--token-limit`. Each arm runs once per model. A run that fails for a technical reason (crash, timeout, model not loaded) is repeated and logged in section 8; no run is repeated because of its result.

`runs/phase3/test/analysis.md` gives the decision of each hypothesis per model. Report it as it comes out, inconclusive results included.

## 8. Bring the results back

`runs/` is not in git. To keep the results with the repository:
- copy `runs/phase3/<split>/analysis.md`, `analysis.json` and `manifest.json` somewhere tracked;
- or attach them to the commit that adds the results section to the README.

The `.eval` logs and the ledgers are large. Keep them on the machine, or in an archive next to the paper.
