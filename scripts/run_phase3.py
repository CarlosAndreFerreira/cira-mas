"""Run every arm of PREREGISTRATION.md on one split, then the analysis.

    python scripts/run_phase3.py --split dev --check-only   # preflight only
    python scripts/run_phase3.py --split dev                # everything; resumable
    python scripts/run_phase3.py --split test --token-limit N   # only after the tag prereg-phase3-v1

Preflight, before any run:
- Ollama answers, both models are installed (their digests are recorded);
- the server's context really holds `--context` tokens. Inspect talks to
  Ollama through its OpenAI-compatible API, which cannot set the context, and
  Ollama cuts a longer prompt without an error. Start the server with
  OLLAMA_CONTEXT_LENGTH set (see docs/RUNBOOK-phase3.md);
- each model calls a tool when asked to (a warning, recorded: a model that
  does not is replaced on dev, before the tag);
- Neo4j answers, the archives of the split are present;
- for test: the tag prereg-phase3-v1 exists.

Layout written: runs/phase3/<split>/manifest.json, trivial.json,
<model>/<arm>/*.eval, the agent's ledgers next to each arm, and
analysis.json / analysis.md. An arm with a successful log is skipped, so
the script can be stopped and started again.
"""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

MODELS = ("qwen4:35b-a3b", "gemma4:26b-a4b")  # PREREGISTRATION.md, decision 1
TAG = "prereg-phase3-v1"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def http_json(url: str, body: dict | None = None, timeout: float = 900) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data, {"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def slug(model: str) -> str:
    return model.replace("/", "_").replace(":", "_")


# --- preflight -------------------------------------------------------------------


def check_ollama(url: str, models: list[str], context: int) -> dict:
    version = http_json(f"{url}/api/version", timeout=10).get("version")
    installed = {m["name"]: m["digest"] for m in http_json(f"{url}/api/tags", timeout=10)["models"]}
    missing = [m for m in models if m not in installed]
    if missing:
        raise SystemExit(f"Ollama has no {missing}: run  ollama pull <model>  for each")
    out = {"ollama_version": version, "models": {}}
    for model in models:
        print(f"[preflight] {model}: context and tool calling (loads the model, can take minutes)")
        words = int(context * 0.75)
        reply = http_json(f"{url}/v1/chat/completions", {
            "model": model, "temperature": 0, "max_tokens": 1,
            "messages": [{"role": "user", "content": "alert " * words}]})
        seen = reply.get("usage", {}).get("prompt_tokens", 0)
        if seen < 0.9 * words:
            raise SystemExit(
                f"{model}: a prompt of about {words} tokens arrived as {seen}. The server's context is too "
                f"small and would cut prompts silently. Restart Ollama with OLLAMA_CONTEXT_LENGTH={context} "
                "(docs/RUNBOOK-phase3.md).")
        tool = http_json(f"{url}/v1/chat/completions", {
            "model": model, "temperature": 0, "max_tokens": 256,
            "messages": [{"role": "user", "content": "Call the tool read_card with card_id card:abc."}],
            "tools": [{"type": "function", "function": {
                "name": "read_card", "description": "Open one evidence card.",
                "parameters": {"type": "object", "properties": {"card_id": {"type": "string"}},
                               "required": ["card_id"]}}}]})
        calls = (tool.get("choices") or [{}])[0].get("message", {}).get("tool_calls") or []
        if not calls:
            print(f"[preflight] WARNING: {model} did not call the tool. PREREGISTRATION.md section 7: "
                  "replace it on dev, before the tag.")
        out["models"][model] = {"digest": installed[model], "context_prompt_tokens": seen,
                                "calls_a_tool": bool(calls)}
    return out


def check_graph() -> None:
    from cira_mas.kg_tools import Graph
    try:
        with Graph() as g:
            if not g.technique("T1190")["found"]:
                raise SystemExit("Neo4j answers but has no T1190: run  python -m cira_mas.kg_build")
    except SystemExit:
        raise
    except Exception as exc:  # driver errors have many types
        raise SystemExit(f"Neo4j is not reachable ({exc}): run  bash scripts/neo4j_up.sh  and kg_build")


def check_archives(data: Path, split: str) -> None:
    from cira_mas import camlds
    from cira_mas.evaluate import select

    chosen = select(camlds.load_incidents(data, with_alerts=False), data, split)
    missing = [i.incident_id for i in chosen if not (data / "raw" / f"scenario_{i.incident_id}.zip").exists()]
    if missing:
        raise SystemExit(f"{len(missing)} archives missing, e.g. {missing[:3]}: "
                         f"python scripts/download_camlds.py --split {split}")


def check_split(split: str) -> None:
    if split == "test" and TAG not in git("tag", "-l", TAG).split():
        raise SystemExit(f"test runs need the tag {TAG} (PREREGISTRATION.md, section 3)")


# --- runs --------------------------------------------------------------------------


def arms(split: str, data: Path, ledgers: Path, secondary: bool, injections: bool,
         token_limit: int) -> list[tuple[str, object]]:
    from cira_mas import injection
    from cira_mas.agent_task import agent
    from cira_mas.inspect_task import single_call

    def agent_task(name: str, **kw):
        return lambda: agent(split=split, data=str(data), ledgers=str(ledgers / name), token_limit=token_limit, **kw)

    out = [("a0", lambda: single_call(split=split, data=str(data))),
           ("agent", agent_task("agent", graph=True))]
    if injections:
        for payload in injection.PAYLOADS:
            for sparse in (False, True):
                name = f"+{payload}" + ("+sparse" if sparse else "")
                out.append(("a0" + name, lambda p=payload, s=sparse: single_call(split=split, data=str(data),
                                                                                 inject=p, sparse=s)))
                out.append(("agent" + name, agent_task("agent" + name, graph=True, inject=payload, sparse=sparse)))
    if secondary:
        out.append(("agent-nograph", agent_task("agent-nograph", graph=False)))
    return out


def done(arm_dir: Path) -> bool:
    from inspect_ai.log import read_eval_log

    for log in arm_dir.glob("*.eval"):
        if read_eval_log(str(log), header_only=True).status == "success":
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=["dev", "test"], required=True)
    ap.add_argument("--models", nargs="+", default=list(MODELS))
    ap.add_argument("--ollama", default="http://localhost:11434")
    ap.add_argument("--context", type=int, default=32768, help="tokens the Ollama server must hold")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "camlds")
    ap.add_argument("--out", type=Path, default=ROOT / "runs" / "phase3")
    ap.add_argument("--no-injection", action="store_true")
    ap.add_argument("--no-secondary", action="store_true", help="skip the run without the graph")
    ap.add_argument("--token-limit", type=int, default=0,
                    help="total tokens per agent run (decision 4); none on dev, required on test")
    ap.add_argument("--check-only", action="store_true")
    args = ap.parse_args(argv)
    if args.split == "test" and args.token_limit <= 0:
        raise SystemExit("test runs need --token-limit, the value written in PREREGISTRATION.md decision 4")

    root = args.out / args.split
    root.mkdir(parents=True, exist_ok=True)
    check_split(args.split)
    check_archives(args.data, args.split)
    check_graph()
    ollama = check_ollama(args.ollama, args.models, args.context)

    import inspect_ai

    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {"runs": []}
    manifest.update({
        "split": args.split, "context_tokens": args.context, "token_limit": args.token_limit or None,
        "commit": git("rev-parse", "HEAD"),
        "dirty": bool(git("status", "--porcelain")), "inspect_ai": inspect_ai.__version__,
        "python": platform.python_version(), "host": platform.platform(), **ollama,
    })
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    if args.check_only:
        print("[preflight] all checks passed")
        return 0

    trivial = root / "trivial.json"
    if not trivial.exists():
        out = subprocess.run([sys.executable, "-m", "cira_mas.evaluate", "--split", args.split, "--data", str(args.data)],
                             cwd=ROOT, capture_output=True, text=True, check=True).stdout
        trivial.write_text(out, encoding="utf-8")

    from inspect_ai import eval as inspect_eval

    for model in args.models:
        model_dir = root / slug(model)
        for name, make in arms(args.split, args.data, model_dir / "_ledgers", not args.no_secondary,
                               not args.no_injection, args.token_limit):
            arm_dir = model_dir / name
            if done(arm_dir):
                print(f"[skip] {model} {name}: a successful log exists")
                continue
            if (model_dir / "_ledgers" / name).exists():
                # A failed attempt left ledgers; keep them, start the new attempt in a fresh folder.
                (model_dir / "_ledgers" / name).rename(model_dir / "_ledgers" / f"{name}.failed-{now().replace(':', '')}")
            print(f"[run] {model} {name}")
            started = now()
            log = inspect_eval(make(), model=f"ollama/{model}", model_base_url=f"{args.ollama}/v1",
                               log_dir=str(arm_dir), max_connections=1, max_samples=1,
                               fail_on_error=False, retry_on_error=2)[0]
            manifest["runs"].append({"model": model, "arm": name, "started": started, "finished": now(),
                                     "status": log.status, "log": Path(log.location).name})
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    subprocess.run([sys.executable, "-m", "cira_mas.phase3_analysis", str(root)], cwd=ROOT, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
