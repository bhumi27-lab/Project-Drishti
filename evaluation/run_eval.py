"""Phase 8 evaluation on the replay slices (docs/PROJECT_PLAN.md, Phase 8).

  python evaluation/run_eval.py --mode sigma-only   the baseline: raw Sigma matches only, no LLM
  python evaluation/run_eval.py --mode full         Drishti end to end with Nemotron, 3 passes (--passes); continues where it stopped
  python evaluation/run_eval.py --report            metrics, tables, charts and the scoring sheet from the saved runs
  python evaluation/run_eval.py --calibrate         Part B: leave-one-scenario-out calibration and learned weights (offline)
  python evaluation/run_eval.py --check-prompts   build every prompt with a stand-in LLM and search it for answers (sends nothing)
  python evaluation/run_eval.py --pilot           one real Nemotron investigation: the T1003.001 LSASS alert
                                                  (each is kept as results/pilot_<n>.json, failed ones too)

Run with backend\\.venv\\Scripts\\python.exe from the repo root. Uses the database ``drishti_eval``
only, and refuses to start if the labels changed since they were locked.
"""

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import harness  # noqa: E402  (first: it selects the evaluation database)
import labelling  # noqa: E402
import masking  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.llm.provider import LLMHealth, LLMReply  # noqa: E402

RESULTS = harness.ROOT / "evaluation" / "results"
ATTACKS = [s for s in labelling.slices() if s.startswith("attacks/")]


class StandInLLM:
    """No network. Asks for as much context as it may, so the prompts hold everything a real run could show."""

    name, model = "stand-in", "none"

    def generate_json(self, system: str, user: str, **_: Any) -> LLMReply:
        asks = {"before_seconds": 3600, "after_seconds": 3600, "limit": 200}
        reply = {"technique_id": None, "technique_name": None, "is_malicious": False, "confidence": 0.5, "reasoning": "stand-in",
                 "suggested_action": "none", "needs_more_context": True, "context_query": asks, "agrees_with_hint": False}
        return LLMReply(text=json.dumps(reply), provider=self.name, model=self.model, latency_ms=0, attempts=1)

    def health(self) -> LLMHealth:
        return LLMHealth(provider=self.name, model=self.model, ok=True, detail="stand-in")


class NotedRetriever:
    """The real retriever; keeps the search text it was given."""

    def __init__(self) -> None:
        from app.rag.retriever import get_retriever

        self._inner = get_retriever()
        self.queries: list[str] = []
        self.semantic_only: list[list[dict[str, Any]]] = []

    def retrieve(self, hints: list[str], events: list[dict[str, Any]], k: int | None = None) -> Any:
        result = self._inner.retrieve(hints, events, k)
        self.queries.append(result.query)
        # The same evidence with no hinted technique looked up: the search alone, over all 706 techniques.
        alone = self._inner.retrieve([], events, SEMANTIC_TOP_K)
        self.semantic_only.append([{"technique_id": m.technique_id, "similarity": m.similarity} for m in alone.semantic])
        return result


SEMANTIC_TOP_K = 10


def check_prompts() -> int:
    prompts = searches = decoded = 0
    problems: list[str] = []
    hint_names, alerts = {}, 0
    out = []
    for name in ATTACKS:
        provider, retriever = harness.GuardedProvider(StandInLLM()), NotedRetriever()
        run = harness.run_slice(name, provider, retriever, delay_seconds=0.5, speed=1e6)
        alerts += len(run["incidents"])
        prompts, searches = prompts + len(provider.prompts), searches + len(retriever.queries)
        problems += [f"{name}: blocked prompt {b}" for b in provider.blocked]
        for text in [*provider.prompts, *retriever.queries]:
            decoded += len(masking.decoded_parts(text))
        for q in retriever.queries:
            problems += [f"{name}: search text {x}" for x in masking.leaks(q)]
        for i in run["incidents"]:
            hint_names[f"{name[8:-4]}/{i['key']}"] = i["hints"]
            if i["verdict"].get("route") != "gate":
                problems.append(f"{name}/{i['key']}: {i['verdict'].get('reason')}")
        out.append({"slice": name, "prompts": provider.prompts, "searches": retriever.queries})
    harness.CACHE.mkdir(parents=True, exist_ok=True)
    (harness.CACHE / "prompts.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{alerts} alerts, {prompts} prompts, {searches} RAG searches, {decoded} encoded commands decoded and read")
    print(f"answers found outside the Sigma hint and the MITRE search results: {len(problems)}")
    for p in problems:
        print("  ", p)
    print("techniques the Sigma hint names:", json.dumps(hint_names))
    return 1 if problems else 0


def pilot() -> int:
    from app.agents.detective import MAX_REPLY_TOKENS

    path = RESULTS / f"pilot_{len(list(RESULTS.glob('pilot_*.json'))) + 1}.json"  # never overwrites an earlier one
    s = get_settings()
    provider, transport = harness.nemotron()
    health = provider.health()
    if not health.ok:
        print(f"not started: {health.detail}")
        return 1
    run = harness.run_slice("attacks/T1003.001.xml", provider, NotedRetriever(), delay_seconds=s.AUTO_INVESTIGATE_DELAY_SECONDS, speed=1.0)
    result = {"model": provider.model, "labels_locked_at": labelling.check_lock()["locked_at"],
              "settings": {"max_reply_tokens": MAX_REPLY_TOKENS, "timeout_seconds": s.LLM_TIMEOUT_SECONDS, "delay_seconds": s.AUTO_INVESTIGATE_DELAY_SECONDS, "threshold": s.CONFIDENCE_THRESHOLD, "dismiss": s.DISMISS_THRESHOLD,
                           "mitigation": s.MITIGATION_MODE}, "summary": harness.call_summary(transport.calls),
              "blocked_prompts": provider.blocked, "calls": transport.calls, "prompts": provider.prompts, **run}
    RESULTS.mkdir(exist_ok=True)
    with path.open("x", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)
    print(path.name, json.dumps(result["summary"]))
    return 0


# --- the two modes --------------------------------------------------------------------------------------


class ProviderStopped(RuntimeError):
    """NVIDIA refused, ran out, or cut a reply off: stop here, keep what is saved."""


def _save(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(path)  # a stopped run never leaves half a file


def _provider_problem(calls: list[dict[str, Any]], run: dict[str, Any], blocked: list[list[str]]) -> str | None:
    """Why this slice's result cannot count as a measurement of Drishti, or None."""
    if blocked:
        return f"a prompt was blocked for naming an answer: {blocked}"
    for c in calls:
        if c["kind"] != "chat":
            continue
        if c.get("status") in (401, 402, 403):
            return f"NVIDIA refused the request (HTTP {c['status']}): key, credits or access"
        if c.get("finish_reason") == "length":
            return f"a reply was cut off at the token limit ({(c.get('usage') or {}).get('completion_tokens')} tokens)"
    for i in run["incidents"]:
        reason = (i.get("verdict") or {}).get("reason", "")
        if any(x in reason for x in ("LLM failed", "LLM unavailable", "health check failed", "the investigation failed")):
            return f"{i['key']}: {reason}"
    return None


def full_mode(passes: int) -> int:
    """Every pass replays the 6 attack slices; pass 1 also the 7 background slices. One file per slice, so a stop loses nothing."""
    from app.agents.detective import MAX_REPLY_TOKENS

    s = get_settings()
    provider, transport = harness.nemotron()
    health = provider.health()
    if not health.ok:
        print(f"not started: {health.detail}")
        return 1
    backgrounds = [x for x in labelling.slices() if x.startswith("background/")]
    for n in range(1, passes + 1):
        for name in ATTACKS + (backgrounds if n == 1 else []):
            path = RESULTS / "runs" / "full" / f"pass{n}" / f"{Path(name).stem}.json"
            if path.exists():
                continue
            transport.calls.clear()
            provider.prompts.clear()
            provider.blocked.clear()
            retriever = NotedRetriever()
            print(f"pass {n}: {name} ...", flush=True)
            run = harness.run_slice(name, provider, retriever, delay_seconds=s.AUTO_INVESTIGATE_DELAY_SECONDS, speed=1.0)
            problem = _provider_problem(transport.calls, run, provider.blocked)
            record = {"mode": "full", "pass": n, "model": provider.model, "labels_locked_at": labelling.check_lock()["locked_at"],
                      "settings": {"max_reply_tokens": MAX_REPLY_TOKENS, "timeout_seconds": s.LLM_TIMEOUT_SECONDS, "threshold": s.CONFIDENCE_THRESHOLD, "dismiss": s.DISMISS_THRESHOLD,
                                   "delay_seconds": s.AUTO_INVESTIGATE_DELAY_SECONDS, "weights_default": s.GATE_WEIGHTS_DEFAULT.model_dump(),
                                   "weights_sigma_precise": s.GATE_WEIGHTS_SIGMA_PRECISE.model_dump(), "mitigation": s.MITIGATION_MODE},
                      "summary": harness.call_summary(transport.calls), "calls": transport.calls, "rag_searches": retriever.queries,
                      "semantic_only": retriever.semantic_only, **run}
            if problem:
                _save(RESULTS / "runs" / "stopped" / f"pass{n}_{Path(name).stem}.json", record | {"stopped_because": problem})
                print(f"STOPPED: {problem}. Kept everything saved so far; this slice is not counted.")
                return 2
            _save(path, record)
            print(f"  {len(run['incidents'])} alert(s), {record['summary']}", flush=True)
    print("all passes done")
    return 0


def sigma_only_mode() -> int:
    """Attack slices at the recording's pace (for the timing); background slices fast (raw matching does not depend on time)."""
    for name in labelling.slices():
        path = RESULTS / "runs" / "sigma-only" / f"{Path(name).stem}.json"
        if not path.exists():
            speed = 1.0 if name.startswith("attacks/") else 1e6
            _save(path, {"mode": "sigma-only", **harness.run_sigma_only(name, speed=speed)})
            print(f"sigma-only: {name} done", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--mode", choices=["sigma-only", "full"])
    what.add_argument("--report", action="store_true")
    what.add_argument("--calibrate", action="store_true")
    what.add_argument("--check-prompts", action="store_true")
    what.add_argument("--pilot", action="store_true")
    ap.add_argument("--passes", type=int, default=3)
    args = ap.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    labelling.check_lock()
    if args.report:
        import report

        return report.main(RESULTS)
    if args.calibrate:
        import calibrate

        return calibrate.main(RESULTS)
    harness.prepare_database()
    if args.mode == "full":
        return full_mode(args.passes)
    if args.mode == "sigma-only":
        return sigma_only_mode()
    return check_prompts() if args.check_prompts else pilot()


if __name__ == "__main__":
    raise SystemExit(main())
