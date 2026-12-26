"""The scripted demo: four recorded situations replayed through the real Drishti pipeline, with narration.

    backend\\.venv\\Scripts\\python.exe scripts\\run_demo.py            offline (default): cached real Nemotron replies
    backend\\.venv\\Scripts\\python.exe scripts\\run_demo.py --live     calls the LLM configured in .env (Nemotron or Ollama)
    add --step to wait for Enter before each scene, --pass 2 or 3 to use another pass's cached replies

The story (about 3 minutes live): normal activity on a domain controller, LSASS memory dumping on it, PsExec
lateral movement, and whoami user discovery. Everything that decides is the app's own code: the Watcher (Sigma,
fallback checks, Isolation Forest), the 10 s quiet wait, the graph, MITRE retrieval, the Detective's checks, the
Confidence Gate with the settings in .env (0.80, baseline weights, kept after the Phase 8 calibration) and the
Bouncer, which is always simulated here. Offline, only the LLM's answer is taken from the Phase 8 runs
(``evaluation/results/runs/full``); the gate still scores and routes it live, so the routes shown are computed now.
As in the evaluation, the Atomic Red Team names and technique ids in the recordings are hidden from the AI.

Needs PostgreSQL and ChromaDB (``docker compose up -d``); no internet in offline mode. Uses its own database,
``drishti_demo``, emptied at the start. To see and decide the incidents in the dashboard afterwards, start the
backend on that database: ``$env:POSTGRES_DB = "drishti_demo"`` before ``uvicorn`` (see README).
"""

import argparse
import json
import os
import re
import sys
import textwrap
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
os.environ["DRISHTI_HARNESS_DB"] = "drishti_demo"
sys.path.insert(0, str(ROOT / "evaluation"))

import harness  # noqa: E402  (first: it selects the database and keeps mitigation simulated)
from app.core.config import get_settings  # noqa: E402
from app.llm.provider import LLMHealth, LLMReply  # noqa: E402

RESULTS = ROOT / "evaluation" / "results"
WIDTH = 100

SCENES: list[dict[str, Any]] = [
    {"slice": "background/T1003.001_win-dc-807.xml", "title": "Normal activity", "short": "Normal activity",
     "say": "A domain controller doing its normal work: Windows services and the Splunk forwarder. Drishti should stay quiet."},
    {"slice": "attacks/T1003.001.xml", "title": "LSASS memory dumping (T1003.001)", "short": "LSASS dumping",
     "say": "On the same server an attacker runs procdump and comsvcs.dll to copy LSASS memory, where Windows keeps passwords."},
    {"slice": "attacks/T1021.002.xml", "title": "PsExec (labelled T1021.002)", "short": "PsExec",
     "say": "PsExec, the remote-admin tool attackers use to spread, runs 'reg save' of the LSA secrets as SYSTEM. "
            "The scenario is labelled lateral movement; watch what the AI calls it. Only 10 events, no network event."},
    {"slice": "attacks/T1033.xml", "title": "User discovery with whoami (T1033)", "short": "whoami discovery",
     "say": "whoami, quser and qwinsta in a quick burst: the attacker asks who is logged on. Admins use these tools too."},
]
STAGE_SAYS = {"detective": "Detective investigates: MITRE ATT&CK search + LLM", "gate": "Confidence Gate scores the evidence",
              "bouncer": "Bouncer acts (simulated)", "human": "sent to a person: waiting for analyst approval", "closed": "incident closed",
              "watcher": "Watcher gathers more context"}


def say(text: str = "", indent: int = 0) -> None:
    pad = " " * indent
    print(textwrap.fill(text, WIDTH, initial_indent=pad, subsequent_indent=pad) if text else "", flush=True)


# --- the LLM ------------------------------------------------------------------------------------------------


class CachedNemotron:
    """Offline: answers with the real Nemotron reply recorded for this alert in a Phase 8 pass.

    The alert is recognised by the Sigma hint's technique ids in the prompt (unique per alert within a recording).
    """

    name = "nemotron (cached)"

    def __init__(self, pass_no: int) -> None:
        self.replies: dict[tuple[str, tuple[str, ...]], dict[str, Any]] = {}
        self.model = "unknown"
        self.slice = ""
        for path in sorted((RESULTS / "runs" / "full" / f"pass{pass_no}").glob("*.json")):
            run = json.loads(path.read_text(encoding="utf-8"))
            self.model = run["model"]
            chats = [c for c in run["calls"] if c["kind"] == "chat"]
            for inc in run["incidents"]:
                began = next((s["at"] for s in inc["stages"] if s["to"] == "detective"), None)
                ended = next((s["at"] for s in inc["stages"] if s["to"] == "gate"), None)
                mine = [c for c in chats if began and ended and began <= c["at"] <= ended]
                if mine:
                    self.replies[(run["slice"], tuple(sorted(inc["hints"])))] = mine[-1]
        if not self.replies:
            raise SystemExit(f"no cached replies in evaluation/results/runs/full/pass{pass_no}")

    def generate_json(self, system: str, user: str, **_: Any) -> LLMReply:
        found = re.search(r'"sigma_hint":\s*\{.*?"techniques":\s*(\[[^\]]*\])', user, re.S)
        hints = tuple(sorted(json.loads(found.group(1)))) if found else ()
        call = self.replies.get((self.slice, hints))
        if call is None:
            raise RuntimeError(f"no cached reply for {self.slice} {hints}")
        return LLMReply(text=call["reply"], provider=self.name, model=self.model, latency_ms=int(call["seconds"] * 1000), attempts=1)

    def health(self) -> LLMHealth:
        return LLMHealth(provider=self.name, model=self.model, ok=True, detail="cached replies from the Phase 8 runs")


def live_provider() -> Any:
    """The configured LLM, behind the evaluation's leak check (a prompt that names an answer is not sent)."""
    s = get_settings()
    if s.LLM_PROVIDER == "nemotron":
        provider, _ = harness.nemotron()
        return provider
    from app.llm.provider import get_provider

    return harness.GuardedProvider(get_provider(s))


# --- narration --------------------------------------------------------------------------------------------------


class NarratingHub(harness.RecordingHub):
    """Prints each alert and stage change as it happens."""

    def __init__(self) -> None:
        super().__init__()
        self.alerts: dict[str, str] = {}  # alert id -> rule title
        self.t0 = time.monotonic()

    def publish(self, event_type: str, data: Any) -> None:
        super().publish(event_type, data)
        d = data.model_dump(mode="json", by_alias=True) if hasattr(data, "model_dump") else data
        stamp = f"[{time.monotonic() - self.t0:5.1f}s]"
        if event_type == "alert" and d["id"] not in self.alerts:
            self.alerts[d["id"]] = d["rule_title"]
            say(f"{stamp} Watcher: ALERT on {d['host']}: {d['rule_title']} ({d['severity']}, {d['detection']})", 2)
        elif event_type == "stage_change" and d["to"] in STAGE_SAYS and (d["to"] != "watcher" or d.get("from") == "detective"):
            what = self.alerts.get((d.get("incident") or {}).get("alert_id", ""), "")
            say(f"{stamp}   -> {STAGE_SAYS[d['to']]}" + (f"  [{what}]" if what and len(self.alerts) > 1 else ""), 2)


def record_of(aid: str) -> str:
    """How this alert went in the 3 Phase 8 passes."""
    path = RESULTS / "calibration.json"
    if not path.exists():
        return ""
    a = json.loads(path.read_text(encoding="utf-8"))["per_alert"].get(aid)
    if not a:
        return ""
    return "Phase 8, 3 passes: " + ", ".join(f"{r} {s:.2f}" for r, s in zip(a["routes"], a["scores"], strict=True))


def explain(inc: dict[str, Any], slice_file: str) -> list[str]:
    v = inc.get("verdict") or {}
    b = inc.get("breakdown") or {}
    lines = []
    if v:
        verdict = "malicious" if v.get("is_malicious") else "benign" if v.get("is_malicious") is False else "no verdict"
        lines.append(f"Detective: {v.get('technique_id') or '-'} {v.get('technique_name') or ''} | {verdict}, confidence "
                     f"{v.get('confidence') if v.get('confidence') is not None else '-'} | suggests {v.get('suggested_action') or '-'}")
        reason = re.split(r"(?<=[.!?])\s", (v.get("reasoning") or "").strip())
        if reason and reason[0]:
            lines.append("  why: " + " ".join(reason[:2]))
    if b:
        sig = b.get("signals") or {}
        parts = [f"{n} {s['value']:.2f} x {s['weight']:.2f}" for n, s in sig.items() if s.get("value") is not None]
        lines.append(f"Gate: score {b.get('confidence', 0):.2f} = " + " + ".join(parts) + f"  ({b.get('profile')} weights)")
        lines.append(f"Route: {str(inc.get('decision')).upper()}: {b.get('reason')}")
    acts = [a for a in inc.get("actions") or [] if a.get("by") == "bouncer"]
    for a in acts:
        lines.append(f"Bouncer: {a['type']} {a['target']} ({a['mode']}, {'done' if a['success'] else 'refused'})")
    if inc.get("decision") == "human":
        lines.append("Bouncer: nothing yet; a person approves or rejects on the dashboard.")
    aid = f"{Path(slice_file).stem}/{inc['key']}"
    if rec := record_of(aid):
        lines.append(rec)
    return lines


# --- the demo --------------------------------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="cached real Nemotron replies from Phase 8 (default)")
    mode.add_argument("--live", action="store_true", help="call the LLM configured in .env")
    ap.add_argument("--pass", dest="pass_no", type=int, default=1, choices=(1, 2, 3), help="which Phase 8 pass's replies (offline)")
    ap.add_argument("--step", action="store_true", help="wait for Enter before each scene")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    s = get_settings()
    provider: Any = live_provider() if args.live else CachedNemotron(args.pass_no)
    health = provider.health()
    say("=" * WIDTH)
    say("PROJECT DRISHTI: autonomous AI SOC demo")
    say(f"LLM: {provider.model} ({'live' if args.live else f'offline, real replies recorded in Phase 8 pass {args.pass_no}'}). "
        f"Gate: act alone from {s.CONFIDENCE_THRESHOLD:.2f}, dismiss below {s.DISMISS_THRESHOLD:.2f}, baseline weights. "
        f"Mitigation: simulated (no real firewall or host is touched).")
    say("=" * WIDTH)
    if not health.ok:
        say(f"The LLM is not reachable: {health.detail}. Try the offline mode: scripts\\run_demo.py --offline")
        return 1
    harness.prepare_database()
    harness.empty_database()
    from app.rag.retriever import get_retriever

    retriever = get_retriever()
    summary: list[tuple[str, str, str, str]] = []
    for n, scene in enumerate(SCENES, 1):
        say()
        say(f"SCENE {n}/{len(SCENES)}: {scene['title']}")
        say(scene["say"], 2)
        if args.step:
            input("  (Enter to play) ")
        if isinstance(provider, CachedNemotron):
            provider.slice = scene["slice"]
        hub = NarratingHub()
        run = harness.run_slice(scene["slice"], provider, retriever, delay_seconds=s.AUTO_INVESTIGATE_DELAY_SECONDS,
                                speed=1.0, hub=hub, fresh=False)
        say(f"Replayed {run['events']} recorded Sysmon events, {len(run['incidents'])} alert(s).", 2)
        if not run["incidents"]:
            say("No alert: normal activity stays quiet.", 2)
            summary.append((scene["short"], "-", "no alert", "-"))
        for inc in run["incidents"]:
            say()
            say(f"Alert {inc['host']}: {inc['rule_title']}", 2)
            for line in explain(inc, scene["slice"]):
                say(line, 4)
            act = ", ".join(f"{a['type']} (simulated)" for a in inc.get("actions") or [] if a.get("by") == "bouncer" and a.get("success"))
            summary.append((scene["short"], f"{inc['key']} {inc['rule_title'][:40]}", f"{inc.get('decision')} {inc.get('confidence') or 0:.2f}",
                            act or ("waits for a person" if inc.get("decision") == "human" else "-")))
    say()
    say("=" * WIDTH)
    say("SUMMARY (routes computed now by the gate, threshold and weights unchanged)")
    print(f"  {'Scene':17} | {'Alert':42} | {'Route':11} | Action")
    for title, alert, route, action in summary:
        print(f"  {title:17} | {alert[:42]:42} | {route:11} | {action}", flush=True)
    say()
    say("Honest notes: the plan once expected whoami to be dismissed; it goes to a person, because the AI calls the burst "
        "malicious and the score stays between 0.40 and 0.80. In Phase 8 LSASS acted alone in 2 of 3 passes (0.79 once). "
        "For PsExec the AI answered credential dumping in every pass (LSA secrets, T1003.004, twice; T1003.001 once): the "
        "recorded command is an Atomic T1003.004 test run through PsExec, but the locked label is T1021.002, so Phase 8 "
        "scores it as a miss.")
    say("Incidents waiting for a person are in the database drishti_demo: start the backend on it to approve or reject them in the dashboard.")
    say("=" * WIDTH)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
