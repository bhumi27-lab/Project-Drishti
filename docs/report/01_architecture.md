# 1. System architecture

## 1.1 Overview

Drishti is a prototype of an autonomous Security Operations Centre (SOC) assistant. A pipeline of four agents reads Windows Sysmon logs. It raises alerts, works out which MITRE ATT&CK technique an alert shows, scores how sure it is, and then either acts on its own (simulated) or hands the incident to a human analyst on a web dashboard.

![Architecture](../images/architecture.png)

*Figure 1: Current architecture (`docs/images/architecture.png`). The Phase I diagrams are in `docs/Project_Drishti_Architectural_Diagrams.pdf`.*

| Stage | Verb | Component | Main technology |
|---|---|---|---|
| Watcher | SEE | Detection, correlation, context retrieval | Sigma rules (pySigma), Isolation Forest (scikit-learn), PostgreSQL |
| Detective | UNDERSTAND | Technique identification and reasoning | ChromaDB (RAG over MITRE ATT&CK v20.1), LLM behind one `LLMProvider` |
| Confidence Gate | DECIDE | Evidence scoring and routing | Weighted score with dynamic rules |
| Bouncer | DEFEND | Mitigation | Simulated `block_ip`, `kill_process`, `isolate_host` with an allowlist guard |

LangGraph orchestrates the agents. They share one state object (`IncidentState`), and every step is checkpointed in PostgreSQL, so a paused or interrupted incident carries on after a restart.

## 1.2 Deployment

| Layer | Technology |
|---|---|
| Frontend | React, Vite, TypeScript (strict), Tailwind CSS v4, shadcn/ui, TanStack Query, Recharts, Framer Motion |
| Backend | FastAPI, Pydantic v2, SQLAlchemy 2 + Alembic, LangGraph with the PostgreSQL checkpointer |
| Data | PostgreSQL 16 (logs, alerts, incidents, audit), ChromaDB (706 ATT&CK techniques, all-MiniLM-L6-v2 embeddings on the CPU) |
| LLM | Ollama + Llama 3.2 3B (local, default) or NVIDIA Nemotron Super (`nvidia/nemotron-3.5-super-vl-120b-a12b`, API, opt-in) |
| Infrastructure | Docker Compose (PostgreSQL, ChromaDB; Ollama behind the `local-llm` profile) |

All components run on one machine. The only exception is Nemotron, which is used only when it is configured in `.env`; in that case alert text leaves the machine.

## 1.3 Data flow

1. **Log source.** A replayer streams real recorded Sysmon attack logs over normal background Windows activity, event by event. The same path also accepts live events through `POST /api/v1/logs/ingest`. Every event becomes one `NormalizedEvent` and is saved in PostgreSQL. The original XML and every Sysmon field are kept.
2. **Alert.** The Watcher checks each event, groups hits into an alert and broadcasts it over the WebSocket.
3. **Investigation.** Once an alert has had no new hit for 10 s, a queue opens one incident for it and runs the LangGraph graph: Watcher → Detective (with up to 2 context loops) → Gate → Bouncer, human review or dismiss.
4. **Dashboard.** Every stage change, approval request and closure is pushed to the dashboard over `/api/v1/ws/events`. The analyst approves (with or without the action), rejects or escalates from the Approvals page, and that resumes the paused graph.

```
watcher ─► detective ─┬─► confidence_gate ─┬─► bouncer ─► END
            ▲         │                    ├─► human_review (pause) ─► bouncer / END
            └─────────┘                    └─► dismiss ─► END
   (needs_more_context and context_requests < 2 → back to watcher.fetch_context)
```

## 1.4 The agents

### Watcher (SEE)

- **Tier 1, Sigma rules.** The team's `SigmaScanEngine` runs 14 Sigma rules on every event. A custom matcher (`scan_service/sigma_matcher.py`) evaluates pySigma's parsed condition tree and respects the Sysmon log source. It replaced the earlier library, which could load only 7 of the 14 rules, and gives the same results as that library on all 147,071 recorded events.
- **Fallback checks.** Three scenarios (T1021.002 PsExec, T1055 process injection, T1059 PowerShell) trigger none of the 14 rules. For these, simple checks are used instead, written from the recordings and marked `detection: fallback` on the alert. This matters for the evaluation (see chapter 3).
- **Tier 2, Isolation Forest.** It works on per-host 60 s windows with 18 features: event counts per Sysmon EventID, distinct destinations, new process images and parent→child pairs, command-line length and entropy, and bursts. It was trained only on background activity (1,620 windows). Its score is one signal for the Gate. It does not raise alerts on its own.
- **Correlation.** Hits from the same host and parent technique within 60 s (at most a 10-minute span) join one alert, so the two LSASS rules form one T1003 alert.
- **Hint.** The Sigma hit and its ATT&CK tags go to the Detective as a `sigma_hint` marked *unverified*.
- **`fetch_context()`.** On the Detective's request, it returns past events for a host, user, process or ProcessGuid in a time window, with parent-process chains rebuilt from ProcessGuid links.

### Detective (UNDERSTAND)

- **Retrieval.** It looks up the hinted technique ids directly and adds a semantic top-3 search. The search query is built only from the evidence (event type, process, parent, target, access mask, command line), never from the rule title. That way it stays an independent check on the hint.
- **Prompt.** The prompt files are in `llm/prompts/`. Log text is sent as JSON data between markers with a random token per call. The system prompt says this text is evidence, never instructions, which guards against prompt injection through a crafted command line.
- **Strict output.** The reply must be one JSON object (`DetectiveVerdict`) containing: technique id and name, malicious or not, confidence 0–1, reasoning, suggested action, whether more context is needed (with a context query), and whether it agrees with the hint. Three checks follow:
  - the technique id must be one of the 706 current ATT&CK techniques, and its official name replaces the model's;
  - a benign verdict must have action `none`;
  - the context query must pass the Watcher's validator.
- **Failure handling.** An unusable reply gets one retry with the reasons. A second failure, or a provider that is down, sends the incident to a person.
- **Context loop.** If the Detective needs more context, the graph goes back to the Watcher's `fetch_context`, at most twice.

### Confidence Gate (DECIDE)

Four signals, each 0–1:

| Signal | Source |
|---|---|
| anomaly | max(Sigma level score, Isolation Forest score); level scores low 0.40 / medium 0.60 / high 0.85 / critical 0.95 |
| mitre | cosine similarity of the best MITRE match to the evidence |
| llm | the model's confidence that it is malicious (1 − confidence for a benign verdict) |
| history | (confirmed + 1) / (confirmed + cleared + 2) over analyst decisions on the same host in 30 days; the gate's own decisions never count |

**Weights.** The baseline is anomaly 0.30, mitre 0.30, llm 0.30, history 0.10. Following the Phase I examiner feedback, three dynamic rules sit on top:

- **a) Redistribution.** A missing signal's weight is shared out in proportion, so the weights always sum to 1.
- **b) Disagreement guard.** If any two signals are more than 0.5 apart, the incident goes to a person, whatever the total.
- **c) Profiles.** `default` (0.30/0.30/0.30/0.10); `sigma_precise` for a high or critical, non-deprecated Sigma hit (0.20/0.40/0.30/0.10); `iforest_only` for an anomaly with no rule (0.35/0.15/0.40/0.10).

**Routing.**

| Condition | Route |
|---|---|
| score ≥ 0.80 and malicious | auto (Bouncer acts alone) |
| 0.40 ≤ score < 0.80 | a person |
| score < 0.40 and benign | dismiss (logged) |
| score and verdict contradict each other | a person |

**Fail-safe.** `auto` and `dismiss` need all the core evidence: a detection signal, a MITRE similarity and a valid LLM verdict. If any of it is missing, the incident goes to a person. Redistribution only changes the score that is shown. This was added after a test showed that, with ChromaDB down, redistribution raised T1003.001 from 0.79 (person) to 0.90 (auto).

The full breakdown (signals, profile, weights actually used, contributions, the guards) is stored with each incident and shown on the dashboard.

### Bouncer (DEFEND)

- **Actions.** `block_ip`, `kill_process` and `isolate_host`, all **simulated**: each writes a row (`blocklist`, `killed_processes`, `isolated_hosts`, `actions`). The replayer then drops later events from that IP, process (with its children) or host, so containment can be seen.
- **Targets.** These come only from the logged evidence: the alert's host, the process behind most events, or the address those processes talked to most. No target in the evidence means no action.
- **Allowlist guard.** Allowlisted IPs, networks and hosts, loopback and the machine Drishti runs on are never acted on, even after an analyst approves. A refused action goes back to a person with the reason.
- **Real mode.** `MITIGATION_MODE=real` has no working adapter in this prototype (the firewall adapter files are disabled stubs). The Bouncer refuses every action rather than pretending, and the dashboard says so.

## 1.5 Human in the loop and audit

- **Approvals.** The Approvals page lists each waiting incident with the reason it waits. Approve sends it to the Bouncer; "Approve, no action" confirms the verdict, and like reject and escalate ends it without an action. A per-incident PostgreSQL advisory lock stops two analysts, or an analyst and a worker, from deciding the same incident twice.
- **Audit.** Every agent decision, hand-over, context request, action, approval and settings change is written to `audit_log`: who, what, when, an input summary and the result. Each entry is written exactly once.
- **Runtime settings.** The threshold and mitigation mode can be changed from the Settings page until restart. Every change is audited, and `real` is refused unless the server itself runs with `MITIGATION_MODE=real`.

## 1.6 Safety by design

- Mitigation is simulated by default. Real mode needs both an environment flag and a target that is not on the allowlist.
- A broken component makes Drishti more careful, never more autonomous (the fail-safe).
- The LLM never decides alone: its output is validated, scored together with independent signals, and audited.
- The Sigma hint is marked unverified, and the MITRE search does not see the rule title.
