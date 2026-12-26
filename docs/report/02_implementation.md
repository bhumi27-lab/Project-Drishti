# 2. Implementation summary

The work was split into phases, each finished, tested and committed before the next one started. The detailed checklist and dated Progress Log are in `docs/PROJECT_PLAN.md`, section 9. The backend test count after each step is in the Progress Log; it grew from 103 at the Phase I demo to 626 at the end of Phase 8.

| Phase | Dates | Outcome |
|---|---|---|
| 0 Setup | Oct 2026 | Monorepo, frontend and backend skeletons, Docker Compose, project memory files |
| 1 Design + landing | Oct 2026 | "Acid Moss" design system, animated landing page |
| 2 Dashboard on mock data | Oct 2026 | All dashboard pages working offline |
| Phase I review | 9–10 Dec 2026 | Sigma engine merged, real Sysmon replay, end-to-end demo slice; examiner feedback taken in |
| 3 Backend foundation | Dec 2026 | Data model, ingest, replay, WebSocket |
| 4 Watcher | Dec 2026 | Sigma (14/14 rules), Isolation Forest, correlation, context retrieval |
| 5 RAG + Detective | Dec 2026 | ATT&CK in ChromaDB, pluggable LLM, strict verdicts, context loop |
| 6 Orchestration | Dec 2026 | Full LangGraph graph, Gate, Bouncer, approvals, audit |
| 7 Frontend ↔ backend | Dec 2026 | Dashboard on the real API and WebSocket |
| 8 Evaluation | Dec 2026 | Labelled dataset, Sigma-only vs Drishti with Nemotron, calibration |
| 9 Demo, docs, polish | Dec 2026 | Scripted demo, README, UI polish, this material |

## Phase 0: Setup

- Monorepo with `frontend/` (Vite, React, TypeScript, Tailwind v4, shadcn/ui, React Router) and `backend/` (FastAPI with `/health`).
- `docker-compose.yml`, `.env.example`, `.gitignore`.
- `docs/PROJECT_PLAN.md` as the single source of truth, `docs/decisions.md` for dated decisions.

## Phase 1: Design system and landing page

- Colour tokens ("Acid Moss": moss-black background, acid-lime primary, sage borders, coral reserved for threats) and type (Unbounded, Instrument Serif, Inter, JetBrains Mono). See `frontend/src/styles/tokens.css`.
- **Landing page:**
  - a WebGL hero (fibres flowing into a watching iris);
  - a scroll-driven "How it works" railway that shows the auto-versus-human fork;
  - a "Why local" section.
- Reduced motion is respected everywhere.

## Phase 2: Dashboard on mock data

- TypeScript types for logs, alerts, incidents, actions, approvals and stats.
- Seeded mock data and a mock live event stream.
- Seven pages: Dashboard, Alerts, Investigations, Investigation detail, Approvals, Logs, Settings.
- All data goes through `lib/api.ts`, so the backend could later replace the mocks without touching the pages.

## Phase I review and team merge (9–10 Dec 2026)

- **Detection engine.** The team merged Vedang's Sigma scan engine and his recorded Sysmon attack logs into the plan. The log source became a replayer of real recordings instead of a synthetic simulator.
- **Demo slice for the Phase I exam.** Replay → PostgreSQL → live Logs → Sigma Watcher-lite → live Alerts, with a frontend flag for mock or real data. At that point there were 103 backend tests.
- **Examiner feedback.** Fixed equal gate weights are too rigid. Dynamic rules were added to the plan, together with weight learning from analyst decisions.
- **Pluggable LLM.** One `LLMProvider` interface: Ollama default, NVIDIA Nemotron opt-in.

## Phase 3: Backend foundation

- **Data model.**
  - Sysmon-shaped `logs` and `alerts` tables, added on top of the team's existing tables without changing them (Alembic).
  - One `NormalizedEvent` schema for every source.
  - A Sysmon XML parser that fails loudly on Git LFS pointer files.
- **Replay data.** `scripts/slice_logs.py` cuts 6 attack slices and 7 background slices (2,805 events, 4.6 MB) from the 11–157 MB recordings, so the app and tests never need Git LFS.
- **API.**
  - `POST /logs/ingest` (raw XML or JSON, all or nothing), `GET /logs`, `GET /alerts`;
  - replay control (`/replay/start|stop|status|scenario`);
  - the WebSocket `/ws/events`.
- Ingest and replay share one event pipeline.

## Phase 4: Watcher

- **Sigma matcher.** Our own matcher on pySigma's condition tree replaced `sigma-rule-matcher`. All 14 rules now load (7 did before), with the same results as the old library on 147,071 recorded events. `match_event()` runs event by event, and the rules are compiled once.
- **Slices re-cut** with all rules: the slices are unchanged and the background has zero hits (tested).
- **Isolation Forest.** Per-host 60 s windows with 18 features, trained on background only. Attack alerts score 0.60–0.67, against a held-out background median of 0.525 and p95 of 0.601. The separation is narrow, so it is one Gate signal, not a detector.
- **Correlation and hints.** Alerts correlate per host and parent technique. Rule hits and ATT&CK hints are stored on the alert.
- **`fetch_context()`.** Rebuilds parent chains from ProcessGuid, with a strict query schema and a GIN index on the parsed fields.

## Phase 5: RAG and Detective

- **ATT&CK knowledge base.** ATT&CK Enterprise v20.1: 706 live techniques and sub-techniques embedded in ChromaDB (MiniLM on the CPU). Re-runs embed only changed documents.
- **Retriever.** Hinted ids plus an evidence-only semantic top-3, with cosine similarity.
- **`LLMProvider`.** Ollama and Nemotron behind one interface, with:
  - timeouts, and retries with backoff on 429/5xx;
  - a 40 requests/minute limiter for Nemotron;
  - a clear `health()`;
  - the API key never printed or logged.
- **Detective prompt and verdict.** Prompts in files; log text passed as JSON data between random-token markers; strict `DetectiveVerdict` validation; one retry, then a person.
- **Context loop.** LangGraph Detective ↔ `fetch_context`, at most 2 requests.

## Phase 6: Orchestration, Gate, Bouncer, human in the loop

- **Graph.** The full LangGraph graph with PostgreSQL checkpoints: a paused incident is resumed by another process, and an interrupted one continues at its step.
- **Confidence Gate.** Baseline weights, then the three dynamic rules (redistribution, disagreement guard, profiles), and the fail-safe on core evidence (`docs/decisions.md`, 2026-12-17).
- **Bouncer.** Simulated actions, targets taken only from the evidence, and an allowlist guard. The replayer drops contained traffic.
- **Investigation queue.** Automatic investigations, one per alert after it goes quiet, durable across restarts.
- **Approvals API and audit.** An approvals API with a per-incident lock, an audit entry for every step, and WebSocket stage events.
- **End-to-end tests** per scenario on replay data with a fake LLM. With the default configuration, every scenario went to a person; T1003.001 came closest to auto at 0.7947.

## Phase 7: Frontend connected to the backend

- **Types and mocks.** Frontend types mirror the backend schemas. The mocks replay the real Sysmon events with the real gate formula.
- **Real API mode.** With `VITE_USE_MOCKS=false`, every page runs on the real API and WebSocket. New read endpoints: `/incidents`, `/incidents/{id}`, `/actions`, `/stats`, `/settings`.
- **Live pipeline strip** driven by real `stage_change` events.
- **Approvals from the UI.** Approve, reject and escalate resume the graph and show the outcome.
- **Settings at runtime.** The threshold and mitigation mode can be changed (audited, never beyond `.env`), and the background replay started and stopped.

## Phase 8: Evaluation and calibration

- **Part A.**
  - A labelled dataset: 2,805 events labelled by process origin and locked by SHA-256 before scoring.
  - A harness that replays every slice through the real application with Nemotron, 3 passes, Sigma-only versus full Drishti.
  - Answer masking and a leak check on every prompt.
  - Results and charts, plus a blind explanation sheet for the team to score.
- **Part B.** Leave-one-scenario-out calibration and a logistic-regression proof of concept, offline from the saved runs. Decision: keep 0.80 and the baseline weights.
- Details in chapter 3.

## Phase 9: Demo, documentation, polish

- **Demo script.** `scripts/run_demo.py` plays the ~3-minute story (normal activity, LSASS dumping, PsExec, whoami) through the real application on its own `drishti_demo` database, with a narration line per step.
  - `--offline` (the default) replays the cached Nemotron replies from Phase 8 pass 1 (or `--pass 2|3`).
  - `--live` calls the configured LLM.
  - Routes are computed live by the real Gate with the calibrated settings, not printed from a script.
- **Documentation.**
  - The README: setup, demo, headline results with caveats, limitations, team.
  - A generated architecture image (`scripts/draw_architecture.py`) and dashboard screenshots.
- **UI polish.**
  - A "Sample data (offline)" badge in mock mode.
  - "Auto-handled" instead of "Auto-blocked".
  - Landing texts no longer claim that everything is local (Nemotron is an opt-in exception).
  - Clearer empty and error states.
  - The chart respects reduced motion.
- **This report material.**

## Engineering practices

- **Tests.** 626 backend tests at the end of Phase 8 (pytest, many against a real PostgreSQL), plus a frontend type-check and build. Phase 9's final count is in the Progress Log.
- **Typing and validation.** Type hints everywhere; Pydantic for all input and output; LLM output is never trusted unvalidated.
- **Recorded decisions.** Every design change is recorded with its reason in `docs/decisions.md`.
- **No secrets in git.** The API key lives only in `.env` and is never printed or logged.
