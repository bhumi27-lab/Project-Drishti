  # Project Drishti — Master Plan

> **For Claude Code:** This is the single source of truth for building Project Drishti.
> Read this file before every task. Work **one phase at a time**, in order. Do not jump ahead.
> When a task is done, tick its checkbox here (`- [x]`) and add a one-line note to the **Progress Log** at the bottom.
> If something in this plan is unclear or seems wrong, ask before inventing a new direction.
> Companion docs: `docs/project-brief.md` (presentation content) and `docs/Project_Drishti_Architectural_Diagrams.pdf`.

---

## 1. What Drishti is

**Project Drishti** — *Autonomous AI SOC: Multi-Agent AI Orchestration for Real-Time Cyber Threat Detection & Mitigation*
**Tagline:** "The AI That Fights Back."
**Team:** Vedang Doulatabad · Bhumi Sirvi · Lakshyaveer Rana — BE Information Technology, SPPU, AY 2026–27
**Meaning:** *Drishti* = sight / vision — a system that keeps watch.

Security teams drown in alerts, investigate slowly, and use separate tools for detection, investigation and response. Drishti closes that loop. A team of specialised AI agents watches logs, investigates suspicious events with grounded reasoning (RAG over MITRE ATT&CK + a local LLM), decides how confident it is, and either acts on its own or asks a human analyst.

> "We are not trying to remove the human from cybersecurity. We are trying to remove unnecessary human effort from cybersecurity."

### The 4-stage pipeline

| # | Stage | Verb | What it does | Main tech |
|---|---|---|---|---|
| 1 | **Watcher** | SEE | Ingests logs, filters noise, detects anomalies, pulls historical context | Sigma rules (SigmaScanEngine) + Isolation Forest, PostgreSQL |
| 2 | **Detective** | UNDERSTAND | Investigates the alert: retrieves MITRE ATT&CK patterns, reasons with the LLM, can ask Watcher for more context | ChromaDB, LLM behind one `LLMProvider` (default: Ollama + Llama 3.2 3B) |
| 3 | **Confidence Gate** | DECIDE | Combines evidence into a score. **> 80% → autonomous**; **< 80% → human approval** | Scoring function |
| 4 | **Bouncer** | DEFEND | Executes a controlled response (block IP, kill process, isolate host), logs everything | Mitigation adapters (**simulated by default**) |

Two key ideas to show off:
- **Bidirectional context retrieval:** Detective can say "insufficient context" and ask Watcher for related or historical events instead of guessing.
- **Controlled autonomy:** it's fast when confident and defers to a human when not. It never pretends to know.

---

## 2. Scope

### In scope (prototype)
- Web dashboard for a SOC analyst (React)
- FastAPI backend with REST + WebSocket live updates
- Log replayer: real recorded Windows Sysmon attack logs mixed with normal background Windows activity, streamed event by event so it looks live
- One common event format (normalized Sysmon event) for everything the Watcher reads
- The 4 pipeline stages wired together with LangGraph
- RAG over the MITRE ATT&CK Enterprise dataset in ChromaDB
- LLM behind one `LLMProvider` interface, chosen by config (`LLM_PROVIDER=ollama|nemotron`): **Ollama + Llama 3.2 3B (local) is the default**; NVIDIA Nemotron Super (API) is an opt-in alternative that is off unless configured and keyed in `.env`
- Human approval queue for low-confidence verdicts
- Simulated mitigation that records block IP / kill process / isolate host (real firewall only behind an explicit flag)
- Audit trail of every decision
- Evaluation metrics + a repeatable demo

### Out of scope
- Mobile app
- Real production-scale ingestion (Kafka, ELK, etc.)
- Multi-tenant / user management beyond a simple login (optional)
- Changing the real host firewall during development

---

## 3. Tech stack

| Layer | Choice | Notes |
|---|---|---|
| Frontend | React + Vite + TypeScript + Tailwind CSS + shadcn/ui | Framer Motion for animation, lucide-react icons, React Router, TanStack Query |
| Charts | Recharts | Use sparingly |
| Backend | FastAPI (Python 3.11+) | Pydantic v2, Uvicorn |
| Orchestration | LangGraph | Shared `IncidentState` passed between nodes |
| LLM | One `LLMProvider` interface, two implementations, chosen by config (`LLM_PROVIDER`): **Ollama** serving Llama 3.2 3B (`OLLAMA_MODEL=llama3.2:3b`, quantized), local, default; **NVIDIA Nemotron Super** via API (`NVIDIA_MODEL=nvidia/nemotron-3.5-super-vl-120b-a12b`, OpenAI-compatible endpoint `NVIDIA_BASE_URL`), opt-in | Detective code only sees `LLMProvider`; with Nemotron, alert text leaves the machine, so the offline demo and evaluation baseline use Ollama |
| Embeddings | `all-MiniLM-L6-v2` on the CPU (ONNX, ChromaDB's built-in function), default; `nomic-embed-text` via Ollama as an option (`EMBED_PROVIDER=ollama`) | No extra service and no PyTorch for the default; see `docs/decisions.md` (2026-12-13) |
| Vector DB | ChromaDB | MITRE ATT&CK techniques |
| Relational DB | PostgreSQL | SQLAlchemy 2 + Alembic |
| Detection rules | Sigma rules parsed by **pySigma** (`sigma`), evaluated per event by `scan_service/sigma_matcher.py` | Vedang's `SigmaScanEngine` (`backend/app/scan_service/`), Tier 1 of the Watcher |
| Anomaly detection | scikit-learn Isolation Forest | Tier 2, trained on normal background events. 2-tier filter: cheap first, LLM only for relevant alerts |
| Log data | Recorded Windows Sysmon logs (XML) | Full recordings in Git LFS; small replay slices in `data/replay/` |
| Infra | Docker Compose | postgres, chromadb, ollama |
| Testing | pytest, Vitest | |
| Dev OS | Windows + PowerShell, VS Code + Claude Code | |

---

## 4. Repository structure

```
Project-Drishti/
├── CLAUDE.md                     # short project memory for Claude Code (points to this plan)
├── README.md
├── LICENSE
├── .gitignore
├── .gitattributes                # Git LFS for backend/app/scan_service/Logs/**
├── .env.example
├── docker-compose.yml
├── docs/
│   ├── PROJECT_PLAN.md           # ← this file
│   ├── project-brief.md
│   ├── Project_Drishti_FYP_Presentation.pptx
│   ├── Project_Drishti_Architectural_Diagrams.pdf
│   └── decisions.md              # short log of design decisions
├── frontend/
│   └── src/
│       ├── app/                  # router, providers, root layout
│       ├── pages/                # Landing, Dashboard, Alerts, Investigations, Approvals, Logs, Settings
│       ├── components/
│       │   ├── ui/               # shadcn
│       │   ├── layout/           # Sidebar, Topbar, PageShell
│       │   ├── animation/        # PipelineScene (hero), agent illustrations
│       │   └── agents/           # AgentBadge, AgentCard, StageTimeline
│       ├── features/             # alerts/, incidents/, approvals/, logs/
│       ├── lib/                  # api.ts, ws.ts, utils, constants
│       ├── mocks/                # mock data for UI-first development
│       ├── types/                # shared TS types
│       └── styles/               # tokens.css
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── core/                 # config.py, logging.py
│   │   ├── api/v1/routes/        # logs, alerts, incidents, approvals, actions, stats, replay, ws
│   │   ├── agents/               # watcher.py, detective.py, confidence_gate.py, bouncer.py
│   │   ├── scan_service/         # Vedang's SigmaScanEngine (Watcher Tier 1)
│   │   │   ├── scan_engine.py
│   │   │   ├── Rules/            # Sigma .yml rules (6 techniques)
│   │   │   └── Logs/             # full Sysmon recordings (Git LFS, source for slices only)
│   │   ├── ingest/               # sysmon_xml.py (parser), normalize.py (-> NormalizedEvent), slicing.py (replay slices)
│   │   ├── orchestration/        # state.py, graph.py, checkpointer.py
│   │   ├── rag/                  # ingest_mitre.py, retriever.py
│   │   ├── llm/                  # provider.py (LLMProvider), ollama_client.py, nemotron_client.py, prompts/
│   │   ├── mitigation/           # base.py, simulated.py (block_ip, kill_process, isolate_host), windows_firewall.py (disabled), iptables.py (disabled)
│   │   ├── db/                   # models.py (scan engine), live_models.py, investigation_models.py, session.py
│   │   ├── schemas/              # Pydantic models (incl. event.py: NormalizedEvent)
│   │   └── services/             # incident_service, audit_service, replay_service
│   ├── tests/
│   └── requirements.txt
├── data/
│   ├── replay/                   # small slices, normal git (no LFS)
│   │   ├── attacks/              # <technique>.xml: a few hundred events around each attack
│   │   ├── background/           # normal Windows activity, zero Sigma hits
│   │   └── manifest.yaml         # scenario, file, attack window, expected route + action
│   ├── sample_logs/              # tiny fixtures for unit tests
│   └── mitre/                    # enterprise-attack.json (downloaded)
├── scripts/
│   ├── slice_logs.py             # cuts LFS recordings into data/replay/ slices
│   ├── replay_logs.py            # CLI for the replayer (background + scenarios)
│   ├── seed_db.py
│   └── run_demo.py               # replays a scripted demo
└── evaluation/
    ├── datasets/
    ├── run_eval.py               # --mode sigma-only | full
    └── results/
```

---

## 5. Design system (frontend)

### Feel
Minimal, calm and confident, with very little text. It should look like a premium tool, not a hacker movie. Friendly rounded agent characters. Space and motion do the explaining, not paragraphs.

### Color tokens: "Acid Moss"
| Token | Hex | Use |
|---|---|---|
| `--bg` | `#0E1410` | page background (deep moss black) |
| `--surface` | `#141C17` | sidebar, top bar |
| `--card` | `#1A241E` | cards, panels |
| `--border` | `#2A3A30` | hairlines |
| `--primary` (acid lime) | `#C8FF3D` | headline words, primary buttons (moss-black text), active nav / active card, labels, links, fibres, iris |
| `--primary-deep` | `#9ED11F` | fibre bodies, medium severity |
| `--primary-light` | `#DBFF7A` | fibre tips, beads, hover |
| `--sage` (secondary) | `#5E7A63` | borders, inactive states, secondary button outlines, railway |
| `--threat` (coral) | `#FF5A4E` | threats (beads, BLOCKED, alert badges, locked iris tick) + a small text accent: italic headline accent words, How it works stage labels and key example values (IP, T1110, IP blocked) |
| `--success` (mint) | `#5FE3B0` | resolved, auto decisions |
| `--warning` (amber) | `#FFC24B` | needs approval |
| `--text` (sage-white) | `#D7E3D2` | main text, hero tagline, titles |
| `--text-muted` | `#8FA393` | secondary text |

Contrast on `--bg`: text 13:1, muted 7:1, lime 15:1, coral 6:1, amber 11:1, mint 11:1; moss-black on lime 15:1. Sage is ~4:1, so it is for borders and large shapes, not small text.
Coral accents stay sparing (about one per section) and never go on body text or buttons. No text glow. Keep a faint lime/sage radial glow, a faint grid and noise texture, soft 1px borders; never flat black. Modern and premium, not retro: no matrix effects or terminal-green text blocks.

### Typography
- Big headings (landing): **Unbounded**, uppercase
- Accent: **Instrument Serif** italic in coral, one word per headline (e.g. "LEARN *to see* THREATS FIRST"); the rest of the headline is acid lime
- UI and body: **Inter**
- Logs / IPs / technique IDs: **JetBrains Mono**

### Agent identities
| Agent | Character | Accent |
|---|---|---|
| Watcher | A glowing eye with a scanning beam | lime |
| Detective | A small robot with a magnifier | light lime |
| Confidence Gate | A circular dial / gauge | lime → success / warning |
| Bouncer | A friendly bodyguard robot with a shield | lime, coral on impact |

### Rules
- At most 1–2 lines of text per section on the landing page
- Logs, investigations and graphs live in **separate tabs/pages**, not one long dashboard
- Few charts. Show a chart only when it answers a question.
- Every animation respects `prefers-reduced-motion`
- Responsive down to mobile width

---

## 6. Frontend pages

### 6.1 Landing (`/`)
Five sections, no labels or counters. Smooth scroll (Lenis) on this page only.

1. **(A) Hero**, full screen: a WebGL bundle of glowing fibre strands (= log streams) sweeps in from the top-left and it flows behind the centred copy (dimmed there for legibility) and ends in a wide band of glowing tips around the buttons; light beads travel along them (= log events); every few seconds one bead is coral (= a threat). The cursor bends the fibres. One centred block, slightly below the middle: a huge soft-white (`#F4F7F2`) **DRISHTI**, "The AI that fights back." (sage-white), "Watches every log. Acts when sure. Asks when not." (muted), then **Open dashboard** / **How it works** (stacked on mobile). A soft radial dark fade sits behind the text. Slim top bar: logo + DRISHTI left, a "Dashboard ↗" pill right; transparent over the hero, `bg/90` + hairline border once past it.
2. **(B) The eye**, pinned: scrolling makes the strands converge, their tips forming the pupil rim and the strands becoming radial iris fibres (beads now flow into the pupil). A ring of outlined spokes fades in, scans, and locks the spoke facing the coral bead (it turns coral). Headline left over the iris edge: **LEARN *to see* THREATS FIRST**; counter right; one quiet line bottom-left.
3. **(C) How it works**, pinned: centred headline "HOW IT *works*" + "Four agents, one watch." Four big agent cards (stage label, glyph + name, 2–3 lines, one mono example line: `203.0.113.7 · 47 failed SSH logins in 60s` → `T1110 · Brute Force` → `Confidence 92%` → `IP blocked · logged`) in a 2×2 grid beside a smaller, frameless Watching Railway (below). Scroll scrubs the railway; the active card pops (scale, lift, lime border and glow; inactive cards sage) while the others dim. A toggle replays the human-approval route (64%). Mobile: railway on top, the active card + stage dots below. Reduced motion: static railway, all cards.
4. **(D) Why local**: "NOTHING *leaves* THE ROOM". An SVG diagram: a dashed "your network" room with logs (ssh/web/firewall) flowing to Drishti and on to Ollama + Llama 3.2, PostgreSQL and ChromaDB; outside, a faded crossed-out cloud ("External AI APIs"). Below it, four cards: Privacy, Control, On-prem, Cost.
5. **(E) Footer + CTA**: "READY *to* WATCH?" + Open dashboard; footer with logo and BE IT · SPPU · 2026–27.

Implementation (`features/landing/eye/`): one shader function `strandPos()` blends each strand's bundle and iris layouts by scroll progress; ribbons, tips, beads and the threat bead all use it. three.js + react-three-fiber, lazy-loaded after first paint, paused off-screen, 160 strands (70 on mobile, no halo pass, DPR 1). Reduced motion or no WebGL: still images (`public/landing/hero.webp`, `iris.webp`) rendered from the scene itself via `?still=hero|eye` (dev). `?fps` (dev) shows a frame-rate meter.

#### PipelineScene: "The Watching Railway" (11 s loop, SVG, `components/animation/pipeline/`)
A toy railway seen from above. Log carriages circle a track loop around one large eye on a signal tower.
1. **Watcher:** the eye idly follows carriages, then one carriage blushes **coral**. The pupil tightens, the iris fibres turn, and a dotted line of sight locks onto it.
2. **Detective:** a round bird with a loupe flies from its perch, rides the rogue carriage, and a `T1110` tag pops up.
3. **Confidence Gate:** a ring dial fills to **92** (green), and the track switch throws so the rogue rolls onto a spur.
4. **Bouncer:** a stern buffer stop with a spring. The carriage hits it, bounces, shakes and dissolves into coral sparks. The eye blinks.
5. **Every 3rd loop:** the dial stops at **64** (amber). The carriage halts at a platform, the dozing analyst wakes and approves with a check, and only then does it roll on to the Bouncer.
The scene is a pure function of loop time (`timeline.ts`). Reduced motion shows a single still frame. In dev, `?t=6.3&loop=2` freezes any frame.

### 6.2 Dashboard (`/dashboard`)
- 4 stat tiles: Logs processed · Threats detected · Auto-blocked · Awaiting approval
- **Live pipeline strip:** the 4 stages with live counts and a pulse when an incident moves through (driven by `stage_change`: a coral dot travels between agents, the agent reached stays lit for 1.5 s, counts refetch at most every 400 ms)
- **Live incident feed** (latest 10): severity dot, technique, source IP, stage, time
- One small chart: threats over time (last 24 h)

### 6.3 Alerts (`/alerts`)
Table of Watcher alerts with filters (severity, status, source IP). The score column is the Isolation Forest (IF) score; an alert whose incident waits for a person shows "awaiting approval".

### 6.4 Investigations (`/investigations/:id`)
For one incident:
- Timeline of stages (Watcher → Detective → Gate → Bouncer/Human): when each started and finished, from the alert's first event, taken from the audit trail
- Detective reasoning summary, MITRE matches with similarity scores, related events
- "Context requests" panel showing Detective → Watcher back-and-forth
- Confidence breakdown (which factors contributed and the weights actually used); the anomaly value is the higher of the Sigma level score and the IF score (tooltip), the total shows 3 decimals
- Action taken + audit entries

### 6.5 Approvals (`/approvals`)
Queue of < 80% incidents. Each card shows the incident summary, confidence, the suggested action, and **Approve / Approve, no action / Reject / Escalate** buttons ("no action" confirms the verdict without isolating or killing anything, and is offered only when an action is planned). A click resumes the paused graph (`POST /approvals/{id}`); the card leaves only when the server answers: closed, or still waiting with the Bouncer's reason if it refused the action. A 409 (already decided, or being decided) shows one short line and the queue refreshes.

### 6.6 Logs (`/logs`)
Raw log explorer with search and a live-tail toggle.

### 6.7 Settings (`/settings`)
Confidence threshold slider (default 80), mitigation mode (Simulated / Real, with a warning), simulator controls (start/stop, attack scenario). Real is only selectable when the server runs `MITIGATION_MODE=real`; no real firewall adapter is wired in, so in real mode the Bouncer refuses every action and a person decides (the UI says so). **Reset demo data** (simulated mode only, with a confirm dialog; `scripts/reset_demo.py` from the terminal) clears logs, alerts, incidents, actions, approvals and blocks; the audit log is kept.

---

## 7. Backend design

### 7.1 Data model (PostgreSQL)

| Table | Key columns |
|---|---|
| `logs` | id, timestamp, host, event_id (Sysmon EventID), process, parent_process, command_line, user, src_ip, dst_ip, raw (original XML), parsed (JSONB, all Sysmon fields), scenario (technique id / `background` / null), alert_id (nullable). Indexes: (host, timestamp), event_id |
| `alerts` | id, created_at, log_ids[], host, src_ip, rule_hits[] (Sigma rule id, title, level), mitre_hints[] (technique ids from Sigma tags), anomaly_score, severity, status (the API shows `awaiting_approval` while its incident waits for a person), scenario |
| `investigations` | id (= `IncidentState.incident_id` and the graph's thread id), alert_id (unique), state (JSONB snapshot), stage, technique_id, technique_name, confidence, confidence_breakdown (JSONB), decision (auto/human/dismiss), status (open/blocked/approved/rejected/escalated/dismissed), summary, severity, proposed_action (JSONB), created_at, updated_at, closed_at |
| `context_requests` | id, investigation_id, requested_by, query (JSONB), result_summary, created_at |
| `actions` | id, investigation_id, type (block_ip/kill_process/isolate_host), target (IP / host / host + ProcessGuid), mode (simulated/real), executed_by (bouncer/analyst), success, detail, created_at |
| `approvals` | id, investigation_id, analyst, decision (approve/confirm/reject/escalate), comment, created_at |
| `audit_log` | id (in order), investigation_id, seq (position in the incident's trail; unique with investigation_id), actor, event, input_summary, result, details (JSONB), created_at (when it happened) |
| `blocklist` | ip, reason, investigation_id, created_at, expires_at |
| `isolated_hosts` | id, host, reason, investigation_id, created_at, released_at |
| `killed_processes` | id, host, process_guid, image, reason, investigation_id, created_at |

**Naming:** an "incident" in this plan, the API and the UI is a row in `investigations`. The table `incidents` belongs to the scan engine (one matched event group) and is never altered. LangGraph keeps paused graphs in its own tables (`checkpoints`, `checkpoint_blobs`, `checkpoint_writes`, `checkpoint_migrations`), created by the library, outside Alembic. See `docs/decisions.md` (2026-12-17).

### 7.2 LangGraph state

```python
class IncidentState(TypedDict):
    incident_id: str
    alert: dict                    # from Watcher
    events: list[dict]             # the alert's own events (the evidence)
    sigma_hint: dict               # Tier-1 hit: rule id, title, level, MITRE tags (a hint, not a verdict)
    related_events: list[dict]     # historical context
    mitre_matches: list[dict]      # top-k from ChromaDB: id, name, tactic, similarity
    llm_verdict: dict              # schemas.verdict.DetectiveVerdict: technique_id, technique_name, is_malicious, confidence, reasoning, suggested_action, needs_more_context, context_query, agrees_with_hint
    context_requests: int          # loop counter (max 2)
    confidence: float              # 0–1 from the gate
    confidence_breakdown: dict
    decision: Literal["auto", "human", "dismiss"]
    action: dict | None
    review: dict | None            # what the analyst decided: decision, analyst, comment
    audit: list[dict]
```

### 7.3 Graph

```
watcher ─► detective ─┬─► confidence_gate ─┬─► bouncer ─► END
            ▲         │                    ├─► human_review (pause) ─► bouncer / END
            └─────────┘                    └─► dismiss ─► END
   (needs_more_context and context_requests < 2 → back to watcher.fetch_context)
```

- No usable verdict (LLM down, two invalid replies) skips the gate and goes straight to `human_review`.
- Every way into `human_review` passes `request_review`, which records the hand-over and its reason.
- After `human_review` only `approve` reaches the Bouncer; `confirm` ("Approve, no action"), `reject` and `escalate` end without an action.
- Every step is checkpointed in PostgreSQL, so a paused or interrupted incident carries on after a restart.
- **Automatic start** (`services/investigation_queue.py`, `AUTO_INVESTIGATE=true`): one incident per alert, never per event. It starts once the alert has had no new hit for `AUTO_INVESTIGATE_DELAY_SECONDS` (10, at most 5x that after the first hit), `AUTO_INVESTIGATE_WORKERS` (1) at a time, so a replay cannot outrun the LLM or its rate limit. The incident row is written when queued, so queued and interrupted incidents continue after a restart. The Detective checks the provider's health first: a provider that is down sends the incident to a person with the reason. A run that fails for any other reason also ends with a person, never with an action.

### 7.4 Agent specs

**Watcher**
- Input: `NormalizedEvent`s (section 7.6), one at a time, from the replayer or `/logs/ingest`
- Tier 1: Sigma rules via Vedang's `SigmaScanEngine`, adapted to work event by event: rules load once at startup, and a new `match_event(event) -> list[RuleHit]` runs every rule on `event.parsed` (original Sysmon field names). `run_targeted_scan()` stays for batch use (slicing, Sigma-only baseline).
- Tier 2: Isolation Forest trained on the normal background events, on per-host 60 s windows: process creations, distinct parent→child pairs, rarity of each parent→child pair vs background, command-line length + entropy, network connections, distinct destination IPs, remote-thread / process-access events
- Correlate hits from the same host + technique in a time window into one alert (based on the engine's campaign grouping). The engine's own "incident"/"campaign" names stay internal; Drishti incidents are created only by the graph.
- The Sigma hit and its MITRE tags go into the alert (`rule_hits`, `mitre_hints`) and into `sigma_hint` for the Detective
- `fetch_context(query)`: returns past events for the host/user/process (incl. parent chain by ProcessGuid) from PostgreSQL
- Output: `alert` + `sigma_hint` + initial `related_events`

**Detective**
- Starts from the Sigma hint: looks up the hinted technique ids in ChromaDB directly, plus a semantic top-3 search built from the alert (process, parent, command line, event type)
- Prompts the LLM (through `LLMProvider`, section 3; Llama 3.2 3B by default) with: alert + Sigma hint (marked as unverified) + related events + MITRE matches. It must return **strict JSON** (validated by Pydantic; retry once on bad JSON), including `agrees_with_hint` and a reason when it disagrees. RAG + Llama confirm and explain; the hint never decides alone.
- If `needs_more_context` is true, it sets `context_query` and the graph loops to Watcher (max 2 times)
- Output: `llm_verdict`

**Confidence Gate**
- Signals, each 0–1: `anomaly_score`, `top_mitre_similarity`, `llm_confidence`, `history_signal`
- `anomaly_score = max(sigma_level_score, isolation_forest_score)` over whichever of the two exist, with Sigma level low 0.40 / medium 0.60 / high 0.85 / critical 0.95 (initial values)
- `llm_confidence` is the confidence that it is malicious: the model's own number for a malicious verdict, 1 minus it for a benign one, so a sure "benign" pulls the score down
- `history_signal` = (confirmed + 1) / (confirmed + cleared + 2) over incidents on the same host that an analyst approved or rejected in the last 30 days; unavailable if there are none. The gate's own auto / dismiss decisions do not count, so it cannot confirm itself
- **Baseline weights** (the starting point; Phase 8 learns and calibrates them): `anomaly 0.30, mitre 0.30, llm 0.30, history 0.10`, so `confidence = Σ weight·signal`. Examiner feedback (Phase I review, 2026-12-10): fixed equal weights are too rigid, so three dynamic rules sit on top of the baseline:
  - **a) Missing signals are redistributed, not zeroed.** A signal that is unavailable (no Isolation Forest score and no Sigma level, so no anomaly score; no history for this host yet) is dropped, and its weight is shared across the available signals in proportion to their weights, so the weights used always sum to 1. Example: no history → `0.33 / 0.33 / 0.33`. If no signal is available at all, the incident goes to human review.
  - **b) Disagreement guard.** If any two available signals differ by more than 0.5 (e.g. high anomaly but MITRE similarity 0.2), the incident goes to `human` **regardless of the total score**, even when the total is above the threshold or below the dismiss line.
  - **c) Weight profile per detection type**, chosen from what the Watcher reported (the profile values below are initial and are replaced by the Phase 8 result):
    | Profile | When | anomaly | mitre | llm | history |
    |---|---|---|---|---|---|
    | `default` | baseline | 0.30 | 0.30 | 0.30 | 0.10 |
    | `sigma_precise` | a high or critical Sigma hit, rule is not deprecated: the hit is already precise, so the check is whether MITRE agrees | 0.20 | 0.40 | 0.30 | 0.10 |
    | `iforest_only` | Isolation Forest alert with no Sigma hit: little rule evidence, so lean on anomaly strength and the LLM's reasoning | 0.35 | 0.15 | 0.40 | 0.10 |
    Rule a) is applied to the chosen profile. A fallback check gets `default` (it is not a vetted Sigma rule). `iforest_only` cannot occur live yet: the Watcher scores alerts with the Isolation Forest but raises them only from rules.
- Routing, after rule b): `confidence ≥ threshold (0.80)` and malicious → `auto`; `0.40 ≤ confidence < threshold` → `human`; `< 0.40` and not malicious → `dismiss` (still logged); a score and a verdict that contradict each other (high but benign, low but malicious) → `human`. Thresholds, weights and level scores come from `core/config.py` / `.env`
- **Fail-safe:** `auto` and `dismiss` need all the core evidence: a detection signal, a MITRE similarity and a valid LLM verdict. If any is missing the incident goes to `human`, whatever the score. Rule a) still fills in the score that is shown (`missing_core` in the breakdown says what was not there)
- `confidence_breakdown` records everything the UI and the audit log need to replay the decision: the raw signals, which were available, the profile name, **the weights actually used** (after redistribution), each signal's contribution, the disagreement flag and the final confidence

**Bouncer**
- Adapter interface: `execute(action) -> result`
- Simulated actions (default), each also recorded in `actions`:

| Action | Target | Simulated effect |
|---|---|---|
| `block_ip` | IP | row in `blocklist`; the replayer drops later events to/from that IP |
| `kill_process` | host + ProcessGuid | the replayer drops later events from that process and its children |
| `isolate_host` | host | row in `isolated_hosts`; the replayer drops later events from that host |

- Real adapters exist only for `block_ip` and stay disabled unless `MITIGATION_MODE=real` **and** the IP is not in an allowlist (never block localhost, the gateway, or the dev machine). `kill_process` and `isolate_host` are simulated only in this prototype.
- An allowlisted IP or host is never acted on automatically; the incident goes to human review instead. This also holds for an action an analyst approved. Loopback and the machine Drishti runs on are always protected
- The Detective only suggests the kind of action. The target comes from the logged events: the alert's host, the process behind most of its events, or the address those processes talked to most. No target in the evidence → no action, and a person decides
- `MITIGATION_MODE=real` has no adapter in this prototype: the Bouncer refuses every action instead of pretending
- Every action goes to the `audit_log`

### 7.5 API (v1)

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | status of db, chroma, the configured LLM provider |
| POST | `/api/v1/logs/ingest` | ingest one or many events (`NormalizedEvent` or raw Sysmon XML) |
| GET | `/api/v1/logs` | list/search logs (`q`, `host`, `event_id`, `scenario`, `alert_id`, `limit`) |
| GET | `/api/v1/alerts` | list alerts (each with `incident_id` once an investigation is open) |
| GET | `/api/v1/incidents` | list incidents, newest first (`status`, `limit`) |
| GET | `/api/v1/incidents/{id}` | full investigation detail: alert, verdict, MITRE matches, gate breakdown, context requests, related events, actions, approvals, audit trail |
| GET | `/api/v1/approvals` | pending approvals |
| POST | `/api/v1/approvals/{id}` | approve / confirm (approve, no action) / reject / escalate (`{decision, comment?, analyst?}`); resumes the paused graph and returns the incident afterwards (409 if it is not waiting or is being decided) |
| GET | `/api/v1/actions` | mitigation history, refused attempts included |
| GET | `/api/v1/stats` | dashboard tiles + chart data for the last 24 hourly buckets on the viewer's clock (`tz_offset_minutes` = JS `getTimezoneOffset()`) |
| GET/PUT | `/api/v1/settings` | threshold, mitigation mode, `real_allowed`; PUT sends only what changes, lasts until the server restarts (`.env` is the default), audited as `settings_changed`; 409 for `real` unless the server runs `MITIGATION_MODE=real`, or a threshold below the dismiss threshold |
| POST | `/api/v1/replay/start` / `stop` | start / stop the background replay (`{ speed }`, default 1× = real time; attacks play at least 10×); `GET /replay/status` |
| POST | `/api/v1/demo/reset` | `{confirm: true}`: delete logs, alerts, investigations, actions, approvals, blocks and checkpoints, stop the replay, keep the audit log; returns the counts; 409 unless mitigation is simulated, or while an investigation runs |
| POST | `/api/v1/replay/scenario` | splice one recorded attack into the stream now (`{ scenario: "T1003.001" }`) |
| WS | `/api/v1/ws/events` | live events `{type, data}`: `log`, `alert`, `stage_change` (`{incident_id, from, to, at, incident}`; `from` null when opened, `to` `closed` at the end, backwards for a context request), `approval_needed` and `incident_closed` (the incident) |

The frontend `types/` mirror these schemas exactly (`domain.ts`, `api.ts`, `events.ts`; done in Phase 7 item 1). Phase 7 item 2 added `Alert.incident_id`, the `/incidents` list and detail, `/actions`, `/stats` and `GET /settings`.

### 7.6 Common event format

Every log reaches the Watcher as one Pydantic model, whatever its source. Sysmon XML is parsed by `ingest/sysmon_xml.py` and mapped by `ingest/normalize.py`.

```python
class NormalizedEvent(BaseModel):
    id: UUID
    timestamp: datetime            # replay time (re-stamped); original kept in parsed["OriginalTime"]
    host: str                      # <Computer>
    event_id: int                  # Sysmon EventID: 1 process create, 3 network, 8 remote thread, 10 process access, 11 file, 13 registry, ...
    process: str | None            # Image (SourceImage for 8/10)
    parent_process: str | None     # ParentImage
    command_line: str | None
    user: str | None
    src_ip: str | None             # EventID 3 only
    dst_ip: str | None
    raw: str                       # original <Event> XML
    parsed: dict[str, str]         # every System + EventData field, original Sysmon names (Sigma matches on this)
    scenario: str | None           # "T1003.001" ... / "background" / None for live ingest
```

The parser must fail loudly on Git LFS pointer files (they otherwise parse to zero events).

### 7.7 Log replay

- **Source:** the full recordings in `backend/app/scan_service/Logs/` (Git LFS, 11–157 MB each). They are never read at runtime.
- **Slicing:** `scripts/slice_logs.py` runs the SigmaScanEngine over each recording and cuts a few hundred events around the attack (`data/replay/attacks/<technique>.xml`) plus stretches with zero Sigma hits as normal background (`data/replay/background/`). `data/replay/manifest.yaml` lists each scenario: file, technique, attack window, expected route and action (section 8).
- **Replayer:** `services/replay_service.py` (CLI: `scripts/replay_logs.py`, API: `/replay/*`). Loops background events continuously; "run scenario" splices one attack slice in. Keeps the relative gaps between events, divided by the speed factor (default 10×, gaps capped at ~2 s) so it looks live. Re-stamps timestamps to now. Each event goes through the same normalize + ingest path as `/logs/ingest` and is broadcast as a `log` WS event.
- **Honours the Bouncer:** drops later events from blocked IPs, killed processes and isolated hosts.
- **Deterministic:** seeded, so demo and evaluation runs repeat exactly.

---

## 8. Attack scenarios (for replay, demo and evaluation)

Vedang's 6 recorded Sysmon techniques, replayed over normal background activity. Routes are **proposed** (to confirm with the team, then calibrate in Phase 8).

| Scenario | Technique | Sigma rules (level) | Expected route | Action | Why |
|---|---|---|---|---|---|
| LSASS memory dumping | T1003.001 OS Credential Dumping: LSASS | `t1003_lsass_comsvcs` (high), `t1003_lsass_memdump` (medium) | **Auto** | `kill_process` + `isolate_host` | Credential theft; almost never benign |
| Process injection | T1055 Process Injection | `t1055_cobalt_strike` (high), `t1055_uncommon_source` (medium) | **Auto** | `kill_process` + `isolate_host` | Remote thread into another process is a strong signal |
| Encoded PowerShell | T1059 (.001) PowerShell | `t1059_powershell_encoded` / `_obfuscated` / `_patterns` (high) | **Auto** | `kill_process` | High-level rules + an encoded payload the LLM can decode and explain |
| PsExec lateral movement | T1021.002 SMB/Windows Admin Shares | `t1021_psexec_client` / `_service` (low) | **Human** | `block_ip` (source host), suggested | Admins use PsExec too; context decides |
| Scheduled task | T1053.005 Scheduled Task | `t1053_schtasks` (low), `_xml` (medium), `_encoded` (high) | **Human** | `kill_process`, suggested | Tasks are routine; only the payload makes them bad |
| whoami discovery | T1033 System Owner/User Discovery | `t1033_whoami` (low), `t1033_whoami_system` (high) | **Dismiss** (logged) | none | Common admin command alone; escalates to human if run as SYSTEM or after other hits on the same host |
| Normal background | — | none | No alert | — | False-positive check |

This gives 3 auto, 2 human and 1 dismiss: every route of the gate is shown by real data.

**Measured in Phase 6** (`tests/test_scenarios_e2e.py`: replay -> real Watcher + Isolation Forest -> queue -> full graph, MITRE matches from the real store, the fake scenario analyst, default config): **every scenario goes to a person**. T1003.001 scores 0.7947 (0.005 short of 0.80; auto from an LLM confidence of 0.95 instead of 0.93), T1055 0.67, T1059 0.73 (fallback check, default profile, best MITRE match T1546.013), T1021.002 0.57 (no network event, so no IP to block), T1053.005 0.58, T1033 0.46 (benign, but the Isolation Forest 0.59 and MITRE 0.48 keep it above 0.40; dismissed only for a benign confidence of about 0.88-0.91, above that the disagreement guard sends it to a person). The T1033, T1053.005 and T1055 slices also raise alerts for other techniques (PowerShell T1059, whoami T1033, LSASS access T1003), each investigated once. MITRE cosine similarities sit at 0.46-0.67, which holds every score down. To calibrate in Phase 8.

---

## 9. Build phases

> Rule: finish, run, and commit each phase before starting the next. Frontend first, using mock data, then the backend replaces the mocks.

### Phase 0 — Setup ✅ when the repo skeleton runs
- [x] Monorepo folder structure created (section 4)
- [x] `CLAUDE.md` written (short; points to this plan)
- [x] Frontend scaffolded: Vite + React + TS + Tailwind + shadcn + Router + Framer Motion; `npm run dev` works
- [x] Backend skeleton: FastAPI `/health`, `requirements.txt`, venv instructions
- [x] `.gitignore`, `.env.example`, `docker-compose.yml` (stubs)
- [x] README rewritten

### Phase 1 — Design system + Landing page
- [x] Color tokens + fonts + background glow/grid
- [x] Layout primitives (PageShell, Sidebar, Topbar)
- [x] **PipelineScene** hero animation (section 6.1 spec)
- [x] Four agent sections (now merged into How it works as four scroll-driven cards, see 6.1)
- [x] Footer
- [x] Reduced-motion + mobile check

### Phase 2 — Dashboard UI on mock data
- [x] `types/` for Log, Alert, Incident, Action, Approval, Stats
- [x] `mocks/` with realistic data for all scenarios in section 8
- [x] Dashboard page (tiles, live pipeline strip, feed, one chart)
- [x] Alerts, Investigation detail, Approvals, Logs, Settings pages
- [x] Fake "live" updates via a mock event emitter

> Phase 2 mocks used the old ssh/web scenarios; Phase 7 item 1 moved them to the Sysmon event format and the section 8 scenarios.

### Phase 3 — Backend foundation
- [x] Docker Compose: PostgreSQL and ChromaDB (named volumes, healthchecks, ChromaDB on host port 8001 via `CHROMA_PORT`) start with `docker compose up -d`; Ollama is behind the `local-llm` profile (`docker compose --profile local-llm up -d`) because the LLM can also be Nemotron over the API; new variables in `.env.example` (`CHROMA_HOST`/`CHROMA_PORT`, `LLM_PROVIDER`, `OLLAMA_HOST`, `NVIDIA_API_KEY`). Start commands in `docs/DEMO.md`
- [x] SQLAlchemy models + Alembic migration (section 7.1, Sysmon-shaped `logs`): Vedang's tables untouched; migration `a7d41e9b3c52` adds `logs` + `alerts` on top of `c035b7fc1009` (ORM in `db/live_models.py`)
- [x] `NormalizedEvent` schema (section 7.6): `schemas/event.py`
- [x] Other Pydantic schemas: `LogOut`/`LogPage` and `AlertOut` are the `response_model` of `GET /logs` and `GET /alerts`; `IncidentOut`, `ActionOut`, `ApprovalRequest`/`ApprovalOut`, `StatsOut`, `SettingsOut`/`SettingsUpdate` are models only (no endpoints yet), `tests/test_schemas.py`
- [x] Sysmon XML parser + normalizer (`ingest/`), with tests; fails loudly on LFS pointer files
- [x] `scripts/slice_logs.py`: attack + background slices and `manifest.yaml` in `data/replay/` (section 7.7). Logic in `ingest/slicing.py`, tests in `tests/test_log_slicing.py`. Result: 6 attack slices (≤ 250 events, ≤ 430 KB) + 7 background slices (1,620 events), 4.6 MB, normal git. Notes:
  - Only 7 of the 14 Sigma rules load (`sigma-rule-matcher` fails on list-of-maps selections and null values), so T1021.002, T1033, T1055 and T1059 are anchored by simple fallback predicates (`anchor: fallback` in the manifest); T1003.001 and T1053.005 are anchored by real Sigma hits.
  - `T1021.002.log` has only 10 events, so its slice is the whole recording.
  - Background keeps 20 s away from any Sigma hit, attacker tool, Atomic Red Team trace or process outside `C:\Windows` / `C:\Program Files`, and spans at least 10 s. It is Windows + Splunk forwarder activity on DCs, mostly EventID 10 (process access).
- [x] Log ingest + list endpoints: `GET /logs`, `GET /alerts`, and `POST /logs/ingest` (up to 500 events per request as raw Sysmon XML or `NormalizedEvent` JSON; validated as a whole, 422 / 409 and nothing stored on error). Ingest and replay share `services/event_pipeline.py` (save, WebSocket `log`, Watcher-lite), so there is one path. `tests/test_ingest.py`
- [x] Replay service + `scripts/replay_logs.py` + `/replay/start`, `/stop`, `/status`, `/scenario` (replaces `simulate_logs.py` and `/simulator/*`): `POST /replay/start` runs one loop at a time (409 if already running) over the background slices and plays an attack slice after every N of them (`attack_every_slices`, default 3; `scenarios` to choose which; `speed` default 1 = real time, attacks play at least 10x and are stretched to 8 s; optional `max_slices`); `/stop` is safe to repeat; `/status` shows counters. The CLI is a stdlib-only wrapper over these endpoints (`DRISHTI_API_URL` or `--url`). `tests/test_replay_loop.py`, `tests/test_replay_cli.py`
- [x] WebSocket `/ws/events` broadcasting new logs (and alerts): `{type: "log"|"alert", data}`, in-process `EventHub`
- [x] Demo slice (Phase I exam): Settings "Run scenario" -> replay -> PostgreSQL -> Logs live -> Sigma Watcher-lite -> Alerts live. Frontend flag `VITE_USE_MOCKS` (default true); when false only Logs, Alerts and Run scenario are real, every other page stays on mocks. Start commands in `docs/DEMO.md`. No LLM, Gate or Bouncer in the slice

### Phase 4 — Watcher
- [x] Adapt `SigmaScanEngine` for event-by-event matching (`match_event`, rules loaded once); keep `run_targeted_scan` for batch. `match_event(event) -> list[RuleHit]` (rule file, id, title, level, techniques in the rule's own order, tactics); `load_rules()` loads once (`force=True` reloads), which also fixes a repeated `run_targeted_scan` counting every hit twice; `run_targeted_scan` is built on `match_event`, and so are the Watcher and `slicing.scan_log`, through the one engine held by `SigmaRules`. Alerts take the technique the rule file is named after (`t1053_schtasks_xml` -> T1053.005), else the first tag, so it no longer depends on set order. `tests/test_match_event.py`
- [x] Log rule-load / match errors instead of silently skipping them; make all 14 rules load. `sigma-rule-matcher` is replaced by `scan_service/sigma_matcher.py`: it evaluates pySigma's own parsed condition tree (list-of-maps selections, `null`, numbers, `contains`/`startswith`/`endswith`/`all`, `1 of`/`all of`, keywords, regex, CIDR) and honours the Sysmon logsource (`process_creation` = EventID 1, `process_access` = 10, `create_remote_thread` = 8). Same results as the old library on all 147,071 recorded events for the 7 rules it could load. `SigmaScanEngine` logs load errors (`load_errors`) and match errors (`match_errors`, once per rule). All 14 load; on the full recordings `t1033_whoami` (24), `t1059_powershell_encoded` (6) and `t1059_powershell_patterns` (3) now fire, while `t1033_whoami_system`, `t1053_schtasks_encoded/_xml`, `t1055_uncommon_source`, `t1055_cobalt_strike`, `t1059_powershell_obfuscated` and both `t1021_psexec_*` match nothing in these recordings (PsExec rules need `PSEXESVC.exe`). The 4 deprecated rules (PsExec ×2, whoami ×2) are kept as they are. `tests/test_sigma_matcher.py`
- [x] Re-run `scripts/slice_logs.py` once the rules load: anchors should come from Sigma, background must still have zero hits. Result: all 13 slice files are byte-identical; only `manifest.yaml` changed (14/14 rules loaded; T1033 is now `anchor: sigma` via `t1033_whoami`, same 2 events). Sigma anchors: T1003.001, T1033, T1053.005. Still `fallback`, because none of the 14 rules fires on their recordings: T1021.002 (PsExec rules need `PSEXESVC.exe`), T1055 (no remote thread from the sources `t1055_uncommon_source` lists, no Cobalt Strike pattern), T1059 (the Atomic T1059.001 recording uses `/EncodedCommand`, `/E` and `VwBy…` base64, which `t1059_powershell_encoded/_patterns` do not match, plus IEX download cradles no rule covers). Background: zero hits under all 14 rules (tested)
- [x] Move `test_scan_engine.py` into `backend/tests/` as pytest: the print-only script is now `backend/tests/test_scan_engine.py` with assertions (Vedang's t1003 targeted scan on the replay slice: 225 events, 8 hits, 2 rules, one case on win-dc-807, max severity high; a missing log; the same scan on the full LFS recording, skipped if not pulled: 7,960 events, 65 hits); the old file is removed
- [x] Tier-2 Isolation Forest (train on the background slices): `agents/anomaly.py`. Per-host 60 s windows on the Sysmon time (`OriginalTime`, so replay speed does not matter), one window ending at every event; 18 features: event count, counts per EventID (1, 3, 7, 8, 10, 11, 12, 13, 22, 23, other), distinct destination IPs, share of new process images and of new parent -> child pairs (leave-one-slice-out during training, else both would be 0 in every training window), longest command line + its entropy, events in the last 5 s. Trained only on the 7 background slices (1,620 windows, seed 42); `scripts/train_iforest.py` writes `data/models/watcher_iforest.joblib` (kept in git) + `.json` (features, training info, score report). Score = the Isolation Forest anomaly score s (0-1, ~0.5 ordinary); the Watcher scores the window ending at each detection and the alert keeps the highest in `alerts.anomaly_score` (null if no model file). Result: background held out (each slice scored by a model trained on the other six) max 0.646 / p95 0.601 / median 0.525; attack alerts T1003.001 0.599, T1021.002 0.631, T1033 0.603, T1053.005 0.666, T1055 0.655, T1059 0.625. Every attack is above the background median, their mean is above the background p95, but the separation is narrow (training data is 475 s of background; an Isolation Forest cannot score beyond its training range), so the score is one Gate signal, not a detector on its own. No Isolation-Forest-only alerts yet. `tests/test_anomaly.py`
- [x] Alert correlation per host + technique in a time window (`agents/watcher.py`: key = parent ATT&CK technique, else `rule:<file>`; 60 s gap, 10 min max span, closed alerts never reopen; open alert found in PostgreSQL via `alerts.correlation_key`)
- [x] Sigma hit + MITRE tags passed on as `rule_hits` / `mitre_hints` / `sigma_hint`: migration `d2b8f41c6e07` adds `alerts.rule_hits` (one entry per rule: Sigma rule id, file, title, level, detection, techniques, tactics, hits; existing rows filled in) and `alerts.mitre_hints` (technique ids, unique, first-seen order); the Watcher keeps both up to date as hits merge; `GET /alerts` and the WebSocket `alert` message carry them; `schemas.alert.SigmaHint.from_alert` builds `IncidentState.sigma_hint` (`verified: false`, `detection` sigma / fallback / mixed). The Alerts page lists every rule of an alert. `tests/test_hints.py`
- [x] `fetch_context()` (host, user, process + parent chain): `services/context_service.py` returns events matching every given filter (host, user as `DOMAIN\name` or `name`, process as file name or full path, ProcessGuid incl. events it was the target of) in a time window, newest first, capped, plus parent chains via ProcessGuid -> ParentProcessGuid (max depth 8; an ancestor whose creation was never logged comes from its child's `Parent*` fields). The `watcher.fetch_context` node validates `llm_verdict.context_query` as a strict `ContextQuery` (`schemas/context.py`), fills host / time from the alert, adds events and chains to `related_events` without duplicates, counts `context_requests` (max 2, a bad query still counts) and writes an audit entry each time. Migration `b5e2c8d0a913` adds a GIN index on `logs.parsed`. Audit entries live in `IncidentState.audit` until the `audit_log` / `context_requests` tables arrive (Phase 6). `tests/test_context.py`
- [x] Tests: each attack slice triggers its expected rules; background slices trigger none (`test_scan_engine.py`: exact Sigma hits per rule for all 6 attack slices, zero on all 7 background slices, batch scan = event by event, no rule errors; the fallback checks are covered in `test_watcher.py`)

### Phase 5 — RAG + Detective
- [x] Download MITRE ATT&CK Enterprise JSON into `data/mitre/`: `scripts/download_mitre.py` (latest, or `--version` to pin, or `--from-file`) fetches the STIX 2.1 bundle from `mitre-attack/attack-stix-data`; `rag/mitre_data.py` keeps techniques + sub-techniques with a `mitre-attack` T-id that are not revoked or deprecated (id, name, full name with the parent in front, tactics in matrix order, platforms, description, URL). **ATT&CK Enterprise v20.1**: 867 attack-patterns, 149 revoked and 12 deprecated dropped, 706 kept (227 techniques + 479 sub-techniques). The bundle and `techniques.json` are git-ignored; `data/mitre/attack_version.yaml` (version, source, SHA-256, counts) is kept. `tests/test_mitre_data.py`
- [x] `ingest_mitre.py`: technique id, name, tactic, description into ChromaDB: `scripts/ingest_mitre.py` over `rag/ingest_mitre.py`. One document per technique (id + full name, tactics, platforms, then the description without citations / Markdown links; metadata: id, names, tactics, platforms, parent, URL, ATT&CK version), embedded by `rag/embeddings.py` (`EMBED_PROVIDER=local`: all-MiniLM-L6-v2 ONNX on the CPU; `ollama`: e.g. nomic-embed-text with its task prefixes) and passed to ChromaDB (`CHROMA_HOST/PORT`, telemetry off), one cosine collection per embedding model (`mitre_attack_local_all-minilm-l6-v2`). Idempotent: keyed by technique id, a text hash in the metadata so only new / changed documents are embedded again, techniques gone from the release are deleted. Result: 706 stored (47.9 s incl. the one-time 79 MB model download); a re-run embeds nothing (0.2 s). Client chromadb 1.5.9 works with the pinned 1.4.4 server. `tests/test_ingest_mitre.py`
- [x] Retriever: direct lookup of hinted technique ids + semantic top-k with similarity: `rag/retriever.py`. The alert's `mitre_hints` are fetched by id; a semantic top-3 runs on a query built only from the evidence (event type, process, parent, target, access mask, command line of up to 3 distinct events), never the rule title or technique, so it stays an independent check on the hint (adding the titles raised every similarity but did not improve the ranking). Each match, hinted ones too, has a cosine similarity 0-1 to that query; `Retrieval.matches` (hinted first, no duplicates) is what goes into `mitre_matches`. `services/sample_alerts.py` builds each scenario's alert offline (stable ids); `scripts/show_retrieval.py` prints the results. Result (hint similarity | top-1): T1003.001 0.666 | T1003.001 = hint; T1053.005 0.545 | T1053.005 = hint; T1055 0.354 | T1055.003 (same family); T1059 0.177 | T1546.013, with T1059.001 2nd; T1021.002 0.238 | T1569.002 Service Execution (how PsExec runs); T1033 0.332 | T1059.003 (miss: two whoami events say little). `tests/test_retriever.py`
- [x] `LLMProvider` interface (`llm/provider.py`: `generate_json(system, user, schema=None) -> LLMReply` (raw text, provider, model, latency, attempts) plus `health() -> LLMHealth` (ok + one actionable line)), `OllamaProvider` (`llm/ollama_client.py`, `/api/chat` with `format` json or a JSON schema, default `llama3.2:3b`) and `NemotronProvider` (`llm/nemotron_client.py`, OpenAI-compatible `/chat/completions` at `NVIDIA_BASE_URL`, `nvidia/nemotron-3.5-super-vl-120b-a12b`; key from `.env` as a `SecretStr`, only in the Authorization header, never in reprs, errors or logs), selected by `LLM_PROVIDER`; timeouts (`LLM_TIMEOUT_SECONDS`), retry with exponential backoff + jitter on timeouts / 429 (Retry-After) / 5xx (`LLM_MAX_RETRIES`), connection refused reported at once; a sliding-window limiter keeps Nemotron at `NVIDIA_RPM` (40/min), every attempt counted. `health()`: Ollama not running / model not pulled (with the command to fix it); Nemotron key missing / rejected / model not listed (lists models only, no chat quota). `GET /health/llm` uses only the interface. Checked here: Ollama not running (reported), Nemotron key accepted and the model listed. `tests/test_llm_providers.py` (mocked HTTP)
- [x] Detective prompt with strict JSON output (Sigma hint marked unverified, `agrees_with_hint`), validated the same way whichever provider answers: prompts in `llm/prompts/` (`detective_system.md`, `detective_user.md`, `detective_retry.md`); `agents/detective.py` `Detective.assess`. The data (alert, hint with `verified: false` + note, up to 15 events, related events / parent chains, MITRE matches) is JSON-encoded between markers with a per-call random token, and the system prompt says text inside is evidence, never instructions (tested with a command line that fakes the end marker). The reply goes through `llm/json_output.py` (one JSON object; tolerates `<think>` blocks, code fences, text around it), `schemas/verdict.py` `DetectiveVerdict` (exact keys; `technique_id`, `technique_name`, `is_malicious`, `confidence` 0-1, `reasoning`, `suggested_action` block_ip / kill_process / isolate_host / none, `needs_more_context`, `context_query`, `agrees_with_hint`; strict types; not malicious means action none) and meaning checks (technique id must be one of the 706 current ATT&CK techniques, its official name replaces the model's; `context_query` must pass `fetch_context`'s check). Unusable reply: one retry with the reasons, then route to human; provider down or failing: human at once. Ollama also gets the JSON schema as `format`. Every outcome has audit entries. `tests/test_detective.py` (fake provider, plus both real providers over mocked HTTP giving identical verdicts)
- [x] Context-request loop (max 2): `orchestration/graph.py` `build_investigation_graph` (LangGraph): detective -> (route "context" and fewer than 2 requests -> watcher `fetch_context` -> detective) -> END with `llm_verdict.route` "gate" or "human"; Phase 6 adds the Gate / Bouncer / human pause on top. `agents/detective.py` `detective_node` retrieves MITRE matches once per incident (a store that is down is audited, not fatal), runs `Detective.assess` (no more context allowed once 2 requests are spent, so the loop always ends) and stores the verdict + route, reason, provider, model, attempts in `llm_verdict`; `after_detective` routes. `IncidentState` gained `events` (the alert's own events) and `new_incident_state()` (decision starts as human). `tests/test_investigation_loop.py` (real `fetch_context` on PostgreSQL: the parent chain reaches the second prompt; three asks end after two fetches)
- [x] Tests with fixed sample alerts from each of the 6 scenarios: `tests/test_detective_scenarios.py`. Each scenario's alert is built from its replay slice as the live Watcher merges it (`services/sample_alerts.py`, stable ids; host, severity, detection, event count and processes pinned). A fake "analyst" provider (no network) reads the prompt it gets, checks it (hint unverified, no scenario label, events and MITRE matches present) and answers per section 8: T1003.001 / T1055 isolate_host, T1059 kill_process (refined to T1059.001), T1021.002 block_ip, T1053.005 kill_process, T1033 not malicious; for PsExec and process injection it first asks for context, so the loop runs against PostgreSQL with the fetched events in the second prompt. Optional manual run with the real providers: `scripts/run_detective.py` (health check first, skips a provider that is not ready, warns that Nemotron sends the alert to NVIDIA, never prints the key)

### Phase 6 — Orchestration, Gate, Bouncer, Human-in-the-loop
- [x] `IncidentState` + LangGraph graph (section 7.3): `orchestration/graph.py` `build_graph`, checkpoints in PostgreSQL (`orchestration/checkpointer.py`), pause and resume (`agents/human_review.py`, `services/incident_service.py`), tables in migration `e8a4d7c1f390`. Gate and Bouncer are safe placeholders until their items: everything goes to a person, nothing is executed
- [x] Confidence Gate with breakdown (`anomaly_score` from Sigma level + Isolation Forest): `agents/confidence_gate.py` (`score` pure, `decide` the node), `schemas/gate.py`, `services/history_service.py`; thresholds, weights and level scores in config; breakdown on `investigations.confidence_breakdown` and in the audit
- [x] Dynamic gate rules from the Phase I review (section 7.4), each with unit tests: a) redistribute the weight of unavailable signals proportionally (weights used always sum to 1; no signal at all → human), b) disagreement guard (any two signals more than 0.5 apart → human, whatever the total), c) per-detection-type weight profiles (`default`, `sigma_precise`, `iforest_only`); `confidence_breakdown` stores the weights actually used. Done in `agents/confidence_gate.py` (`weights_used`, `disagreement_of`, `profile_of`), all configurable (`GATE_WEIGHTS_*`, `GATE_MAX_DISAGREEMENT`); rule hits now carry the Sigma rule's `status`
- [x] Bouncer simulated actions `block_ip`, `kill_process`, `isolate_host` + allowlist guard (IPs and hosts): `agents/bouncer.py`, `mitigation/{planner,guard,simulated}.py`; `MITIGATION_MODE`, `IP_ALLOWLIST` (IPs and networks), `HOST_ALLOWLIST` in config. Includes the gate fail-safe (no `auto` without all core evidence)
- [x] Replayer honours actions (drops events from blocked IPs, killed processes, isolated hosts): `services/containment_service.py`, dropped events are counted (`dropped` / `events_dropped`), never stored; children found through stored ParentProcessGuid links; live ingest is not filtered; `scripts/release_containment.py` lifts all blocks for the next demo run. Also automatic investigations: `services/investigation_queue.py` (`AUTO_INVESTIGATE`, `_WORKERS`, `_DELAY_SECONDS`)
- [x] Human review pause/resume via the Approvals API: `api/v1/routes/approvals.py` (`GET` the waiting incidents with a `reason`, `POST` approve / reject / escalate with optional `comment` and `analyst`), `IncidentService.resume`; the decision goes to `approvals`; one decision at a time per incident (PostgreSQL advisory lock), the loser gets 409
- [x] Audit log on every step: agents write to `IncidentState.audit`, `services/audit_service.py` copies each new entry to `audit_log` after every graph step (actor, event, time it happened, one-line input summary and result, full details), once per entry (`seq`, migration `c7e1a2b94d58`); a `request_review` node records every hand-over to a person; context requests also go to `context_requests`
- [x] WebSocket events for stage changes: `IncidentService` announces each committed move on `/ws/events`: `stage_change` (`schemas.incident.StageChange`: incident id, from, to, time, the incident) for watcher, detective, gate, human, bouncer and `closed` (the "done" stage, named as in the table and the frontend), `approval_needed` whenever a run ends paused (again after a refused action), `incident_closed` at the end; never twice for one move, and a failing hub never stops an incident. `EventHub.publish` is now safe from worker threads (handed to each client's event loop, order kept). `tests/test_stage_events.py`
- [x] End-to-end test per scenario on replay data with the fake LLM: `tests/test_scenarios_e2e.py` (routes, scores, actions, stage events, then the analyst's decision to the end; what it takes for auto and dismiss; recorded MITRE matches checked against the live store when it runs). Result: all six go to a person on the default config (section 8, "Measured in Phase 6")

### Phase 7 — Connect frontend to backend
- [x] Update `types/` + `mocks/` to the Sysmon event format and the 6 section 8 scenarios (the only frontend change from the Sigma merge): `types/` mirror the backend (`LogOut`, `AlertOut` + rule hits, `IncidentOut` with `host` and `reason`, `MitreMatch`, the verdict, `GateBreakdown`, process chains, `ActionOut` with `kill_process` / `isolate_host`, audit rows with input summary and result, `StageChange`, replay status). Mocks play the real recorded events: `scripts/export_mock_events.py` writes `mocks/data/sysmon.json` from `data/replay` (each scenario's alert events, a sample of the rest of the slice, the parent chain, 178 background events; messages from the backend's `describe_event`). `mocks/gate.ts` is the gate's `score()` (profiles, redistribution, disagreement guard, core-evidence fail-safe) and gives the measured Phase 6 scores exactly; T1003.001 (LLM 0.95) and T1033 (benign 0.90) use surer verdicts so the offline demo shows auto and dismiss, the rest go to a person as measured. Settings drop the old simulator (the replay card works offline too); Logs filter by event type
- [x] Replace mocks with API + WebSocket (keep mocks behind a `VITE_USE_MOCKS` flag for offline demos): new read endpoints `GET /incidents` (`status`, `limit`), `GET /incidents/{id}` (alert, verdict, MITRE matches, gate breakdown, context requests, related events, actions, approvals, audit; stored state that no longer fits its schema is left out and logged, never a 500), `GET /actions`, `GET /stats` (24 hourly buckets on the viewer's clock via `tz_offset_minutes`), `GET /settings`; alerts carry `incident_id` (API and the Watcher's `alert` events). With `VITE_USE_MOCKS=false` every call in `lib/api.ts` and every live event comes from the backend (no mock emitter alongside); settings stay read-only there until item 5. Mocks stay the default for offline demos
- [x] Live pipeline strip driven by real `stage_change` events: the agent an incident reaches lights for 1.5 s (`features/dashboard/useStageFlash.ts`), so instant steps (Watcher, simulated Bouncer) show even when they end before stats come back; the coral dot travels between agents (backwards on a context request); stats refetch at most every 400 ms during bursts (alerts refresh the Watcher's count too). Checked against real frames from a T1021.002 replay through the frontend adapter: watcher -> detective -> gate -> gate (human review)
- [x] Approve/Reject from the UI resumes the graph: `useDecide` sends `POST /approvals/{id}` and uses the incident the server returns after the resume (gone from the queue when closed; kept, with the Bouncer's reason, when the action was refused); no optimistic removal, so errors show on the card that caused them; `ApiError` keeps the HTTP status (409 already handled / being decided, 404, backend unreachable), the clicked button spins; the mock answers like the backend (human -> bouncer -> closed on approve, 409/404 as `ApiError`). Tests drive the UI's path: socket open, POST over HTTP, the stage events and the detail afterwards, approved and refused
- [x] Settings page changes threshold + mitigation mode; simulator controls call `/replay/*`: `PUT /settings` (`services/runtime_settings.py`): the gate and the Bouncer read `current_settings()` (`.env` plus the dashboard's changes, until restart); every change is an audit entry (`settings_changed`, actor `operator`); `real` is refused (409) unless the server runs `MITIGATION_MODE=real` (`real_allowed` tells the UI), and a threshold below the dismiss threshold is refused; all or nothing. Settings page: the threshold slider saves on release and springs back on failure, Real is disabled unless allowed, and the texts say plainly that real mode has no firewall adapter yet (every action goes to a person); Replay card starts / stops the background loop at 1× or 10× with its live status, next to the scenario run. The mock follows the same rules. Tested end to end: at 0.79 set over the API, the T1003.001 replay (0.7947) is decided alone and the host isolated (simulated)

### Phase 8 — Evaluation + calibration
- [x] Labelled dataset in `evaluation/datasets/`: replay slices with per-event labels (attack window vs background) and expected route: all 2,805 events of the 13 slices labelled by process origin (`labelling.py`, `origins.yaml`), not by the rules, so the Watcher is not scored against itself: 166 attack, 2,536 background, 103 uncertain (left out, two what-ifs shown). 10 expected alerts with technique, verdict and route (`alerts.yaml`; T1033's route changed from dismiss to human before scoring). Locked by SHA-256 before any scoring (`labels.lock.json`)
- [x] `run_eval.py` computing (`--mode full` replays each slice through the real app with Nemotron, 3 passes, resumable, on its own `drishti_eval` database; the test tool's names and technique ids in paths are masked before RAG and the Detective, and every prompt is checked for answers before it is sent):
  - Watcher: precision, recall, F1, false-positive rate
  - RAG: top-k hit rate for the expected technique
  - Detective: classification accuracy, agreement with the Sigma hint, consistency across repeated runs
  - System: end-to-end latency, auto-mitigation rate, escalation rate
- [x] **Baseline comparison:** `run_eval.py --mode sigma-only` vs `--mode full` on the same replay data (explanation quality: the blind sheet, key and rubric are ready in `evaluation/results/`; the team's scores are still to come):
  - False positives: alerts on background events + alerts an analyst would dismiss (e.g. admin whoami), and raw rule matches vs correlated alerts
  - Explanation quality: each incident scored 1–5 by the team on a fixed rubric (right technique, evidence cited, action justified); Sigma-only = rule title + tags
  - Response time: first malicious event → alert → decision → (simulated) action
- [x] Calibrate the 80% threshold, gate weights and Sigma level scores; record it in `docs/decisions.md`: leave-one-scenario-out on the saved Nemotron runs (`evaluation/calibrate.py`, `results/CALIBRATION.md`, offline). Decision: keep 0.80 and the baseline weights. A fitted threshold (0.675-0.702) routes 15/21 left-out runs as expected against 11/21, but acts alone twice where a person was expected (current: never), on a margin smaller than the pass-to-pass wobble. Level scores and history cannot be fitted on this data (one level, no history)
- [x] Learn the gate weights from analyst Approve/Reject decisions (logistic regression on the four signals, per profile if there is enough data), compare learned vs fixed weights (routing agreement, auto/human split, errors on the labelled replay data), and record the result and the weights chosen in `docs/decisions.md`: proof of concept with the locked expected routes standing in for analyst decisions (no analyst decisions exist yet; every verdict was malicious, so Approve/Reject would be one class); one model for all profiles (only T1003.001 is sigma_precise). Learned 11/21 left-out runs right with 4 wrong automatic actions, and its weights change from fold to fold, so the fixed weights stay; rerun once real decisions exist
- [x] Results table + charts in `evaluation/results/`: `RESULTS.md` (raw counts next to every percentage, per-pass routes and scores, limitations), `metrics.json`, `per_alert.csv`, `watcher.png`, `gate_scores.png`, `response_times.png`, all naming the model

### Phase 9 — Demo, docs, polish
- [x] `scripts/run_demo.py`: a scripted 3-minute demo (background → LSASS dumping auto kill + isolate → PsExec to human approval → whoami dismissed). Plays the 4 scenes through the real app (Watcher, queue, graph, Gate at 0.80 with the baseline weights, simulated Bouncer) on its own `drishti_demo` database, with a narration line per step. `--offline` (default) replays the cached Nemotron replies of a Phase 8 pass (`--pass 1|2|3`), `--live` calls the configured LLM, `--step` waits for Enter per scene. Routes are computed, not scripted, and shown honestly: with pass 1, LSASS auto 0.80 (host isolated, simulated), PsExec human 0.66 (answered credential dumping; the recording is Atomic T1003.004 run through PsExec), whoami human 0.62 (not dismissed). Starting the backend with `POSTGRES_DB=drishti_demo` shows the same incidents on the dashboard for approval. `evaluation/harness.py` takes `DRISHTI_HARNESS_DB` (only `drishti_eval` / `drishti_demo`) and can run slices without emptying the database
- [x] README with screenshots/GIF, setup steps, architecture image: `README.md` rewritten (what it is, architecture image `docs/images/architecture.png` drawn by `scripts/draw_architecture.py`, screenshots in `docs/images/`, setup with Docker / backend / frontend / `.env` / Nemotron or Ollama, demo commands, headline results with the three caveats, limitations, team and guide). No GIF; screenshots are mock mode, labelled sample data
- [x] Final UI polish pass: "Sample data (offline)" chip in the top bar in mock mode; "Auto-blocked" → "Auto-handled" (tiles, status chip, filter); landing examples tell the real LSASS story and say actions are simulated; Why local no longer claims everything stays local (Nemotron is opt-in); empty and error states say what to do next; the threats chart respects reduced motion; `.env.example` comment corrected. `docs/architecture.md` and `docs/DEMO.md` brought in line
- [x] Report material: architecture, results, limitations, future work: `docs/report/` (architecture and agents, implementation per phase, Phase 8 Part A and B with the caveats and the `0x1410` slip, changes from the Phase I report and why, limitations, future work). The team's explanation scores have a marked placeholder in `docs/report/03_evaluation.md`

---

## 10. Suggested timeline (edit to match college deadlines)

| Week | Phase |
|---|---|
| 1 | Phase 0 + Phase 1 |
| 2 | Phase 2 |
| 3 | Phase 3 |
| 4 | Phase 4 |
| 5 | Phase 5 |
| 6 | Phase 6 |
| 7 | Phase 7 |
| 8 | Phase 8 |
| 9+ | Phase 9 + buffer for reviews |

---

## 11. Conventions

**General**
- One feature per branch: `feat/landing-hero`, `feat/watcher-rules`, etc. Small commits.
- Commit format: `feat: …`, `fix: …`, `docs: …`, `refactor: …`, `test: …`
- No secrets in git. Use `.env` (copied from `.env.example`).

**Frontend**
- TypeScript strict, functional components, hooks
- Tailwind only (no separate CSS files except `tokens.css`)
- shadcn/ui for primitives, customised to the tokens
- Components under ~200 lines; split otherwise
- Data access only through `lib/api.ts` / TanStack Query

**Backend**
- Type hints everywhere, Pydantic for all I/O
- Business logic in `agents/` and `services/`, not in routes
- LLM prompts live in `llm/prompts/` as files, not inline strings
- All LLM output parsed and validated. Never trust raw text.
- Every agent decision writes an audit entry

**Safety**
- Mitigation is **simulated by default**
- Never block localhost, private gateway, or allowlisted IPs
- Real firewall mode needs an env flag **and** a UI confirmation

---

## 12. Risks & mitigations

| Risk | Mitigation |
|---|---|
| Llama 3.2 3B gives weak or inconsistent reasoning | Strict JSON schema, low temperature, few-shot examples, RAG grounding, confidence gate sends doubtful cases to a human |
| Nemotron (API) provider sends alert text off the machine, and needs network + a key | Off by default; Ollama is the default and the offline-demo and evaluation provider; the key lives only in `.env`; same `LLMProvider` interface and same JSON validation, so switching is config only |
| Gate weights look arbitrary to examiners | Dynamic rules (redistribution, disagreement guard, profiles) and Phase 8 weight learning, with the learned-vs-fixed comparison in `docs/decisions.md` |
| Slow LLM on a laptop | Watcher filters first; only alerts reach the LLM; cache embeddings; show latency honestly |
| Bad JSON from the LLM | Pydantic validation + one retry + fallback to human review |
| Firewall action locks out the dev machine | Simulated mode default + allowlist |
| Scope creep | Stick to the phases; extras go to the "Future" list |
| Demo fails live | `VITE_USE_MOCKS` offline mode + recorded GIF backup |
| Git LFS size: the 5 LFS recordings are ~233 MB (T1055 alone ~157 MB); free LFS quota is small, and a clone without `git lfs pull` gets 130-byte pointer files that silently parse to zero events | App, tests and demo use only the small slices in `data/replay/` (normal git); full recordings are input for `slice_logs.py` only; the parser fails loudly on pointer files; no LFS downloads in CI |
| Two log formats: Sysmon XML recordings vs. the old ssh/web schema in the Phase 2 mocks (and any background capture exported in another format) | One `NormalizedEvent` schema; one parser per format with its own tests; mocks moved to the new format in Phase 7 |
| Background slices hide attack activity, or are too small to train the Isolation Forest | Background slices must have zero Sigma hits (checked by a test); report Tier-2 results honestly next to Tier-1 |

---

## 13. Future scope (not now)
Larger local models · more knowledge sources (CVE, threat intel feeds) · advanced anomaly detection · production-scale ingestion · more response actions · continuous learning from analyst feedback.

---

## 14. How to work with Claude Code on this project

1. Start every session with: *"Read docs/PROJECT_PLAN.md and CLAUDE.md. We are on Phase X, task Y."*
2. Use **plan mode** for anything bigger than a small fix; review the plan, then approve.
3. Ask for one task at a time. Run it, check it, commit it (you commit and push; see Git rules in `CLAUDE.md`).
4. After finishing a task, Claude Code ticks the checkbox above, adds a line to the Progress Log, gives one short commit message, and waits for permission before the next section.
5. If a design decision changes, record it in `docs/decisions.md` and update this plan.

---

## Progress Log

| Date | Phase | What was done |
|---|---|---|
| 2026-10-22 | — | Master plan created |
| 2026-10-22 | 0 | Monorepo skeleton: frontend (Vite/Tailwind v4/shadcn/Router), backend (/health), compose, docs, CLAUDE.md |
| 2026-10-22 | 1 | Hero + PipelineScene ("Watching Railway": Iris eye + toy railway), glow token, MotionConfig reduced motion |
| 2026-10-22 | 2 | Dashboard UI on mock data: types, seeded mocks for all scenarios, app shell, 7 pages, live mock event stream |
| 2026-10-22 | 1 (v2) | Landing v2 part A: "Obsidian Iris" palette + Unbounded/Instrument Serif/Inter everywhere; WebGL hero fibres → Watcher iris scroll transition |
| 2026-10-23 | 1 (v2) | Landing v2 part B: scroll-scrubbed How it works (sure/unsure toggle), Four agents, Why local, CTA + footer; section counters dropped |
| 2026-10-23 | 1 (v2) | Landing v2 part C: How it works as 4 agent cards that pop in sync with a smaller frameless railway (Four agents section merged in); Why local as a "room" diagram + 4 cards; team names out of footer; cerulean ink (#007BA7/#1A9BD0) + rose #FF2D95 accents across landing and dashboard; glow removed from headings, chips removed from cards |
| 2026-10-23 | 1 (v2) | Hero centred (rose DRISHTI, cerulean tagline, buttons below), fibre tips re-aimed above the title, Sight label removed, slim top bar with Dashboard pill |
| 2026-10-23 | 1 (v2) | "Acid Moss" palette across landing + dashboard: lime identity/actions, sage borders/inactive, coral threats, sage-white accents; stills re-rendered |
| 2026-10-23 | 1 (v2) | Coral #FF5A4E as a sparing text accent: headline italic words, stage labels, key example values |
| 2026-12-09 | 3–9 (plan) | Team decision: merge Vedang's Sigma scan engine into the multi-agent plan. Pipeline, LangGraph, human-in-the-loop and frontend unchanged. Log source is now a replayer of real recorded Sysmon attack logs (slices in `data/replay/`) over normal background activity (`replay_logs.py`, `/replay/*` replace the simulator); new `NormalizedEvent` format + Sysmon-shaped `logs` table; Watcher Tier 1 = SigmaScanEngine event by event, Tier 2 = Isolation Forest on background; Sigma hit + MITRE tags are a hint the Detective confirms; Bouncer adds simulated `kill_process`, `isolate_host`; section 8 = Vedang's 6 techniques (routes proposed); Phase 8 adds a Sigma-only vs full Drishti baseline. Frontend mocks follow in Phase 7 |
| 2026-12-09 | 3 (demo slice) | End-to-end demo slice for the Phase I exam: migration for `logs` + `alerts`, `POST /replay/scenario` (10x, stretched to at least 8 s), `GET /logs`, `GET /alerts`, `WS /ws/events`, Watcher-lite (Sigma + manifest fallback checks, merged per host + rule in 60 s), frontend `VITE_USE_MOCKS` flag with live Logs, Alerts and Run scenario, `docs/DEMO.md`. 103 backend tests |
| 2026-12-10 | Review | Phase I review done, demo branch merged. Examiner feedback on dynamic gate weights added to the plan: fixed 0.30/0.30/0.30/0.10 is now the baseline, plus missing-signal redistribution, a disagreement guard and per-detection-type weight profiles (section 7.4, Phase 6 with unit tests), and weight learning from analyst decisions (Phase 8). LLM is now pluggable through one `LLMProvider` (Ollama default, NVIDIA Nemotron Super API opt-in) in sections 1–3, Phase 5 and the risks |
| 2026-12-10 | 3 | Item A: response schemas. Logs/Alerts already typed; added Incident, Action, Approval, Stats, Settings models (action types are the Sysmon-era `block_ip`/`kill_process`/`isolate_host`), 11 schema tests, 114 backend tests pass |
| 2026-12-10 | 3 | Item B: `POST /logs/ingest` (XML or JSON batches, all-or-nothing validation) on a shared `EventPipeline` that replay now uses too; 29 ingest tests, 143 backend tests pass |
| 2026-12-10 | 3 | Item C: replay loop (`/replay/start`, `/stop`, `/status`) with attacks mixed into background slices, one loop at a time, plus `scripts/replay_logs.py`; 27 tests, 170 backend tests pass |
| 2026-12-10 | 3 | Item D: ChromaDB healthcheck + named volume (pinned image, data survives a restart), Ollama behind the `local-llm` profile, LLM/Chroma variables in `.env.example`, start commands in `docs/DEMO.md`. Phase 3 checklist complete |
| 2026-12-10 | 4 | Item 1: all 14 Sigma rules load. Own matcher on pySigma's condition tree replaces `sigma-rule-matcher` (dropped from requirements), Sysmon logsource honoured, load/match errors logged; parity with the old library on 147,071 events; background slices still raise nothing; 191 backend tests pass |
| 2026-12-10 | 4 | Item 2: `SigmaScanEngine.match_event` + `RuleHit`, rules compiled once and shared by the Watcher, the slicer and the batch scan; fixed double counting on repeated `run_targeted_scan` and the random technique order; 202 backend tests pass |
| 2026-12-10 | 4 | Item 3: slices re-cut with all 14 rules: slices unchanged, T1033 now anchored by real Sigma (manifest), T1021.002/T1055/T1059 still fallback (no rule fires on them), background zero hits; also fixed a stop race in the replayer (an event could be stored but not counted); 204 backend tests pass |
| 2026-12-12 | 4 | Item 4: `test_scan_engine.py` moved into `backend/tests/` as pytest with real assertions, plus exact expected Sigma hits for every attack slice and zero for every background slice; 227 backend tests pass |
| 2026-12-12 | 4 | Item 5: `alerts.rule_hits` + `alerts.mitre_hints` (new migration on top of mine), merged per hit by the Watcher, served by `/alerts` and the WebSocket; `SigmaHint` for `IncidentState.sigma_hint`; 240 backend tests pass, frontend builds |
| 2026-12-12 | 4 | Item 6: alerts correlate per host + parent technique (both LSASS rules now one T1003 alert) in a 60 s window, 10 min cap, looked up in PostgreSQL via new `alerts.correlation_key` (migration on top of mine); 255 backend tests pass, frontend builds |
| 2026-12-12 | 4 | Item 7: `fetch_context()` (host / user / process / ProcessGuid in a time window, parent chains by ProcessGuid) as a service + graph node with a strict `ContextQuery`, max 2 requests, audited; GIN index on `logs.parsed` (migration on top of mine); 273 backend tests pass |
| 2026-12-12 | 4 | Item 8: Tier-2 Isolation Forest on per-host 60 s windows (Sysmon time), trained only on the background slices, model + score report in `data/models/`, score on `alerts.anomaly_score`; attacks 0.60-0.67 vs held-out background median 0.525 / p95 0.601 (narrow); 289 backend tests pass. Phase 4 complete |
| 2026-12-13 | 5 | Item 1: MITRE ATT&CK Enterprise v20.1 downloaded, 706 live techniques + sub-techniques kept (`scripts/download_mitre.py`, `data/mitre/attack_version.yaml`); model choices in config + `.env.example` (embeddings now MiniLM by default, see decisions.md); 295 backend tests pass |
| 2026-12-13 | 5 | Item 2: 706 ATT&CK v20.1 techniques in ChromaDB (`mitre_attack_local_all-minilm-l6-v2`, cosine, MiniLM on the CPU), idempotent re-runs (`scripts/ingest_mitre.py`); 306 backend tests pass |
| 2026-12-13 | 5 | Item 3: retriever (hinted ids + evidence-only semantic top-3, cosine 0-1) with fixed sample alerts for the 6 scenarios; evidence alone ranks the hint first for T1003.001 and T1053.005, the right family for T1055 / T1059, misses T1033; 319 backend tests pass |
| 2026-12-13 | 5 | Item 4: `LLMProvider` with Ollama + Nemotron providers (timeouts, backoff retries, 40/min limiter, clear `health()`, key never shown), `GET /health/llm`; 337 backend tests pass |
| 2026-12-13 | 5 | Item 5: Detective prompt (files in `llm/prompts/`, log text as JSON data between random-token markers, hint unverified) + strict `DetectiveVerdict` validation (shape, real ATT&CK id, context query), one retry then human, same path for both providers; 375 backend tests pass |
| 2026-12-13 | 5 | Item 6: context-request loop as a LangGraph investigation graph (Detective <-> `fetch_context`, max 2, ends at gate or human), MITRE retrieval once per incident, `IncidentState.events`; 383 backend tests pass |
| 2026-12-13 | 5 | Item 7: Detective tests on the fixed sample alert of all 6 scenarios with a fake LLM (two of them through the context loop on PostgreSQL), `scripts/run_detective.py` for real Ollama / Nemotron verdicts; 397 backend tests pass. Phase 5 complete |
| 2026-12-17 | 6 | Item 1: full LangGraph graph (watcher -> detective + context loop -> gate -> bouncer / human pause / dismiss) with PostgreSQL checkpoints: a paused incident is resumed by a separate process, one cut off mid-run continues at its step; `investigations` + 7 related tables (migration `e8a4d7c1f390`), Alembic ignores the LangGraph tables; 413 backend tests pass |
| 2026-12-17 | 6 | Item 2: Confidence Gate with baseline weights 0.30 / 0.30 / 0.30 / 0.10, routes at 0.80 and 0.40, history from analyst decisions only, full breakdown stored, everything configurable and validated; an auto action that is not carried out goes to a person; 442 backend tests pass |
| 2026-12-17 | 6 | Item 3: dynamic gate rules: missing signals' weight shared out in proportion, disagreement guard (gap > 0.5 -> human), weight profiles `default` / `sigma_precise` / `iforest_only`, each tested and configurable. With real signals and assumed LLM verdicts all 6 scenarios go to a person; T1003.001 is closest to auto at 0.7947; 470 backend tests pass |
| 2026-12-17 | 6 | Item 4: Bouncer with simulated `block_ip` / `kill_process` / `isolate_host`, targets only from logged evidence, allowlist guard for IPs, networks and hosts (refused -> recorded -> human, also after an approval); gate fail-safe: no automatic decision without all core evidence; 527 backend tests pass |
| 2026-12-17 | 6 | Item 5: the replayer drops events from blocked IPs, isolated hosts and killed processes with their descendants (counted, never stored; `scripts/release_containment.py` lifts them). Plus automatic investigations: one per alert after it goes quiet, a queue of 1 worker, durable across restarts, LLM health check first, failures end with a person; 549 backend tests pass |
| 2026-12-17 | 6 | Item 6: Approvals API: pending list with the reason each incident waits, approve / reject / escalate resumes the checkpointed graph (approval -> Bouncer at once, refused -> back to the queue with the reason), stored in `approvals`; per-incident advisory lock so two analysts or a worker never decide the same incident twice; 559 backend tests pass |
| 2026-12-17 | 6 | Item 7: audit log on every step: each graph node writes an entry, copied to `audit_log` after every step with who (agent, analyst, orchestrator, operator), what, when, input summary and result, never twice; tested on every route (auto, dismiss, human, context loop, LLM down, refused action) against the graph's own history; 568 backend tests pass |
| 2026-12-17 | 6 | Item 8: WebSocket stage events (`stage_change` with incident id, from and to, `approval_needed`, `incident_closed`) on every route (auto, dismiss, human, context loop, LLM down, refused action, automatic investigations) and over the real socket; thread-safe `EventHub`; 579 backend tests pass |
| 2026-12-17 | 6 | Phase 6 done. End-to-end per scenario on replay data (real Watcher, Isolation Forest, queue, full graph, fake analyst): on the default config every scenario goes to a person (T1003.001 0.7947, T1033 0.46; not the auto / dismiss section 8 proposed); a surer verdict shows the auto path (host isolated, a second replay fully dropped) and the dismiss path; 594 backend tests pass |
| 2026-12-17 | 7 | Item 1: frontend `types/` mirror the backend schemas; mocks replay the real Sysmon events of the 6 section 8 scenarios (`scripts/export_mock_events.py`), with the real gate formula (`mocks/gate.ts`, matches the Phase 6 scores); every page updated (host instead of IP, Sysmon log lines, gate breakdown with weights used and reason, process chains, new action types, audit summaries); frontend builds and lints; 594 backend tests pass |
| 2026-12-18 | 7 | Item 2: frontend runs fully on the real API and WebSocket with `VITE_USE_MOCKS=false` (mocks stay the default); new `/incidents`, `/incidents/{id}`, `/actions`, `/stats`, `GET /settings` read endpoints in `services/incident_views.py`, alerts name their incident; 605 backend tests (604 passed; `test_replayed_events_arrive_on_the_websocket_in_order` is an existing teardown race in the test client, 1 in 30 runs before this change too, passes on rerun); frontend builds and lints |
| 2026-12-18 | 7 | Item 3: live pipeline strip driven by real `stage_change` events (agent flash on arrival, coral dot between agents, batched stats refetch); real replay frames checked through the frontend adapter; frontend builds and lints; 605 backend tests pass |
| 2026-12-18 | 7 | Item 4: Approve / Reject / Escalate from the UI resumes the paused graph and shows the server's outcome (closed, or back in the queue with the Bouncer's refusal), clear 409 / 404 / offline messages, mock matches the backend's events; 2 new tests on the dashboard's path over HTTP and the socket; frontend builds and lints; 607 backend tests pass |
| 2026-12-18 | 7 | Item 5: Settings change the threshold and mitigation mode at runtime (audited, never beyond `.env`: real only with `MITIGATION_MODE=real`, honest texts since no real adapter exists), background replay start / stop with live status; 4 new tests incl. the gate using the new threshold on the T1003.001 replay; frontend builds and lints; 611 backend tests pass. Phase 7 done |
| 2026-12-25 | 8 | Part A done: labelled dataset (2,805 events by process origin, locked), `run_eval.py` sigma-only vs full with Nemotron (3 passes, 8,192-token replies after a cut-off at 4,096; that run kept apart), results, charts and a blank explanation sheet. Watcher: 6/6 scenarios vs Sigma-only 4/6, no alerts on background in either; Detective right technique 9/10 alerts (PsExec missed every pass), verdict 6/6; routes right 4/7 (T1003.001 auto 2 of 3 passes, every other alert to a person, scores 0.58-0.78); threshold and weights not changed. Calibration and weight learning not started; 623 backend tests pass |
| 2026-12-25 | 8 | Part B done, offline from the saved runs (no new LLM calls): leave-one-scenario-out calibration and a logistic-regression proof of concept (`evaluation/calibrate.py`, re-scoring reproduces 30/30). Kept 0.80 and the baseline weights: fitted settings route more left-out runs as expected (15/21 vs 11/21) only by acting alone where a person was expected (2, learned 4, current 0). Caveats added to RESULTS.md: fallback checks and background slices make part of 6/6 vs 4/6 and the zero false positives by construction; small sample. Phase 8 done (the team still scores the explanation sheet); 626 backend tests pass |
| 2026-12-25 | 9 | Phase 9 done: `scripts/run_demo.py` (4 scenes through the real app on `drishti_demo`, narration per step, `--offline` cached Nemotron replies of a Phase 8 pass / `--live`, routes computed with 0.80 and the baseline weights: LSASS auto 0.80, PsExec human 0.66, whoami human 0.62 with pass 1), README rewritten with a generated architecture image and screenshots, UI polish (sample-data chip in mock mode, "Auto-handled", honest local/Nemotron and simulated-action texts, empty states, reduced motion on the chart), `docs/report/` report material with a placeholder for the team's explanation scores; 626 backend tests pass, frontend builds and lints |
| 2026-12-26 | 9 | Polish pass: "IF score" column and the combined anomaly value explained on the breakdown; alerts show "awaiting approval"; kill actions show image and PID (GUID in a tooltip); Reset demo data (Settings, `scripts/reset_demo.py`, simulated only, audit log kept); "Approve, no action" (`confirm`, migration `a9d3c6f1e2b8`); technique name as the page title; timeline shows start and finish from the alert's first event, matching the audit trail; gate total to 3 decimals; full audit lines on hover or click; 642 backend tests pass, frontend builds |
