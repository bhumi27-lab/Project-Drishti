# Project Drishti

**Autonomous AI SOC: multi-agent orchestration for real-time threat detection and mitigation.**
*The AI that fights back.*

Drishti reads Windows Sysmon logs, catches suspicious activity with Sigma rules and an anomaly model, investigates each
alert against MITRE ATT&CK with an LLM, scores how sure it is, and then either acts on its own or asks a human analyst.
Every decision is written to an audit trail. Mitigation is simulated by default.

Final-year BE Information Technology project, PES Modern College of Engineering, Pune (SPPU), 2026–27.

![Architecture](docs/images/architecture.png)

## How it works

| Stage | Agent | What it does |
|---|---|---|
| SEE | **Watcher** | 14 Sigma rules plus fallback checks, and an Isolation Forest for unusual activity. Groups hits per host and technique into one alert, then waits 10 s for it to go quiet |
| UNDERSTAND | **Detective** | Searches MITRE ATT&CK (706 techniques in ChromaDB) and asks an LLM for a verdict as strict JSON, which is checked and retried once. Can ask the Watcher for more context (at most twice) |
| DECIDE | **Confidence Gate** | Combines four signals (anomaly, MITRE match, LLM verdict, host history) with weights that depend on what raised the alert. Acts alone from **0.80** if malicious, dismisses below **0.40** if benign, otherwise asks a person. Signals more than 0.5 apart, or missing core evidence, always go to a person |
| DEFEND | **Bouncer** | Isolates the host, stops the process or blocks an IP. Simulated unless `MITIGATION_MODE=real` and the target is not allowlisted |

The agents run as a LangGraph graph with shared state (`IncidentState`). Paused incidents are saved in PostgreSQL, so an
analyst can approve them (with or without the action), reject or escalate them later from the dashboard. The LLM is pluggable: **Ollama with Llama 3.2 3B**
(local, the default) or **NVIDIA Nemotron** over its API (opt-in; alert text then leaves the machine).

The original Phase I design is in [docs/Project_Drishti_Architectural_Diagrams.pdf](docs/Project_Drishti_Architectural_Diagrams.pdf);
[docs/report/](docs/report/) explains what changed and why.

| Dashboard | Investigation | Approvals |
|---|---|---|
| ![Dashboard](docs/images/dashboard.png) | ![Investigation](docs/images/investigation.png) | ![Approvals](docs/images/approvals.png) |

The screenshots show the dashboard's built-in sample data, which is marked "Sample data (offline)".

## Setup

Needs Docker, Python 3.11+ and Node 20+. Commands are for PowerShell, from the repo root.

**1. Configuration**

```powershell
Copy-Item .env.example .env
```

Choose the LLM in `.env`: `LLM_PROVIDER=ollama` (local, default) or `LLM_PROVIDER=nemotron` with your own `NVIDIA_API_KEY`.
`.env` is git-ignored; never commit a key.

**2. Infrastructure** (PostgreSQL on port 5433, ChromaDB on port 8001)

```powershell
docker compose up -d
# only for LLM_PROVIDER=ollama:
docker compose --profile local-llm up -d
docker compose exec ollama ollama pull llama3.2:3b
```

**3. Backend**

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
cd ..
backend\.venv\Scripts\python.exe scripts\download_mitre.py   # MITRE ATT&CK (about 45 MB, once)
backend\.venv\Scripts\python.exe scripts\ingest_mitre.py     # embed it into ChromaDB (once)
cd backend
uvicorn app.main:app --host 127.0.0.1 --port 8010
```

Check http://127.0.0.1:8010/health. The Isolation Forest model is already in `data/models/`.

**4. Frontend**

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. With no settings the dashboard runs on its sample data. To use the backend, run
`Copy-Item .env.example .env.local` in `frontend/` (it sets `VITE_USE_MOCKS=false` and `VITE_API_URL=http://127.0.0.1:8010`)
and restart `npm run dev`.

## Run the demo

A scripted story of about 3 minutes: normal activity on a domain controller, then LSASS memory dumping on it, PsExec,
and whoami user discovery. All recorded Sysmon events go through the real pipeline, with a narration line for every step.

```powershell
docker compose up -d
backend\.venv\Scripts\python.exe scripts\run_demo.py            # offline: real Nemotron replies recorded in the evaluation
backend\.venv\Scripts\python.exe scripts\run_demo.py --step     # same, waits for Enter before each scene
backend\.venv\Scripts\python.exe scripts\run_demo.py --live     # calls the LLM configured in .env
```

Offline mode needs no internet. Only the LLM's answers are taken from the evaluation; the gate scores and routes them live
with the current settings. The demo uses its own database, `drishti_demo`. To show and decide its incidents on the
dashboard, start the backend on that database before `uvicorn` (`$env:POSTGRES_DB = "drishti_demo"`) and use the
frontend with `.env.local`.

To start again from an empty dashboard: **Settings → Reset demo data**, or `scripts\reset_demo.py` (set
`$env:POSTGRES_DB` first for a database other than the one in `.env`). Simulated mode only; the audit log is kept.

What it shows, with threshold 0.80 and the baseline weights:

| Scene | Route | Notes |
|---|---|---|
| Normal activity | no alert | |
| LSASS dumping (T1003.001) | **auto**, 0.80, host isolated (simulated) | In the evaluation, 2 of 3 passes acted alone (0.79 once) |
| PsExec | **human**, 0.66 | The AI calls it credential dumping; see the evaluation notes |
| whoami discovery (T1033) | **human**, 0.62 | Also raises an encoded-PowerShell alert (human, 0.75). The plan once expected "dismiss" |

## Evaluation (Phase 8)

Full results: [evaluation/results/RESULTS.md](evaluation/results/RESULTS.md) and
[CALIBRATION.md](evaluation/results/CALIBRATION.md). The data: 6 recorded attack scenarios (10 alerts) and 7 recordings
of normal activity, 2,805 events labelled by process origin and locked before scoring. The model was Nemotron
(`nvidia/nemotron-3.5-super-vl-120b-a12b`), 3 passes; the baseline is Sigma rules alone.

| | Drishti | Sigma rules alone |
|---|---|---|
| Attack scenarios caught | 6 / 6 | 4 / 6 |
| Alerts on normal activity | 0 | 0 |
| Attack events flagged (recall) | 19% (31/166) | 8% (13/166) |
| Alerts raised | 10 correlated alerts | 16 raw rule matches |

- **Detective:** right technique for 9 of 10 alerts, the same in all 3 passes, and the right verdict for 6 of 6.
  The miss is PsExec: the AI answered credential dumping every time. The recorded command is an Atomic T1003.004 test
  (LSA secrets) run through PsExec, so the answer fits the activity, but the locked label is T1021.002.
- **MITRE search alone** (no hint): the right technique was in the top 3 for 7 of 10 alerts; with the hint, 10 of 10.
- **Routes:** 4 of 7 alerts with an expected route went the expected way. Only LSASS acted alone (2 of 30 runs); every
  other alert went to a person, with scores from 0.58 to 0.78. No alert was ever wrongly handled alone.
- **Speed:** an alert within 0.1 s of its first event, a decision in 28 to 132 s (mostly the LLM, plus the 10 s wait).
- **Calibration:** leaving one scenario out at a time, a lower threshold (about 0.69) routes more alerts as expected
  but acts alone where a person was expected; learned weights change from fold to fold. **0.80 and the baseline weights stay.**

**Read these numbers with three caveats:**

1. Part of the 6/6 against 4/6 is by construction: PsExec and PowerShell are caught only by fallback checks that were
   written while looking at these same recordings.
2. Zero false positives is partly by construction: the normal-activity recordings were cut as stretches with zero
   Sigma hits.
3. 10 alerts from 6 scenarios is a small sample: one alert moves a rate by 10 points.

## Limitations

- Small, recorded dataset (one lab network); no live traffic was evaluated.
- No real mitigation adapter: real mode sends every action to a person.
- No analyst decisions yet, so the history signal is always empty and the learned weights are only a proof of concept.
- With Nemotron, alert text leaves the machine; only Ollama keeps everything local.
- Answers in the recordings (Atomic Red Team paths) are masked from the AI in the evaluation and the demo, but not in the
  live app.

## Layout

```
backend/     FastAPI, agents, LangGraph graph, services, tests      frontend/   React dashboard (Vite, TypeScript)
data/        replay recordings, Sigma rules, MITRE, models          scripts/    demo, replay, MITRE, training
evaluation/  Phase 8 dataset, runs, metrics, results                docs/       plan, decisions, report material
```

Tests: `cd backend; .\.venv\Scripts\python.exe -m pytest -q` (needs the PostgreSQL container) and `cd frontend; npm run build`.

## Team

- Bhumi Sirvi
- Vedang Doulatabad
- Lakshyaveer Rana

Guide: **Prof. Shantanu Pawar**. PES Modern College of Engineering, Pune.

## License

MIT
