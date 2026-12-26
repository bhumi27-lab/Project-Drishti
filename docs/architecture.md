# Architecture

Source of truth: [PROJECT_PLAN.md](PROJECT_PLAN.md). Image: [images/architecture.png](images/architecture.png).
Full write-up: [report/01_architecture.md](report/01_architecture.md). Phase I diagrams:
[Project_Drishti_Architectural_Diagrams.pdf](Project_Drishti_Architectural_Diagrams.pdf) (see
[report/04_changes_from_phase1.md](report/04_changes_from_phase1.md) for what changed).

## Pipeline

```mermaid
flowchart LR
    L[Sysmon logs<br/>replay / ingest] --> W[Watcher<br/>SEE]
    W --> D[Detective<br/>UNDERSTAND]
    D -- needs context, max 2 --> W
    D --> G{Confidence Gate<br/>DECIDE}
    G -- "≥ 0.80, malicious,<br/>all core evidence" --> B[Bouncer<br/>DEFEND, simulated]
    G -- "otherwise" --> H[Human analyst]
    H -- approve --> B
    G -- "< 0.40 & benign" --> X[Dismiss, logged]
    W <--> PG[(PostgreSQL)]
    D <--> C[(ChromaDB<br/>MITRE ATT&CK)]
    D <--> P[LLMProvider<br/>Ollama Llama 3.2 3B default<br/>or Nemotron API opt-in]
```

## Components

| Stage | Module | Role |
|---|---|---|
| Watcher | `backend/app/agents/watcher.py`, `anomaly.py` | Sigma rules (+ fallback checks) and Isolation Forest, correlation per host + technique, `fetch_context` from PostgreSQL |
| Detective | `backend/app/agents/detective.py` | MITRE RAG + LLM verdict as strict, validated JSON |
| Confidence Gate | `backend/app/agents/confidence_gate.py` | Weighted score with redistribution, disagreement guard, profiles and the fail-safe; routes auto / human / dismiss |
| Bouncer | `backend/app/agents/bouncer.py`, `mitigation/` | Simulated `block_ip` / `kill_process` / `isolate_host`, allowlist guard |
| Orchestration | `backend/app/orchestration/` | LangGraph graph, shared `IncidentState`, PostgreSQL checkpoints |

## Safety

Mitigation is simulated by default. `MITIGATION_MODE=real` has no working adapter in this prototype, so the Bouncer refuses
every action there. Allowlisted IPs and hosts, loopback and the machine Drishti runs on are never acted on.
