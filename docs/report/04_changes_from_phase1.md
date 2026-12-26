# 4. Changes since the Phase I report, and why

The Phase I report and diagrams (`docs/Project_Drishti_Architectural_Diagrams.pdf`) described the intended design. The pipeline idea is unchanged: Watcher → Detective → Confidence Gate → Bouncer on LangGraph, a human analyst for unsure cases, and the context loop between Detective and Watcher. What changed is below, with the reason for each change; the dated record is in `docs/decisions.md` and the Progress Log of `docs/PROJECT_PLAN.md`.

| # | Phase I design | Final prototype | Why |
|---|---|---|---|
| 1 | Synthetic logs from a log simulator (generic application, server, authentication and network logs) | Real recorded Windows **Sysmon** attack logs (Atomic Red Team) replayed over real background Windows activity | Realistic evidence, repeatable demos and an honest evaluation |
| 2 | Hand-written detection rules + "baseline comparison" | **Sigma** rules (the team's SigmaScanEngine, 14 rules) as Tier 1, **Isolation Forest** as Tier 2 | A community rule standard instead of rules written to fit our own data |
| 3 | Llama 3.2 3B via Ollama only; "no cloud LLM dependency" | **Pluggable LLM** (`LLMProvider`): Ollama + Llama 3.2 3B is the default, NVIDIA Nemotron Super (API) opt-in | Measured quality on a laptop vs privacy; switching is configuration only |
| 4 | Fixed "context aggregator" score, > 80% → act | **Dynamic gate**: baseline weights + redistribution, disagreement guard, per-detection profiles | Phase I examiner feedback (2026-12-10) |
| 5 | Act whenever the score is above 80% | **Auto-action fail-safe**: no automatic decision without all core evidence | A broken component must make the system more careful |
| 6 | 80% threshold assumed | **0.80 kept after calibration** on measured data | Lower thresholds gained only by acting alone more |
| 7 | Bouncer blocks malicious IPs with firewall rules | **Simulated** `block_ip`, `kill_process`, `isolate_host` with an allowlist guard; real mode refuses every action | Safety during development; the recorded attacks are host-based |
| 8 | Streamlit / Next.js dashboard | React + Vite + TypeScript dashboard with a live WebSocket feed | Richer live UI, typed contract with the backend |

## 4.1 Real Sysmon data instead of the simulator

**Before.** Phase I planned a simulator that would generate generic logs (SSH logins, web requests and the like) with injected attacks.

**Now.**

- The log source is a replayer of real recordings. The team's Sysmon logs of six ATT&CK techniques (T1003.001 LSASS dumping, T1021.002 PsExec, T1033 whoami, T1053.005 scheduled task, T1055 process injection, T1059 PowerShell) are cut into small slices and replayed event by event over real background activity from domain controllers and a workstation.
- Every source becomes one `NormalizedEvent`, and live events can also be sent to `POST /logs/ingest`.

**Why.**

- Synthetic logs contain only what their author put in, so detection and evaluation on them prove little.
- Real recordings carry real noise: pipes, DLL loads, process access by system services.
- They give the LLM real evidence to reason about, and they make the demo and the evaluation repeatable (seeded replay, fixed slices).
- The large recordings stay in Git LFS. The app and tests use only the 4.6 MB of slices, so a clone works without LFS.

## 4.2 Sigma instead of hand-written rules

**Before.** The Watcher was going to use our own rules and a "baseline comparison".

**Now.**

- **Tier 1** is the team's Sigma scan engine (14 community-format rules). It is adapted to run event by event, with a matcher that evaluates pySigma's own condition tree, so all 14 rules load where the earlier library loaded 7.
- **Tier 2** is an Isolation Forest trained on background activity, used as a signal.
- The Sigma hit is passed to the Detective as an *unverified hint*.

**Why.**

- Sigma is the shared standard for detection rules, so the rules are not written to fit our own data.
- Hand-written rules tuned to the same recordings would make the evaluation circular.
- Where no Sigma rule fires (PsExec, PowerShell, injection), simple fallback checks are used, marked as such. The evaluation reports that they were written from these recordings (chapter 3, caveat 1).

## 4.3 Pluggable LLM

**Before.** Llama 3.2 3B via Ollama only, with "zero reliance on external cloud LLM APIs".

**Now.**

- One `LLMProvider` interface with two implementations, chosen by `LLM_PROVIDER`:
  - **Ollama + Llama 3.2 3B** (local, the default);
  - **NVIDIA Nemotron Super** (`nvidia/nemotron-3.5-super-vl-120b-a12b`, through the API, opt-in).
- Both go through the same prompt files, the same strict JSON validation and the same Gate.

**Why.**

- A 3B model on a student laptop is slow and weaker at multi-step reasoning. A larger model shows what the architecture can do when the reasoning is good.
- Privacy stays a choice: the default keeps everything on the machine. With Nemotron, alert text leaves the machine; the README and the landing page say so.
- The evaluation used Nemotron. Results with Llama 3.2 3B would differ and were not measured.

## 4.4 Dynamic gate weights (examiner feedback)

**Before.** A fixed weighted score; above 80%, act.

**Feedback.** At the Phase I review (2026-12-10), the examiner said fixed equal weights are too rigid.

**Now.** The baseline 0.30/0.30/0.30/0.10 is a starting point, with three rules on top, each unit-tested:

- **a)** a missing signal's weight is shared out in proportion instead of counting as zero;
- **b)** if two signals disagree by more than 0.5, a person decides, whatever the total;
- **c)** weight profiles per detection type: `sigma_precise` leans on the MITRE match when a precise rule fired; `iforest_only` leans on anomaly and LLM when no rule fired.

The full breakdown, including the weights actually used, is stored and shown for every incident. Phase 8 also tried learning the weights (logistic regression); see 4.6.

## 4.5 The auto-action fail-safe

**Found in testing.** Redistribution (rule a) has a side effect: when ChromaDB was down, the missing MITRE signal's weight moved to the others. That raised T1003.001 from 0.79 (person) to 0.90 (act alone).

**Decision (2026-12-17).** `auto` and `dismiss` need all the core evidence: a detection signal, a MITRE similarity and a valid LLM verdict. If any is missing, a person decides. Redistribution still fills in the score that is shown.

**Why.** A broken component must make Drishti more careful, never more autonomous.

**Related safeguards.**

- The Bouncer takes targets only from logged evidence.
- It never acts on allowlisted IPs or hosts, loopback or its own machine, even after an approval.
- `MITIGATION_MODE=real` refuses every action, because no real adapter exists in this prototype.

## 4.6 Keeping 0.80 after calibration

**Before.** Phase I assumed 80%, without data.

**Now.** Phase 8 Part B tested the threshold and weights on the measured runs (leave one scenario out). Decision: keep 0.80 and the baseline weights (`docs/decisions.md`, 2026-12-25).

**Why.**

- A fitted threshold of about 0.68–0.70 routed 15/21 left-out runs as expected, against 11/21. It did so by acting alone in 2 runs where a person was expected, against 0 now, on a margin (−0.0027) smaller than one alert's pass-to-pass wobble (up to 0.023).
- The learned weights changed from fold to fold.
- With 7 scorable alerts and no real analyst decisions, the honest choice is to keep the setting whose errors are all the safe kind.

Calibration is rerun once real Approve/Reject decisions exist.

## 4.7 Other changes

- **Dashboard.** React + Vite + TypeScript with a typed API contract and a WebSocket live feed, instead of Streamlit / Next.js. An offline mock mode serves demos without a backend.
- **Gate comparison.** The Phase I diagrams say "> 80%". The implementation uses "≥ 0.80" (the threshold value counts as confident), and it adds a dismiss route below 0.40 for benign verdicts.
- **Embeddings.** all-MiniLM-L6-v2 on the CPU is the default instead of `nomic-embed-text` through Ollama. The MITRE store then works with only ChromaDB running, even when the LLM is Nemotron (`docs/decisions.md`, 2026-12-13).
- **Checkpoints.** LangGraph checkpoints in PostgreSQL, so incidents survive restarts and paused incidents can be approved later.
- **Audit.** A full audit trail of every decision, action, approval and settings change.
