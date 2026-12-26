# Evaluation (Phase 8, Part A)

How well Drishti does on the recorded replay data, compared with plain Sigma rules. The numbers are in
[`results/RESULTS.md`](results/RESULTS.md); this file says how they were made.

## Run it (from the repo root, PostgreSQL and ChromaDB up)

```
backend\.venv\Scripts\python.exe -m pip install -r evaluation\requirements.txt   # once: matplotlib for the charts
backend\.venv\Scripts\python.exe evaluation\run_eval.py --check-prompts   # every prompt built offline and searched for answers
backend\.venv\Scripts\python.exe evaluation\run_eval.py --mode sigma-only
backend\.venv\Scripts\python.exe evaluation\run_eval.py --mode full       # Nemotron (LLM_PROVIDER=nemotron), 3 passes
backend\.venv\Scripts\python.exe evaluation\run_eval.py --calibrate   # Part B, offline: needs only the saved full runs
backend\.venv\Scripts\python.exe evaluation\run_eval.py --report
```

- Database: `drishti_eval` only (created and migrated on first use; emptied before each recording). The scripts refuse
  to run on any other database. `drishti` and `drishti_test` are never touched.
- `--mode full` saves one file per recording and pass in `results/runs/full/`; run it again and it continues where it
  stopped. If NVIDIA refuses (key, credits), a reply is cut off, an investigation fails or a prompt would leak an answer,
  it stops, keeps what is saved, and puts the stopped attempt in `results/runs/stopped/` (not counted).
- `results/runs/limit_4096/`: the first full run, at a 4,096-token reply limit, kept as a separate record and not in the
  results. Pass 1 finished with no cut-offs (longest reply 3,994 tokens); in pass 2 the PsExec reply was cut off, so the
  limit went to 8,192 and the timeout to 180 s, and all passes were redone (`docs/decisions.md`, 2026-12-25).
- Rate: `NVIDIA_RPM - 2` chat calls a minute (two left for health checks), and the window is kept on disk, so a
  restart cannot send a burst.
- `run_eval.py` checks the label lock first: if a label file or a recording changed, nothing runs.

## The labelled dataset (`datasets/`)

- `events.csv`: all 2,805 events of the 13 replay recordings, each **attack**, **background** or **uncertain**, with
  the group and reason. Made by `labelling.py` from the process tree (who started each process) and the written
  decisions in `origins.yaml`. Never from the Sigma rules or the Watcher: the replay manifest's attack ids were chosen by
  those rules, so they would score 100% by construction.
- `alerts.yaml`: the 10 alerts the recordings raise, each with the expected technique (and other accepted ids), verdict
  and route. "uncertain" is never scored. T1033's expected route was changed from section 8's "dismiss" to "human"
  before scoring; both are reported.
- `labels.lock.json`: SHA-256 of the three files and the 13 recordings, taken after review and before any scoring.

## What each mode is

- **full**: the app's own code end to end, as it runs live. Each recording is replayed at its own pace into the real
  Watcher (Sigma, fallback checks, Isolation Forest), the automatic-investigation queue (10 s quiet wait), the graph,
  the retriever, Nemotron through the Detective's checks, the Confidence Gate (thresholds and weights from `.env`) and
  the simulated Bouncer. Events carry no scenario name. Pass 1 also replays the 7 background recordings.
- **sigma-only**: the baseline. Every raw Sigma rule match is an alert; its explanation is the rule title and tags.
  No fallback checks, no correlation, no LLM, no gate, no action.

## Keeping the answers out of the prompt

The recordings were made with Atomic Red Team, whose paths name the technique (`C:\AtomicRedTeam\atomics\T1003.001\...`).
`masking.py` replaces the tool's names and the technique ids in them with one word, `project`, also inside
base64-encoded PowerShell, before RAG and the Detective see the evidence. Everything else stays (procdump.exe, the
command, the dump file). Every prompt is searched again before it is sent (plain and decoded); a hit stops the call.
Only two parts of a prompt may name techniques, as in normal use: the Sigma hint and the MITRE search results.

## How the numbers are counted

- **Watcher, per event**: an event is "flagged" if it is in any alert (full) or any raw match (sigma-only).
  Precision, recall, F1 and false-positive rate over attack vs background events; uncertain events are left out, with
  two what-ifs (all uncertain = attack, all = background).
- **RAG**: *search alone* is the retriever on the alert's masked evidence with no hinted technique looked up, over all
  706 techniques; hit if the expected technique is in the top 1 / 3 / 10. *Full retriever* is what the Detective gets.
- **Detective**: out of 10 alerts. An alert counts as right if the answer is right in at least 2 of the 3 passes; the
  per-pass results are shown too. "Strict" means only the expected technique id; "accepted" adds the listed
  alternatives (PsExec: T1569.002); "family" means the same parent technique.
- **Consistency**: the same technique / verdict / route in all 3 passes; the gate score's spread (min to max).
- **System**: from an alert's first event arriving to the alert, the gate's decision and the automatic action.
  An incident that goes to a person has no action time.
- **Explanation quality**: scored by the team, blind, with `results/explanation_rubric.md`.

## Calibration and learned weights (Part B)

`calibrate.py` re-scores the saved runs with the gate's own functions (it reproduces every saved score and route, or stops).
Leave one scenario out: fit on five scenarios, test on the sixth, for the threshold alone, the threshold plus the default
profile's weights (0.05 grid; history keeps its weight because it never had a value), and a logistic regression on the
signals. The target is each alert's locked expected route; "uncertain" routes are not scored. A fitted setting replaces the
current one only if it routes more training runs right; among equal fits the nearest to the current wins. Results and the
recommendation: `results/CALIBRATION.md` (keep 0.80 and the baseline weights).

## Read the results with these caveats

- PsExec and PowerShell are caught only by fallback checks written while looking at these recordings, so part of Drishti's
  6/6 against Sigma-only's 4/6 is by construction.
- The background was cut as stretches with zero Sigma hits, so zero false positives on it is partly by construction.
- 10 alerts from 6 scenarios is a small sample: one alert moves a rate by 10 points.

## Files

`labelling.py` (labels and lock), `masking.py` (answers out, leak check), `harness.py` (database, recorded and
guarded Nemotron, one recording through the pipeline), `metrics.py` (pure scoring), `report.py` (tables, charts,
sheet), `calibrate.py` (Part B), `run_eval.py` (the commands). Tests: `backend/tests/test_evaluation.py`.
