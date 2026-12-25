# Phase 8 results

Model: **nvidia/nemotron-3.5-super-vl-120b-a12b** (NVIDIA API). Passes: 3 over the same 10 alerts. Reply limit 8192 tokens.
Gate threshold 0.8 / dismiss 0.4, weights as in `.env` (not tuned for this run). Mitigation simulated. Labels locked before any scoring.

Every percentage shows its raw count. "Uncertain" labels and expectations are never scored right or wrong.

## Read this first

- **Part of Drishti's 6/6 against Sigma-only's 4/6 is by construction.** The two scenarios only Drishti catches, PsExec (T1021.002)
  and PowerShell (T1059), are caught by fallback checks written while looking at these same recordings, because none of the
  14 Sigma rules fires on them. On attacks recorded elsewhere those checks may not fire.
- **Zero false positives is partly by construction.** The background recordings were cut as stretches with zero Sigma hits,
  kept 20 s away from any hit or attacker tool (`scripts/slice_logs.py`), so the rules could not fire on them. The fallback
  checks and the Isolation Forest raised nothing there either, but the Isolation Forest was trained on these same recordings.
- **Small sample.** 10 alerts from 6 scenarios: one alert moves a rate by 10 points. Read every rate as a rough indication.

## Watcher (per event)

| Mode | Precision | Recall | F1 | False-positive rate | TP / FP / FN / TN |
|---|---|---|---|---|---|
| Sigma-only | 100% (13/13) | 8% (13/166) | 0.15 | 0% (0/2536) | 13 / 0 / 153 / 2536 |
| Sigma-only (what if uncertain = attack) | 100% (15/15) | 6% (15/269) | 0.11 | 0% (0/2536) | 15 / 0 / 254 / 2536 |
| Sigma-only (what if uncertain = background) | 87% (13/15) | 8% (13/166) | 0.14 | 0% (2/2639) | 13 / 2 / 153 / 2637 |
| Drishti | 100% (31/31) | 19% (31/166) | 0.31 | 0% (0/2536) | 31 / 0 / 135 / 2536 |
| Drishti (what if uncertain = attack) | 100% (35/35) | 13% (35/269) | 0.23 | 0% (0/2536) | 35 / 0 / 234 / 2536 |
| Drishti (what if uncertain = background) | 89% (31/35) | 19% (31/166) | 0.31 | 0% (4/2639) | 31 / 4 / 135 / 2635 |

Scenarios with at least one attack event flagged: Sigma-only 4/6, Drishti 6/6. Missed by Sigma-only: T1021.002, T1059.
Raw rule matches (Sigma-only alerts): 16; Drishti correlated alerts: 10 (from 35 rule and check hits). Alerts on the background recordings: Sigma-only 0, Drishti 0. Alerts made only of background-labelled events: Sigma-only 0, Drishti 0.
Drishti flagged the same events in every pass: yes.

Recall is low in both modes because an attack leaves many events (pipes, file writes, process access) and the Watcher only needs one hit per step to raise the alert; the per-scenario line above is the alert-level view.

## RAG (10 alerts)

Search alone: the alert's masked evidence, no hinted technique looked up, against all 706 techniques.

| | Top 1 | Top 3 | Top 10 |
|---|---|---|---|
| Expected technique (accepted ids) | 60% (6/10) | 70% (7/10) | 70% (7/10) |
| Strict (PsExec: T1021.002 only) | 50% (5/10) | 60% (6/10) | 60% (6/10) |
| Same family (e.g. T1055.x for T1055) | 60% (6/10) | 70% (7/10) | 70% (7/10) |

Full retriever (hinted lookup + search, what the Detective is given) contains the expected technique: 100% (10/10) (strict 100% (10/10)). Same results in every pass: yes.

## Detective (out of 10 alerts)

- Right technique, majority of passes: 90% (9/10); strict 90% (9/10); same family 90% (9/10).
- Right technique per pass: 90% (9/10), 90% (9/10), 90% (9/10) (strict: 90% (9/10), 90% (9/10), 90% (9/10)).
- The Sigma hint alone names the expected technique: 100% (10/10) (strict 70% (7/10)).
- Right verdict, majority of passes: 100% (6/6) (6 of 10 have a settled verdict; all of them malicious).
- Verdicts given: 100% (30/30); of all runs, called malicious 100% (30/30).
- Same technique as the Sigma hint: 60% (18/30) of runs (same family 90% (27/30); the model said it agreed 83% (25/30)).
- Consistent over the passes: same technique 90% (9/10), same verdict 100% (10/10), same route 90% (9/10).
- Context requests per run: 0: 30.

| Alert | Expected (also accepted) | Sigma hint | Pass 1 | Pass 2 | Pass 3 |
|---|---|---|---|---|---|
| T1003.001/T1003 | T1003.001 | T1003.001 | T1003.001 mal 0.95 | T1003.001 mal 0.92 | T1003.001 mal 0.95 |
| T1021.002/T1021 | T1021.002 (T1569.002) | T1021.002 | T1003.004 mal 0.85 | T1003.001 mal 0.85 | T1003.004 mal 0.86 |
| T1033/T1033 | T1033 | T1033 | T1033 mal 0.80 | T1033 mal 0.75 | T1033 mal 0.80 |
| T1033/T1059 | T1059.001 (T1059) | T1059 | T1059.001 mal 0.90 | T1059.001 mal 0.85 | T1059.001 mal 0.92 |
| T1053.005/T1053 | T1053.005 | T1053.005 | T1053.005 mal 0.93 | T1053.005 mal 0.92 | T1053.005 mal 0.95 |
| T1053.005/T1033 | T1033 | T1033 | T1033 mal 0.64 | T1033 mal 0.60 | T1033 mal 0.60 |
| T1053.005/T1059 | T1059.001 (T1059) | T1059 | T1059.001 mal 0.92 | T1059.001 mal 0.90 | T1059.001 mal 0.92 |
| T1055/T1055 | T1055 | T1055 | T1055 mal 0.90 | T1055 mal 0.95 | T1055 mal 0.92 |
| T1055/T1003 | T1003.001 | T1003.001 | T1003.001 mal 0.88 | T1003.001 mal 0.95 | T1003.001 mal 0.90 |
| T1059/T1059 | T1059.001 (T1059) | T1059 | T1059.001 mal 0.92 | T1059.001 mal 0.90 | T1059.001 mal 0.85 |

(mal = malicious, ben = benign, then the model's confidence.)

## Gate and routes

Routes right (alerts with an expected route): per pass 57% (4/7), 43% (3/7), 57% (4/7); majority 57% (4/7) (7 of 10 scorable). T1033 against section 8's original "dismiss": 0% (0/3) of passes.
All 30 runs: auto with an action 7% (2/30), to a person 93% (28/30), dismissed 0% (0/30).

| Alert | Expected | Pass 1 | Pass 2 | Pass 3 | Score spread (min-max) |
|---|---|---|---|---|---|
| T1003.001/T1003 | auto | auto 0.80 | human 0.79 | auto 0.80 | 0.79-0.80 |
| T1021.002/T1021 | human | human 0.66 | human 0.66 | human 0.67 | 0.66-0.67 |
| T1033/T1033 | human | human 0.62 | human 0.61 | human 0.62 | 0.61-0.62 |
| T1033/T1059 | uncertain | human 0.75 | human 0.73 | human 0.76 | 0.73-0.76 |
| T1053.005/T1053 | human | human 0.68 | human 0.67 | human 0.68 | 0.67-0.68 |
| T1053.005/T1033 | uncertain | human 0.60 | human 0.58 | human 0.58 | 0.58-0.60 |
| T1053.005/T1059 | uncertain | human 0.78 | human 0.77 | human 0.78 | 0.77-0.78 |
| T1055/T1055 | auto | human 0.69 | human 0.70 | human 0.69 | 0.69-0.70 |
| T1055/T1003 | auto | human 0.68 | human 0.70 | human 0.69 | 0.68-0.70 |
| T1059/T1059 | auto | human 0.74 | human 0.74 | human 0.72 | 0.72-0.74 |

## Response time (seconds, median over passes)

| Alert | First event -> alert | -> decision | -> action |
|---|---|---|---|
| T1003.001/T1003 | 0.06 | 30.24 | 28.09 (2 of 3 passes) |
| T1021.002/T1021 | 0.07 | 48.13 | – |
| T1033/T1033 | 0.08 | 78.43 | – |
| T1033/T1059 | 0.09 | 47.03 | – |
| T1053.005/T1053 | 0.03 | 105.62 | – |
| T1053.005/T1033 | 0.04 | 80.00 | – |
| T1053.005/T1059 | 0.07 | 131.52 | – |
| T1055/T1055 | 0.07 | 80.12 | – |
| T1055/T1003 | 0.07 | 28.15 | – |
| T1059/T1059 | 0.07 | 48.94 | – |

First attack event of each recording to its first alert: T1003.001 Sigma-only 0.21 / Drishti 0.27; T1021.002 Sigma-only – / Drishti 0.09; T1033 Sigma-only 0.35 / Drishti 0.33; T1053.005 Sigma-only 0.24 / Drishti 0.15; T1055 Sigma-only 7.41 / Drishti 6.98; T1059 Sigma-only – / Drishti 0.07. A missing value means no alert held an attack event.
The decision includes the app's 10 s wait for an alert to go quiet. Action: median over the passes that acted alone; "–" means a person decides every time.

## Explanation quality

Not scored yet: the team scores `explanation_sheet.csv` (20 rows, Drishti and Sigma-only mixed, blind) with `explanation_rubric.md`; `explanation_key.csv` says which is which. Drishti's text is from pass 1.

A factual slip caught by review (pilot 2, T1003.001): the explanation said all seven LSASS events had access `0x1fffff`; record 5577 (rundll32.exe) had `0x1410`. The technique and verdict were right; the evidence claim was not.

## LLM use

30 calls and 24 health checks. Ended: {'stop': 30}. Unusable replies retried: 0. Seconds per call: mean 34.01, max 93.32. Tokens per reply: thinking 2156.03 mean / 5739 max, answer 208.93 mean, total 5964 max of 8192. Prompt 3463.77 tokens mean. Replies longer than the old 4,096 limit: 7% (2/30).
Slices stopped and not counted: 0.
Unexpected alerts: none. Missing alerts: none.

An earlier run at a 4,096-token reply limit is kept apart in `runs/limit_4096/` and is not in these numbers (pass 1: 10 replies saved, 0 cut off, longest 3994 tokens; pass 2: 1 reply saved, 0 cut off, longest 1116 tokens; pass 2 stopped at T1021.002: 1 reply cut off at 4096 tokens). The limit was raised to 8,192 and every pass redone with the same settings.

## Calibration and learned weights (Part B)

Offline, from these runs (re-scoring reproduces 30/30). Leaving one scenario out at a time, on the 21 runs of the 7 alerts with an expected route:

| Setting | Right on the left-out scenario | Acted alone where a person was expected | Sent to a person where auto was expected |
|---|---|---|---|
| Current (0.80, baseline weights) | 52% (11/21) | 0 | 10 |
| Threshold fitted (0.675-0.702) | 71% (15/21) | 2 | 4 |
| Threshold + weights fitted | 71% (15/21) | 2 | 4 |
| Learned (logistic regression, proof of concept) | 52% (11/21) | 4 | 6 |

Recommendation: keep 0.80 and the baseline weights. A lower threshold gains only by acting alone more, on a margin (-0.0027) smaller than one alert's pass-to-pass wobble, and learned weights change from fold to fold. Details: `CALIBRATION.md`.

Charts: `watcher.png`, `gate_scores.png`, `response_times.png`. Per alert and pass: `per_alert.csv`. All numbers: `metrics.json`.

## Limitations

- **Small dataset.** 6 recorded attack scenarios (10 alerts) and 7 background recordings (1,620 events, about 8 minutes of two
  domain controllers and one workstation). Every number here is from that; a different network or attack would differ.
- **Almost no harmless alerts.** All 6 alerts with a settled verdict are malicious; the other 4 are uncertain. So the Detective's
  "accuracy" here only shows whether it recognises attacks, not whether it would wrongly accuse harmless activity.
- **The fallback checks were written from these same recordings.** Drishti's Watcher catches T1021.002, T1055 and T1059 only through
  them, so its recall on these scenarios is better than it would be on new data. Sigma-only shows the rules alone. Part of the
  6/6 against 4/6 is therefore by construction.
- **The background was chosen to have no rule hits.** `scripts/slice_logs.py` cut it as stretches with zero Sigma hits, 20 s away
  from any hit or attacker tool, so zero false positives on it is partly by construction.
- **The Isolation Forest was trained on these same background recordings.**
- **One labeller.** The labels come from the process tree, reviewed by one person before scoring; 103 events stayed uncertain.
- **The expected route of T1033 was changed** from section 8's "dismiss" to "human" before scoring (whoami runs in a burst with
  wmic useraccount, quser and qwinsta); both results are shown.
- **Response time is machine time only.** An incident that goes to a person has no action time: no analyst was asked.
- **The T1059 payloads are harmless** (each prints a random id); calling them malicious is right by origin, not by effect.
- **Answers were masked.** The test tool's names and the technique ids in its paths were replaced with "project" before RAG and
  the Detective; the Sigma hint and the MITRE search results still name techniques, as they do in normal use.
