# 3. Evaluation and calibration (Phase 8)

All numbers below are from real runs, copied from `evaluation/results/RESULTS.md` and `CALIBRATION.md`. Raw counts are given next to every percentage. The method is described in `evaluation/README.md`.

## 3.0 Read this first: three caveats

1. **Part of Drishti's 6/6 scenarios against Sigma-only's 4/6 is by construction.** None of the 14 Sigma rules fires on PsExec (T1021.002) or PowerShell (T1059), the two scenarios only Drishti catches. Drishti catches them with fallback checks that were written while looking at these same recordings. On attacks recorded elsewhere, those checks may not fire.
2. **Zero false positives is partly by construction.** The background slices were cut as stretches with zero Sigma hits, kept 20 s away from any hit or attacker tool, so the rules could not fire on them. The fallback checks and the Isolation Forest raised nothing there either, but the Isolation Forest was trained on these same recordings.
3. **Small sample.** There are 10 alerts from 6 scenarios, so one alert moves a rate by 10 points. Read every rate as a rough indication.

## 3.1 Set-up

| Item | Value |
|---|---|
| Data | 13 replay slices: 6 attack recordings (Atomic Red Team on Windows, Sysmon) + 7 background recordings; 2,805 events |
| Labels | Every event labelled by process origin (who started each process), not by the rules, so the Watcher is not scored against itself: 166 attack, 2,536 background, 103 uncertain (left out of scoring, with two what-if variants) |
| Expected alerts | 10 alerts, each with an expected technique, verdict and route; uncertain expectations are never scored |
| Label lock | SHA-256 of the labels and recordings, taken after review and before any scoring (`labels.lock.json`) |
| Modes | **Sigma-only**: every raw Sigma match is an alert, explained by its title and tags. **Full Drishti**: the real application end to end (Watcher, queue, graph, retriever, Detective, Gate, simulated Bouncer) |
| LLM | `nvidia/nemotron-3.5-super-vl-120b-a12b` (NVIDIA API), 3 passes over the same 10 alerts, reply limit 8,192 tokens |
| Gate | threshold 0.80, dismiss 0.40, baseline weights, not tuned for the run |
| Answer masking | Atomic Red Team paths name the technique. The tool's names and the technique ids in them were replaced with `project` (also inside base64 PowerShell) before RAG and the Detective; every prompt was searched for answers before being sent |
| Database | a separate `drishti_eval` database, emptied before each recording |

Two pilots came first. The first showed that a 1,024-token reply limit left the reasoning model no room to answer, so it went to 4,096. The full run at 4,096 was stopped when one PsExec reply in pass 2 was cut off. The limit was then raised to 8,192 and the timeout to 180 s, and all passes were redone with the same settings. The 4,096 run is kept apart (`runs/limit_4096/`) and is not in these numbers (`docs/decisions.md`, 2026-12-19 and 2026-12-25).

## 3.2 Part A results

### Watcher (per event)

| Mode | Precision | Recall | F1 | False-positive rate | TP / FP / FN / TN |
|---|---|---|---|---|---|
| Sigma-only | 100% (13/13) | 8% (13/166) | 0.15 | 0% (0/2536) | 13 / 0 / 153 / 2536 |
| Drishti | 100% (31/31) | 19% (31/166) | 0.31 | 0% (0/2536) | 31 / 0 / 135 / 2536 |

- **Scenarios caught** (at least one attack event flagged): Sigma-only 4/6, Drishti 6/6. Sigma-only misses T1021.002 and T1059.
- **Alert volume:** 16 raw rule matches for Sigma-only; 10 correlated alerts for Drishti (from 35 rule and check hits).
- **Alerts on background:** 0 in both modes.
- **Consistency:** Drishti flagged the same events in every pass.
- **Why recall is low.** Per-event recall is low in both modes because an attack leaves many events (pipes, file writes, process access), and one hit per step is enough to raise the alert. The per-scenario line is the alert-level view.
- *Figure: `evaluation/results/watcher.png`.*

### RAG retrieval (10 alerts)

| Search alone (masked evidence, no hinted lookup, 706 techniques) | Top 1 | Top 3 | Top 10 |
|---|---|---|---|
| Expected technique (accepted ids) | 60% (6/10) | 70% (7/10) | 70% (7/10) |
| Strict (PsExec: T1021.002 only) | 50% (5/10) | 60% (6/10) | 60% (6/10) |

The full retriever (hinted lookup plus search), which is what the Detective is given, contained the expected technique for 100% (10/10) of alerts, with the same results in every pass.

### Detective (10 alerts, 3 passes)

- **Technique.** Right in the majority of passes for 90% (9/10) of alerts. It was also 90% (9/10) in each single pass, and strict and same-family give the same.
- **Verdict.** Right in the majority of passes for 100% (6/6); 6 of the 10 alerts have a settled verdict, all malicious. Every run gave a valid verdict: 100% (30/30).
- **Agreement with the Sigma hint.** The same technique as the hint in 60% (18/30) of runs and the same family in 90% (27/30). The model said it agreed in 83% (25/30).
- **Consistency over passes.** The same technique for 90% (9/10) of alerts, the same verdict for 100% (10/10) and the same route for 90% (9/10).
- **Context.** The Detective asked for more context 0 times in 30 runs.
- **Unusable replies:** 0.

**The one miss: PsExec (T1021.002).** The model answered credential dumping in every pass: T1003.004 (LSA Secrets) in passes 1 and 3, T1003.001 in pass 2. A look at the recording shows why. The "PsExec" scenario is Atomic Red Team test T1003.004 *run through* PsExec:

```
PsExec.exe -accepteula -s reg save HKLM\security\policy\secrets ...
```

That command saves the LSA secrets as SYSTEM, so the model's answer describes what the command does. The locked label stays T1021.002 (lateral movement), because labels never change after locking, and the alert is scored as a miss. Both facts are reported.

### Gate and routes

| Alert | Expected | Pass 1 | Pass 2 | Pass 3 | Score spread |
|---|---|---|---|---|---|
| T1003.001 LSASS | auto | auto 0.80 | human 0.79 | auto 0.80 | 0.79–0.80 |
| T1021.002 PsExec | human | human 0.66 | human 0.66 | human 0.67 | 0.66–0.67 |
| T1033 whoami | human | human 0.62 | human 0.61 | human 0.62 | 0.61–0.62 |
| T1033 slice / T1059 | uncertain | human 0.75 | human 0.73 | human 0.76 | 0.73–0.76 |
| T1053.005 schtasks | human | human 0.68 | human 0.67 | human 0.68 | 0.67–0.68 |
| T1053.005 slice / T1033 | uncertain | human 0.60 | human 0.58 | human 0.58 | 0.58–0.60 |
| T1053.005 slice / T1059 | uncertain | human 0.78 | human 0.77 | human 0.78 | 0.77–0.78 |
| T1055 injection | auto | human 0.69 | human 0.70 | human 0.69 | 0.69–0.70 |
| T1055 slice / T1003 | auto | human 0.68 | human 0.70 | human 0.69 | 0.68–0.70 |
| T1059 PowerShell | auto | human 0.74 | human 0.74 | human 0.72 | 0.72–0.74 |

- **Routes right** (7 alerts with an expected route): 57% (4/7), 43% (3/7) and 57% (4/7) per pass; majority 57% (4/7).
- **All 30 runs:** auto with a (simulated) action 7% (2/30), to a person 93% (28/30), dismissed 0% (0/30).
- **Errors are the safe kind.** Every routing error sends an alert to a person; none acts alone where a person was expected.
- **whoami.** Section 8 of the plan first proposed "dismiss" for T1033. It was changed to "human" before scoring, because whoami ran in a burst with `wmic useraccount`, `quser` and `qwinsta`. Against the original "dismiss", it is right in 0/3 passes.
- *Figure: `evaluation/results/gate_scores.png`.*

### Response time (seconds, median over passes)

- **To the alert.** From an alert's first event to the alert: 0.03–0.09 s.
- **To the decision.** 28–132 s. This includes the application's 10 s wait for an alert to go quiet and the LLM call: 34 s mean, 93 s max per call, much of it the model's reasoning, about 2,156 thinking tokens on average.
- **To the action.** For T1003.001, where Drishti acted alone, 28.09 s from the first event to the simulated host isolation (2 of 3 passes).
- **First attack event to first alert, per recording:**

| Recording | Sigma-only (s) | Drishti (s) |
|---|---|---|
| T1003.001 | 0.21 | 0.27 |
| T1021.002 | – | 0.09 |
| T1033 | 0.35 | 0.33 |
| T1053.005 | 0.24 | 0.15 |
| T1055 | 7.41 | 6.98 |
| T1059 | – | 0.07 |

  A dash means that no alert held an attack event.
- *Figure: `evaluation/results/response_times.png`.*

### LLM use

- **Calls.** 30 chat calls and 24 health checks; all 30 calls ended normally.
- **Prompt size:** 3,464 tokens on average.
- **Reply size:** 5,964 tokens at most, of the 8,192 limit. 7% (2/30) of the replies were longer than the old 4,096 limit.

## 3.3 A factual slip found in review (the `0x1410` slip)

In the second pilot (T1003.001), the Detective's explanation said that all seven LSASS access events had access mask `0x1fffff`. Record 5577 (rundll32.exe) actually had `0x1410`. The technique and the verdict were right; this one evidence claim was not.

It shows why the LLM's text is treated as an explanation to check, not as evidence. The dashboard shows the raw events next to the explanation, and the rubric for the explanation scores asks whether the cited evidence is correct.

## 3.4 Part B: calibration and learned weights

This part was done offline from the 30 saved runs, with no new LLM calls (`evaluation/calibrate.py`). Re-scoring with the Gate's own code reproduces every saved score and route (30/30).

**Method.** Leave one scenario out: fit on five scenarios, test on the sixth. Three things were fitted:

- the threshold alone;
- the threshold plus the default profile's weights (a 0.05 grid);
- a logistic regression on the signals.

The target is each alert's locked expected route, over 21 runs of the 7 alerts with an expected route.

| Setting | Right on the left-out scenario | Acted alone where a person was expected | Sent to a person where auto was expected |
|---|---|---|---|
| Current (0.80, baseline weights) | 52% (11/21) | 0 | 10 |
| Threshold fitted (0.675–0.702) | 71% (15/21) | 2 | 4 |
| Threshold + weights fitted | 71% (15/21) | 2 | 4 |
| Learned (logistic regression, proof of concept) | 52% (11/21) | 4 | 6 |

**What the data does not allow.**

- History never had a value (0/30 runs).
- The disagreement guard and the fail-safe never fired.
- Only T1003.001 used the `sigma_precise` profile.
- Only one Sigma level ("high") ever set the anomaly signal.

So history weight, level scores and the other profiles cannot be calibrated on this data.

**Learned weights (proof of concept).**

- **Stand-in target.** No analyst has approved or rejected anything yet, so the locked expected routes stand in for analyst decisions. Every verdict was malicious, so Approve/Reject would be one class.
- **Fit on all runs:** anomaly 0.38 / mitre 0.20 / llm 0.42, threshold 0.720.
- **Unstable across folds:** anomaly 0.22–0.61, mitre 0.08–0.40, llm 0.27–0.70.

**Decision: keep the 0.80 threshold and the baseline weights** (`docs/decisions.md`, 2026-12-25).

- A lower threshold gets more left-out runs "right" only by acting alone more often: 2 runs where a person was expected, against 0 now. All 10 of the current setting's errors are the safe kind (a person is asked).
- The gain rests on a margin smaller than the noise. The expected-auto and expected-human scores overlap (gap −0.0027), while one alert's score moves by up to 0.023 between passes of the same recording.
- A lower threshold would let the uncertain PowerShell alerts kill processes alone in 6 of their 9 runs.
- 7 alerts, routes proposed by the team rather than decided by analysts, and no history signal.

The fail-safe and the disagreement guard are unchanged. The learning code stays in place, to rerun once real analyst decisions and a history signal exist.

## 3.5 Explanation quality: PLACEHOLDER

> **PLACEHOLDER: TEAM SCORES PENDING. Do not report explanation quality until this section is filled in.**
>
> - **Material.** `evaluation/results/explanation_sheet.csv` has 20 rows (10 alerts × Drishti and Sigma-only, mixed and blind). Drishti's text is from pass 1. The rubric is in `explanation_rubric.md`; `explanation_key.csv` says which row is which, and is opened only after scoring.
> - **Scoring.** Each team member scores every row 1–5 on: right technique, evidence cited correctly, action justified.
> - **To fill in:**
>
> | | Drishti (mean ± range) | Sigma-only (mean ± range) |
> |---|---|---|
> | Right technique | _pending_ | _pending_ |
> | Evidence cited | _pending_ | _pending_ |
> | Action justified | _pending_ | _pending_ |
> | Overall | _pending_ | _pending_ |
>
> - **Scorers:** _pending_ (names, date). **Agreement between scorers:** _pending_.
> - **Note when reporting:** the scorers are the system's own authors, so the scores are not independent. The blinding is also only partial: a rule title with tags looks different from a written explanation. Rows with no explanation are scored `n/a`.

## 3.6 Summary

| Question | Answer (with caveats in 3.0) |
|---|---|
| Does Drishti catch more than plain Sigma rules? | 6/6 scenarios against 4/6, partly by construction (fallback checks) |
| False positives on normal activity? | 0 alerts on 2,536 background events in both modes, partly by construction |
| Does the Detective identify the technique? | 9/10 alerts; the miss (PsExec) describes what the recorded command really did |
| Is it consistent? | Same technique 9/10, same verdict 10/10, same route 9/10 across 3 passes |
| Does the Gate act safely? | Acted alone 2/30 runs (LSASS), never where a person was expected; every error asks a person |
| Should the threshold or weights change? | No: fitted settings gain only by acting alone more, on a margin below the noise |
