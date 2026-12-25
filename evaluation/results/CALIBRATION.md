# Phase 8 Part B: calibration and learned weights

Offline, from the 30 saved runs of the 3 Nemotron passes (no new LLM calls). Re-scoring with the gate's own code and the current settings reproduces every saved score and route (30/30).

Scored: the 7 alerts with an expected route (auto or human), 21 runs. The 9 runs of the 3 alerts with an uncertain route are not scored; the tables show how often they would act alone.

What the data allows:
- History never had a value (0 of 30 runs), so its weight changes nothing here and cannot be learned.
- The disagreement guard and the fail-safe never fired (0 runs); they are unchanged.
- Profiles: {'default': 27, 'sigma_precise': 3}. Only T1003.001 uses `sigma_precise`, so only the default profile's weights are fitted.
- Only one Sigma level ("high") ever set the anomaly signal, so the level scores cannot be calibrated.
- The closest call: T1055/T1003 (expected auto) scored as low as 0.6815; T1053.005/T1053 (expected human) as high as 0.6842. Gap -0.0027.

## 1. Leave one scenario out

Fit on 5 scenarios, test on the one left out. Current: threshold 0.80, default weights anomaly 0.30 / mitre 0.30 / llm 0.30. A fit keeps the current setting unless it routes more training runs right.

| Left out | Runs | Current right | Threshold only: chosen (train) | right | Threshold + weights: chosen (train) | right | Learned right |
|---|---|---|---|---|---|---|---|
| T1003.001 | 3 | 2 | 0.685 (17/18) | 3 | 0.666, anomaly 0.35 / mitre 0.30 / llm 0.25 (18/18) | 3 | 3 |
| T1021.002 | 3 | 3 | 0.685 (17/18) | 3 | 0.666, anomaly 0.35 / mitre 0.30 / llm 0.25 (18/18) | 3 | 2 |
| T1033 | 3 | 3 | 0.685 (17/18) | 3 | 0.666, anomaly 0.35 / mitre 0.30 / llm 0.25 (18/18) | 3 | 3 |
| T1053.005 | 3 | 3 | 0.675 (18/18) | 1 | 0.675, anomaly 0.30 / mitre 0.30 / llm 0.30 (18/18) | 1 | 0 |
| T1055 | 6 | 0 | 0.702 (15/15) | 2 | 0.702, anomaly 0.30 / mitre 0.30 / llm 0.30 (15/15) | 2 | 0 |
| T1059 | 3 | 0 | 0.685 (17/18) | 3 | 0.666, anomaly 0.35 / mitre 0.30 / llm 0.25 (18/18) | 3 | 3 |

Right on the left-out scenario, all folds together: current 52% (11/21), threshold only 71% (15/21), threshold + weights 71% (15/21), learned 52% (11/21).
Errors on the left-out scenarios: acted alone where a person was expected (the costly kind): current 0, threshold only 2, threshold + weights 2, learned 4. Sent to a person where acting alone was expected: current 10, threshold only 4, threshold + weights 4, learned 6.
Chosen thresholds: 0.675 to 0.702 (threshold only), 0.666 to 0.702 (with weights).
Learned weights per fold (anomaly / mitre / llm, threshold): T1003.001 anomaly 0.33 / mitre 0.40 / llm 0.27, 0.657; T1021.002 anomaly 0.42 / mitre 0.26 / llm 0.32, 0.673; T1033 anomaly 0.39 / mitre 0.16 / llm 0.44, 0.728; T1053.005 anomaly 0.22 / mitre 0.08 / llm 0.70, 0.784; T1055 anomaly 0.61 / mitre 0.12 / llm 0.27, 0.757; T1059 anomaly 0.32 / mitre 0.29 / llm 0.39, 0.705.

## 2. Learned weights (proof of concept)

No analyst has approved or rejected anything yet, so the locked expected routes stand in for analyst decisions (auto = an analyst would let it act alone). Every run here was malicious, so Approve/Reject of the verdict would be all "approve" and teach nothing; the route is the only target with two classes. Logistic regression (standardised, L2, C=1) on 3 signals, 21 runs from 7 alerts: a sketch of the method, not weights to deploy.

Fitted on all runs: coefficients {'anomaly': 13.2344, 'mitre': 6.862, 'llm': 14.4615}, intercept -24.8875. As gate weights: anomaly 0.38 / mitre 0.20 / llm 0.42, threshold 0.720.

| Setting (fitted on all runs) | Routes right | Wrongly auto | Missed auto | Auto / human (scored) | Same route as current (all 30) | Uncertain alerts acting alone |
|---|---|---|---|---|---|---|
| current (0.80, baseline weights) | 52% (11/21) | 0 | 10 | 2 / 19 | 100% (30/30) | 0% (0/9) |
| threshold only (0.685) | 95% (20/21) | 0 | 1 | 11 / 10 | 50% (15/30) | 67% (6/9) |
| threshold + weights | 100% (21/21) | 0 | 0 | 12 / 9 | 47% (14/30) | 67% (6/9) |
| learned (logistic regression) | 90% (19/21) | 1 | 1 | 12 / 9 | 47% (14/30) | 67% (6/9) |

In-sample numbers flatter every fitted setting; the left-out results in section 1 are the honest ones.

## 3. Recommendation: keep the threshold at 0.80 and the baseline weights

- A lower threshold (about 0.68-0.70) routes more left-out runs as expected (71% (15/21) against 52% (11/21)), but it does so by acting alone more: 2 left-out runs acted alone where a person was expected (current: 0). The current setting's 10 errors are all the safe kind: a person is asked.
- It rests on a margin smaller than the noise. The expected-auto and expected-human scores overlap (gap -0.0027), and one alert's score moves by up to 0.023 between passes of the same recording.
- It would let alerts whose verdict the labels could not settle act alone (67% (6/9) of their runs; they would kill PowerShell processes).
- Fitted weights do not settle: anomaly 0.22-0.61, mitre 0.08-0.40, llm 0.27-0.70 across folds for the learned ones; the grid search picks anomaly 0.35 / mitre 0.30 / llm 0.25 in 4 folds, the baseline in 2 folds.
- 7 alerts from 6 scenarios, routes proposed by the team rather than decided by analysts, and no history signal.

So nothing changes now. The fail-safe and disagreement guard stay as they are. The learning code is in place (`evaluation/calibrate.py`); rerun it once real Approve/Reject decisions and a history signal exist, and change a weight only if it holds up when each scenario is left out.
