"""Phase 8 Part B: calibrate the gate and learn weights, offline, from the saved full runs only.

No LLM call, no database: every run saved the gate's four signal values, profile, disagreement and missing
evidence, so a different threshold or weight set is applied with the gate's own functions (``weights_used``,
``disagreement_of``, ``route``). With the settings as they were, this reproduces every saved score and route.

Target: the locked expected route of each alert (auto or human). Alerts whose route is "uncertain" are never scored;
the report shows how they would be routed. The fail-safe and the disagreement guard are kept as they are.

1. Leave-one-scenario-out calibration: fit on 5 scenarios, test on the sixth, for (A) the threshold alone and
   (B) the threshold plus the default profile's weights. A setting changes only if it routes more training runs
   correctly than the current one; among equal fits the one nearest the current setting wins.
2. Logistic regression on the signals, with the expected route as a stand-in for analyst decisions (proof of concept).
"""

import json
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from typing import Any

import yaml

import labelling
import metrics as m

SIGNALS3 = ("anomaly", "mitre", "llm")  # history was never available in these runs, so it cannot be fitted
STEP = 0.05  # weight grid
THRESHOLDS = [round(0.40 + i / 1000, 3) for i in range(601)]  # 0.400 .. 1.000


@dataclass(frozen=True)
class Run:
    alert: str
    scenario: str
    passno: int
    profile: str
    values: dict[str, float]  # available signals only
    malicious: bool | None
    saved_confidence: float
    saved_decision: str
    expected: str  # auto, human or uncertain


def load_runs(results: Path) -> list[Run]:
    expected = {a["id"]: a["route"] for a in yaml.safe_load(labelling.ALERTS.read_text(encoding="utf-8"))["alerts"]}
    runs = []
    for p in sorted((results / "runs" / "full").glob("pass*/*.json")):
        r = json.loads(p.read_text(encoding="utf-8"))
        for i in r["incidents"]:
            b = i["breakdown"]
            aid = m.alert_id(r["slice"], i["key"])
            runs.append(Run(aid, r["slice"][8:-4], r["pass"], b["profile"],
                            {n: s["value"] for n, s in b["signals"].items() if s["value"] is not None},
                            b["is_malicious"], b["confidence"], b["decision"], expected.get(aid, "unexpected")))
    return runs


# --- re-scoring with the gate's own code ------------------------------------------------------------------


def _gate() -> tuple[Any, Any, Any]:
    from app.agents import confidence_gate as gate
    from app.core.config import get_settings
    from app.schemas.gate import CORE_SIGNALS, GateWeights
    return gate, get_settings(), (CORE_SIGNALS, GateWeights)


def rescore(run: Run, threshold: float, default_weights: dict[str, float] | None = None) -> tuple[float, str]:
    """The gate's score and route for this run with another threshold and/or default-profile weights."""
    gate, settings, (core, GateWeights) = _gate()
    s = settings.model_copy(update={"CONFIDENCE_THRESHOLD": threshold})
    if default_weights is not None:
        s = s.model_copy(update={"GATE_WEIGHTS_DEFAULT": GateWeights(**default_weights)})
    used = gate.weights_used(gate.profile_weights(run.profile, s), set(run.values))
    confidence = round(min(1.0, sum(used[n] * v for n, v in run.values.items())), 4)
    missing = [n for n in core if n not in run.values]
    decision, _ = gate.route(confidence if any(used.values()) else None, run.malicious,
                             gate.disagreement_of(run.values, s.GATE_MAX_DISAGREEMENT), missing, s)
    return confidence, decision


def baseline() -> tuple[float, dict[str, float]]:
    _, s, _ = _gate()
    return s.CONFIDENCE_THRESHOLD, s.GATE_WEIGHTS_DEFAULT.model_dump()


def weight_grid(history: float) -> list[dict[str, float]]:
    """Default-profile weights on a 0.05 grid; history keeps its weight (it never had a value here, so it changes nothing)."""
    units = round((1 - history) / STEP)
    grid = []
    for a, mi in product(range(1, units), repeat=2):
        ll = units - a - mi
        if ll >= 1:
            grid.append({"anomaly": round(a * STEP, 2), "mitre": round(mi * STEP, 2), "llm": round(ll * STEP, 2), "history": history})
    return grid


# --- choosing a setting ------------------------------------------------------------------------------------


def pick_threshold(scores: list[tuple[float, bool, str]], current: float) -> tuple[float, int]:
    """Best threshold for (score, can_act_alone, expected) and how many runs it routes right.

    Keeps ``current`` when nothing does better. Otherwise the middle of the best range nearest to ``current``,
    so the new threshold sits as far as possible from the scores on either side.
    """
    def right(t: float) -> int:
        return sum((ok and sc >= t) == (exp == "auto") for sc, ok, exp in scores)

    fits = {t: right(t) for t in THRESHOLDS}
    best = max(fits.values())
    if fits.get(round(current, 3), -1) == best:
        return current, best
    ranges: list[list[float]] = []
    for t in THRESHOLDS:
        if fits[t] == best:
            if ranges and round(t - ranges[-1][-1], 3) <= 0.001:
                ranges[-1].append(t)
            else:
                ranges.append([t])
    near = min(ranges, key=lambda r: min(abs(x - current) for x in r))
    return round((near[0] + near[-1]) / 2, 3), best


def _scored(runs: list[Run], weights: dict[str, float] | None) -> list[tuple[float, bool, str]]:
    """Score with the threshold set to 0, so ``auto`` means: every guard passes and only the threshold is left."""
    out = []
    for r in runs:
        confidence, decision = rescore(r, 0.0, weights)
        out.append((confidence, decision == "auto", r.expected))
    return out


def fit_threshold(train: list[Run], current: float) -> dict[str, Any]:
    t, right = pick_threshold(_scored(train, None), current)
    return {"threshold": t, "train_right": right, "train_total": len(train)}


def fit_threshold_and_weights(train: list[Run], current: float, current_w: dict[str, float]) -> dict[str, Any]:
    best: tuple[int, float, float, dict[str, float]] | None = None  # (right, -distance, threshold, weights)
    for w in [current_w] + weight_grid(current_w["history"]):
        t, right = pick_threshold(_scored(train, w), current)
        dist = sum(abs(w[k] - current_w[k]) for k in SIGNALS3) + abs(t - current)
        if best is None or (right, -dist) > (best[0], best[1]):
            best = (right, -dist, t, w)
    assert best is not None
    return {"threshold": best[2], "weights": best[3], "train_right": best[0], "train_total": len(train)}


def routes(runs: list[Run], threshold: float, weights: dict[str, float] | None = None) -> list[str]:
    return [rescore(r, threshold, weights)[1] for r in runs]


def right_count(runs: list[Run], decided: list[str]) -> int:
    return sum(d == r.expected for r, d in zip(runs, decided, strict=True))


# --- logistic regression -------------------------------------------------------------------------------------


def learn(train: list[Run]) -> dict[str, Any]:
    """Logistic regression on the three signals that have values (standardised, L2, C=1), target auto = 1.

    Turned into gate terms: weights = raw coefficients / their sum, threshold = -intercept / their sum.
    That equals "probability >= 0.5" only if every coefficient is positive; a negative one is reported.
    """
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from sklearn.preprocessing import StandardScaler

    x = np.array([[r.values[n] for n in SIGNALS3] for r in train])
    y = np.array([r.expected == "auto" for r in train], dtype=int)
    scaler = StandardScaler().fit(x)
    model = LogisticRegression(C=1.0).fit(scaler.transform(x), y)
    coef = model.coef_[0] / scaler.scale_
    intercept = float(model.intercept_[0] - (model.coef_[0] * scaler.mean_ / scaler.scale_).sum())
    total = float(coef.sum())
    positive = bool((coef > 0).all())
    out: dict[str, Any] = {"coefficients": dict(zip(SIGNALS3, (round(float(c), 4) for c in coef), strict=True)),
                           "intercept": round(intercept, 4), "all_positive": positive}
    if positive:
        out["weights"] = {n: round(float(c) / total, 4) for n, c in zip(SIGNALS3, coef, strict=True)}
        out["threshold"] = round(-intercept / total, 4)
    out["_model"] = (model, scaler)
    return out


def learned_routes(runs: list[Run], fit: dict[str, Any]) -> list[str]:
    """The guards stay; the score test becomes the regression's probability >= 0.5."""
    import numpy as np

    model, scaler = fit["_model"]
    out = []
    for r in runs:
        _, can = rescore(r, 0.0)  # auto at threshold 0 = every guard passed
        p = float(model.predict_proba(scaler.transform(np.array([[r.values[n] for n in SIGNALS3]])))[0, 1])
        out.append("auto" if can == "auto" and p >= 0.5 else "human")
    return out


# --- the whole analysis ----------------------------------------------------------------------------------


def analyse(results: Path) -> dict[str, Any]:
    runs = load_runs(results)
    t0, w0 = baseline()
    repro = [rescore(r, t0) == (r.saved_confidence, r.saved_decision) for r in runs]
    if not all(repro):
        raise SystemExit(f"re-scoring does not reproduce {repro.count(False)} saved runs; stop")
    scorable = [r for r in runs if r.expected in ("auto", "human")]
    uncertain = [r for r in runs if r.expected == "uncertain"]
    scenarios = sorted({r.scenario for r in scorable})

    folds = []
    held = {"current": 0, "threshold": 0, "threshold_weights": 0, "learned": 0}
    wrong_auto = dict.fromkeys(held, 0)  # acted alone on an alert expected to go to a person
    missed_auto = dict.fromkeys(held, 0)  # sent to a person although expected to act alone
    learned_held: list[str] = []
    for sc in scenarios:
        train = [r for r in scorable if r.scenario != sc]
        test = [r for r in scorable if r.scenario == sc]
        a = fit_threshold(train, t0)
        b = fit_threshold_and_weights(train, t0, w0)
        lr = learn(train)
        decided = {"current": routes(test, t0), "threshold": routes(test, a["threshold"]),
                   "threshold_weights": routes(test, b["threshold"], b["weights"]), "learned": learned_routes(test, lr)}
        for k, d in decided.items():
            wrong_auto[k] += sum(x == "auto" and r.expected == "human" for r, x in zip(test, d, strict=True))
            missed_auto[k] += sum(x != "auto" and r.expected == "auto" for r, x in zip(test, d, strict=True))
        rc, ra, rb = (right_count(test, decided[k]) for k in ("current", "threshold", "threshold_weights"))
        lroutes = decided["learned"]
        rl = right_count(test, lroutes)
        learned_held += lroutes
        held["current"] += rc
        held["threshold"] += ra
        held["threshold_weights"] += rb
        held["learned"] += rl
        folds.append({"held_out": sc, "test_runs": len(test), "current_right": rc,
                      "threshold": a["threshold"], "threshold_train": f"{a['train_right']}/{a['train_total']}", "threshold_right": ra,
                      "tw_threshold": b["threshold"], "tw_weights": {k: b["weights"][k] for k in SIGNALS3},
                      "tw_train": f"{b['train_right']}/{b['train_total']}", "tw_right": rb,
                      "learned": {k: v for k, v in lr.items() if k != "_model"}, "learned_right": rl})

    # Fitted on all six scenarios (in-sample, for the record).
    a_all = fit_threshold(scorable, t0)
    b_all = fit_threshold_and_weights(scorable, t0, w0)
    lr_all = learn(scorable)

    def summary(name: str, decided: list[str], subset: list[Run]) -> dict[str, Any]:
        return {"name": name, "right": right_count(subset, decided), "total": len(subset),
                "auto": decided.count("auto"), "human": decided.count("human"), "dismiss": decided.count("dismiss")}

    current_all = routes(runs, t0)
    learned_all = learned_routes(runs, lr_all)
    tw_all = routes(runs, b_all["threshold"], b_all["weights"])
    t_all = routes(runs, a_all["threshold"])
    idx = [i for i, r in enumerate(runs) if r.expected in ("auto", "human")]
    unc = [i for i, r in enumerate(runs) if r.expected == "uncertain"]

    def on(decided: list[str], ids: list[int]) -> list[str]:
        return [decided[i] for i in ids]

    comparison = []
    for name, decided in (("current (0.80, baseline weights)", current_all), (f"threshold only ({a_all['threshold']})", t_all),
                          ("threshold + weights", tw_all), ("learned (logistic regression)", learned_all)):
        comparison.append(summary(name, on(decided, idx), scorable)
                          | {"agree_with_current": m.Rate(sum(x == y for x, y in zip(decided, current_all, strict=True)), len(runs)).as_dict(),
                             "uncertain_auto": m.Rate(on(decided, unc).count("auto"), len(unc)).as_dict(),
                             "wrong_auto": sum(d == "auto" and r.expected == "human" for r, d in zip(runs, decided, strict=True)),
                             "missed_auto": sum(d != "auto" and r.expected == "auto" for r, d in zip(runs, decided, strict=True))})

    per_alert = {}
    for aid in dict.fromkeys(r.alert for r in runs):
        rs = [r for r in runs if r.alert == aid]
        per_alert[aid] = {"expected": rs[0].expected, "profile": rs[0].profile, "scores": [r.saved_confidence for r in rs],
                          "routes": [r.saved_decision for r in rs]}

    return {
        "runs": len(runs), "scorable_runs": len(scorable), "scorable_alerts": len({r.alert for r in scorable}),
        "uncertain_runs": len(uncertain), "scenarios": scenarios, "reproduced": f"{sum(repro)}/{len(repro)}",
        "current": {"threshold": t0, "weights_default": w0},
        "facts": {"history_available": sum("history" in r.values for r in runs),
                  "guard_or_failsafe_fired": sum(rescore(r, 0.0)[1] != "auto" for r in runs),
                  "profiles": dict(sorted({r.profile: sum(x.profile == r.profile for x in runs) for r in runs}.items()))},
        "folds": folds,
        "held_out_right": {k: m.Rate(v, len(scorable)).as_dict() for k, v in held.items()},
        "held_out_wrong_auto": wrong_auto, "held_out_missed_auto": missed_auto,
        "fitted_on_all": {"threshold_only": a_all, "threshold_weights": b_all,
                          "learned": {k: v for k, v in lr_all.items() if k != "_model"}},
        "comparison": comparison, "per_alert": per_alert,
        "nearest_gap": _gap(scorable),
    }


def _gap(scorable: list[Run]) -> dict[str, Any]:
    """The lowest score of an alert expected to act alone, and the highest of one expected to go to a person."""
    auto = [(r.saved_confidence, r.alert) for r in scorable if r.expected == "auto"]
    human = [(r.saved_confidence, r.alert) for r in scorable if r.expected == "human"]
    lo, hi = min(auto), max(human)
    return {"lowest_auto": {"score": lo[0], "alert": lo[1]}, "highest_human": {"score": hi[0], "alert": hi[1]},
            "gap": round(lo[0] - hi[0], 4)}


# --- writing ---------------------------------------------------------------------------------------------------


def _w(w: dict[str, float]) -> str:
    return " / ".join(f"{k} {w[k]:.2f}" for k in SIGNALS3)


def write(out: dict[str, Any], results: Path) -> None:
    rate = lambda x: str(m.Rate(x["hits"], x["total"]))  # noqa: E731
    cur = out["current"]
    g = out["nearest_gap"]
    lr = out["fitted_on_all"]["learned"]
    L = ["# Phase 8 Part B: calibration and learned weights", "",
         f"Offline, from the {out['runs']} saved runs of the 3 Nemotron passes (no new LLM calls). Re-scoring with the gate's own code "
         f"and the current settings reproduces every saved score and route ({out['reproduced']}).", "",
         f"Scored: the {out['scorable_alerts']} alerts with an expected route (auto or human), {out['scorable_runs']} runs. "
         f"The {out['uncertain_runs']} runs of the 3 alerts with an uncertain route are not scored; the tables show how often they would act alone.", "",
         "What the data allows:",
         f"- History never had a value ({out['facts']['history_available']} of {out['runs']} runs), so its weight changes nothing here and cannot be learned.",
         f"- The disagreement guard and the fail-safe never fired ({out['facts']['guard_or_failsafe_fired']} runs); they are unchanged.",
         f"- Profiles: {out['facts']['profiles']}. Only T1003.001 uses `sigma_precise`, so only the default profile's weights are fitted.",
         "- Only one Sigma level (\"high\") ever set the anomaly signal, so the level scores cannot be calibrated.",
         f"- The closest call: {g['lowest_auto']['alert']} (expected auto) scored as low as {g['lowest_auto']['score']:.4f}; "
         f"{g['highest_human']['alert']} (expected human) as high as {g['highest_human']['score']:.4f}. Gap {g['gap']:.4f}.", "",
         "## 1. Leave one scenario out", "",
         f"Fit on 5 scenarios, test on the one left out. Current: threshold {cur['threshold']:.2f}, default weights {_w(cur['weights_default'])}. "
         "A fit keeps the current setting unless it routes more training runs right.", "",
         "| Left out | Runs | Current right | Threshold only: chosen (train) | right | Threshold + weights: chosen (train) | right | Learned right |",
         "|---|---|---|---|---|---|---|---|"]
    for f in out["folds"]:
        L.append(f"| {f['held_out']} | {f['test_runs']} | {f['current_right']} | {f['threshold']:.3f} ({f['threshold_train']}) | {f['threshold_right']} | "
                 f"{f['tw_threshold']:.3f}, {_w(f['tw_weights'])} ({f['tw_train']}) | {f['tw_right']} | {f['learned_right']} |")
    h = out["held_out_right"]
    ths = [f["threshold"] for f in out["folds"]]
    tws = [f["tw_threshold"] for f in out["folds"]]
    L += ["", f"Right on the left-out scenario, all folds together: current {rate(h['current'])}, threshold only {rate(h['threshold'])}, "
          f"threshold + weights {rate(h['threshold_weights'])}, learned {rate(h['learned'])}.",
          f"Errors on the left-out scenarios: acted alone where a person was expected (the costly kind): current {out['held_out_wrong_auto']['current']}, "
          f"threshold only {out['held_out_wrong_auto']['threshold']}, threshold + weights {out['held_out_wrong_auto']['threshold_weights']}, "
          f"learned {out['held_out_wrong_auto']['learned']}. Sent to a person where acting alone was expected: current {out['held_out_missed_auto']['current']}, "
          f"threshold only {out['held_out_missed_auto']['threshold']}, threshold + weights {out['held_out_missed_auto']['threshold_weights']}, "
          f"learned {out['held_out_missed_auto']['learned']}.",
          f"Chosen thresholds: {min(ths):.3f} to {max(ths):.3f} (threshold only), {min(tws):.3f} to {max(tws):.3f} (with weights).",
          "Learned weights per fold (anomaly / mitre / llm, threshold): " + "; ".join(
              f"{f['held_out']} " + (f"{_w(f['learned']['weights'])}, {f['learned']['threshold']:.3f}" if f["learned"].get("weights") else "a negative coefficient")
              for f in out["folds"]) + ".", "",
          "## 2. Learned weights (proof of concept)", "",
          "No analyst has approved or rejected anything yet, so the locked expected routes stand in for analyst decisions "
          "(auto = an analyst would let it act alone). Every run here was malicious, so Approve/Reject of the verdict would be "
          "all \"approve\" and teach nothing; the route is the only target with two classes. "
          f"Logistic regression (standardised, L2, C=1) on {len(SIGNALS3)} signals, {out['scorable_runs']} runs from {out['scorable_alerts']} alerts: "
          "a sketch of the method, not weights to deploy.", "",
          f"Fitted on all runs: coefficients {lr['coefficients']}, intercept {lr['intercept']}."
          + (f" As gate weights: {_w(lr['weights'])}, threshold {lr['threshold']:.3f}." if lr.get("weights") else
             " A coefficient is negative, so it has no gate-weight form (a signal cannot count against a threat)."), "",
          "| Setting (fitted on all runs) | Routes right | Wrongly auto | Missed auto | Auto / human (scored) | Same route as current (all 30) | Uncertain alerts acting alone |",
          "|---|---|---|---|---|---|---|"]
    for c in out["comparison"]:
        L.append(f"| {c['name']} | {m.Rate(c['right'], c['total'])} | {c['wrong_auto']} | {c['missed_auto']} | {c['auto']} / {c['human']} | "
                 f"{rate(c['agree_with_current'])} | {rate(c['uncertain_auto'])} |")
    L += ["", "In-sample numbers flatter every fitted setting; the left-out results in section 1 are the honest ones.", ""]
    lw = [f["learned"] for f in out["folds"] if f["learned"].get("weights")]
    spread = {k: (min(x["weights"][k] for x in lw), max(x["weights"][k] for x in lw)) for k in SIGNALS3} if lw else {}
    wa, ma = out["held_out_wrong_auto"], out["held_out_missed_auto"]
    unc = next(c for c in out["comparison"] if c["name"].startswith("threshold only"))["uncertain_auto"]
    wobble = max(max(v["scores"]) - min(v["scores"]) for v in out["per_alert"].values())
    grid_picks: dict[str, int] = {}
    for f in out["folds"]:
        key = "the baseline" if f["tw_weights"] == {k: cur["weights_default"][k] for k in SIGNALS3} else _w(f["tw_weights"])
        grid_picks[key] = grid_picks.get(key, 0) + 1
    L += ["## 3. Recommendation: keep the threshold at 0.80 and the baseline weights", "",
          f"- A lower threshold (about {min(ths):.2f}-{max(ths):.2f}) routes more left-out runs as expected ({rate(h['threshold'])} against {rate(h['current'])}), "
          f"but it does so by acting alone more: {wa['threshold']} left-out runs acted alone where a person was expected (current: {wa['current']}). "
          f"The current setting's {ma['current']} errors are all the safe kind: a person is asked.",
          f"- It rests on a margin smaller than the noise. The expected-auto and expected-human scores overlap (gap {g['gap']:+.4f}), "
          f"and one alert's score moves by up to {wobble:.3f} between passes of the same recording.",
          f"- It would let alerts whose verdict the labels could not settle act alone ({rate(unc)} of their runs; they would kill PowerShell processes).",
          "- Fitted weights do not settle: " + (", ".join(f"{k} {lo:.2f}-{hi:.2f}" for k, (lo, hi) in spread.items()) if spread else "n/a")
          + " across folds for the learned ones; the grid search picks " + ", ".join(f"{k} in {n} folds" for k, n in grid_picks.items()) + ".",
          f"- {out['scorable_alerts']} alerts from {len(out['scenarios'])} scenarios, routes proposed by the team rather than decided by analysts, and no history signal.",
          "",
          "So nothing changes now. The fail-safe and disagreement guard stay as they are. The learning code is in place "
          "(`evaluation/calibrate.py`); rerun it once real Approve/Reject decisions and a history signal exist, and change a weight "
          "only if it holds up when each scenario is left out.", ""]
    (results / "CALIBRATION.md").write_text("\n".join(L), encoding="utf-8")
    (results / "calibration.json").write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")


def main(results: Path) -> int:
    out = analyse(results)
    write(out, results)
    print(json.dumps({"reproduced": out["reproduced"], "held_out_right": {k: str(m.Rate(v["hits"], v["total"])) for k, v in out["held_out_right"].items()},
                      "wrong_auto": out["held_out_wrong_auto"], "missed_auto": out["held_out_missed_auto"],
                      "folds": [(f["held_out"], f["threshold"], f["tw_threshold"], f["tw_weights"]) for f in out["folds"]]}, default=str))
    return 0
