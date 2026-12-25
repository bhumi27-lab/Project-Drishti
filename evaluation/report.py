"""Turn the saved runs into results: RESULTS.md, metrics.json, per_alert.csv, three charts and the scoring sheet.

Reads only ``results/runs/`` and the locked dataset; computes nothing that is not in a saved run.
Called by ``run_eval.py --report``.
"""

import csv
import json
import random
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

import labelling
import metrics as m

BLUE, ORANGE, INK, MUTED, GRID = "#257de0", "#f47230", "#191919", "#666666", "#d9d9d9"  # reference palette, slots 1 and 2


def load(results: Path) -> dict[str, Any]:
    labels = {(r["slice"], r["record_id"]): r["label"] for r in labelling.read_events()}
    expected = {a["id"]: a for a in yaml.safe_load(labelling.ALERTS.read_text(encoding="utf-8"))["alerts"]}
    read = lambda p: json.loads(p.read_text(encoding="utf-8"))  # noqa: E731
    sigma = {r["slice"]: r for r in map(read, sorted((results / "runs" / "sigma-only").glob("*.json")))}
    full: dict[int, dict[str, Any]] = {}
    for p in sorted((results / "runs" / "full").glob("pass*/*.json")):
        r = read(p)
        full.setdefault(r["pass"], {})[r["slice"]] = r
    attacks = [s for s in labelling.slices() if s.startswith("attacks/")]
    complete = sorted(n for n, runs in full.items() if all(a in runs for a in attacks))
    stopped = [read(p) for p in sorted((results / "runs" / "stopped").glob("*.json"))]
    return {"labels": labels, "expected": expected, "sigma": sigma, "full": full, "passes": complete, "attacks": attacks, "stopped": stopped}


def compute(d: dict[str, Any]) -> dict[str, Any]:
    labels, expected, sigma, full, passes = d["labels"], d["expected"], d["sigma"], d["full"], d["passes"]
    if not passes:
        raise SystemExit("no complete full pass saved yet")
    first = full[passes[0]]
    out: dict[str, Any] = {"passes": passes, "model": first[d["attacks"][0]]["model"], "settings": first[d["attacks"][0]]["settings"]}

    # Watcher, event level. Full mode: pass 1 (with the background slices); detection is checked to be the same in every pass.
    f_full = set().union(*(m.flagged_full(r) for r in first.values()))
    f_sigma = set().union(*(m.flagged_sigma(r) for r in sigma.values()))
    same = all({k for k in set().union(*(m.flagged_full(full[n][a]) for a in d["attacks"]))} ==
               {k for k in f_full if k[0] in d["attacks"]} for n in passes)
    out["watcher"] = {mode: {name: m.confusion(fl, labels, u).as_dict() for name, u in (("main", None), ("uncertain_as_attack", "attack"),
                                                                                          ("uncertain_as_background", "background"))}
                      for mode, fl in (("sigma-only", f_sigma), ("full", f_full))}
    out["watcher_same_every_pass"] = same
    out["scenarios_detected"] = {"sigma-only": m.scenarios_detected(f_sigma, labels), "full": m.scenarios_detected(f_full, labels)}
    out["alerts"] = {
        "sigma-only": {"raw_matches": sum(len(r["matches"]) for r in sigma.values()),
                       "on_background_events": sum(labels.get((r["slice"], x["record"])) == "background" for r in sigma.values() for x in r["matches"]),
                       "on_background_slices": sum(len(r["matches"]) for s, r in sigma.items() if s.startswith("background/"))},
        "full": {"alerts": sum(len(r["incidents"]) for r in first.values()),
                 "rule_and_check_hits": sum(i["hit_count"] for r in first.values() for i in r["incidents"]),
                 "all_events_background": sum(all(labels.get((r["slice"], x)) == "background" for x in i["records"]) for r in first.values() for i in r["incidents"]),
                 "on_background_slices": sum(len(r["incidents"]) for s, r in first.items() if s.startswith("background/"))},
    }

    # Per alert, per pass
    rows: list[dict[str, Any]] = []
    unexpected: list[str] = []
    for n in passes:
        for a in d["attacks"]:
            run = full[n][a]
            for inc in run["incidents"]:
                aid = m.alert_id(a, inc["key"])
                if aid not in expected:
                    unexpected.append(f"pass {n}: {aid}")
                row = m.per_alert(inc, expected.get(aid), labels, a, run["arrived"]) | {"pass": n}
                ids = m.semantic_alone(run, inc)
                if aid in expected:
                    row["rag_alone"] = {f"{how}@{k}": m.hit_at(ids, expected[aid], k, how) for how in ("strict", "accepted", "family") for k in (1, 3, 10)}
                    row["rag_alone_rank"] = next((i + 1 for i, x in enumerate(ids or []) if m.technique_score(x, expected[aid])["accepted"]), None)
                    row["rag_alone_top"] = (ids or [])[:3]
                rows.append(row)
    out["rows"], out["unexpected_alerts"] = rows, unexpected
    present = {(r["id"], r["pass"]) for r in rows}
    out["missing_alerts"] = [f"pass {n}: {aid}" for n in passes for aid in expected if (aid, n) not in present]
    by: dict[str, list[dict[str, Any]]] = {aid: [r for r in rows if r["id"] == aid] for aid in expected}

    def majority(aid: str, field: str, key: str | None = None) -> bool:
        vals = [(r[field][key] if key else r[field]) for r in by[aid]]
        return sum(v is True for v in vals) > len(passes) / 2

    det = {
        "technique_majority": {k: m.Rate(sum(majority(a, "technique_score", k) for a in expected), len(expected)).as_dict() for k in ("accepted", "strict", "family")},
        "technique_per_pass": {k: [m.Rate(sum(r["technique_score"][k] for r in rows if r["pass"] == n and r["expected"]), len(expected)).as_dict() for n in passes]
                               for k in ("accepted", "strict")},
        "hint_alone_correct": {k: m.Rate(sum(by[a][0]["hint_score"][k] for a in expected if by[a]), len(expected)).as_dict() for k in ("accepted", "strict")},
        "malicious_scorable": sum(e["malicious"] != "uncertain" for e in expected.values()),
        "malicious_majority": m.Rate(sum(majority(a, "malicious_ok") for a in expected if expected[a]["malicious"] != "uncertain"),
                                     sum(e["malicious"] != "uncertain" for e in expected.values())).as_dict(),
        "verdicts_given": m.Rate(sum(r["malicious"] is not None for r in rows if r["expected"]), len(expected) * len(passes)).as_dict(),
        "said_malicious": m.Rate(sum(r["malicious"] is True for r in rows if r["expected"]), len(expected) * len(passes)).as_dict(),
        "agrees_with_hint": m.Rate(sum(r["hint_match"] for r in rows if r["expected"]), len(expected) * len(passes)).as_dict(),
        "agrees_with_hint_family": m.Rate(sum(r["hint_family_match"] for r in rows if r["expected"]), len(expected) * len(passes)).as_dict(),
        "agrees_with_hint_said": m.Rate(sum(r["agrees_with_hint_said"] is True for r in rows if r["expected"]), len(expected) * len(passes)).as_dict(),
        "same_technique_every_pass": m.Rate(sum(len({r["technique"] for r in by[a]}) == 1 and len(by[a]) == len(passes) for a in expected), len(expected)).as_dict(),
        "same_verdict_every_pass": m.Rate(sum(len({r["malicious"] for r in by[a]}) == 1 and len(by[a]) == len(passes) for a in expected), len(expected)).as_dict(),
        "same_route_every_pass": m.Rate(sum(len({r["decision"] for r in by[a]}) == 1 and len(by[a]) == len(passes) for a in expected), len(expected)).as_dict(),
        "context_requests": dict(Counter(r["context_requests"] for r in rows if r["expected"])),
    }
    out["detective"] = det
    out["rag"] = {
        **{f"alone_{how}@{k}": m.Rate(sum(by[a][0]["rag_alone"][f"{how}@{k}"] is True for a in expected if by[a]), len(expected)).as_dict()
           for how in ("accepted", "strict", "family") for k in (1, 3, 10)},
        "full_retriever_contains": {k: m.Rate(sum(by[a][0]["rag_full"][k] for a in expected if by[a]), len(expected)).as_dict() for k in ("accepted", "strict")},
        "same_every_pass": all(len({tuple(r["mitre_ids"]) for r in by[a]}) == 1 for a in expected),
        "alone_unmatched": [a for a in expected if by[a] and by[a][0]["rag_alone_top"] == []],
    }
    scorable_routes = [a for a in expected if expected[a]["route"] != "uncertain"]
    runs = [r for r in rows if r["expected"]]
    out["routes"] = {
        "scorable": len(scorable_routes),
        "per_pass": [m.Rate(sum(r["route_ok"] is True for r in rows if r["pass"] == n and r["id"] in scorable_routes), len(scorable_routes)).as_dict() for n in passes],
        "majority": m.Rate(sum(majority(a, "route_ok") for a in scorable_routes), len(scorable_routes)).as_dict(),
        "counts": dict(Counter(r["decision"] for r in runs)), "runs": len(runs),
        "auto_with_action": m.Rate(sum(r["seconds_to_action"] is not None for r in runs), len(runs)).as_dict(),
        "human": m.Rate(sum(r["decision"] == "human" for r in runs), len(runs)).as_dict(),
        "dismiss": m.Rate(sum(r["decision"] == "dismiss" for r in runs), len(runs)).as_dict(),
        "plan_route_t1033": m.Rate(sum(r["plan_route_ok"] is True for r in by.get("T1033/T1033", [])), len(by.get("T1033/T1033", []))).as_dict(),
        "gate_spread": {a: m.spread([r["gate"] for r in by[a] if r["gate"] is not None]) for a in expected},
    }

    # Response time: from the first event of the alert (arrival) to alert / decision / action, over passes.
    out["timing"] = {a: {k: m.median([r[k] for r in by[a] if r[k] is not None]) for k in ("seconds_to_alert", "seconds_to_decision", "seconds_to_action")}
                     | {"decision_range": m.spread([r["seconds_to_decision"] for r in by[a] if r["seconds_to_decision"] is not None]),
                        "action_runs": sum(r["seconds_to_action"] is not None for r in by[a]), "runs": len(by[a])} for a in expected}
    sig_t = {}
    for a in d["attacks"]:
        r = sigma[a]
        first_attack = min((r["arrived"][rec] for (s, rec), lab in labels.items() if s == a and lab == "attack" and rec in r["arrived"]), default=None)
        firsts = [x["at"] for x in r["matches"] if labels.get((a, x["record"])) == "attack"]
        sig_t[a] = round((m.t(min(firsts)) - m.t(first_attack)).total_seconds(), 2) if firsts and first_attack else None
    out["timing_sigma_first_attack_to_first_alert"] = sig_t
    def first_alert(a: str, n: int) -> float | None:
        """Pass n: seconds from the slice's first attack event to the first alert that holds an attack event."""
        times = [r["seconds_first_attack_to_alert"] for r in rows if r["pass"] == n and r["id"].startswith(m.alert_id(a, ""))
                 and r["event_labels"].get("attack") and r["seconds_first_attack_to_alert"] is not None]
        return min(times) if times else None

    out["timing_full_first_attack_to_first_alert"] = {
        a: m.median([x for n in passes if (x := first_alert(a, n)) is not None]) for a in d["attacks"]}

    # LLM use
    calls = [c for n in passes for r in full[n].values() for c in r["calls"] if c["kind"] == "chat"]
    usage = [c.get("usage") or {} for c in calls]
    out["llm"] = {"calls": len(calls), "health_checks": sum(c["kind"] == "health" for n in passes for r in full[n].values() for c in r["calls"]),
                  "ended": dict(Counter(c.get("finish_reason") or c.get("error") or str(c.get("status")) for c in calls)),
                  "seconds": m.spread([c["seconds"] for c in calls]),
                  "completion_tokens": m.spread([u.get("completion_tokens", 0) for u in usage]),
                  "reasoning_tokens": m.spread([(u.get("completion_tokens_details") or {}).get("reasoning_tokens", 0) for u in usage]),
                  "answer_tokens": m.spread([u.get("completion_tokens", 0) - (u.get("completion_tokens_details") or {}).get("reasoning_tokens", 0) for u in usage]),
                  "prompt_tokens": m.spread([u.get("prompt_tokens", 0) for u in usage]),
                  "over_4096": m.Rate(sum(u.get("completion_tokens", 0) > 4096 for u in usage), len(usage)).as_dict(),
                  "invalid_replies": sum(max(0, (r["attempts"] or 1) - 1) for r in runs if r["attempts"]),
                  "stopped_slices": [s.get("stopped_because") for s in d["stopped"]]}
    return out


# --- writing --------------------------------------------------------------------------------------------


def _rate(x: dict[str, Any]) -> str:
    return str(m.Rate(x["hits"], x["total"]))


def _cell(v: Any) -> str:
    return "–" if v is None else (f"{v:.2f}" if isinstance(v, float) else str(v))


def per_alert_csv(out: dict[str, Any], path: Path) -> None:
    fields = ["id", "pass", "technique", "malicious", "confidence", "action", "decision", "gate", "profile", "context_requests", "attempts",
              "hint", "seconds_to_alert", "seconds_to_decision", "seconds_to_action", "route_reason"]
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fields, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for r in sorted(out["rows"], key=lambda r: (r["id"], r["pass"])):
            w.writerow({**r, "hint": " ".join(r["hint"])})


def charts(out: dict[str, Any], results: Path, model: str) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.size": 10, "text.color": INK, "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": INK,
                         "axes.edgecolor": GRID, "axes.spines.top": False, "axes.spines.right": False, "figure.facecolor": "white"})
    foot = f"Model: {model}. Drishti: pass {out['passes'][0]} (same events in every pass). Uncertain left out."

    # 1. Watcher: precision, recall, false-positive rate, both modes
    fig, ax = plt.subplots(figsize=(7.5, 3.6))
    names = [("Precision", "precision"), ("Recall", "recall"), ("False-positive rate", "fpr")]
    for j, (mode, colour, label) in enumerate((("sigma-only", ORANGE, "Sigma-only"), ("full", BLUE, "Drishti"))):
        for i, (_, key) in enumerate(names):
            r = out["watcher"][mode]["main"][key]
            y = i * 1.0 + (0.18 if j == 0 else -0.18)
            ax.barh(y, r["value"] or 0, height=0.32, color=colour, label=label if i == 0 else None)
            ax.text((r["value"] or 0) + 0.01, y, str(m.Rate(r["hits"], r["total"])), va="center", fontsize=9, color=INK)
    ax.set_yticks(range(len(names)), [n for n, _ in names])
    ax.invert_yaxis()
    ax.set_xlim(0, 1.3)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1], ["0%", "25%", "50%", "75%", "100%"])
    ax.grid(axis="x", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    handles, labels = ax.get_legend_handles_labels()
    ax.legend(handles[::-1], labels[::-1], frameon=False, loc="lower right")  # same order as the bars
    ax.set_title("Watcher, per event: which events were flagged", loc="left", fontsize=11)
    fig.text(0.01, 0.01, foot, fontsize=8, color=MUTED)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(results / "watcher.png", dpi=160)
    plt.close(fig)

    # 2. Gate score per alert, every pass
    alerts = list(out["routes"]["gate_spread"])
    fig, ax = plt.subplots(figsize=(8, 4.6))
    for y, aid in enumerate(alerts):
        rs = [r for r in out["rows"] if r["id"] == aid and r["gate"] is not None]
        ax.scatter([r["gate"] for r in rs], [y] * len(rs), s=42, color=BLUE, edgecolor="white", linewidth=1.5, zorder=3)
        routes = Counter(r["decision"] for r in out["rows"] if r["id"] == aid)
        ax.text(1.02, y, ", ".join(f"{k} {v}" for k, v in sorted(routes.items())), va="center", fontsize=9, color=INK)
    for x, name in ((0.40, "dismiss below 0.40"), (0.80, "auto from 0.80")):
        ax.axvline(x, color=MUTED, linewidth=1, linestyle=(0, (3, 3)), zorder=1)
        ax.text(x, 1.01, name, ha="center", va="bottom", fontsize=8, color=MUTED, transform=ax.get_xaxis_transform())
    ax.set_yticks(range(len(alerts)), alerts)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.25)
    ax.set_xticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.set_xlabel("Gate score (each dot is one pass)")
    ax.grid(axis="x", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    ax.set_title("Gate score per alert, and where it routed (right)", loc="left", fontsize=11, pad=18)
    fig.text(0.01, 0.01, f"Model: {model}. Threshold and weights as in .env, not tuned.", fontsize=8, color=MUTED)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(results / "gate_scores.png", dpi=160)
    plt.close(fig)

    # 3. Time from the alert's first event to the decision
    rows = [(a, v) for a, v in out["timing"].items() if v["seconds_to_decision"] is not None]
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    for y, (a, v) in enumerate(rows):
        rng = v["decision_range"]
        ax.barh(y, v["seconds_to_decision"], height=0.55, color=BLUE)
        ax.text(v["seconds_to_decision"] + 0.8, y, f"{v['seconds_to_decision']:.0f} s (range {rng['min']:.0f}-{rng['max']:.0f})", va="center", fontsize=9)
    ax.set_yticks(range(len(rows)), [a for a, _ in rows])
    ax.invert_yaxis()
    ax.set_xlim(0, max(v["decision_range"]["max"] for _, v in rows) * 1.45)
    ax.set_xlabel("Seconds, median over passes")
    ax.grid(axis="x", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    ax.set_title("From the alert's first event to the gate's decision", loc="left", fontsize=11)
    fig.text(0.01, 0.01, f"Model: {model}. Includes the app's 10 s quiet wait; alerts come within 1 s.", fontsize=8, color=MUTED)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(results / "response_times.png", dpi=160)
    plt.close(fig)


RUBRIC = """# Explanation scoring rubric (Phase 8)

Score every row of `explanation_sheet.csv` on three criteria, 1 to 5. Score what is written, not what you know
about the attack. The sheet does not say which explanation came from Drishti and which from Sigma-only;
`explanation_key.csv` does, and is opened only after scoring. Each person scores alone; write your name in `rater`.
The blinding is partial: the two kinds of text look different (a rule title and tags, or a written explanation that may
mention "the Sigma hint"), so score each row on its own merits.

| Score | Right technique | Evidence cited | Action justified |
|---|---|---|---|
| 5 | Names the technique the events show, at the right level (sub-technique where there is one) | Points to specific events and fields (process, target, access, command line), and every claim is true | Suggests an action and says why it fits this evidence |
| 3 | Right family, or right but vague | Mentions the evidence in general terms, or one claim is wrong | An action without a reason, or a reason that only partly fits |
| 1 | Wrong technique, or none | No evidence, or the evidence is wrong | No action, or one that does not fit |

Use 2 and 4 for in between. If a row has no explanation ("no alert"), write `n/a`.
Check claims against the events listed in the row. Example of a slip review catches: one explanation said all
seven LSASS events had access `0x1fffff`; record 5577 had `0x1410`. That is an evidence error (score 3 or lower
on "Evidence cited"), even though the technique is right.
"""


def explanation_sheet(out: dict[str, Any], d: dict[str, Any], results: Path) -> None:
    """One row per alert and per mode, in a fixed shuffled order; the key is kept apart."""
    events = {(r["slice"], r["record_id"]): r for r in labelling.read_events()}
    first = d["passes"][0]
    items = []
    for aid, exp in d["expected"].items():
        slice_ = f"attacks/{aid.split('/')[0]}.xml"
        row = next(r for r in out["rows"] if r["id"] == aid and r["pass"] == first)
        records = next(i["records"] for i in d["full"][first][slice_]["incidents"] if m.alert_id(slice_, i["key"]) == aid)
        seen, lines = set(), []
        for rec in records:
            e = events[(slice_, rec)]
            line = f"[{rec}] Sysmon {e['sysmon_event']}: {e['process']}" + (f" -> {e['target']}" if e["target"] else "") + (f" | {e['command_line'][:120]}" if e["command_line"] else "")
            if line.split("] ", 1)[1] not in seen:
                seen.add(line.split("] ", 1)[1])
                lines.append(line)
        evidence = "\n".join(lines[:8]) + (f"\n(+{len(lines) - 8} more)" if len(lines) > 8 else "")
        drishti = (f"{row['technique']} | {'malicious' if row['malicious'] else 'benign'} ({_cell(row['confidence'])}) | action: {row['action']}\n{row['reasoning']}"
                   if row["technique"] or row["reasoning"] else "(no verdict)")
        hits = [x for x in d["sigma"][slice_]["matches"] if x["record"] in set(records)]
        rules = {x["rule_file"]: x for x in hits}
        sigma = ("\n".join(f"{x['title']} ({x['level']}). Tags: {', '.join(x['techniques'] + x['tactics'])}" for x in rules.values())
                 if rules else "(no alert was raised for these events)")
        items += [(aid, "drishti", evidence, drishti), (aid, "sigma-only", evidence, sigma)]
    random.Random(8).shuffle(items)
    with (results / "explanation_sheet.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["item", "events", "explanation", "right_technique_1_5", "evidence_cited_1_5", "action_justified_1_5", "rater", "notes"])
        for n, (_, _, ev, text) in enumerate(items, 1):
            w.writerow([f"E{n:02d}", ev, text, "", "", "", "", ""])
    with (results / "explanation_key.csv").open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["item", "alert", "source", "pass"])
        for n, (aid, src, _, _) in enumerate(items, 1):
            w.writerow([f"E{n:02d}", aid, src, first if src == "drishti" else ""])
    (results / "explanation_rubric.md").write_text(RUBRIC, encoding="utf-8")


def earlier_4096(results: Path) -> str:
    """One line about the first run at a 4,096-token limit, kept apart and not counted (runs/limit_4096)."""
    base = results / "runs" / "limit_4096"
    if not base.exists():
        return ""
    read = lambda p: json.loads(p.read_text(encoding="utf-8"))  # noqa: E731
    by_pass: dict[int, list[dict[str, Any]]] = {}
    for f in sorted(base.glob("full/pass*/*.json")):
        r = read(f)
        by_pass.setdefault(r["pass"], []).extend(c for c in r["calls"] if c["kind"] == "chat")
    stopped = [read(f) for f in sorted(base.glob("stopped/*.json"))]
    parts = []
    for n, calls in sorted(by_pass.items()):
        cut = sum(c.get("finish_reason") == "length" for c in calls)
        top = max(((c.get("usage") or {}).get("completion_tokens") or 0 for c in calls), default=0)
        parts.append(f"pass {n}: {len(calls)} {'reply' if len(calls) == 1 else 'replies'} saved, {cut} cut off, longest {top} tokens")
    for r in stopped:
        cut = [c for c in r["calls"] if c.get("finish_reason") == "length"]
        parts.append(f"pass {r['pass']} stopped at {r['slice'][8:-4]}: {len(cut)} reply cut off at {(cut[0].get('usage') or {}).get('completion_tokens') if cut else '?'} tokens")
    return ("An earlier run at a 4,096-token reply limit is kept apart in `runs/limit_4096/` and is not in these numbers ("
            + "; ".join(parts) + "). The limit was raised to 8,192 and every pass redone with the same settings.")


def main(results: Path) -> int:
    d = load(results)
    out = compute(d)
    rows = out.pop("rows")
    (results / "metrics.json").write_text(json.dumps(out | {"locked_labels": labelling.check_lock()["locked_at"]}, indent=1, default=str), encoding="utf-8")
    out["rows"] = rows
    per_alert_csv(out, results / "per_alert.csv")
    charts(out, results, out["model"])
    explanation_sheet(out, d, results)
    write_markdown(out, results)
    print(json.dumps({k: out[k] for k in ("passes", "watcher_same_every_pass", "unexpected_alerts", "missing_alerts")}, default=str))
    return 0


CAVEATS = """## Read this first

- **Part of Drishti's 6/6 against Sigma-only's 4/6 is by construction.** The two scenarios only Drishti catches, PsExec (T1021.002)
  and PowerShell (T1059), are caught by fallback checks written while looking at these same recordings, because none of the
  14 Sigma rules fires on them. On attacks recorded elsewhere those checks may not fire.
- **Zero false positives is partly by construction.** The background recordings were cut as stretches with zero Sigma hits,
  kept 20 s away from any hit or attacker tool (`scripts/slice_logs.py`), so the rules could not fire on them. The fallback
  checks and the Isolation Forest raised nothing there either, but the Isolation Forest was trained on these same recordings.
- **Small sample.** 10 alerts from 6 scenarios: one alert moves a rate by 10 points. Read every rate as a rough indication.
"""


def calibration_section(results: Path) -> list[str]:
    """Part B in a few lines, from calibration.json (``run_eval.py --calibrate``)."""
    path = results / "calibration.json"
    if not path.exists():
        return []
    c = json.loads(path.read_text(encoding="utf-8"))
    h, wa, ma = c["held_out_right"], c["held_out_wrong_auto"], c["held_out_missed_auto"]
    ths = [f["threshold"] for f in c["folds"]]
    return ["## Calibration and learned weights (Part B)", "",
            f"Offline, from these runs (re-scoring reproduces {c['reproduced']}). Leaving one scenario out at a time, on the "
            f"{c['scorable_runs']} runs of the {c['scorable_alerts']} alerts with an expected route:", "",
            "| Setting | Right on the left-out scenario | Acted alone where a person was expected | Sent to a person where auto was expected |",
            "|---|---|---|---|",
            *[f"| {name} | {_rate(h[k])} | {wa[k]} | {ma[k]} |" for k, name in
              (("current", "Current (0.80, baseline weights)"), ("threshold", f"Threshold fitted ({min(ths):.3f}-{max(ths):.3f})"),
               ("threshold_weights", "Threshold + weights fitted"), ("learned", "Learned (logistic regression, proof of concept)"))],
            "", f"Recommendation: keep 0.80 and the baseline weights. A lower threshold gains only by acting alone more, on a margin "
            f"({c['nearest_gap']['gap']:+.4f}) smaller than one alert's pass-to-pass wobble, and learned weights change from fold to fold. "
            "Details: `CALIBRATION.md`.", ""]


LIMITATIONS = """## Limitations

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
"""


def write_markdown(out: dict[str, Any], results: Path) -> None:
    w, e = out["watcher"], out["routes"]
    det, rag, llm = out["detective"], out["rag"], out["llm"]
    L: list[str] = [
        "# Phase 8 results", "",
        f"Model: **{out['model']}** (NVIDIA API). Passes: {len(out['passes'])} over the same 10 alerts. Reply limit {out['settings']['max_reply_tokens']} tokens.",
        f"Gate threshold {out['settings']['threshold']} / dismiss {out['settings']['dismiss']}, weights as in `.env` (not tuned for this run). "
        f"Mitigation {out['settings']['mitigation']}. Labels locked before any scoring.", "",
        "Every percentage shows its raw count. \"Uncertain\" labels and expectations are never scored right or wrong.", "",
        CAVEATS,
        "## Watcher (per event)", "",
        "| Mode | Precision | Recall | F1 | False-positive rate | TP / FP / FN / TN |", "|---|---|---|---|---|---|",
    ]
    for mode, label in (("sigma-only", "Sigma-only"), ("full", "Drishti")):
        for case, name in (("main", ""), ("uncertain_as_attack", " (what if uncertain = attack)"), ("uncertain_as_background", " (what if uncertain = background)")):
            c = w[mode][case]
            L.append(f"| {label}{name} | {_rate(c['precision'])} | {_rate(c['recall'])} | {_cell(c['f1'])} | {_rate(c['fpr'])} | {c['tp']} / {c['fp']} / {c['fn']} / {c['tn']} |")
    det_s, det_f = out["scenarios_detected"]["sigma-only"], out["scenarios_detected"]["full"]
    a = out["alerts"]
    L += ["", f"Scenarios with at least one attack event flagged: Sigma-only {sum(det_s.values())}/6, Drishti {sum(det_f.values())}/6. "
          f"Missed by Sigma-only: {', '.join(k[8:-4] for k, v in det_s.items() if not v) or 'none'}.",
          f"Raw rule matches (Sigma-only alerts): {a['sigma-only']['raw_matches']}; Drishti correlated alerts: {a['full']['alerts']} "
          f"(from {a['full']['rule_and_check_hits']} rule and check hits). Alerts on the background recordings: Sigma-only {a['sigma-only']['on_background_slices']}, "
          f"Drishti {a['full']['on_background_slices']}. Alerts made only of background-labelled events: Sigma-only {a['sigma-only']['on_background_events']}, Drishti {a['full']['all_events_background']}.",
          f"Drishti flagged the same events in every pass: {'yes' if out['watcher_same_every_pass'] else 'no'}.", "",
          "Recall is low in both modes because an attack leaves many events (pipes, file writes, process access) and the Watcher "
          "only needs one hit per step to raise the alert; the per-scenario line above is the alert-level view.", "",
          "## RAG (10 alerts)", "",
          "Search alone: the alert's masked evidence, no hinted technique looked up, against all 706 techniques.", "",
          "| | Top 1 | Top 3 | Top 10 |", "|---|---|---|---|"]
    for how, name in (("accepted", "Expected technique (accepted ids)"), ("strict", "Strict (PsExec: T1021.002 only)"), ("family", "Same family (e.g. T1055.x for T1055)")):
        L.append(f"| {name} | {_rate(rag[f'alone_{how}@1'])} | {_rate(rag[f'alone_{how}@3'])} | {_rate(rag[f'alone_{how}@10'])} |")
    L += ["", f"Full retriever (hinted lookup + search, what the Detective is given) contains the expected technique: "
          f"{_rate(rag['full_retriever_contains']['accepted'])} (strict {_rate(rag['full_retriever_contains']['strict'])}). "
          f"Same results in every pass: {'yes' if rag['same_every_pass'] else 'no'}.", "",
          "## Detective (out of 10 alerts)", "",
          f"- Right technique, majority of passes: {_rate(det['technique_majority']['accepted'])}; strict {_rate(det['technique_majority']['strict'])}; "
          f"same family {_rate(det['technique_majority']['family'])}.",
          f"- Right technique per pass: {', '.join(_rate(x) for x in det['technique_per_pass']['accepted'])} (strict: {', '.join(_rate(x) for x in det['technique_per_pass']['strict'])}).",
          f"- The Sigma hint alone names the expected technique: {_rate(det['hint_alone_correct']['accepted'])} (strict {_rate(det['hint_alone_correct']['strict'])}).",
          f"- Right verdict, majority of passes: {_rate(det['malicious_majority'])} ({det['malicious_scorable']} of 10 have a settled verdict; all of them malicious).",
          f"- Verdicts given: {_rate(det['verdicts_given'])}; of all runs, called malicious {_rate(det['said_malicious'])}.",
          f"- Same technique as the Sigma hint: {_rate(det['agrees_with_hint'])} of runs (same family {_rate(det['agrees_with_hint_family'])}; "
          f"the model said it agreed {_rate(det['agrees_with_hint_said'])}).",
          f"- Consistent over the passes: same technique {_rate(det['same_technique_every_pass'])}, same verdict {_rate(det['same_verdict_every_pass'])}, "
          f"same route {_rate(det['same_route_every_pass'])}.",
          f"- Context requests per run: {', '.join(f'{k}: {v}' for k, v in sorted(det['context_requests'].items(), key=lambda kv: str(kv[0])))}.", "",
          "| Alert | Expected (also accepted) | Sigma hint | " + " | ".join(f"Pass {n}" for n in out["passes"]) + " |",
          "|---|---|---|" + "---|" * len(out["passes"]),
          *[f"| {x['id']} | {x['technique']}" + (f" ({', '.join(x['accept'])})" if x.get("accept") else "") + " | "
            + " ".join(next((r["hint"] for r in out["rows"] if r["id"] == x["id"]), [])) + " | "
            + " | ".join(next((f"{r['technique'] or '–'} {'mal' if r['malicious'] else 'ben' if r['malicious'] is False else '?'} {_cell(r['confidence'])}"
                               for r in out["rows"] if r["id"] == x["id"] and r["pass"] == n), "missing") for n in out["passes"]) + " |"
            for x in yaml.safe_load(labelling.ALERTS.read_text(encoding="utf-8"))["alerts"]],
          "", "(mal = malicious, ben = benign, then the model's confidence.)", "",
          "## Gate and routes", "",
          f"Routes right (alerts with an expected route): per pass {', '.join(_rate(x) for x in e['per_pass'])}; majority {_rate(e['majority'])} "
          f"({e['scorable']} of 10 scorable). T1033 against section 8's original \"dismiss\": {_rate(e['plan_route_t1033'])} of passes.",
          f"All {e['runs']} runs: auto with an action {_rate(e['auto_with_action'])}, to a person {_rate(e['human'])}, dismissed {_rate(e['dismiss'])}.", "",
          "| Alert | Expected | " + " | ".join(f"Pass {n}" for n in out["passes"]) + " | Score spread (min-max) |",
          "|---|---|" + "---|" * len(out["passes"]) + "---|"]
    expected = yaml.safe_load(labelling.ALERTS.read_text(encoding="utf-8"))["alerts"]
    for x in expected:
        cells = []
        for n in out["passes"]:
            r = next((r for r in out["rows"] if r["id"] == x["id"] and r["pass"] == n), None)
            cells.append("missing" if r is None else f"{r['decision']} {_cell(r['gate'])}")
        s = e["gate_spread"][x["id"]]
        L.append(f"| {x['id']} | {x['route']} | " + " | ".join(cells) + f" | {_cell(s.get('min'))}-{_cell(s.get('max'))} |")
    L += ["", "## Response time (seconds, median over passes)", "",
          "| Alert | First event -> alert | -> decision | -> action |", "|---|---|---|---|"]
    for aid, v in out["timing"].items():
        act = f"{_cell(v['seconds_to_action'])} ({v['action_runs']} of {v['runs']} passes)" if v["action_runs"] else "–"
        L.append(f"| {aid} | {_cell(v['seconds_to_alert'])} | {_cell(v['seconds_to_decision'])} | {act} |")
    L += ["", "First attack event of each recording to its first alert: " + "; ".join(
        f"{k[8:-4]} Sigma-only {_cell(out['timing_sigma_first_attack_to_first_alert'][k])} / Drishti {_cell(out['timing_full_first_attack_to_first_alert'][k])}"
        for k in out["timing_sigma_first_attack_to_first_alert"]) + ". A missing value means no alert held an attack event.",
          "The decision includes the app's 10 s wait for an alert to go quiet. Action: median over the passes that acted alone; \"–\" means a person decides every time.", "",
          "## Explanation quality", "",
          "Not scored yet: the team scores `explanation_sheet.csv` (20 rows, Drishti and Sigma-only mixed, blind) with "
          "`explanation_rubric.md`; `explanation_key.csv` says which is which. Drishti's text is from pass 1.", "",
          "A factual slip caught by review (pilot 2, T1003.001): the explanation said all seven LSASS events had access `0x1fffff`; "
          "record 5577 (rundll32.exe) had `0x1410`. The technique and verdict were right; the evidence claim was not.", "",
          "## LLM use", "",
          f"{llm['calls']} calls and {llm['health_checks']} health checks. Ended: {llm['ended']}. Unusable replies retried: {llm['invalid_replies']}. "
          f"Seconds per call: mean {_cell(llm['seconds'].get('mean'))}, max {_cell(llm['seconds'].get('max'))}. "
          f"Tokens per reply: thinking {_cell(llm['reasoning_tokens'].get('mean'))} mean / {llm['reasoning_tokens'].get('max')} max, "
          f"answer {_cell(llm['answer_tokens'].get('mean'))} mean, total {llm['completion_tokens'].get('max')} max of {out['settings']['max_reply_tokens']}. "
          f"Prompt {_cell(llm['prompt_tokens'].get('mean'))} tokens mean. Replies longer than the old 4,096 limit: {_rate(llm['over_4096'])}.",
          f"Slices stopped and not counted: {len(llm['stopped_slices'])}" + (f" ({'; '.join(llm['stopped_slices'])})" if llm["stopped_slices"] else "") + ".",
          f"Unexpected alerts: {out['unexpected_alerts'] or 'none'}. Missing alerts: {out['missing_alerts'] or 'none'}.", "",
          earlier_4096(results), "",
          *calibration_section(results),
          "Charts: `watcher.png`, `gate_scores.png`, `response_times.png`. Per alert and pass: `per_alert.csv`. All numbers: `metrics.json`.", "",
          LIMITATIONS]
    (results / "RESULTS.md").write_text("\n".join(L), encoding="utf-8")
