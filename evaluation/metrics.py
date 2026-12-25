"""Phase 8 metrics from saved runs. Pure: no database, no network, no clock.

Every rate is returned with its raw counts (``Rate``), so a table can always show both.
Labels and expected answers come from the locked dataset (``labelling.py``); a value of
"uncertain" is never scored right or wrong, it is counted separately.
"""

import statistics
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

Key = tuple[str, str]  # (slice file, Sysmon record id)


@dataclass(frozen=True)
class Rate:
    hits: int
    total: int

    @property
    def value(self) -> float | None:
        return self.hits / self.total if self.total else None

    def __str__(self) -> str:
        return f"{self.value:.0%} ({self.hits}/{self.total})" if self.total else f"n/a (0/0)"

    def as_dict(self) -> dict[str, Any]:
        return {"hits": self.hits, "total": self.total, "value": None if self.value is None else round(self.value, 4)}


def parent(technique: str | None) -> str | None:
    return technique.split(".")[0] if technique else None


def t(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp)


# --- Watcher ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Confusion:
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def precision(self) -> Rate:
        return Rate(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> Rate:
        return Rate(self.tp, self.tp + self.fn)

    @property
    def fpr(self) -> Rate:
        return Rate(self.fp, self.fp + self.tn)

    @property
    def f1(self) -> float | None:
        p, r = self.precision.value, self.recall.value
        return None if p is None or r is None or p + r == 0 else 2 * p * r / (p + r)

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "precision": self.precision.as_dict(), "recall": self.recall.as_dict(), "fpr": self.fpr.as_dict(),
                "f1": None if self.f1 is None else round(self.f1, 4)}


def confusion(flagged: set[Key], labels: dict[Key, str], uncertain_as: str | None = None) -> Confusion:
    """Event level. ``uncertain_as`` None leaves uncertain events out; "attack" / "background" is a what-if."""
    tp = fp = fn = tn = 0
    for key, label in labels.items():
        label = uncertain_as if label == "uncertain" else label
        if label is None:
            continue
        hit = key in flagged
        if label == "attack":
            tp, fn = tp + hit, fn + (not hit)
        else:
            fp, tn = fp + hit, tn + (not hit)
    return Confusion(tp, fp, fn, tn)


def flagged_full(run: dict[str, Any]) -> set[Key]:
    return {(run["slice"], r) for i in run["incidents"] for r in i["records"]}


def flagged_sigma(run: dict[str, Any]) -> set[Key]:
    return {(run["slice"], m["record"]) for m in run["matches"]}


def scenarios_detected(flagged: set[Key], labels: dict[Key, str]) -> dict[str, bool]:
    """Per attack slice: was at least one of its attack events flagged."""
    out: dict[str, bool] = {}
    for (slice_, rec), label in labels.items():
        if slice_.startswith("attacks/"):
            out.setdefault(slice_, False)
            out[slice_] |= label == "attack" and (slice_, rec) in flagged
    return out


# --- alerts and their expected answers ------------------------------------------------------------------


def alert_id(slice_: str, key: str) -> str:
    return f"{slice_.removeprefix('attacks/').removeprefix('background/').removesuffix('.xml')}/{key}"


def technique_score(got: str | None, expected: dict[str, Any]) -> dict[str, bool]:
    return {"strict": got == expected["technique"], "accepted": got == expected["technique"] or got in expected.get("accept", []),
            "family": got is not None and parent(got) == parent(expected["technique"])}


def per_alert(incident: dict[str, Any], expected: dict[str, Any] | None, labels: dict[Key, str], slice_: str,
              arrived: dict[str, str]) -> dict[str, Any]:
    """Everything scored about one alert in one pass."""
    v = incident.get("verdict") or {}
    got = v.get("technique_id")
    first_attack = min((arrived[r] for (s, r), lab in labels.items() if s == slice_ and lab == "attack" and r in arrived), default=None)
    first_own = min(incident["record_times"].values())
    # When this alert first held an attack event: it may open on an uncertain event that an attack event joins later.
    own_attack = [ts for r, ts in incident["record_times"].items() if labels.get((slice_, r)) == "attack"]
    attack_in_alert = max(t(incident["alert_at"]), t(min(own_attack))) if own_attack else None
    decided = next((x["at"] for x in incident["stages"] if x["to"] in ("bouncer", "human", "closed")), None)
    acted = next((a["at"] for a in incident["actions"] if a["by"] == "bouncer" and a["success"]), None)
    hints = incident.get("hints") or []
    row: dict[str, Any] = {
        "id": alert_id(slice_, incident["key"]), "expected": expected is not None,
        "event_labels": dict(Counter(labels.get((slice_, r), "?") for r in incident["records"])),
        "technique": got, "malicious": v.get("is_malicious"), "confidence": v.get("confidence"), "action": v.get("suggested_action"),
        "agrees_with_hint_said": v.get("agrees_with_hint"), "hint": hints,
        "hint_match": got in hints, "hint_family_match": parent(got) in {parent(h) for h in hints},
        "route_reason": v.get("reason"), "attempts": v.get("attempts"), "context_requests": incident.get("context_requests"),
        "decision": incident.get("decision"), "gate": incident.get("confidence"), "status": incident.get("status"),
        "profile": (incident.get("breakdown") or {}).get("profile"), "reasoning": v.get("reasoning"),
        "seconds_to_alert": round((t(incident["alert_at"]) - t(first_own)).total_seconds(), 3),
        "seconds_first_attack_to_alert": round((attack_in_alert - t(first_attack)).total_seconds(), 3) if first_attack and attack_in_alert else None,
        "seconds_to_decision": round((t(decided) - t(first_own)).total_seconds(), 2) if decided else None,
        "seconds_to_action": round((t(acted) - t(first_own)).total_seconds(), 2) if acted else None,
        "mitre_ids": [m["technique_id"] for m in incident.get("mitre_matches") or []],
    }
    if expected:
        row["technique_score"] = technique_score(got, expected)
        row["hint_score"] = {k: any(technique_score(h, expected)[k] for h in hints) for k in ("strict", "accepted", "family")}
        row["malicious_ok"] = None if expected["malicious"] == "uncertain" or v.get("is_malicious") is None else v.get("is_malicious") == expected["malicious"]
        row["route_ok"] = None if expected["route"] == "uncertain" else incident.get("decision") == expected["route"]
        row["plan_route_ok"] = incident.get("decision") == expected["plan_route"] if expected.get("plan_route") else None
        row["rag_full"] = {k: any(technique_score(m, expected)[k] for m in row["mitre_ids"]) for k in ("strict", "accepted", "family")}
    return row


def semantic_alone(run: dict[str, Any], incident: dict[str, Any]) -> list[str] | None:
    """The search-only top 10 recorded for this alert: the list whose top 3 are the alert's own semantic matches."""
    own = {m["technique_id"] for m in incident.get("mitre_matches") or [] if m["source"] in ("semantic", "both")}
    found = [ids for top in run.get("semantic_only") or [] if own and set((ids := [m["technique_id"] for m in top])[: len(own)]) == own]
    return found[0] if found else None


def hit_at(ids: list[str] | None, expected: dict[str, Any], k: int, how: str) -> bool | None:
    return None if ids is None else any(technique_score(i, expected)[how] for i in ids[:k])


def spread(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0}
    return {"n": len(values), "min": min(values), "max": max(values), "range": round(max(values) - min(values), 4),
            "mean": round(statistics.fmean(values), 4), "sd": round(statistics.pstdev(values), 4)}


def median(values: list[float]) -> float | None:
    return round(statistics.median(values), 2) if values else None
