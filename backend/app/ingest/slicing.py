"""Cut small replay slices out of full Sysmon recordings (plan section 7.7).

Pure selection logic; the CLI is ``scripts/slice_logs.py``. A recording is read
twice: pass 1 (``scan_log``) keeps a small ``EventMeta`` per event, pass 2
(``collect_raw``) fetches the raw XML of only the chosen events.

Attack slice: for one scenario, find "anchor" events, then take the densest
window of at most ``MAX_EVENTS`` consecutive events on ONE host, sorted by time.
Anchors are the scenario's own Sigma hits (rule files named ``t<NNNN>_*.yml``).
If none of its rules fire, a simple fallback predicate stands in. All 14 rules
load since Phase 4, but some never fire on their recording (e.g. the PsExec rules
only match ``PSEXESVC.exe``), so the fallback is still needed for those scenarios.

Background slice: a stretch with no Sigma hit, no fallback match and nothing
suspicious (attacker tools, Atomic Red Team) within ``MARGIN_SECONDS``, chosen
for the most variety of event types.
"""

import bisect
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from typing import TYPE_CHECKING

from app.ingest.normalize import parse_system_time
from app.ingest.sysmon_xml import iter_events_from_file, parse_event

if TYPE_CHECKING:  # the engine imports pySigma; load it only when rules are loaded
    from app.scan_service.scan_engine import RuleHit, SigmaScanEngine

MAX_EVENTS = 250
MAX_BYTES = 450_000  # well under the 1 MB limit for committing slices without Git LFS
MIN_WINDOW_EVENTS = 20  # the byte cap never shrinks a window below this
PRE_FRACTION = 0.25  # share of an attack window that comes before its first anchor
MARGIN_SECONDS = 20.0  # background keeps this far from any flagged event
MIN_BACKGROUND_EVENTS = 150
MIN_BACKGROUND_SPAN = 10.0  # seconds; rejects start-up bursts (hundreds of events in under a second)
LEVEL_WEIGHT = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# --- fallback predicates (stand-ins for rules that cannot load yet) ---------------


def _base(path: str) -> str:
    """Lower-case file name of a Windows path."""
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


_ENCODED_PS = re.compile(r"\s[-/]e[a-z]*\s+[A-Za-z0-9+/]{20,}={0,2}", re.IGNORECASE)


def _is_lsass_dump(e: dict[str, str]) -> bool:
    return (
        e.get("EventID") == "10"
        and _base(e.get("TargetImage", "")) == "lsass.exe"
        and _base(e.get("SourceImage", "")) in {"rundll32.exe", "procdump.exe", "procdump64.exe", "mimikatz.exe", "taskmgr.exe"}
    )


def _is_psexec(e: dict[str, str]) -> bool:
    return e.get("EventID") == "1" and _base(e.get("Image", "")) in {"psexec.exe", "psexec64.exe", "psexesvc.exe"}


def _is_whoami(e: dict[str, str]) -> bool:
    return e.get("EventID") == "1" and (
        _base(e.get("Image", "")) == "whoami.exe" or e.get("OriginalFileName", "").lower() == "whoami.exe"
    )


def _is_schtasks_create(e: dict[str, str]) -> bool:
    return (
        e.get("EventID") == "1"
        and _base(e.get("Image", "")) == "schtasks.exe"
        and "/create" in e.get("CommandLine", "").lower()
    )


def _is_remote_thread(e: dict[str, str]) -> bool:
    """CreateRemoteThread into a different process (approximates t1055_uncommon_source)."""
    return e.get("EventID") == "8" and e.get("SourceImage", "").lower() != e.get("TargetImage", "").lower()


def _is_encoded_powershell(e: dict[str, str]) -> bool:
    return (
        e.get("EventID") == "1"
        and _base(e.get("Image", "")) in {"powershell.exe", "pwsh.exe"}
        and _ENCODED_PS.search(e.get("CommandLine", "")) is not None
    )


FALLBACK_PREDICATES: dict[str, Callable[[dict[str, str]], bool]] = {
    "T1003.001": _is_lsass_dump,
    "T1021.002": _is_psexec,
    "T1033": _is_whoami,
    "T1053.005": _is_schtasks_create,
    "T1055": _is_remote_thread,
    "T1059": _is_encoded_powershell,
}

# Extra screen for background only: attacker tools, LOLBins and Atomic Red Team traces.
_SUSPICIOUS_IMAGES = frozenset(
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
        "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "schtasks.exe", "whoami.exe", "psexec.exe",
        "psexec64.exe", "psexesvc.exe", "net.exe", "net1.exe", "reg.exe", "sc.exe", "at.exe", "nltest.exe",
        "quser.exe", "systeminfo.exe", "tasklist.exe", "procdump.exe", "procdump64.exe", "mimikatz.exe",
    }
)
_ATOMIC_MARKERS = ("atomicredteam", "invoke-atomic", "atomics\\")
# Normal software lives here. A process anywhere else (Desktop, Downloads, ProgramData, ...)
# is not normal background: the T1055 recordings run beacon.exe / artifact.exe from a Desktop.
_TRUSTED_DIRS = ("c:\\windows\\", "\\\\?\\c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")


def _untrusted_path(path: str) -> bool:
    p = path.lower()
    if "\\" not in p:  # "System" and other pseudo-processes
        return False
    return not p.startswith(_TRUSTED_DIRS) or "\\temp\\" in p


def is_suspicious(e: dict[str, str]) -> bool:
    """True for anything that must not appear in a 'normal background' slice."""
    if any(pred(e) for pred in FALLBACK_PREDICATES.values()):
        return True
    if _base(e.get("Image") or e.get("SourceImage") or "") in _SUSPICIOUS_IMAGES:
        return True
    if _base(e.get("ParentImage", "")) in _SUSPICIOUS_IMAGES:
        return True
    if any(_untrusted_path(e.get(k, "")) for k in ("Image", "SourceImage", "ParentImage")):
        return True
    haystack = " ".join(
        e.get(k, "") for k in ("CommandLine", "ParentCommandLine", "Image", "CurrentDirectory", "TargetFilename")
    ).lower()
    return any(marker in haystack for marker in _ATOMIC_MARKERS)


# --- Sigma rules (through Vedang's engine, matched one event at a time) -----------------

SigmaMatcher = tuple[str, Callable[[dict[str, str]], bool]]


@dataclass(frozen=True)
class RuleMeta:
    title: str
    level: str  # "low" | "medium" | "high" | "critical" (as written in the rule)
    techniques: list[str]  # ATT&CK technique ids from the rule's tags, in the rule's order, e.g. ["T1003.001"]


@dataclass(frozen=True)
class SigmaRules:
    matchers: list[SigmaMatcher]  # (rule file name, match function)
    levels: dict[str, int]  # rule file name -> LEVEL_WEIGHT
    loaded: list[str]
    failed: list[str]  # rule files the engine could not load
    meta: dict[str, RuleMeta] = field(default_factory=dict)  # rule file name -> title, level, techniques
    errors: dict[str, str] = field(default_factory=dict)  # rule file name -> why it failed to load
    engine: "SigmaScanEngine | None" = field(default=None, repr=False)  # loaded once; use match_event

    def match_event(self, parsed: Mapping[str, str | None]) -> "list[RuleHit]":
        """Every rule that matches this event (Sysmon field name -> value). Errors are counted by the engine."""
        if self.engine is None:
            raise RuntimeError("these SigmaRules have no engine (built by hand?); use load_sigma_rules")
        return self.engine.match_event(parsed)

    @property
    def match_errors(self) -> int:
        return sum(self.engine.match_errors.values()) if self.engine is not None else 0


def load_sigma_rules(rules_dir: Path) -> SigmaRules:
    """Load the rules once with ``SigmaScanEngine.load_rules`` and report which ones failed, and why."""
    from app.scan_service.scan_engine import SigmaScanEngine  # noqa: F811  lazy: needs pySigma installed

    engine = SigmaScanEngine(rules_dir, rules_dir)
    engine.load_rules()
    matchers = [(m["filename"], m["matcher"].match) for m in engine.matchers]
    levels = {m["filename"]: LEVEL_WEIGHT.get(str(m["level"]).lower(), 1) for m in engine.matchers}
    loaded = sorted(levels)
    failed = sorted({p.name for p in Path(rules_dir).glob("*.yml")} - set(loaded))
    meta = {
        m["filename"]: RuleMeta(title=str(m["title"]), level=str(m["level"]).lower(), techniques=list(m["technique_order"]))
        for m in engine.matchers
    }
    return SigmaRules(matchers=matchers, levels=levels, loaded=loaded, failed=failed, meta=meta, errors=dict(engine.load_errors), engine=engine)


# --- pass 1: per-event metadata ---------------------------------------------------


@dataclass(frozen=True, slots=True)
class EventMeta:
    idx: int  # position in the source file
    t: float  # original Sysmon time, epoch seconds
    ts: str  # original SystemTime string
    host: str
    event_id: int
    record_id: str  # EventRecordID (unique per host)
    size: int  # raw XML size in bytes
    rules: tuple[str, ...] = ()  # Sigma rule files that matched
    fallback: frozenset[str] = frozenset()  # techniques whose fallback predicate matched
    suspicious: bool = False

    @property
    def flagged(self) -> bool:
        return bool(self.rules) or self.suspicious


def scan_log(path: Path, rules: SigmaRules) -> tuple[list[EventMeta], int]:
    """Pass 1: parse every event once. Returns (metas, number of rule evaluation errors)."""
    metas: list[EventMeta] = []
    errors_before = rules.match_errors
    for idx, raw in enumerate(iter_events_from_file(path)):
        e = parse_event(raw)
        hit = [h.rule_file for h in rules.match_event(e)]
        fallback = frozenset(t for t, pred in FALLBACK_PREDICATES.items() if pred(e))
        metas.append(
            EventMeta(
                idx=idx,
                t=parse_system_time(e["Timestamp"]).timestamp(),
                ts=e["Timestamp"],
                host=e["Computer"],
                event_id=int(e["EventID"]),
                record_id=e.get("EventRecordID", ""),
                size=len(raw.encode("utf-8")),
                rules=tuple(hit),
                fallback=fallback,
                suspicious=bool(fallback) or is_suspicious(e),
            )
        )
    return metas, rules.match_errors - errors_before


def collect_raw(path: Path, wanted: set[int]) -> dict[int, str]:
    """Pass 2: raw XML of the chosen events only."""
    found: dict[int, str] = {}
    for idx, raw in enumerate(iter_events_from_file(path)):
        if idx in wanted:
            found[idx] = raw
            if len(found) == len(wanted):
                break
    return found


# --- selection --------------------------------------------------------------------


def group_by_host(metas: Iterable[EventMeta]) -> dict[str, list[EventMeta]]:
    """Events per host, sorted by time (files are not always in time order)."""
    hosts: dict[str, list[EventMeta]] = defaultdict(list)
    for m in metas:
        hosts[m.host].append(m)
    return {h: sorted(evs, key=lambda m: (m.t, m.idx)) for h, evs in sorted(hosts.items())}


def anchor_weights(metas: Sequence[EventMeta], technique: str, rules: SigmaRules) -> tuple[dict[int, int], str]:
    """``({event idx: weight}, "sigma" | "fallback" | "none")`` for one scenario.

    Sigma anchors use the scenario's own rules (file prefix ``t<NNNN>_``) and are
    weighted by rule level. Without any hit, fallback matches are used (weight 1).
    """
    prefix = f"t{technique.split('.')[0][1:]}_"
    own: dict[int, int] = {}
    for m in metas:
        weights = [rules.levels[r] for r in m.rules if r.startswith(prefix)]
        if weights:
            own[m.idx] = max(weights)
    if own:
        return own, "sigma"
    fallback = {m.idx: 1 for m in metas if technique in m.fallback}
    return fallback, ("fallback" if fallback else "none")


@dataclass(frozen=True)
class AttackSlice:
    host: str
    events: list[EventMeta]  # time-sorted, one host
    anchors: list[EventMeta]  # the anchor events inside the window
    score: tuple[int, int]  # (highest anchor weight, anchor count)


def _best_window(evs: list[EventMeta], weights: dict[int, int], max_events: int, max_bytes: int) -> AttackSlice:
    n = len(evs)
    pos = [p for p, e in enumerate(evs) if e.idx in weights]
    w = min(max_events, n)
    while True:
        pre = int(w * PRE_FRACTION)
        best: tuple[tuple[int, int], int] | None = None
        for p in pos:
            s = min(max(p - pre, 0), n - w)
            inside = pos[bisect.bisect_left(pos, s) : bisect.bisect_left(pos, s + w)]
            score = (max(weights[evs[q].idx] for q in inside), len(inside))
            if best is None or score > best[0]:
                best = (score, s)
        assert best is not None
        score, s = best
        window = evs[s : s + w]
        if sum(e.size for e in window) <= max_bytes or w <= MIN_WINDOW_EVENTS:
            break
        w = max(MIN_WINDOW_EVENTS, int(w * 0.9))
    return AttackSlice(
        host=window[0].host,
        events=window,
        anchors=[e for e in window if e.idx in weights],
        score=score,
    )


def pick_attack_slice(
    metas: Sequence[EventMeta],
    weights: dict[int, int],
    max_events: int = MAX_EVENTS,
    max_bytes: int = MAX_BYTES,
) -> AttackSlice | None:
    """Best window over all hosts (highest anchor weight, then most anchors; ties: first host)."""
    best: AttackSlice | None = None
    for evs in group_by_host(metas).values():
        if not any(e.idx in weights for e in evs):
            continue
        cand = _best_window(evs, weights, max_events, max_bytes)
        if best is None or cand.score > best.score:
            best = cand
    return best


@dataclass(frozen=True)
class BackgroundSlice:
    host: str
    events: list[EventMeta]
    distinct_event_ids: int


def _near(flagged_t: list[float], t: float, margin: float) -> bool:
    i = bisect.bisect_left(flagged_t, t)
    return (i < len(flagged_t) and flagged_t[i] - t < margin) or (i > 0 and t - flagged_t[i - 1] < margin)


def _best_in_run(run: list[EventMeta], max_events: int, max_bytes: int, min_span: float) -> BackgroundSlice | None:
    w = min(max_events, len(run))
    while True:
        step = max(1, w // 5)
        starts = sorted(set(range(0, len(run) - w + 1, step)) | {len(run) - w})
        best: tuple[tuple[int, int], int] | None = None
        for s in starts:
            win = run[s : s + w]
            if win[-1].t - win[0].t < min_span:
                continue
            score = (len({e.event_id for e in win}), sum(1 for e in win if e.event_id != 10))
            if best is None or score > best[0]:
                best = (score, s)
        if best is None:
            return None
        win = run[best[1] : best[1] + w]
        if sum(e.size for e in win) <= max_bytes or w <= MIN_WINDOW_EVENTS:
            return BackgroundSlice(host=win[0].host, events=win, distinct_event_ids=best[0][0])
        w = max(MIN_WINDOW_EVENTS, int(w * 0.9))


def pick_background_slices(
    metas: Sequence[EventMeta],
    max_slices: int = 2,
    max_events: int = MAX_EVENTS,
    max_bytes: int = MAX_BYTES,
    margin: float = MARGIN_SECONDS,
    min_events: int = MIN_BACKGROUND_EVENTS,
    min_span: float = MIN_BACKGROUND_SPAN,
) -> list[BackgroundSlice]:
    """Up to ``max_slices`` clean stretches, one per host, most varied first."""
    found: list[BackgroundSlice] = []
    for evs in group_by_host(metas).values():
        flagged_t = [e.t for e in evs if e.flagged]
        runs: list[list[EventMeta]] = []
        current: list[EventMeta] = []
        for e in evs:
            if _near(flagged_t, e.t, margin):
                if current:
                    runs.append(current)
                current = []
            else:
                current.append(e)
        if current:
            runs.append(current)
        host_best: BackgroundSlice | None = None
        for run in runs:
            if len(run) < min_events:
                continue
            cand = _best_in_run(run, max_events, max_bytes, min_span)
            if cand is None or len(cand.events) < min_events:
                continue
            key = (cand.distinct_event_ids, sum(1 for e in cand.events if e.event_id != 10))
            if host_best is None or key > (
                host_best.distinct_event_ids,
                sum(1 for e in host_best.events if e.event_id != 10),
            ):
                host_best = cand
        if host_best is not None:
            found.append(host_best)
    found.sort(key=lambda b: (-b.distinct_event_ids, b.host))
    return found[:max_slices]


# --- output -----------------------------------------------------------------------


def write_slice_xml(path: Path, raw_events: Iterable[str]) -> int:
    """Write events as one XML document (``<Events>`` wrapper). Returns bytes written."""
    data = ("<Events>\n" + "\n".join(raw_events) + "\n</Events>\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return len(data)
