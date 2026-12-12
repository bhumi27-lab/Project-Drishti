"""Watcher Tier 2: Isolation Forest over per-host time windows.

A window is one host's events in the ``WINDOW_SECONDS`` before (and including) an
event, on the event's own Sysmon time (``parsed["OriginalTime"]``), so the score does
not depend on replay speed. Features per window (``FEATURES``):

- ``events``: number of events; ``eid_<n>``: counts per Sysmon EventID (process
  creation 1, network 3, image load 7, remote thread 8, process access 10, file 11,
  registry 12/13, DNS 22, file delete 23), ``eid_other`` for the rest
- ``dst_ips``: distinct destination IPs of network connections
- ``new_image_share``: share of the window's distinct process images never seen in the
  reference (background) data, 0-1
- ``rare_pair_share``: share of its distinct parent -> child process pairs never seen there, 0-1
- ``max_cmd_len`` / ``max_cmd_entropy``: longest command line and its highest Shannon entropy
- ``burst_5s``: events in the last ``BURST_SECONDS`` of the window (attack tooling comes in bursts)

Counts are log-scaled. The rarity features are shares, not counts, so they stay in the
same 0-1 range whatever the window size (an Isolation Forest cannot score a value
beyond its training range any higher than the training maximum). The model is trained only on the background slices. For the
two rarity features each background slice is compared with the *other* background
slices (leave one out); otherwise both would be 0 for every training window and the
forest could never split on them. At scoring time the reference is all background.

The score is the Isolation Forest anomaly score s = 2^(-E[h(x)] / c(n)) of Liu et al.
(sklearn's ``-score_samples``): in (0, 1), about 0.5 or lower is ordinary, near 1 is
easy to isolate. It is stored in ``alerts.anomaly_score``.
"""

import math
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

from app.ingest.normalize import parse_system_time
from app.schemas.event import NormalizedEvent

WINDOW_SECONDS = 60.0
COUNTED_EVENT_IDS = (1, 3, 7, 8, 10, 11, 12, 13, 22, 23)
FEATURES: tuple[str, ...] = (
    "events",
    *(f"eid_{i}" for i in COUNTED_EVENT_IDS),
    "eid_other",
    "dst_ips",
    "new_image_share",
    "rare_pair_share",
    "max_cmd_len",
    "max_cmd_entropy",
    "burst_5s",
)
BURST_SECONDS = 5.0
SEED = 42
N_ESTIMATORS = 200


def basename(path: str | None) -> str | None:
    if not path:
        return None
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def shannon_entropy(text: str) -> float:
    """Bits per character (0 for an empty string)."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def event_time(event: NormalizedEvent) -> datetime:
    """The event's own Sysmon time; the replayer re-stamps ``timestamp`` but keeps this."""
    original = event.parsed.get("OriginalTime")
    if original:
        try:
            return parse_system_time(original)
        except ValueError:
            pass
    return event.timestamp


@dataclass(frozen=True, slots=True)
class WindowEvent:
    """The few fields of an event the features need."""

    time: datetime
    event_id: int
    image: str | None  # lower-case file name
    parent: str | None  # lower-case file name (EventID 1)
    command_line: str | None
    dst_ip: str | None

    @classmethod
    def of(cls, event: NormalizedEvent) -> "WindowEvent":
        return cls(
            time=event_time(event),
            event_id=event.event_id,
            image=basename(event.process),
            parent=basename(event.parent_process) if event.event_id == 1 else None,
            command_line=event.command_line if event.event_id == 1 else None,
            dst_ip=event.dst_ip if event.event_id == 3 else None,
        )


@dataclass(frozen=True)
class Reference:
    """What normal looks like for the rarity features: images and parent -> child pairs seen."""

    images: frozenset[str]
    pairs: frozenset[tuple[str, str]]

    @classmethod
    def of(cls, events: Iterable[WindowEvent]) -> "Reference":
        images: set[str] = set()
        pairs: set[tuple[str, str]] = set()
        for e in events:
            if e.image:
                images.add(e.image)
            if e.event_id == 1 and e.image and e.parent:
                pairs.add((e.parent, e.image))
        return cls(frozenset(images), frozenset(pairs))


def features(window: Sequence[WindowEvent], ref: Reference) -> list[float]:
    """One row of ``FEATURES`` for one window."""
    ids = Counter(e.event_id for e in window)
    counted = [ids.get(i, 0) for i in COUNTED_EVENT_IDS]
    other = len(window) - sum(counted)
    images = {e.image for e in window if e.image}
    pairs = {(e.parent, e.image) for e in window if e.event_id == 1 and e.image and e.parent}
    cmds = [e.command_line for e in window if e.command_line]
    end = max(e.time for e in window) if window else None
    burst = sum(1 for e in window if (end - e.time).total_seconds() <= BURST_SECONDS) if end else 0
    log = math.log1p
    return [
        log(len(window)),
        *(log(c) for c in counted),
        log(other),
        log(len({e.dst_ip for e in window if e.dst_ip})),
        len(images - ref.images) / max(len(images), 1),
        len(pairs - ref.pairs) / max(len(pairs), 1),
        log(max((len(c) for c in cmds), default=0)),
        max((shannon_entropy(c) for c in cmds), default=0.0),
        log(burst),
    ]


def windows(events: Sequence[WindowEvent], window_seconds: float = WINDOW_SECONDS) -> Iterator[list[WindowEvent]]:
    """For a time-sorted run of one host's events: the window ending at each event."""
    start = 0
    for end, e in enumerate(events):
        while (e.time - events[start].time).total_seconds() > window_seconds:
            start += 1
        yield list(events[start : end + 1])


def window_at(buffer: Iterable[WindowEvent], at: datetime, window_seconds: float = WINDOW_SECONDS) -> list[WindowEvent]:
    """The window ending at ``at`` out of a host's recent events (any order)."""
    return [e for e in buffer if 0 <= (at - e.time).total_seconds() <= window_seconds]


@dataclass
class AnomalyModel:
    forest: IsolationForest
    reference: Reference
    window_seconds: float
    meta: dict[str, Any]

    @classmethod
    def train(
        cls,
        slices: Sequence[Sequence[WindowEvent]],
        window_seconds: float = WINDOW_SECONDS,
        seed: int = SEED,
        meta: dict[str, Any] | None = None,
    ) -> "AnomalyModel":
        """Fit on every window of every (single-host) background slice; rarity is leave-one-slice-out."""
        if len(slices) < 2:
            raise ValueError("need at least two background slices (rarity is measured against the others)")
        rows: list[list[float]] = []
        for i, s in enumerate(slices):
            others = Reference.of(e for j, o in enumerate(slices) if j != i for e in o)
            rows += [features(w, others) for w in windows(sorted(s, key=lambda e: e.time), window_seconds)]
        forest = IsolationForest(n_estimators=N_ESTIMATORS, max_samples=min(256, len(rows)), random_state=seed)
        forest.fit(np.asarray(rows))
        info = {"windows": len(rows), "slices": len(slices), "seed": seed, "sklearn": sklearn.__version__, **(meta or {})}
        return cls(forest, Reference.of(e for s in slices for e in s), window_seconds, info)

    def score_rows(self, rows: Sequence[Sequence[float]]) -> np.ndarray:
        return -self.forest.score_samples(np.asarray(rows, dtype=float))

    def score_windows(self, wins: Iterable[Sequence[WindowEvent]]) -> np.ndarray:
        return self.score_rows([features(w, self.reference) for w in wins])

    def score_window(self, window: Sequence[WindowEvent]) -> float:
        return float(self.score_windows([window])[0]) if window else 0.0

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "features": FEATURES,
                "forest": self.forest,
                "images": sorted(self.reference.images),
                "pairs": sorted(self.reference.pairs),
                "window_seconds": self.window_seconds,
                "meta": self.meta,
            },
            path,
            compress=3,  # 0.8 MB instead of 3 MB; the file is kept in git so the demo needs no training step
        )

    @classmethod
    def load(cls, path: Path) -> "AnomalyModel":
        """Our own model file (joblib/pickle: never load one from elsewhere)."""
        data = joblib.load(path)
        if tuple(data["features"]) != FEATURES:
            raise ValueError(f"{path.name} was trained on other features; retrain with scripts/train_iforest.py")
        ref = Reference(frozenset(data["images"]), frozenset(tuple(p) for p in data["pairs"]))
        return cls(data["forest"], ref, float(data["window_seconds"]), dict(data["meta"]))


# --- training data and evaluation (scripts/train_iforest.py, tests) ------------------------------


def load_slices(replay_dir: Path, kind: str) -> list[tuple[dict, list[NormalizedEvent]]]:
    """(manifest entry, events sorted by Sysmon time) for ``background`` or ``scenarios`` slices."""
    import yaml

    from app.ingest.normalize import normalize_file

    manifest = yaml.safe_load((replay_dir / "manifest.yaml").read_text(encoding="utf-8"))
    return [(entry, sorted(normalize_file(replay_dir / entry["file"]), key=event_time)) for entry in manifest[kind]]


def train_on_background(replay_dir: Path, seed: int = SEED) -> AnomalyModel:
    """The model the app uses: every background slice of the replay set, nothing else."""
    background = load_slices(replay_dir, "background")
    return AnomalyModel.train(
        [[WindowEvent.of(e) for e in events] for _, events in background],
        seed=seed,
        meta={"trained_on": [entry["file"] for entry, _ in background]},
    )


def _summary(scores: np.ndarray) -> dict[str, float]:
    return {
        "max": round(float(scores.max()), 4),
        "p95": round(float(np.percentile(scores, 95)), 4),
        "median": round(float(np.median(scores)), 4),
    }


def evaluate(replay_dir: Path, model: AnomalyModel, is_detection: Callable[[NormalizedEvent], bool]) -> dict[str, Any]:
    """Scores per attack slice vs background.

    Attack slices: every window, and the windows ending at a detection (what an alert gets).
    Background: in-sample (the model saw them) and held out (each slice scored by a model
    trained on the other six), which is the fair comparison.
    """
    background = load_slices(replay_dir, "background")
    runs = [[WindowEvent.of(e) for e in events] for _, events in background]
    in_sample = np.concatenate([model.score_windows(windows(r, model.window_seconds)) for r in runs])
    held_out: dict[str, dict[str, float]] = {}
    all_held_out = []
    for i, (entry, _) in enumerate(background):
        other = AnomalyModel.train([r for j, r in enumerate(runs) if j != i], model.window_seconds, model.meta.get("seed", SEED))
        scores = other.score_windows(windows(runs[i], model.window_seconds))
        held_out[entry["file"]] = _summary(scores)
        all_held_out.append(scores)
    attacks: dict[str, dict[str, Any]] = {}
    for entry, events in load_slices(replay_dir, "scenarios"):
        scores = model.score_windows(windows([WindowEvent.of(e) for e in events], model.window_seconds))
        hits = [i for i, e in enumerate(events) if is_detection(e)]
        attacks[entry["scenario"]] = {
            **_summary(scores),
            "at_detections_max": round(float(scores[hits].max()), 4) if hits else None,
            "detections": len(hits),
        }
    return {
        "background_in_sample": _summary(in_sample),
        "background_held_out": _summary(np.concatenate(all_held_out)),
        "background_held_out_per_slice": held_out,
        "attacks": attacks,
    }
