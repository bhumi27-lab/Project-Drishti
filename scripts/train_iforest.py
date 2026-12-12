"""Train the Watcher's Tier-2 Isolation Forest on the background replay slices.

Writes:
  data/models/watcher_iforest.joblib   the model (loaded by the backend at startup)
  data/models/watcher_iforest.json     features, training info and the score report

The report compares each attack slice with the background: background scored by the
final model (in-sample) and each background slice scored by a model trained on the
other six (held out, the fair comparison). Training is deterministic (fixed seed).

Run from the repo root:  backend\\.venv\\Scripts\\python.exe scripts\\train_iforest.py
See docs/PROJECT_PLAN.md section 7.4 (Watcher, Tier 2).
"""

import json
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.agents.anomaly import FEATURES, evaluate, train_on_background  # noqa: E402
from app.agents.watcher import WatcherLite, fallback_techniques_from_manifest  # noqa: E402
from app.ingest.slicing import load_sigma_rules  # noqa: E402
from app.services.event_pipeline import ANOMALY_MODEL_PATH, REPLAY_DIR, SIGMA_RULES_DIR  # noqa: E402


def main() -> int:
    logging.basicConfig(level=logging.WARNING)
    model = train_on_background(REPLAY_DIR)
    model.save(ANOMALY_MODEL_PATH)

    # Detections (Sigma + the manifest's stand-ins) mark the windows an alert would be scored on.
    watcher = WatcherLite(None, None, load_sigma_rules(SIGMA_RULES_DIR), fallback_techniques_from_manifest(REPLAY_DIR))  # type: ignore[arg-type]
    report = evaluate(REPLAY_DIR, model, lambda e: bool(watcher.detect(e)))

    info = {"features": list(FEATURES), "window_seconds": model.window_seconds, **model.meta, "report": report}
    report_path = ANOMALY_MODEL_PATH.with_suffix(".json")
    report_path.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")

    bg_in, bg_out = report["background_in_sample"], report["background_held_out"]
    print(f"model  {ANOMALY_MODEL_PATH.relative_to(ROOT)}  ({model.meta['windows']} windows from {model.meta['slices']} background slices)")
    print(f"report {report_path.relative_to(ROOT)}\n")
    print(f"{'':22s}{'max':>7s}{'p95':>7s}{'median':>8s}{'at alert':>10s}")
    print(f"{'background (in-sample)':22s}{bg_in['max']:7.3f}{bg_in['p95']:7.3f}{bg_in['median']:8.3f}")
    print(f"{'background (held out)':22s}{bg_out['max']:7.3f}{bg_out['p95']:7.3f}{bg_out['median']:8.3f}")
    for scenario, a in report["attacks"].items():
        at = f"{a['at_detections_max']:10.3f}" if a["at_detections_max"] is not None else f"{'-':>10s}"
        print(f"{scenario:22s}{a['max']:7.3f}{a['p95']:7.3f}{a['median']:8.3f}{at}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
