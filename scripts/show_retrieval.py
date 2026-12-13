"""Show what the Detective's retriever returns for each replay scenario's alert.

Needs ChromaDB with the MITRE techniques (scripts/ingest_mitre.py). No LLM involved.

Run from the repo root:  backend\\.venv\\Scripts\\python.exe scripts\\show_retrieval.py [T1003.001 ...]
"""

import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.rag.retriever import get_retriever  # noqa: E402
from app.services.sample_alerts import SCENARIOS, sample_alert  # noqa: E402


def main() -> int:
    logging.basicConfig(level=logging.ERROR)
    try:
        retriever = get_retriever()
    except (RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for scenario in sys.argv[1:] or SCENARIOS:
        s = sample_alert(scenario)
        r = retriever.retrieve(s.alert.mitre_hints, s.events)
        print(f"\n{scenario}  ({s.alert.rule_title}; {len(s.events)} events on {s.alert.host})")
        print("  evidence: " + r.query.replace("\n", "\n            ")[:600])
        for m in r.hinted:
            print(f"  hint      {m.technique_id:10s} {m.similarity:.3f}  {m.full_name}")
        for tid in r.missing_hints:
            print(f"  hint      {tid:10s}   -    not in the store")
        for i, m in enumerate(r.semantic, 1):
            mark = "  = hint" if m.source == "both" else ""
            print(f"  top-{i}     {m.technique_id:10s} {m.similarity:.3f}  {m.full_name}{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
