"""Embed the live MITRE ATT&CK techniques into ChromaDB (safe to re-run).

Needs data/mitre/techniques.json (scripts/download_mitre.py) and ChromaDB running
(docker compose up -d chromadb). Embeddings follow EMBED_PROVIDER / EMBED_MODEL in .env.

Run from the repo root:  backend\\.venv\\Scripts\\python.exe scripts\\ingest_mitre.py
"""

import logging
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.rag.embeddings import get_embedder  # noqa: E402
from app.rag.ingest_mitre import ingest  # noqa: E402
from app.rag.mitre_data import load_techniques  # noqa: E402
from app.rag.store import chroma_client, technique_collection  # noqa: E402


def main() -> int:
    logging.basicConfig(level=logging.WARNING)
    try:
        release = load_techniques()
        client = chroma_client()
        embedder = get_embedder()
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    started = time.perf_counter()
    report = ingest(release, technique_collection(client, embedder.provider, embedder.model), embedder)
    took = time.perf_counter() - started
    print(f"ATT&CK Enterprise v{report.attack_version} -> collection {report.collection} "
          f"({report.embed_provider}: {report.embed_model})")
    print(f"stored {report.stored} techniques: {report.added} added, {report.updated} updated, "
          f"{report.unchanged} unchanged, {report.removed} removed ({took:.1f} s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
