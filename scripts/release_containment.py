"""Lift every simulated block: expire blocked IPs, release isolated hosts, forget killed processes.

The replay drops the events these blocks would have stopped, and replays reuse the same
recorded hosts and processes. So after a demo run, release them to see the attacks again.
History stays: the blocklist and isolated_hosts rows are kept (expired / released), and
every investigation and action is still on record. Writes one audit_log entry.

Run from the repo root:
  backend\\.venv\\Scripts\\python.exe scripts\\release_containment.py
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.db.investigation_models import AuditLog  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402
from app.services.containment_service import containment_changed, release_all  # noqa: E402


def main() -> int:
    with SessionLocal() as db:
        counts = release_all(db, by="scripts/release_containment.py")
        db.add(AuditLog(actor="operator", event="containment_released", input_summary="scripts/release_containment.py",
                        result=f"{counts['ips']} IPs, {counts['hosts']} hosts, {counts['processes']} processes", details=counts))
        db.commit()
    containment_changed()  # a running server is a different process: it sees this within a few seconds
    print(f"released: {counts['ips']} blocked IPs, {counts['hosts']} isolated hosts, {counts['processes']} killed processes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
