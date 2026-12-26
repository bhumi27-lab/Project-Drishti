"""Reset demo data from the terminal: the same clean-out as Settings -> Reset demo data.

Deletes logs, alerts, investigations, actions, approvals and simulated blocks from the database
the settings point at (POSTGRES_DB). The audit log and the scan engine's tables are kept.
Refused unless mitigation is simulated, or while an investigation is running.

This empties the database only. If the backend is running a replay, stop it first (or use the
button in Settings, which does both), else new events arrive right after.

Run from the repo root:
  backend\\.venv\\Scripts\\python.exe scripts\\reset_demo.py          asks first
  backend\\.venv\\Scripts\\python.exe scripts\\reset_demo.py --yes    does not ask
For the scripted demo's database, set  $env:POSTGRES_DB = "drishti_demo"  first.
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Delete the demo data: logs, alerts, investigations, actions, approvals, blocks.")
    parser.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = parser.parse_args(argv)

    from sqlalchemy.exc import OperationalError

    from app.core.config import get_settings
    from app.db.session import SessionLocal
    from app.services.reset_service import ResetRefused, check_reset_allowed, reset_demo_data

    s = get_settings()
    where = f"database '{s.POSTGRES_DB}' on {s.POSTGRES_HOST}:{s.POSTGRES_PORT}"
    try:
        check_reset_allowed()
        if not args.yes:
            print(f"This deletes every log, alert, incident, action, approval and block in {where}. The audit log is kept.")
            try:
                answer = input("Type yes to continue: ")
            except EOFError:
                answer = ""
            if answer.strip().lower() != "yes":
                print("Nothing deleted.")
                return 1
        counts = reset_demo_data(SessionLocal, via="scripts/reset_demo.py")
    except ResetRefused as exc:
        print(f"Nothing deleted: {exc}.")
        return 1
    except OperationalError:
        print(f"Cannot reach {where}. Start it with: docker compose up -d")
        return 1
    print(f"Reset {where}: " + ", ".join(f"{n} {name}" for name, n in counts.model_dump().items()) + " deleted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
