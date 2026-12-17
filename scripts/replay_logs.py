"""Control the log replay of a running Drishti backend from the command line.

Thin wrapper over the /api/v1/replay endpoints (standard library only, no install needed):

  scenarios                        list the recorded attacks
  run T1059 [--speed 10]           replay one attack now
  start [--speed 1] [--attack-every 3] [--scenarios T1059 T1003.001] [--max-slices N]
                                   start the background loop with attacks mixed in
  status                           what the loop is doing
  stop                             stop the loop

The API address comes from --url or the DRISHTI_API_URL environment variable
(default http://127.0.0.1:8000; the demo guide uses http://127.0.0.1:8010).
Run from the repo root, e.g.  python scripts\\replay_logs.py start --speed 1
Exit code: 0 ok, 1 the API refused the request, 2 the API is not reachable.
See docs/PROJECT_PLAN.md section 7.7.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any

DEFAULT_URL = "http://127.0.0.1:8000"
Transport = Callable[[str, str, dict | None], tuple[int, Any]]  # (method, path, json body) -> (status, json)


class Unreachable(Exception):
    """The API did not answer."""


def http_transport(base_url: str, timeout: float = 30.0) -> Transport:
    def send(method: str, path: str, body: dict | None = None) -> tuple[int, Any]:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            f"{base_url.rstrip('/')}/api/v1{path}", data=data, method=method, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as res:
                return res.status, json.load(res)
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.load(exc)
            except ValueError:
                return exc.code, {"detail": exc.reason}
        except (urllib.error.URLError, OSError) as exc:
            raise Unreachable(f"cannot reach {base_url}: {exc}") from exc

    return send


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="replay_logs.py", description=__doc__.split("\n\n")[0])
    p.add_argument("--url", default=os.environ.get("DRISHTI_API_URL", DEFAULT_URL), help=f"API address (default {DEFAULT_URL})")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("scenarios", help="list the recorded attacks")

    run = sub.add_parser("run", help="replay one attack now")
    run.add_argument("scenario", help="technique id, e.g. T1003.001")
    run.add_argument("--speed", type=float, default=10.0, help="1 = real time (default 10)")
    run.add_argument("--min-duration", type=float, default=8.0, help="stretch short attacks to at least this many seconds (default 8, 0 = off)")

    start = sub.add_parser("start", help="start the background loop")
    start.add_argument("--speed", type=float, default=1.0, help="1 = real time (default 1)")
    start.add_argument("--attack-every", type=int, default=3, help="one attack after this many background slices (default 3, 0 = none)")
    start.add_argument("--scenarios", nargs="+", metavar="ID", help="attacks to mix in (default all)")
    start.add_argument("--max-slices", type=int, help="stop by itself after this many slices (default: run until stopped)")
    start.add_argument("--attack-min-duration", type=float, default=8.0, help="stretch short attacks to at least this many seconds")

    sub.add_parser("status", help="show the loop state")
    sub.add_parser("stop", help="stop the loop")
    return p


def _status_lines(s: dict) -> list[str]:
    lines = [f"loop: {s['state']}" + (" (running)" if s["running"] else "")]
    if s["state"] != "idle":
        lines.append(f"  speed {s['speed']}x, an attack after every {s['attack_every_slices']} background slices")
        lines.append(f"  mixing in: {', '.join(s['scenarios'])}")
        lines.append(f"  played: {s['slices_played']} slices ({s['attacks_played']} attacks), {s['events_played']} events" + (f", {s['events_dropped']} dropped by blocks" if s.get('events_dropped') else ""))
        if s["current"]:
            lines.append(f"  now: {s['current']}")
        if s["last_attack"]:
            lines.append(f"  last attack: {s['last_attack']}")
        if s["error"]:
            lines.append(f"  error: {s['error']}")
    if s["single_runs_active"]:
        lines.append(f"  single scenarios playing: {s['single_runs_active']}")
    return lines


def execute(args: argparse.Namespace, transport: Transport, out: Callable[[str], None]) -> int:
    cmd = args.command
    if cmd == "scenarios":
        status, body = transport("GET", "/replay/scenarios", None)
    elif cmd == "run":
        status, body = transport("POST", "/replay/scenario", {"scenario": args.scenario, "speed": args.speed, "min_duration_seconds": args.min_duration})
    elif cmd == "start":
        req: dict = {"speed": args.speed, "attack_every_slices": args.attack_every, "attack_min_duration_seconds": args.attack_min_duration}
        if args.scenarios:
            req["scenarios"] = args.scenarios
        if args.max_slices is not None:
            req["max_slices"] = args.max_slices
        status, body = transport("POST", "/replay/start", req)
    elif cmd == "stop":
        status, body = transport("POST", "/replay/stop", None)
    else:
        status, body = transport("GET", "/replay/status", None)

    if status >= 400:
        detail = body.get("detail", body) if isinstance(body, dict) else body
        out(f"error {status}: {detail if isinstance(detail, str) else json.dumps(detail)}")
        return 1

    if cmd == "scenarios":
        for s in body:
            out(f"{s['scenario']:<10} {s['name']:<28} {s['events']:>4} events  {s['anchor']:<8} -> {s['expected_route']}")
    elif cmd == "run":
        out(f"replaying {body['scenario']} ({body['name']}): {body['events']} events on {body['host']} for about {body['duration_seconds']:g} s")
    else:
        for line in _status_lines(body):
            out(line)
    return 0


def main(argv: Sequence[str] | None = None, transport: Transport | None = None, out: Callable[[str], None] = print) -> int:
    args = build_parser().parse_args(argv)
    try:
        return execute(args, transport or http_transport(args.url), out)
    except Unreachable as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
