"""scripts/replay_logs.py: the command-line wrapper over the /replay endpoints."""

import importlib.util
from pathlib import Path

import pytest

from tests.conftest import wait_until

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "replay_logs.py"
spec = importlib.util.spec_from_file_location("replay_logs", SCRIPT)
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)  # type: ignore[union-attr]


@pytest.fixture
def drive(api_client):
    """Run the CLI against the in-process app (no network). Returns (exit code, printed lines)."""

    def transport(method, path, body):
        res = api_client.request(method, f"/api/v1{path}", json=body)
        return res.status_code, res.json()

    def call(*argv: str) -> tuple[int, list[str]]:
        lines: list[str] = []
        code = cli.main(list(argv), transport=transport, out=lines.append)
        return code, lines

    return call


def test_scenarios_lists_the_six_attacks(drive) -> None:
    code, lines = drive("scenarios")
    assert code == 0 and len(lines) == 6
    assert any(l.startswith("T1003.001") and "sigma" in l for l in lines)


def test_run_starts_one_scenario(drive, replay_service) -> None:
    code, lines = drive("run", "T1021.002", "--speed", "100000", "--min-duration", "0")
    assert code == 0 and "T1021.002" in lines[0] and "10 events" in lines[0]
    assert wait_until(lambda: all(r.status == "done" for r in replay_service.runs.values()))


def test_start_status_stop_round_trip(drive, replay_service) -> None:
    code, _ = drive("start", "--speed", "1", "--attack-every", "0")
    assert code == 0
    code, lines = drive("status")
    assert code == 0 and lines[0] == "loop: running (running)"
    assert any("speed 1.0x" in l for l in lines)
    code, lines = drive("stop")
    assert code == 0 and lines[0] == "loop: stopped"
    assert replay_service.loop_status().running is False


def test_start_passes_every_option_through(drive, client) -> None:
    code, _ = drive("start", "--speed", "100000", "--attack-every", "1", "--scenarios", "T1021.002", "--max-slices", "2", "--attack-min-duration", "0")
    assert code == 0
    assert wait_until(lambda: client.get("/api/v1/replay/status").json()["state"] == "done")
    s = client.get("/api/v1/replay/status").json()
    assert (s["slices_played"], s["attacks_played"], s["scenarios"]) == (2, 1, ["T1021.002"])


def test_a_refused_request_exits_1_with_the_reason(drive) -> None:
    code, lines = drive("run", "T9999")
    assert code == 1 and lines[0].startswith("error 404") and "T9999" in lines[0]
    drive("start", "--speed", "1")
    code, lines = drive("start", "--speed", "1")
    assert code == 1 and "already running" in lines[0]
    drive("stop")


def test_an_unreachable_api_exits_2(capsys) -> None:
    def down(*_):
        raise cli.Unreachable("cannot reach http://127.0.0.1:1")

    assert cli.main(["status"], transport=down) == 2
    assert "cannot reach" in capsys.readouterr().err


def test_the_url_comes_from_the_flag_or_the_environment(monkeypatch) -> None:
    assert cli.build_parser().parse_args(["--url", "http://x:1", "status"]).url == "http://x:1"
    monkeypatch.setenv("DRISHTI_API_URL", "http://from-env:9")
    assert cli.build_parser().parse_args(["status"]).url == "http://from-env:9"


def test_bad_arguments_are_rejected_by_the_parser() -> None:
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["run"])  # scenario is required
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["dance"])
