from types import SimpleNamespace

import pytest

from app.ingest.describe import describe_event, event_name


def ev(event_id: int, **kw):
    base = dict(host="win-dc-807.attackrange.local", event_id=event_id, process=None, parent_process=None,
                command_line=None, src_ip=None, dst_ip=None, parsed={})
    base.update(kw)
    return SimpleNamespace(**base)


def test_process_create_is_one_line() -> None:
    e = ev(1, process=r"C:\Windows\System32\cmd.exe", parent_process=r"C:\Windows\explorer.exe",
           command_line='cmd.exe /c "whoami\n & dir"')
    assert describe_event(e) == 'win-dc-807  Process create: cmd.exe ← explorer.exe  cmd.exe /c "whoami & dir"'


def test_long_command_line_is_cut() -> None:
    line = describe_event(ev(1, process=r"C:\a.exe", command_line="x" * 2000))
    assert len(line) < 500 and line.endswith("…")


def test_network_connection() -> None:
    e = ev(3, process=r"C:\x\a.exe", src_ip="10.0.0.5", dst_ip="10.0.0.9", parsed={"DestinationPort": "445"})
    assert describe_event(e) == "win-dc-807  Network connection: a.exe 10.0.0.5 → 10.0.0.9:445"


def test_process_access_and_remote_thread() -> None:
    parsed = {"TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1410"}
    assert describe_event(ev(10, process=r"C:\t\procdump.exe", parsed=parsed)).endswith(
        "Process access: procdump.exe → lsass.exe  access 0x1410"
    )
    assert describe_event(ev(8, process=r"C:\t\a.exe", parsed={"TargetImage": r"C:\Windows\gpupdate.exe"})).endswith(
        "Remote thread: a.exe → gpupdate.exe"
    )


@pytest.mark.parametrize(
    ("event_id", "parsed", "expected"),
    [
        (11, {"TargetFilename": r"C:\x\y.txt"}, r"File created: a.exe  C:\x\y.txt"),
        (13, {"TargetObject": r"HKLM\Run\x"}, r"Registry value set: a.exe  HKLM\Run\x"),
        (22, {"QueryName": "example.com"}, "DNS query: a.exe queried example.com"),
        (7, {"ImageLoaded": r"C:\Windows\System32\amsi.dll"}, "Image loaded: a.exe loaded amsi.dll"),
    ],
)
def test_other_events(event_id: int, parsed: dict, expected: str) -> None:
    assert describe_event(ev(event_id, process=r"C:\p\a.exe", parsed=parsed)).endswith(expected)


def test_unknown_event_and_missing_fields_do_not_fail() -> None:
    assert describe_event(ev(99)) == "win-dc-807  Event 99"
    assert event_name(1) == "Process create"
    assert describe_event(ev(1)).startswith("win-dc-807  Process create")
