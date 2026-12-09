from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.ingest.normalize import normalize_event, normalize_file, normalize_text
from app.ingest.sysmon_xml import (
    LfsPointerError,
    SysmonParseError,
    iter_events_from_file,
    iter_events_from_text,
    iter_raw_events,
    parse_event,
)
from app.schemas.event import NormalizedEvent

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "data" / "sample_logs" / "sysmon_psexec_sample.xml"  # 3 events from T1021.002.log
FULL_SAMPLE = ROOT / "backend" / "app" / "scan_service" / "Logs" / "T1021.002.log"

NS = "xmlns='http://schemas.microsoft.com/win/2004/08/events/event'"


def _event(event_id: int, data: dict[str, str], computer: str = "host-1.lab.local") -> str:
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (
        f"<Event {NS}><System><EventID>{event_id}</EventID><Level>4</Level>"
        "<TimeCreated SystemTime='2021-09-16T17:53:19.663906700Z'/>"
        f"<EventRecordID>7</EventRecordID><Computer>{computer}</Computer></System>"
        f"<EventData>{fields}</EventData></Event>"
    )


# --- sample file (real Sysmon EventID 1 events) ---------------------------------


def test_sample_file_normalizes() -> None:
    events = list(normalize_file(SAMPLE, scenario="T1021.002"))
    assert len(events) == 3
    ev = events[0]
    assert isinstance(ev, NormalizedEvent)
    assert ev.host == "win-dc-469.attackrange.local"
    assert ev.event_id == 1
    assert ev.process == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    assert ev.parent_process is not None
    assert ev.command_line is not None and "PsExec.exe" in ev.command_line
    assert ev.user == r"ATTACKRANGE\Administrator"
    assert ev.src_ip is None and ev.dst_ip is None
    assert ev.scenario == "T1021.002"
    assert ev.raw.startswith("<Event") and ev.raw.endswith("</Event>")
    assert ev.timestamp == datetime(2021, 9, 16, 17, 53, 19, 663906, tzinfo=UTC)


def test_parsed_keeps_sysmon_names_for_sigma() -> None:
    ev = next(normalize_file(SAMPLE))
    # Same keys SigmaScanEngine.parse_sysmon_xml builds, plus the full EventData.
    for key in ("EventID", "Computer", "Timestamp", "Image", "CommandLine", "ParentImage", "OriginalFileName"):
        assert key in ev.parsed
    assert ev.parsed["EventID"] == "1"
    assert ev.parsed["OriginalTime"] == "2021-09-16T17:53:19.663906700Z"
    assert all(isinstance(v, str) for v in ev.parsed.values())


def test_multiline_command_line_survives() -> None:
    events = list(normalize_file(SAMPLE))
    assert any(e.command_line and "\n" in e.command_line for e in events)


def test_restamp_keeps_original_time() -> None:
    now = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
    ev = normalize_event(next(iter_events_from_file(SAMPLE)), timestamp=now)
    assert ev.timestamp == now
    assert ev.parsed["OriginalTime"] == "2021-09-16T17:53:19.663906700Z"


def test_full_recording_when_present() -> None:
    try:
        count = sum(1 for _ in normalize_file(FULL_SAMPLE))
    except LfsPointerError:
        pytest.skip("T1021.002.log is an LFS pointer here; run git lfs pull")
    assert count == 10


# --- other event types ----------------------------------------------------------


def test_network_event_has_ips() -> None:
    ev = normalize_event(
        _event(3, {"Image": r"C:\x\a.exe", "User": "NT AUTHORITY\\SYSTEM", "SourceIp": "10.0.0.5", "DestinationIp": "10.0.0.9"})
    )
    assert ev.event_id == 3
    assert (ev.src_ip, ev.dst_ip) == ("10.0.0.5", "10.0.0.9")
    assert ev.process == r"C:\x\a.exe"
    assert ev.command_line is None


@pytest.mark.parametrize("event_id", [8, 10])
def test_source_image_is_the_process(event_id: int) -> None:
    ev = normalize_event(
        _event(event_id, {"SourceImage": r"C:\evil.exe", "TargetImage": r"C:\Windows\System32\lsass.exe"})
    )
    assert ev.process == r"C:\evil.exe"
    assert ev.parsed["TargetImage"].endswith("lsass.exe")


def test_empty_data_becomes_none_and_empty_string() -> None:
    ev = normalize_event(_event(1, {"Image": r"C:\a.exe", "CommandLine": "", "User": ""}))
    assert ev.command_line is None and ev.user is None
    assert ev.parsed["CommandLine"] == ""


# --- splitting ------------------------------------------------------------------


def test_wrapped_and_declared_input_is_accepted() -> None:
    one, two = _event(1, {"Image": "a"}), _event(1, {"Image": "b"})
    text = f"<?xml version='1.0'?>\n<Events>\n{one}\n{two}\n</Events>\n"
    assert len(list(normalize_text(text))) == 2


@pytest.mark.parametrize("size", [1, 2, 5, 7, 64])
def test_events_split_across_chunk_boundaries(size: int) -> None:
    text = "<Events>" + _event(1, {"Image": "a"}) + _event(3, {"Image": "b"}) + "</Events>"
    chunks = [text[i : i + size] for i in range(0, len(text), size)]
    assert [parse_event(r)["EventID"] for r in iter_raw_events(chunks)] == ["1", "3"]


# --- failing loudly -------------------------------------------------------------

LFS_POINTER = "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 14235927\n"


def test_lfs_pointer_text_fails_loudly() -> None:
    with pytest.raises(LfsPointerError, match="git lfs pull"):
        iter_events_from_text(LFS_POINTER)


def test_lfs_pointer_file_fails_loudly(tmp_path: Path) -> None:
    p = tmp_path / "T1003.001.log"
    p.write_text(LFS_POINTER)
    with pytest.raises(LfsPointerError, match="git lfs pull"):
        list(normalize_file(p))


def test_no_events_fails_loudly(tmp_path: Path) -> None:
    p = tmp_path / "empty.log"
    p.write_text("   \n")
    with pytest.raises(SysmonParseError, match="no <Event>"):
        list(iter_events_from_file(p))


def test_truncated_event_fails_loudly() -> None:
    with pytest.raises(SysmonParseError, match="truncated"):
        list(iter_events_from_text(_event(1, {"Image": "a"})[:-20]))


@pytest.mark.parametrize(
    "bad",
    [
        "<Event><System><EventID>1</EventID></System></Event>",  # no Computer / time
        "<Event><System><EventID>x</EventID><Computer>h</Computer><TimeCreated SystemTime='2021-09-16T17:53:19Z'/></System></Event>",
        "<Event><System><EventID>1</EventID><Computer>h</Computer><TimeCreated SystemTime='yesterday'/></System></Event>",
        "<Event><oops></Event>",
    ],
)
def test_bad_events_raise(bad: str) -> None:
    with pytest.raises(SysmonParseError):
        normalize_event(bad)


def test_dtd_is_rejected() -> None:
    bomb = "<!DOCTYPE x [<!ENTITY a 'aaaa'>]>" + _event(1, {"Image": "&a;"})
    with pytest.raises(SysmonParseError, match="DTD"):
        parse_event(bomb)
