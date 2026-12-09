"""Sysmon XML reader: splits a log into ``<Event>`` elements and flattens each one.

Output field names are the original Sysmon names, plus ``EventID``, ``Computer``
and ``Timestamp`` taken from ``<System>``. These are the same keys Vedang's
SigmaScanEngine builds, so Sigma rules match on them unchanged.

Fails loudly: Git LFS pointer files, truncated events, malformed XML and files
with no events all raise ``SysmonParseError`` instead of returning nothing.
"""

import xml.etree.ElementTree as ET
from collections.abc import Iterable, Iterator
from pathlib import Path

LFS_POINTER_PREFIX = "version https://git-lfs.github.com/spec/"
_CHUNK_SIZE = 1 << 20  # 1 MiB, so multi-hundred-MB recordings never load whole
_EVENT_END = "</Event>"

# Plain-text children of <System> copied into the flat dict (EventID -> "EventID", etc.).
_SYSTEM_TEXT_FIELDS = (
    "EventID",
    "Version",
    "Level",
    "Task",
    "Opcode",
    "Keywords",
    "EventRecordID",
    "Channel",
    "Computer",
)
_REQUIRED_FIELDS = ("EventID", "Computer", "Timestamp")


class SysmonParseError(ValueError):
    """The input is not a readable Sysmon XML log."""


class LfsPointerError(SysmonParseError):
    """The file is a Git LFS pointer, not the log. Run ``git lfs pull``."""


def _local(tag: str) -> str:
    """Drop the XML namespace: '{ns}Event' -> 'Event'."""
    return tag.rsplit("}", 1)[-1]


def _find_event_start(buf: str, pos: int = 0) -> int:
    """Index of the next ``<Event`` opening tag at or after pos, or -1.

    ``<Event`` must be followed by whitespace or ``>``, so ``<EventData>`` and
    ``<EventID>`` are not mistaken for it.
    """
    while True:
        i = buf.find("<Event", pos)
        if i == -1:
            return -1
        nxt = buf[i + 6 : i + 7]
        if nxt and (nxt.isspace() or nxt == ">"):
            return i
        pos = i + 6


def iter_raw_events(chunks: Iterable[str]) -> Iterator[str]:
    """Yield each ``<Event>...</Event>`` string from a stream of text chunks.

    Anything outside events (an XML declaration, an ``<Events>`` wrapper,
    whitespace) is skipped. Raises if the stream ends inside an event.
    """
    buf = ""
    for chunk in chunks:
        buf += chunk
        while True:
            start = _find_event_start(buf)
            if start == -1:
                buf = buf[-6:]  # keep a possible "<Event" split across two chunks
                break
            end = buf.find(_EVENT_END, start)
            if end == -1:
                buf = buf[start:]  # event continues in the next chunk
                break
            end += len(_EVENT_END)
            yield buf[start:end]
            buf = buf[end:]
    if _find_event_start(buf + " ") != -1:  # the space lets a bare trailing "<Event" count
        raise SysmonParseError("log ends inside an <Event> element (truncated file?)")


def parse_event(raw_xml: str) -> dict[str, str]:
    """Flatten one ``<Event>`` into ``{EventID, Computer, Timestamp, ...EventData}``.

    Empty ``<Data>`` values become ``""``. Raises ``SysmonParseError`` on bad XML
    or a missing EventID / Computer / TimeCreated.
    """
    # The stdlib parser expands entities, so refuse DTDs outright (untrusted input via /logs/ingest).
    if "<!DOCTYPE" in raw_xml or "<!ENTITY" in raw_xml:
        raise SysmonParseError("DTD / entity declarations are not allowed")
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise SysmonParseError(f"malformed Sysmon event XML: {exc}") from exc
    if _local(root.tag) != "Event":
        raise SysmonParseError(f"expected <Event>, got <{_local(root.tag)}>")

    fields: dict[str, str] = {}
    for section in root:
        name = _local(section.tag)
        if name == "System":
            for child in section:
                child_name = _local(child.tag)
                if child_name in _SYSTEM_TEXT_FIELDS:
                    fields[child_name] = (child.text or "").strip()
                elif child_name == "TimeCreated":
                    fields["Timestamp"] = child.get("SystemTime", "")
        elif name == "EventData":
            for data in section:
                key = data.get("Name")
                if _local(data.tag) == "Data" and key:
                    fields[key] = data.text or ""

    missing = [f for f in _REQUIRED_FIELDS if not fields.get(f)]
    if missing:
        raise SysmonParseError(f"event is missing required field(s): {', '.join(missing)}")
    return fields


def _read_chunks(path: Path) -> Iterator[str]:
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        first = True
        while chunk := f.read(_CHUNK_SIZE):
            if first and chunk.lstrip().startswith(LFS_POINTER_PREFIX):
                raise LfsPointerError(
                    f"{path} is a Git LFS pointer, not a Sysmon log. Run `git lfs pull`."
                )
            first = False
            yield chunk


def _iter_checked(chunks: Iterable[str], source: str) -> Iterator[str]:
    count = 0
    for raw in iter_raw_events(chunks):
        count += 1
        yield raw
    if count == 0:
        raise SysmonParseError(f"no <Event> elements found in {source}")


def iter_events_from_text(text: str) -> Iterator[str]:
    """Raw ``<Event>`` strings from text. Raises on an LFS pointer or zero events."""
    if text.lstrip().startswith(LFS_POINTER_PREFIX):
        raise LfsPointerError("input is a Git LFS pointer, not a Sysmon log. Run `git lfs pull`.")
    return _iter_checked([text], "input")


def iter_events_from_file(path: str | Path) -> Iterator[str]:
    """Raw ``<Event>`` strings from a file, streamed. Raises on an LFS pointer or zero events."""
    p = Path(path)
    return _iter_checked(_read_chunks(p), str(p))
