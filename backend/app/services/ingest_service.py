"""Live ingest: validate a batch, then push every event through the shared pipeline.

The batch is checked as a whole before anything is stored, so a bad event never
leaves half a batch behind. Storing, the WebSocket ``log`` message and the Watcher
are the pipeline's job (``EventPipeline.process``), the same code the replayer uses.
"""

from collections import Counter

from starlette.concurrency import run_in_threadpool

from app.ingest.normalize import normalize_text
from app.schemas.event import NormalizedEvent
from app.schemas.ingest import MAX_EVENTS, IngestRequest, IngestResult
from app.services.event_pipeline import EventPipeline


class IngestError(ValueError):
    """The batch is not acceptable. Nothing was stored."""


class DuplicateEvents(IngestError):
    """Some event ids are already stored."""


def events_from_request(req: IngestRequest) -> list[NormalizedEvent]:
    """The request as NormalizedEvents, or IngestError saying which event is wrong."""
    if req.events is not None:
        return list(req.events)

    events: list[NormalizedEvent] = []
    try:
        for event in normalize_text(req.sysmon_xml or "", scenario=req.scenario):
            if len(events) >= MAX_EVENTS:
                raise IngestError(f"too many events: at most {MAX_EVENTS} per request")
            events.append(event)
    except IngestError:
        raise
    except ValueError as exc:  # SysmonParseError, LfsPointerError and bad field values are all ValueErrors
        where = "" if "no <Event>" in str(exc) else f"event {len(events) + 1}: "
        raise IngestError(f"{where}{exc}") from exc
    if not events:
        raise IngestError("no <Event> elements found in 'sysmon_xml'")
    return events


async def ingest(pipeline: EventPipeline, req: IngestRequest) -> IngestResult:
    events = events_from_request(req)

    repeated = [i for i, n in Counter(e.id for e in events).items() if n > 1]
    if repeated:
        raise IngestError(f"the same event id appears twice in the batch: {repeated[0]}")
    known = await run_in_threadpool(pipeline.existing_ids, [e.id for e in events])
    if known:
        raise DuplicateEvents(f"{len(known)} event id(s) are already stored, e.g. {sorted(known, key=str)[0]}")

    ids = []
    for event in events:
        out = await pipeline.process(event)
        ids.append(out.id)
    return IngestResult(stored=len(ids), event_ids=ids)
