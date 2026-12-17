"""WebSocket /api/v1/ws/events: live events (docs/PROJECT_PLAN.md section 7.5)."""

import asyncio

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect

from app.services.event_hub import EventHub, get_hub

router = APIRouter(prefix="/ws", tags=["websocket"])


@router.websocket("/events")
async def events(ws: WebSocket, hub: EventHub = Depends(get_hub)) -> None:
    """Pushes ``{"type": "log" | "alert" | "stage_change" | "approval_needed" | "incident_closed", "data": {...}}`` as they happen. The client sends nothing."""
    await ws.accept()
    queue = hub.subscribe()

    async def send() -> None:
        while True:
            await ws.send_json(await queue.get())

    async def watch_for_close() -> None:
        while True:
            await ws.receive_text()  # raises WebSocketDisconnect when the browser goes away

    tasks = [asyncio.create_task(send()), asyncio.create_task(watch_for_close())]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in done:
            exc = t.exception()
            if exc is not None and not isinstance(exc, WebSocketDisconnect | RuntimeError):
                raise exc
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        hub.unsubscribe(queue)
