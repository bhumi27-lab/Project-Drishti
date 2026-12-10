"""In-process fan-out of live events to WebSocket clients (``/api/v1/ws/events``).

Messages are ``{"type": "log" | "alert" | ..., "data": {...}}``, the shape the
frontend's ``LiveEvent`` expects. Each client has a bounded queue: if a client is
too slow, its oldest messages are dropped, so one stuck browser tab can never
block the replay or grow memory.
"""

import asyncio
from functools import lru_cache
from typing import Any

from pydantic import BaseModel

QUEUE_SIZE = 2000


class EventHub:
    def __init__(self, queue_size: int = QUEUE_SIZE) -> None:
        self._queue_size = queue_size
        self._clients: set[asyncio.Queue[dict[str, Any]]] = set()

    @property
    def client_count(self) -> int:
        return len(self._clients)

    def subscribe(self) -> "asyncio.Queue[dict[str, Any]]":
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._queue_size)
        self._clients.add(queue)
        return queue

    def unsubscribe(self, queue: "asyncio.Queue[dict[str, Any]]") -> None:
        self._clients.discard(queue)

    def publish(self, event_type: str, data: BaseModel | dict[str, Any]) -> None:
        """Send to every connected client. Never blocks."""
        payload = data.model_dump(mode="json") if isinstance(data, BaseModel) else data
        message = {"type": event_type, "data": payload}
        for queue in self._clients:
            if queue.full():
                queue.get_nowait()  # drop the oldest
            queue.put_nowait(message)


@lru_cache
def get_hub() -> EventHub:
    return EventHub()
