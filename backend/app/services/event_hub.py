"""In-process fan-out of live events to WebSocket clients (``/api/v1/ws/events``).

Messages are ``{"type": "log" | "alert" | ..., "data": {...}}``, the shape the
frontend's ``LiveEvent`` expects. Each client has a bounded queue: if a client is
too slow, its oldest messages are dropped, so one stuck browser tab can never
block the replay or grow memory.

``publish`` may be called from any thread (the incident graph runs in worker threads):
a message for a client is handed to that client's event loop, never put on its queue
from the wrong thread, and messages from one thread arrive in the order they were sent.
"""

import asyncio
import threading
from functools import lru_cache
from typing import Any

from pydantic import BaseModel

QUEUE_SIZE = 2000


class EventHub:
    def __init__(self, queue_size: int = QUEUE_SIZE) -> None:
        self._queue_size = queue_size
        self._clients: dict[asyncio.Queue[dict[str, Any]], asyncio.AbstractEventLoop] = {}
        self._lock = threading.Lock()

    @property
    def client_count(self) -> int:
        return len(self._clients)

    def subscribe(self) -> "asyncio.Queue[dict[str, Any]]":
        """A queue for one client. Must run inside the client's event loop."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._queue_size)
        with self._lock:
            self._clients[queue] = asyncio.get_running_loop()
        return queue

    def unsubscribe(self, queue: "asyncio.Queue[dict[str, Any]]") -> None:
        with self._lock:
            self._clients.pop(queue, None)

    def publish(self, event_type: str, data: BaseModel | dict[str, Any]) -> None:
        """Send to every connected client. Never blocks; safe from any thread."""
        payload = data.model_dump(mode="json") if isinstance(data, BaseModel) else data
        message = {"type": event_type, "data": payload}
        try:
            here: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            here = None
        with self._lock:
            clients = list(self._clients.items())
        for queue, loop in clients:
            if loop is here:
                _put(queue, message)
            elif not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(_put, queue, message)
                except RuntimeError:  # the loop closed in between: that client is gone
                    pass


def _put(queue: "asyncio.Queue[dict[str, Any]]", message: dict[str, Any]) -> None:
    if queue.full():
        queue.get_nowait()  # drop the oldest
    queue.put_nowait(message)


@lru_cache
def get_hub() -> EventHub:
    return EventHub()
