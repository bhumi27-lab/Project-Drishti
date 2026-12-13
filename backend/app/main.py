import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.llm.provider import LLMHealth, get_provider
from app.services.replay_service import get_replay_service

# Browser origins allowed to call the API (the Vite dev server). Override: CORS_ORIGINS=a,b
_DEFAULT_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    get_replay_service()  # load the Sigma rules now, not on the first click
    yield
    await get_replay_service().shutdown()  # stop any replay still playing


app = FastAPI(title="Drishti", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in os.environ.get("CORS_ORIGINS", _DEFAULT_ORIGINS).split(",") if o.strip()],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(api_router, prefix="/api/v1")


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness only (fast, no outside calls)."""
    return {"status": "ok"}


@app.get("/health/llm", response_model=LLMHealth)
def health_llm() -> LLMHealth:
    """Whether the configured LLM provider can answer, in one actionable line. Uses only the interface."""
    return get_provider().health()
