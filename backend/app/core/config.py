"""Application settings loaded from environment / .env."""

# TODO (Phase 6): MITIGATION_MODE=simulated|real, CONFIDENCE_THRESHOLD=0.8, IP allowlist.

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    POSTGRES_USER: str
    POSTGRES_PASSWORD: str
    POSTGRES_DB: str
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5433

    # Vector store (docker compose publishes ChromaDB on host port 8001)
    CHROMA_HOST: str = "localhost"
    CHROMA_PORT: int = 8001
    # Embeddings. local = all-MiniLM-L6-v2 on the CPU (ONNX, via ChromaDB's built-in function;
    # no extra service); ollama = an Ollama embedding model such as nomic-embed-text.
    EMBED_PROVIDER: Literal["local", "ollama"] = "local"
    EMBED_MODEL: str = "all-MiniLM-L6-v2"

    # LLM: one provider at a time (docs/PROJECT_PLAN.md section 3)
    LLM_PROVIDER: Literal["ollama", "nemotron"] = "ollama"
    OLLAMA_HOST: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.2:3b"
    # SecretStr: never shown by repr(), str() or logging; read it with .get_secret_value()
    NVIDIA_API_KEY: SecretStr | None = None
    NVIDIA_MODEL: str = "nvidia/nemotron-3.5-super-vl-120b-a12b"
    NVIDIA_BASE_URL: str = "https://integrate.api.nvidia.com/v1"  # OpenAI-compatible chat completions
    NVIDIA_RPM: int = 40  # client-side limit; the free tier allows about 40 requests a minute
    LLM_TIMEOUT_SECONDS: float = 120.0  # per request (a 3B model on a laptop CPU can be slow)
    LLM_MAX_RETRIES: int = 2  # for timeouts, 429 and 5xx, with exponential backoff

    @property
    def DATABASE_URL(self) -> str:
        from urllib.parse import quote_plus

        password = quote_plus(self.POSTGRES_PASSWORD)

        return (
            f"postgresql+psycopg://{self.POSTGRES_USER}:"
            f"{password}@{self.POSTGRES_HOST}:"
            f"{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
