"""Application settings loaded from environment / .env."""

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, IPvAnyNetwork, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from app.schemas.gate import GateWeights, SigmaLevelScores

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
    LLM_TIMEOUT_SECONDS: float = 180.0  # per request: a full 8,192-token Nemotron reply takes about 128 s; a 3B model on a laptop CPU can be slow
    LLM_MAX_RETRIES: int = 2  # for timeouts, 429 and 5xx, with exponential backoff

    # Confidence Gate (docs/PROJECT_PLAN.md 7.4). Weights and level scores are JSON in .env, e.g.
    # GATE_WEIGHTS_DEFAULT={"anomaly":0.3,"mitre":0.3,"llm":0.3,"history":0.1}; weights must sum to 1.
    # One weight profile per kind of detection; initial values, Phase 8 calibrates them.
    CONFIDENCE_THRESHOLD: Annotated[float, Field(ge=0, le=1)] = 0.80  # at or above, and malicious: act alone
    DISMISS_THRESHOLD: Annotated[float, Field(ge=0, le=1)] = 0.40  # below, and benign: dismiss
    GATE_WEIGHTS_DEFAULT: GateWeights = GateWeights(anomaly=0.30, mitre=0.30, llm=0.30, history=0.10)
    GATE_WEIGHTS_SIGMA_PRECISE: GateWeights = GateWeights(anomaly=0.20, mitre=0.40, llm=0.30, history=0.10)
    GATE_WEIGHTS_IFOREST_ONLY: GateWeights = GateWeights(anomaly=0.35, mitre=0.15, llm=0.40, history=0.10)
    GATE_MAX_DISAGREEMENT: Annotated[float, Field(ge=0, le=1)] = 0.50  # two signals further apart than this: a person decides
    GATE_SIGMA_LEVELS: SigmaLevelScores = SigmaLevelScores()

    # Automatic investigations: every new alert gets one, through a small queue (services/investigation_queue.py).
    AUTO_INVESTIGATE: bool = True
    AUTO_INVESTIGATE_WORKERS: Annotated[int, Field(ge=1, le=8)] = 1  # investigations at the same time; 1 keeps the LLM rate low
    AUTO_INVESTIGATE_DELAY_SECONDS: Annotated[float, Field(ge=0, le=300)] = 10.0  # start once the alert had no new hit this long

    # Mitigation. Only "simulated" exists; "real" makes the Bouncer refuse every action.
    MITIGATION_MODE: Literal["simulated", "real"] = "simulated"
    # Comma-separated targets no action may ever touch, also if an analyst approves it. IPs or
    # networks (10.0.0.1, 10.0.0.0/24), and host names (short or full). Loopback and this machine
    # are always protected (mitigation/guard.py).
    IP_ALLOWLIST: Annotated[tuple[IPvAnyNetwork, ...], NoDecode] = ()
    HOST_ALLOWLIST: Annotated[tuple[str, ...], NoDecode] = ()

    @field_validator("IP_ALLOWLIST", "HOST_ALLOWLIST", mode="before")
    @classmethod
    def _comma_separated(cls, v: object) -> object:
        return tuple(part.strip() for part in v.split(",") if part.strip()) if isinstance(v, str) else v

    @model_validator(mode="after")
    def _thresholds_in_order(self) -> Self:
        if self.DISMISS_THRESHOLD > self.CONFIDENCE_THRESHOLD:
            raise ValueError("DISMISS_THRESHOLD must not be above CONFIDENCE_THRESHOLD")
        return self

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
        hide_input_in_errors=True,  # a validation error would otherwise print every setting, NVIDIA_API_KEY included
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
