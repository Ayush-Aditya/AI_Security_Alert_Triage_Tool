from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://triage:triage_secret@db:5432/alert_triage"
    sync_database_url: str = "postgresql+psycopg2://triage:triage_secret@db:5432/alert_triage"

    embedding_model: str = "all-MiniLM-L6-v2"
    embedding_batch_size: int = 64
    cluster_distance_threshold: float = 0.35
    min_cluster_size: int = 2

    log_level: str = "INFO"
    api_host: str = "0.0.0.0"
    api_port: int = 8000

    # Maximum alerts accepted in a single /alerts/ingest call. Bounded to
    # protect the embedder against accidental or hostile oversize payloads.
    max_ingest_batch: int = 5000

    # CORS. Browsers reject allow_credentials=True combined with
    # allow_origins=["*"], so we default to no credentials and a wildcard
    # origin suitable for local development. Tighten both in production.
    cors_allow_origins: list[str] = ["*"]
    cors_allow_credentials: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache()
def get_settings() -> Settings:
    return Settings()
