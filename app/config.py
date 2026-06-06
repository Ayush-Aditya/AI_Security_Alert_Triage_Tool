from pydantic_settings import BaseSettings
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

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache()
def get_settings() -> Settings:
    return Settings()
