"""Configuration settings for Privis AIOps Engine."""

from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    APP_NAME: str = "Privis Intelligent AIOps Engine"
    APP_ENV: str = "development"
    DEBUG: bool = True
    PORT: int = 8001
    HOST: str = "0.0.0.0"

    # PostgreSQL Database Connection (Shared with Ingestion Service)
    DATABASE_URL: str = Field(
        default="postgresql+psycopg://postgres:postgres@localhost:5432/aiops_observability",
        description="PostgreSQL connection string",
    )
    DB_ECHO: bool = False

    # Worker & Polling Configuration
    WORKER_POLL_INTERVAL_SECONDS: float = 5.0
    WORKER_BATCH_SIZE: int = 50
    MAX_RETRY_ATTEMPTS: int = 3

    # Baseline Configuration
    BASELINE_MIN_SAMPLES: int = 5
    BASELINE_ROLLING_WINDOW_HOURS: int = 24

    # Anomaly Detection Thresholds
    ROBUST_ZSCORE_THRESHOLD: float = 3.0
    EWMA_ALPHA: float = 0.3
    EWMA_STD_THRESHOLD: float = 2.5
    ISOLATION_FOREST_CONTAMINATION: float = 0.05

    # Correlation & Incident Configuration
    CORRELATION_TIME_WINDOW_MINUTES: float = 5.0
    INCIDENT_AUTO_RESOLVE_MINUTES: float = 30.0

    # LLM Configuration
    LLM_PROVIDER: str = "mock"  # mock, ollama, gemini, openai
    LLM_MODEL_NAME: str = "gemini-2.0-flash"
    LLM_API_KEY: Optional[str] = None
    LLM_API_BASE: Optional[str] = None
    LLM_TIMEOUT_SECONDS: float = 15.0

    # JWT Authentication (for Dashboard API queries)
    JWT_SECRET_KEY: str = "privis_jwt_secret_signing_key_cicada_2026"
    JWT_ALGORITHM: str = "HS256"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
