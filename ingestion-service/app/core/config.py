"""Application configuration settings."""

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    APP_NAME: str = "Privis Ingestion Pipeline Service"
    APP_ENV: str = "development"
    DEBUG: bool = True
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # Database
    DATABASE_URL: str = Field(
        default="sqlite:///./aiops_observability.db",
        description="Database connection URL (PostgreSQL or SQLite)",
    )
    DB_ECHO: bool = False

    # Collector Health
    HEARTBEAT_TIMEOUT_SECONDS: int = 60

    # Security
    API_KEY_SALT: str = "privis_secure_salt_2026_cicada"
    JWT_SECRET_KEY: str = "privis_jwt_secret_signing_key_cicada_2026"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
