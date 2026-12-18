"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for Sentinel Rural X Backend."""

    app_name: str = Field(default="Sentinel Rural X Backend")
    app_version: str = Field(default="1.0.0")
    environment: str = Field(default="development")
    log_level: str = Field(default="INFO")

    database_path: str = Field(default="sentinel_rural_x.db")
    seed_demo_evidence: bool = Field(default=True)

    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "http://localhost:3000",
            "http://localhost:5173",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:5173",
        ]
    )

    max_url_length: int = Field(default=2048, ge=64, le=8192)
    ml_module_path: str | None = Field(
        default=None,
        description="Optional dotted import path to Person 2's predict_url function, e.g. 'ml_module.predictor:predict_url'",
    )

    default_mode: str = Field(default="24x7")
    periodic_interval_minutes: int = Field(default=15, ge=1, le=1440)
    auto_block_threshold: int = Field(default=80, ge=50, le=100)
    warn_threshold: int = Field(default=40, ge=10, le=90)

    # Person 4 Threat Intelligence integration defaults
    threat_intel_enabled: bool = Field(default=True)
    threat_intel_scheduler_enabled: bool = Field(default=False)
    threat_intel_interval_minutes: int = Field(default=30, ge=1, le=1440)
    threat_intel_admin_token: str = Field(default="")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    def resolved_database_path(self) -> str:
        """Return an absolute SQLite path or ':memory:'."""
        if self.database_path == ":memory:":
            return ":memory:"
        path = Path(self.database_path)
        if not path.is_absolute():
            path = Path(__file__).resolve().parents[1] / path
        return str(path)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
