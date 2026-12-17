"""Typed application configuration using Pydantic Settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "SENTINEL BANK"
    app_env: str = "development"
    app_debug: bool = True
    prototype_disclaimer: str = "ACADEMIC PROTOTYPE - SYNTHETIC DATA & SIMULATED TELEMETRY ONLY"

    database_url: str = "sqlite:///./sentinel_bank.db"
    redis_url: str = ""

    jwt_secret_key: str = Field(default="dev-only-change-me-sentinel-bank-jwt-secret-key-2026", min_length=16)
    jwt_refresh_secret_key: str = Field(
        default="dev-only-change-me-sentinel-bank-refresh-secret-2026", min_length=16
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    cookie_secure: bool = False
    cookie_samesite: str = "lax"

    evidence_storage_dir: str = "./evidence_vault"
    model_registry_dir: str = "../../ml/artifacts"
    active_model_version: str = "v1.0.0"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    llm_provider: str = "local_grounded"
    gemini_api_key: str = ""
    openai_api_key: str = ""
    llm_model_name: str = "gemini-2.5-flash"

    enable_demo_seed: bool = True
    demo_seed_password: str = "SentinelDemo!2026"

    # Request limits
    max_ingest_body_bytes: int = 262_144  # 256 KB
    max_csv_upload_bytes: int = 2_097_152  # 2 MB
    rate_limit_login_per_minute: int = 12

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def evidence_dir_path(self) -> Path:
        p = Path(self.evidence_storage_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def model_registry_path(self) -> Path:
        return Path(self.model_registry_dir)


@lru_cache
def get_settings() -> Settings:
    return Settings()
