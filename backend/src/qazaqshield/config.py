"""Runtime configuration. All settings come from environment variables (prefix QS_)."""

from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="QS_", env_file=".env", extra="ignore")

    env: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+psycopg://qazaqshield@localhost:5432/qazaqshield"
    redis_url: str | None = None
    # Server-side secret for keyed hashes (content fingerprints, API key digests,
    # IP pseudonyms). Rotating it unlinks old fingerprints, which is acceptable.
    hash_key: SecretStr = SecretStr("dev-only-insecure-key-change-me-0000000000")
    model_dir: Path = Path(__file__).resolve().parents[3] / "models"
    model_sha256: str | None = None
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])
    trusted_proxy_hops: int = 0
    rate_limit_anonymous_per_minute: int = 20
    rate_limit_key_per_minute: int = 120
    rate_limit_signin_per_minute: int = 10
    scan_retention_days: int = 30
    # Base64 of 32 random bytes. Without it no message can be kept for review.
    content_key: SecretStr | None = None
    content_retention_days: int = Field(30, ge=1, le=365)
    audit_retention_days: int = 365
    # 20 000 characters escaped as \uXXXX in JSON take 120 000 bytes; the cap must admit them.
    max_body_bytes: int = 128 * 1024
    log_level: str = "INFO"
    docs_enabled: bool = True

    @field_validator("hash_key")
    @classmethod
    def _key_length(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value()) < 32:
            raise ValueError("QS_HASH_KEY must be at least 32 characters")
        return v

    @field_validator("content_key")
    @classmethod
    def _content_key_length(cls, v: SecretStr | None) -> SecretStr | None:
        if v is None or not v.get_secret_value():
            return None
        try:
            raw = base64.b64decode(v.get_secret_value(), validate=True)
        except ValueError as exc:
            raise ValueError("QS_CONTENT_KEY must be base64") from exc
        if len(raw) != 32:
            raise ValueError("QS_CONTENT_KEY must decode to 32 bytes")
        return v

    def assert_production_safe(self) -> None:
        if self.env == "production" and self.hash_key.get_secret_value().startswith("dev-only"):
            raise RuntimeError("QS_HASH_KEY must be set in production")


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.assert_production_safe()
    return s
