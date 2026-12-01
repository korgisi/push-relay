"""Push relay settings, validated once at startup."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PACKAGE_DIR = Path(__file__).resolve().parent.parent

LogLevel = Literal["critical", "error", "warning", "info", "debug"]


class RelaySettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=PACKAGE_DIR / ".env",
        extra="ignore",
    )

    relay_secret_key: SecretStr
    apns_key_id: str = Field(min_length=1)
    apns_team_id: str = Field(min_length=1)
    apns_private_key: SecretStr
    apns_topic: str = Field(min_length=1)

    host: str = "0.0.0.0"
    port: int = Field(default=8080, ge=1, le=65535)
    log_level: LogLevel = "info"

    token_ttl_days: int = Field(default=365, ge=1, le=3650)
    # Comma-separated hex server IDs blocked from relaying pushes.
    blocked_server_ids: str = ""

    register_rate_limit_per_minute: int = Field(default=30, ge=1)
    push_rate_limit_per_server_per_minute: int = Field(default=120, ge=1)
    push_rate_limit_per_device_per_minute: int = Field(default=30, ge=1)

    @field_validator("relay_secret_key", mode="before")
    @classmethod
    def _strip_relay_secret_key(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("relay_secret_key")
    @classmethod
    def _check_relay_secret_key(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("must be at least 32 characters")
        return value

    @field_validator("apns_key_id", "apns_team_id", "apns_topic", mode="before")
    @classmethod
    def _strip_apns_fields(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("apns_private_key", mode="before")
    @classmethod
    def _normalize_apns_private_key(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().replace("\\n", "\n")
        return value

    @field_validator("apns_private_key")
    @classmethod
    def _check_apns_private_key(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if not raw:
            raise ValueError("must not be empty")
        try:
            key = serialization.load_pem_private_key(raw.encode("utf-8"), password=None)
        except Exception as exc:  # noqa: BLE001 — surface any PEM parse failure as validation error
            raise ValueError("must be a valid PEM EC private key") from exc
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise ValueError("must be a P-256 (ES256) EC private key")
        return value

    @field_validator("log_level", mode="before")
    @classmethod
    def _lower_log_level(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value

    @property
    def token_ttl_seconds(self) -> int:
        return self.token_ttl_days * 24 * 60 * 60

    @property
    def blocked_servers(self) -> frozenset[str]:
        return frozenset(
            item.strip().lower()
            for item in self.blocked_server_ids.split(",")
            if item.strip()
        )
