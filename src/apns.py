"""Apple Push Notification service (APNs) client, token-based auth.

Sends one alert per device token over HTTP/2. The provider token is an ES256
JWT signed with the `.p8` key; Apple wants it reused for between 20 and 60
minutes, so it is cached. Sending never raises and never logs payload content
or device tokens: every outcome comes back as an `ApnsResult`, and `dead` tells
the caller to forget the token.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt

logger = logging.getLogger(__name__)


def suppress_http_client_logs() -> None:
    """Keep httpx/httpcore from logging APNs URLs (which contain device tokens)."""
    for name in ("httpx", "httpcore"):
        client_logger = logging.getLogger(name)
        if (
            client_logger.level == logging.NOTSET
            or client_logger.level < logging.WARNING
        ):
            client_logger.setLevel(logging.WARNING)


APNS_HOSTS = {
    "production": "https://api.push.apple.com",
    "sandbox": "https://api.sandbox.push.apple.com",
}
PROVIDER_TOKEN_MAX_AGE_SECONDS = 50 * 60
REQUEST_TIMEOUT_SECONDS = 10
# APNs keeps an undelivered push this long (the device may be offline).
EXPIRATION_SECONDS = 24 * 60 * 60
# Reasons that mean the token will never work for this app again.
DEAD_TOKEN_REASONS = frozenset(
    {"Unregistered", "BadDeviceToken", "DeviceTokenNotForTopic"}
)


@dataclass(frozen=True)
class ApnsResult:
    status: int
    reason: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == 200

    @property
    def dead(self) -> bool:
        return self.status == 410 or (
            self.status == 400 and self.reason in DEAD_TOKEN_REASONS
        )


class ApnsClient:
    """Async HTTP/2 APNs sender with cached ES256 provider JWTs."""

    def __init__(
        self,
        *,
        key_id: str,
        team_id: str,
        private_key: str,
        topic: str,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._key_id = key_id
        self._team_id = team_id
        self._private_key = private_key
        self._topic = topic
        self._provider_token: tuple[str, float] | None = None
        self._http_client = http_client
        self._owns_client = http_client is None
        suppress_http_client_logs()

    def provider_token(self, now: float | None = None) -> str:
        current = time.time() if now is None else now
        if (
            self._provider_token is not None
            and current - self._provider_token[1] < PROVIDER_TOKEN_MAX_AGE_SECONDS
        ):
            return self._provider_token[0]
        token = jwt.encode(
            {"iss": self._team_id, "iat": int(current)},
            self._private_key,
            algorithm="ES256",
            headers={"kid": self._key_id},
        )
        self._provider_token = (token, current)
        return token

    def reset_provider_token(self) -> None:
        self._provider_token = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(
                http2=True, timeout=REQUEST_TIMEOUT_SECONDS
            )
        return self._http_client

    async def aclose(self) -> None:
        if self._http_client is not None and self._owns_client:
            await self._http_client.aclose()
            self._http_client = None

    async def send(
        self,
        device_token: str,
        environment: str,
        payload: dict[str, Any],
        *,
        collapse_id: str | None = None,
    ) -> ApnsResult:
        """Forward `payload` to one APNs device token. Never raises or logs
        payload content."""
        host = APNS_HOSTS.get(environment)
        if host is None:
            return ApnsResult(status=0, reason="UnknownEnvironment")
        try:
            headers = {
                "authorization": f"bearer {self.provider_token()}",
                "apns-topic": self._topic,
                "apns-push-type": "alert",
                "apns-priority": "10",
                "apns-expiration": str(int(time.time()) + EXPIRATION_SECONDS),
                "content-type": "application/json",
            }
            if collapse_id:
                headers["apns-collapse-id"] = collapse_id[:64]
            body_bytes = json.dumps(
                payload, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
            response = await self._get_client().post(
                f"{host}/3/device/{device_token}", content=body_bytes, headers=headers
            )
        except Exception as exc:  # noqa: BLE001 — APNs send must never raise
            logger.warning("APNs request failed: %s", type(exc).__name__)
            return ApnsResult(status=0, reason=type(exc).__name__)
        if response.status_code == 200:
            return ApnsResult(status=200)
        try:
            body = response.json()
            reason = body.get("reason") if isinstance(body, dict) else None
        except ValueError:
            reason = None
        if reason == "ExpiredProviderToken":
            self.reset_provider_token()
        logger.warning(
            "APNs rejected push: status=%s reason=%s", response.status_code, reason
        )
        return ApnsResult(status=response.status_code, reason=reason)
