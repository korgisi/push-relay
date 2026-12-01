"""Stateless FastAPI push relay: registers app APNs tokens into sealed relay
tokens and forwards pushes from self-hosted servers to APNs.

Privacy invariant: payload content, device tokens, relay tokens and server
secrets are never logged anywhere in this service.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from src.apns import ApnsClient
from src.rate_limit import SlidingWindowLimiter
from src.schemas import (
    ErrorBody,
    ErrorResponse,
    HealthResponse,
    PushRequest,
    PushResponse,
    RegisterDeviceRequest,
    RegisterDeviceResponse,
)
from src.settings import RelaySettings
from src.tokens import (
    InvalidRelayTokenError,
    seal_relay_token,
    server_id_for_secret,
    unseal_relay_token,
    verify_server_id,
)

logger = logging.getLogger(__name__)

MIN_SERVER_SECRET_LENGTH = 16


def _error_response(
    status_code: int,
    code: str,
    message: str,
    *,
    details: list[dict[str, str]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body = ErrorResponse(error=ErrorBody(code=code, message=message, details=details))
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(by_alias=True, exclude_none=True),
        headers=headers,
    )


def _client_ip(request: Request) -> str:
    fly_ip = request.headers.get("fly-client-ip")
    if fly_ip and fly_ip.strip():
        return fly_ip.strip()
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


def _bearer_secret(request: Request) -> str | None:
    header = request.headers.get("authorization")
    if not header:
        return None
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer":
        return None
    secret = token.strip()
    if len(secret) < MIN_SERVER_SECRET_LENGTH:
        return None
    return secret


def create_app(
    settings: RelaySettings,
    *,
    apns_client: ApnsClient | None = None,
    limiter: SlidingWindowLimiter | None = None,
) -> FastAPI:
    apns = apns_client or ApnsClient(
        key_id=settings.apns_key_id,
        team_id=settings.apns_team_id,
        private_key=settings.apns_private_key.get_secret_value(),
        topic=settings.apns_topic,
    )
    rate_limiter = limiter or SlidingWindowLimiter()
    master_key = settings.relay_secret_key.get_secret_value()
    blocked_servers = settings.blocked_servers

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await apns.aclose()

    app = FastAPI(
        title="Korgi Push Relay",
        lifespan=lifespan,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.apns = apns
    app.state.limiter = rate_limiter

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Omit Pydantic's `input` field so payload content or tokens are never
        # echoed back or written to logs.
        details = [
            {
                "path": ".".join(str(part) for part in err.get("loc", ())),
                "message": str(err.get("msg", "Invalid value")),
            }
            for err in exc.errors()
        ]
        return _error_response(
            400, "validation_error", "Invalid request", details=details
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        if exc.status_code == 404:
            return _error_response(404, "not_found", "Not found")
        if exc.status_code == 405:
            return _error_response(
                405,
                "method_not_allowed",
                "Method not allowed",
                headers=dict(exc.headers) if exc.headers else None,
            )
        return _error_response(exc.status_code, "http_error", "Request failed")

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(
        _request: Request, exc: Exception
    ) -> JSONResponse:
        # Log only exception type, never request bodies or arbitrary values.
        logger.error("Unhandled relay error: %s", type(exc).__name__)
        return _error_response(500, "internal_error", "Internal server error")

    @app.get("/healthz", response_model=HealthResponse)
    async def healthz() -> HealthResponse:
        return HealthResponse()

    @app.post("/register", response_model=RegisterDeviceResponse)
    async def register_device(
        body: RegisterDeviceRequest, request: Request
    ) -> RegisterDeviceResponse | JSONResponse:
        if body.server_id in blocked_servers:
            return _error_response(403, "server_blocked", "Server is blocked")
        ip_decision = rate_limiter.check(
            f"register:{_client_ip(request)}",
            limit=settings.register_rate_limit_per_minute,
        )
        if not ip_decision.allowed:
            return _error_response(
                429,
                "rate_limited",
                "Too many registration requests",
                headers={"Retry-After": str(ip_decision.retry_after)},
            )
        relay_token, expires_at = seal_relay_token(
            master_key,
            device_token=body.device_token,
            environment=body.environment,
            server_id=body.server_id,
            ttl_seconds=settings.token_ttl_seconds,
        )
        expires_iso = (
            datetime.fromtimestamp(expires_at, tz=UTC)
            .isoformat()
            .replace("+00:00", "Z")
        )
        return RegisterDeviceResponse(relay_token=relay_token, expires_at=expires_iso)

    @app.post("/push", response_model=PushResponse)
    async def push(body: PushRequest, request: Request) -> PushResponse | JSONResponse:
        secret = _bearer_secret(request)
        if secret is None:
            return _error_response(
                401, "unauthorized", "Missing or invalid bearer token"
            )
        caller_server_id = server_id_for_secret(secret)
        if caller_server_id in blocked_servers:
            return _error_response(403, "server_blocked", "Server is blocked")

        server_decision = rate_limiter.check(
            f"push:server:{caller_server_id}",
            limit=settings.push_rate_limit_per_server_per_minute,
        )
        if not server_decision.allowed:
            return _error_response(
                429,
                "rate_limited",
                "Server push rate limit exceeded",
                headers={"Retry-After": str(server_decision.retry_after)},
            )

        try:
            sealed = unseal_relay_token(master_key, body.token)
        except InvalidRelayTokenError:
            return _error_response(400, "invalid_token", "Invalid relay token")

        if not verify_server_id(sealed.server_id, caller_server_id):
            return _error_response(
                403, "forbidden", "Relay token does not belong to this server"
            )

        if sealed.is_expired():
            return PushResponse(
                ok=False, dead=True, status=410, reason="ExpiredRelayToken"
            )

        device_hash = hashlib.sha256(sealed.device_token.encode("ascii")).hexdigest()
        device_decision = rate_limiter.check(
            f"push:device:{device_hash}",
            limit=settings.push_rate_limit_per_device_per_minute,
        )
        if not device_decision.allowed:
            return _error_response(
                429,
                "rate_limited",
                "Device push rate limit exceeded",
                headers={"Retry-After": str(device_decision.retry_after)},
            )

        result = await apns.send(
            sealed.device_token,
            sealed.environment,
            body.payload,
            collapse_id=body.collapse_id,
        )
        response = PushResponse(
            ok=result.ok,
            dead=result.dead,
            status=result.status,
            reason=result.reason,
        )
        if result.status == 0:
            return JSONResponse(
                status_code=502,
                content=response.model_dump(by_alias=True),
            )
        return response

    return app
