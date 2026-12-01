"""Pydantic request and response models for the push relay HTTP API."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
)

PushEnvironment = Literal["sandbox", "production"]
APNS_MAX_PAYLOAD_BYTES = 4096


def _to_camel(value: str) -> str:
    head, *tail = value.split("_")
    return head + "".join(part.capitalize() for part in tail)


class RelayModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=_to_camel,
        populate_by_name=True,
    )


ApnsDeviceToken = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^[0-9a-fA-F]{32,400}$"),
    AfterValidator(str.lower),
]

ServerId = Annotated[
    str,
    StringConstraints(strip_whitespace=True, pattern=r"^[0-9a-fA-F]{64}$"),
    AfterValidator(str.lower),
]


class RegisterDeviceRequest(RelayModel):
    device_token: ApnsDeviceToken
    environment: PushEnvironment
    server_id: ServerId


class RegisterDeviceResponse(RelayModel):
    relay_token: str
    expires_at: str


class PushRequest(RelayModel):
    token: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=16, max_length=1024)
    ]
    payload: dict[str, Any]
    collapse_id: (
        Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)] | None
    ) = None

    @field_validator("payload")
    @classmethod
    def _validate_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        aps = value.get("aps")
        if not isinstance(aps, dict):
            raise ValueError("payload must include an aps object")  # noqa: TRY004 — Pydantic converts ValueError to ValidationError
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        if len(encoded) > APNS_MAX_PAYLOAD_BYTES:
            raise ValueError(
                f"payload exceeds APNs {APNS_MAX_PAYLOAD_BYTES}-byte limit"
            )
        return value


class PushResponse(RelayModel):
    ok: bool
    dead: bool = False
    status: int
    reason: str | None = None


class HealthResponse(RelayModel):
    status: Literal["ok"] = "ok"


class ErrorBody(RelayModel):
    code: str
    message: str
    details: list[dict[str, str]] | None = None


class ErrorResponse(RelayModel):
    error: ErrorBody = Field(...)
