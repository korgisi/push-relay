"""Stateless sealed relay tokens binding an APNs device token to a server id.

The app registers its APNs token + target server's public `serverId`
(`sha256(PUSH_RELAY_SECRET)`) with the relay and receives an AES-256-GCM sealed
`relayToken`. When the self-hosted server later calls `POST /push` with its
`PUSH_RELAY_SECRET`, the relay unseals the token and verifies the secret's hash
matches the sealed `serverId` without storing any state.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from typing import Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PushEnvironment = Literal["sandbox", "production"]

RELAY_TOKEN_PREFIX = "krg_pt1_"
_TOKEN_AAD = b"krg_pt1"
_KDF_SALT = b"korgi-push-relay-v1"
_KDF_INFO = b"relay-device-token-aead"
_NONCE_BYTES = 12


class InvalidRelayTokenError(Exception):
    """Raised when a relay token is malformed or fails authentication."""


@dataclass(frozen=True)
class SealedDeviceToken:
    device_token: str
    environment: PushEnvironment
    server_id: str
    issued_at: int
    expires_at: int

    def is_expired(self, now: float | None = None) -> bool:
        current = time.time() if now is None else now
        return current >= self.expires_at


def server_id_for_secret(secret: str) -> str:
    """Public identifier of a server, derived from its relay secret."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def verify_server_id(sealed_server_id: str, expected_server_id: str) -> bool:
    """Constant-time check that a relay token belongs to the calling server."""
    return hmac.compare_digest(
        sealed_server_id.lower().encode("ascii"),
        expected_server_id.lower().encode("ascii"),
    )


def derive_aead_key(master_key: str) -> bytes:
    """Derive a 256-bit AES-GCM key from the configured relay master key."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_KDF_SALT,
        info=_KDF_INFO,
    )
    return hkdf.derive(master_key.encode("utf-8"))


def seal_relay_token(
    master_key: str,
    *,
    device_token: str,
    environment: PushEnvironment,
    server_id: str,
    ttl_seconds: int,
    now: float | None = None,
) -> tuple[str, int]:
    """Seal `(device_token, environment, server_id)` into an opaque relay token.

    Returns `(relay_token, expires_at_unix_seconds)`.
    """
    issued_at = int(time.time() if now is None else now)
    expires_at = issued_at + ttl_seconds
    plaintext = json.dumps(
        {
            "t": device_token.lower(),
            "e": environment,
            "s": server_id.lower(),
            "i": issued_at,
            "x": expires_at,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    nonce = os.urandom(_NONCE_BYTES)
    ciphertext = AESGCM(derive_aead_key(master_key)).encrypt(
        nonce, plaintext, _TOKEN_AAD
    )
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).rstrip(b"=").decode("ascii")
    return f"{RELAY_TOKEN_PREFIX}{encoded}", expires_at


def unseal_relay_token(master_key: str, token: str) -> SealedDeviceToken:
    """Decrypt and validate a relay token. Does not check expiry so the caller
    can verify server ownership before reporting expiration."""
    if not token.startswith(RELAY_TOKEN_PREFIX):
        raise InvalidRelayTokenError("Invalid relay token prefix")
    body = token[len(RELAY_TOKEN_PREFIX) :]
    if not body:
        raise InvalidRelayTokenError("Empty relay token")
    padding = "=" * (-len(body) % 4)
    try:
        raw = base64.urlsafe_b64decode(body + padding)
    except (ValueError, TypeError) as exc:
        raise InvalidRelayTokenError("Malformed relay token encoding") from exc
    if len(raw) <= _NONCE_BYTES + 16:
        raise InvalidRelayTokenError("Truncated relay token")
    nonce, ciphertext = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
    try:
        plaintext = AESGCM(derive_aead_key(master_key)).decrypt(
            nonce, ciphertext, _TOKEN_AAD
        )
    except InvalidTag as exc:
        raise InvalidRelayTokenError("Relay token authentication failed") from exc
    try:
        data = json.loads(plaintext.decode("utf-8"))
        device_token = data["t"]
        environment = data["e"]
        server_id = data["s"]
        issued_at = int(data["i"])
        expires_at = int(data["x"])
    except (ValueError, KeyError, TypeError) as exc:
        raise InvalidRelayTokenError("Corrupt relay token payload") from exc
    if (
        not isinstance(device_token, str)
        or not device_token
        or environment not in ("sandbox", "production")
        or not isinstance(server_id, str)
        or len(server_id) != 64
    ):
        raise InvalidRelayTokenError("Invalid relay token claims")
    return SealedDeviceToken(
        device_token=device_token,
        environment=environment,
        server_id=server_id,
        issued_at=issued_at,
        expires_at=expires_at,
    )
