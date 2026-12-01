"""HTTP tests for the stateless push relay service."""

from __future__ import annotations

import logging
import unittest
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from src.apns import ApnsClient, ApnsResult
from src.app import create_app
from src.rate_limit import SlidingWindowLimiter
from src.settings import RelaySettings
from src.tokens import seal_relay_token, server_id_for_secret

MASTER_KEY = "m" * 40
SERVER_SECRET = "my-self-hosted-server-secret-value"
SERVER_ID = server_id_for_secret(SERVER_SECRET)
OTHER_SECRET = "other-self-hosted-server-secret-val"
OTHER_SERVER_ID = server_id_for_secret(OTHER_SECRET)
APNS_DEVICE_TOKEN = "a1b2c3d4" * 8
APNS_PRIVATE_KEY_PEM = (
    ec.generate_private_key(ec.SECP256R1())
    .private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    .decode()
)


class FakeApnsClient(ApnsClient):
    def __init__(self) -> None:
        self.sent: list[tuple[str, str, dict[str, Any], str | None]] = []
        self.next_result: ApnsResult = ApnsResult(status=200)
        self.raise_exc: Exception | None = None

    async def send(
        self,
        device_token: str,
        environment: str,
        payload: dict[str, Any],
        *,
        collapse_id: str | None = None,
    ) -> ApnsResult:
        if self.raise_exc is not None:
            raise self.raise_exc
        self.sent.append((device_token, environment, payload, collapse_id))
        return self.next_result

    async def aclose(self) -> None:
        return None


def make_settings(**overrides: object) -> RelaySettings:
    return RelaySettings(
        _env_file=None,
        relay_secret_key=MASTER_KEY,
        apns_key_id="KEY123",
        apns_team_id="TEAM123",
        apns_private_key=APNS_PRIVATE_KEY_PEM,
        apns_topic="si.korgi.app",
        **overrides,  # type: ignore[arg-type]
    )


class TestPushRelayApp(unittest.TestCase):
    def setUp(self) -> None:
        self.apns = FakeApnsClient()
        self.settings = make_settings()
        self.app = create_app(
            self.settings, apns_client=self.apns, limiter=SlidingWindowLimiter()
        )
        self.client = TestClient(self.app, raise_server_exceptions=False)

    def _register(
        self,
        *,
        device_token: str = APNS_DEVICE_TOKEN,
        environment: str = "production",
        server_id: str = SERVER_ID,
    ) -> str:
        res = self.client.post(
            "/register",
            json={
                "deviceToken": device_token,
                "environment": environment,
                "serverId": server_id,
            },
        )
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()
        self.assertIn("relayToken", body)
        self.assertIn("expiresAt", body)
        return body["relayToken"]

    def test_healthz(self) -> None:
        res = self.client.get("/healthz")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {"status": "ok"})

    def test_register_and_push_round_trip(self) -> None:
        relay_token = self._register(environment="sandbox")
        payload = {
            "kind": "reply_ready",
            "chatId": "c1",
            "runId": "r1",
            "encrypted": "ciphertext-blob",
            "aps": {
                "alert": {"title": "Your reply is ready"},
                "sound": "default",
                "mutable-content": 1,
                "thread-id": "c1",
            },
        }
        res = self.client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={"token": relay_token, "payload": payload, "collapseId": "r1"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(
            res.json(), {"ok": True, "dead": False, "status": 200, "reason": None}
        )
        self.assertEqual(
            self.apns.sent, [(APNS_DEVICE_TOKEN, "sandbox", payload, "r1")]
        )

    def test_push_requires_valid_bearer_secret(self) -> None:
        relay_token = self._register()
        body = {"token": relay_token, "payload": {"aps": {"alert": {"title": "Hi"}}}}
        for headers in (
            {},
            {"Authorization": "Basic abc"},
            {"Authorization": "Bearer short"},
        ):
            res = self.client.post("/push", headers=headers, json=body)
            self.assertEqual(res.status_code, 401)
            self.assertEqual(res.json()["error"]["code"], "unauthorized")

    def test_push_rejects_token_bound_to_another_server(self) -> None:
        relay_token = self._register(server_id=SERVER_ID)
        res = self.client.post(
            "/push",
            headers={"Authorization": f"Bearer {OTHER_SECRET}"},
            json={"token": relay_token, "payload": {"aps": {"alert": {"title": "Hi"}}}},
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["error"]["code"], "forbidden")
        self.assertEqual(self.apns.sent, [])

    def test_push_rejects_tampered_or_raw_tokens(self) -> None:
        for bad in (APNS_DEVICE_TOKEN, "krg_pt1_tampered_token_value"):
            res = self.client.post(
                "/push",
                headers={"Authorization": f"Bearer {SERVER_SECRET}"},
                json={"token": bad, "payload": {"aps": {"alert": {"title": "Hi"}}}},
            )
            self.assertEqual(res.status_code, 400)
            self.assertEqual(res.json()["error"]["code"], "invalid_token")

    def test_expired_relay_token_is_reported_dead_only_to_owner(self) -> None:
        expired_token, _ = seal_relay_token(
            MASTER_KEY,
            device_token=APNS_DEVICE_TOKEN,
            environment="production",
            server_id=SERVER_ID,
            ttl_seconds=10,
            now=1_000,
        )
        # Another server gets 403, not dead, so it cannot probe tokens.
        other_res = self.client.post(
            "/push",
            headers={"Authorization": f"Bearer {OTHER_SECRET}"},
            json={
                "token": expired_token,
                "payload": {"aps": {"alert": {"title": "Hi"}}},
            },
        )
        self.assertEqual(other_res.status_code, 403)

        owner_res = self.client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={
                "token": expired_token,
                "payload": {"aps": {"alert": {"title": "Hi"}}},
            },
        )
        self.assertEqual(owner_res.status_code, 200)
        self.assertEqual(
            owner_res.json(),
            {
                "ok": False,
                "dead": True,
                "status": 410,
                "reason": "ExpiredRelayToken",
            },
        )
        self.assertEqual(self.apns.sent, [])

    def test_apns_dead_token_and_upstream_failure_are_relayed(self) -> None:
        relay_token = self._register()
        self.apns.next_result = ApnsResult(status=410, reason="Unregistered")
        dead_res = self.client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={"token": relay_token, "payload": {"aps": {"alert": {"title": "Hi"}}}},
        )
        self.assertEqual(dead_res.status_code, 200)
        self.assertEqual(
            dead_res.json(),
            {"ok": False, "dead": True, "status": 410, "reason": "Unregistered"},
        )

        self.apns.next_result = ApnsResult(status=0, reason="ConnectError")
        down_res = self.client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={"token": relay_token, "payload": {"aps": {"alert": {"title": "Hi"}}}},
        )
        self.assertEqual(down_res.status_code, 502)
        self.assertEqual(
            down_res.json(),
            {"ok": False, "dead": False, "status": 0, "reason": "ConnectError"},
        )

    def test_payload_validation_enforces_aps_and_size_limit(self) -> None:
        relay_token = self._register()
        missing_aps = self.client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={"token": relay_token, "payload": {"kind": "reply_ready"}},
        )
        self.assertEqual(missing_aps.status_code, 400)
        self.assertEqual(missing_aps.json()["error"]["code"], "validation_error")

        oversized = self.client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={
                "token": relay_token,
                "payload": {"aps": {"alert": {"title": "x"}}, "encrypted": "a" * 4200},
            },
        )
        self.assertEqual(oversized.status_code, 400)
        self.assertEqual(oversized.json()["error"]["code"], "validation_error")

        # Non-ASCII payload: 700 'é' chars is >4200 bytes when ASCII-escaped,
        # but ~1400 bytes in UTF-8 as sent to APNs — must be accepted.
        utf8_ok = self.client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={
                "token": relay_token,
                "payload": {"aps": {"alert": {"title": "é" * 700}}},
            },
        )
        self.assertEqual(utf8_ok.status_code, 200)

    def test_blocked_server_is_rejected_on_register_and_push(self) -> None:
        relay_token = self._register()
        blocked_app = create_app(
            make_settings(blocked_server_ids=SERVER_ID),
            apns_client=self.apns,
            limiter=SlidingWindowLimiter(),
        )
        client = TestClient(blocked_app)

        reg = client.post(
            "/register",
            json={
                "deviceToken": APNS_DEVICE_TOKEN,
                "environment": "production",
                "serverId": SERVER_ID,
            },
        )
        self.assertEqual(reg.status_code, 403)
        self.assertEqual(reg.json()["error"]["code"], "server_blocked")

        push = client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={"token": relay_token, "payload": {"aps": {"alert": {"title": "Hi"}}}},
        )
        self.assertEqual(push.status_code, 403)
        self.assertEqual(push.json()["error"]["code"], "server_blocked")

    def test_rate_limits_register_and_push(self) -> None:
        app = create_app(
            make_settings(
                register_rate_limit_per_minute=2,
                push_rate_limit_per_server_per_minute=3,
                push_rate_limit_per_device_per_minute=2,
            ),
            apns_client=self.apns,
            limiter=SlidingWindowLimiter(),
        )
        client = TestClient(app)
        headers = {"fly-client-ip": "203.0.113.10"}

        tokens = []
        for _ in range(2):
            r = client.post(
                "/register",
                headers=headers,
                json={
                    "deviceToken": APNS_DEVICE_TOKEN,
                    "environment": "production",
                    "serverId": SERVER_ID,
                },
            )
            self.assertEqual(r.status_code, 200)
            tokens.append(r.json()["relayToken"])

        limited_reg = client.post(
            "/register",
            headers=headers,
            json={
                "deviceToken": APNS_DEVICE_TOKEN,
                "environment": "production",
                "serverId": SERVER_ID,
            },
        )
        self.assertEqual(limited_reg.status_code, 429)
        self.assertIn("retry-after", limited_reg.headers)

        # Device limit is 2 per minute.
        for _ in range(2):
            r = client.post(
                "/push",
                headers={"Authorization": f"Bearer {SERVER_SECRET}"},
                json={
                    "token": tokens[0],
                    "payload": {"aps": {"alert": {"title": "Hi"}}},
                },
            )
            self.assertEqual(r.status_code, 200)

        limited_device = client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={"token": tokens[0], "payload": {"aps": {"alert": {"title": "Hi"}}}},
        )
        self.assertEqual(limited_device.status_code, 429)
        self.assertIn("retry-after", limited_device.headers)

        # Register a second device from another IP, hit server limit (3/min: 2 + 1 already used).
        r2 = client.post(
            "/register",
            headers={"fly-client-ip": "203.0.113.11"},
            json={
                "deviceToken": "f0e1d2c3" * 8,
                "environment": "production",
                "serverId": SERVER_ID,
            },
        )
        self.assertEqual(r2.status_code, 200)
        limited_server = client.post(
            "/push",
            headers={"Authorization": f"Bearer {SERVER_SECRET}"},
            json={
                "token": r2.json()["relayToken"],
                "payload": {"aps": {"alert": {"title": "Hi"}}},
            },
        )
        self.assertEqual(limited_server.status_code, 429)

    def test_never_logs_payload_tokens_or_secrets(self) -> None:
        canary_payload = "TOP_SECRET_CHAT_MESSAGE_CANARY"
        canary_encrypted = "TOP_SECRET_ENCRYPTED_BLOB_CANARY"
        relay_token = self._register()

        records: list[str] = []

        class Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(self.format(record))

        root_logger = logging.getLogger()
        handler = Capture()
        prev_level = root_logger.level
        root_logger.setLevel(logging.DEBUG)
        root_logger.addHandler(handler)
        try:
            # 1. Normal push
            self.client.post(
                "/push",
                headers={"Authorization": f"Bearer {SERVER_SECRET}"},
                json={
                    "token": relay_token,
                    "payload": {
                        "aps": {"alert": {"title": canary_payload}},
                        "encrypted": canary_encrypted,
                    },
                },
            )
            # 2. Validation error (missing aps) — response and logs must not echo input
            val_res = self.client.post(
                "/push",
                headers={"Authorization": f"Bearer {SERVER_SECRET}"},
                json={
                    "token": relay_token,
                    "payload": {
                        "secret": canary_payload,
                        "encrypted": canary_encrypted,
                    },
                },
            )
            self.assertNotIn(canary_payload, val_res.text)
            self.assertNotIn(canary_encrypted, val_res.text)
            # 3. Unhandled exception inside APNs send
            self.apns.raise_exc = RuntimeError(f"boom {canary_payload}")
            err_res = self.client.post(
                "/push",
                headers={"Authorization": f"Bearer {SERVER_SECRET}"},
                json={
                    "token": relay_token,
                    "payload": {
                        "aps": {"alert": {"title": canary_payload}},
                        "encrypted": canary_encrypted,
                    },
                },
            )
            self.assertEqual(err_res.status_code, 500)
            self.assertNotIn(canary_payload, err_res.text)
        finally:
            root_logger.removeHandler(handler)
            root_logger.setLevel(prev_level)

        all_logs = "\n".join(records)
        for forbidden in (
            canary_payload,
            canary_encrypted,
            APNS_DEVICE_TOKEN,
            relay_token,
            SERVER_SECRET,
        ):
            self.assertNotIn(forbidden, all_logs)


if __name__ == "__main__":
    unittest.main()
