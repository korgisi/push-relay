"""Tests for the APNs HTTP/2 client in the push relay."""

from __future__ import annotations

import json
import logging
import unittest
from unittest.mock import patch

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from src import apns
from src.apns import ApnsClient
from src.main import configure_logging

_KEY = ec.generate_private_key(ec.SECP256R1())
PRIVATE_KEY = _KEY.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
).decode()
PUBLIC_KEY = _KEY.public_key()


class TestApnsClient(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.requests: list[httpx.Request] = []
        self.responses: dict[str, httpx.Response] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            token = request.url.path.rsplit("/", 1)[-1]
            return self.responses.get(token, httpx.Response(200))

        self.http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        self.addAsyncCleanup(self.http_client.aclose)
        self.client = ApnsClient(
            key_id="KEY123",
            team_id="TEAM123",
            private_key=PRIVATE_KEY,
            topic="si.korgi.app",
            http_client=self.http_client,
        )

    def test_provider_token_is_signed_and_reused(self) -> None:
        token = self.client.provider_token(now=1_000)
        self.assertEqual(jwt.get_unverified_header(token)["kid"], "KEY123")
        claims = jwt.decode(token, PUBLIC_KEY, algorithms=["ES256"])
        self.assertEqual(claims, {"iss": "TEAM123", "iat": 1_000})
        self.assertEqual(self.client.provider_token(now=1_000 + 49 * 60), token)
        self.assertNotEqual(self.client.provider_token(now=1_000 + 51 * 60), token)

    async def test_sends_to_matching_environment_with_headers(self) -> None:
        payload = {"aps": {"alert": {"title": "New update"}, "mutable-content": 1}}
        result = await self.client.send("abc123", "sandbox", payload, collapse_id="n1")
        self.assertTrue(result.ok)
        self.assertFalse(result.dead)

        request = self.requests[0]
        self.assertEqual(
            str(request.url), "https://api.sandbox.push.apple.com/3/device/abc123"
        )
        self.assertEqual(request.headers["apns-topic"], "si.korgi.app")
        self.assertEqual(request.headers["apns-push-type"], "alert")
        self.assertEqual(request.headers["apns-collapse-id"], "n1")
        self.assertTrue(request.headers["authorization"].startswith("bearer "))
        self.assertEqual(json.loads(request.content), payload)

        await self.client.send("abc123", "production", payload)
        self.assertEqual(self.requests[1].url.host, "api.push.apple.com")

    async def test_unregistered_and_bad_tokens_are_dead(self) -> None:
        self.responses = {
            "gone": httpx.Response(410, json={"reason": "Unregistered"}),
            "bad": httpx.Response(400, json={"reason": "BadDeviceToken"}),
            "topic": httpx.Response(400, json={"reason": "DeviceTokenNotForTopic"}),
            "big": httpx.Response(413, json={"reason": "PayloadTooLarge"}),
            "busy": httpx.Response(429, json={"reason": "TooManyRequests"}),
        }
        payload = {"aps": {"alert": {"title": "T"}}}
        dead = {
            token: (await self.client.send(token, "production", payload)).dead
            for token in self.responses
        }
        self.assertEqual(
            dead,
            {
                "gone": True,
                "bad": True,
                "topic": True,
                "big": False,
                "busy": False,
            },
        )

    async def test_expired_provider_token_is_renewed(self) -> None:
        first = self.client.provider_token()
        self.responses = {
            "abc": httpx.Response(403, json={"reason": "ExpiredProviderToken"})
        }
        result = await self.client.send(
            "abc", "production", {"aps": {"alert": {"title": "T"}}}
        )
        self.assertEqual((result.status, result.reason), (403, "ExpiredProviderToken"))
        with patch.object(apns.time, "time", return_value=10.0):
            self.assertNotEqual(self.client.provider_token(), first)

    async def test_network_errors_and_unknown_environment_never_raise_or_log_payload(
        self,
    ) -> None:
        def fail(_request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("apns unreachable")

        async with httpx.AsyncClient(transport=httpx.MockTransport(fail)) as failing:
            client = ApnsClient(
                key_id="KEY123",
                team_id="TEAM123",
                private_key=PRIVATE_KEY,
                topic="si.korgi.app",
                http_client=failing,
            )
            secret_payload = {
                "aps": {"alert": {"title": "SUPER_SECRET_PAYLOAD_CANARY"}}
            }
            with self.assertLogs("src.apns", level="WARNING") as logs:
                result = await client.send("deadbeef" * 8, "production", secret_payload)
        self.assertEqual((result.ok, result.dead, result.status), (False, False, 0))
        joined = "\n".join(logs.output)
        self.assertNotIn("SUPER_SECRET_PAYLOAD_CANARY", joined)
        self.assertNotIn("deadbeef", joined)

        unknown = await self.client.send("abc", "staging", {"aps": {}})
        self.assertEqual((unknown.ok, unknown.dead, unknown.status), (False, False, 0))

    async def test_successful_send_never_logs_device_token_or_payload(self) -> None:
        token = "cafebabe" * 8
        canary = "SUCCESS_PAYLOAD_PRIVACY_CANARY"
        records: list[str] = []

        class Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(self.format(record))

        root_logger = logging.getLogger()
        prev_level = root_logger.level
        prev_handlers = list(root_logger.handlers)
        handler = Capture()
        try:
            configure_logging("debug")
            root_logger.setLevel(logging.DEBUG)
            root_logger.addHandler(handler)
            result = await self.client.send(
                token, "production", {"aps": {"alert": {"title": canary}}}
            )
        finally:
            root_logger.handlers[:] = prev_handlers
            root_logger.setLevel(prev_level)

        self.assertTrue(result.ok)
        self.assertGreaterEqual(logging.getLogger("httpx").level, logging.WARNING)
        self.assertGreaterEqual(logging.getLogger("httpcore").level, logging.WARNING)
        joined = "\n".join(records)
        self.assertNotIn(token, joined)
        self.assertNotIn(canary, joined)

    async def test_malformed_signing_key_returns_apns_failure_instead_of_raising(
        self,
    ) -> None:
        broken = ApnsClient(
            key_id="KEY123",
            team_id="TEAM123",
            private_key="not-a-valid-pem",
            topic="si.korgi.app",
            http_client=self.http_client,
        )
        with self.assertLogs("src.apns", level="WARNING"):
            result = await broken.send("abc123", "production", {"aps": {}})
        self.assertEqual((result.ok, result.dead, result.status), (False, False, 0))
        self.assertIsNotNone(result.reason)


if __name__ == "__main__":
    unittest.main()
