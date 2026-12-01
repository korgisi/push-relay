"""Tests for stateless sealed relay tokens."""

from __future__ import annotations

import unittest

from src.tokens import (
    RELAY_TOKEN_PREFIX,
    InvalidRelayTokenError,
    seal_relay_token,
    server_id_for_secret,
    unseal_relay_token,
    verify_server_id,
)

MASTER_KEY = "k" * 40
DEVICE_TOKEN = "AB" * 32
SERVER_SECRET = "super-secret-server-key-1234"
SERVER_ID = server_id_for_secret(SERVER_SECRET)


class TestRelayTokens(unittest.TestCase):
    def test_seal_and_unseal_round_trip(self) -> None:
        token, expires_at = seal_relay_token(
            MASTER_KEY,
            device_token=DEVICE_TOKEN,
            environment="sandbox",
            server_id=SERVER_ID.upper(),
            ttl_seconds=3600,
            now=1_000,
        )
        self.assertTrue(token.startswith(RELAY_TOKEN_PREFIX))
        self.assertEqual(expires_at, 4_600)

        sealed = unseal_relay_token(MASTER_KEY, token)
        self.assertEqual(sealed.device_token, DEVICE_TOKEN.lower())
        self.assertEqual(sealed.environment, "sandbox")
        self.assertEqual(sealed.server_id, SERVER_ID)
        self.assertEqual(sealed.issued_at, 1_000)
        self.assertEqual(sealed.expires_at, 4_600)
        self.assertFalse(sealed.is_expired(now=4_599))
        self.assertTrue(sealed.is_expired(now=4_600))

    def test_verify_server_id_matches_and_rejects_other_secrets(self) -> None:
        other_id = server_id_for_secret("another-server-secret-5678")
        self.assertTrue(verify_server_id(SERVER_ID, SERVER_ID.upper()))
        self.assertFalse(verify_server_id(SERVER_ID, other_id))

    def test_wrong_master_key_fails(self) -> None:
        token, _ = seal_relay_token(
            MASTER_KEY,
            device_token=DEVICE_TOKEN,
            environment="production",
            server_id=SERVER_ID,
            ttl_seconds=3600,
        )
        with self.assertRaises(InvalidRelayTokenError):
            unseal_relay_token("x" * 40, token)

    def test_tampered_and_malformed_tokens_fail(self) -> None:
        token, _ = seal_relay_token(
            MASTER_KEY,
            device_token=DEVICE_TOKEN,
            environment="production",
            server_id=SERVER_ID,
            ttl_seconds=3600,
        )
        head = len(RELAY_TOKEN_PREFIX)
        tampered = (
            token[:head] + ("A" if token[head] != "A" else "B") + token[head + 1 :]
        )
        for bad in (
            "",
            "not-a-token",
            RELAY_TOKEN_PREFIX,
            f"{RELAY_TOKEN_PREFIX}!!!",
            f"{RELAY_TOKEN_PREFIX}AAAA",
            tampered,
        ):
            with self.subTest(bad=bad), self.assertRaises(InvalidRelayTokenError):
                unseal_relay_token(MASTER_KEY, bad)


if __name__ == "__main__":
    unittest.main()
