"""Tests for RelaySettings validation."""

from __future__ import annotations

import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

from src.settings import RelaySettings

_P256_PEM = (
    ec.generate_private_key(ec.SECP256R1())
    .private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    .decode()
)
_P384_PEM = (
    ec.generate_private_key(ec.SECP384R1())
    .private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    .decode()
)


def base_settings(**overrides: object) -> dict[str, object]:
    return {
        "_env_file": None,
        "relay_secret_key": "r" * 40,
        "apns_key_id": "KEY123",
        "apns_team_id": "TEAM123",
        "apns_private_key": _P256_PEM.replace("\n", "\\n"),
        "apns_topic": "si.korgi.app",
        **overrides,
    }


class TestRelaySettings(unittest.TestCase):
    def test_loads_and_normalizes_pem_and_blocklist(self) -> None:
        settings = RelaySettings(
            **base_settings(blocked_server_ids=" AA11 , bb22 , "),  # type: ignore[arg-type]
        )
        self.assertIn("\n", settings.apns_private_key.get_secret_value())
        self.assertEqual(settings.blocked_servers, frozenset({"aa11", "bb22"}))
        self.assertEqual(settings.token_ttl_seconds, 365 * 24 * 60 * 60)

    def test_rejects_short_relay_secret_key(self) -> None:
        with self.assertRaises(ValidationError):
            RelaySettings(**base_settings(relay_secret_key="too-short"))  # type: ignore[arg-type]

    def test_rejects_empty_malformed_or_wrong_curve_apns_private_key(self) -> None:
        for bad_key in ("   ", "not-a-pem-key", _P384_PEM):
            with self.subTest(bad_key=bad_key[:20]), self.assertRaises(ValidationError):
                RelaySettings(**base_settings(apns_private_key=bad_key))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
