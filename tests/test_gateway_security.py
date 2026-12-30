"""Pengujian Authorization Gateway Ed25519, scope, sanitizer, dan engine gate."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ratel.intelligence.hermes_adapter import HermesAdapter
from ratel.security.crypto import AuthorizationGrant, GatewaySigner, GrantVerifier
from ratel.security.sanitizer import sanitasi_finding, sanitasi_teks_bukti
from ratel.security.scope import (
    ScopeViolationError,
    validasi_path_karantina,
    validasi_ssh_target,
    validasi_target_scan,
)

ROOT = Path(__file__).resolve().parents[1]
ENGINE_BINARY = ROOT / "bin" / "nc-engine"


def _build_grant(**overrides) -> AuthorizationGrant:
    data = dict(
        target="example.com",
        port=443,
        scheme="https",
        ssh_target="",
        plugins=("recon", "exposure"),
        allow_private=True,
        expiry=int(time.time()) + 300,
        nonce="nonce-uji",
        approval_ref="approval-uji",
    )
    data.update(overrides)
    return AuthorizationGrant(**data)


class TestAuthorizationGrant(unittest.TestCase):
    def setUp(self) -> None:
        self.signer = GatewaySigner(Ed25519PrivateKey.generate())

    def test_public_key_padded_untuk_go(self) -> None:
        pub = self.signer.public_key_b64
        self.assertEqual(len(pub), 44)
        self.assertTrue(pub.endswith("="))
        self.assertEqual(len(base64.urlsafe_b64decode(pub)), 32)

    def test_sign_verify_roundtrip(self) -> None:
        grant = _build_grant()
        token = self.signer.sign_grant(grant)
        verified = GrantVerifier(self.signer.public_key_b64).verify(token)
        self.assertEqual(verified, grant)

    def test_tampered_token_ditolak(self) -> None:
        token = self.signer.sign_grant(_build_grant())
        raw = bytearray(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
        raw[70] ^= 0xFF
        tampered = base64.urlsafe_b64encode(bytes(raw)).decode("ascii").rstrip("=")
        with self.assertRaises(InvalidSignature):
            GrantVerifier(self.signer.public_key_b64).verify(tampered)

    def test_expired_grant_ditolak(self) -> None:
        token = self.signer.sign_grant(_build_grant(expiry=int(time.time()) - 5))
        with self.assertRaises(InvalidSignature):
            GrantVerifier(self.signer.public_key_b64).verify(token)

    def test_wrong_key_ditolak(self) -> None:
        token = self.signer.sign_grant(_build_grant())
        other = GatewaySigner(Ed25519PrivateKey.generate())
        with self.assertRaises(InvalidSignature):
            GrantVerifier(other.public_key_b64).verify(token)


class TestEngineGatewayGate(unittest.TestCase):
    @unittest.skipUnless(ENGINE_BINARY.is_file(), "binary nc-engine tidak tersedia")
    def test_engine_menolak_tanpa_grant(self) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("RATEL_GRANT") and k != "RATEL_GATEWAY_PUBKEY"}
        res = subprocess.run(
            [str(ENGINE_BINARY), "-t", "127.0.0.1", "-plugins", "recon"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("grant token", res.stderr)

    @unittest.skipUnless(ENGINE_BINARY.is_file(), "binary nc-engine tidak tersedia")
    def test_engine_menolak_token_palsu(self) -> None:
        signer = GatewaySigner(Ed25519PrivateKey.generate())
        env = dict(os.environ)
        env["RATEL_GRANT_TOKEN"] = "token-palsu-sekali"
        env["RATEL_GATEWAY_PUBKEY"] = signer.public_key_b64
        res = subprocess.run(
            [str(ENGINE_BINARY), "-t", "127.0.0.1", "-plugins", "recon"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("verifikasi grant gagal", res.stderr)


class TestScopeValidation(unittest.TestCase):
    def test_target_valid_dan_ilegal(self) -> None:
        self.assertEqual(validasi_target_scan("example.com"), "example.com")
        self.assertEqual(validasi_target_scan("https://example.com/path"), "https://example.com/path")
        for bad in ("", "example.com;rm -rf /", "-example.com", "exa mple.com"):
            with self.assertRaises(ScopeViolationError, msg=bad):
                validasi_target_scan(bad)
        with self.assertRaises(ScopeViolationError):
            validasi_target_scan("169.254.169.254")

    def test_ssh_allowlist_fail_closed(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "RATEL_ALLOWED_SSH_HOSTS"}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(validasi_ssh_target(""), "")
            with self.assertRaises(ScopeViolationError):
                validasi_ssh_target("root@host.example")
        with patch.dict(os.environ, {"RATEL_ALLOWED_SSH_HOSTS": "host.example"}, clear=False):
            self.assertEqual(validasi_ssh_target("root@host.example"), "root@host.example")
            with self.assertRaises(ScopeViolationError):
                validasi_ssh_target("root@other.example")
            with self.assertRaises(ScopeViolationError):
                validasi_ssh_target("-oProxyCommand=id@host.example")

    def test_path_karantina(self) -> None:
        self.assertEqual(validasi_path_karantina("/var/www/html/x.php"), "/var/www/html/x.php")
        for bad in ("/etc/passwd", "/var/www/../etc/passwd", "relative.php", "/var/www/x\n.php"):
            with self.assertRaises(ScopeViolationError, msg=bad):
                validasi_path_karantina(bad)


class TestSanitizer(unittest.TestCase):
    def test_redaksi_rahasia(self) -> None:
        teks = sanitasi_teks_bukti("DB_PASSWORD=rahasia123 dan sk-abcdefghijklmnopqrstuvwx")
        self.assertNotIn("rahasia123", teks)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwx", teks)
        self.assertIn("DB_PASSWORD=[REDACTED", teks)

    def test_tanpa_karang_confidence(self) -> None:
        row = {"level": "high", "evidence": "API_KEY=abc123", "title": "Uji", "tags": ["x"]}
        out = sanitasi_finding(row)
        self.assertEqual(out["level"], "HIGH")
        self.assertNotIn("abc123", out["evidence"])
        self.assertNotIn("confidence", out)
        self.assertNotIn("verification_status", out)


class TestHermesEndpointGuard(unittest.TestCase):
    def test_http_remote_ditolak_https_dan_loopback_diterima(self) -> None:
        with patch.dict(os.environ, {"NC_AI_ENDPOINT": "http://example.com/v1"}, clear=False):
            with patch.object(HermesAdapter, "_load_state", return_value={}):
                with self.assertRaises(ValueError):
                    HermesAdapter()
        for endpoint in ("https://ai.spacehost.co.id/v1", "http://127.0.0.1:11434/v1/chat/completions"):
            with patch.dict(os.environ, {"NC_AI_ENDPOINT": endpoint}, clear=False):
                with patch.object(HermesAdapter, "_load_state", return_value={}):
                    adapter = HermesAdapter()
            self.assertTrue(adapter.endpoint.endswith("/chat/completions"))


if __name__ == "__main__":
    unittest.main()
