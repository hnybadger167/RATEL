"""Pengujian Authorization Gateway Ed25519, scope, sanitizer, audit, dan engine gate."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ratel.intelligence.hermes_adapter import HermesAdapter
from ratel.integrations.nightcrawler import (
    SEMUA_PLUGIN,
    AdapterGoHunter,
    _target_privat,
    _uraikan_target,
)
from ratel.security.audit import catat_audit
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
        nonce="nonce-uji-0123456789abcdef",
        approval_ref="approval-uji",
    )
    data.update(overrides)
    return AuthorizationGrant(**data)


def _siapkan_home_gateway(tmp: Path, signer: GatewaySigner) -> Path:
    keys_dir = tmp / ".ratel_v2" / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    (keys_dir / "gateway_ed25519.pub").write_text(signer.public_key_b64, encoding="utf-8")
    return tmp


def _jalankan_engine(args: list[str], home: Path | None = None, env_tambahan: dict | None = None, timeout: int = 20):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("RATEL_GRANT") and k != "RATEL_GATEWAY_PUBKEY"
    }
    if home is not None:
        env["HOME"] = str(home)
    if env_tambahan:
        env.update(env_tambahan)
    return subprocess.run(
        [str(ENGINE_BINARY), *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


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


@unittest.skipUnless(ENGINE_BINARY.is_file(), "binary nc-engine tidak tersedia")
class TestEngineGatewayGate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.signer = GatewaySigner(Ed25519PrivateKey.generate())
        _siapkan_home_gateway(self.home, self.signer)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _token(self, **overrides) -> str:
        defaults = dict(
            target="127.0.0.1",
            port=443,
            scheme="https",
            ssh_target="",
            plugins=("exposure",),
            allow_private=True,
        )
        defaults.update(overrides)
        return self.signer.sign_grant(_build_grant(**defaults))

    def test_engine_menolak_tanpa_grant(self) -> None:
        res = _jalankan_engine(["-t", "127.0.0.1", "-plugins", "recon"], home=self.home)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("grant token", res.stderr)

    def test_engine_menolak_token_palsu(self) -> None:
        res = _jalankan_engine(
            ["-t", "127.0.0.1", "-plugins", "recon"],
            home=self.home,
            env_tambahan={"RATEL_GRANT_TOKEN": "token-palsu-sekali"},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("verifikasi grant gagal", res.stderr)

    def test_engine_menolak_tanpa_public_key(self) -> None:
        home_kosong = Path(self._tmp.name) / "kosong"
        home_kosong.mkdir()
        res = _jalankan_engine(
            ["-t", "127.0.0.1", "-plugins", "exposure"],
            home=home_kosong,
            env_tambahan={"RATEL_GRANT_TOKEN": self._token()},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("public key gateway", res.stderr)

    def test_engine_menolak_target_tidak_cocok(self) -> None:
        token = self._token(target="example.com")
        res = _jalankan_engine(
            ["-t", "127.0.0.1", "-plugins", "exposure"],
            home=self.home,
            env_tambahan={"RATEL_GRANT_TOKEN": token},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("tidak cocok", res.stderr)

    def test_engine_menolak_plugin_di_luar_grant(self) -> None:
        token = self._token(plugins=("exposure", "recon"))
        res = _jalankan_engine(
            ["-t", "127.0.0.1", "-plugins", "exposure"],
            home=self.home,
            env_tambahan={"RATEL_GRANT_TOKEN": token},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("plugin", res.stderr)

    def test_engine_menolak_loopback_tanpa_allow_private(self) -> None:
        token = self._token(allow_private=False)
        res = _jalankan_engine(
            ["-t", "127.0.0.1", "-plugins", "exposure"],
            home=self.home,
            env_tambahan={"RATEL_GRANT_TOKEN": token},
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("privat", res.stderr)

    def test_engine_menolak_replay_nonce(self) -> None:
        token = self._token()
        args = ["-t", "127.0.0.1", "-plugins", "exposure"]
        pertama = _jalankan_engine(args, home=self.home, env_tambahan={"RATEL_GRANT_TOKEN": token})
        self.assertEqual(pertama.returncode, 0, msg=pertama.stderr)
        kedua = _jalankan_engine(args, home=self.home, env_tambahan={"RATEL_GRANT_TOKEN": token})
        self.assertNotEqual(kedua.returncode, 0)
        self.assertIn("replay", kedua.stderr)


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


class TestAdapterGrant(unittest.TestCase):
    def test_uraikan_target(self) -> None:
        self.assertEqual(_uraikan_target("example.com"), ("example.com", 443, "https"))
        self.assertEqual(_uraikan_target("example.com:8443"), ("example.com", 8443, "https"))
        self.assertEqual(
            _uraikan_target("http://example.com:8080/x"), ("example.com", 8080, "http")
        )

    def test_target_privat(self) -> None:
        for host in ("127.0.0.1", "10.1.2.3", "192.168.0.5", "localhost", "db.internal"):
            self.assertTrue(_target_privat(host), host)
        for host in ("example.com", "8.8.8.8", "93.184.216.34"):
            self.assertFalse(_target_privat(host), host)

    def test_grant_plugin_lengkap_bila_tanpa_daftar(self) -> None:
        grant = AdapterGoHunter._build_grant(
            None, target="example.com", port=443, scheme="https",
            ssh_target="", plugins=None, allow_private=False,
        )
        self.assertEqual(set(grant.plugins), set(SEMUA_PLUGIN))
        self.assertGreaterEqual(len(grant.nonce), 16)
        self.assertEqual(grant.target, "example.com")


class TestSanitizer(unittest.TestCase):
    def test_redaksi_rahasia(self) -> None:
        token_palsu = "sk-" + "a" * 24
        teks = sanitasi_teks_bukti(f"DB_PASSWORD=rahasia123 dan {token_palsu}")
        self.assertNotIn("rahasia123", teks)
        self.assertNotIn(token_palsu, teks)
        self.assertIn("DB_PASSWORD=[REDACTED", teks)

    def test_tanpa_sidik_jari_hash(self) -> None:
        teks = sanitasi_teks_bukti("API_KEY=rahasia-sekali")
        self.assertIn("[REDACTED:len=", teks)
        self.assertNotIn("sha256", teks)

    def test_bearer_dan_userinfo_diredaksi(self) -> None:
        teks = sanitasi_teks_bukti(
            "Authorization: Bearer abcdefghijklmnop1234567890 url https://user:sandi@example.com/x"
        )
        self.assertNotIn("abcdefghijklmnop1234567890", teks)
        self.assertNotIn("sandi@", teks)
        self.assertIn("Authorization: Bearer [REDACTED]", teks)

    def test_tanpa_karang_confidence(self) -> None:
        row = {"level": "high", "evidence": "API_KEY=abc123", "title": "Uji", "tags": ["x"]}
        out = sanitasi_finding(row)
        self.assertEqual(out["level"], "HIGH")
        self.assertNotIn("abc123", out["evidence"])
        self.assertNotIn("confidence", out)
        self.assertNotIn("verification_status", out)


class TestAudit(unittest.TestCase):
    def test_audit_append_dan_izin_berkas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"HOME": tmp}):
            catat_audit("uji_kejadian", target="example.com", jumlah=2)
            path = Path(tmp) / ".ratel_v2" / "audit.jsonl"
            self.assertTrue(path.is_file())
            baris = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(baris), 1)
            rec = json.loads(baris[0])
            self.assertEqual(rec["event"], "uji_kejadian")
            self.assertEqual(rec["target"], "example.com")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)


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
