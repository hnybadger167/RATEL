"""Kriptografi Ed25519 untuk Authorization Gateway R.A.T.E.L."""
from __future__ import annotations
import os
import time
import json
import base64
from dataclasses import dataclass, asdict
from typing import Optional
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

KEY_DIR = os.path.join(os.path.expanduser("~"), ".ratel_v2", "keys")
PRIVATE_KEY_PATH = os.path.join(KEY_DIR, "gateway_ed25519")
PUBLIC_KEY_PATH = os.path.join(KEY_DIR, "gateway_ed25519.pub")


@dataclass(frozen=True)
class AuthorizationGrant:
    """Grant otorisasi yang ditandatangani Ed25519, mengikat seluruh konteks eksekusi."""
    target: str
    port: int
    scheme: str
    ssh_target: str
    plugins: tuple[str, ...]
    allow_private: bool
    expiry: int
    nonce: str
    approval_ref: str

    def canonical_bytes(self) -> bytes:
        """Serialisasi kanonis untuk penandatanganan: JSON terurut, tanpa whitespace."""
        data = asdict(self)
        data["plugins"] = list(self.plugins)
        return json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")


class GatewaySigner:
    """Komponen penandatanganan gateway (trusted component) — tidak dikendalikan caller."""

    def __init__(self, private_key: Ed25519PrivateKey):
        self._private_key = private_key

    @classmethod
    def generate_and_persist(cls) -> "GatewaySigner":
        """Menghasilkan key pair baru dan menyimpannya atomik (hanya saat bootstrap pertama)."""
        os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
        private_key = Ed25519PrivateKey.generate()
        tmp_priv = PRIVATE_KEY_PATH + ".tmp"
        tmp_pub = PUBLIC_KEY_PATH + ".tmp"
        with open(tmp_priv, "wb") as f:
            f.write(
                private_key.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
        os.chmod(tmp_priv, 0o600)
        public_key = private_key.public_key()
        with open(tmp_pub, "wb") as f:
            f.write(
                public_key.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            )
        os.replace(tmp_priv, PRIVATE_KEY_PATH)
        os.replace(tmp_pub, PUBLIC_KEY_PATH)
        return cls(private_key)

    @classmethod
    def load(cls) -> "GatewaySigner":
        """Memuat private key yang sudah ada."""
        with open(PRIVATE_KEY_PATH, "rb") as f:
            raw = f.read()
        if len(raw) != 32:
            raise ValueError("Private key Ed25519 tidak valid (panjang bukan 32 byte)")
        private_key = Ed25519PrivateKey.from_private_bytes(raw)
        return cls(private_key)

    def sign_grant(self, grant: AuthorizationGrant) -> str:
        """Menandatangani grant dan mengembalikan token base64url (signature || grant_json)."""
        signature = self._private_key.sign(grant.canonical_bytes())
        payload = base64.urlsafe_b64encode(signature + grant.canonical_bytes()).decode("ascii").rstrip("=")
        return payload

    @property
    def public_key_b64(self) -> str:
        """Public key base64url (dengan padding) untuk distribusi ke Go engine.

        Go memakai base64.URLEncoding (wajib padding); tanpa '=' decoder Go
        menolak dengan 'illegal base64 data'.
        """
        pub = self._private_key.public_key()
        raw = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.urlsafe_b64encode(raw).decode("ascii")


class GrantVerifier:
    """Verifikasi grant di sisi Go engine (direplikasi di Go)."""

    def __init__(self, public_key_b64: str):
        raw = base64.urlsafe_b64decode(public_key_b64 + "==")
        if len(raw) != 32:
            raise ValueError("Public key Ed25519 tidak valid")
        self._public_key = Ed25519PublicKey.from_public_bytes(raw)

    def verify(self, token: str) -> AuthorizationGrant:
        """Memverifikasi token dan mengembalikan grant jika valid."""
        padded = token + "=" * (-len(token) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        if len(decoded) < 64 + 1:
            raise InvalidSignature("Token terlalu pendek")
        signature = decoded[:64]
        grant_bytes = decoded[64:]
        self._public_key.verify(signature, grant_bytes)
        data = json.loads(grant_bytes)
        data["plugins"] = tuple(data.get("plugins", []))
        grant = AuthorizationGrant(**data)
        if grant.expiry < int(time.time()):
            raise InvalidSignature("Grant kadaluwarsa")
        return grant


def get_or_create_signer() -> GatewaySigner:
    """Mendapatkan signer: load jika ada, generate jika belum (bootstrap)."""
    if os.path.exists(PRIVATE_KEY_PATH):
        return GatewaySigner.load()
    return GatewaySigner.generate_and_persist()