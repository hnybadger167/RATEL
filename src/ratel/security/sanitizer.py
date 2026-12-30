"""Sanitasi bukti temuan (evidence sanitizer) untuk R.A.T.E.L.

Menyanitasi string secara rekursif dan menyensor nilai rahasia tanpa
menyisakan sidik jari (hash) dari nilai rahasia tersebut. Modul ini TIDAK
mengarang nilai confidence atau verification: keduanya tidak ada pada kontrak
aktual sehingga tidak ditambahkan.
"""

from __future__ import annotations

import re
from typing import Any

_LEVEL_VALID = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

_KEY_VAL_SECRET_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|KEY|TOKEN|AUTH|DSN|CREDENTIAL|PRIVATE)[A-Z0-9_]*)"
    r"\s*([:=])\s*([^\s,;\"']+|\"[^\"]*\"|'[^']*')"
)
_AUTH_SCHEME_HEADER_RE = re.compile(
    r"(?i)\b((?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic|Token|Digest))\s+[A-Za-z0-9._~+/=-]{8,}"
)
_STANDALONE_BEARER_RE = re.compile(
    r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]{16,}"
)
_URL_USERINFO_RE = re.compile(r"(://[^/\s:@]+:)([^/\s@]+)(@)")
_BEARER_OR_KEY_RE = re.compile(
    r"\b(sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}"
    r"|eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b"
)


def _redaksi(secret_val: str) -> str:
    clean = secret_val.strip("\"'")
    if not clean or clean.startswith("[REDACTED"):
        return "[REDACTED]"
    # Hanya panjang; tanpa hash agar tidak menjadi oracle pembanding rahasia.
    return f"[REDACTED:len={len(clean)}]"


def sanitasi_teks_bukti(teks: str, max_len: int = 240) -> str:
    """Menyensor nilai rahasia pada teks bukti tanpa menghilangkan konteksnya."""
    if not teks:
        return ""

    def _repl_kv(match: re.Match[str]) -> str:
        key, sep, val = match.group(1), match.group(2), match.group(3)
        if val.strip("\"'").startswith("[REDACTED") or val.strip("\"'").lower() in {"bearer", "basic", "token", "digest"}:
            return match.group(0)
        return f"{key}{sep}{_redaksi(val)}"

    sanitized = _AUTH_SCHEME_HEADER_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", teks)
    sanitized = _STANDALONE_BEARER_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", sanitized)
    sanitized = _URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}[REDACTED]{m.group(3)}", sanitized)
    sanitized = _KEY_VAL_SECRET_RE.sub(_repl_kv, sanitized)
    sanitized = _BEARER_OR_KEY_RE.sub(lambda m: _redaksi(m.group(1)), sanitized)
    sanitized = sanitized.replace("\r", " ").replace("\n", " ").strip()
    if len(sanitized) > max_len:
        sanitized = sanitized[:max_len] + " ... [TRUNCATED]"
    return sanitized


def _sanitasi_value(value: Any) -> Any:
    if isinstance(value, str):
        return sanitasi_teks_bukti(value)
    if isinstance(value, list):
        return [_sanitasi_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _sanitasi_value(item) for key, item in value.items()}
    return value


def sanitasi_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Menyanitasi salinan finding secara rekursif sebelum dipublikasikan atau disimpan."""
    sanitized = {key: _sanitasi_value(value) for key, value in finding.items()}
    level = str(sanitized.get("level", "")).upper()
    if level in _LEVEL_VALID:
        sanitized["level"] = level
    return sanitized
