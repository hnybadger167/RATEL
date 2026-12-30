"""Validator Target, Scope Otorisasi, dan Sanitasi Parameter SSH untuk R.A.T.E.L."""
from __future__ import annotations
import ipaddress
import os
import posixpath
import re
from urllib.parse import urlparse

_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$|^localhost$"
)
_SSH_TARGET_RE = re.compile(r"^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$")
_ALLOWED_QUARANTINE_PREFIXES = ("/var/www/", "/home/", "/srv/www/", "/opt/www/")

# Runtime allowlist SSH hosts — dibaca ulang setiap kali validasi (fail-closed).
# Kosong = DENY SEMUA (fail-closed), bukan allow-all.
_ALLOWED_SSH_HOSTS: list[str] = []


def load_allowed_ssh_hosts() -> list[str]:
    """Membaca konfigurasi SSH allowlist secara deterministik saat validasi."""
    global _ALLOWED_SSH_HOSTS
    env_val = os.environ.get("RATEL_ALLOWED_SSH_HOSTS", "")
    if not env_val:
        return []
    hosts = [
        h.strip()
        for h in env_val.split(",")
        if h.strip() and not h.strip().startswith("#")
    ]
    _ALLOWED_SSH_HOSTS = hosts
    return hosts


class ScopeViolationError(ValueError):
    """Dilempar ketika target atau parameter melanggar batas keamanan scope."""


def validasi_target_scan(raw_target: str, allow_private: bool = True) -> str:
    """Memvalidasi target domain/IP/URL dan menolak karakter berbahaya."""
    target = (raw_target or "").strip()
    if not target:
        raise ScopeViolationError("Target pemindaian tidak boleh kosong.")
    if any(ch in target for ch in (" ", ";", "|", "&", "$", "`", "'", "\"", "\n", "\r")):
        raise ScopeViolationError(f"Target mengandung karakter ilegal: {target!r}")
    if target.startswith("-"):
        raise ScopeViolationError("Target tidak boleh diawali dengan karakter tanda hubung (-).")
    host = target
    if "://" in target:
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https"):
            raise ScopeViolationError(f"Skema URL tidak didukung: {parsed.scheme}")
        host = parsed.hostname or ""
    else:
        host = target.split("/")[0].split(":")[0]
    if not host:
        raise ScopeViolationError(f"Hostname target tidak valid: {raw_target!r}")
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ScopeViolationError(f"Alamat IP {host} (link-local/metadata/multicast) diblokir.")
        if not allow_private and (ip_obj.is_private or ip_obj.is_loopback):
            raise ScopeViolationError(f"Pemindaian IP privat/loopback ({host}) tidak diizinkan oleh kebijakan scope.")
        return target
    except ValueError:
        pass
    if not _DOMAIN_RE.match(host):
        raise ScopeViolationError(f"Format domain atau IP tidak valid: {host!r}")
    return target


def validasi_ssh_target(
    ssh_target: str,
    allowlist_hosts: list[str] | None = None,
) -> str:
    """Memastikan ssh_target berformat user@host dan bebas dari SSH Option Injection."""
    clean = (ssh_target or "").strip()
    if not clean:
        return ""
    if clean.startswith("-"):
        raise ScopeViolationError("SSH target tidak boleh diawali dengan '-' (potensi Option Injection).")
    if not _SSH_TARGET_RE.match(clean):
        raise ScopeViolationError(f"Format SSH target harus 'user@host' yang valid, diterima: {clean!r}")

    if allowlist_hosts is None:
        allowlist_hosts = load_allowed_ssh_hosts()

    if not allowlist_hosts:
        raise ScopeViolationError(
            "SSH diblokir: allowlist host kosong (fail-closed). "
            "Tetapkan RATEL_ALLOWED_SSH_HOSTS untuk mengizinkan host SSH."
        )

    # Cek apakah host ada dalam allowlist (DNA: parse host@host setelah @)
    _, host = clean.split("@", 1)
    if host not in allowlist_hosts:
        raise ScopeViolationError(
            f"SSH target '{host}' tidak termasuk dalam allowlist: {allowlist_hosts}."
        )
    return clean


def validasi_path_karantina(file_path: str) -> str:
    """Memastikan path file yang akan dikarantina berada di direktori web yang diizinkan dan aman."""
    raw = (file_path or "").strip()
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ScopeViolationError("Path file karantina kosong atau mengandung karakter kontrol.")
    norm = posixpath.normpath(raw)
    if not norm.startswith("/") or norm != raw.rstrip("/"):
        raise ScopeViolationError(f"Path file harus absolut dan kanonik (tanpa '..'): {raw!r}")
    if not any(norm.startswith(prefix) for prefix in _ALLOWED_QUARANTINE_PREFIXES):
        raise ScopeViolationError(
            f"Path '{norm}' berada di luar direktori allowlist karantina {_ALLOWED_QUARANTINE_PREFIXES}."
        )
    return norm
