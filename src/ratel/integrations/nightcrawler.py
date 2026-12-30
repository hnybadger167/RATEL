"""Adapter Asinkron Penghubung Go Engine (bin/nc-engine) ke R.A.T.E.L. Core."""
from __future__ import annotations
import asyncio
import ipaddress
import json
import os
import secrets
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from ratel.core.event import Event, JenisEvent, dapatkan_bus_event
from ratel.core.task import KlasifikasiRisiko
from ratel.mcp_bridge.registry import DaftarAksi, SkemaAksi
from ratel.security.audit import catat_audit
from ratel.security.sanitizer import sanitasi_finding
from ratel.security.scope import (
    ScopeViolationError,
    validasi_path_karantina,
    validasi_ssh_target,
    validasi_target_scan,
    load_allowed_ssh_hosts,
)
from ratel.security.crypto import (
    AuthorizationGrant,
    GatewaySigner,
    get_or_create_signer,
)

# Daftar lengkap plugin Go Engine; urutan tidak penting bagi engine.
SEMUA_PLUGIN: tuple[str, ...] = (
    "exposure",
    "loot",
    "posture",
    "recon",
    "sshthreat",
    "webthreat",
)


def _uraikan_target(clean_target: str) -> tuple[str, int, str]:
    """Menguraikan target menjadi (host, port, skema) dengan aturan yang sama seperti engine."""
    if "://" in clean_target:
        parsed = urlparse(clean_target)
        scheme = (parsed.scheme or "https").lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        return host, port, scheme
    rest = clean_target.split("/", 2)[0]
    scheme = "https"
    host = rest
    port = 443
    if rest.startswith("[") and "]" in rest:
        host = rest[1 : rest.index("]")]
        sisa = rest[rest.index("]") + 1 :]
        if sisa.startswith(":"):
            port = int(sisa[1:])
        return host, port, scheme
    if ":" in rest:
        kandidat_host, _, kandidat_port = rest.rpartition(":")
        if kandidat_port.isdigit():
            host = kandidat_host
            port = int(kandidat_port)
    return host, port, scheme


def _target_privat(host: str) -> bool:
    """True bila host adalah IP privat/loopback atau nama host lokal."""
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        nama = host.lower().rstrip(".")
        return (
            nama == "localhost"
            or nama.endswith(".localhost")
            or nama.endswith(".local")
            or nama.endswith(".internal")
        )


def _catat_karantina(rec: dict[str, Any]) -> None:
    try:
        path = Path.home() / ".ratel_v2" / "quarantine.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError:
        pass


def _cari_karantina(ssh_target: str, file_path: str) -> dict[str, Any] | None:
    path = Path.home() / ".ratel_v2" / "quarantine.jsonl"
    if not path.is_file():
        return None
    temuan: dict[str, Any] | None = None
    try:
        for baris in path.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(baris)
            except json.JSONDecodeError:
                continue
            if rec.get("ssh_target") == ssh_target and rec.get("file") == file_path:
                temuan = rec
    except OSError:
        return None
    return temuan


def _ambil_sha256(teks: str) -> str:
    for tok in teks.split():
        if len(tok) == 64 and all(c in "0123456789abcdefABCDEF" for c in tok):
            return tok.lower()
    return ""


class AdapterGoHunter:
    """Mengeksekusi binary Go berkecepatan tinggi secara agentless dan membaca stream NDJSON."""

    def __init__(self, binary_path: str | None = None, scan_timeout: float = 95.0) -> None:
        root_dir = Path(__file__).resolve().parents[3]
        candidate = root_dir / "bin" / "nc-engine"
        self.binary = binary_path or (
            str(candidate) if candidate.is_file() else (shutil.which("nc-engine") or str(candidate))
        )
        self.scan_timeout = scan_timeout
        self.bus = dapatkan_bus_event()
        self._signer: GatewaySigner = get_or_create_signer()

    def _build_grant(
        self,
        target: str,
        port: int,
        scheme: str,
        ssh_target: str,
        plugins: list[str] | None,
        allow_private: bool,
    ) -> AuthorizationGrant:
        """Membangun grant otorisasi kanonis yang mengikat seluruh konteks eksekusi."""
        plugin_terpilih = tuple(plugins) if plugins else SEMUA_PLUGIN
        return AuthorizationGrant(
            target=target,
            port=port,
            scheme=scheme,
            ssh_target=ssh_target,
            plugins=plugin_terpilih,
            allow_private=allow_private,
            expiry=int(time.time()) + 300,
            nonce=secrets.token_urlsafe(24),
            approval_ref=secrets.token_urlsafe(12),
        )

    async def jalankan_scan(
        self,
        target: str,
        plugins: list[str] | None = None,
        ssh_target: str = "",
        on_finding: Callable[[dict[str, Any]], None] | None = None,
        allow_private: bool | None = None,
    ) -> list[dict[str, Any]]:
        clean_target = validasi_target_scan(target)
        clean_ssh = validasi_ssh_target(ssh_target)
        if not Path(self.binary).is_file():
            raise FileNotFoundError(
                f"Binary Go Engine tidak ditemukan di {self.binary}. Jalankan `make build-go` terlebih dahulu."
            )

        host, port, scheme = _uraikan_target(clean_target)
        if allow_private is None:
            allow_private = _target_privat(host)

        grant = self._build_grant(
            target=host,
            port=port,
            scheme=scheme,
            ssh_target=clean_ssh,
            plugins=list(plugins) if plugins else list(SEMUA_PLUGIN),
            allow_private=allow_private,
        )
        token = self._signer.sign_grant(grant)

        # Engine membaca public key dari ~/.ratel_v2/keys/gateway_ed25519.pub.
        env = os.environ.copy()
        env["RATEL_GRANT_TOKEN"] = token
        env.pop("RATEL_GATEWAY_PUBKEY", None)

        cmd = [self.binary, "-t", clean_target]
        if plugins:
            cmd.extend(["-plugins", ",".join(plugins)])
        if clean_ssh:
            cmd.extend(["-ssh", clean_ssh])
        catat_audit(
            "pemindaian_dimulai",
            target=host,
            port=port,
            scheme=scheme,
            plugins=list(grant.plugins),
            ssh_target=clean_ssh,
            allow_private=allow_private,
            nonce=grant.nonce,
        )
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        findings: list[dict[str, Any]] = []
        stderr_chunks: list[str] = []

        async def _read_stdout() -> None:
            assert proc.stdout is not None
            async for raw_line in proc.stdout:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    item = sanitasi_finding(json.loads(line))
                    findings.append(item)
                    self.bus.publish(Event(JenisEvent.FINDING_DITEMUKAN, "go_engine", item))
                    if on_finding:
                        on_finding(item)
                except json.JSONDecodeError:
                    continue

        async def _read_stderr() -> None:
            assert proc.stderr is not None
            async for raw_err in proc.stderr:
                err_line = raw_err.decode("utf-8", errors="replace").strip()
                if err_line:
                    stderr_chunks.append(err_line)

        try:
            await asyncio.wait_for(
                asyncio.gather(_read_stdout(), _read_stderr(), proc.wait()),
                timeout=self.scan_timeout,
            )
        except asyncio.TimeoutError as exc:
            if proc.pid:
                try:
                    os.killpg(os.getpgid(proc.pid), 9)
                except ProcessLookupError:
                    pass
            await proc.wait()
            catat_audit("pemindaian_timeout", target=host, nonce=grant.nonce)
            raise TimeoutError(f"Pemindaian Go Engine melewati batas waktu ({self.scan_timeout}s).") from exc

        if proc.returncode not in (0, None):
            detail = "; ".join(stderr_chunks) or f"Exit code {proc.returncode}"
            catat_audit("pemindaian_gagal", target=host, alasan=detail, nonce=grant.nonce)
            raise RuntimeError(f"Go Engine berakhir dengan error: {detail}")
        catat_audit(
            "pemindaian_selesai",
            target=host,
            jumlah_temuan=len(findings),
            nonce=grant.nonce,
        )
        return findings

    @staticmethod
    def karantina_webshell_ssh(ssh_target: str, file_path: str) -> dict[str, Any]:
        """Aksi P2 (Wajib Approval): Mengisolasi file backdoor via SSH dengan quoting aman & hash SHA-256."""
        try:
            clean_ssh = validasi_ssh_target(
                ssh_target,
                allowlist_hosts=load_allowed_ssh_hosts(),
            )
            if not clean_ssh:
                return {"sukses": False, "error": "ssh_target wajib diisi dengan format user@host."}
            clean_path = validasi_path_karantina(file_path)
        except ScopeViolationError as exc:
            return {"sukses": False, "error": f"Validasi keamanan gagal: {exc}"}
        quoted_src = shlex.quote(clean_path)
        quoted_dst = shlex.quote(f"{clean_path}.quarantined")
        remote_script = (
            f"test -f {quoted_src} && "
            f"sha256sum {quoted_src} && "
            f"chmod 000 -- {quoted_src} && "
            f"mv -n -- {quoted_src} {quoted_dst} && "
            f"test -f {quoted_dst}"
        )
        cmd = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "--",
            clean_ssh,
            remote_script,
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        except (subprocess.TimeoutExpired, OSError) as exc:
            catat_audit("karantina_gagal", ssh_target=clean_ssh, file=clean_path, alasan=str(exc))
            return {"sukses": False, "error": f"SSH gagal: {exc}", "file": clean_path}
        sha = _ambil_sha256(res.stdout)
        sukses = res.returncode == 0 and bool(sha)
        hasil: dict[str, Any] = {
            "sukses": sukses,
            "file": clean_path,
            "quarantined_path": f"{clean_path}.quarantined" if sukses else "",
            "sha256": sha,
            "output": res.stdout.strip() or res.stderr.strip(),
        }
        if sukses:
            _catat_karantina({
                "waktu": int(time.time()),
                "ssh_target": clean_ssh,
                "file": clean_path,
                "quarantined_path": f"{clean_path}.quarantined",
                "sha256": sha,
            })
            catat_audit("karantina_berhasil", ssh_target=clean_ssh, file=clean_path, sha256=sha)
        else:
            catat_audit("karantina_gagal", ssh_target=clean_ssh, file=clean_path, rc=res.returncode)
        return hasil

    @staticmethod
    def pulihkan_webshell_ssh(ssh_target: str, file_path: str) -> dict[str, Any]:
        """Aksi P2 (Wajib Approval): Memulihkan file terkarantina (rollback) setelah verifikasi SHA-256."""
        try:
            clean_ssh = validasi_ssh_target(
                ssh_target,
                allowlist_hosts=load_allowed_ssh_hosts(),
            )
            if not clean_ssh:
                return {"sukses": False, "error": "ssh_target wajib diisi dengan format user@host."}
            clean_path = validasi_path_karantina(file_path)
        except ScopeViolationError as exc:
            return {"sukses": False, "error": f"Validasi keamanan gagal: {exc}"}
        quoted_src = shlex.quote(clean_path)
        quoted_q = shlex.quote(f"{clean_path}.quarantined")
        base_cmd = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "--",
            clean_ssh,
        ]
        # Langkah 1: periksa keberadaan & hash berkas terkarantina sebelum menyentuh apa pun.
        try:
            cek = subprocess.run(
                base_cmd + [f"test -f {quoted_q} && sha256sum {quoted_q}"],
                capture_output=True, text=True, timeout=15,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            catat_audit("pemulihan_gagal", ssh_target=clean_ssh, file=clean_path, alasan=str(exc))
            return {"sukses": False, "error": f"SSH gagal: {exc}", "file": clean_path}
        if cek.returncode != 0:
            return {"sukses": False, "error": "Berkas terkarantina tidak ditemukan.", "file": clean_path}
        sha_remote = _ambil_sha256(cek.stdout)
        catatan = _cari_karantina(clean_ssh, clean_path)
        if catatan and catatan.get("sha256") and catatan["sha256"].lower() != sha_remote:
            catat_audit("pemulihan_ditolak_hash", ssh_target=clean_ssh, file=clean_path)
            return {
                "sukses": False,
                "error": "Hash berkas terkarantina tidak cocok dengan catatan karantina; pemulihan dibatalkan.",
                "file": clean_path,
            }
        # Langkah 2: pulihkan tanpa menimpa berkas yang sudah ada di lokasi semula.
        try:
            res = subprocess.run(
                base_cmd + [
                    f"test ! -e {quoted_src} && chmod 600 -- {quoted_q} && "
                    f"mv -n -- {quoted_q} {quoted_src} && test -f {quoted_src}"
                ],
                capture_output=True, text=True, timeout=15,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            catat_audit("pemulihan_gagal", ssh_target=clean_ssh, file=clean_path, alasan=str(exc))
            return {"sukses": False, "error": f"SSH gagal: {exc}", "file": clean_path}
        sukses = res.returncode == 0
        if sukses:
            catat_audit("pemulihan_berhasil", ssh_target=clean_ssh, file=clean_path, sha256=sha_remote)
        else:
            catat_audit("pemulihan_gagal", ssh_target=clean_ssh, file=clean_path, rc=res.returncode)
        return {
            "sukses": sukses,
            "file": clean_path,
            "sha256": sha_remote,
            "output": res.stdout.strip() or res.stderr.strip(),
        }


def daftarkan_tools_hunter(daftar: DaftarAksi, engine: AdapterGoHunter) -> None:
    async def _run_recon(
        target: str,
        on_finding: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[dict[str, Any]]:
        return await engine.jalankan_scan(
            target, plugins=["recon", "exposure", "posture"], on_finding=on_finding
        )

    async def _run_lethal(
        target: str,
        plugins: list[str] | None = None,
        ssh_target: str = "",
        on_finding: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[dict[str, Any]]:
        return await engine.jalankan_scan(
            target, plugins=plugins, ssh_target=ssh_target, on_finding=on_finding
        )

    daftar.daftarkan(SkemaAksi(
        nama="hunter_recon",
        deskripsi="Pemetaan DNS, Subdomain, Port, dan Header secara pasif (P0).",
        klasifikasi=KlasifikasiRisiko.P0_HANYA_BACA,
        handler=_run_recon,
    ))
    daftar.daftarkan(SkemaAksi(
        nama="hunter_lethal_scan",
        deskripsi="Perburuan file sensitif (.env/.git), webshell aktif, dan forensik SSH (P1).",
        klasifikasi=KlasifikasiRisiko.P1_TERBATAS,
        handler=_run_lethal,
    ))
    daftar.daftarkan(SkemaAksi(
        nama="hunter_quarantine_backdoor",
        deskripsi="Mencabut izin eksekusi & mengarantina file backdoor di VPS klien via SSH (P2 - Wajib Approval).",
        klasifikasi=KlasifikasiRisiko.P2_MODIFIKASI,
        handler=engine.karantina_webshell_ssh,
    ))
    daftar.daftarkan(SkemaAksi(
        nama="hunter_restore_backdoor",
        deskripsi="Memulihkan file yang dikarantina ke lokasi semula setelah verifikasi SHA-256 (P2 - Wajib Approval).",
        klasifikasi=KlasifikasiRisiko.P2_MODIFIKASI,
        handler=engine.pulihkan_webshell_ssh,
    ))
