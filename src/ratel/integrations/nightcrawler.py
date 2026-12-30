"""Adapter Asinkron Penghubung Go Engine (bin/nc-engine) ke R.A.T.E.L. Core."""
from __future__ import annotations
import asyncio
import json
import os
import secrets
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable
from ratel.core.event import Event, JenisEvent, dapatkan_bus_event
from ratel.core.task import KlasifikasiRisiko
from ratel.mcp_bridge.registry import DaftarAksi, SkemaAksi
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
        """Membangun grant otorisasi kanonis."""
        return AuthorizationGrant(
            target=target,
            port=port,
            scheme=scheme,
            ssh_target=ssh_target,
            plugins=tuple(plugins) if plugins else (),
            allow_private=allow_private,
            expiry=int(time.time()) + 300,
            nonce=secrets.token_urlsafe(16),
            approval_ref=secrets.token_urlsafe(12),
        )

    async def jalankan_scan(
        self,
        target: str,
        plugins: list[str] | None = None,
        ssh_target: str = "",
        on_finding: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[dict[str, Any]]:
        clean_target = validasi_target_scan(target)
        clean_ssh = validasi_ssh_target(ssh_target)
        if not Path(self.binary).is_file():
            raise FileNotFoundError(
                f"Binary Go Engine tidak ditemukan di {self.binary}. Jalankan `make build-go` terlebih dahulu."
            )

        parsed = None
        if "://" in clean_target:
            from urllib.parse import urlparse
            parsed = urlparse(clean_target)
            scheme = parsed.scheme
            host = parsed.hostname or ""
            port = parsed.port or (443 if scheme == "https" else 80)
        else:
            scheme = "https"
            host = clean_target.split("/")[0].split(":")[0]
            port = 443

        grant = self._build_grant(
            target=host,
            port=port,
            scheme=scheme,
            ssh_target=clean_ssh,
            plugins=plugins,
            allow_private=True,
        )
        token = self._signer.sign_grant(grant)

        env = os.environ.copy()
        env["RATEL_GRANT_TOKEN"] = token
        env["RATEL_GATEWAY_PUBKEY"] = self._signer.public_key_b64

        cmd = [self.binary, "-t", clean_target]
        if plugins:
            cmd.extend(["-plugins", ",".join(plugins)])
        if clean_ssh:
            cmd.extend(["-ssh", clean_ssh])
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
            raise TimeoutError(f"Pemindaian Go Engine melewati batas waktu ({self.scan_timeout}s).") from exc

        if proc.returncode not in (0, None):
            detail = "; ".join(stderr_chunks) or f"Exit code {proc.returncode}"
            raise RuntimeError(f"Go Engine berakhir dengan error: {detail}")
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
            f"mv -n -- {quoted_src} {quoted_dst}"
        )
        cmd = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "--",
            clean_ssh,
            remote_script,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return {
            "sukses": res.returncode == 0,
            "file": clean_path,
            "quarantined_path": f"{clean_path}.quarantined" if res.returncode == 0 else "",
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