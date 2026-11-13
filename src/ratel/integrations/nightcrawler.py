"""Adapter Asinkron Penghubung Go Engine (bin/nc-engine) ke R.A.T.E.L. Core."""

from __future__ import annotations
import asyncio
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable
from ratel.core.event import Event, JenisEvent, dapatkan_bus_event
from ratel.core.task import KlasifikasiRisiko
from ratel.mcp_bridge.registry import DaftarAksi, SkemaAksi


class AdapterGoHunter:
    """Mengeksekusi binary Go berkecepatan tinggi secara agentless dan membaca stream NDJSON."""

    def __init__(self, binary_path: str | None = None) -> None:
        root_dir = Path(__file__).resolve().parents[3]
        candidate = root_dir / "bin" / "nc-engine"
        self.binary = binary_path or (str(candidate) if candidate.is_file() else (shutil.which("nc-engine") or str(candidate)))
        self.bus = dapatkan_bus_event()

    async def jalankan_scan(
        self,
        target: str,
        plugins: list[str] | None = None,
        ssh_target: str = "",
        on_finding: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[dict[str, Any]]:
        if not Path(self.binary).is_file():
            raise FileNotFoundError(f"Binary Go Engine tidak ditemukan di {self.binary}. Jalankan `make build-go` terlebih dahulu.")

        cmd = [self.binary, "-t", target]
        if plugins:
            cmd.extend(["-plugins", ",".join(plugins)])
        if ssh_target:
            cmd.extend(["-ssh", ssh_target])

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        findings: list[dict[str, Any]] = []
        assert proc.stdout is not None
        async for raw_line in proc.stdout:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                findings.append(item)
                self.bus.publish(Event(JenisEvent.FINDING_DITEMUKAN, "go_engine", item))
                if on_finding:
                    on_finding(item)
            except json.JSONDecodeError:
                continue

        await proc.wait()
        return findings

    @staticmethod
    def karantina_webshell_ssh(ssh_target: str, file_path: str) -> dict[str, Any]:
        """Aksi P2 (Wajib Approval): Mengisolasi file backdoor via SSH tanpa merusak sistem."""
        if not ssh_target or not file_path:
            return {"sukses": False, "error": "ssh_target dan file_path wajib diisi."}
        cmd = [
            "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            ssh_target, f"chmod 000 '{file_path}' && mv '{file_path}' '{file_path}.quarantined'"
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return {
            "sukses": res.returncode == 0,
            "file": file_path,
            "output": res.stdout.strip() or res.stderr.strip(),
        }


def daftarkan_tools_hunter(daftar: DaftarAksi, engine: AdapterGoHunter) -> None:
    daftar.daftarkan(SkemaAksi(
        nama="hunter_recon",
        deskripsi="Pemetaan DNS, Subdomain, Port, dan Header secara pasif (P0).",
        klasifikasi=KlasifikasiRisiko.P0_HANYA_BACA,
        handler=lambda target: engine.jalankan_scan(target, plugins=["recon", "exposure", "posture"]),
    ))
    daftar.daftarkan(SkemaAksi(
        nama="hunter_lethal_scan",
        deskripsi="Perburuan file sensitif (.env/.git), webshell aktif, dan forensik SSH (P1).",
        klasifikasi=KlasifikasiRisiko.P1_TERBATAS,
        handler=lambda target, plugins=None, ssh_target="": engine.jalankan_scan(target, plugins=plugins, ssh_target=ssh_target),
    ))
    daftar.daftarkan(SkemaAksi(
        nama="hunter_quarantine_backdoor",
        deskripsi="Mencabut izin eksekusi & mengarantina file backdoor di VPS klien via SSH (P2 - Wajib Approval).",
        klasifikasi=KlasifikasiRisiko.P2_MODIFIKASI,
        handler=engine.karantina_webshell_ssh,
    ))
