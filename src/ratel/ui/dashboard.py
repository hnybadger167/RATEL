"""Antarmuka TUI 4-Panel Interaktif R.A.T.E.L. 1.0.0 (Ready-to-Use Hunter Console)."""

from __future__ import annotations
import asyncio
import select
import sys
import termios
import tty
from datetime import datetime
from typing import Any

import psutil
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.text import Text

from ratel.intelligence.hermes_adapter import HermesAdapter
from ratel.integrations.nightcrawler import AdapterGoHunter, daftarkan_tools_hunter
from ratel.mcp_bridge.bridge import JembatanMCP
from ratel.mcp_bridge.registry import DaftarAksi
from ratel.security.approval_manager import ManajerPersetujuan
from ratel.security.guard import PenjagaRATEL
from ratel.storage.reports import export_docx


class RatelHunterTUI:
    """Dashboard TUI 4-Panel Terpadu untuk Bug Hunting & Threat Hunting."""

    def __init__(self, target: str, ssh_target: str = "") -> None:
        self.console = Console()
        self.target = target
        self.ssh_target = ssh_target
        self.running = True
        self.scanning = False
        self.status_text = "SIAP (Tekan [Enter] untuk Scan)"

        self.modules = [
            {"id": "recon", "name": "recon-surface", "risk": "P0-Read", "enabled": True, "status": "IDLE"},
            {"id": "exposure", "name": "service-exposure", "risk": "P0-Read", "enabled": True, "status": "IDLE"},
            {"id": "posture", "name": "posture-fingerprint", "risk": "P0-Read", "enabled": True, "status": "IDLE"},
            {"id": "loot", "name": "loot-hunter", "risk": "P1-Probe", "enabled": True, "status": "IDLE"},
            {"id": "webthreat", "name": "web-threat-hunter", "risk": "P1-Probe", "enabled": True, "status": "IDLE"},
            {"id": "sshthreat", "name": "ssh-threat-hunter", "risk": "P1-Stream", "enabled": bool(ssh_target), "status": "IDLE"},
        ]
        self.cursor_idx = 0

        self.daftar_aksi = DaftarAksi()
        self.guard = PenjagaRATEL()
        self.approval = ManajerPersetujuan()
        self.mcp = JembatanMCP(self.daftar_aksi, self.guard, self.approval)
        self.engine = AdapterGoHunter()
        daftarkan_tools_hunter(self.daftar_aksi, self.engine)
        self.hermes = HermesAdapter()

        self.findings: list[dict[str, Any]] = []
        self.ai_output = (
            "Hermes-3 AI Copilot siap. Jalankan pemindaian [Enter], lalu tekan [a] untuk analisis "
            "atau saran perintah tindak lanjut terminal."
        )
        self.logs: list[str] = [
            f"[{self._now()}] [INIT] R.A.T.E.L. 1.0.0 Agentless Hunter aktif (Target: {self.target})",
            f"[{self._now()}] [GUARD] Kebijakan deterministik P0-P3 aktif.",
        ]

    @staticmethod
    def _now() -> str:
        return datetime.now().strftime("%H:%M:%S")

    def _log(self, msg: str) -> None:
        self.logs.append(f"[{self._now()}] {msg}")
        if len(self.logs) > 12:
            self.logs.pop(0)

    def _build_layout(self) -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="upper", size=11),
            Layout(name="middle", size=10),
            Layout(name="lower", size=10),
            Layout(name="footer", size=3),
        )

        ram_mb = int(psutil.Process().memory_info().rss / (1024 * 1024))
        layout["header"].update(
            Panel(
                Text(
                    f" R.A.T.E.L. 1.0.0 // UNIFIED AGENTLESS THREAT HUNTER   [RAM: {ram_mb} MB | GUARD: P0-P3 ACTIVE] ",
                    style="bold green",
                    justify="center",
                ),
                border_style="bright_black",
            )
        )

        layout["upper"].split_row(Layout(name="p1"), Layout(name="p2"))

        p1 = Text()
        p1.append("Target VPS  : ", style="bold white")
        p1.append(f"{self.target}\n", style="bold cyan")
        p1.append("SSH Stream  : ", style="bold white")
        p1.append(f"{self.ssh_target if self.ssh_target else 'External HTTP Only (Agentless)'}\n", style="white")
        p1.append("Status      : ", style="bold white")
        p1.append(f"{self.status_text}\n\n", style="bold yellow" if self.scanning else "bold green")
        p1.append("KEBIJAKAN KEAMANAN GUARD:\n", style="bold yellow")
        p1.append(" • P0 / P1 : Auto-Allow (Recon & Threat Probe)\n", style="dim")
        p1.append(" • P2      : Wajib Approval Operator\n", style="dim")
        p1.append(" • P3      : Diblokir Mutlak (Destructive)", style="red")
        layout["p1"].update(Panel(p1, title="[01] TARGET & RATEL GUARD", border_style="cyan"))

        p2 = Text()
        for idx, mod in enumerate(self.modules):
            prefix = " > " if idx == self.cursor_idx else "   "
            chk = "[x]" if mod["enabled"] else "[ ]"
            st = mod["status"]
            st_style = "green" if st == "DONE" else ("yellow bold" if st == "RUN" else "dim")
            row_style = "bold cyan" if idx == self.cursor_idx else "white"
            p2.append(f"{prefix}{chk} {mod['name']:<20} ({mod['risk']}) ", style=row_style)
            p2.append(f"[{st}]\n", style=st_style)
        p2.append("\n [↑/↓] Pilih   [Spasi] Centang   [t] Ganti Target", style="dim")
        layout["p2"].update(Panel(p2, title="[02] 6 HUNTER MODULES (GO ENGINE)", border_style="blue"))

        p3 = Text()
        p3.append("🧠 [HERMES-3 COPILOT & ACTIONABLE CLI]:\n", style="bold magenta")
        p3.append(self.ai_output[:750], style="white")
        layout["middle"].update(Panel(p3, title="[03] HERMES AI ANALYTICS & TERMINAL REMEDIATION", border_style="magenta"))

        p4 = Text()
        for line in self.logs[-7:]:
            style = "bold red" if "CRITICAL" in line else ("yellow" if "HIGH" in line or "HIT" in line else "white")
            p4.append(line + "\n", style=style)
        layout["lower"].update(Panel(p4, title=f"[04] MCP BRIDGE & LIVE EVENT STREAM ({len(self.findings)} Temuan)", border_style="green"))

        layout["footer"].update(
            Panel(
                Text(
                    " [Enter] Jalankan Scan   [a] Tanya Hermes AI   [d] Export .DOCX   [t] Ubah Target   [q] Keluar ",
                    style="bold white",
                    justify="center",
                ),
                border_style="bright_black",
            )
        )
        return layout

    async def _run_scan(self) -> None:
        if self.scanning:
            return
        self.scanning = True
        self.findings.clear()
        selected = [m["id"] for m in self.modules if m["enabled"]]
        if not selected:
            self._log("[WARN] Tidak ada modul yang dicentang.")
            self.scanning = False
            return

        for m in self.modules:
            if m["enabled"]:
                m["status"] = "RUN"
        self.status_text = "SCANNING TARGET..."
        self._log(f"[SCAN] Memulai perburuan agentless pada {self.target} ({len(selected)} modul)...")

        def handle_finding(item: dict[str, Any]) -> None:
            self.findings.append(item)
            lvl = item.get("level", "INFO")
            title = item.get("title", "")
            self._log(f"[{lvl}] {title}")

        try:
            p1_mods = {"loot", "webthreat", "sshthreat"}
            tool_name = "hunter_lethal_scan" if any(m in p1_mods for m in selected) else "hunter_recon"
            tool_args: dict[str, Any] = {"target": self.target, "on_finding": handle_finding}
            if tool_name == "hunter_lethal_scan":
                tool_args["plugins"] = selected
                tool_args["ssh_target"] = self.ssh_target
            res = await self.mcp.panggil_tool(tool_name, tool_args)
            if isinstance(res, dict) and "error" in res:
                raise RuntimeError(res["error"])
            if isinstance(res, list) and not self.findings:
                self.findings = res
            for m in self.modules:
                if m["enabled"]:
                    m["status"] = "DONE"
            self.status_text = f"SELESAI ({len(self.findings)} Temuan)"
            self._log(f"[OK] Pemindaian selesai. Total {len(self.findings)} temuan tercatat.")
            if self.findings:
                self.ai_output = "Menganalisis temuan dengan Hermes-3 AI..."
                self.ai_output = await self.hermes.analisis_temuan(
                    "Analisis temuan ini dan berikan perintah terminal untuk menutup celahnya.",
                    self.findings,
                )
        except Exception as exc:
            self.status_text = "ERROR"
            self._log(f"[ERR] Gagal menjalankan engine: {exc}")
        finally:
            self.scanning = False

    def _prompt_input(self, live: Live, prompt_label: str) -> str:
        live.stop()
        try:
            self.console.print(f"\n[bold cyan]{prompt_label}[/bold cyan] ", end="")
            val = input().strip()
        finally:
            live.start()
        return val

    async def run(self) -> None:
        if not sys.stdin.isatty():
            # Non-TTY tidak boleh memicu pemindaian otomatis (mencegah scan tak sengaja).
            self.console.print(
                "[yellow]TUI R.A.T.E.L. membutuhkan terminal interaktif (TTY).[/yellow]\n"
                "Gunakan `ratel --headless -t <target>` untuk pemindaian non-interaktif, "
                "atau `ratel --preview` untuk mode pratinjau."
            )
            return

        old_settings = termios.tcgetattr(sys.stdin)
        try:
            tty.setcbreak(sys.stdin.fileno())
            with Live(self._build_layout(), refresh_per_second=6, screen=True) as live:
                while self.running:
                    live.update(self._build_layout())
                    if select.select([sys.stdin], [], [], 0.1)[0]:
                        ch = sys.stdin.read(1)
                        if ch == "\x1b":
                            seq = sys.stdin.read(2)
                            if seq == "[A":
                                self.cursor_idx = (self.cursor_idx - 1) % len(self.modules)
                            elif seq == "[B":
                                self.cursor_idx = (self.cursor_idx + 1) % len(self.modules)
                        elif ch == " ":
                            self.modules[self.cursor_idx]["enabled"] = not self.modules[self.cursor_idx]["enabled"]
                        elif ch in ("\r", "\n"):
                            await self._run_scan()
                        elif ch.lower() == "t":
                            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_settings)
                            new_t = self._prompt_input(live, "Masukkan Target Domain/IP baru:")
                            tty.setcbreak(sys.stdin.fileno())
                            if new_t:
                                self.target = new_t
                                self._log(f"[TARGET] Target diubah menjadi: {self.target}")
                        elif ch.lower() == "a":
                            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_settings)
                            q = self._prompt_input(live, "Tanya Hermes AI (atau kosongkan untuk auto-analisis):")
                            tty.setcbreak(sys.stdin.fileno())
                            q = q or "Berikan analisis lengkap dan perintah CLI untuk menuntaskan temuan ini."
                            self.ai_output = "Hermes-3 sedang berpikir..."
                            live.update(self._build_layout())
                            self.ai_output = await self.hermes.analisis_temuan(q, self.findings)
                            self._log("[AI] Analisis Hermes-3 diperbarui.")
                        elif ch.lower() == "d":
                            out_path = export_docx(self.target, self.findings, self.ai_output)
                            self._log(f"[DOCX] Laporan disimpan: {out_path}")
                        elif ch.lower() == "q":
                            self.running = False
                    await asyncio.sleep(0.05)
        finally:
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_settings)
