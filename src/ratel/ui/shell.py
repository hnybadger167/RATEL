"""Shell aplikasi pratinjau R.A.T.E.L. (SOC TUI).

Shell menyusun header, navigasi, area konten, dan footer; memuat data dari
service ke AppState; membaca tombol melalui controller. Modul ini tidak
mengimpor production service dan tidak melakukan I/O jaringan, subprocess,
database, atau penulisan berkas.
"""

from __future__ import annotations

import sys
import time
from typing import Any

from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.text import Text

from . import components as c
from . import pages, theme
from .controller import handle_key
from .input import KeyReader
from .state import PAGE_META, PAGE_ORDER, AppState, PageState
from .theme import (
    HEADER as HEADER_STYLE,
    MODE_LABEL,
    RAM_LABEL,
    SECURITY_LABEL,
)

DISPLAY_KEYS = (
    "[1-9, 0, -] Halaman",
    "[Tab / Shift+Tab] Berikut / Sebelum",
    "[Enter] Detail",
    "[Esc] Dashboard / tutup modal",
    "[?] Bantuan",
    "[q] Keluar",
)

HELP_LINES = (
    ("1", "Dashboard (halaman 01)"),
    ("2", "Reconnaissance (halaman 02)"),
    ("3", "Service Exposure (halaman 03)"),
    ("4", "Posture Fingerprint (halaman 04)"),
    ("5", "Loot Hunter (halaman 05)"),
    ("6", "Web Threat Hunter (halaman 06)"),
    ("7", "SSH Threat Hunter (halaman 07)"),
    ("8", "Findings (halaman 08)"),
    ("9", "Reports (halaman 09)"),
    ("0", "Activity Logs (halaman 10)"),
    ("-", "Settings (halaman 11)"),
    ("Tab / Shift+Tab", "Halaman berikutnya / sebelumnya"),
    ("Enter", "Detail baris aktif"),
    ("Panah atas / bawah", "Pilih baris"),
    ("f", "Ubah filter pada Findings dan Activity Logs"),
    ("spasi", "Ubah preferensi mode ringkas di Settings (hanya memori)"),
    ("Esc", "Kembali ke Dashboard atau tutup modal"),
    ("?", "Tampilkan bantuan tombol"),
    ("q", "Keluar dari demo"),
)


def read_host_ram_mb() -> int | None:
    """HOST METRIC — RAM. Bukan MOCK DATA dan tidak dipakai sebagai finding."""
    try:
        import psutil

        return int(psutil.Process().memory_info().rss / (1024 * 1024))
    except Exception:
        return None


def _now_clock() -> str:
    return time.strftime("%H:%M:%S")


class ShellApp:
    """Aplikasi Shell pratinjau. Semua data halaman berasal dari service yang disuntikkan."""

    version = "1.0.0"

    def __init__(self, services: Any, console: Console | None = None) -> None:
        self.services = services
        self.console = console if console is not None else Console()
        self.state: AppState = self._load_state(services)
        self.running = True

        # Ikat service hanya pada registri internal Shell, bukan pada AppState.
        self._service_registry: dict[str, Any] = {"services": type(services).__name__}

    # --- pemuatan data dari service ---
    @staticmethod
    def _load_state(services: Any) -> AppState:
        state = AppState(
            target=dict(services.target()),
            modules=[dict(row) for row in getattr(services, "modules", [])],
            findings=[dict(row) for row in services.findings()],
            activities=[dict(row) for row in services.activities()],
            reports=[dict(row) for row in services.reports()],
            recon=[dict(row) for row in getattr(services, "recon_rows", [])],
            exposure=[dict(row) for row in getattr(services, "exposure_rows", [])],
            tls=dict(getattr(services, "tls", {})),
            posture_stack=[tuple(row) for row in getattr(services, "posture_stack", [])],
            posture_headers=[tuple(row) for row in getattr(services, "posture_headers", [])],
            loot=[dict(row) for row in getattr(services, "loot_rows", [])],
            web=[dict(row) for row in getattr(services, "web_rows", [])],
            ssh_iocs=[dict(row) for row in getattr(services, "ssh_ioc_rows", [])],
            analysis=str(services.analysis()),
        )
        state.pages = {page_id: PageState(page_id=page_id) for page_id in PAGE_ORDER}
        return state

    # --- diagnostik ---
    def diagnostics(self) -> dict[str, Any]:
        state_service_attrs: list[str] = []
        for name, value in vars(self.state).items():
            if isinstance(value, (str, int, float, bool, list, dict, tuple)):
                continue
            if type(value).__module__ == "ratel.ui.state":
                continue
            state_service_attrs.append(name)
        return {
            "modules": sorted(sys.modules.keys()),
            "services": [type(self.services).__name__],
            "service_registry": sorted(self._service_registry.values()),
            "state_service_attributes": state_service_attrs,
            "backend": "MOCK",
            "mode": MODE_LABEL,
            "page_count": len(PAGE_ORDER),
        }

    # --- header/footer/navigasi ---
    def _ram_label(self) -> str:
        mb = read_host_ram_mb()
        if mb is None:
            return f"{RAM_LABEL}: TIDAK TERSEDIA"
        return f"{RAM_LABEL}: {mb} MB"

    @staticmethod
    def _fit_lines(variants: list[list[str]], width: int) -> list[str]:
        limit = max(10, width - 4)
        for lines in variants:
            if max(len(line) for line in lines) <= limit:
                return lines
        return variants[-1]

    def _header_lines(self, width: int) -> list[str]:
        version = self.version
        target = str(self.state.target.get("name", "-"))
        clock = _now_clock()
        ram = self._ram_label()
        mode = MODE_LABEL
        sec = SECURITY_LABEL
        variants = [
            [f"R.A.T.E.L. {version}  |  {mode}  |  TARGET: {target}  |  CLOCK: {clock}  |  {ram}  |  {sec}"],
            [f"R.A.T.E.L. {version}  |  {mode}  |  CLOCK: {clock}", f"TARGET: {target}  |  {ram}  |  {sec}"],
            [f"R.A.T.E.L. {version} | {mode} | {clock}", f"TARGET: {target} | {ram}", f"{sec} | NAV: 1-9, 0, -"],
            [f"R.A.T.E.L. {version} | {mode}", f"CLOCK: {clock} | TARGET: {target}", ram, f"{sec} | NAV: 1-9, 0, -"],
            [f"R.A.T.E.L. {version} | {mode}", f"CLOCK: {clock} | TARGET: {target}", ram, sec, "NAV: 1-9, 0, -"],
        ]
        return self._fit_lines(variants, width)

    def _header_panel(self, width: int) -> Panel:
        lines = self._header_lines(width)
        if len(lines) == 1:
            body: Any = Text(lines[0], style=HEADER_STYLE, justify="center")
        else:
            parts: list[Text] = []
            for line in lines:
                style = theme.ERROR_STYLE if line.startswith(SECURITY_LABEL) else HEADER_STYLE
                parts.append(Text(line, style=style))
            body = Group(*parts)
        return Panel(body, border_style=theme.BORDER)

    def _footer_lines(self, width: int) -> list[str]:
        version = self.version
        hints = "  ".join(DISPLAY_KEYS)
        variants = [
            [f" {hints}  |  v{version}  |  MOCK — NO LIVE BACKEND "],
            [hints, f"v{version}  |  MOCK — NO LIVE BACKEND"],
            [
                "[1-9, 0, -] Halaman  [Tab] Berikut  [Esc] Dashboard  [q] Keluar",
                "[Enter] Detail  [?] Bantuan  |  " + f"v{version}  |  MOCK — NO LIVE BACKEND",
            ],
            [
                "[1-9,0,-] Halaman  [Tab] Berikut  [Esc] Dashboard",
                "[Enter] Detail  [?] Bantuan  [q] Keluar",
                f"v{version}  |  MOCK — NO LIVE BACKEND",
            ],
            [
                "[1-9,0,-] Halaman  [Tab] Berikut",
                "[Esc] Dashboard  [q] Keluar",
                "[Enter] Detail  [?] Bantuan",
                "MOCK — NO LIVE BACKEND",
            ],
        ]
        return self._fit_lines(variants, width)

    def _footer_panel(self, width: int) -> Panel:
        lines = self._footer_lines(width)
        if len(lines) == 1:
            body: Any = Text(lines[0], style="bold white", justify="center")
        else:
            parts = []
            for idx, line in enumerate(lines):
                style = "bold white" if idx == 0 else theme.TEXT_SECONDARY
                parts.append(Text(line, style=style))
            body = Group(*parts)
        return Panel(body, border_style=theme.BORDER)

    def _nav_panel(self, width: int) -> Panel:
        compact = width < 120
        lines: list[Text] = []
        for page_id in PAGE_ORDER:
            meta = PAGE_META[page_id]
            marker = ">" if page_id == self.state.current_page else " "
            if compact:
                label = f"{marker}{meta['number']} {meta['short']}"
            else:
                label = f"{marker} {meta['number']} {meta['title']}"
            style = theme.CURSOR if page_id == self.state.current_page else theme.TEXT
            lines.append(Text(label, style=style))
        return Panel(Group(*lines), title="NAVIGASI", border_style=theme.BORDER, padding=(0, 0))

    def _help_panel(self) -> Panel:
        text = Text()
        for key, desc in HELP_LINES:
            text.append(f"{key:<22}", style="bold cyan")
            text.append(desc + "\n")
        return Panel(text, title="BANTUAN TOMBOL — ? atau Esc untuk menutup", border_style=theme.BORDER_FOCUS)

    # --- render ---
    def render(self, width: int | None = None, height: int | None = None) -> Layout:
        size = self.console.size
        width = width if width is not None else size.width
        height = height if height is not None else size.height

        header_rows = len(self._header_lines(width)) + 2
        footer_rows = len(self._footer_lines(width)) + 2

        layout = Layout()
        layout.split_column(
            Layout(name="header", size=header_rows),
            Layout(name="body"),
            Layout(name="footer", size=footer_rows),
        )
        layout["header"].update(self._header_panel(width))
        layout["footer"].update(self._footer_panel(width))

        if width >= 120:
            nav_size = 24
        elif width >= 80:
            nav_size = 18
        else:
            nav_size = 0

        content_width = max(20, width - nav_size)
        content_height = max(6, height - header_rows - footer_rows)

        if self.state.show_help:
            content: Any = self._help_panel()
        else:
            content = pages.render_page(self.state.current_page, self.state, content_width, content_height)

        if nav_size > 0:
            layout["body"].split_row(
                Layout(name="nav", size=nav_size),
                Layout(name="content"),
            )
            layout["nav"].update(self._nav_panel(width))
            layout["content"].update(content)
        else:
            layout["body"].update(content)
        return layout

    # --- siklus hidup ---
    @staticmethod
    def _stdin_is_tty() -> bool:
        try:
            return bool(sys.stdin.isatty())
        except Exception:
            return False

    def run(self) -> int:
        """Jalankan demo. Pada stdin non-TTY: cetak satu bingkai lalu keluar tanpa pemindaian."""
        if not self._stdin_is_tty():
            size = self.console.size
            self.console.print(self.render(size.width, size.height))
            return 0

        size = self.console.size
        with Live(
            self.render(size.width, size.height),
            console=self.console,
            screen=True,
            refresh_per_second=8,
        ) as live:
            with KeyReader() as reader:
                try:
                    while self.running:
                        size = self.console.size
                        live.update(self.render(size.width, size.height))
                        key = reader.read_key(0.1)
                        if key:
                            action = handle_key(self.state, key)
                            if action == "quit":
                                self.running = False
                except KeyboardInterrupt:
                    pass
        return 0
