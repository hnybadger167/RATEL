"""Halaman Settings untuk Shell pratinjau R.A.T.E.L.

Form preferensi hanya mengubah nilai di memori. Tidak ada penulisan disk.
"""

from __future__ import annotations

from rich.console import Group
from rich.text import Text

from .. import components as c
from .. import theme
from ..state import AppState, PAGE_META

PAGE_ID = "settings"


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    prefs = state.preferences

    form = c.form_panel(
        "FORM PREFERENSI LOKAL (MOCK — HANYA MEMORI)",
        [
            ("Tema", prefs.get("tema", "SOC Gelap (MOCK)")),
            ("Interval detak", f"{prefs.get('interval_detak', 2)} detik (MOCK)"),
            ("Filter bawaan", prefs.get("filter_bawaan", "ALL")),
            ("Mode ringkas", "YA" if prefs.get("ringkas") else "TIDAK"),
            ("Aksi", "[spasi] Ubah mode ringkas di memori"),
        ],
    )

    module_table = c.make_table(
        ["MODUL", "STATUS"],
        [
            [str(row.get("name", "")), c.status_badge(str(row.get("status", "MOCK")))]
            for row in state.modules
        ],
    )
    module_panel_title = "STATUS MODUL"

    integration_panel = c.kv_panel(
        "STATUS INTEGRASI (TIDAK AKTIF)",
        [
            ("Security gate", "NOT IMPLEMENTED"),
            ("Hermes AI", "NOT IMPLEMENTED"),
            ("MCP Bridge", "NOT IMPLEMENTED"),
            ("Ekspor laporan", "NOT IMPLEMENTED"),
            ("Penulisan preferensi", "TIDAK ADA — hanya memori"),
        ],
    )

    note = Text("Perubahan preferensi hanya berlaku di memori dan hilang saat keluar (MOCK).", style=theme.TEXT_SECONDARY)
    body = Group(
        form,
        Text(module_panel_title, style="bold white"),
        module_table,
        integration_panel,
        note,
    )
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
