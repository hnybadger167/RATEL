"""Halaman SSH Threat Hunter untuk Shell pratinjau R.A.T.E.L.

Halaman ini permanen berstatus DESIGN ONLY. Tidak ada aksi karantina.
"""

from __future__ import annotations

from rich.console import Group
from rich.text import Text

from .. import components as c
from .. import theme
from ..state import AppState, PAGE_META

PAGE_ID = "sshthreat"


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    page = state.page(PAGE_ID)
    rows = state.ssh_iocs
    selected = page.selected_index % len(rows) if rows else None

    banner = Text()
    banner.append(" STATUS: DESIGN ONLY ", style=theme.BACKEND_STYLES["DESIGN ONLY"])
    banner.append("  Rancangan belum diimplementasikan. ", style=theme.TEXT_SECONDARY)
    banner.append("KARANTINA: TIDAK TERSEDIA", style=theme.ERROR_STYLE)
    banner.append(" — tidak ada aksi aktif.", style=theme.TEXT_SECONDARY)

    table = c.make_table(
        ["TIPE", "NILAI", "SUMBER", "CATATAN"],
        [
            [
                row.get("type", ""),
                row.get("value", ""),
                row.get("source", ""),
                row.get("note", ""),
            ]
            for row in rows
        ],
        selected_index=selected,
    )

    note_panel = c.kv_panel(
        "CATATAN MODUL (DESIGN ONLY)",
        [
            ("Status modul", "DESIGN ONLY — belum ada implementasi"),
            ("Aksi karantina", "TIDAK TERSEDIA"),
            ("Sumber data", "MOCK — simulasi tampilan"),
        ],
    )

    body = Group(banner, table, note_panel)
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
