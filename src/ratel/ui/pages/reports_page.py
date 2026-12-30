"""Halaman Reports untuk Shell pratinjau R.A.T.E.L.

Semua laporan berstatus DEMO. Ekspor tidak tersedia (NOT IMPLEMENTED).
"""

from __future__ import annotations

from rich.console import Group
from rich.text import Text

from .. import components as c
from .. import theme
from ..state import AppState, PAGE_META

PAGE_ID = "reports"


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    page = state.page(PAGE_ID)
    rows = state.reports
    selected = page.selected_index % len(rows) if rows else None

    table = c.make_table(
        ["ID", "TITLE", "TARGET", "FORMAT", "CREATED", "STATUS"],
        [
            [
                row.get("id", ""),
                row.get("title", ""),
                row.get("target", ""),
                row.get("format", ""),
                row.get("created", ""),
                row.get("status", "DEMO"),
            ]
            for row in rows
        ],
        selected_index=selected,
    )

    if rows and selected is not None:
        current = rows[selected]
        preview = c.kv_panel(
            f"PRATINJAU LAPORAN — {current.get('id', '')} (DEMO)",
            [
                ("Judul", current.get("title", "")),
                ("Target", current.get("target", "")),
                ("Format", current.get("format", "")),
                ("Dibuat", current.get("created", "")),
                ("Status", "DEMO"),
                ("Ekspor", "NOT IMPLEMENTED — tidak tersedia dalam demo"),
            ],
        )
    else:
        preview = c.empty_state("Tidak ada metadata laporan (DEMO).")

    note = Text("EKSPOR: NOT IMPLEMENTED — tidak ada berkas yang ditulis dalam demo.", style=theme.ERROR_STYLE)
    body = Group(table, preview, note)
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
