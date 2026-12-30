"""Halaman Loot Hunter untuk Shell pratinjau R.A.T.E.L."""

from __future__ import annotations

from rich.console import Group
from rich.text import Text

from .. import components as c
from ..state import AppState, PAGE_META

PAGE_ID = "loot"


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    page = state.page(PAGE_ID)
    rows = state.loot
    selected = page.selected_index % len(rows) if rows else None

    table = c.make_table(
        ["PATH", "STATUS", "SIZE", "SOURCE"],
        [
            [
                row.get("path", ""),
                row.get("status", ""),
                row.get("size", ""),
                row.get("source", ""),
            ]
            for row in rows
        ],
        selected_index=selected,
    )

    if rows and selected is not None:
        current = rows[selected]
        evidence = c.kv_panel(
            f"BUKTI — {current.get('path', '')} (MOCK)",
            [
                ("Status", current.get("status", "MOCK")),
                ("Sumber", current.get("source", "MOCK")),
                ("Bukti", current.get("evidence", "MOCK")),
                ("Tindak lanjut", "NOT IMPLEMENTED — tidak tersedia dalam demo"),
            ],
        )
    else:
        evidence = c.empty_state("Tidak ada data loot (MOCK).")

    note = Text("Seluruh baris adalah data simulasi (MOCK).", style="dim")
    body = Group(table, evidence, note)
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
