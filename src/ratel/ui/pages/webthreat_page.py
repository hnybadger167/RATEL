"""Halaman Web Threat Hunter untuk Shell pratinjau R.A.T.E.L."""

from __future__ import annotations

from rich.console import Group
from rich.text import Text

from .. import components as c
from ..state import AppState, PAGE_META

PAGE_ID = "webthreat"


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    page = state.page(PAGE_ID)
    rows = state.web
    selected = page.selected_index % len(rows) if rows else None

    table = c.make_table(
        ["ID", "LEVEL", "TITLE", "TARGET", "STATUS"],
        [
            [
                row.get("id", ""),
                c.severity_badge(str(row.get("level", "INFO"))),
                row.get("title", ""),
                row.get("target", ""),
                row.get("status", "MOCK"),
            ]
            for row in rows
        ],
        selected_index=selected,
    )

    if rows and selected is not None:
        current = rows[selected]
        detail = c.kv_panel(
            f"DETAIL TEMUAN WEB — {current.get('id', '')} (MOCK)",
            [
                ("Judul", current.get("title", "")),
                ("Target", current.get("target", "")),
                ("Bukti", current.get("evidence", "MOCK")),
                ("Tindak lanjut", "NOT IMPLEMENTED — tidak tersedia dalam demo"),
            ],
        )
    else:
        detail = c.empty_state("Tidak ada temuan web (MOCK).")

    note = Text("Seluruh temuan adalah data simulasi (MOCK).", style="dim")
    body = Group(table, detail, note)
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
