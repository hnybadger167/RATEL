"""Halaman Activity Logs untuk Shell pratinjau R.A.T.E.L."""

from __future__ import annotations

from rich.console import Group
from rich.text import Text

from .. import components as c
from ..state import AppState, PAGE_META

PAGE_ID = "activity"


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    page = state.page(PAGE_ID)
    rows = state.visible_activities(page.filter)
    selected = page.selected_index % len(rows) if rows else None

    filter_line = Text()
    filter_line.append(f"FILTER LEVEL: {page.filter}", style="bold white")
    filter_line.append("   [f] Ubah filter", style="dim")

    if rows:
        table = c.make_table(
            ["TIME", "SOURCE", "JENIS", "LEVEL", "MESSAGE"],
            [
                [
                    row.get("time", ""),
                    row.get("source", ""),
                    row.get("jenis", ""),
                    c.severity_badge(str(row.get("level", "INFO"))),
                    row.get("message", ""),
                ]
                for row in rows
            ],
            selected_index=selected,
        )
    else:
        table = c.empty_state("Tidak ada aktivitas untuk filter ini (MOCK).")

    note = Text("Sumber konseptual: JenisEvent. Belum terhubung ke EventBus produksi (MOCK).", style="dim")
    body = Group(filter_line, table, note)
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
