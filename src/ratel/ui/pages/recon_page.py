"""Halaman Reconnaissance untuk Shell pratinjau R.A.T.E.L."""

from __future__ import annotations

from rich.console import Group
from rich.text import Text

from .. import components as c
from ..state import AppState, PAGE_META

PAGE_ID = "recon"


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    page = state.page(PAGE_ID)
    rows = state.recon
    selected = page.selected_index % len(rows) if rows else None

    summary = c.kv_panel(
        "RINGKASAN RECONNAISSANCE (MOCK)",
        [
            ("Total domain", f"{len(rows)} (MOCK)"),
            ("Status backend", "MOCK"),
            ("Sumber data", "DATA SIMULASI — bukan hasil pemindaian"),
        ],
    )

    table = c.make_table(
        ["DOMAIN", "IP", "SOURCE", "TIME", "STATUS"],
        [
            [
                row.get("domain", ""),
                row.get("ip", ""),
                row.get("source", ""),
                row.get("time", ""),
                row.get("status", ""),
            ]
            for row in rows
        ],
        selected_index=selected,
    )

    note = Text("Semua baris adalah data latihan berlabel MOCK.", style="dim")
    body = Group(summary, table, note)
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
