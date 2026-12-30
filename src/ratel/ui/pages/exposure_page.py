"""Halaman Service Exposure untuk Shell pratinjau R.A.T.E.L."""

from __future__ import annotations

from rich.console import Group
from rich.text import Text

from .. import components as c
from ..state import AppState, PAGE_META

PAGE_ID = "exposure"


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    page = state.page(PAGE_ID)
    rows = state.exposure
    selected = page.selected_index % len(rows) if rows else None

    table = c.make_table(
        ["HOST", "PORT", "SERVICE", "STATE", "TLS"],
        [
            [
                row.get("host", ""),
                row.get("port", ""),
                row.get("service", ""),
                row.get("state", ""),
                row.get("tls", ""),
            ]
            for row in rows
        ],
        selected_index=selected,
    )

    tls = state.tls
    tls_panel = c.kv_panel(
        "TLS (MOCK)",
        [
            ("Subjek", tls.get("subject", "-")),
            ("Penerbit", tls.get("issuer", "-")),
            ("Berlaku sampai", tls.get("valid_until", "-")),
            ("Status", tls.get("status", "MOCK")),
        ],
    )

    note = Text("Data port dan TLS adalah simulasi (MOCK).", style="dim")
    body = Group(table, tls_panel, note)
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
