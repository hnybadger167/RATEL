"""Halaman Posture Fingerprint untuk Shell pratinjau R.A.T.E.L."""

from __future__ import annotations

from rich.console import Group
from rich.text import Text

from .. import components as c
from ..state import AppState, PAGE_META

PAGE_ID = "posture"


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    page = state.page(PAGE_ID)

    stack_table = c.make_table(
        ["KOMPONEN", "NILAI"],
        [[key, value] for key, value in state.posture_stack],
    )

    headers = state.posture_headers
    selected = page.selected_index % len(headers) if headers else None
    header_table = c.make_table(
        ["HEADER", "STATUS"],
        [[key, value] for key, value in headers],
        selected_index=selected,
    )

    body = Group(
        Text("STACK TERDETEKSI (MOCK)", style="bold white"),
        stack_table,
        Text("HEADER KEAMANAN (MOCK)", style="bold white"),
        header_table,
        Text("Nilai adalah data simulasi (MOCK).", style="dim"),
    )
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
