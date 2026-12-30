"""Halaman Dashboard untuk Shell pratinjau R.A.T.E.L."""

from __future__ import annotations

from rich.columns import Columns
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .. import components as c
from .. import theme
from ..state import AppState, PAGE_META

PAGE_ID = "dashboard"


def _compact_cards(state: AppState) -> Text:
    target = state.target.get("name", "-")
    mock_modules = sum(1 for m in state.modules if str(m.get("status", "")).upper() == "MOCK")
    design_only = sum(1 for m in state.modules if str(m.get("status", "")).upper() == "DESIGN ONLY")
    line = Text()
    line.append(f"TARGET: {target} (MOCK)", style="bold white")
    line.append(" | ", style=theme.TEXT_SECONDARY)
    line.append(f"FINDINGS: {len(state.findings)} MOCK", style="white")
    line.append(" | ", style=theme.TEXT_SECONDARY)
    line.append(f"MODULES: {mock_modules} MOCK / {design_only} DESIGN ONLY", style="white")
    line.append(" | ", style=theme.TEXT_SECONDARY)
    line.append("BACKEND: MOCK", style="white")
    return line


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    target = state.target.get("name", "-")
    mock_modules = sum(1 for m in state.modules if str(m.get("status", "")).upper() == "MOCK")
    design_only = sum(1 for m in state.modules if str(m.get("status", "")).upper() == "DESIGN ONLY")

    if height < 30:
        cards = _compact_cards(state)
    else:
        cards = Columns(
            [
                c.card("TARGET", f"{target} (MOCK)", "TARGET DEMO"),
                c.card("FINDINGS", f"{len(state.findings)} MOCK", "DATA SIMULASI"),
                c.card("MODULES", f"{mock_modules} MOCK / {design_only} DESIGN ONLY", "STATUS MODUL"),
                c.card("BACKEND", "MOCK", "TANPA BACKEND LANGSUNG"),
            ],
            expand=True,
        )

    activity_table = Table(
        box=None,
        expand=True,
        show_header=True,
        header_style="bold white",
        padding=(0, 1),
    )
    activity_table.add_column("TIME")
    activity_table.add_column("LEVEL")
    activity_table.add_column("MESSAGE")
    for row in state.activities[-5:]:
        activity_table.add_row(
            str(row.get("time", "")),
            c.severity_badge(str(row.get("level", "INFO"))),
            Text(str(row.get("message", ""))),
        )
    activity_panel = Panel(activity_table, title="AKTIVITAS TERBARU (MOCK)", border_style=theme.BORDER)

    note = Text()
    note.append("SECURITY: NOT IMPLEMENTED", style=theme.ERROR_STYLE)
    note.append(" — tidak ada gate keamanan atau pemindaian aktif dalam demo. ", style=theme.TEXT_SECONDARY)
    note.append("ANALISIS: teks statis MOCK.", style=theme.TEXT_SECONDARY)

    body = Group(cards, activity_panel, note)
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
