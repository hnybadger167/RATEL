"""Halaman Findings untuk Shell pratinjau R.A.T.E.L.

Halaman ini adalah area konten prioritas. Confidence dan verification
tidak tersedia pada kontrak aktual sehingga ditampilkan sebagai NOT PROVIDED.
"""

from __future__ import annotations

from rich.console import Group
from rich.panel import Panel
from rich.text import Text

from .. import components as c
from .. import theme
from ..state import AppState, PAGE_META

PAGE_ID = "findings"


def _columns_for_width(width: int) -> list[str]:
    if width >= 120:
        return ["ID", "LEVEL", "PLUGIN", "TITLE", "TARGET", "TIME", "CONFIDENCE", "VERIFICATION"]
    if width >= 80:
        return ["ID", "LEVEL", "PLUGIN", "TITLE", "CONFIDENCE", "VERIFICATION"]
    return ["ID", "LEVEL", "TITLE"]


def _row_cells(row: dict, columns: list[str]) -> list:
    mapping = {
        "ID": row.get("id", ""),
        "LEVEL": c.severity_badge(str(row.get("level", "INFO"))),
        "PLUGIN": row.get("plugin", ""),
        "TITLE": row.get("title", ""),
        "TARGET": row.get("target", ""),
        "TIME": row.get("time", ""),
        "CONFIDENCE": c.confidence_text(row.get("confidence")),
        "VERIFICATION": c.verification_text(row.get("verification")),
    }
    return [mapping.get(col, "") for col in columns]


def _detail_panel(row: dict) -> Panel:
    mitigation = row.get("mitigation", {})
    steps = mitigation.get("steps_id", []) if isinstance(mitigation, dict) else []
    tags = row.get("tags", [])
    text = Text()
    lines = [
        ("ID", row.get("id", "")),
        ("PLUGIN", row.get("plugin", "")),
        ("LEVEL", row.get("level", "")),
        ("TITLE", row.get("title", "")),
        ("DESCRIPTION", row.get("description", "")),
        ("EVIDENCE", row.get("evidence", "")),
        ("RESOURCE", str(row.get("resource", ""))),
        ("TARGET", row.get("target", "")),
        ("MITIGATION", "; ".join(steps) if steps else "-"),
        ("TAGS", ", ".join(tags) if tags else "-"),
    ]
    for key, value in lines:
        text.append(f"{key:<14}: ", style="bold white")
        text.append(str(value), style=theme.TEXT)
        text.append("\n")
    text.append("CONFIDENCE    : ", style="bold white")
    text.append_text(c.confidence_text(row.get("confidence")))
    text.append("\n")
    text.append("VERIFICATION  : ", style="bold white")
    text.append_text(c.verification_text(row.get("verification")))
    text.append("\n")
    text.append("REMEDIASI     : ", style="bold white")
    text.append("NOT IMPLEMENTED — tombol dinonaktifkan pada demo", style=theme.ERROR_STYLE)
    return Panel(text, title="DETAIL FINDING (MOCK)", border_style=theme.BORDER_FOCUS)


def render(state: AppState, width: int, height: int):
    meta = PAGE_META[PAGE_ID]
    page = state.page(PAGE_ID)
    rows = state.visible_findings(page.filter)
    selected = page.selected_index % len(rows) if rows else None

    filter_line = Text()
    filter_line.append(f"FILTER: {page.filter}", style="bold white")
    filter_line.append("   [f] Ubah filter", style=theme.TEXT_SECONDARY)
    filter_line.append("   [Enter] Detail", style=theme.TEXT_SECONDARY)

    columns = _columns_for_width(width)
    if rows:
        table = c.make_table(
            columns,
            [_row_cells(row, columns) for row in rows],
            selected_index=selected,
        )
    else:
        table = c.empty_state("Tidak ada finding untuk filter ini (MOCK).")

    parts: list = [filter_line, table]
    if page.detail_open and rows and selected is not None:
        parts.append(_detail_panel(rows[selected]))
    else:
        parts.append(Text("Pilih baris dengan panah, tekan Enter untuk membuka detail (MOCK).", style="dim"))

    body = Group(*parts)
    return c.page_frame(meta["title"], meta["backend"], body, width=width)
