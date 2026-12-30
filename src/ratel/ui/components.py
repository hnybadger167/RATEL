"""Komponen bersama Shell pratinjau R.A.T.E.L.

Semua komponen hanya menerima data dari state; tidak memanggil service.
Modul ini tidak mengimpor production service.
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from rich import box
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import theme


def badge(label: str, style: str) -> Text:
    """Label teks dengan style; label selalu tampil sehingga warna bukan satu-satunya pembeda."""
    return Text(f" {label} ", style=style)


def severity_badge(level: str) -> Text:
    key = str(level).upper()
    style = theme.SEVERITY_STYLES.get(key, theme.TEXT_SECONDARY)
    return Text(f" {key} ", style=style)


def backend_badge(label: str) -> Text:
    key = str(label).upper()
    style = theme.BACKEND_STYLES.get(key, theme.TEXT_SECONDARY)
    return Text(f" BACKEND: {key} ", style=style)


def mode_badge() -> Text:
    return Text(f" {theme.MODE_LABEL} ", style=theme.DEMO_STYLES["MOCK"])


def security_badge() -> Text:
    return Text(f" {theme.SECURITY_LABEL} ", style=theme.ERROR_STYLE)


def status_badge(label: str) -> Text:
    key = str(label).upper()
    style = (
        theme.BACKEND_STYLES.get(key)
        or theme.EXECUTION_STYLES.get(key)
        or theme.DEMO_STYLES.get(key)
        or theme.TEXT_SECONDARY
    )
    return Text(f" {key} ", style=style)


def confidence_text(value: str | None = None) -> Text:
    label = value if value in theme.CONFIDENCE_STYLES else theme.NOT_PROVIDED
    return Text(label, style=theme.CONFIDENCE_STYLES[label])


def verification_text(value: str | None = None) -> Text:
    label = value if value in theme.VERIFICATION_STYLES else theme.NOT_PROVIDED
    return Text(label, style=theme.VERIFICATION_STYLES[label])


def page_header(title: str, backend: str, width: int = 120) -> Any:
    """Judul halaman wajib disertai MODE dan BACKEND.

    Pada lebar sempit (<80 kolom) label diletakkan pada baris terpisah agar
    label BACKEND tidak terpotong di tengah kata.
    """
    badges = Text()
    badges.append_text(mode_badge())
    badges.append(" ")
    badges.append_text(backend_badge(backend))
    if width < 80:
        title_line = Text(title, style=f"bold {theme.TEXT}")
        return Group(title_line, badges)
    line = Text()
    line.append(title, style=f"bold {theme.TEXT}")
    line.append("   ")
    line.append_text(mode_badge())
    line.append(" ")
    line.append_text(backend_badge(backend))
    return line


def page_frame(title: str, backend: str, body: Any, width: int = 120) -> Group:
    return Group(page_header(title, backend, width), body)


def make_table(
    columns: Sequence[str],
    rows: Iterable[Sequence[Any]],
    *,
    selected_index: int | None = None,
    header_style: str = "bold white",
) -> Table:
    table = Table(
        box=box.SIMPLE,
        border_style=theme.BORDER,
        header_style=header_style,
        expand=True,
        padding=(0, 1),
        show_edge=False,
    )
    for col in columns:
        table.add_column(str(col), overflow="fold")
    for idx, row in enumerate(rows):
        cells: list[Text] = []
        for cell in row:
            if isinstance(cell, Text):
                cells.append(cell)
            else:
                cells.append(Text(str(cell)))
        style = theme.CURSOR if selected_index is not None and idx == selected_index else ""
        table.add_row(*cells, style=style)
    return table


def card(title: str, value: str, subtitle: str = "") -> Panel:
    body = Text()
    body.append(str(value), style="bold white")
    if subtitle:
        body.append("\n")
        body.append(subtitle, style=theme.TEXT_SECONDARY)
    return Panel(body, title=title, border_style=theme.BORDER)


def kv_panel(title: str, pairs: Iterable[tuple[str, Any]], *, border_style: str | None = None) -> Panel:
    text = Text()
    for key, value in pairs:
        if text.plain:
            text.append("\n")
        text.append(f"{key}: ", style="bold white")
        if isinstance(value, Text):
            text.append_text(value)
        else:
            text.append(str(value), style=theme.TEXT)
    return Panel(text, title=title, border_style=border_style or theme.BORDER)


def form_panel(title: str, rows: Iterable[tuple[str, Any]]) -> Panel:
    """Form preferensi lokal; nilai hanya berada di memori."""
    return kv_panel(title, rows, border_style=theme.BORDER_FOCUS)


def empty_state(message: str) -> Panel:
    return Panel(Text(f"STATE: EMPTY — {message}", style=theme.TEXT_SECONDARY), title="EMPTY", border_style=theme.BORDER)


def loading_state(message: str) -> Panel:
    return Panel(Text(f"STATE: LOADING — {message}", style="yellow"), title="LOADING", border_style=theme.BORDER)


def error_state(message: str) -> Panel:
    return Panel(Text(f"STATE: ERROR — {message}", style=theme.ERROR_STYLE), title="ERROR", border_style=theme.ERROR_STYLE)


def note_line(message: str, style: str | None = None) -> Text:
    return Text(message, style=style or theme.TEXT_SECONDARY)
