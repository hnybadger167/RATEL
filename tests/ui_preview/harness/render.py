"""Utilitas merender bingkai Preview Mode menjadi teks polos."""

from __future__ import annotations

import io
from typing import Any

from rich.console import Console


def render_text(app: Any, width: int, height: int) -> str:
    buf = io.StringIO()
    console = Console(
        file=buf,
        width=width,
        height=height,
        force_terminal=False,
        color_system=None,
        legacy_windows=False,
    )
    console.print(app.render(width, height))
    return buf.getvalue()


def make_app(width: int = 140, height: int = 40):
    from ratel.ui.services import MockServices
    from ratel.ui.shell import ShellApp

    console = Console(
        file=io.StringIO(),
        width=width,
        height=height,
        force_terminal=False,
        color_system=None,
        legacy_windows=False,
    )
    return ShellApp(MockServices(), console=console)
