"""Halaman Shell pratinjau R.A.T.E.L.

Setiap halaman hanya membaca AppState dan mengembalikan renderable Rich.
Halaman tidak memanggil service dan tidak mengimpor production service.
"""

from __future__ import annotations

from importlib import import_module
from typing import Any

_MODULE_NAMES: dict[str, str] = {
    "dashboard": "dashboard_page",
    "recon": "recon_page",
    "exposure": "exposure_page",
    "posture": "posture_page",
    "loot": "loot_page",
    "webthreat": "webthreat_page",
    "sshthreat": "sshthreat_page",
    "findings": "findings_page",
    "reports": "reports_page",
    "activity": "activity_page",
    "settings": "settings_page",
}


def page_module_name(page_id: str) -> str:
    return _MODULE_NAMES[page_id]


def render_page(page_id: str, state: Any, width: int, height: int) -> Any:
    module = import_module(f"{__name__}.{_MODULE_NAMES[page_id]}")
    return module.render(state, width, height)
