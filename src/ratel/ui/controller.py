"""Controller input untuk Shell pratinjau R.A.T.E.L.

Controller hanya menerjemahkan tombol menjadi perubahan state.
Tidak memanggil service. Modul ini tidak mengimpor production service.
"""

from __future__ import annotations

from .state import FILTER_LEVELS, PAGE_BY_NUMBER, PAGE_ORDER, AppState


def _next_page(page_id: str, step: int) -> str:
    idx = PAGE_ORDER.index(page_id)
    return PAGE_ORDER[(idx + step) % len(PAGE_ORDER)]


def _cycle_filter(current: str) -> str:
    idx = FILTER_LEVELS.index(current) if current in FILTER_LEVELS else 0
    return FILTER_LEVELS[(idx + 1) % len(FILTER_LEVELS)]


def handle_key(state: AppState, key: str) -> str | None:
    """Terapkan satu tombol kanonis. Mengembalikan 'quit' bila aplikasi harus berhenti."""
    if key == "q":
        return "quit"

    if key == "?":
        state.show_help = not state.show_help
        return None

    if state.show_help:
        if key in ("esc", "enter", "?"):
            state.show_help = False
        return None

    if key in PAGE_BY_NUMBER:
        state.current_page = PAGE_BY_NUMBER[key]
        state.current().detail_open = False
        return None

    if key == "tab":
        state.current_page = _next_page(state.current_page, 1)
        state.current().detail_open = False
        return None

    if key == "shift_tab":
        state.current_page = _next_page(state.current_page, -1)
        state.current().detail_open = False
        return None

    if key == "esc":
        page = state.current()
        if page.detail_open:
            page.detail_open = False
        else:
            state.current_page = "dashboard"
        return None

    if key == "enter":
        page = state.current()
        if state.row_count(page.page_id) > 0:
            page.detail_open = not page.detail_open
        return None

    if key in ("up", "down"):
        page = state.current()
        total = state.row_count(page.page_id)
        if total > 0:
            step = -1 if key == "up" else 1
            page.selected_index = (page.selected_index + step) % total
        return None

    if key == "f":
        if state.current_page in ("findings", "activity"):
            page = state.current()
            page.filter = _cycle_filter(page.filter)
            page.selected_index = 0
            page.detail_open = False
        return None

    if key == "space":
        if state.current_page == "settings":
            prefs = state.preferences
            prefs["ringkas"] = not bool(prefs.get("ringkas", False))
        return None

    return None
