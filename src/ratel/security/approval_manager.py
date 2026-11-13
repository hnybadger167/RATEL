"""Manajer Persetujuan Operator untuk Aksi Tingkat P2."""

from __future__ import annotations
from typing import Any, Callable


class ManajerPersetujuan:
    def __init__(self) -> None:
        self._ui_callback: Callable[[str, dict[str, Any]], bool] | None = None

    def set_ui_callback(self, cb: Callable[[str, dict[str, Any]], bool]) -> None:
        self._ui_callback = cb

    def minta_persetujuan(self, aksi: str, parameter: dict[str, Any]) -> bool:
        if self._ui_callback is not None:
            return self._ui_callback(aksi, parameter)
        print(f"\n[RATEL GUARD — P2 APPROVAL REQUIRED]")
        print(f"  Aksi     : {aksi}")
        print(f"  Parameter: {parameter}")
        ans = input("Izinkan eksekusi aksi ini? [y/N]: ").strip().lower()
        return ans == "y"
