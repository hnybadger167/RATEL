"""Manajer Persetujuan Operator untuk Aksi Tingkat P2."""

from __future__ import annotations

import select
import sys
from typing import Any, Callable

from ratel.security.audit import catat_audit


class ManajerPersetujuan:
    """Meminta persetujuan operator untuk aksi P2 dengan batas waktu (fail-closed)."""

    def __init__(self, batas_waktu: float = 30.0) -> None:
        self._ui_callback: Callable[[str, dict[str, Any]], bool] | None = None
        self.batas_waktu = batas_waktu

    def set_ui_callback(self, cb: Callable[[str, dict[str, Any]], bool]) -> None:
        self._ui_callback = cb

    def minta_persetujuan(
        self,
        aksi: str,
        parameter: dict[str, Any],
        batas_waktu: float | None = None,
    ) -> bool:
        if self._ui_callback is not None:
            try:
                disetujui = bool(self._ui_callback(aksi, parameter))
            except Exception as exc:  # callback rusak tidak boleh meloloskan aksi
                catat_audit("persetujuan_callback_gagal", aksi=aksi, galat=str(exc))
                return False
            catat_audit("persetujuan_operator", aksi=aksi, disetujui=disetujui)
            return disetujui

        print("\n[RATEL GUARD — P2 APPROVAL REQUIRED]")
        print(f"  Aksi     : {aksi}")
        print(f"  Parameter: {parameter}")
        batas = self.batas_waktu if batas_waktu is None else batas_waktu
        try:
            if sys.stdin.isatty():
                siap, _, _ = select.select([sys.stdin], [], [], batas)
                if not siap:
                    print("[RATEL GUARD] Batas waktu persetujuan habis — aksi ditolak.")
                    catat_audit("persetujuan_timeout", aksi=aksi)
                    return False
            ans = input("Izinkan eksekusi aksi ini? [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt, OSError):
            ans = ""
        disetujui = ans == "y"
        catat_audit("persetujuan_operator", aksi=aksi, disetujui=disetujui)
        return disetujui
