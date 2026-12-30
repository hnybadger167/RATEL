"""Abstraksi input terminal lintas platform untuk Shell pratinjau R.A.T.E.L.

POSIX memakai termios/tty/select; Windows memakai msvcrt sebagai fallback.
Modul ini tidak mengimpor production service.
"""

from __future__ import annotations

import os
import select
import sys
from typing import IO, Any

# Pemetaan escape sequence POSIX ke nama tombol kanonis
_CSI_KEYS: dict[str, str] = {
    "A": "up",
    "B": "down",
    "C": "right",
    "D": "left",
    "Z": "shift_tab",
}

_CHAR_KEYS: dict[str, str] = {
    "\r": "enter",
    "\n": "enter",
    "\t": "tab",
    " ": "space",
    "?": "?",
    "q": "q",
    "Q": "q",
    "f": "f",
    "F": "f",
    "-": "-",
}


def normalize_char(ch: str) -> str | None:
    if ch in _CHAR_KEYS:
        return _CHAR_KEYS[ch]
    if ch.isdigit():
        return ch
    return None


class KeyReader:
    """Pembaca tombol kanonis. Cukup dipakai dalam blok `with`."""

    def __init__(self, stream: IO[Any] | None = None) -> None:
        self.stream = stream if stream is not None else sys.stdin
        self._posix = os.name != "nt"
        self._old_settings: Any = None
        self._fd: int | None = None
        self._active = False

    def is_tty(self) -> bool:
        try:
            return bool(self.stream.isatty())
        except Exception:
            return False

    # --- siklus hidup ---
    def open(self) -> "KeyReader":
        if not self.is_tty() or self._active:
            return self
        if self._posix:
            import termios
            import tty

            fd: int = self.stream.fileno()
            self._fd = fd
            self._old_settings = termios.tcgetattr(fd)
            tty.setcbreak(fd)
        self._active = True
        return self

    def close(self) -> None:
        if self._active and self._posix and self._old_settings is not None and self._fd is not None:
            import termios

            try:
                termios.tcsetattr(self._fd, termios.TCSADRAIN, self._old_settings)
            except Exception:
                pass
        self._active = False
        self._old_settings = None

    def __enter__(self) -> "KeyReader":
        return self.open()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # --- pembacaan ---
    def _read_byte(self, timeout: float) -> str | None:
        try:
            ready, _, _ = select.select([self.stream], [], [], timeout)
        except Exception:
            return None
        if not ready:
            return None
        try:
            data = os.read(self._fd if self._fd is not None else self.stream.fileno(), 1)
        except Exception:
            return None
        if not data:
            return None
        return data.decode("latin-1")

    def _read_posix(self, timeout: float) -> str | None:
        ch = self._read_byte(timeout)
        if ch is None:
            return None
        if ch == "\x1b":
            nxt = self._read_byte(0.05)
            if nxt is None:
                return "esc"
            if nxt == "[":
                code = self._read_byte(0.05)
                if code is None:
                    return "esc"
                return _CSI_KEYS.get(code, "unknown")
            return "esc"
        return normalize_char(ch)

    def _read_windows(self, timeout: float) -> str | None:
        import msvcrt  # type: ignore[import-not-found]
        import time

        deadline = time.monotonic() + max(timeout, 0.0)
        while True:
            kbhit = getattr(msvcrt, "kbhit", None)
            getwch = getattr(msvcrt, "getwch", None)
            if kbhit is None or getwch is None:
                return None
            if kbhit():
                ch = getwch()
                if ch in ("\x00", "\xe0"):
                    code = getwch()
                    return {"H": "up", "P": "down", "K": "left", "M": "right"}.get(code, "unknown")
                return normalize_char(ch)
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.01)

    def read_key(self, timeout: float = 0.1) -> str | None:
        if not self.is_tty():
            return None
        if self._posix:
            return self._read_posix(timeout)
        return self._read_windows(timeout)


def terminal_backend() -> str:
    """Nama backend input yang aktif, berguna untuk diagnostik dan uji."""
    return "posix-termios" if os.name != "nt" else "windows-msvcrt"
