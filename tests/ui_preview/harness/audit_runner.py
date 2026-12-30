"""Harness bukti aktivitas runtime: sys.addaudithook.

Dijalankan sebagai proses OS baru:
    .venv/bin/python tests/ui_preview/harness/audit_runner.py [--diagnostics]

Hook dipasang setelah modul standar diimpor, sebelum preview_main dijalankan.
Peristiwa yang dicatat: open mode tulis, socket.*, subprocess.*, os.system,
os.exec*, os.spawn*, sqlite3.*, dan operasi tulis filesystem.
"""

from __future__ import annotations

import json
import os
import runpy
import sys

AUDIT_MARKER = "RATEL_AUDIT_EVENTS "

_WRITE_FLAGS = (
    getattr(os, "O_WRONLY", 0)
    | getattr(os, "O_RDWR", 0)
    | getattr(os, "O_CREAT", 0)
    | getattr(os, "O_APPEND", 0)
    | getattr(os, "O_TRUNC", 0)
)

_WATCH_EXACT = {
    "os.system",
    "os.mkdir",
    "os.remove",
    "os.rmdir",
    "os.rename",
    "os.chmod",
    "os.link",
    "os.symlink",
    "os.truncate",
}
_WATCH_PREFIXES = (
    "socket.",
    "subprocess.",
    "os.exec",
    "os.spawn",
    "os.posix_spawn",
    "sqlite3.",
)


def _is_write_open(args: tuple) -> bool:
    mode = args[1] if len(args) > 1 else None
    flags = args[2] if len(args) > 2 else 0
    if isinstance(mode, str) and any(ch in mode for ch in "wax+"):
        return True
    if isinstance(flags, int) and flags & _WRITE_FLAGS:
        return True
    return False


def main() -> int:
    events: list[dict] = []
    max_events = 200

    def hook(event: str, args: tuple) -> None:
        if len(events) >= max_events:
            return
        if event == "open":
            if _is_write_open(args):
                events.append({"event": event, "path": str(args[0]), "mode": str(args[1])})
            return
        if event in _WATCH_EXACT or event.startswith(_WATCH_PREFIXES):
            events.append({"event": event, "args": repr(args)[:240]})

    sys.addaudithook(hook)

    argv = ["preview_main"]
    if "--diagnostics" in sys.argv[1:]:
        argv.append("--diagnostics")
    sys.argv = argv

    code = 0
    try:
        runpy.run_module("ratel.ui.preview_main", run_name="__main__")
    except SystemExit as exc:  # noqa: PERF203
        try:
            code = int(exc.code) if exc.code is not None else 0
        except Exception:
            code = 1

    print(AUDIT_MARKER + json.dumps({"events": events, "exit_code": code}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
