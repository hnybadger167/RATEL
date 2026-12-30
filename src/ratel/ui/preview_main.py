"""Entry point mandiri mode pratinjau Shell SOC TUI R.A.T.E.L.

Jalur resmi:
    .venv/bin/python -m ratel.ui.preview_main

Modul ini tidak mengimpor ratel.cli.main, ratel.cli.bootstrap,
ratel.integrations.*, ratel.mcp_bridge.*, ratel.security.*,
ratel.intelligence.*, ratel.storage.*, maupun ratel.ui.dashboard.
Tidak ada fallback instalasi otomatis di dalam modul ini.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from ratel.ui.services import MockServices
from ratel.ui.shell import ShellApp

DIAGNOSTICS_ENV = "RATEL_PREVIEW_DIAGNOSTICS"
DIAGNOSTICS_MARKER = "RATEL_PREVIEW_DIAGNOSTICS "
USAGE = "Pemakaian: .venv/bin/python -m ratel.ui.preview_main [--diagnostics]"


def build_app(console: Any | None = None) -> ShellApp:
    return ShellApp(MockServices(), console=console)


def diagnostics_enabled(argv: list[str]) -> bool:
    return os.environ.get(DIAGNOSTICS_ENV) == "1" or "--diagnostics" in argv


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    unknown = [arg for arg in args if arg != "--diagnostics"]
    if unknown:
        print(USAGE, file=sys.stderr)
        return 2

    app = build_app()
    if diagnostics_enabled(args):
        payload = app.diagnostics()
        print(DIAGNOSTICS_MARKER + json.dumps(payload, sort_keys=True))
        return 0
    return app.run()


if __name__ == "__main__":
    raise SystemExit(main())
