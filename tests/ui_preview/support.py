"""Alat bantu pengujian Shell pratinjau R.A.T.E.L."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .harness.paths import AUDIT_MARKER, EVIDENCE_DIR, HARNESS_DIR, ROOT, VENV_PYTHON
from .harness.proc import clean_env
from .harness.render import render_text


def exercise_all_pages(app: Any) -> None:
    """Jelajahi seluruh halaman, detail, filter, dan bantuan melalui controller."""
    from ratel.ui.controller import handle_key

    for key in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "-"):
        handle_key(app.state, key)
        render_text(app, 140, 40)
        handle_key(app.state, "enter")
        render_text(app, 140, 40)
        handle_key(app.state, "esc")
        handle_key(app.state, "down")
        render_text(app, 70, 30)
        handle_key(app.state, "f")
        handle_key(app.state, "space")
        handle_key(app.state, "?")
        render_text(app, 140, 40)
        handle_key(app.state, "esc")
    handle_key(app.state, "1")


_AUDIT_CACHE: dict[tuple[str, ...], tuple[subprocess.CompletedProcess[str], dict[str, Any]]] = {}


def run_audit(args: tuple[str, ...] = ()) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    """Jalankan preview_main dengan sys.addaudithook pada proses baru."""
    if args not in _AUDIT_CACHE:
        cmd = [str(VENV_PYTHON), str(HARNESS_DIR / "audit_runner.py"), *args]
        result = subprocess.run(
            cmd,
            cwd=str(ROOT),
            env=clean_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
        )
        payload: dict[str, Any] | None = None
        for line in result.stdout.splitlines():
            if line.startswith(AUDIT_MARKER):
                payload = json.loads(line[len(AUDIT_MARKER):])
        if payload is None:
            raise AssertionError(
                f"audit marker tidak ditemukan (rc={result.returncode}): "
                f"{result.stdout[-400:]!r} {result.stderr[-400:]!r}"
            )
        _AUDIT_CACHE[args] = (result, payload)
    return _AUDIT_CACHE[args]


def audit_events(args: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    return list(run_audit(args)[1]["events"])


def write_evidence(name: str, payload: Any) -> Path:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    path = EVIDENCE_DIR / name
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return path
