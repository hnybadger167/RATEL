"""Utilitas menjalankan Preview Mode sebagai proses OS baru."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from .paths import DIAG_ENV, DIAG_MARKER, PREVIEW_MODULE, ROOT, VENV_PYTHON


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", DIAG_ENV):
        env.pop(key, None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def preview_command(args: tuple[str, ...] = ()) -> list[str]:
    return [str(VENV_PYTHON), "-m", PREVIEW_MODULE, *args]


def run_preview(
    args: tuple[str, ...] = (),
    *,
    env_extra: dict[str, str] | None = None,
    cwd: str | Path | None = None,
    timeout: int = 120,
    use_devnull_stdin: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "env": clean_env(env_extra),
        "cwd": str(cwd if cwd is not None else ROOT),
        "timeout": timeout,
    }
    if input_text is None and use_devnull_stdin:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["input"] = input_text if input_text is not None else ""
    return subprocess.run(preview_command(args), **kwargs)


def parse_diagnostics(stdout: str) -> dict[str, Any]:
    for line in stdout.splitlines():
        if line.startswith(DIAG_MARKER):
            return json.loads(line[len(DIAG_MARKER):])
    raise AssertionError(f"Baris diagnostik tidak ditemukan pada stdout: {stdout[:400]!r}")


def run_diagnostics(
    *,
    env_extra: dict[str, str] | None = None,
    cwd: str | Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    env = {DIAG_ENV: "1"}
    if env_extra:
        env.update(env_extra)
    result = run_preview(("--diagnostics",), env_extra=env, cwd=cwd)
    return result, parse_diagnostics(result.stdout)
