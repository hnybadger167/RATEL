"""Smoke test TTY interaktif Preview Mode melalui pseudo-terminal.

Dijalankan manual:
    PYTHONDONTWRITEBYTECODE=1 .venv/bin/python tests/ui_preview/harness/pty_smoke.py
"""

from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import struct
import subprocess
import termios
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PY = ROOT / ".venv" / "bin" / "python"
EVIDENCE = ROOT / "tests" / "ui_preview" / "evidence" / "tty_smoke.txt"

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[()][A-Za-z0-9]")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def main() -> int:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 35, 120, 0, 0))
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["TERM"] = "xterm-256color"
    env.pop("PYTHONPATH", None)

    proc = subprocess.Popen(
        [str(PY), "-m", "ratel.ui.preview_main"],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        cwd=str(ROOT),
        env=env,
        close_fds=True,
    )
    os.close(slave)

    chunks: list[bytes] = []

    def drain(seconds: float) -> bytes:
        deadline = time.time() + seconds
        buf = b""
        while time.time() < deadline:
            ready, _, _ = select.select([master], [], [], 0.05)
            if ready:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    break
                if not data:
                    break
                buf += data
        chunks.append(buf)
        return buf

    drain(1.2)
    for key in (b"2", b"8", b"\r", b"f", b"1", b"q"):
        os.write(master, key)
        drain(0.45)

    try:
        code = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        code = proc.wait()

    raw = b"".join(chunks).decode("utf-8", errors="replace")
    clean = strip_ansi(raw)
    mode_visible = "MODE: MOCK / DEMO" in clean
    recon_visible = "Reconnaissance" in clean
    findings_visible = "Findings" in clean
    report = (
        f"exit_code={code}; mode_visible={mode_visible}; recon_visible={recon_visible}; "
        f"findings_visible={findings_visible}; bytes={len(raw)}"
    )
    print(report)
    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE.write_text(
        report + "\n\n--- OUTPUT TANPA ANSI (potongan akhir) ---\n" + clean[-8000:],
        encoding="utf-8",
    )
    os.close(master)
    return 0 if (code == 0 and mode_visible) else 1


if __name__ == "__main__":
    raise SystemExit(main())
