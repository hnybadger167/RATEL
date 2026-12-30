"""Jejak audit append-only (JSONL) untuk kejadian keamanan R.A.T.E.L.

Kejadian penting (pemindaian, blokir Guard, persetujuan P2, eksekusi aksi)
dicatat ke ~/.ratel_v2/audit.jsonl dengan izin 0600. Rahasia/token tidak
pernah dimasukkan ke catatan audit.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any


def berkas_audit() -> Path:
    """Lokasi berkas audit (dihitung ulang agar menghormati HOME saat uji)."""
    return Path.home() / ".ratel_v2" / "audit.jsonl"


def catat_audit(event: str, **data: Any) -> None:
    """Menambahkan satu baris JSON ke audit log; kegagalan tulis tidak melempar."""
    try:
        path = berkas_audit()
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        rec: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": event,
        }
        rec.update(data)
        baris = json.dumps(rec, ensure_ascii=False, default=str) + "\n"
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, baris.encode("utf-8"))
        finally:
            os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError:
        pass
