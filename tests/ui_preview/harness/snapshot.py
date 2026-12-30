"""Snapshot hash filesystem untuk bukti persisten (bagian 7.1 Preview Spec)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_dir(root: Path) -> dict[str, dict[str, Any]]:
    """Hash seluruh berkas di bawah root, termasuk file tersembunyi."""
    entries: dict[str, dict[str, Any]] = {}
    root = Path(root)
    if not root.exists():
        return entries
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in filenames:
            path = base / name
            rel = str(path.relative_to(root))
            if path.is_symlink():
                entries[rel] = {"type": "symlink", "target": os.readlink(path)}
                continue
            try:
                stat = path.stat()
            except OSError:
                continue
            entries[rel] = {
                "type": "file",
                "size": stat.st_size,
                "sha256": _hash_file(path),
            }
    return entries


def diff_snapshots(before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]) -> dict[str, Any]:
    before_keys = set(before)
    after_keys = set(after)
    added = sorted(after_keys - before_keys)
    removed = sorted(before_keys - after_keys)
    changed = sorted(key for key in (before_keys & after_keys) if before[key] != after[key])
    return {"added": added, "removed": removed, "changed": changed}


def take_scope_snapshot(workdir: Path, extra_dirs: list[Path]) -> dict[str, Any]:
    snap: dict[str, Any] = {"workdir": snapshot_dir(workdir), "extra": {}}
    for directory in extra_dirs:
        snap["extra"][str(directory)] = snapshot_dir(directory)
    return snap


def diff_scope(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    result = {"workdir": diff_snapshots(before["workdir"], after["workdir"]), "extra": {}}
    for key in before["extra"]:
        result["extra"][key] = diff_snapshots(before["extra"][key], after["extra"].get(key, {}))
    return result


def scope_empty(diff: dict[str, Any]) -> bool:
    if any(diff["workdir"].values()):
        return False
    return not any(any(value.values()) for value in diff["extra"].values())
