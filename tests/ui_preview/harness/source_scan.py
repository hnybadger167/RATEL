"""Inspeksi statis import dan token terlarang pada modul Shell."""

from __future__ import annotations

import ast
from pathlib import Path

from .paths import PAGES_DIR, ROOT, SRC, UI_DIR

FORBIDDEN_PREFIXES = (
    "ratel.cli",
    "ratel.integrations",
    "ratel.mcp_bridge",
    "ratel.security",
    "ratel.intelligence",
    "ratel.storage",
)
FORBIDDEN_EXACT = ("ratel.ui.dashboard",)

SHELL_FORBIDDEN_TOKENS = (
    "nc-engine",
    "httpx",
    "export_docx",
    "HermesAdapter",
    "JembatanMCP",
    "AdapterGoHunter",
    "PenjagaRATEL",
    "ManajerPersetujuan",
    "asyncio",
    "zipfile",
    "sqlite3",
    "subprocess",
)


def shell_module_paths() -> list[Path]:
    files = [p for p in sorted(UI_DIR.glob("*.py")) if p.name not in ("dashboard.py", "__init__.py")]
    if PAGES_DIR.is_dir():
        files.extend(p for p in sorted(PAGES_DIR.glob("*.py")) if p.name != "__init__.py")
    return files


def module_name(path: Path) -> str:
    rel = path.resolve().relative_to(SRC)
    parts = list(rel.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def imports_of(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    rel = path.resolve().relative_to(SRC)
    pkg = list(rel.with_suffix("").parts)[:-1]
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                up = node.level - 1
                base = pkg[: len(pkg) - up] if up else pkg
                if node.module:
                    modules.add(".".join(base + node.module.split(".")))
                else:
                    for alias in node.names:
                        modules.add(".".join(base + [alias.name]))
            elif node.module:
                modules.add(node.module)
    return modules


def is_forbidden(module: str) -> bool:
    if module in FORBIDDEN_EXACT:
        return True
    return any(module == prefix or module.startswith(prefix + ".") for prefix in FORBIDDEN_PREFIXES)


def forbidden_imports_in(paths: list[Path] | None = None) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for path in paths if paths is not None else shell_module_paths():
        bad = sorted(name for name in imports_of(path) if is_forbidden(name))
        if bad:
            found[str(path.relative_to(ROOT))] = bad
    return found


def forbidden_tokens_in(paths: list[Path] | None = None) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for path in paths if paths is not None else shell_module_paths():
        text = path.read_text(encoding="utf-8")
        hits = [token for token in SHELL_FORBIDDEN_TOKENS if token in text]
        if hits:
            found[str(path.relative_to(ROOT))] = hits
    return found


def all_imports() -> set[str]:
    names: set[str] = set()
    for path in shell_module_paths():
        names |= imports_of(path)
    return names
