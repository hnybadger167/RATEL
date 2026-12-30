"""Lokasi dan konstanta bersama untuk pengujian Preview Mode."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src"
UI_DIR = SRC / "ratel" / "ui"
PAGES_DIR = UI_DIR / "pages"
TESTS_DIR = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = TESTS_DIR / "evidence"
HARNESS_DIR = TESTS_DIR / "harness"
FIXTURES_DIR = TESTS_DIR / "fixtures"

VENV_PYTHON = ROOT / ".venv" / "bin" / "python"
VENV_RATEL = ROOT / ".venv" / "bin" / "ratel"
LAUNCHER = ROOT / "ratel"
PREVIEW_MODULE = "ratel.ui.preview_main"
DIAG_ENV = "RATEL_PREVIEW_DIAGNOSTICS"
DIAG_MARKER = "RATEL_PREVIEW_DIAGNOSTICS "
AUDIT_MARKER = "RATEL_AUDIT_EVENTS "
BASELINE_FILES = EVIDENCE_DIR / "baseline_file_list.txt"
BASELINE_HASHES = EVIDENCE_DIR / "baseline_hashes.txt"
BASELINE_GIT = EVIDENCE_DIR / "baseline_git_status.txt"
