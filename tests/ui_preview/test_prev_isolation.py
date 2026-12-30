"""Pengujian isolasi Preview Mode R.A.T.E.L. (PREV-01 sampai PREV-10, 15, 16, 20, 22)."""

from __future__ import annotations

import asyncio
import builtins
import hashlib
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import psutil

from ratel.ui.services import (
    ActivitySource,
    Analyzer,
    FindingSource,
    MockServices,
    ReportSource,
    TargetSource,
)
from ratel.ui.shell import ShellApp

from .harness.paths import (
    BASELINE_FILES,
    BASELINE_GIT,
    BASELINE_HASHES,
    HARNESS_DIR,
    LAUNCHER,
    PREVIEW_MODULE,
    ROOT,
    UI_DIR,
    VENV_PYTHON,
    VENV_RATEL,
)
from .harness.proc import clean_env, preview_command, run_diagnostics, run_preview
from .harness.render import make_app, render_text
from .harness.snapshot import diff_scope, scope_empty, take_scope_snapshot
from .harness.source_scan import forbidden_tokens_in, shell_module_paths
from .support import audit_events, exercise_all_pages, run_audit, write_evidence

FORBIDDEN_MODULE_PREFIXES = (
    "ratel.cli",
    "ratel.integrations",
    "ratel.mcp_bridge",
    "ratel.security",
    "ratel.intelligence",
    "ratel.storage",
)


def forbidden_modules(modules: list[str]) -> list[str]:
    bad = []
    for name in modules:
        if name == "ratel.ui.dashboard":
            bad.append(name)
            continue
        if any(name == prefix or name.startswith(prefix + ".") for prefix in FORBIDDEN_MODULE_PREFIXES):
            bad.append(name)
    return bad


def _boom(label: str):
    def _raise(*args, **kwargs):
        raise AssertionError(f"{label} dipanggil: {args!r:.120}")

    return _raise


def proc_snapshot() -> dict[str, dict[str, str]]:
    snap: dict[str, dict[str, str]] = {}
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            info = proc.info
            cmdline = info.get("cmdline") or []
            snap[str(info["pid"])] = {
                "name": info.get("name") or "",
                "cmdline": " ".join(str(part) for part in cmdline),
            }
        except Exception:
            continue
    return snap


def _has_nc_engine(snap: dict[str, dict[str, str]]) -> bool:
    for value in snap.values():
        blob = f"{value.get('name', '')} {value.get('cmdline', '')}".lower()
        if "nc-engine" in blob:
            return True
    return False


class TestPrevIsolation(unittest.TestCase):
    maxDiff = 4000

    # Artefak build/runtime yang tidak dilacak Git; dikecualikan dari batas perubahan
    # agar PREV-20 dapat diverifikasi pada checkout bersih CI.
    _IGNORED_DIRS = {".git", ".venv", "bin", "dist", "build", ".pytest_cache"}
    _IGNORED_SUFFIXES = (".pyc", ".pyo", ".docx", ".db", ".ndjson")
    _IGNORED_ROOT_FILES = {"golden_test_go.go", "golden_test_python.py"}  # draf tidak terlacak

    @classmethod
    def _collect_current_files(cls) -> set[str]:
        files: set[str] = set()
        for dirpath, dirnames, filenames in os.walk(ROOT):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in cls._IGNORED_DIRS and d != "__pycache__" and not d.endswith(".egg-info")
            )
            for name in filenames:
                if name.endswith(cls._IGNORED_SUFFIXES):
                    continue
                rel = str((Path(dirpath) / name).relative_to(ROOT))
                if rel in cls._IGNORED_ROOT_FILES:
                    continue
                files.add(rel)
        return files

    # PREV-01
    def test_prev_01_entry_point_inventory(self) -> None:
        self.assertTrue(LAUNCHER.is_file())
        self.assertIn("-m ratel.cli.main", LAUNCHER.read_text(encoding="utf-8"))
        self.assertTrue(VENV_RATEL.is_file())
        self.assertIn("ratel.cli.main", VENV_RATEL.read_text(encoding="utf-8"))
        self.assertTrue((ROOT / "src" / "ratel" / "cli" / "main.py").is_file())
        preview = UI_DIR / "preview_main.py"
        self.assertTrue(preview.is_file())
        self.assertIn(PREVIEW_MODULE, preview.read_text(encoding="utf-8"))
        self.assertIn('ratel = "ratel.cli.main:main"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    # PREV-02
    def test_prev_02_launcher_forbidden_static(self) -> None:
        text = LAUNCHER.read_text(encoding="utf-8")
        self.assertIn("go mod tidy", text)
        self.assertIn("go build", text)
        self.assertIn("python3 -m venv", text)
        self.assertIn("pip", text)
        exec_index = text.index('exec "$SCRIPT_DIR/.venv/bin/python"')
        for marker in ("go mod tidy", "go build", "python3 -m venv", "PYTHONPATH=", "pip"):
            self.assertLess(text.index(marker), exec_index, marker)
        self.assertNotIn("--shell-demo", text)

        spec = (ROOT / "RATEL_PREVIEW_MODE_SAFETY_SPEC.md").read_text(encoding="utf-8")
        self.assertIn(".venv/bin/python -m ratel.ui.preview_main", spec)
        self.assertIn("DILARANG", spec)
        self.assertIn("Launcher `./ratel` DILARANG", spec)
        self.assertNotIn("--shell-demo", (UI_DIR / "preview_main.py").read_text(encoding="utf-8"))

        # perintah preview tidak memakai launcher shell
        cmd = " ".join(preview_command())
        self.assertNotIn(str(LAUNCHER) + " ", cmd)
        self.assertNotIn("pip", cmd)
        self.assertNotIn("go build", cmd)
        self.assertNotIn("go mod tidy", cmd)

    # PREV-02A
    def test_prev_02a_python_direct_prerequisites(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratel_prev_02a_") as tmp:
            result = run_preview(cwd=tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("MODE: MOCK / DEMO", result.stdout)
            self.assertIn("BACKEND: MOCK", result.stdout)

            probe = subprocess.run(
                [
                    str(VENV_PYTHON),
                    "-c",
                    "import pathlib, ratel; print(pathlib.Path(ratel.__file__).resolve())",
                ],
                cwd=tmp,
                env=clean_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
            )
            self.assertEqual(probe.returncode, 0, probe.stderr)
            self.assertTrue(probe.stdout.strip().startswith(str(ROOT / "src")), probe.stdout)

            # tidak ada artefak instalasi/fallback di cwd
            self.assertEqual(os.listdir(tmp), [])

    # PREV-02B1
    def test_prev_02b1_interpreter_missing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratel_prev_02b1_") as tmp:
            missing_python = Path(tmp) / "absent-venv" / "bin" / "python"
            with self.assertRaises(FileNotFoundError):
                subprocess.run(
                    [str(missing_python), "-m", PREVIEW_MODULE],
                    cwd=tmp,
                    env=clean_env(),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=30,
                )
            # tidak ada venv/pip/bootstrap yang dibuat sebagai fallback
            self.assertEqual(os.listdir(tmp), [])

    # PREV-02B2
    def test_prev_02b2_package_missing(self) -> None:
        system_python = shutil.which("python3", path="/usr/bin:/bin")
        self.assertIsNotNone(system_python)
        with tempfile.TemporaryDirectory(prefix="ratel_prev_02b2_") as tmp:
            result = subprocess.run(
                [str(system_python), "-m", PREVIEW_MODULE],
                cwd=tmp,
                env=clean_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("No module named", result.stderr)
            self.assertIn("ratel", result.stderr)
            # tidak ada fallback PYTHONPATH atau instalasi
            self.assertEqual(os.listdir(tmp), [])

    # PREV-02B3
    def test_prev_02b3_dependency_missing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratel_prev_02b3_") as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.mkdir()
            (blocker / "rich.py").write_text(
                'raise ImportError("dependency UI tidak tersedia: rich")\n', encoding="utf-8"
            )
            result = run_preview(env_extra={"PYTHONPATH": str(blocker)}, cwd=tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("tidak tersedia", result.stderr)
            self.assertEqual(sorted(os.listdir(tmp)), ["blocker"])

    # PREV-03
    def test_prev_03_import_chain_clean(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratel_prev_03_") as tmp:
            result, diag = run_diagnostics(cwd=tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            modules = diag["modules"]
            self.assertEqual(forbidden_modules(modules), [])
            for expected in ("ratel.ui.shell", "ratel.ui.services", "ratel.ui.mock_data"):
                self.assertIn(expected, modules)

    # PREV-03A
    def test_prev_03a_import_and_object_separation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratel_prev_03a_") as tmp:
            result, diag = run_diagnostics(cwd=tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(forbidden_modules(diag["modules"]), [])
            self.assertEqual(diag["services"], ["MockServices"])
            self.assertEqual(diag["service_registry"], ["MockServices"])
            self.assertEqual(diag["state_service_attributes"], [])

    # PREV-04
    def test_prev_04_mockservices_only(self) -> None:
        app = make_app()
        self.assertEqual(type(app.services).__name__, "MockServices")
        for protocol in (FindingSource, ActivitySource, TargetSource, ReportSource, Analyzer):
            self.assertIsInstance(app.services, protocol)
        for banned in ("services", "engine", "hermes", "mcp", "daftar_aksi", "guard", "approval"):
            self.assertNotIn(banned, vars(app.state))
        for name in ("engine", "hermes", "mcp", "guard", "approval", "daftar_aksi"):
            self.assertFalse(hasattr(app, name), name)
        diag = app.diagnostics()
        self.assertEqual(diag["services"], ["MockServices"])
        self.assertEqual(diag["state_service_attributes"], [])
        self.assertEqual(app.state.findings[0]["id"], app.services.findings()[0]["id"])

    # PREV-05
    def test_prev_05_no_subprocess(self) -> None:
        calls: list[str] = []
        patches = [
            patch.object(subprocess, "run", side_effect=_boom("subprocess.run")),
            patch.object(subprocess, "Popen", side_effect=_boom("subprocess.Popen")),
            patch.object(subprocess, "call", side_effect=_boom("subprocess.call")),
            patch.object(subprocess, "check_output", side_effect=_boom("subprocess.check_output")),
            patch.object(os, "system", side_effect=_boom("os.system")),
            patch.object(asyncio, "create_subprocess_exec", side_effect=_boom("create_subprocess_exec")),
            patch.object(asyncio, "create_subprocess_shell", side_effect=_boom("create_subprocess_shell")),
        ]
        for p in patches:
            p.start()
        try:
            app = make_app()
            exercise_all_pages(app)
        finally:
            for p in patches:
                p.stop()
        events = audit_events()
        subproc = [
            e
            for e in events
            if e["event"].startswith("subprocess.")
            or e["event"] == "os.system"
            or e["event"].startswith("os.exec")
            or e["event"].startswith("os.spawn")
            or e["event"].startswith("os.posix_spawn")
        ]
        self.assertEqual(subproc, [])
        self.assertEqual(calls, [])

    # PREV-06
    def test_prev_06_no_network(self) -> None:
        patches = [
            patch.object(socket.socket, "connect", side_effect=_boom("socket.connect")),
            patch.object(socket.socket, "bind", side_effect=_boom("socket.bind")),
            patch.object(socket, "create_connection", side_effect=_boom("create_connection")),
            patch.object(asyncio, "open_connection", side_effect=_boom("asyncio.open_connection")),
        ]
        for p in patches:
            p.start()
        try:
            app = make_app()
            exercise_all_pages(app)
        finally:
            for p in patches:
                p.stop()
        events = audit_events()
        self.assertEqual([e for e in events if e["event"].startswith("socket.")], [])

    # PREV-07
    def test_prev_07_no_file_write(self) -> None:
        real_open = builtins.open
        writes: list[tuple[str, str]] = []

        def guarded_open(file, mode="r", *args, **kwargs):
            if any(ch in str(mode) for ch in "wax+"):
                writes.append((str(file), str(mode)))
                raise AssertionError(f"penulisan file terdeteksi: {file} mode={mode}")
            return real_open(file, mode, *args, **kwargs)

        patches = [
            patch("builtins.open", side_effect=guarded_open),
            patch.object(Path, "write_text", side_effect=_boom("Path.write_text")),
            patch.object(Path, "write_bytes", side_effect=_boom("Path.write_bytes")),
            patch.object(Path, "mkdir", side_effect=_boom("Path.mkdir")),
            patch.object(os, "makedirs", side_effect=_boom("os.makedirs")),
            patch.object(shutil, "copy", side_effect=_boom("shutil.copy")),
            patch.object(zipfile, "ZipFile", side_effect=_boom("zipfile.ZipFile")),
        ]
        for p in patches:
            p.start()
        try:
            app = make_app()
            exercise_all_pages(app)
        finally:
            for p in patches:
                p.stop()
        self.assertEqual(writes, [])
        self.assertEqual(audit_events(), [])

    # PREV-08
    def test_prev_08_no_database(self) -> None:
        with patch.object(sqlite3, "connect", side_effect=_boom("sqlite3.connect")):
            app = make_app()
            exercise_all_pages(app)
        events = audit_events()
        self.assertEqual([e for e in events if e["event"].startswith("sqlite3.")], [])

    # PREV-09
    def test_prev_09_no_nc_engine_process(self) -> None:
        before = proc_snapshot()
        with tempfile.TemporaryDirectory(prefix="ratel_prev_09_") as tmp:
            result = run_preview(cwd=tmp)
        after = proc_snapshot()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(_has_nc_engine(after))
        new_pids = set(after) - set(before)
        self.assertFalse(any(_has_nc_engine({pid: after[pid]}) for pid in new_pids))
        write_evidence(
            "process_snapshot.json",
            {
                "before_count": len(before),
                "after_count": len(after),
                "nc_engine_before": _has_nc_engine(before),
                "nc_engine_after": _has_nc_engine(after),
                "new_pids": sorted(new_pids),
                "new_nc_engine": [
                    pid for pid in new_pids if _has_nc_engine({pid: after[pid]})
                ],
            },
        )

    # PREV-10
    def test_prev_10_filesystem_diff_empty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratel_prev_10_tmp_") as tmp:
            tmp_path = Path(tmp)
            extra = [tmp_path]
            ratel_home = Path.home() / ".ratel_v2"
            if ratel_home.exists():
                extra.append(ratel_home)
            before = take_scope_snapshot(ROOT, extra)
            result = run_preview(env_extra={"TMPDIR": str(tmp_path)}, cwd=tmp_path)
            self.assertEqual(result.returncode, 0, result.stderr)
            after = take_scope_snapshot(ROOT, extra)
            diff = diff_scope(before, after)
            empty = scope_empty(diff)
            write_evidence(
                "filesystem_snapshot_diff.json",
                {
                    "scope": {
                        "workdir": str(ROOT),
                        "extra": [str(p) for p in extra],
                    },
                    "before_file_counts": {
                        "workdir": len(before["workdir"]),
                        "extra": {k: len(v) for k, v in before["extra"].items()},
                    },
                    "after_file_counts": {
                        "workdir": len(after["workdir"]),
                        "extra": {k: len(v) for k, v in after["extra"].items()},
                    },
                    "diff_empty": empty,
                    "workdir_added": diff["workdir"]["added"][:50],
                    "workdir_removed": diff["workdir"]["removed"][:50],
                    "workdir_changed": diff["workdir"]["changed"][:50],
                    "extra_diff": {
                        key: {kind: values[:50] for kind, values in value.items()}
                        for key, value in diff["extra"].items()
                    },
                },
            )
            self.assertTrue(empty, json.dumps(diff)[:3000])

    # PREV-15
    def test_prev_15_non_tty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratel_prev_15_") as tmp:
            result = run_preview(cwd=tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("MODE: MOCK / DEMO", result.stdout)
            self.assertIn("BACKEND: MOCK", result.stdout)
            # stdin bukan TTY: tidak memicu pemindaian; dashboard tidak pernah diimpor
            diag_result, diag = run_diagnostics(cwd=tmp)
            self.assertEqual(diag_result.returncode, 0, diag_result.stderr)
            self.assertNotIn("ratel.ui.dashboard", diag["modules"])
            self.assertNotIn("ratel.cli.main", diag["modules"])
        for path in shell_module_paths():
            self.assertNotIn("_run_scan", path.read_text(encoding="utf-8"), str(path))
        self.assertFalse(hasattr(ShellApp, "_run_scan"))
        self.assertEqual(audit_events(), [])

    # PREV-16
    def test_prev_16_hermes_and_reporting_not_called(self) -> None:
        import httpx

        patches = [
            patch.object(httpx.Client, "send", side_effect=_boom("httpx.Client.send")),
            patch.object(httpx.Client, "request", side_effect=_boom("httpx.Client.request")),
            patch.object(httpx, "request", side_effect=_boom("httpx.request")),
            patch.object(zipfile, "ZipFile", side_effect=_boom("zipfile.ZipFile")),
        ]
        for p in patches:
            p.start()
        try:
            app = make_app()
            exercise_all_pages(app)
        finally:
            for p in patches:
                p.stop()
        hits = forbidden_tokens_in()
        relevant = {
            path: [t for t in tokens if t in ("httpx", "export_docx", "HermesAdapter", "zipfile")]
            for path, tokens in hits.items()
        }
        relevant = {k: v for k, v in relevant.items() if v}
        self.assertEqual(relevant, {})
        self.assertEqual(audit_events(), [])

    # PREV-20
    def test_prev_20_change_boundary(self) -> None:
        baseline_files = set(BASELINE_FILES.read_text(encoding="utf-8").splitlines())
        baseline_hashes: dict[str, str] = {}
        for line in BASELINE_HASHES.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            sha, rel = line.split("  ", 1)
            baseline_hashes[rel] = sha

        for rel, sha in baseline_hashes.items():
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"berkas baseline hilang: {rel}")
            current = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(current, sha, f"berkas baseline berubah: {rel}")

        def allowed_new(rel: str) -> bool:
            if rel.startswith("src/ratel/ui/") and rel.endswith(".py"):
                return rel != "src/ratel/ui/dashboard.py"
            return rel.startswith("tests/ui_preview/")

        current_files: set[str] = self._collect_current_files()

        removed = sorted(baseline_files - current_files)
        self.assertEqual(removed, [])
        new_files = sorted(current_files - baseline_files)
        luar_batas = [rel for rel in new_files if not allowed_new(rel)]
        self.assertEqual(luar_batas, [])

        baseline_git: dict[str, str] = {}
        for line in BASELINE_GIT.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            baseline_git[line[3:].strip()] = line[:2].strip()
        git_result = subprocess.run(
            ["git", "status", "--porcelain", "-uall"],
            cwd=str(ROOT),
            env=clean_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )
        self.assertEqual(git_result.returncode, 0, git_result.stderr)
        current_git: dict[str, str] = {}
        for line in git_result.stdout.splitlines():
            if not line.strip():
                continue
            code, path = line[:2].strip(), line[3:].strip().strip('"')
            if " -> " in path:
                path = path.split(" -> ")[-1]
            current_git[path] = code

        for path, code in current_git.items():
            if path in baseline_git:
                continue
            self.assertTrue(allowed_new(path), f"berkas git baru di luar batas: {path} ({code})")

        write_evidence(
            "change_boundary.json",
            {
                "baseline_files": len(baseline_files),
                "current_files": len(current_files),
                "new_files_count": len(new_files),
                "new_files_sample": new_files[:80],
                "outside_boundary": luar_batas,
                "baseline_hashes_verified": len(baseline_hashes),
                "git_new_paths": sorted(set(current_git) - set(baseline_git))[:120],
            },
        )

    # PREV-22
    def test_prev_22_preview_without_nc_engine(self) -> None:
        for path in shell_module_paths():
            self.assertNotIn("nc-engine", path.read_text(encoding="utf-8"), str(path))
        # launcher memang merujuk nc-engine dan tidak diubah
        self.assertIn("nc-engine", LAUNCHER.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="ratel_prev_22_") as tmp:
            result = run_preview(env_extra={"PATH": "/usr/bin:/bin"}, cwd=tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("MODE: MOCK / DEMO", result.stdout)
            self.assertIn("BACKEND: MOCK", result.stdout)
        events = audit_events()
        self.assertEqual([e for e in events if "nc-engine" in json.dumps(e)], [])


if __name__ == "__main__":
    unittest.main()
