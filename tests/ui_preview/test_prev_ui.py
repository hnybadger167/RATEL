"""Pengujian antarmuka dan penerimaan Shell pratinjau R.A.T.E.L.

Mencakup PREV-11..14, 17..19, 21, 23..25, DS-01..DS-09, dan ARC-01..ARC-10.
"""

from __future__ import annotations

import ast
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from ratel.ui import components as c
from ratel.ui import mock_data, theme
from ratel.ui.controller import handle_key
from ratel.ui.services import MockServices
from ratel.ui.shell import ShellApp
from ratel.ui.state import PAGE_META, PAGE_ORDER

from .harness.paths import PAGES_DIR, ROOT, UI_DIR
from .harness.proc import run_diagnostics
from .harness.render import make_app, render_text
from .harness.source_scan import (
    all_imports,
    forbidden_imports_in,
    forbidden_tokens_in,
    imports_of,
    is_forbidden,
    shell_module_paths,
)
from .support import exercise_all_pages

SIZES = ((170, 50), (150, 45), (140, 40), (120, 35), (100, 35), (80, 30), (79, 30), (70, 30), (60, 24), (50, 20))


class RaisingServices:
    """Service yang menaikkan error bila ada method/atribut yang disentuh."""

    def __getattr__(self, name: str):
        raise AssertionError(f"service dipanggil setelah state dimuat: {name}")


class TestPrevUi(unittest.TestCase):
    maxDiff = 4000

    def setUp(self) -> None:
        self.app = make_app()

    # PREV-11
    def test_prev_11_all_pages_show_mode_backend(self) -> None:
        for page_id in PAGE_ORDER:
            self.app.state.current_page = page_id
            text = render_text(self.app, 120, 40)
            meta = PAGE_META[page_id]
            self.assertIn("MODE: MOCK / DEMO", text, page_id)
            self.assertIn(f"BACKEND: {meta['backend']}", text, page_id)
            self.assertIn(meta["backend"], ("MOCK", "DESIGN ONLY"))

    # PREV-12
    def test_prev_12_keyboard_navigation(self) -> None:
        st = self.app.state
        self.assertIsNone(handle_key(st, "2"))
        self.assertEqual(st.current_page, "recon")
        handle_key(st, "tab")
        self.assertEqual(st.current_page, "exposure")
        handle_key(st, "shift_tab")
        self.assertEqual(st.current_page, "recon")
        handle_key(st, "8")
        self.assertEqual(st.current_page, "findings")
        handle_key(st, "enter")
        self.assertTrue(st.page("findings").detail_open)
        handle_key(st, "esc")
        self.assertFalse(st.page("findings").detail_open)
        self.assertEqual(st.current_page, "findings")
        handle_key(st, "esc")
        self.assertEqual(st.current_page, "dashboard")
        handle_key(st, "?")
        self.assertTrue(st.show_help)
        handle_key(st, "esc")
        self.assertFalse(st.show_help)
        handle_key(st, "9")
        self.assertEqual(st.current_page, "reports")
        self.assertEqual(handle_key(st, "q"), "quit")
        self.assertFalse(hasattr(self.app, "_run_scan"))
        self.assertFalse(hasattr(ShellApp, "_run_scan"))

    # PREV-13
    def test_prev_13_resize(self) -> None:
        for width, height in SIZES:
            for page_id in ("dashboard", "findings"):
                self.app.state.current_page = page_id
                text = render_text(self.app, width, height)
                label = f"{page_id} {width}x{height}"
                self.assertIn("MODE: MOCK / DEMO", text, label)
                self.assertIn("BACKEND:", text, label)
                self.assertIn("HOST METRIC — RAM", text, label)
                self.assertIn("SECURITY: NOT IMPLEMENTED", text, label)
                self.assertIn(PAGE_META[page_id]["title"], text, label)

    # PREV-14
    def test_prev_14_raising_services_not_called(self) -> None:
        self.app.services = RaisingServices()
        exercise_all_pages(self.app)

    # PREV-17
    def test_prev_17_host_metric_vs_mock_data(self) -> None:
        lines = self.app._header_lines(170)
        self.assertEqual(len(lines), 1)
        segments = [segment.strip() for segment in lines[0].split("|")]
        ram_segments = [segment for segment in segments if "HOST METRIC — RAM" in segment]
        self.assertEqual(len(ram_segments), 1, lines)
        self.assertNotIn("MOCK", ram_segments[0])

        text = render_text(self.app, 170, 45)
        self.assertIn("HOST METRIC — RAM", text)
        self.assertNotIn("MOCK — RAM", text)
        self.assertNotIn("RAM: MOCK", text)

        for row in self.app.state.findings:
            flat = json.dumps(row, ensure_ascii=False)
            self.assertNotIn("HOST METRIC", flat)
            self.assertNotRegex(flat, r"\bRAM\b")

        # label HOST METRIC tidak pernah menjadi bagian dari MOCK DATA
        self.assertNotIn("MOCK", theme.RAM_LABEL)

    # PREV-18
    def test_prev_18_finding_contract_confidence_verification(self) -> None:
        self.app.state.current_page = "findings"
        text = render_text(self.app, 150, 45)
        self.assertIn("CONFIDENCE", text)
        self.assertIn("VERIFICATION", text)
        self.assertGreaterEqual(text.count("NOT PROVIDED"), 2)
        self.assertNotIn("VERIFIED", text)

        for row in self.app.state.findings:
            self.assertEqual(row["confidence"], "NOT PROVIDED")
            self.assertEqual(row["verification"], "NOT PROVIDED")
            self.assertNotIn(row["confidence"], {"HIGH", "MEDIUM", "LOW", "VERIFIED", "UNVERIFIED"})

        self.app.state.page("findings").detail_open = True
        detail = render_text(self.app, 150, 45)
        self.assertRegex(detail, r"CONFIDENCE\s*:\s*NOT PROVIDED")
        self.assertRegex(detail, r"VERIFICATION\s*:\s*NOT PROVIDED")
        for fake in ("HIGH CONF", "MED CONF", "LOW CONF", "UNVERIFIED", "VERIFIED"):
            self.assertNotIn(fake, detail)

    # PREV-19
    def test_prev_19_shortcut_reachability(self) -> None:
        self.app.state.current_page = "dashboard"
        visited = set()
        for key in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "-"):
            handle_key(self.app.state, key)
            visited.add(self.app.state.current_page)
        self.assertEqual(visited, set(PAGE_ORDER))

        self.app.state.current_page = PAGE_ORDER[0]
        for _ in range(len(PAGE_ORDER)):
            handle_key(self.app.state, "tab")
        self.assertEqual(self.app.state.current_page, PAGE_ORDER[0])
        handle_key(self.app.state, "shift_tab")
        self.assertEqual(self.app.state.current_page, PAGE_ORDER[-1])
        handle_key(self.app.state, "tab")
        handle_key(self.app.state, "tab")
        self.assertEqual(self.app.state.current_page, PAGE_ORDER[1])

    # PREV-21
    def test_prev_21_security_claims(self) -> None:
        for page_id in PAGE_ORDER:
            self.app.state.current_page = page_id
            text = render_text(self.app, 140, 40)
            for claim in (
                "GUARD: P0-P3 ACTIVE",
                "P0-P3 ACTIVE",
                "GUARD AKTIF",
                "GUARD: ACTIVE",
                "AUTHORIZATION GATE: ACTIVE",
                "BACKEND: LIVE",
            ):
                self.assertNotIn(claim, text, f"{page_id}: {claim}")
            self.assertIn("SECURITY: NOT IMPLEMENTED", text, page_id)

    # PREV-23
    def test_prev_23_findings_priority(self) -> None:
        self.app.state.current_page = "findings"
        self.app.state.page("findings").detail_open = False
        for width, height in ((150, 45), (70, 30)):
            text = render_text(self.app, width, height)
            label = f"{width}x{height}"
            self.assertIn("Findings", text, label)
            self.assertIn("F-001", text, label)
            self.assertIn("LEVEL", text, label)
            self.assertIn("TITLE", text, label)
        narrow = render_text(self.app, 70, 30)
        self.assertNotIn("VERIFICATION", narrow)

    # PREV-24
    def test_prev_24_sidebar_hidden(self) -> None:
        self.app.state.current_page = "dashboard"
        narrow = render_text(self.app, 70, 30)
        wide = render_text(self.app, 140, 40)
        self.assertNotIn("NAVIGASI", narrow)
        self.assertIn("NAVIGASI", wide)
        self.assertIn("NAV:", narrow)
        self.assertNotIn("NAVIGASI", render_text(self.app, 79, 30))
        self.assertIn("NAVIGASI", render_text(self.app, 80, 30))
        # navigasi tetap terjangkau tanpa sidebar
        handle_key(self.app.state, "8")
        self.assertEqual(self.app.state.current_page, "findings")

    # PREV-25
    def test_prev_25_unavailable_module_labels(self) -> None:
        self.app.state.current_page = "sshthreat"
        ssh = render_text(self.app, 140, 40)
        self.assertIn("DESIGN ONLY", ssh)
        self.assertIn("KARANTINA: TIDAK TERSEDIA", ssh)

        self.app.state.current_page = "reports"
        reports = render_text(self.app, 140, 40)
        self.assertIn("EKSPOR: NOT IMPLEMENTED", reports)

        self.app.state.current_page = "settings"
        settings = render_text(self.app, 140, 50)
        self.assertIn("NOT IMPLEMENTED", settings)
        self.assertIn("DESIGN ONLY", settings)

        self.app.state.current_page = "findings"
        self.app.state.page("findings").detail_open = True
        detail = render_text(self.app, 140, 45)
        lines = [line for line in detail.splitlines() if "REMEDIASI" in line]
        self.assertTrue(lines)
        self.assertTrue(any("NOT IMPLEMENTED" in line for line in lines), lines)

        for module in self.app.state.modules:
            self.assertIn(module["status"], {"MOCK", "DESIGN ONLY", "NOT IMPLEMENTED"})

        for page_id in PAGE_ORDER:
            self.app.state.current_page = page_id
            text = render_text(self.app, 140, 40)
            self.assertNotIn("BACKEND: LIVE", text, page_id)
            self.assertNotIn(": ACTIVE", text, page_id)


class TestDsDesignSystem(unittest.TestCase):
    maxDiff = 3000

    def setUp(self) -> None:
        self.app = make_app()

    # DS-01
    def test_ds_01_severity_labels_and_styles(self) -> None:
        expected = {
            "CRITICAL": "bold bright_red",
            "HIGH": "bold red",
            "MEDIUM": "yellow",
            "LOW": "blue",
            "INFO": "dim",
        }
        self.assertEqual(theme.SEVERITY_STYLES, expected)
        for level, style in expected.items():
            badge = c.severity_badge(level)
            self.assertEqual(badge.plain.strip(), level)
            self.assertEqual(badge.style, style)

    # DS-02
    def test_ds_02_text_labels_not_color_only(self) -> None:
        badges = [
            c.severity_badge("CRITICAL"),
            c.severity_badge("HIGH"),
            c.severity_badge("MEDIUM"),
            c.severity_badge("LOW"),
            c.severity_badge("INFO"),
            c.backend_badge("MOCK"),
            c.backend_badge("DESIGN ONLY"),
            c.backend_badge("NOT IMPLEMENTED"),
            c.status_badge("MOCK"),
            c.status_badge("DESIGN ONLY"),
            c.confidence_text(),
            c.verification_text(),
        ]
        for badge in badges:
            self.assertTrue(badge.plain.strip(), "label teks wajib ada")
        self.assertEqual(c.severity_badge("HIGH").plain.strip(), "HIGH")
        self.assertEqual(c.confidence_text().plain.strip(), "NOT PROVIDED")
        self.assertEqual(c.verification_text().plain.strip(), "NOT PROVIDED")

    # DS-03
    def test_ds_03_pages_mode_backend(self) -> None:
        for page_id in PAGE_ORDER:
            self.app.state.current_page = page_id
            text = render_text(self.app, 120, 40)
            self.assertIn("MODE: MOCK / DEMO", text, page_id)
            self.assertIn(f"BACKEND: {PAGE_META[page_id]['backend']}", text, page_id)

    # DS-04
    def test_ds_04_findings_visible_narrow(self) -> None:
        self.app.state.current_page = "findings"
        text = render_text(self.app, 70, 30)
        self.assertIn("F-001", text)
        self.assertIn("LEVEL", text)
        self.assertIn("TITLE", text)

    # DS-05
    def test_ds_05_resize_stable(self) -> None:
        for width, height in SIZES:
            self.app.state.current_page = "findings"
            text = render_text(self.app, width, height)
            label = f"{width}x{height}"
            self.assertIn("MODE: MOCK / DEMO", text, label)
            self.assertIn("BACKEND: MOCK", text, label)
            self.assertIn("HOST METRIC — RAM", text, label)

    # DS-06
    def test_ds_06_no_active_gate_claim(self) -> None:
        for page_id in PAGE_ORDER:
            self.app.state.current_page = page_id
            text = render_text(self.app, 140, 40)
            self.assertNotIn("GUARD: P0-P3 ACTIVE", text, page_id)
            self.assertNotIn("P0-P3 ACTIVE", text, page_id)
            self.assertIn("SECURITY: NOT IMPLEMENTED", text, page_id)

    # DS-07
    def test_ds_07_ram_host_metric_label(self) -> None:
        text = render_text(self.app, 170, 45)
        self.assertIn("HOST METRIC — RAM", text)
        self.assertNotIn("MOCK — RAM", text)
        self.assertNotIn("RAM: MOCK", text)
        self.assertNotIn("MOCK", theme.RAM_LABEL)

    # DS-08
    def test_ds_08_all_pages_reachable(self) -> None:
        visited = set()
        for key in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "-"):
            handle_key(self.app.state, key)
            visited.add(self.app.state.current_page)
        self.assertEqual(visited, set(PAGE_ORDER))

    # DS-09
    def test_ds_09_confidence_verification_not_provided(self) -> None:
        self.assertEqual(set(theme.CONFIDENCE_STYLES), {"NOT PROVIDED"})
        self.assertEqual(set(theme.VERIFICATION_STYLES), {"NOT PROVIDED"})
        for row in self.app.state.findings:
            self.assertEqual(row["confidence"], "NOT PROVIDED")
            self.assertEqual(row["verification"], "NOT PROVIDED")
        self.app.state.current_page = "findings"
        self.app.state.page("findings").detail_open = True
        detail = render_text(self.app, 150, 45)
        self.assertRegex(detail, r"CONFIDENCE\s*:\s*NOT PROVIDED")
        self.assertRegex(detail, r"VERIFICATION\s*:\s*NOT PROVIDED")
        self.assertNotIn("VERIFIED", detail)


class MarkerServices(MockServices):
    def findings(self):
        rows = [dict(row) for row in super().findings()]
        rows[0]["id"] = "F-MARK"
        return rows

    def target(self):
        target = dict(super().target())
        target["name"] = "marker.test"
        return target


class TestArcArchitecture(unittest.TestCase):
    maxDiff = 3000

    def setUp(self) -> None:
        self.app = make_app()

    # ARC-01
    def test_arc_01_shellapp_without_backend_objects(self) -> None:
        app = make_app()
        self.assertEqual(type(app.services).__name__, "MockServices")
        diag = app.diagnostics()
        self.assertEqual(diag["services"], ["MockServices"])
        for name in ("engine", "hermes", "mcp", "guard", "approval", "daftar_aksi"):
            self.assertFalse(hasattr(app, name), name)
        hits = forbidden_tokens_in()
        for token in ("AdapterGoHunter", "JembatanMCP", "PenjagaRATEL", "ManajerPersetujuan"):
            self.assertFalse(any(token in tokens for tokens in hits.values()), token)

    # ARC-02
    def test_arc_02_demo_process_no_production_import(self) -> None:
        with _tempdir() as tmp:
            result, diag = run_diagnostics(cwd=tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            bad = [name for name in diag["modules"] if is_forbidden(name)]
            self.assertEqual(bad, [])

    # ARC-03
    def test_arc_03_state_no_service_objects(self) -> None:
        for name in ("services", "engine", "hermes", "mcp", "guard", "approval", "daftar_aksi"):
            self.assertNotIn(name, vars(self.app.state))
        self.assertEqual(self.app.diagnostics()["state_service_attributes"], [])
        for value in vars(self.app.state).values():
            if isinstance(value, (str, int, float, bool, list, dict, tuple)):
                continue
            self.assertEqual(type(value).__module__, "ratel.ui.state")

    # ARC-04
    def test_arc_04_pages_data_from_mockservices(self) -> None:
        console = Console(file=io.StringIO(), width=140, height=40, force_terminal=False, color_system=None)
        app = ShellApp(MarkerServices(), console=console)
        self.assertEqual(app.state.findings[0]["id"], "F-MARK")
        self.assertEqual(app.state.target["name"], "marker.test")
        app.state.current_page = "dashboard"
        dashboard = render_text(app, 140, 40)
        self.assertIn("marker.test", dashboard)
        app.state.current_page = "findings"
        findings = render_text(app, 140, 40)
        self.assertIn("F-MARK", findings)

    # ARC-05
    def test_arc_05_no_asyncio_create_task(self) -> None:
        for path in shell_module_paths():
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("asyncio", text, str(path))
            self.assertNotIn("create_task", text, str(path))

    # ARC-06
    def test_arc_06_render_service_separation(self) -> None:
        for path in sorted(PAGES_DIR.glob("*_page.py")):
            self.assertNotIn("ratel.ui.services", imports_of(path), path.name)
            tree = ast.parse(path.read_text(encoding="utf-8"))
            renders = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "render"]
            self.assertEqual(len(renders), 1, path.name)
            args = [arg.arg for arg in renders[0].args.args]
            self.assertEqual(args, ["state", "width", "height"], path.name)
        self.app.services = RaisingServices()
        exercise_all_pages(self.app)

    # ARC-07
    def test_arc_07_entry_point_preview_main(self) -> None:
        preview = UI_DIR / "preview_main.py"
        self.assertTrue(preview.is_file())
        imports = imports_of(preview)
        self.assertFalse(any(is_forbidden(name) for name in imports), imports)
        self.assertNotIn("ratel.cli.main", imports)
        text = preview.read_text(encoding="utf-8")
        self.assertIn(".venv/bin/python -m ratel.ui.preview_main", text)
        self.assertIn('if __name__ == "__main__"', text)

    # ARC-08
    def test_arc_08_host_metric_mock_labels_distinct(self) -> None:
        self.assertIn("HOST METRIC", theme.RAM_LABEL)
        self.assertNotIn("MOCK", theme.RAM_LABEL)
        text = render_text(self.app, 170, 45)
        segments = [segment.strip() for segment in self.app._header_lines(170)[0].split("|")]
        ram = [segment for segment in segments if "RAM" in segment]
        self.assertEqual(len(ram), 1)
        self.assertIn("HOST METRIC — RAM", ram[0])
        self.assertNotIn("MOCK", ram[0])
        self.assertIn("HOST METRIC — RAM", text)

    # ARC-09
    def test_arc_09_confidence_verification_no_fabrication(self) -> None:
        self.assertEqual(set(theme.CONFIDENCE_STYLES), {"NOT PROVIDED"})
        self.assertEqual(set(theme.VERIFICATION_STYLES), {"NOT PROVIDED"})
        for row in self.app.state.findings:
            self.assertEqual(row["confidence"], "NOT PROVIDED")
            self.assertEqual(row["verification"], "NOT PROVIDED")
            self.assertNotIn(row["confidence"], {"HIGH", "MEDIUM", "LOW", "VERIFIED", "UNVERIFIED"})

    # ARC-10
    def test_arc_10_shell_modules_free_of_production_service(self) -> None:
        found = forbidden_imports_in(shell_module_paths())
        self.assertEqual(found, {})
        for module in all_imports():
            self.assertFalse(is_forbidden(module), module)
        with _tempdir() as tmp:
            result, diag = run_diagnostics(cwd=tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            bad = [name for name in diag["modules"] if is_forbidden(name)]
            self.assertEqual(bad, [])


class _tempdir:
    def __init__(self) -> None:
        import tempfile

        self._cm = tempfile.TemporaryDirectory(prefix="ratel_prev_arc_")

    def __enter__(self):
        return self._cm.__enter__()

    def __exit__(self, *exc):
        return self._cm.__exit__(*exc)


if __name__ == "__main__":
    unittest.main()
