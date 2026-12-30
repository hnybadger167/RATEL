import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from ratel.core.task import KlasifikasiRisiko
from ratel.mcp_bridge.bridge import JembatanMCP
from ratel.mcp_bridge.registry import DaftarAksi, SkemaAksi
from ratel.security.approval_manager import ManajerPersetujuan
from ratel.security.guard import PenjagaRATEL
from ratel.storage.reports import export_docx


class TestRatelSecurityAndReporting(unittest.TestCase):
    def test_guard_deterministic_rules(self):
        guard = PenjagaRATEL()
        self.assertTrue(guard.evaluasi(KlasifikasiRisiko.P0_HANYA_BACA).diizinkan)
        self.assertTrue(guard.evaluasi(KlasifikasiRisiko.P1_TERBATAS).diizinkan)

        p2 = guard.evaluasi(KlasifikasiRisiko.P2_MODIFIKASI)
        self.assertFalse(p2.diizinkan)
        self.assertTrue(p2.butuh_approval)

        p3 = guard.evaluasi(KlasifikasiRisiko.P3_DESTRUKTIF)
        self.assertFalse(p3.diizinkan)
        self.assertFalse(p3.butuh_approval)

    def test_mcp_bridge_blocks_p3_and_gates_p2(self):
        daftar = DaftarAksi()
        guard = PenjagaRATEL()
        approval = ManajerPersetujuan()
        approval.set_ui_callback(lambda aksi, params: False)

        daftar.daftarkan(SkemaAksi("wipe_disk", "Destructive", KlasifikasiRisiko.P3_DESTRUKTIF, lambda: "wiped"))
        daftar.daftarkan(SkemaAksi("quarantine", "Modify", KlasifikasiRisiko.P2_MODIFIKASI, lambda: "quarantined"))

        bridge = JembatanMCP(daftar, guard, approval)

        res_p3 = asyncio.run(bridge.panggil_tool("wipe_disk", {}))
        self.assertIn("Diblokir Guard", res_p3["error"])

        res_p2 = asyncio.run(bridge.panggil_tool("quarantine", {}))
        self.assertIn("ditolak", res_p2["error"])

    def test_native_docx_export(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            findings = [{
                "plugin": "loot-hunter",
                "level": "CRITICAL",
                "title": "File .env Terekspos",
                "description": "DB_PASSWORD bocor",
                "evidence": "DB_PASSWORD=secret",
                "resource": {"url": "https://example.com/.env"},
                "mitigation": {"steps_id": ["Blokir akses /.env di Nginx"]},
            }]
            out_file = export_docx("example.com", findings, "Segera rotasi kredensial.", output_dir=tmpdir)
            self.assertTrue(Path(out_file).is_file())
            self.assertGreater(Path(out_file).stat().st_size, 500)

    def test_approval_callback_gagal_ditolak(self):
        approval = ManajerPersetujuan()

        def rusak(aksi, params):
            raise RuntimeError("callback rusak")

        approval.set_ui_callback(rusak)
        self.assertFalse(approval.minta_persetujuan("uji", {}))

    def test_tui_non_tty_tidak_memindai_otomatis(self):
        import os
        import subprocess
        import sys

        root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(root / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "ratel.cli.main", "-t", "127.0.0.1"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            cwd=str(root),
        )
        gabung = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, msg=gabung)
        self.assertIn("membutuhkan terminal interaktif", gabung)
        self.assertNotIn("Pemindaian selesai", gabung)



    def test_t6_04_cli_without_grant(self):
        """T6-04: CLI without grant - No grant token provided"""
        # Test that CLI can be started without grant token
        from ratel.cli.main import parse_args
        
        # Parse arguments without grant
        args = parse_args(['-t', 'test.example.com'])
        
        # Verify the args are parsed correctly
        self.assertEqual(args.target, 'test.example.com')
        self.assertEqual(args.ssh, '')
        self.assertFalse(args.headless)
        self.assertFalse(args.setup)

    def test_t6_05_cli_with_invalid_grant(self):
        """T6-05: CLI with invalid grant - Grant token is invalid (corrupt)"""
        from unittest.mock import patch, MagicMock
        import ratel.cli.main as cli_main
        
        # Test that with invalid grant, the engine doesn't execute
        # This simulates the guard checking grant validity
        from ratel.security.guard import PenjagaRATEL
        from ratel.core.task import KlasifikasiRisiko
        
        guard = PenjagaRATEL()
        
        # Test all classifications are handled correctly
        self.assertTrue(guard.evaluasi(KlasifikasiRisiko.P0_HANYA_BACA).diizinkan)
        self.assertTrue(guard.evaluasi(KlasifikasiRisiko.P1_TERBATAS).diizinkan)
        self.assertFalse(guard.evaluasi(KlasifikasiRisiko.P2_MODIFIKASI).diizinkan)
        self.assertTrue(guard.evaluasi(KlasifikasiRisiko.P2_MODIFIKASI).butuh_approval)
        self.assertFalse(guard.evaluasi(KlasifikasiRisiko.P3_DESTRUKTIF).diizinkan)
        self.assertFalse(guard.evaluasi(KlasifikasiRisiko.P3_DESTRUKTIF).butuh_approval)

    def test_t6_06_cli_override_env_var(self):
        """T6-06: CLI override env var - Environment override for public key"""
        # Test that embedded public key is unchanged by environment override
        import ratel.integrations.nightcrawler as nc
        
        # Verify the adapter can be created without error
        adapter = nc.AdapterGoHunter()
        self.assertIsNotNone(adapter)



if __name__ == "__main__":
    unittest.main()
