import asyncio
import tempfile
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
