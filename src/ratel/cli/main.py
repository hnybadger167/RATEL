"""Entry Point Utama CLI & TUI R.A.T.E.L. 1.0.0."""
from __future__ import annotations
import argparse
import asyncio
import sys
from ratel.cli.bootstrap import run_setup
from ratel.integrations.nightcrawler import AdapterGoHunter, daftarkan_tools_hunter
from ratel.mcp_bridge.bridge import JembatanMCP
from ratel.mcp_bridge.registry import DaftarAksi
from ratel.security.approval_manager import ManajerPersetujuan
from ratel.security.guard import PenjagaRATEL
from ratel.storage.reports import export_docx
from ratel.ui.dashboard import RatelHunterTUI


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ratel",
        description="R.A.T.E.L. 1.0.0 — Reconnaissance, Autonomous Threat Evaluation & Lethal-hunting",
    )
    parser.add_argument("-t", "--target", default="127.0.0.1", help="Target Domain atau IP VPS")
    parser.add_argument("--ssh", default="", help="Target SSH opsional untuk audit forensik agentless (misal: root@103.x.x.x)")
    parser.add_argument("--headless", action="store_true", help="Jalankan scan tanpa TUI dan langsung cetak laporan .docx")
    parser.add_argument("--setup", action="store_true", help="Jalankan wizard konfigurasi Hermes-3 AI")
    parser.add_argument("--version", action="version", version="R.A.T.E.L. 1.0.0")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.setup:
        run_setup()
        return 0
    if args.headless:
        async def _headless() -> None:
            daftar = DaftarAksi()
            guard = PenjagaRATEL()
            approval = ManajerPersetujuan()
            mcp = JembatanMCP(daftar, guard, approval)
            engine = AdapterGoHunter()
            daftarkan_tools_hunter(daftar, engine)
            res = await mcp.panggil_tool(
                "hunter_lethal_scan", {"target": args.target, "ssh_target": args.ssh},
            )
            if isinstance(res, dict) and "error" in res:
                raise RuntimeError(res["error"])
            findings = res if isinstance(res, list) else []
            report_path = export_docx(args.target, findings, "Headless automated scan completed via RATEL Guard.")
            print(f"[+] Scan selesai ({len(findings)} temuan). Laporan DOCX: {report_path}")
        asyncio.run(_headless())
        return 0
    try:
        tui = RatelHunterTUI(target=args.target, ssh_target=args.ssh)
        asyncio.run(tui.run())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
