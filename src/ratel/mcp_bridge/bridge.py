"""Jembatan Eksekusi Aman MCP Bridge -> Guard -> Approval -> Execution."""
from __future__ import annotations
import asyncio
import inspect
from typing import Any
from ratel.core.event import Event, JenisEvent, dapatkan_bus_event
from ratel.mcp_bridge.registry import DaftarAksi
from ratel.security.approval_manager import ManajerPersetujuan
from ratel.security.audit import catat_audit
from ratel.security.guard import PenjagaRATEL


class JembatanMCP:
    def __init__(
        self,
        daftar: DaftarAksi,
        guard: PenjagaRATEL,
        approval: ManajerPersetujuan,
    ) -> None:
        self.daftar = daftar
        self.guard = guard
        self.approval = approval
        self.bus = dapatkan_bus_event()

    async def panggil_tool(self, nama: str, args: dict[str, Any]) -> Any:
        skema = self.daftar.dapatkan(nama)
        if skema is None:
            catat_audit("tool_tidak_dikenal", tool=nama)
            return {"error": f"Tool '{nama}' tidak terdaftar di MCP Bridge."}

        hasil_guard = self.guard.evaluasi(skema.klasifikasi)
        if not hasil_guard.diizinkan and not hasil_guard.butuh_approval:
            catat_audit("guard_blokir", tool=nama, alasan=hasil_guard.pesan)
            self.bus.publish(Event(JenisEvent.GUARD_BLOCKED, "mcp_bridge", {"tool": nama, "reason": hasil_guard.pesan}))
            return {"error": f"Diblokir Guard: {hasil_guard.pesan}"}

        if hasil_guard.butuh_approval:
            catat_audit("persetujuan_diminta", tool=nama, argumen=sorted(args.keys()))
            self.bus.publish(Event(JenisEvent.APPROVAL_REQUIRED, "mcp_bridge", {"tool": nama, "args": args}))
            if not self.approval.minta_persetujuan(nama, args):
                catat_audit("persetujuan_ditolak", tool=nama)
                return {"error": "Aksi P2 ditolak oleh operator."}
            catat_audit("persetujuan_diberikan", tool=nama)

        try:
            if inspect.iscoroutinefunction(skema.handler):
                res = await skema.handler(**args)
            else:
                res = await asyncio.to_thread(skema.handler, **args)
                if inspect.isawaitable(res):
                    res = await res
        except Exception as exc:
            catat_audit("eksekusi_gagal", tool=nama, galat=str(exc))
            raise

        catat_audit("eksekusi_selesai", tool=nama)
        self.bus.publish(Event(JenisEvent.EKSEKUSI_SELESAI, "mcp_bridge", {"tool": nama}))
        return res
