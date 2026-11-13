"""Pagar Keamanan Deterministik R.A.T.E.L. Guard (P0 - P3)."""

from __future__ import annotations
from dataclasses import dataclass
from ratel.core.task import KlasifikasiRisiko


@dataclass
class HasilGuard:
    diizinkan: bool
    butuh_approval: bool
    pesan: str


class PenjagaRATEL:
    """Menegakkan batas keamanan deterministik sebelum eksekusi tool."""

    def evaluasi(self, klasifikasi: KlasifikasiRisiko) -> HasilGuard:
        if klasifikasi == KlasifikasiRisiko.P0_HANYA_BACA:
            return HasilGuard(True, False, "P0: Recon pasif diizinkan otomatis.")
        if klasifikasi == KlasifikasiRisiko.P1_TERBATAS:
            return HasilGuard(True, False, "P1: Threat probe agentless diizinkan.")
        if klasifikasi == KlasifikasiRisiko.P2_MODIFIKASI:
            return HasilGuard(False, True, "P2: Aksi modifikasi wajib approval eksplisit operator.")
        if klasifikasi == KlasifikasiRisiko.P3_DESTRUKTIF:
            return HasilGuard(False, False, "P3: Aksi destruktif DIBLOKIR MUTLAK oleh Guard.")
        return HasilGuard(False, False, "Klasifikasi tidak dikenali.")
