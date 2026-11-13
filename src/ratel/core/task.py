"""Klasifikasi Risiko Deterministik P0 - P3 untuk R.A.T.E.L. Guard."""

from __future__ import annotations
from enum import Enum


class KlasifikasiRisiko(Enum):
    P0_HANYA_BACA = "P0_HANYA_BACA"
    P1_TERBATAS = "P1_TERBATAS"
    P2_MODIFIKASI = "P2_MODIFIKASI"
    P3_DESTRUKTIF = "P3_DESTRUKTIF"
