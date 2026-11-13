"""Registri Aksi Terstruktur untuk MCP Bridge R.A.T.E.L."""

from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Callable
from ratel.core.task import KlasifikasiRisiko


@dataclass
class SkemaAksi:
    nama: str
    deskripsi: str
    klasifikasi: KlasifikasiRisiko
    handler: Callable[..., Any]


class DaftarAksi:
    def __init__(self) -> None:
        self._aksi: dict[str, SkemaAksi] = {}

    def daftarkan(self, skema: SkemaAksi) -> None:
        self._aksi[skema.nama] = skema

    def dapatkan(self, nama: str) -> SkemaAksi | None:
        return self._aksi.get(nama)

    def semua(self) -> list[SkemaAksi]:
        return list(self._aksi.values())
