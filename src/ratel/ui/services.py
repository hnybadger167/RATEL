"""Definisi antarmuka service dan implementasi MockServices.

Modul ini tidak mengimpor production service. Seluruh method MockServices
mengembalikan data in-memory tanpa I/O.
"""

from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from . import mock_data


@runtime_checkable
class FindingSource(Protocol):
    def findings(self) -> Sequence[Mapping[str, Any]]: ...


@runtime_checkable
class ActivitySource(Protocol):
    def activities(self) -> Sequence[Mapping[str, Any]]: ...


@runtime_checkable
class TargetSource(Protocol):
    def target(self) -> Mapping[str, Any]: ...


@runtime_checkable
class ReportSource(Protocol):
    def reports(self) -> Sequence[Mapping[str, Any]]: ...


@runtime_checkable
class Analyzer(Protocol):
    def analysis(self) -> str: ...


class MockServices:
    """Implementasi in-memory untuk seluruh antarmuka Shell.

    Dataset halaman disimpan sebagai atribut data (bukan method) sehingga
    tidak menambah antarmuka service.
    """

    backend_label = "MOCK"

    def __init__(self) -> None:
        self.modules = [dict(row) for row in mock_data.MODULES]
        self.recon_rows = [dict(row) for row in mock_data.RECON]
        self.exposure_rows = [dict(row) for row in mock_data.EXPOSURE]
        self.tls = dict(mock_data.TLS)
        self.posture_stack = [tuple(row) for row in mock_data.POSTURE_STACK]
        self.posture_headers = [tuple(row) for row in mock_data.POSTURE_HEADERS]
        self.loot_rows = [dict(row) for row in mock_data.LOOT]
        self.web_rows = [dict(row) for row in mock_data.WEB_TABLE]
        self.ssh_ioc_rows = [dict(row) for row in mock_data.SSH_IOC]

    # --- lima antarmuka yang diizinkan ---
    def findings(self) -> Sequence[Mapping[str, Any]]:
        return [dict(row) for row in mock_data.FINDINGS]

    def activities(self) -> Sequence[Mapping[str, Any]]:
        return [dict(row) for row in mock_data.ACTIVITIES]

    def target(self) -> Mapping[str, Any]:
        return dict(mock_data.TARGET)

    def reports(self) -> Sequence[Mapping[str, Any]]:
        return [dict(row) for row in mock_data.REPORTS]

    def analysis(self) -> str:
        return mock_data.ANALYSIS
