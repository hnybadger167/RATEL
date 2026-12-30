"""State Shell pratinjau R.A.T.E.L.

AppState hanya menyimpan data tampilan. Tidak ada objek service nyata di
dalam state. Modul ini tidak mengimpor production service.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

PAGE_ORDER: tuple[str, ...] = (
    "dashboard",
    "recon",
    "exposure",
    "posture",
    "loot",
    "webthreat",
    "sshthreat",
    "findings",
    "reports",
    "activity",
    "settings",
)

PAGE_META: dict[str, dict[str, str]] = {
    "dashboard": {"number": "01", "title": "Dashboard", "backend": "MOCK", "short": "Dashboard"},
    "recon": {"number": "02", "title": "Reconnaissance", "backend": "MOCK", "short": "Recon"},
    "exposure": {"number": "03", "title": "Service Exposure", "backend": "MOCK", "short": "Exposure"},
    "posture": {"number": "04", "title": "Posture Fingerprint", "backend": "MOCK", "short": "Posture"},
    "loot": {"number": "05", "title": "Loot Hunter", "backend": "MOCK", "short": "Loot"},
    "webthreat": {"number": "06", "title": "Web Threat Hunter", "backend": "MOCK", "short": "WebThreat"},
    "sshthreat": {"number": "07", "title": "SSH Threat Hunter", "backend": "DESIGN ONLY", "short": "SSHThreat"},
    "findings": {"number": "08", "title": "Findings", "backend": "MOCK", "short": "Findings"},
    "reports": {"number": "09", "title": "Reports", "backend": "MOCK", "short": "Reports"},
    "activity": {"number": "10", "title": "Activity Logs", "backend": "MOCK", "short": "Activity"},
    "settings": {"number": "11", "title": "Settings", "backend": "MOCK", "short": "Settings"},
}

PAGE_BY_NUMBER: dict[str, str] = {
    "1": "dashboard",
    "2": "recon",
    "3": "exposure",
    "4": "posture",
    "5": "loot",
    "6": "webthreat",
    "7": "sshthreat",
    "8": "findings",
    "9": "reports",
    "0": "activity",
    "-": "settings",
}

FILTER_LEVELS: tuple[str, ...] = ("ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


@dataclass
class PageState:
    page_id: str
    selected_index: int = 0
    filter: str = "ALL"
    scroll: int = 0
    detail_open: bool = False


@dataclass
class AppState:
    target: dict[str, Any] = field(default_factory=dict)
    mode: str = "MOCK / DEMO"
    modules: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    activities: list[dict[str, Any]] = field(default_factory=list)
    reports: list[dict[str, Any]] = field(default_factory=list)
    recon: list[dict[str, Any]] = field(default_factory=list)
    exposure: list[dict[str, Any]] = field(default_factory=list)
    tls: dict[str, Any] = field(default_factory=dict)
    posture_stack: list[tuple[str, str]] = field(default_factory=list)
    posture_headers: list[tuple[str, str]] = field(default_factory=list)
    loot: list[dict[str, Any]] = field(default_factory=list)
    web: list[dict[str, Any]] = field(default_factory=list)
    ssh_iocs: list[dict[str, Any]] = field(default_factory=list)
    analysis: str = ""
    preferences: dict[str, Any] = field(
        default_factory=lambda: {
            "tema": "SOC Gelap (MOCK)",
            "interval_detak": 2,
            "filter_bawaan": "ALL",
            "ringkas": False,
        }
    )
    show_help: bool = False
    current_page: str = "dashboard"
    pages: dict[str, PageState] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.pages:
            self.pages = {page_id: PageState(page_id=page_id) for page_id in PAGE_ORDER}

    def page(self, page_id: str | None = None) -> PageState:
        key = page_id or self.current_page
        if key not in self.pages:
            self.pages[key] = PageState(page_id=key)
        return self.pages[key]

    def visible_findings(self, level: str | None = None) -> list[dict[str, Any]]:
        active = level or self.page("findings").filter
        if active == "ALL":
            return list(self.findings)
        return [row for row in self.findings if str(row.get("level", "")).upper() == active]

    def visible_activities(self, level: str | None = None) -> list[dict[str, Any]]:
        active = level or self.page("activity").filter
        if active == "ALL":
            return list(self.activities)
        return [row for row in self.activities if str(row.get("level", "")).upper() == active]

    def row_count(self, page_id: str | None = None) -> int:
        key = page_id or self.current_page
        if key == "findings":
            return len(self.visible_findings())
        if key == "activity":
            return len(self.visible_activities())
        counts = {
            "dashboard": 0,
            "recon": len(self.recon),
            "exposure": len(self.exposure),
            "posture": max(1, len(self.posture_headers)),
            "loot": len(self.loot),
            "webthreat": len(self.web),
            "sshthreat": len(self.ssh_iocs),
            "reports": len(self.reports),
            "settings": 0,
        }
        return counts.get(key, 0)

    def current(self) -> PageState:
        return self.page(self.current_page)

    def page_title(self, page_id: str | None = None) -> str:
        return PAGE_META[page_id or self.current_page]["title"]

    def page_backend(self, page_id: str | None = None) -> str:
        return PAGE_META[page_id or self.current_page]["backend"]
