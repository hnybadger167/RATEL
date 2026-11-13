"""Event Bus Internal Asinkron untuk R.A.T.E.L."""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable


class JenisEvent(Enum):
    FINDING_DITEMUKAN = "FINDING_DITEMUKAN"
    EKSEKUSI_SELESAI = "EKSEKUSI_SELESAI"
    GUARD_BLOCKED = "GUARD_BLOCKED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"


@dataclass
class Event:
    jenis: JenisEvent
    sumber: str
    data: dict[str, Any] = field(default_factory=dict)
    waktu: str = field(default_factory=lambda: datetime.now().strftime("%H:%M:%S"))


class EventBus:
    def __init__(self) -> None:
        self._subscribers: list[Callable[[Event], None]] = []

    def subscribe(self, callback: Callable[[Event], None]) -> None:
        self._subscribers.append(callback)

    def publish(self, event: Event) -> None:
        for cb in self._subscribers:
            try:
                cb(event)
            except Exception:
                pass


_GLOBAL_BUS = EventBus()


def dapatkan_bus_event() -> EventBus:
    return _GLOBAL_BUS
