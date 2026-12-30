"""ID pengujian dan pemetaan criteria penerimaan untuk artefak bukti."""

from __future__ import annotations

PREV_IDS: list[str] = [
    "PREV-01",
    "PREV-02",
    "PREV-02A",
    "PREV-02B1",
    "PREV-02B2",
    "PREV-02B3",
    "PREV-03",
    "PREV-03A",
    "PREV-04",
    "PREV-05",
    "PREV-06",
    "PREV-07",
    "PREV-08",
    "PREV-09",
    "PREV-10",
    "PREV-11",
    "PREV-12",
    "PREV-13",
    "PREV-14",
    "PREV-15",
    "PREV-16",
    "PREV-17",
    "PREV-18",
    "PREV-19",
    "PREV-20",
    "PREV-21",
    "PREV-22",
    "PREV-23",
    "PREV-24",
    "PREV-25",
]

DS_IDS: list[str] = [f"DS-{index:02d}" for index in range(1, 10)]
ARC_IDS: list[str] = [f"ARC-{index:02d}" for index in range(1, 11)]

UI_MAP: dict[str, list[str]] = {
    "UI-01": ["PREV-22"],
    "UI-02": ["PREV-05"],
    "UI-03": ["PREV-06"],
    "UI-04": ["PREV-07", "PREV-08", "PREV-10"],
    "UI-05": ["PREV-11", "PREV-12", "PREV-19"],
    "UI-06": ["PREV-23", "DS-04"],
    "UI-07": ["PREV-24"],
    "UI-08": ["PREV-13"],
    "UI-09": ["PREV-25"],
    "UI-10": ["PREV-21"],
    "UI-11": ["PREV-20"],
    "UI-12": ["PREV-20"],
    "UI-13": list(PREV_IDS),
    "UI-14": ["PREV-03", "PREV-03A", "ARC-10"],
    "UI-15": ["PREV-02", "PREV-02A", "PREV-02B1", "PREV-02B2", "PREV-02B3"],
    "UI-16": ["PREV-17", "DS-07", "ARC-08"],
    "UI-17": ["PREV-18", "DS-09", "ARC-09"],
    "UI-18": ["PREV-19", "DS-08"],
}
