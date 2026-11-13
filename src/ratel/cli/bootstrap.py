"""First-Run Setup & Konfigurasi Hermes-3 AI untuk R.A.T.E.L. 1.0.0."""

from __future__ import annotations
import getpass
import json
import os
from pathlib import Path
from typing import Any

RATEL_HOME = Path.home() / ".ratel_v2"
STATE_FILE = RATEL_HOME / "neural_core_state.json"

PROVIDERS = {
    "1": {
        "name": "OpenRouter (Hermes-3 Llama-3.1 70B — Recommended)",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
        "model": "nousresearch/hermes-3-llama-3.1-70b",
    },
    "2": {
        "name": "Local Ollama (Hermes-3 8B — 100% Offline)",
        "endpoint": "http://127.0.0.1:11434/v1/chat/completions",
        "model": "hermes3",
    },
    "3": {
        "name": "Offline / Deterministic Mode (Tanpa API AI)",
        "endpoint": "",
        "model": "offline",
    },
}


def run_setup() -> dict[str, Any]:
    RATEL_HOME.mkdir(parents=True, exist_ok=True)
    print("=" * 68)
    print(" R.A.T.E.L. 1.0.0 — KONFIGURASI HERMES-3 AI COPILOT")
    print("=" * 68)
    for k, v in PROVIDERS.items():
        print(f"  [{k}] {v['name']}")

    choice = input("\nPilih penyedia AI [1/2/3] (default: 1): ").strip() or "1"
    selected = PROVIDERS.get(choice, PROVIDERS["1"])
    api_key = ""
    if choice == "1":
        api_key = getpass.getpass("Masukkan OpenRouter API Key: ").strip()

    state = {
        "endpoint": selected["endpoint"],
        "model": selected["model"],
        "api_key": api_key,
    }
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.chmod(STATE_FILE, 0o600)
    print(f"[+] Konfigurasi disimpan di {STATE_FILE}\n")
    return state
