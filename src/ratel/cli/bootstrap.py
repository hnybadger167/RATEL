"""First-Run Setup & Konfigurasi Hermes-3 AI untuk R.A.T.E.L. 1.0.0."""

from __future__ import annotations
import getpass
import json
import os
import tempfile
from pathlib import Path
from typing import Any

RATEL_HOME = Path.home() / ".ratel_v2"
STATE_FILE = RATEL_HOME / "neural_core_state.json"


def _atomic_write_json(filepath: Path, data: Any, mode: int = 0o600) -> None:
    """Menulis JSON secara atomik (tempfile + fsync + os.replace) dengan izin ketat."""
    os.makedirs(filepath.parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=str(filepath.parent), prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, filepath)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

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
    "4": {
        "name": "Custom — endpoint OpenAI-compatible (SpaceNet/SpaceKI, gateway lain)",
        "endpoint": "",
        "model": "",
    },
}


def run_setup() -> dict[str, Any]:
    RATEL_HOME.mkdir(parents=True, exist_ok=True)
    print("=" * 68)
    print(" R.A.T.E.L. 1.0.0 — KONFIGURASI HERMES-3 AI COPILOT")
    print("=" * 68)
    for k, v in PROVIDERS.items():
        print(f"  [{k}] {v['name']}")

    choice = input("\nPilih penyedia AI [1/2/3/4] (default: 1): ").strip() or "1"
    selected = dict(PROVIDERS.get(choice, PROVIDERS["1"]))
    api_key = ""
    if choice == "1":
        api_key = getpass.getpass("Masukkan OpenRouter API Key: ").strip()
    elif choice == "4":
        print("Endpoint harus kompatibel OpenAI (contoh base URL: https://gateway.anda.id/v1).")
        endpoint = input("URL endpoint: ").strip()
        model = input("ID model: ").strip()
        api_key = getpass.getpass("API Key: ").strip()
        if not endpoint or not model:
            print("[!] Mode custom memerlukan URL endpoint dan ID model. Konfigurasi tidak disimpan.")
            return {}
        selected["endpoint"] = endpoint
        selected["model"] = model

    state = {
        "endpoint": selected["endpoint"],
        "model": selected["model"],
        "api_key": api_key,
    }
    _atomic_write_json(STATE_FILE, state, mode=0o600)
    print(f"[+] Konfigurasi disimpan di {STATE_FILE}\n")
    return state
