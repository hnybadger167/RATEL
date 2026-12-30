"""Pengujian opsi konfigurasi AI custom (endpoint OpenAI-compatible)."""

from __future__ import annotations

import getpass
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ratel.cli import bootstrap
from ratel.intelligence.hermes_adapter import HermesAdapter


class TestCustomAiSetup(unittest.TestCase):
    def test_custom_provider_writes_state_and_adapter_reads_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratel_ai_setup_") as tmp:
            home = Path(tmp) / ".ratel_v2"
            state_file = home / "neural_core_state.json"
            with patch.object(bootstrap, "RATEL_HOME", home), patch.object(bootstrap, "STATE_FILE", state_file):
                with patch("builtins.input", side_effect=["4", "https://gateway.space.example/v1", "model-custom"]), \
                     patch.object(getpass, "getpass", return_value="kunci-uji"):
                    state = bootstrap.run_setup()

            self.assertEqual(state["endpoint"], "https://gateway.space.example/v1")
            self.assertEqual(state["model"], "model-custom")
            self.assertEqual(state["api_key"], "kunci-uji")
            saved = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(saved, state)
            self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)

            env = {k: v for k, v in os.environ.items() if k not in ("NC_AI_ENDPOINT", "NC_AI_MODEL", "NC_AI_KEY")}
            env["HOME"] = tmp
            with patch.dict(os.environ, env, clear=True):
                adapter = HermesAdapter()
            self.assertEqual(adapter.endpoint, "https://gateway.space.example/v1/chat/completions")
            self.assertEqual(adapter.model, "model-custom")
            self.assertEqual(adapter.api_key, "kunci-uji")

    def test_custom_provider_requires_endpoint_and_model(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ratel_ai_setup_") as tmp:
            home = Path(tmp) / ".ratel_v2"
            state_file = home / "neural_core_state.json"
            with patch.object(bootstrap, "RATEL_HOME", home), patch.object(bootstrap, "STATE_FILE", state_file):
                with patch("builtins.input", side_effect=["4", "", ""]), \
                     patch.object(getpass, "getpass", return_value=""):
                    state = bootstrap.run_setup()
            self.assertEqual(state, {})
            self.assertFalse(state_file.exists())


if __name__ == "__main__":
    unittest.main()
