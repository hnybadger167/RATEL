"""Adapter Hermes-3 AI Copilot untuk Analisis Threat & Actionable CLI Remediation."""

from __future__ import annotations
import json
import os
from pathlib import Path
from typing import Any
import httpx


class HermesAdapter:
    """Menghubungkan R.A.T.E.L. dengan Hermes-3 (OpenRouter / NVIDIA / Ollama lokal)."""

    def __init__(self) -> None:
        state = self._load_state()
        self.endpoint = os.getenv("NC_AI_ENDPOINT") or state.get("endpoint") or "https://openrouter.ai/api/v1/chat/completions"
        if not self.endpoint.endswith("/chat/completions"):
            self.endpoint = self.endpoint.rstrip("/") + "/chat/completions"
        self.model = os.getenv("NC_AI_MODEL") or state.get("model") or "nousresearch/hermes-3-llama-3.1-70b"
        self.api_key = os.getenv("NC_AI_KEY") or state.get("api_key") or ""

    def _load_state(self) -> dict[str, Any]:
        state_file = Path.home() / ".ratel_v2" / "neural_core_state.json"
        if state_file.exists():
            try:
                return json.loads(state_file.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {}

    async def analisis_temuan(self, pertanyaan: str, findings: list[dict[str, Any]]) -> str:
        if not findings and not pertanyaan:
            return "Belum ada temuan pemindaian. Jalankan scan terlebih dahulu dengan menekan [Enter]."

        ringkasan = []
        for idx, f in enumerate(findings[:15], 1):
            loc = f.get("resource", {}).get("url") or f.get("resource", {}).get("host") or ""
            ev = f.get("evidence", "")
            ringkasan.append(f"{idx}. [{f.get('level')}] {f.get('title')} ({loc}) -> Bukti: {ev}")

        konteks_temuan = "\n".join(ringkasan) if ringkasan else "Tidak ada temuan kritis tercatat."

        sys_prompt = (
            "Anda adalah Hermes-3 AI Security & Threat Hunting Copilot di dalam sistem R.A.T.E.L. 1.0.0. "
            "Tugas Anda: (1) Menganalisis akar penyebab & dampak kerentanan/backdoor yang ditemukan, "
            "(2) Memberikan ACTIONABLE CLI SNIPPET (perintah terminal Bash/Nginx/UFW/SSH siap pakai) "
            "agar operator dapat langsung menuntaskannya melalui terminal. Gunakan Bahasa Indonesia yang tajam, teknis, dan ringkas."
        )

        user_msg = f"Hasil Pemindaian Target:\n{konteks_temuan}\n\nInstruksi/Pertanyaan Hunter: {pertanyaan}"

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": user_msg},
            ],
            "temperature": 0.2,
            "max_tokens": 900,
        }

        try:
            async with httpx.AsyncClient(timeout=35.0) as client:
                resp = await client.post(self.endpoint, json=payload, headers=headers)
                if resp.status_code == 200:
                    data = resp.json()
                    return data["choices"][0]["message"]["content"].strip()
                return f"[Hermes API HTTP {resp.status_code}] Pastikan API Key (NC_AI_KEY) atau endpoint aktif."
        except Exception as exc:
            return self._fallback_offline_analysis(findings, str(exc))

    def _fallback_offline_analysis(self, findings: list[dict[str, Any]], err: str) -> str:
        if not findings:
            return f"Hermes API offline ({err}). Jalankan scan untuk analisis lokal deterministik."
        lines = [f"[Mode Offline Deterministik — API tidak terjangkau] Ringkasan {len(findings)} temuan:"]
        for f in findings[:5]:
            mit = f.get("mitigation", {}).get("steps_id", ["Periksa konfigurasi layanan terkait."])
            lines.append(f"• [{f.get('level')}] {f.get('title')} -> Solusi CLI: {mit[0]}")
        return "\n".join(lines)
