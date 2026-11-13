# R.A.T.E.L. 1.0.0 — Autonomous Build & Integration Guide for Hermes

**Target Platform:** Debian & Ubuntu (Local-First Runtime)  
**Architecture:** Modular Monolith (High-Speed Go Engine + Python Core + MCP Bridge + Guard P0-P3 + Hermes-3 AI Copilot + Native `.docx` Reporting)  
**Footprint:** 100% Agentless on Target VPS

---

## Instruksi Eksekusi Otonom untuk Hermes

1. **Verifikasi Prasyarat Sistem (Debian/Ubuntu):**
   Pastikan `go` (>= 1.21) dan `python3` (>= 3.10) dengan `python3-venv` sudah terpasang di sistem lokal.
2. **Kompilasi & Instalasi Otomatis:**
   Jalankan perintah berikut di direktori root proyek ini:
   ```bash
   chmod +x ratel install.sh
   make
   ```
   Perintah `make` akan:
   - Mengompilasi seluruh 6 modul pemburu Go (`recon`, `exposure`, `posture`, `loot`, `webthreat`, `sshthreat`) menjadi satu *single static binary* di `bin/nc-engine`.
   - Membuat lingkungan virtual terisolasi (`.venv`) dan menginstal paket `ratel-hunter` beserta dependensinya (`rich`, `httpx`, `psutil`, `keyring`).
3. **Konfigurasi Kredensial AI (Hermes-3):**
   Atur variabel lingkungan atau jalankan wizard pertama kali (`./ratel --setup`):
   ```bash
   export NC_AI_ENDPOINT="https://openrouter.ai/api/v1/chat/completions"
   export NC_AI_MODEL="nousresearch/hermes-3-llama-3.1-70b"
   export NC_AI_KEY="sk-or-v1-your-api-key"
   ```
   *(Atau gunakan Ollama lokal di `http://127.0.0.1:11434/v1/chat/completions` dengan model `hermes3`).*
4. **Pengujian End-to-End (Smoke Test):**
   - Uji mesin Go secara mandiri: `./bin/nc-engine -t example.com -plugins recon,posture`
   - Jalankan TUI Komando R.A.T.E.L.: `./ratel -t example.com`
5. **Persiapan Push ke GitHub:**
   Setelah pengujian lokal lulus tanpa *error*, lakukan `git init`, tambahkan seluruh berkas (kecuali `.venv/` dan `bin/` yang sudah tercantum di `.gitignore`), dan *push* ke repositori GitHub.
