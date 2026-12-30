# R.A.T.E.L. (Reconnaissance, Autonomous Threat Evaluation & Lethal-hunting)

**R.A.T.E.L. 1.0.0** adalah platform *Bug Bounty* dan *Threat Hunting* terpadu yang dirancang khusus untuk beroperasi secara **100% Agentless** (tanpa menanam agen atau file apa pun pada server/VPS target) di atas sistem operasi **Debian & Ubuntu**.

Menggabungkan kecepatan pemindaian konkuren **Go Engine** dengan kecerdasan analitik **Hermes-3 AI**, **MCP Bridge**, serta pagar pengaman deterministik (**Guard P0–P3**), R.A.T.E.L. memberikan kendali penuh bagi *Hunter* langsung dari antarmuka terminal (TUI).

---

## Arsitektur & Fitur Utama

1. **100% Agentless Target Footprint:**
   - **External Stealth Mode:** Pemetaan subdomain, port kritikal, misconfiguration, kebocoran file sensitif, dan *webshell* publik dari luar.
   - **Ephemeral SSH Memory Stream (`--ssh`):** Audit forensik internal VPS (deteksi proses liar di `/tmp`/`/dev/shm`, *cronjob* persistensi, dan file PHP terobfuskasi) murni melalui pipa memori SSH *read-only* tanpa menulis satu byte pun di disk klien.
2. **6 Modul Pemburu Terpadu (Go Engine):**
   - `recon-surface`: Enumerasi subdomain pasif (`crt.sh`) & resolusi IP.
   - `service-exposure`: Pemindaian port database/manajemen terekspos (`22`, `3306`, `5432`, `6379`, `2375`, `8080`) dan audit sertifikat TLS.
   - `posture-fingerprint`: Deteksi stack teknologi, *HTTP Security Headers*, metode HTTP berbahaya, dan *CORS misconfiguration*.
   - `loot-hunter`: Pemburu kredensial bocor (`.env`, `.git/HEAD`, `backup.sql`, `laravel.log`) dengan filter anti-*Soft-404*.
   - `web-threat-hunter`: Deteksi *webshell* aktif (`wso`, `c99`, `b374k`, `alfa`) & injeksi *defacement*.
   - `ssh-threat-hunter`: Forensik memori jarak jauh tanpa agen via SSH.
3. **Deterministic Security Guard (`P0` – `P3`):**
   - `P0` (Read-Only Recon) & `P1` (Non-Intrusive Threat Probe): Diizinkan otomatis.
   - `P2` (Remediasi / Karantina File di Target): Wajib persetujuan eksplisit operator (`[y/N] Approval Gate`).
   - `P3` (Destruktif): Diblokir mutlak oleh perangkat lunak.
4. **Hermes-3 AI Copilot & Native `.docx` Reporting:**
   - Analisis bukti temuan dan pembuatan perintah remediasi terminal (*actionable CLI snippet*) langsung di panel TUI.
   - Ekspor instan laporan audit profesional berformat Microsoft Word (`.docx`) tanpa ketergantungan LibreOffice.

---

## Instalasi dari GitHub (Debian / Ubuntu)

Prasyarat: `git`, Python 3.11+ dengan modul `venv`, dan Go 1.22+.

```bash
sudo apt-get update && sudo apt-get install -y git python3 python3-venv python3-pip
# Bila Go belum terpasang (versi >= 1.22):
#   unduh arsip linux-amd64 dari https://go.dev/dl/ ke ~/.local/go
#   lalu: export PATH="$HOME/.local/go/bin:$PATH"

git clone https://github.com/hnybadger167/RATEL.git
cd RATEL

# 1. Kompilasi Go Engine + siapkan isolated Python runtime (.venv)
make

# 2. Verifikasi
./ratel --version

# 3. Jalankan R.A.T.E.L. TUI
./ratel -t target-vps.com

# 4. Mode Deep Forensic (Opsional dengan akses baca SSH)
./ratel -t target-vps.com --ssh root@103.x.x.x
```

Aset rilis di halaman GitHub Releases: `ratel-1.0.0-src.tar.gz` (sumber lengkap,
gunakan `make` di dalamnya), `ratel_hunter-1.0.0-py3-none-any.whl` dan
`ratel_hunter-1.0.0.tar.gz` (paket Python; Go Engine tetap dikompilasi dari
sumber dengan `make build-go`).

Opsional — pasang perintah global `ratel` (mis. agar bisa dipanggil dari mana
saja lewat `~/.local/bin`):

```bash
mkdir -p ~/.local/bin
printf '#!/usr/bin/env bash\nexec "%s/ratel" "$@"\n' "$PWD" > ~/.local/bin/ratel
chmod +x ~/.local/bin/ratel
# pastikan ~/.local/bin ada di PATH, lalu:
ratel --version
```

---

## Keamanan Eksekusi (Authorization Gateway)

Setiap pemindaian dan aksi dijalankan lewat MCP Bridge → Guard P0–P3 → Approval
(untuk P2) → Adapter. Sebelum Go Engine dijalankan, adapter membangun
`AuthorizationGrant` (target, port, scheme, ssh_target, plugins, allow_private,
expiry, nonce, approval_ref) lalu menandatanganinya dengan kunci Ed25519 di
`~/.ratel_v2/keys/gateway_ed25519`.

Go Engine memverifikasi tanda tangan, masa berlaku, lalu **mengikat** grant ke
argumen yang benar-benar dijalankan: target, port, skema, `--ssh`, dan daftar
plugin harus sama persis; target IP privat/loopback ditolak bila
`allow_private=false`. Public key dibaca engine dari berkas
`~/.ratel_v2/keys/gateway_ed25519.pub` (tidak dari variabel lingkungan). Setiap
nonce dicatat atomik (`O_EXCL`) di `~/.ratel_v2/nonces` sehingga grant yang sama
tidak dapat diputar ulang.

Lapisan tambahan:
- Klien HTTP Go dibatasi scope: hanya berdial ke IP yang lolos kebijakan
  (anti DNS rebinding), menolak redirect lintas host/skema/port, dan menolak
  alamat link-local/metadata (`169.254.169.254`).
- Sanitasi bukti rekursif tanpa sidik jari hash rahasia; header
  `Authorization: Bearer`, kredensial URL, dan token umum disensor.
- TUI menolak berjalan tanpa terminal interaktif (tidak ada pemindaian otomatis
  saat stdin bukan TTY); gunakan `--headless` untuk mode non-interaktif.
- Persetujuan P2 memiliki batas waktu 30 detik (fail-closed) dan setiap
  kejadian penting dicatat ke `~/.ratel_v2/audit.jsonl` (mode 600).
- Karantina webshell mencatat SHA-256 dan dapat dipulihkan (rollback) via tool
  `hunter_restore_backdoor` setelah verifikasi hash.
- Token SSH memakai `--`, allowlist host SSH fail-closed, dan endpoint AI
  non-loopback wajib HTTPS.

Catatan batas kepercayaan: engine dan adapter berjalan sebagai pengguna OS yang
sama; pemisahan penuh memerlukan user/daemon terpisah di masa depan.

---

## Konfigurasi AI (Custom / OpenAI-compatible)

`./ratel --setup` menyediakan pilihan `[4] Custom` untuk endpoint yang kompatibel
OpenAI (mis. SpaceNet/SpaceKI atau gateway lain). Masukkan base URL (contoh
`https://gateway.anda.id/v1` atau langsung `.../chat/completions`), ID model,
dan API key. API key diminta tanpa ditampilkan dan disimpan di
`~/.ratel_v2/neural_core_state.json` dengan mode 600.

Variabel lingkungan yang menimpa konfigurasi: `NC_AI_ENDPOINT`, `NC_AI_MODEL`,
`NC_AI_KEY`.

---

## Mode Pratinjau (Preview Mode) — Shell SOC TUI

Mode pratinjau menjalankan Shell SOC TUI dengan data simulasi `MOCK / DEMO`.
Mode ini terisolasi dari backend produksi: tidak ada pemindaian, subprocess,
jaringan, basis data, MCP, Hermes AI, maupun penulisan berkas.

```bash
# Jalankan mode pratinjau (tanpa launcher ./ratel)
.venv/bin/python -m ratel.ui.preview_main

# Diagnostik isolasi (sys.modules dan register service)
.venv/bin/python -m ratel.ui.preview_main --diagnostics

# Verifikasi isolasi dan artefak bukti
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python tests/ui_preview/run_evidence.py
```

Tombol: `1`–`9`, `0`, `-` untuk pindah halaman; `Tab` / `Shift+Tab`;
panah atas/bawah memilih baris; `Enter` membuka detail; `f` mengganti filter;
`Esc` kembali ke Dashboard; `?` bantuan; `q` keluar.

Catatan: launcher `./ratel` tetap untuk aplikasi produksi dan tidak boleh
dipakai untuk mode pratinjau. Rancangan lengkap ada di
`RATEL_SOC_TUI_UX_BLUEPRINT.md`, `RATEL_UI_ARCHITECTURE_BLUEPRINT.md`,
`RATEL_PREVIEW_MODE_SAFETY_SPEC.md`, dan `RATEL_UI_IMPLEMENTATION_ROADMAP.md`.
