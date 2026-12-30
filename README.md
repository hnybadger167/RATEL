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

## Instalasi Cepat (Debian / Ubuntu)

```bash
# 1. Kompilasi Go Engine & siapkan isolated Python runtime
make

# 2. Jalankan R.A.T.E.L. TUI
./ratel -t target-vps.com

# 3. Mode Deep Forensic (Opsional dengan akses baca SSH)
./ratel -t target-vps.com --ssh root@103.x.x.x
```

---

## Keamanan Eksekusi (Authorization Gateway)

Setiap pemindaian dan aksi dijalankan lewat MCP Bridge → Guard P0–P3 → Approval
(untuk P2) → Adapter. Sebelum Go Engine dijalankan, adapter membangun
`AuthorizationGrant` (target, port, scheme, ssh_target, plugins, allow_private,
expiry, nonce, approval_ref) lalu menandatanganinya dengan kunci Ed25519 di
`~/.ratel_v2/keys/gateway_ed25519`. Go Engine menolak dieksekusi tanpa token
grant yang valid (verifikasi tanda tangan + masa berlaku).

Lapisan tambahan: validasi scope target/SSH (fail-closed), sanitasi bukti
rekursif (redaksi rahasia), token SSH memakai `--`, dan endpoint AI
non-loopback wajib HTTPS.

---

## Konfigurasi AI (Custom / OpenAI-compatible)

`ratel --setup` menyediakan pilihan `[4] Custom` untuk endpoint yang kompatibel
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
