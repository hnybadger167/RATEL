# RATEL_UI_IMPLEMENTATION_ROADMAP

**Status**: ROADMAP — NOT IMPLEMENTED. IMPLEMENTATION NOT AUTHORIZED.
**Dokumen terkait**:
  `RATEL_SOC_TUI_UX_BLUEPRINT.md`
  `RATEL_UI_ARCHITECTURE_BLUEPRINT.md`
  `RATEL_PREVIEW_MODE_SAFETY_SPEC.md`

---

## 1. PRINSIP

1. Application Shell First, Modular Integration Later.
2. Pertahankan Python Rich dan struktur UI yang ada.
3. Tidak ada penggantian framework atau arsitektur backend.
4. Semua data demo berlabel MOCK / DEMO.
5. Tidak ada pemindaian, subprocess, MCP, Go Engine, Hermes AI, jaringan, database, atau reporting dalam demo.
6. Modul yang belum tersedia menampilkan `NOT IMPLEMENTED` atau `DESIGN ONLY`.
7. Module 1 dan pekerjaan keamanan lain tidak diubah.

---

## 2. FAKTA SOURCE YANG MENJADI BATASAN

  `src/ratel/ui/` hanya berisi `dashboard.py` dan `__init__.py` kosong.
  `dashboard.py` menggabungkan state, render, input, service creation, engine, AI, dan reporting.
  Widget Rich yang dipakai hanya `Console`, `Layout`, `Live`, `Panel`, `Text`.
  Navigasi memakai `termios`, `tty`, `select.select`.
  `run()` memanggil `_run_scan()` bila stdin bukan TTY.
  `dashboard.py:176` memanggil `AdapterGoHunter` langsung.
  Launcher `ratel` melakukan bootstrap sebelum argumen diproses; launcher DILARANG untuk preview.
  Jalur preview adalah Python langsung di `.venv` yang sudah tersedia, tanpa fallback instalasi.
  `preview_main.py` adalah entry point demo independen dan belum tersedia.
  `export_docx()` menulis file; `HermesAdapter` melakukan HTTP; adapter menjalankan subprocess.

---

## 3. TAHAPAN IMPLEMENTASI

### Tahap 0 — Otorisasi dan pembekuan desain
  File: tidak ada.
  Tujuan: mendapatkan persetujuan eksplisit untuk implementasi UI Shell.
  Acceptance: otorisasi tertulis tersedia.
  Risiko: tanpa otorisasi, tahap berikutnya tidak boleh dimulai.
  Status: NOT STARTED.

### Tahap 1 — Entry point demo independen dan isolasi import
  File yang akan dibuat: `src/ratel/ui/preview_main.py`, `src/ratel/ui/shell.py`, `src/ratel/ui/state.py`, `src/ratel/ui/controller.py`, `src/ratel/ui/input.py` versi minimal.
  File yang TIDAK tersedia pada tahap ini: `mock_data.py`, `services.py`, `MockServices`, `components.py`, `theme.py`, `pages/*.py`.
  File yang TIDAK diubah: `src/ratel/cli/main.py`, launcher `ratel`, `dashboard.py`.
  Fungsi: `main` di `preview_main`, `ShellApp`, `AppState`, controller minimal.
  Tujuan: `.venv/bin/python -m ratel.ui.preview_main` berjalan tanpa import modul production service, dengan paket `ratel` sudah terpasang di `.venv`.
  Catatan uji: PREV-02 hanya inspeksi statis; launcher TIDAK dijalankan. PREV-03 memakai proses Python baru sesuai bagian 7.2. PREV-04 dan PREV-03A TIDAK dijalankan pada tahap ini karena `services.py` dan `MockServices` belum tersedia.
  Acceptance yang dapat dijalankan: PREV-01, PREV-02, PREV-02A, PREV-02B1, PREV-02B2, PREV-02B3, PREV-03, PREV-15, PREV-22.
  PREV-02A pertama kali dapat dijalankan: AKHIR TAHAP 1.
  Status: NOT STARTED.

### Tahap 2 — Interface service, MockServices, dan data in-memory
  File baru: `src/ratel/ui/services.py`, `src/ratel/ui/mock_data.py`.
  Tujuan: menyediakan definisi interface, implementasi `MockServices`, dan data demo in-memory.
  Acceptance yang dapat dijalankan: PREV-03A dan PREV-04.
  PREV-04 pertama kali dapat dijalankan: AKHIR TAHAP 2. PREV-03A pertama kali dapat dijalankan: AKHIR TAHAP 2.
  Status: NOT STARTED.

### Tahap 3 — Design system dan komponen bersama
  File baru: `src/ratel/ui/theme.py`, `src/ratel/ui/components.py`.
  Tujuan: token semantik, badge, tabel, card, form, empty/loading/error state.
  Acceptance: DS-01 sampai DS-09; PREV-17.
  Status: NOT STARTED.

### Tahap 4 — Halaman
  File baru: `src/ratel/ui/pages/*.py`.
  Urutan:
    1. Dashboard;
    2. Findings;
    3. Activity Logs;
    4. Reconnaissance;
    5. Service Exposure;
    6. Posture Fingerprint;
    7. Loot Hunter;
    8. Web Threat Hunter;
    9. SSH Threat Hunter;
    10. Reports;
    11. Settings.
  Acceptance: PREV-11, PREV-12, PREV-13, PREV-18, PREV-19, PREV-23, PREV-24, PREV-25; DS-04 sampai DS-09.
  Status: NOT STARTED.

### Tahap 5 — Input lintas platform dan resize
  File yang disempurnakan: `src/ratel/ui/input.py`.
  Tujuan: melengkapi perilaku lintas platform dan menangani resize.
  Acceptance: PREV-13; uji Windows terpisah.
  Status: NOT STARTED.

### Tahap 6 — Validasi isolasi akhir
  File: tidak ada; hanya pengujian.
  Tujuan: mengumpulkan bukti persisten dan bukti aktivitas runtime secara terpisah sesuai bagian 7.1 dan 7.2 Preview Spec.
  Acceptance: seluruh PREV-01 sampai PREV-25, termasuk PREV-02A, PREV-02B1, PREV-02B2, PREV-02B3, dan PREV-03A.
  Status: NOT STARTED.

### Pekerjaan keamanan terpisah — bukan bagian roadmap UI
  Perilaku `stdin` non-TTY pada CLI normal memanggil `_run_scan()`.
  Perubahan perilaku ini memerlukan otorisasi keamanan terpisah.
  Tidak boleh diselesaikan diam-diam sebagai perbaikan UI.
  Status: NOT STARTED — BLOCKED BY AUTHORIZATION.

---

## 4. CRITERIA PENERIMAAN AKHIR

UI-01 — Preview berjalan tanpa binary `nc-engine`.
UI-02 — Demo tidak menjalankan subprocess apa pun.
UI-03 — Demo tidak membuka koneksi jaringan.
UI-04 — Demo tidak menulis file atau database.
UI-05 — Sebelas halaman dapat dibuka melalui keyboard.
UI-06 — Prioritas visual Findings diuji dan terbukti.
UI-07 — Kemampuan menyembunyikan sidebar diuji dan terbukti.
UI-08 — Terminal resize tidak merusak layout.
UI-09 — Label status modul yang belum tersedia diperiksa.
UI-10 — Tidak ada klaim Security Guard atau authorization gate aktif.
UI-11 — Tidak ada dependency baru.
UI-12 — Tidak ada perubahan Module 1.
UI-13 — Seluruh PREV test dijalankan dan hasilnya dicatat.
UI-14 — Preview tidak mengimpor modul production service.
UI-15 — Preview tidak memakai launcher `ratel` dan tidak melakukan instalasi otomatis.
UI-16 — HOST METRIC dan MOCK DATA tidak tercampur.
UI-17 — Confidence dan verification tidak berisi nilai rekaan.
UI-18 — Seluruh 11 halaman dapat dijangkau dengan shortcut yang dipetakan.

Semua criteria: NOT VERIFIED.

### 4.1 Pemetaan acceptance criteria ke test

| Criteria | Test_id atau bukti | Status |
|---|---|---|
| UI-01 | PREV-22; inspeksi statis jalur Preview | NOT VERIFIED / NOT RUN |
| UI-02 | PREV-05 | NOT VERIFIED / NOT RUN |
| UI-03 | PREV-06 | NOT VERIFIED / NOT RUN |
| UI-04 | PREV-07, PREV-08, PREV-10 | NOT VERIFIED / NOT RUN |
| UI-05 | PREV-11, PREV-12, PREV-19 | NOT VERIFIED / NOT RUN |
| UI-06 | PREV-23, DS-04 | NOT VERIFIED / NOT RUN |
| UI-07 | PREV-24 | NOT VERIFIED / NOT RUN |
| UI-08 | PREV-13 | NOT VERIFIED / NOT RUN |
| UI-09 | PREV-25 | NOT VERIFIED / NOT RUN |
| UI-10 | PREV-21 | NOT VERIFIED / NOT RUN |
| UI-11 | PREV-20 | NOT VERIFIED / NOT RUN |
| UI-12 | PREV-20 | NOT VERIFIED / NOT RUN |
| UI-13 | PREV-01 sampai PREV-25 beserta turunannya | NOT VERIFIED / NOT RUN |
| UI-14 | PREV-03, PREV-03A, ARC-10 | NOT VERIFIED / NOT RUN |
| UI-15 | PREV-02, PREV-02A, PREV-02B1, PREV-02B2, PREV-02B3 | NOT VERIFIED / NOT RUN |
| UI-16 | PREV-17, DS-07, ARC-08 | NOT VERIFIED / NOT RUN |
| UI-17 | PREV-18, DS-09, ARC-09 | NOT VERIFIED / NOT RUN |
| UI-18 | PREV-19, DS-08 | NOT VERIFIED / NOT RUN |

Setiap criteria memiliki pemetaan. Tidak ada criteria yang diverifikasi tanpa test yang dijalankan.

---

## 5. TEST MATRIX RINGKAS

| Prefix | Jumlah | Fokus | Status |
|---|---|---|---|
| PREV-01..PREV-25 | 30 | Isolasi import, launcher, prasyarat, direktori kanonis, subprocess, jaringan, file, database, proses, filesystem, runtime I/O, halaman, navigasi, findings, sidebar, modul belum tersedia | NOT RUN |
| DS-01..DS-09 | 9 | Design system | NOT VERIFIED |
| UI-01..UI-18 | 18 | Acceptance akhir | NOT VERIFIED |
| ARC-01..ARC-10 | 10 | Arsitektur | NOT VERIFIED |

Detail PREV ada di `RATEL_PREVIEW_MODE_SAFETY_SPEC.md`, termasuk bagian 7.1. Detail DS ada di `RATEL_SOC_TUI_UX_BLUEPRINT.md`. Detail ARC ada di `RATEL_UI_ARCHITECTURE_BLUEPRINT.md`.

---

## 6. RISIKO TERBUKA

1. Launcher `ratel` terbukti melakukan bootstrap; launcher DILARANG untuk preview, dan tidak diubah.
2. `stdin` non-TTY masih berisiko memicu `_run_scan()` pada CLI normal.
3. `termios` tidak lintas platform.
4. Belum ada bukti isolasi preview.
5. Belum ada pengujian resize dan tabel besar.
6. Module 1 masih HOLD dan tidak diubah oleh roadmap ini.
7. OPEN DECISION-UX-02 belum ditutup.

---

## 7. KONFIRMASI

Dokumen ini adalah rencana. Tidak ada implementasi yang dilakukan. Tidak ada test yang dijalankan. Semua test berstatus NOT RUN. Tidak ada otorisasi implementasi yang diberikan atau diminta. `cli.main` dan launcher `ratel` tidak diubah dalam rancangan ini.
