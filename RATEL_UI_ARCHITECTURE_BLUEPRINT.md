# RATEL_UI_ARCHITECTURE_BLUEPRINT

**Status**: DESIGN PROPOSAL — NOT IMPLEMENTED. IMPLEMENTATION NOT AUTHORIZED.
**Basis**: inspeksi read-only terhadap source aktual.

---

## 1. STRUKTUR AKTUAL UI

```
src/ratel/ui/
    __init__.py     kosong
    dashboard.py    255 baris, satu kelas RatelHunterTUI
```

Tidak ada paket `pages/`, tidak ada `components.py`, tidak ada `state.py`, tidak ada `theme.py`, tidak ada `input.py`.

`pyproject.toml` mendeklarasikan `rich>=13.7.0`, `httpx>=0.27.0`, `psutil>=5.9.0`, `keyring>=25.0.0`. Versi terpasang: rich 15.0.0, httpx 0.28.1, psutil 7.2.2, keyring 25.7.0.

Widget Rich yang dipakai: `Console`, `Layout`, `Live`, `Panel`, `Text`. Tidak ada `Table`.

---

## 2. IMPORT CHAIN DARI ENTRY POINT

Entry point:
  `ratel` (launcher shell) → `python -m ratel.cli.main`
  `.venv/bin/ratel` (console script) → `ratel.cli.main:main`
  `python -m ratel.cli.main`

Import oleh `src/ratel/cli/main.py`:
  `ratel.cli.bootstrap` → konstanta `RATEL_HOME`, `STATE_FILE`, `PROVIDERS`; tidak ada I/O pada import.
  `ratel.integrations.nightcrawler` → `subprocess`, `asyncio`; tidak ada subprocess pada import.
  `ratel.storage.reports` → `zipfile`; tidak ada penulisan pada import.
  `ratel.ui.dashboard` → `psutil`, Rich, `HermesAdapter`, `AdapterGoHunter`, `JembatanMCP`, `DaftarAksi`, `PenjagaRATEL`, `ManajerPersetujuan`, `export_docx`.
  `ratel.core.event` → `_GLOBAL_BUS = EventBus()` pada import; tidak ada I/O.

Temuan: import `cli.main` menarik seluruh stack UI dan backend. Tidak ada jaringan, subprocess, atau penulisan file pada import. Namun konstruksi `RatelHunterTUI` membuat objek backend secara langsung.

Pembedaan yang wajib dipahami:

  "Tidak membuat objek backend" TIDAK cukup untuk isolasi preview. Modul backend dapat tetap TERIMPORT, sehingga kode tingkat modul, import transitif, dan simbol produksi tetap masuk ke dalam proses demo.

  "Tidak mengimport modul backend" adalah syarat yang lebih kuat: jalur demo tidak boleh memuat `ratel.integrations.nightcrawler`, `ratel.mcp_bridge.bridge`, `ratel.security.guard`, `ratel.security.approval_manager`, `ratel.intelligence.hermes_adapter`, `ratel.storage.reports`, atau `ratel.ui.dashboard` produksi.

Keputusan desain:
  Jalur demo memakai ENTRY POINT INDEPENDEN, bukan `ratel.cli.main`.
  Entry point demo direncanakan sebagai `src/ratel/ui/preview_main.py`.
  `preview_main.py` hanya mengimpor Rich, `src/ratel/ui/shell.py`, `src/ratel/ui/state.py`, `src/ratel/ui/mock_data.py`, dan komponen Shell.
  `ratel.cli.main` tidak diubah pada tahap ini; opsi lazy import di dalam `cli.main` ditolak karena tetap menyisakan import awal `ratel.ui.dashboard` pada modul tersebut.
  `preview_main.py` belum tersedia dan merupakan usulan.

Batas import transitif untuk SELURUH modul Shell:
  `src/ratel/ui/state.py` tidak mengimpor production service.
  `src/ratel/ui/controller.py` tidak mengimpor production service.
  `src/ratel/ui/services.py` tidak mengimpor production service.
  `src/ratel/ui/mock_data.py` tidak mengimpor production service.
  `src/ratel/ui/components.py` tidak mengimpor production service.
  `src/ratel/ui/theme.py` tidak mengimpor production service.
  `src/ratel/ui/input.py` tidak mengimpor production service.
  `src/ratel/ui/pages/*.py` tidak mengimpor production service.
  Definisi interface service juga berada di dalam paket Shell dan tidak mengimpor production service.
  `src/ratel/ui/shell.py` tidak mengimpor production service.
  `preview_main.py` tidak mengimpor production service.

Yang dimaksud production service pada batas ini:
  `ratel.integrations.nightcrawler`, `ratel.mcp_bridge.*`, `ratel.security.*`,
  `ratel.intelligence.*`, `ratel.storage.*`, `ratel.ui.dashboard`, dan `ratel.cli.main`.

Aturan ini berlaku untuk import langsung dan import transitif. Bila satu modul Shell mengimpor modul lain yang akhirnya memuat production service, rancangan dinyatakan gagal.

Pembatasan lebih lanjut: `ratel.cli.main`, launcher `ratel`, dan backend tidak diubah oleh rancangan ini.

### 2.1 STRUKTUR DIREKTORI KANONIS

Satu-satunya struktur yang dipakai oleh keempat dokumen:

```
src/ratel/ui/
    __init__.py       sudah ada
    dashboard.py      sudah ada; source produksi, bukan bagian Shell
    preview_main.py   baru; entry point Preview
    shell.py          baru; perakitan layout
    state.py          baru; AppState
    controller.py     baru; penerjemah input
    services.py       baru; definisi interface dan MockServices
    mock_data.py      baru; data in-memory
    theme.py          baru; token desain
    components.py     baru; widget bersama
    input.py          baru; abstraksi input lintas platform
    pages/*.py        baru; sebelas halaman
```

Path `presentation/components.py`, `presentation/theme.py`, dan `presentation/pages/*.py` DIBATALKAN. Tidak ada direktori `presentation/`.

Definisi interface service dan `MockServices` berada di `src/ratel/ui/services.py`. Data demo berada di `src/ratel/ui/mock_data.py`. Komponen bersama berada di `src/ratel/ui/components.py`.

---

## 3. STARTUP SIDE EFFECTS

| Titik | Efek |
|---|---|
| Import `core/event.py` | Membuat global EventBus |
| Import `cli/bootstrap.py` | Konstanta path, tidak menulis |
| `HermesAdapter.__init__()` | Membaca environment dan file `~/.ratel_v2/neural_core_state.json` bila ada |
| `AdapterGoHunter.__init__()` | Memeriksa keberadaan binary `bin/nc-engine` |
| `RatelHunterTUI.__init__()` | Membuat DaftarAksi, PenjagaRATEL, ManajerPersetujuan, JembatanMCP, AdapterGoHunter, HermesAdapter; mendaftarkan tool |
| `export_docx()` | `mkdir` dan menulis `.docx` |
| `HermesAdapter.analisis_temuan()` | HTTP melalui httpx |
| `AdapterGoHunter.jalankan_scan()` | `asyncio.create_subprocess_exec` |
| `JembatanMCP.panggil_tool()` | `asyncio.to_thread` bila handler bukan coroutine |

Tidak ada `asyncio.create_task` di UI. Tidak ada background task selain event loop TUI dan `to_thread` di MCP Bridge.

---

## 4. PRESENTATION LAYER

Aktual:
  `_build_layout()` merender seluruh tampilan setiap siklus.
  State, render, dan input berada dalam satu kelas.

Usulan:
  `src/ratel/ui/components.py` — Panel, badge, tabel, card, form, empty/loading/error state.
  `src/ratel/ui/theme.py` — token semantik dari `RATEL_SOC_TUI_UX_BLUEPRINT.md`.
  `src/ratel/ui/pages/*.py` — sebelas halaman.
  `src/ratel/ui/shell.py` — menyusun header, navigasi, content area, footer.

Presentation hanya membaca state. Presentation tidak boleh memanggil service.

---

## 5. NAVIGATION / CONTROLLER

Aktual:
  `cursor_idx` memilih modul, bukan halaman.
  `run()` membaca `sys.stdin` dengan `select.select`, `termios`, `tty`.
  Bila stdin bukan TTY, `_run_scan()` langsung dipanggil.

Risiko: jalur non-TTY dapat memicu pemindaian. Ini bukan masalah UI kosmetik; merupakan risiko keamanan terpisah.

Usulan:
  `src/ratel/ui/controller.py` menerima event keyboard dan mengubah `AppState.page_id`.
  `src/ratel/ui/input.py` menyediakan abstraksi lintas platform.
  Mode demo tidak pernah memanggil `_run_scan()`, termasuk pada stdin non-TTY.
  Perbaikan perilaku CLI normal memerlukan otorisasi keamanan terpisah dan tidak dilakukan di sini.

---

## 6. APPLICATION STATE

Aktual — field `RatelHunterTUI`:
  `target`, `ssh_target`, `running`, `scanning`, `status_text`;
  `modules` dengan `id`, `name`, `risk`, `enabled`, `status`;
  `cursor_idx`, `findings`, `ai_output`, `logs`;
  objek backend: `daftar_aksi`, `guard`, `approval`, `mcp`, `engine`, `hermes`.

Usulan:
  `AppState` — data tampilan saja.
  `ShellServices` — abstraksi service; dalam demo diisi `MockServices`.
  `SessionContext` — target demo, mode, page_id, indeks tabel.
  Tidak ada objek backend nyata di dalam state demo.

---

## 7. APPLICATION SERVICES

Aktual:
  `AdapterGoHunter` — menjalankan Go Engine.
  `JembatanMCP` — pre-check guard dan approval.
  `PenjagaRATEL` — aturan P0-P3.
  `ManajerPersetujuan` — approval operator.
  `HermesAdapter` — AI melalui HTTP.
  `export_docx` — laporan DOCX.
  `DaftarAksi` dan `daftarkan_tools_hunter` — registry tool.

Usulan antarmuka service:
  `FindingSource` — menyediakan daftar finding.
  `ActivitySource` — menyediakan log aktivitas.
  `TargetSource` — menyediakan target demo.
  `ReportSource` — menyediakan metadata laporan.
  `Analyzer` — menyediakan teks analisis statis.

Dalam demo, kelima antarmuka diimplementasikan oleh `MockServices`. Tidak ada import langsung ke adapter produksi dari halaman. Definisi antarmuka dan `MockServices` berada di `src/ratel/ui/services.py`, yang tidak mengimpor `ratel.integrations`, `ratel.mcp_bridge`, `ratel.security`, `ratel.intelligence`, atau `ratel.storage`.

HOST METRIC adalah kategori terpisah dari MOCK DATA. Keputusan desain: pembacaan RAM melalui `psutil` DIIZINKAN dalam demo dan wajib berlabel `HOST METRIC — RAM`. Nilai tersebut bukan data simulasi dan tidak boleh dipakai sebagai finding. OPEN DECISION-UX-02 mengatur field confidence dan verification.

---

## 8. INTEGRASI DENGAN SECURITY / EXECUTION LAYER

Hubungan aktual:
  TUI → MCP Bridge → Guard/Approval → handler → AdapterGoHunter → Go Engine → plugin.
  TUI → AdapterGoHunter langsung di `dashboard.py:176`.
  Adapter → `EventBus` saat membaca NDJSON.
  TUI → HermesAdapter → endpoint AI.
  TUI → export_docx → DOCX.

Module 1 belum memiliki authorization gate produksi. Application Shell tidak boleh menampilkan status seolah gate berfungsi. Dalam demo, seluruh jalur ini tidak dipanggil.

---

## 9. DATA CONTRACTS

Kontrak aktual yang tersedia:
  Go `api.Finding`: `plugin`, `level`, `title`, `description`, `evidence`, `resource`, `target`, `mitigation`, `tags`.
  Python `KlasifikasiRisiko`: `P0_HANYA_BACA`, `P1_TERBATAS`, `P2_MODIFIKASI`, `P3_DESTRUKTIF`.
  Python `JenisEvent`: `FINDING_DITEMUKAN`, `EKSEKUSI_SELESAI`, `GUARD_BLOCKED`, `APPROVAL_REQUIRED`.
  CLI: `target`, `ssh`.

Kontrak usulan untuk Shell:
  `FindingRow` — turunan tampilan dari `api.Finding` tanpa field rekaan.
  `ActivityRow` — `time`, `source`, `jenis`, `level`, `message`.
  `PageState` — `page_id`, `selected_index`, `filter`, `scroll`.
  `MockRecord` — bukan kontrak keamanan; selalu berlabel `MOCK`.

Confidence dan verification TIDAK ADA pada `api.Finding`. Sumber keduanya adalah `NOT PROVIDED`. `FindingRow` tidak boleh mengisi keduanya dengan nilai HIGH, MEDIUM, LOW, VERIFIED, atau UNVERIFIED. OPEN DECISION-UX-02 mengatur apakah kontrak Go akan diubah pada pekerjaan terpisah.

---

## 10. PEMISAHAN RENDERING DAN BUSINESS LOGIC

Aktual: tercampur di `RatelHunterTUI`.

Usulan:
  rendering — hanya fungsi yang menerima state dan mengembalikan renderable Rich;
  controller — hanya menerjemahkan input menjadi perubahan state;
  services — hanya menyediakan data;
  business logic keamanan — tetap di luar Shell dan tidak disentuh.

---

## 11. ACCEPTANCE CRITERIA

ARC-01 — `ShellApp` dapat dibuat tanpa `AdapterGoHunter` atau `JembatanMCP`.
ARC-02 — Proses demo tidak mengimport modul production service sama sekali.
ARC-03 — `AppState` tidak menyimpan objek service nyata.
ARC-04 — Setiap halaman menerima data dari `MockServices`.
ARC-05 — Tidak ada `asyncio.create_task` yang memanggil service produksi.
ARC-06 — Pemisahan render dan service dapat dibuktikan dengan inspeksi import dan test.
ARC-07 — Entry point demo adalah `preview_main.py`, bukan `cli.main`.
ARC-08 — HOST METRIC dan MOCK DATA memiliki label berbeda.
ARC-09 — Confidence dan verification tidak diisi dengan nilai rekaan.
ARC-10 — Seluruh modul Shell bebas dari production service, termasuk import transitif.

Status: semua NOT VERIFIED. Implementasi NOT STARTED. Test NOT RUN.

---

## 12. RISIKO TERBUKA

1. Import chain `cli.main` masih menarik modul produksi; diputus dengan entry point demo independen.
2. Jalur non-TTY masih berisiko memicu `_run_scan()` pada CLI normal.
3. `termios` tidak lintas platform.
4. Tidak ada test untuk arsitektur baru.
5. Module 1 tidak berubah dalam dokumen ini.
6. OPEN DECISION-UX-02 belum ditutup.

---

## 13. KONFIRMASI

Dokumen ini adalah usulan. Tidak menyatakan komponen tersedia. Tidak ada implementasi yang dilakukan.
