# RATEL_PREVIEW_MODE_SAFETY_SPEC

**Status**: DESIGN PROPOSAL — NOT IMPLEMENTED. IMPLEMENTATION NOT AUTHORIZED.
**Entry point usulan**: `ratel.ui.preview_main`, independen dari `ratel.cli.main`.

---

## 1. ENTRY POINT DAN LAUNCHER YANG DAPAT DIPAKAI

| Entry point | Perilaku aktual | Aman untuk demo? |
|---|---|---|
| `ratel` (launcher shell) | Memeriksa `bin/nc-engine`; bila absent dan Go ada, menjalankan `mkdir -p bin`, `go mod tidy`, `go build`. Memeriksa `.venv/bin/python`; bila absent, `python3 -m venv`, `pip install --upgrade pip`, `pip install -e .`. Baru lalu `exec python -m ratel.cli.main "$@"`. | TIDAK. Bootstrap terjadi sebelum argumen diproses. |
| `.venv/bin/ratel` (console script) | Import `ratel.cli.main:main`, lalu `sys.exit(main())`. Tidak ada bootstrap. | Bersyarat; import chain masih menarik modul produksi. |
| `python -m ratel.cli.main` | Import `cli.main`, lalu `main()`. Tidak ada bootstrap. | Bersyarat; import chain masih menarik modul produksi. |

Temuan penting: `./ratel --shell-demo` TIDAK aman pada kondisi aktual karena launcher dapat melakukan build, venv creation, dan pip install sebelum flag dibaca.

Keputusan desain final:
  Launcher `./ratel` DILARANG dipakai untuk Preview Mode dalam rancangan saat ini.
  Alasan: bootstrap terjadi sebelum argumen diproses, sehingga `./ratel --shell-demo` dapat melakukan build, venv creation, dan pip install.
  Jalur demo yang diizinkan adalah Python langsung di dalam virtual environment yang SUDAH tersedia.

Prasyarat jalur Python langsung:
  1. Virtual environment `.venv` sudah dibuat sebelumnya.
  2. Dependency UI sudah terinstal di virtual environment tersebut.
  3. Paket `ratel` HARUS sudah terpasang di `.venv`. Bukti yang dipakai adalah keberadaan console script `.venv/bin/ratel` yang mengarah ke `ratel.cli.main:main`. Jalur `src` TIDAK disediakan secara otomatis lewat `PYTHONPATH`.
  4. Bila paket `ratel` belum terpasang, perintah gagal dengan pesan yang jelas dan kode keluar bukan nol. Tidak boleh ada fallback ke `PYTHONPATH=src`, `pip install -e .`, atau instalasi lain.
  5. Tidak ada fallback instalasi otomatis.
  6. Bila prasyarat tidak terpenuhi, perintah gagal dengan pesan dan kode keluar bukan nol; tidak ada `pip`, `venv`, `go mod tidy`, atau `go build`.

Jalur usulan:
  `.venv/bin/python -m ratel.ui.preview_main`

`preview_main.py` belum tersedia dan merupakan usulan. Launcher shell tidak diubah dalam dokumen ini dan tetap digunakan untuk CLI normal.

---

## 2. IMPORT CHAIN DAN STARTUP SIDE EFFECTS

`ratel.cli.main` mengimpor:
  `ratel.cli.bootstrap` — konstanta path; tanpa I/O saat import.
  `ratel.integrations.nightcrawler` — `subprocess`, `asyncio`; tanpa subprocess saat import.
  `ratel.storage.reports` — `zipfile`; tanpa penulisan saat import.
  `ratel.ui.dashboard` — Rich, `psutil`, `HermesAdapter`, `AdapterGoHunter`, `JembatanMCP`, `DaftarAksi`, `PenjagaRATEL`, `ManajerPersetujuan`, `export_docx`.

`ratel.core.event` membuat `_GLOBAL_BUS` saat import; tanpa I/O.

Konstruksi `RatelHunterTUI` melakukan:
  pembuatan `DaftarAksi`, `PenjagaRATEL`, `ManajerPersetujuan`, `JembatanMCP`, `AdapterGoHunter`, `HermesAdapter`;
  pendaftaran tool melalui `daftarkan_tools_hunter`.

`HermesAdapter.__init__()` membaca environment dan file state AI bila ada.
`AdapterGoHunter.__init__()` memeriksa keberadaan binary.

Kesimpulan: import tidak melakukan jaringan, subprocess, atau penulisan file. Namun import `cli.main` tetap menarik modul produksi.

Pembedaan eksplisit:
  "Tidak membuat objek backend" berarti `AdapterGoHunter()`, `JembatanMCP()`, `HermesAdapter()`, dan sejenisnya tidak dipanggil.
  "Tidak mengimport modul backend" berarti modul tersebut tidak masuk ke `sys.modules` sama sekali.
  Isolasi preview mensyaratkan KEDUANYA.

Opsi lazy import di dalam `cli.main` ditolak. Modul `cli.main` tetap memiliki import awal `ratel.ui.dashboard`, yang menarik stack produksi. Satu-satunya rancangan yang memenuhi syarat adalah entry point demo independen `ratel.ui.preview_main` yang tidak mengimpor `ratel.cli.main`.

`preview_main.py` direncanakan hanya mengimpor:
  `rich.console`, `rich.layout`, `rich.live`, komponen Shell, `state`, `mock_data`;
  modul `psutil` diizinkan hanya untuk HOST METRIC — RAM, bukan untuk data simulasi.

`preview_main.py` tidak mengimpor:
  `ratel.cli.main`, `ratel.cli.bootstrap`, `ratel.integrations.nightcrawler`,
  `ratel.mcp_bridge.*`, `ratel.security.*`, `ratel.intelligence.*`,
  `ratel.storage.*`, `ratel.ui.dashboard`.

---

## 3. KEPUTUSAN DESAIN ISOLASI

1. Entry point demo adalah `ratel.ui.preview_main`, independen dari `ratel.cli.main`.
2. `preview_main.py` hanya mengimpor Shell, state, mock data, komponen, dan dependency UI yang diperlukan.
3. `preview_main.py` tidak mengimpor modul production service dan tidak membuat objek backend.
4. Flag `--shell-demo` tidak lagi diusulkan pada `ratel.cli.main`; flag tersebut tidak diperlukan karena entry point demo terpisah.
5. Cabang demo tidak boleh mencapai `--setup`, `--headless`, TUI normal, atau `_run_scan()`.
6. Semua data halaman berasal dari `mock_data.py` dan disimpan di memori.
7. HOST METRIC terpisah dari MOCK DATA. Label wajib `HOST METRIC — RAM`. Metrik host tidak boleh diberi label MOCK dan tidak boleh dipakai sebagai finding.
8. Confidence dan verification tidak tersedia pada kontrak aktual; keduanya ditampilkan sebagai `NOT PROVIDED`.
9. Tidak ada penulisan file, database, cache, subprocess, jaringan, MCP, Go Engine, Hermes AI, atau reporting.
10. `stdin` non-TTY dalam mode demo tidak boleh mencapai `_run_scan()`.

---

## 4. MOCKSERVICES

Antarmuka yang diizinkan:
  `FindingSource` → daftar finding MOCK;
  `ActivitySource` → daftar aktivitas MOCK;
  `TargetSource` → target demo tetap;
  `ReportSource` → metadata laporan DEMO;
  `Analyzer` → teks analisis statis.

Semua method mengembalikan data in-memory. Tidak ada method yang melakukan I/O.

Setiap `MockServices` yang dilarang dipanggil oleh halaman harus dapat diganti dengan objek yang menaikkan error dalam test.

---

## 5. LARANGAN MODE DEMO

Dilarang:
  `asyncio.create_subprocess_exec`, `asyncio.create_subprocess_shell`, `subprocess.run`, `subprocess.Popen`, `subprocess.call`, `subprocess.check_output`, `os.system`, `os.spawn*`, `execv*`;
  `httpx`, `urllib`, `socket`, `asyncio.open_connection`, koneksi jaringan apa pun;
  `zipfile.ZipFile`, `Path.mkdir`, `Path.write_text`, `Path.write_bytes`, `open()` mode tulis, `os.makedirs`, `shutil.copy`;
  `sqlite3.connect` atau akses database apa pun;
  `JembatanMCP.panggil_tool()`;
  `AdapterGoHunter.jalankan_scan()` dan `karantina_webshell_ssh()`;
  `HermesAdapter.analisis_temuan()`;
  `export_docx()`;
  `run_setup()`;
  `_run_scan()`;
  pembuatan file `__pycache__` bila pengujian menuntut filesystem identik.

Catatan: bytecode cache Python dapat dicegah dengan `PYTHONDONTWRITEBYTECODE=1` pada perintah demo. Ini belum diterapkan dan perlu dibuktikan.

HOST METRIC diizinkan. Pembacaan RAM melalui `psutil` wajib diberi label `HOST METRIC — RAM`, bukan `MOCK`, dan tidak boleh dipakai sebagai finding.

---

## 6. RISIKO NON-TTY — TIDAK DITUNDA

`dashboard.py:210-212`:

```
if not sys.stdin.isatty():
    await self._run_scan()
    return
```

Ini berarti menjalankan TUI tanpa TTY memicu pemindaian sungguhan. Risiko ini bersifat keamanan, bukan kosmetik.

Keputusan:
  - Entry point demo independen tidak pernah memanggil `RatelHunterTUI.run()`.
  - Test PREV-15 wajib membuktikan hal ini.
  - Perubahan perilaku CLI normal tidak dilakukan sepihak. Bila diperlukan, menjadi pekerjaan keamanan terpisah dengan otorisasi eksplisit.

---

## 7. RENCANA PENGUJIAN ISOLASI

Semua test di bawah berstatus NOT RUN.

| ID | Tujuan | Setup | Tindakan | Assertion | Expected failure | Status |
|---|---|---|---|---|---|---|
| PREV-01 | Inventaris entry point | Repository aktual | Periksa `ratel`, `.venv/bin/ratel`, `cli/main.py`, `preview_main.py` | Keempat jalur teridentifikasi | Jalur baru tanpa inventaris ditolak | NOT RUN |
| PREV-02 | Larangan launcher — inspeksi statis | Salinan teks launcher, TANPA menjalankannya | Baca isi `ratel`, periksa urutan bootstrap terhadap `$@`, dan periksa jalur perintah Preview di dokumen ini | Launcher DILARANG; bootstrap terbukti terjadi sebelum argumen diproses; jalur Preview tidak menyebut launcher | Eksperimen yang menjalankan launcher membuat test gagal; tidak boleh ada `pip install`, `venv creation`, `go mod tidy`, atau `go build` | NOT RUN |
| PREV-02A | Prasyarat Python langsung | `.venv`, dependency, dan paket `ratel` sudah terpasang | Jalankan `.venv/bin/python -m ratel.ui.preview_main` dalam proses baru | Demo berjalan; paket `ratel` ditemukan tanpa `PYTHONPATH`; tidak ada `pip`, `venv`, `go mod tidy`, `go build` | Fallback instalasi atau `PYTHONPATH` membuat test gagal | NOT RUN |
| PREV-02B1 | Kegagalan interpreter | interpreter `.venv/bin/python` sengaja tidak tersedia di lingkungan uji | Jalankan jalur perintah Preview | Harness mencatat kegagalan pada lapisan interpreter; `preview_main.py` TIDAK diharapkan menghasilkan pesan khusus karena tidak dapat dijalankan; tidak ada fallback | Pembuatan venv, pip, atau bootstrap membuat test gagal | NOT RUN |
| PREV-02B2 | Kegagalan paket `ratel` | interpreter tersedia, paket `ratel` tidak terpasang | Jalankan jalur perintah Preview | Harness mencatat kegagalan impor paket; `preview_main.py` TIDAK diharapkan menghasilkan pesan khusus karena modul tidak termuat; tidak ada `PYTHONPATH` maupun `pip install -e .` | Fallback jalur `src` atau instalasi membuat test gagal | NOT RUN |
| PREV-02B3 | Kegagalan dependency | interpreter dan paket `ratel` tersedia, satu dependency UI tidak terpasang | Jalankan jalur perintah Preview | Harness mencatat kegagalan pada impor dependency; tidak ada instalasi otomatis | `pip install` atau fallback membuat test gagal | NOT RUN |
| PREV-03 | Import chain bersih | Proses Python BARU sesuai mekanisme bagian 7.2 | Jalankan jalur startup Preview yang sebenarnya; kumpulkan diagnostik `sys.modules` | Tidak ada modul production service, termasuk import transitif, pada diagnostik | Satu modul produksi hadir membuat test gagal | NOT RUN |
| PREV-03A | Pembedaan import dan objek | Proses Python BARU sesuai mekanisme bagian 7.2 | Jalankan jalur startup Preview; kumpulkan diagnostik `sys.modules` dan register objek service Shell | Nol modul produksi dan nol objek backend; hanya `MockServices` tercatat | Hanya lolos salah satu membuat test gagal | NOT RUN |
| PREV-04 | MockServices | Injeksi service | Bangun `ShellApp` | Hanya `MockServices` hadir | Objek produksi membuat test gagal | NOT RUN |
| PREV-05 | Semua subprocess | Spy seluruh API subprocess | Jalankan demo | Nol pemanggilan | Satu pemanggilan membuat test gagal | NOT RUN |
| PREV-06 | Jaringan | Spy httpx, socket, asyncio.open_connection | Jalankan demo | Nol koneksi | Satu koneksi membuat test gagal | NOT RUN |
| PREV-07 | Penulisan file | Spy zipfile, Path, open, os.makedirs, shutil; cakupan sesuai bagian 7.1 | Jalankan demo dalam proses baru | Nol penulisan file, cache, database, dan artefak lain pada cakupan yang diperiksa | Satu tulisan membuat test gagal | NOT RUN |
| PREV-08 | Database | Spy sqlite3.connect dan modul DB lain | Jalankan demo | Nol koneksi | Satu koneksi membuat test gagal | NOT RUN |
| PREV-09 | Proses nc-engine | Snapshot proses sebelum dan sesudah | Jalankan demo | Tidak ada proses `nc-engine` | Proses muncul membuat test gagal | NOT RUN |
| PREV-10 | Filesystem diff | Snapshot hash sesuai bagian 7.1, sebelum dan sesudah | Jalankan demo, keluar, lalu bandingkan snapshot | Tidak ada file baru, file berubah, cache `__pycache__`, database, atau artefak lain pada cakupan yang diperiksa | Satu perbedaan membuat test gagal | NOT RUN |
| PREV-11 | Semua halaman | MockServices aktif | Kunjungi 11 halaman | Semua menampilkan MODE dan BACKEND | Halaman tanpa label gagal | NOT RUN |
| PREV-12 | Navigasi keyboard | MockServices aktif | Kirim angka, Tab, Esc, q | State halaman berubah sesuai kontrak | Navigasi ke `_run_scan` gagal | NOT RUN |
| PREV-13 | Resize terminal | Ukuran terminal diubah | Render ulang | Layout tidak pecah | Layout tetap membuat test gagal | NOT RUN |
| PREV-14 | Mock dilarang dipanggil | MockServices penggalah error | Klik semua aksi | Tidak ada error dari service dilarang | Error membuat test gagal | NOT RUN |
| PREV-15 | Non-TTY | `stdin` bukan TTY | Jalankan `preview_main.py` | `_run_scan()` tidak dipanggil; modul `dashboard` tidak diimpor | Pemanggilan atau import membuat test gagal | NOT RUN |
| PREV-16 | Hermes dan reporting | Spy httpx dan zipfile | Tekan aksi AI dan ekspor demo | Keduanya tidak dipanggil | Pemanggilan membuat test gagal | NOT RUN |
| PREV-17 | HOST METRIC vs MOCK DATA | Buka header demo | Periksa label RAM | RAM berlabel `HOST METRIC — RAM`, bukan `MOCK`; tidak dipakai sebagai finding | Label tercampur atau pemakaian sebagai finding membuat test gagal | NOT RUN |
| PREV-18 | Finding contract | Buka halaman Findings dan detail | Periksa kolom confidence dan verification | Keduanya `NOT PROVIDED`; tidak ada nilai HIGH, LOW, VERIFIED, atau UNVERIFIED sebagai data | Nilai rekaan membuat test gagal | NOT RUN |
| PREV-19 | Jangkauan shortcut | Shell demo aktif | Kirim `1`-`9`, `0`, `-`, Tab, Shift+Tab | Seluruh 11 halaman dapat dibuka | Halaman yang tidak terjangkau membuat test gagal | NOT RUN |
| PREV-20 | Batas perubahan | Snapshot daftar file dan status Git sebelum implementasi | Inspeksi statis setelah implementasi | Diizinkan: source Shell di `src/ratel/ui/` kecuali `dashboard.py`; test file di `tests/ui_preview/`; harness dan fixture di `tests/ui_preview/harness/` dan `tests/ui_preview/fixtures/`; artefak bukti di `tests/ui_preview/evidence/`. Dilarang: source produksi, dependency, konfigurasi, database, Module 1, `cli.main`, launcher `ratel`, `dashboard.py` | Perubahan di luar batas membuat test gagal | NOT RUN |
| PREV-21 | Klaim keamanan | Shell demo aktif | Periksa seluruh halaman | Tidak ada klaim Guard aktif; label `SECURITY: NOT IMPLEMENTED` tampil di demo | Klaim gate aktif membuat test gagal | NOT RUN |
| PREV-22 | Preview tanpa nc-engine | Lingkungan uji dengan binary `nc-engine` tidak tersedia; tanpa build | Inspeksi statis jalur Preview, lalu jalankan jalur startup Preview | Tidak ada pemeriksaan atau pemanggilan binary; Preview tetap berjalan dan menampilkan label MOCK | Ketergantungan pada binary membuat test gagal | NOT RUN |
| PREV-23 | Prioritas visual Findings | Shell demo aktif, terminal lebar dan sempit | Render halaman Findings dan bandingkan dengan halaman lain | Area Findings menjadi konten utama; tabel Findings tetap terlihat pada terminal sempit | Findings tertutup panel lain membuat test gagal | NOT RUN |
| PREV-24 | Sidebar tersembunyi | Shell demo aktif, terminal sempit | Kecilkan lebar terminal di bawah ambang yang ditetapkan | Sidebar tidak dirender; navigasi tetap dapat dijangkau | Sidebar tetap tampil membuat test gagal | NOT RUN |
| PREV-25 | Label modul belum tersedia | Shell demo aktif | Periksa seluruh halaman dan panel modul | Modul yang belum tersedia berlabel `NOT IMPLEMENTED` atau `DESIGN ONLY`; tidak ada aksi aktif palsu | Label hilang atau aksi aktif membuat test gagal | NOT RUN |

### 7.1 Bukti persisten dan bukti aktivitas runtime — dua kategori terpisah

Kategori 1 — BUKTI TIDAK ADA PERUBAHAN PERSISTEN.
  Diperoleh dari snapshot sebelum dan sesudah demo.
  Cakupan wajib:
    1. Direktori kerja `/home/hnybadger/RATEL_workdir`, termasuk file tersembunyi dan subdirektori.
    2. Direktori state RATEL yang diketahui, `~/.ratel_v2`.
    3. Direktori sementara pengujian, termasuk `$TMPDIR`.
    4. Path konfigurasi, database, laporan, dan artefak lain yang disebut dalam dokumen ini.
  Yang tidak boleh muncul: file baru, file berubah, `__pycache__`, `.pyc`, database, laporan, DOCX, atau artefak lain.
  Keterbatasan: snapshot hanya melihat keadaan awal dan akhir. File yang dibuat lalu dihapus, proses yang muncul lalu hilang, dan soket yang dibuka lalu ditutup TIDAK terdeteksi.
  Klaim yang diizinkan: "tidak ada perubahan persisten pada cakupan yang diperiksa".
  Klaim yang DILARANG: "tidak ada aktivitas I/O sama sekali".

Kategori 2 — BUKTI TIDAK ADA AKTIVITAS I/O SELAMA RUNTIME.
  Diperoleh dari pemantauan aktif saat proses Preview berjalan.
  Metode yang dijamin tersedia oleh interpreter: `sys.addaudithook` pada Python 3.8 ke atas. Hook ini dapat mencatat peristiwa `open`, `socket.*`, `subprocess.Popen`, dan `os.*` yang lewat melalui interpreter.
  Metode bergantung lingkungan dan WAJIB diverifikasi saat eksekusi: `inotifywait`, `strace`, `ss`, dan `lsof`. Bila tidak tersedia, hasilnya ditandai NOT VERIFIED.
  Keterbatasan `sys.addaudithook`: tidak menangkap I/O kode native yang mengabaikan audit hook, tidak membuktikan aktivitas proses lain di sistem, dan hanya melihat peristiwa dalam proses yang dipantau.
  Keterbatasan spy API Python: hanya melihat panggilan yang melewati fungsi yang dipatch; tidak mendeteksi I/O native, subprocess, atau jalur I/O lain. Spy TIDAK boleh menjadi satu-satunya bukti.

Kesimpulan pembuktian:
  - Kategori 1 saja tidak cukup untuk menyatakan isolasi runtime.
  - Kategori 2 tanpa kategori 1 tidak cukup untuk menyatakan tidak ada perubahan persisten.
  - Bila salah satu kategori tidak tersedia atau tidak dijalankan, status dinyatakan NOT VERIFIED.
  - Tidak ada klaim isolasi absolut dalam dokumen ini.

### 7.2 Mekanisme proses baru dan pengambilan diagnostik

Pengujian PREV-03 dan PREV-03A harus memakai jalur startup Preview yang sebenarnya, bukan modul uji yang mengimpor komponen secara manual.

Mekanisme yang direncanakan:
  1. Harness menjalankan perintah `.venv/bin/python -m ratel.ui.preview_main` sebagai proses OS baru dengan lingkungan bersih, tanpa import bawaan tambahan.
  2. `preview_main.py` menyediakan diagnostik khusus pengujian yang diaktifkan oleh variabel lingkungan yang ditetapkan harness. Diagnostik ini bukan spy modul backend; ia berada di dalam Shell dan hanya mencatat data yang memang dimiliki Shell.
  3. Diagnostik diambil setelah `ShellApp` dibangun dan sebelum loop antarmuka dimulai.
  4. Isi diagnostik: daftar terurut dari `sys.modules` dan daftar objek service yang terdaftar pada `ShellApp`.
  5. Harness menangkap keluaran diagnostik dari stdout proses tersebut, menyimpannya sebagai artefak di `tests/ui_preview/evidence/`, lalu membandingkannya dengan daftar modul production service yang dilarang.
  6. Harness tidak mengimpor modul backend untuk memasang spy constructor, karena modul tersebut justru dilarang dimuat.
  7. `sys.modules` dan register service diperiksa dari hasil tangkapan proses baru, bukan dari proses penguji.

Diagnostik pada `preview_main.py` belum tersedia. Bagian register service baru dapat diuji setelah `src/ratel/ui/services.py` dan `MockServices` tersedia, yaitu akhir Tahap 2. Seluruh test terkait berstatus NOT RUN.

Isolasi TIDAK dinyatakan terbukti sebelum pengujian benar-benar dijalankan dan hasilnya dicatat.

---

## 8. BUKTI YANG WAJIB DISERAHKAN

1. Hasil inspeksi statis launcher dan verifikasi jalur perintah Preview, tanpa menjalankan launcher.
2. Output setiap test dengan status dan exit code.
3. Snapshot proses sebelum dan sesudah demo, sebagai bukti persisten.
4. Snapshot filesystem sesuai cakupan bagian 7.1, sebelum dan sesudah demo, sebagai bukti persisten.
5. Log pemantauan runtime: `sys.addaudithook` dan metode lingkungan yang tersedia, sebagai bukti aktivitas I/O.
6. Diagnostik `sys.modules` dan register service dari proses Preview baru sesuai bagian 7.2.
7. Log spy untuk subprocess, jaringan, file, dan database.
8. Tangkapan layar seluruh halaman demo.
9. Konfirmasi keterbatasan bukti; hasil yang tidak tersedia ditandai NOT VERIFIED.

---

## 9. RISIKO DAN HAL BELUM DIVERIFIKASI

1. Isolasi belum terbukti; seluruh test NOT RUN. Bukti persisten dan bukti runtime masih harus dikumpulkan terpisah.
2. Launcher shell terbukti melakukan bootstrap; launcher DILARANG untuk preview.
3. `PYTHONDONTWRITEBYTECODE` belum diterapkan.
4. Perilaku Windows belum diuji.
5. `preview_main.py` belum dibuat.
6. OPEN DECISION-UX-02 tentang confidence dan verification belum ditutup.

---

## 10. KONFIRMASI

Dokumen ini adalah usulan. Tidak menyatakan isolasi telah terbukti. Tidak ada implementasi yang dilakukan.
