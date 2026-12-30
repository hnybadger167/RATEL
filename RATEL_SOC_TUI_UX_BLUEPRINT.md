# RATEL_SOC_TUI_UX_BLUEPRINT

**Status**: DESIGN PROPOSAL — NOT IMPLEMENTED. IMPLEMENTATION NOT AUTHORIZED.
**Arah**: Professional SOC TUI. Python Rich. Balanced information density. Keyboard-first.
**Basis**: inspeksi read-only terhadap `src/ratel/ui/dashboard.py`, `pyproject.toml`, `README.md`, dan modul terkait.

---

## 1. FAKTA SOURCE AKTUAL

1. Satu-satunya modul UI adalah `src/ratel/ui/dashboard.py` (255 baris). `src/ratel/ui/__init__.py` kosong.
2. Widget Rich yang benar-benar dipakai: `Console`, `Layout`, `Live`, `Panel`, `Text`. Rich `Table`, `Group`, `Columns`, `Align`, `Rule`, `Tree`, dan `ProgressBar` belum dipakai.
3. Satu kelas `RatelHunterTUI` menggabungkan state, render, input, service creation, pemanggilan engine, AI, dan ekspor.
4. Layout aktual: `header(3)`, `upper(11)`, `middle(10)`, `lower(10)`, `footer(3)`. Tidak adaptif terhadap ukuran terminal.
5. Navigasi aktual: `termios`, `tty`, `select.select`, pembacaan escape sequence manual. Hanya bekerja pada terminal Unix.
6. `run()` baris 210-212: bila `stdin` bukan TTY, `_run_scan()` dipanggil langsung. Ini risiko keamanan tersendiri.
7. Tidak ada halaman jamak, tidak ada sidebar, tidak ada routing, tidak ada mode demo, tidak ada mock data.

### 1.1 STRUKTUR DIREKTORI KANONIS

Seluruh empat dokumen UI memakai satu struktur: `src/ratel/ui/` dengan `preview_main.py`, `shell.py`, `state.py`, `controller.py`, `services.py`, `mock_data.py`, `theme.py`, `components.py`, `input.py`, dan `pages/*.py`. `dashboard.py` tetap ada sebagai source produksi, bukan bagian Shell. Direktori `presentation/` tidak dipakai.

---

## 2. VISUAL DIRECTION

Professional SOC: tenang, hierarkis, berorientasi pada status dan bukti. Tidak ada dekorasi yang mengalihkan perhatian. Setiap permukaan memiliki judul, status, dan sumber data. Semua data demo diberi identitas `MOCK / DEMO` secara terlihat.

Kepadatan balanced: area konten mendapat porsi terbesar. Panel pendukung boleh disembunyikan bila ruang sempit. Tabel Findings mendapat prioritas tertinggi.

---

## 3. DESIGN SYSTEM — PEMETAAN SEMANTIK

Warna lama pada `dashboard.py` adalah fakta implementasi, bukan otomatis standar baru. Standar di bawah adalah usulan. Satu status tidak boleh hanya dibedakan oleh warna; selalu disertai label teks.

| Kategori | Nilai | Style Rich usulan | Label wajib |
|---|---|---|---|
| Severity | CRITICAL | `bold bright_red` | `CRITICAL` |
| Severity | HIGH | `bold red` | `HIGH` |
| Severity | MEDIUM | `yellow` | `MEDIUM` |
| Severity | LOW | `blue` | `LOW` |
| Severity | INFO | `dim` | `INFO` |
| Confidence | NOT PROVIDED | `dim` | `NOT PROVIDED` |
| Verification status | NOT PROVIDED | `dim` | `NOT PROVIDED` |
| Backend status | LIVE | `bold green` — tidak dipakai di demo | `LIVE` |
| Backend status | MOCK | `dim italic` | `MOCK` |
| Backend status | DESIGN ONLY | `yellow` | `DESIGN ONLY` |
| Backend status | NOT IMPLEMENTED | `bold red` | `NOT IMPLEMENTED` |
| Execution status | IDLE | `dim` | `IDLE` |
| Execution status | READY | `green` | `READY` |
| Execution status | RUNNING | `yellow bold` | `RUNNING` |
| Execution status | DONE | `green` | `DONE` |
| Execution status | BLOCKED | `bold red` | `BLOCKED` |
| Demo status | DEMO | `dim italic` | `DEMO` |
| Demo status | SAMPLE DATA | `dim` | `SAMPLE DATA` |
| Error | ERROR | `bold red` | `ERROR` |
| Warning | WARNING | `yellow` | `WARNING` |

CATATAN SUMBER DATA — CONFIDENCE DAN VERIFICATION:
  Kontrak aktual Go `api.Finding` tidak memiliki field `confidence` maupun `verification`.
  Keduanya BELUM TERSEDIA. Satu-satunya nilai yang ditampilkan di UI adalah `NOT PROVIDED`.
  `UNKNOWN` tidak dipakai karena tidak ada sumber yang dapat diverifikasi.
  Tidak ada token, gaya, atau label lain yang disiapkan untuk keduanya.
  Kontrak Go `api.Finding` tidak diubah. Field tidak ditambahkan. Data tidak ditambahkan.

Design tokens turunan:
  border netral `bright_black`;
  border fokus `cyan`;
  teks utama `white`;
  teks sekunder `dim`;
  header `bold green`;
  kursor `bold cyan`.

---

## 4. LAYOUT SHELL

Prioritas: area konten > header > footer > navigasi.

```
+------------------------------------------------------------------+
| HEADER: RATEL | MODE: MOCK/DEMO | TARGET | CLOCK | RAM              |
+---------------+--------------------------------------------------+
| NAV (opsional)| CONTENT AREA — prioritas utama                     |
| 01 Dashboard  | Judul halaman + MODE + BACKEND status              |
| 02 Recon      |                                                  |
| 03 Exposure   | Panel / Table / Detail / Form sesuai halaman       |
| 04 Posture    |                                                  |
| 05 Loot       |                                                  |
| 06 WebThreat  |                                                  |
| 07 SSHThreat  |                                                  |
| 08 Findings   |                                                  |
| 09 Reports    |                                                  |
| 10 Activity   |                                                  |
| 11 Settings   |                                                  |
+---------------+--------------------------------------------------+
| FOOTER: keyboard hints | version | MOCK — NO LIVE BACKEND          |
+------------------------------------------------------------------+
```

Header mempertahankan informasi RAM dari `psutil`. Keputusan desain: pembacaan RAM host DIIZINKAN dalam demo, tetapi sebagai `HOST METRIC — RAM`, bukan MOCK DATA. Label `MOCK` tidak boleh dipakai untuk nilai RAM. Metrik ini tidak boleh dijadikan finding atau dipakai sebagai bukti simulasi. Teks statis `GUARD: P0-P3 ACTIVE` wajib diganti di demo menjadi `SECURITY: NOT IMPLEMENTED`.

---

## 5. NAVIGASI DAN INTERAKSI

Keyboard-first. Tidak ada mouse. Pemetaan lengkap untuk seluruh 11 halaman:

| Shortcut | Halaman | Keterangan |
|---|---|---|
| `1` | Dashboard | Halaman 01 |
| `2` | Reconnaissance | Halaman 02 |
| `3` | Service Exposure | Halaman 03 |
| `4` | Posture Fingerprint | Halaman 04 |
| `5` | Loot Hunter | Halaman 05 |
| `6` | Web Threat Hunter | Halaman 06 |
| `7` | SSH Threat Hunter | Halaman 07 |
| `8` | Findings | Halaman 08 |
| `9` | Reports | Halaman 09 |
| `0` | Activity Logs | Halaman 10 |
| `-` | Settings | Halaman 11 |
| `Tab` | Halaman berikutnya | Berurutan 01 sampai 11, lalu kembali ke 01 |
| `Shift+Tab` | Halaman sebelumnya | Berurutan 11 sampai 01 |
| `Enter` | Detail baris aktif | Bila halaman memiliki detail |
| `Esc` | Dashboard / tutup modal | Kembali ke halaman 01 |
| `q` | Keluar demo | Menutup aplikasi |
| `?` | Bantuan tombol | Menampilkan daftar shortcut |

Tidak ada halaman yang tidak dapat dijangkau. Kombinasi `0`, `-`, dan Tab mencakup halaman 10 dan 11 yang tidak tercakup oleh `1`-`9`.

Mode demo tidak boleh menjalankan `_run_scan()`, meskipun `stdin` bukan TTY.

---

## 6. WIREFRAME HALAMAN

Ringkasan tiap halaman memuat: tujuan, struktur, komponen, informasi, interaksi, empty state, loading state, error state, backend, mock data.

1. Dashboard — 4 card ringkas dan panel aktivitas. Data: target demo, jumlah finding demo, modul tersedia, status backend. Backend: MOCK.
2. Reconnaissance — panel ringkasan dan tabel domain/IP. Kolom: DOMAIN, IP, SOURCE, TIME, STATUS.
3. Service Exposure — tabel port dan panel TLS. Kolom: HOST, PORT, SERVICE, STATE, TLS.
4. Posture Fingerprint — panel stack dan panel header keamanan.
5. Loot Hunter — tabel path dan panel bukti.
6. Web Threat Hunter — tabel temuan dan panel detail.
7. SSH Threat Hunter — tabel IOC dan panel catatan. Label permanen `DESIGN ONLY`; aksi karantina tidak tersedia.
8. Findings — filter, tabel penuh, detail panel. Kolom: ID, LEVEL, PLUGIN, TITLE, TARGET, TIME. Kolom CONFIDENCE dan VERIFICATION tidak diisi dengan nilai rekaan; keduanya ditampilkan sebagai `NOT PROVIDED` karena tidak ada pada kontrak aktual.
9. Reports — daftar laporan dan pratinjau. Semua entri `DEMO`. Ekspor menampilkan `NOT IMPLEMENTED`.
10. Activity Logs — filter level dan daftar kronologis. Sumber konseptual `JenisEvent`; belum terhubung di aplikasi aktual.
11. Settings — form preferensi lokal dan panel status modul. Perubahan hanya di memori.

Setiap halaman wajib menampilkan label `MODE: MOCK / DEMO` dan `BACKEND: MOCK` atau `DESIGN ONLY`.

---

## 7. FINDINGS DETAIL

Panel detail menampilkan field dari kontrak Go `api.Finding`: `plugin`, `level`, `title`, `description`, `evidence`, `resource`, `target`, `mitigation`, `tags`. Confidence dan verification tidak tersedia pada kontrak tersebut, sehingga ditampilkan sebagai `NOT PROVIDED`. Tombol remediasi dinonaktifkan dengan label `NOT IMPLEMENTED`.

---

## 8. ACTIVITY LOGS DAN REPORTS

Activity Logs memakai entri dengan `time`, `source`, `jenis`, `level`, `message`. Saat ini UI hanya memiliki `self.logs` berupa string dan tidak berlangganan `EventBus`.

Reports tidak boleh memanggil `export_docx()` dalam demo karena fungsi tersebut melakukan `mkdir` dan `ZipFile`. Halaman hanya menampilkan metadata laporan contoh.

---

## 9. RESPONSIVE TERMINAL

| Kondisi | Perilaku |
|---|---|
| Lebar >= 120 kolom | Sidebar ditampilkan; konten dua kolom; tabel Findings penuh |
| Lebar 80-119 | Sidebar dipangkas; konten satu kolom; tabel tetap prioritas |
| Lebar < 80 | Sidebar disembunyikan; navigasi numerik di header; tabel kolom dikurangi |
| Tinggi < 30 baris | Card diringkas menjadi satu baris; panel AI disembunyikan; Findings tetap tampil |

Resize: `Console.size` dibaca pada setiap siklus render. `Live` tetap dipakai. Layout dihitung ulang, bukan menggunakan ukuran tetap seperti `dashboard.py` saat ini.

Input lintas platform: `termios` hanya ada pada Unix. Rencana memakai modul `input.py` dengan deteksi kemampuan terminal dan fallback untuk Windows. Ini belum tersedia dan perlu pengujian lintas platform.

---

## 10. ACCEPTANCE CRITERIA

DS-01 — Setiap severity memiliki label teks dan style sesuai tabel.
DS-02 — Warna tidak menjadi satu-satunya pembeda status.
DS-03 — Setiap halaman menampilkan MODE dan BACKEND status.
DS-04 — Findings tetap terlihat pada lebar < 80 kolom.
DS-05 — Resize terminal tidak merusak layout.
DS-06 — Tidak ada klaim gate keamanan aktif pada demo.
DS-07 — RAM ditampilkan sebagai `HOST METRIC — RAM` dan tidak diberi label MOCK.
DS-08 — Seluruh 11 halaman dapat dijangkau dengan shortcut yang dipetakan.
DS-09 — Confidence dan verification menampilkan `NOT PROVIDED`, bukan nilai rekaan.

Status: semua criteria NOT VERIFIED. Implementasi NOT STARTED. Test NOT RUN.

---

## 11. OPEN DECISION, RISIKO, DAN HAL BELUM DIVERIFIKASI

OPEN DECISION-UX-02 — Apakah field `confidence` dan `verification` akan ditambahkan ke kontrak Go `api.Finding`. Konsekuensi: tanpa keputusan ini, UI hanya dapat menampilkan `NOT PROVIDED`; penambahan field memerlukan otorisasi terpisah dan tidak termasuk pekerjaan UI.

Risiko dan hal belum diverifikasi:
1. Perilaku `Live(screen=True)` pada terminal resize belum diuji.
2. Dukungan input Windows belum tersedia.
3. Rich `Table` belum dipakai; kinerja tabel besar belum diverifikasi.
4. Tidak ada bukti visual bahwa layout baru lebih baik dari layout lama.

---

## 12. KONFIRMASI

Dokumen ini adalah usulan. Tidak menyatakan komponen tersedia. Tidak ada implementasi yang dilakukan.
