"""Data demo in-memory untuk Shell pratinjau R.A.T.E.L.

Semua nilai di modul ini adalah data simulasi berlabel MOCK / DEMO.
Modul ini tidak melakukan I/O dan tidak mengimpor production service.
"""

from __future__ import annotations

TARGET: dict[str, str] = {
    "name": "demo-target.test",
    "ip": "203.0.113.10",
    "ssh": "demo@demo-target.test",
    "label": "MOCK",
}

MODULES: list[dict[str, object]] = [
    {"id": "recon-surface", "name": "recon-surface", "risk": "P0 — Read-Only", "enabled": True, "status": "MOCK"},
    {"id": "service-exposure", "name": "service-exposure", "risk": "P0 — Read-Only", "enabled": True, "status": "MOCK"},
    {"id": "posture-fingerprint", "name": "posture-fingerprint", "risk": "P0 — Read-Only", "enabled": True, "status": "MOCK"},
    {"id": "loot-hunter", "name": "loot-hunter", "risk": "P1 — Probe", "enabled": True, "status": "MOCK"},
    {"id": "web-threat-hunter", "name": "web-threat-hunter", "risk": "P1 — Probe", "enabled": True, "status": "MOCK"},
    {"id": "ssh-threat-hunter", "name": "ssh-threat-hunter", "risk": "P1 — Stream", "enabled": False, "status": "DESIGN ONLY"},
]

FINDINGS: list[dict[str, object]] = [
    {
        "id": "F-001",
        "plugin": "loot-hunter",
        "level": "CRITICAL",
        "title": "Kredensial .env terekspos",
        "description": "Berkas konfigurasi lingkungan dapat diakses publik (MOCK).",
        "evidence": "DB_PASSWORD=MOCK_SECRET (MOCK)",
        "resource": {"path": "/.env", "status": 200},
        "target": "demo-target.test",
        "mitigation": {"steps_id": ["Blokir akses /.env di server web"]},
        "tags": ["kredensial", "konfigurasi"],
        "time": "10:14:02",
        "confidence": "NOT PROVIDED",
        "verification": "NOT PROVIDED",
    },
    {
        "id": "F-002",
        "plugin": "service-exposure",
        "level": "HIGH",
        "title": "Port MySQL terekspos",
        "description": "Port basis data dapat dijangkau dari jaringan luar (MOCK).",
        "evidence": "3306/tcp TERBUKA (MOCK)",
        "resource": {"host": "demo-target.test", "port": 3306},
        "target": "demo-target.test",
        "mitigation": {"steps_id": ["Batasi akses port 3306 pada firewall"]},
        "tags": ["port", "basis-data"],
        "time": "10:14:05",
        "confidence": "NOT PROVIDED",
        "verification": "NOT PROVIDED",
    },
    {
        "id": "F-003",
        "plugin": "web-threat-hunter",
        "level": "HIGH",
        "title": "Indikasi webshell wso",
        "description": "Berkas dengan pola webshell wso ditemukan (MOCK).",
        "evidence": "berkas: /uploads/x.php (MOCK)",
        "resource": {"path": "/uploads/x.php"},
        "target": "demo-target.test",
        "mitigation": {"steps_id": ["Karantina berkas melalui prosedur operator"]},
        "tags": ["webshell", "web"],
        "time": "10:14:09",
        "confidence": "NOT PROVIDED",
        "verification": "NOT PROVIDED",
    },
    {
        "id": "F-004",
        "plugin": "posture-fingerprint",
        "level": "MEDIUM",
        "title": "Header CSP tidak ada",
        "description": "Content-Security-Policy tidak dikirim pada respons (MOCK).",
        "evidence": "Content-Security-Policy: tidak ada (MOCK)",
        "resource": {"header": "Content-Security-Policy"},
        "target": "demo-target.test",
        "mitigation": {"steps_id": ["Tambahkan header Content-Security-Policy"]},
        "tags": ["header", "posture"],
        "time": "10:14:12",
        "confidence": "NOT PROVIDED",
        "verification": "NOT PROVIDED",
    },
    {
        "id": "F-005",
        "plugin": "loot-hunter",
        "level": "HIGH",
        "title": "Berkas .git/HEAD dapat diakses",
        "description": "Metadata repositori Git terbuka untuk publik (MOCK).",
        "evidence": "ref: refs/heads/main (MOCK)",
        "resource": {"path": "/.git/HEAD", "status": 200},
        "target": "demo-target.test",
        "mitigation": {"steps_id": ["Blokir direktori /.git"]},
        "tags": ["git", "kebocoran"],
        "time": "10:14:16",
        "confidence": "NOT PROVIDED",
        "verification": "NOT PROVIDED",
    },
    {
        "id": "F-006",
        "plugin": "recon-surface",
        "level": "LOW",
        "title": "Subdomain uji terdaftar",
        "description": "Subdomain pengujian ditemukan melalui enumerasi pasif (MOCK).",
        "evidence": "staging.demo-target.test (MOCK)",
        "resource": {"domain": "staging.demo-target.test"},
        "target": "demo-target.test",
        "mitigation": {"steps_id": ["Tinjau kebutuhan subdomain publik"]},
        "tags": ["subdomain", "recon"],
        "time": "10:14:20",
        "confidence": "NOT PROVIDED",
        "verification": "NOT PROVIDED",
    },
    {
        "id": "F-007",
        "plugin": "ssh-threat-hunter",
        "level": "MEDIUM",
        "title": "Cronjob mencurigakan di /tmp",
        "description": "Entri cron mengarah ke berkas sementara (MOCK).",
        "evidence": "*/5 * * * * /tmp/.x (MOCK)",
        "resource": {"path": "/tmp/.x"},
        "target": "demo-target.test",
        "mitigation": {"steps_id": ["Tinjau entri cron melalui akses memori"]},
        "tags": ["ssh", "persistensi"],
        "time": "10:14:24",
        "confidence": "NOT PROVIDED",
        "verification": "NOT PROVIDED",
    },
    {
        "id": "F-008",
        "plugin": "posture-fingerprint",
        "level": "LOW",
        "title": "Versi server terungkap",
        "description": "Header Server menampilkan versi perangkat lunak (MOCK).",
        "evidence": "Server: nginx/1.24 (MOCK)",
        "resource": {"header": "Server"},
        "target": "demo-target.test",
        "mitigation": {"steps_id": ["Sembunyikan versi pada header Server"]},
        "tags": ["header", "informasi"],
        "time": "10:14:28",
        "confidence": "NOT PROVIDED",
        "verification": "NOT PROVIDED",
    },
    {
        "id": "F-009",
        "plugin": "recon-surface",
        "level": "INFO",
        "title": "Banner layanan terdeteksi",
        "description": "Identitas layanan HTTP berhasil dibaca (MOCK).",
        "evidence": "HTTP/1.1 200 OK (MOCK)",
        "resource": {"url": "https://demo-target.test/"},
        "target": "demo-target.test",
        "mitigation": {"steps_id": []},
        "tags": ["banner", "recon"],
        "time": "10:14:31",
        "confidence": "NOT PROVIDED",
        "verification": "NOT PROVIDED",
    },
]

ACTIVITIES: list[dict[str, str]] = [
    {"time": "10:01:10", "source": "mock-recon", "jenis": "FINDING_DITEMUKAN", "level": "INFO", "message": "Enumerasi pasif selesai (MOCK)."},
    {"time": "10:01:20", "source": "mock-recon", "jenis": "EKSEKUSI_SELESAI", "level": "INFO", "message": "Modul recon-surface selesai (MOCK)."},
    {"time": "10:02:05", "source": "mock-exposure", "jenis": "FINDING_DITEMUKAN", "level": "HIGH", "message": "Port MySQL terekspos (MOCK)."},
    {"time": "10:02:40", "source": "mock-exposure", "jenis": "EKSEKUSI_SELESAI", "level": "INFO", "message": "Modul service-exposure selesai (MOCK)."},
    {"time": "10:03:12", "source": "mock-guard", "jenis": "GUARD_BLOCKED", "level": "MEDIUM", "message": "Aksi destruktif ditolak oleh kebijakan (MOCK)."},
    {"time": "10:04:30", "source": "mock-approval", "jenis": "APPROVAL_REQUIRED", "level": "MEDIUM", "message": "Aksi karantina memerlukan persetujuan operator (MOCK)."},
    {"time": "10:05:02", "source": "mock-loot", "jenis": "FINDING_DITEMUKAN", "level": "CRITICAL", "message": "Kredensial .env terekspos (MOCK)."},
    {"time": "10:05:44", "source": "mock-web", "jenis": "FINDING_DITEMUKAN", "level": "HIGH", "message": "Indikasi webshell wso (MOCK)."},
    {"time": "10:06:10", "source": "mock-ssh", "jenis": "FINDING_DITEMUKAN", "level": "MEDIUM", "message": "Cronjob mencurigakan di /tmp (MOCK)."},
    {"time": "10:06:50", "source": "mock-engine", "jenis": "EKSEKUSI_SELESAI", "level": "INFO", "message": "Seluruh modul demo selesai (MOCK)."},
]

RECON: list[dict[str, str]] = [
    {"domain": "demo-target.test", "ip": "203.0.113.10", "source": "MOCK", "time": "10:01:10", "status": "MOCK"},
    {"domain": "www.demo-target.test", "ip": "203.0.113.11", "source": "MOCK", "time": "10:01:11", "status": "MOCK"},
    {"domain": "api.demo-target.test", "ip": "203.0.113.12", "source": "MOCK", "time": "10:01:12", "status": "MOCK"},
    {"domain": "dev.demo-target.test", "ip": "203.0.113.13", "source": "MOCK", "time": "10:01:13", "status": "MOCK"},
    {"domain": "staging.demo-target.test", "ip": "203.0.113.14", "source": "MOCK", "time": "10:01:14", "status": "MOCK"},
    {"domain": "mail.demo-target.test", "ip": "203.0.113.15", "source": "MOCK", "time": "10:01:15", "status": "MOCK"},
]

EXPOSURE: list[dict[str, object]] = [
    {"host": "demo-target.test", "port": 22, "service": "SSH", "state": "TERBUKA (MOCK)", "tls": "MOCK"},
    {"host": "demo-target.test", "port": 80, "service": "HTTP", "state": "TERBUKA (MOCK)", "tls": "MOCK"},
    {"host": "demo-target.test", "port": 443, "service": "HTTPS", "state": "TERBUKA (MOCK)", "tls": "MOCK — BERLAKU"},
    {"host": "demo-target.test", "port": 3306, "service": "MySQL", "state": "TERBUKA (MOCK)", "tls": "MOCK"},
    {"host": "demo-target.test", "port": 5432, "service": "PostgreSQL", "state": "TERTUTUP (MOCK)", "tls": "MOCK"},
    {"host": "demo-target.test", "port": 6379, "service": "Redis", "state": "TERBUKA (MOCK)", "tls": "MOCK"},
    {"host": "demo-target.test", "port": 2375, "service": "Docker API", "state": "TERBUKA (MOCK)", "tls": "MOCK"},
    {"host": "demo-target.test", "port": 8080, "service": "HTTP-Alt", "state": "TERBUKA (MOCK)", "tls": "MOCK"},
]

TLS: dict[str, str] = {
    "subject": "CN=demo-target.test (MOCK)",
    "issuer": "DEMO CA (MOCK)",
    "valid_until": "2026-12-31 (MOCK)",
    "status": "MOCK",
}

POSTURE_STACK: list[tuple[str, str]] = [
    ("SERVER", "nginx 1.24 (MOCK)"),
    ("BAHASA", "PHP 8.2 (MOCK)"),
    ("FRAMEWORK", "Laravel 11 (MOCK)"),
    ("CMS", "tidak terdeteksi (MOCK)"),
]

POSTURE_HEADERS: list[tuple[str, str]] = [
    ("Strict-Transport-Security", "TIDAK ADA (MOCK)"),
    ("Content-Security-Policy", "TIDAK ADA (MOCK)"),
    ("X-Frame-Options", "SAMEORIGIN (MOCK)"),
    ("X-Content-Type-Options", "NOSNIFF (MOCK)"),
    ("Referrer-Policy", "TIDAK ADA (MOCK)"),
    ("CORS", "WILDCARD (MOCK)"),
    ("Metode HTTP berbahaya", "PUT, DELETE (MOCK)"),
]

LOOT: list[dict[str, str]] = [
    {"path": "/.env", "status": "MOCK — HIT", "size": "1,2 KB", "source": "HTTP 200 (MOCK)", "evidence": "DB_PASSWORD=MOCK_SECRET (MOCK)"},
    {"path": "/.git/HEAD", "status": "MOCK — HIT", "size": "23 B", "source": "HTTP 200 (MOCK)", "evidence": "ref: refs/heads/main (MOCK)"},
    {"path": "/backup.sql", "status": "MOCK — HIT", "size": "4,8 MB", "source": "HTTP 200 (MOCK)", "evidence": "dump basis data simulasi (MOCK)"},
    {"path": "/.env.bak", "status": "MOCK — 404", "size": "—", "source": "HTTP 404 (MOCK)", "evidence": "tidak ada berkas (MOCK)"},
    {"path": "/storage/logs/laravel.log", "status": "MOCK — HIT", "size": "820 KB", "source": "HTTP 200 (MOCK)", "evidence": "log aplikasi simulasi (MOCK)"},
    {"path": "/config.php", "status": "MOCK — 403", "size": "—", "source": "HTTP 403 (MOCK)", "evidence": "akses ditolak (MOCK)"},
]

WEB_TABLE: list[dict[str, str]] = [
    {"id": "W-001", "level": "CRITICAL", "title": "Webshell wso terdeteksi", "target": "/uploads/x.php (MOCK)", "status": "MOCK", "evidence": "pola wso pada berkas (MOCK)"},
    {"id": "W-002", "level": "HIGH", "title": "Webshell c99 terdeteksi", "target": "/assets/c99.php (MOCK)", "status": "MOCK", "evidence": "pola c99 pada berkas (MOCK)"},
    {"id": "W-003", "level": "MEDIUM", "title": "Webshell b374k terdeteksi", "target": "/tmp/b374k.php (MOCK)", "status": "MOCK", "evidence": "pola b374k pada berkas (MOCK)"},
    {"id": "W-004", "level": "LOW", "title": "Indikasi defacement", "target": "/index.php (MOCK)", "status": "MOCK", "evidence": "perubahan judul halaman (MOCK)"},
    {"id": "W-005", "level": "HIGH", "title": "Webshell alfa terdeteksi", "target": "/wp-content/alfa.php (MOCK)", "status": "MOCK", "evidence": "pola alfa pada berkas (MOCK)"},
]

SSH_IOC: list[dict[str, str]] = [
    {"type": "PROSES", "value": "/tmp/.x (MOCK)", "source": "memori /tmp", "note": "proses liar (MOCK)"},
    {"type": "CRON", "value": "*/5 * * * * /tmp/.x (MOCK)", "source": "crontab", "note": "persistensi (MOCK)"},
    {"type": "BERKAS", "value": "/var/www/.cache/a.php (MOCK)", "source": "php terobfuskasi", "note": "kode terobfuskasi (MOCK)"},
    {"type": "JARINGAN", "value": "203.0.113.99:4444 (MOCK)", "source": "koneksi keluar", "note": "indikasi C2 (MOCK)"},
]

REPORTS: list[dict[str, str]] = [
    {"id": "RPT-DEMO-001", "title": "Laporan Audit demo-target.test", "target": "demo-target.test", "format": ".docx", "created": "2026-11-30 10:20", "status": "DEMO"},
    {"id": "RPT-DEMO-002", "title": "Ringkasan Paparan Layanan", "target": "demo-target.test", "format": ".docx", "created": "2026-11-30 10:21", "status": "DEMO"},
    {"id": "RPT-DEMO-003", "title": "Ringkasan Temuan Web", "target": "demo-target.test", "format": ".docx", "created": "2026-11-30 10:22", "status": "DEMO"},
]

ANALYSIS = (
    "Analisis statis MOCK: tidak ada mesin AI yang dipanggil. "
    "Seluruh uraian pada panel ini adalah teks simulasi."
)
