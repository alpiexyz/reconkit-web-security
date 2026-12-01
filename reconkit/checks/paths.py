"""Pemeriksaan path/file sensitif yang tidak sengaja terekspos.

Pendekatan yang dipakai (dan kenapa):
  1. Tembak satu path acak dulu -> catat status & panjang body sebagai
     "baseline 404". Banyak server mengembalikan 200 + halaman error,
     sehingga tanpa baseline kita akan dapat ratusan false positive.
  2. Baru bandingkan path sensitif dengan baseline itu.

Tool ini tidak menebak password dan tidak mengeksploitasi apa pun.
"""

import secrets
from typing import Callable, List, Optional, Tuple

from ..fetcher import Fetcher
from ..models import Finding, Severity

# (path, severity kalau benar-benar terbuka, keterangan)
SENSITIVE_PATHS: List[Tuple[str, Severity, str]] = [
    ("/.git/HEAD", Severity.HIGH, "Repositori Git terekspos - source code bisa diunduh"),
    ("/.git/config", Severity.HIGH, "Konfigurasi Git (bisa memuat kredensial remote)"),
    ("/.svn/entries", Severity.HIGH, "Metadata Subversion terekspos"),
    ("/.env", Severity.HIGH, "File .env - biasanya berisi password DB & API key"),
    ("/.env.local", Severity.HIGH, "File .env lokal"),
    ("/.env.production", Severity.HIGH, "File .env produksi"),
    ("/config.php.bak", Severity.HIGH, "Backup konfigurasi PHP"),
    ("/web.config", Severity.MEDIUM, "Konfigurasi IIS"),
    ("/.htaccess", Severity.MEDIUM, "Konfigurasi Apache"),
    ("/backup.zip", Severity.HIGH, "Arsip backup bisa diunduh"),
    ("/backup.tar.gz", Severity.HIGH, "Arsip backup bisa diunduh"),
    ("/db.sql", Severity.HIGH, "Dump database terekspos"),
    ("/dump.sql", Severity.HIGH, "Dump database terekspos"),
    ("/.DS_Store", Severity.LOW, "Metadata macOS membocorkan daftar file"),
    ("/server-status", Severity.MEDIUM, "Status server Apache (bocor URL & IP klien)"),
    ("/server-info", Severity.MEDIUM, "Konfigurasi server Apache"),
    ("/phpinfo.php", Severity.HIGH, "phpinfo() membocorkan konfigurasi & path"),
    ("/info.php", Severity.HIGH, "phpinfo() membocorkan konfigurasi & path"),
    ("/debug.log", Severity.MEDIUM, "Log debug bisa memuat token/kredensial"),
    ("/error.log", Severity.MEDIUM, "Log error terekspos"),
    ("/composer.json", Severity.LOW, "Daftar dependency & versi (memudahkan cari CVE)"),
    ("/composer.lock", Severity.LOW, "Versi dependency terkunci"),
    ("/package.json", Severity.INFO, "Metadata proyek Node.js"),
    ("/Dockerfile", Severity.MEDIUM, "Dockerfile membocorkan struktur build"),
    ("/docker-compose.yml", Severity.MEDIUM, "Compose file bisa memuat kredensial"),
    ("/.dockerignore", Severity.INFO, "Konfigurasi Docker"),
    ("/swagger.json", Severity.LOW, "Dokumentasi API terbuka"),
    ("/openapi.json", Severity.LOW, "Dokumentasi API terbuka"),
    ("/api/swagger.json", Severity.LOW, "Dokumentasi API terbuka"),
    ("/graphql", Severity.LOW, "Endpoint GraphQL (cek apakah introspeksi terbuka)"),
    ("/actuator/env", Severity.HIGH, "Spring Boot Actuator - variabel environment"),
    ("/actuator/health", Severity.INFO, "Spring Boot Actuator"),
    ("/admin/", Severity.INFO, "Halaman admin terekspos"),
    ("/administrator/", Severity.INFO, "Halaman admin terekspos"),
    ("/wp-admin/", Severity.INFO, "WordPress admin"),
    ("/wp-login.php", Severity.INFO, "Login WordPress"),
    ("/xmlrpc.php", Severity.LOW, "XML-RPC WordPress (sering jadi target brute force)"),
    ("/.well-known/security.txt", Severity.INFO, "Kontak keamanan (ini positif, bukan masalah)"),
    ("/robots.txt", Severity.INFO, "robots.txt (periksa path yang 'disembunyikan')"),
    ("/sitemap.xml", Severity.INFO, "Sitemap"),
    ("/crossdomain.xml", Severity.MEDIUM, "Kebijakan Flash lintas domain"),
    ("/clientaccesspolicy.xml", Severity.MEDIUM, "Kebijakan Silverlight lintas domain"),
    ("/_profiler", Severity.HIGH, "Symfony profiler - bocor query & session"),
    ("/telescope", Severity.HIGH, "Laravel Telescope - bocor request & query"),
    ("/console", Severity.HIGH, "Konsol debug terekspos"),
]


def check_paths(
    fetcher: Fetcher,
    base_url: str,
    max_paths: int = 45,
    log: Optional[Callable[[str], None]] = None,
) -> List[Finding]:
    findings: List[Finding] = []
    base = base_url if base_url.endswith("/") else base_url + "/"

    # ---- baseline: bagaimana server menjawab path yang tidak ada?
    random_path = f"reconkit-probe-{secrets.token_hex(6)}"
    baseline = fetcher.get(base + random_path)
    baseline_status = baseline.status if baseline.ok else 0
    baseline_len = len(baseline.text) if baseline.ok else 0
    soft_404 = baseline_status == 200

    if soft_404 and log:
        log(
            "server menjawab 200 untuk path acak (soft-404). "
            "Hasil path akan dibandingkan berdasarkan panjang body."
        )

    for path, severity, label in SENSITIVE_PATHS[:max_paths]:
        if log:
            log(f"GET {path}")
        res = fetcher.get(base + path.lstrip("/"))
        if not res.ok or res.status == 0:
            continue

        status = res.status
        length = len(res.text)

        # Soft-404: 200 tapi isinya halaman error yang sama -> bukan temuan.
        if soft_404 and status == 200 and abs(length - baseline_len) < 64:
            continue

        if status == 200:
            preview = " ".join(res.text.split())[:140]
            if severity is Severity.INFO:
                title = f"Path terdeteksi: {path}"
                remediation = (
                    "Tidak perlu ditutup kalau memang sengaja publik. Cukup pastikan "
                    "isinya tidak memuat informasi internal (versi, path server, email)."
                )
            else:
                title = f"Path sensitif terbuka: {path}"
                remediation = (
                    "Hapus file dari webroot (jangan cuma rename), blokir lewat "
                    "konfigurasi server, dan putar ulang semua kredensial yang "
                    "mungkin ada di dalamnya."
                )
            findings.append(
                Finding(
                    f"PATH-{path}",
                    title,
                    severity,
                    label,
                    evidence=f"HTTP 200, {length} byte, Content-Type: "
                    f"{res.headers.get('content-type', '-')}\nPreview: {preview}",
                    remediation=remediation,
                )
            )
        elif status in (401, 403):
            findings.append(
                Finding(
                    f"PATH-{path}",
                    f"Path ada tetapi dibatasi: {path}",
                    Severity.INFO,
                    label + " - server membalas 401/403, jadi isinya tidak terbaca. "
                    "Tetap catat: ini menandakan path benar-benar ada.",
                    evidence=f"HTTP {status}",
                    remediation="Pastikan pembatasan ini memang disengaja dan "
                    "tidak bisa dilewati dengan header/path alternatif.",
                )
            )
        elif status in (301, 302, 307, 308):
            location = res.headers.get("location", "-")
            findings.append(
                Finding(
                    f"PATH-{path}",
                    f"Path mengarah ke tempat lain: {path}",
                    Severity.INFO,
                    label,
                    evidence=f"HTTP {status} -> Location: {location}",
                    remediation="Kalau redirect ke halaman login, pastikan halaman "
                    "tersebut tidak bisa di-bypass.",
                )
            )

    return findings
