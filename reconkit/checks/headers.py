"""Pemeriksaan header keamanan + CORS + kebocoran informasi.

Referensi: OWASP Secure Headers Project.
"""

import re
from typing import List, Tuple
from urllib.parse import urlparse

from ..fetcher import Fetcher, Result
from ..models import Finding, Severity

# (nama header, id, judul, severity, alasan, cara memperbaiki)
SECURITY_HEADERS: List[Tuple[str, str, str, Severity, str, str]] = [
    (
        "strict-transport-security",
        "HDR-01",
        "HSTS tidak aktif",
        Severity.MEDIUM,
        "Tanpa HSTS, browser masih bisa dipaksa turun ke HTTP (SSL-strip) "
        "sehingga cookie dan password bisa disadap.",
        "Tambahkan: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    (
        "content-security-policy",
        "HDR-02",
        "Content-Security-Policy tidak ada",
        Severity.MEDIUM,
        "CSP adalah pertahanan utama terhadap XSS. Tanpa CSP, satu celah "
        "reflected XSS langsung jadi eksekusi JavaScript.",
        "Mulai dari: Content-Security-Policy: default-src 'self'; "
        "object-src 'none'; base-uri 'self'",
    ),
    (
        "x-content-type-options",
        "HDR-03",
        "X-Content-Type-Options tidak ada",
        Severity.LOW,
        "Tanpa 'nosniff', browser bisa menebak tipe file dan mengeksekusi "
        "file upload sebagai HTML/JS (MIME sniffing).",
        "Tambahkan: X-Content-Type-Options: nosniff",
    ),
    (
        "referrer-policy",
        "HDR-04",
        "Referrer-Policy tidak ada",
        Severity.LOW,
        "URL lengkap (bisa berisi token di query string) bisa bocor ke situs "
        "pihak ketiga lewat header Referer.",
        "Tambahkan: Referrer-Policy: strict-origin-when-cross-origin",
    ),
    (
        "permissions-policy",
        "HDR-05",
        "Permissions-Policy tidak ada",
        Severity.INFO,
        "Fitur browser (kamera, mikrofon, geolokasi) tidak dibatasi untuk "
        "iframe/pihak ketiga.",
        "Tambahkan: Permissions-Policy: geolocation=(), camera=(), microphone=()",
    ),
]

# Header yang membocorkan detail teknologi; makin detail makin mudah dicari
# exploit yang cocok.
LEAK_HEADERS = [
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-runtime",
    "x-debug-token",
    "x-debug-token-link",
    "x-backend-server",
    "x-cache",
    "via",
]

# Saran perbaikan yang spesifik per header (lebih berguna daripada teks generik).
LEAK_FIXES = {
    "server": "Apache: ServerTokens Prod + ServerSignature Off. nginx: server_tokens off.",
    "x-powered-by": "PHP: expose_php = Off di php.ini. Express: app.disable('x-powered-by').",
    "x-aspnet-version": "Tambahkan <httpRuntime enableVersionHeader=\"false\" /> di web.config.",
    "x-aspnetmvc-version": "Hapus header MvcVersion di Application_Start / konfigurasi IIS.",
    "x-generator": "Matikan modul generator di CMS (WordPress: remove_action('wp_head','wp_generator')).",
    "x-runtime": "Rails: config.server_timing = false (Rails 7+).",
    "x-debug-token": "Matikan debug/profiler di produksi (Symfony: APP_DEBUG=0).",
    "x-debug-token-link": "Matikan debug/profiler di produksi (Symfony: APP_DEBUG=0).",
}

VERSION_RE = re.compile(r"\d+\.[\d.]+")


def check_headers(res: Result, url: str) -> List[Finding]:
    findings: List[Finding] = []
    headers = res.headers
    scheme = urlparse(url).scheme.lower()

    # --- HTTPS sama sekali tidak dipakai
    if scheme == "http":
        findings.append(
            Finding(
                "TLS-00",
                "Situs berjalan di HTTP tanpa enkripsi",
                Severity.HIGH,
                "Semua trafik (password, cookie sesi, isi halaman) dikirim "
                "plaintext dan bisa dibaca siapa pun di jaringan yang sama.",
                evidence=f"URL: {url}",
                remediation="Pasang sertifikat TLS, paksa redirect 301 ke https, "
                "lalu aktifkan HSTS.",
            )
        )

    # --- header keamanan yang hilang
    for header, fid, title, severity, why, fix in SECURITY_HEADERS:
        if header == "strict-transport-security" and scheme != "https":
            continue  # HSTS hanya masuk akal kalau HTTPS sudah ada
        if header not in headers:
            findings.append(
                Finding(
                    fid,
                    title,
                    severity,
                    why,
                    evidence=f"Header '{header}' tidak ditemukan pada respons {res.status}",
                    remediation=fix,
                )
            )

    # --- CSP ada tapi lemah
    csp = headers.get("content-security-policy", "") or ""
    if csp:
        weak_tokens = [t for t in ("'unsafe-inline'", "'unsafe-eval'", " *") if t in csp]
        if weak_tokens:
            findings.append(
                Finding(
                    "HDR-06",
                    "CSP ada tetapi terlalu permisif",
                    Severity.LOW,
                    "Token " + ", ".join(weak_tokens) + " melemahkan CSP: script inline "
                    "atau eval masih bisa dieksekusi, sehingga proteksi XSS berkurang banyak.",
                    evidence=csp[:300],
                    remediation="Hapus 'unsafe-inline'/'unsafe-eval'. Gunakan nonce atau hash "
                    "untuk script yang memang perlu inline.",
                )
            )

    # --- X-Content-Type-Options ada tapi nilainya salah
    xcto = headers.get("x-content-type-options", "")
    if xcto and xcto.strip().lower() != "nosniff":
        findings.append(
            Finding(
                "HDR-07",
                "Nilai X-Content-Type-Options tidak standar",
                Severity.LOW,
                "Satu-satunya nilai yang dihormati browser adalah 'nosniff'.",
                evidence=f"X-Content-Type-Options: {xcto}",
                remediation="Ganti menjadi: X-Content-Type-Options: nosniff",
            )
        )

    # --- kebocoran informasi
    for header in LEAK_HEADERS:
        value = headers.get(header)
        if not value:
            continue
        has_version = bool(VERSION_RE.search(value))
        findings.append(
            Finding(
                f"INF-{header}",
                f"Header '{header}' membocorkan informasi",
                Severity.LOW if has_version else Severity.INFO,
                "Penyerang memakai detail versi/teknologi untuk mencari CVE yang cocok. "
                "Menyembunyikannya bukan perbaikan utama, tapi menaikkan biaya serangan.",
                evidence=f"{header}: {value}",
                remediation=LEAK_FIXES.get(
                    header,
                    "Matikan header ini di konfigurasi server/reverse proxy.",
                ),
            )
        )

    return findings


def check_cors(fetcher: Fetcher, url: str) -> List[Finding]:
    """Uji apakah server memantulkan Origin sembarang (CORS longgar).

    Caranya: kirim header Origin palsu, lihat apakah server menjawab
    Access-Control-Allow-Origin dengan nilai yang sama.
    """
    probe_origin = "https://reconkit-cors-probe.example"
    res = fetcher.get(url, headers={"Origin": probe_origin})
    if not res.ok:
        return []

    acao = (res.headers.get("access-control-allow-origin") or "").strip()
    acac = (res.headers.get("access-control-allow-credentials") or "").strip().lower() == "true"
    findings: List[Finding] = []

    if acao == probe_origin and acac:
        findings.append(
            Finding(
                "CORS-01",
                "CORS memantulkan Origin apa pun + credentials",
                Severity.HIGH,
                "Server mengizinkan origin mana pun DAN mengirim cookie. Situs jahat bisa "
                "membaca data korban yang sedang login, lalu mencurinya.",
                evidence=f"Access-Control-Allow-Origin: {acao}\n"
                f"Access-Control-Allow-Credentials: true",
                remediation="Pakai allowlist origin yang spesifik. Jangan pernah "
                "memantulkan Origin mentah saat credentials diizinkan.",
            )
        )
    elif acao == probe_origin:
        findings.append(
            Finding(
                "CORS-02",
                "CORS memantulkan Origin apa pun",
                Severity.MEDIUM,
                "Origin dari domain mana pun diterima. Kalau endpoint ini mengembalikan "
                "data sensitif, situs lain bisa membacanya (tanpa cookie tetap berbahaya "
                "untuk endpoint yang pakai token di URL).",
                evidence=f"Access-Control-Allow-Origin: {acao}",
                remediation="Ganti dengan daftar origin tetap, atau '*' hanya untuk "
                "endpoint publik yang benar-benar tanpa data sensitif.",
            )
        )
    elif acao == "*" and acac:
        findings.append(
            Finding(
                "CORS-03",
                "Konfigurasi CORS tidak valid (wildcard + credentials)",
                Severity.LOW,
                "Browser akan menolak kombinasi ini, tapi menandakan konfigurasi CORS "
                "ditulis tanpa dipahami - sering disertai celah lain.",
                evidence="Access-Control-Allow-Origin: *\n"
                "Access-Control-Allow-Credentials: true",
                remediation="Kalau butuh credentials, ganti '*' dengan origin spesifik.",
            )
        )

    return findings
