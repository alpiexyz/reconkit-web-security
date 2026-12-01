"""Error handling: stack trace, pesan SQL, dan directory listing.

Ini salah satu kebocoran paling sering di aplikasi nyata: server mengirim
detail internal (path file, query SQL, versi framework) ke user biasa.
Read-only: kita hanya mengirim input yang tidak valid, tidak mengeksploitasi.

Ukuran yang dipakai: pola khas pesan error framework/database.
"""

import secrets
from typing import List, Tuple
from urllib.parse import quote, urljoin

from ..fetcher import Fetcher
from ..models import Finding, Severity

# (label, pola yang dicari di body)
MARKERS: List[Tuple[str, str]] = [
    ("Python traceback", "Traceback (most recent call last)"),
    ("Django debug page", "You're seeing this error because you have <code>DEBUG = True</code>"),
    ("Django debug page", "DEBUG_PROPAGATE_EXCEPTIONS"),
    ("Flask/Werkzeug debugger", "Werkzeug Debugger"),
    ("Laravel Whoops", "Whoops! There was an error"),
    ("Laravel Whoops", "Whoops, looks like something went wrong"),
    ("Java stack trace", "at org.springframework"),
    ("Java stack trace", "at java.base/"),
    ("Java exception", "java.lang.NullPointerException"),
    ("MySQL error", "You have an error in your SQL syntax"),
    ("SQLSTATE", "SQLSTATE["),
    ("Oracle error", "ORA-0"),
    ("MSSQL error", "Microsoft OLE DB Provider"),
    ("MSSQL error", "System.Data.SqlClient"),
    (".NET stack trace", "System.NullReferenceException"),
    (".NET stack trace", "Microsoft .NET Framework"),
    ("PHP fatal error", "Fatal error:"),
    ("PHP warning", "Warning: mysqli_"),
    ("PHP warning", "Warning: pg_connect"),
    ("Ruby on Rails debug", "Rails.root:"),
    ("Generic stack trace", "stack trace:"),
    ("Debug mode aktif", "Debug mode is on"),
    ("Xdebug aktif", "xdebug"),
    ("Path internal bocor", "/var/www/"),
    ("Path internal bocor", "C:\\inetpub\\"),
]

# Input tidak valid yang dikirim. Bukan eksploit, cuma memancing error page.
PROBES = [
    ("/reconkit-probe-" + "x" * 8, "path acak"),
    ("/?id=%27", "kutip tunggal (pemancing error SQL)"),
    ("/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "tag script (pemancing error XSS)"),
]


def find_markers(text: str) -> List[Tuple[str, str, str]]:
    """Kembalikan (label, pola, potongan konteks) untuk setiap marker yang cocok."""
    hits: List[Tuple[str, str, str]] = []
    lowered = text.lower()
    for label, pattern in MARKERS:
        index = lowered.find(pattern.lower())
        if index == -1:
            continue
        context = " ".join(text[max(0, index - 40): index + 120].split())
        hits.append((label, pattern, context))
    return hits


def check_errors(fetcher: Fetcher, base_url: str) -> List[Finding]:
    findings: List[Finding] = []
    base = base_url if base_url.endswith("/") else base_url + "/"
    random_probe = "/reconkit-probe-" + secrets.token_hex(4)

    # ------------------------------------------------- directory listing
    listing = fetcher.get(urljoin(base, random_probe.lstrip("/")))
    if listing.ok and "<title>index of /" in listing.text.lower():
        findings.append(
            Finding(
                "ERR-01",
                "Directory listing aktif",
                Severity.MEDIUM,
                "Server menampilkan daftar isi folder. Penyerang bisa melihat file "
                "yang seharusnya tidak diketahui (backup, konfigurasi, upload user).",
                evidence=f"HTTP {listing.status} pada path acak, judul 'Index of /'",
                remediation="Matikan autoindex: nginx `autoindex off;`, "
                "Apache `Options -Indexes`.",
            )
        )

    # --------------------------------------------------- verbose error pages
    for path, description in PROBES:
        res = fetcher.get(urljoin(base, path.lstrip("/")))
        if not res.ok or res.status >= 500 and not res.text:
            continue

        hits = find_markers(res.text)
        if hits:
            label, pattern, context = hits[0]
            findings.append(
                Finding(
                    "ERR-02",
                    f"Pesan error internal terbuka ({label})",
                    Severity.HIGH,
                    "Aplikasi mengirim detail internal ke pengguna: nama file, query "
                    "SQL, atau stack trace. Ini mempermudah penyerang memetakan kode "
                    "dan menemukan celah lanjutan (SQL injection, path traversal).",
                    evidence=f"Probe: {description} -> HTTP {res.status}\n"
                    f"Pola: {pattern}\nKonteks: {context[:220]}",
                    remediation="Matikan mode debug di produksi (DEBUG=False, APP_DEBUG=0, "
                    "display_errors=Off) dan tampilkan halaman error generik.",
                )
            )
            break

        if res.status >= 500:
            findings.append(
                Finding(
                    "ERR-03",
                    "Input tidak valid memicu error 500",
                    Severity.LOW,
                    f"Request '{description}' membuat server error. Input tidak "
                    "divalidasi dengan benar dan bisa jadi celah (SQLi/path traversal) "
                    "yang belum ketahuan.",
                    evidence=f"Probe: {description} -> HTTP {res.status}",
                    remediation="Validasi input dan tangani error tanpa membocorkan detail.",
                )
            )

    return findings
