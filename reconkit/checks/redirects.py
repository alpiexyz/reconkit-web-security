"""Redirect: pemaksaan HTTPS, rantai redirect, dan open redirect.

Open redirect adalah celah sederhana tapi sering dipakai untuk phishing:
tautan resmi `situs-kita.com/login?next=https://situs-palsu.com` membuat
korban percaya karena domainnya benar.
"""

from typing import List, Optional
from urllib.parse import quote, urljoin, urlparse

from ..fetcher import Fetcher
from ..models import Finding, Severity

OPEN_REDIRECT_PARAMS = ("next", "url", "redirect", "return", "returnUrl", "continue", "dest")
PROBE_URL = "https://reconkit-open-redirect.example/"


def is_external_redirect(location: str, base_url: str) -> bool:
    """True kalau Location menunjuk ke domain probe (bukan domain target)."""
    if not location:
        return False
    absolute = urljoin(base_url, location)
    host = (urlparse(absolute).hostname or "").lower()
    return host == "reconkit-open-redirect.example"


def check_redirects(fetcher: Fetcher, url: str) -> List[Finding]:
    findings: List[Finding] = []
    parsed = urlparse(url)
    host = parsed.hostname or ""

    # --------------------------------------------- 1. HTTP harus ke HTTPS
    if parsed.scheme == "https" and parsed.port in (None, 443):
        http_url = f"http://{host}/"
        res = fetcher.request("GET", http_url, follow_redirects=False)
        if res.ok:
            location = res.headers.get("location", "") or ""
            if res.status in (301, 302, 307, 308):
                if location.lower().startswith("https://"):
                    pass  # benar
                elif location.startswith("http://"):
                    findings.append(
                        Finding(
                            "RED-01",
                            "Redirect HTTP tidak naik ke HTTPS",
                            Severity.MEDIUM,
                            "Versi HTTP mengarahkan ke HTTP lagi, jadi user bisa "
                            "terjebak di koneksi tanpa enkripsi.",
                            evidence=f"HTTP {res.status} -> Location: {location}",
                            remediation="Arahkan selalu ke https:// (301) dan aktifkan HSTS.",
                        )
                    )
            elif res.status == 200 and len(res.text) > 0:
                findings.append(
                    Finding(
                        "RED-02",
                        "Versi HTTP masih melayani konten",
                        Severity.MEDIUM,
                        "Halaman bisa diakses lewat HTTP tanpa dialihkan. Cookie bisa "
                        "bocor dan konten bisa diubah di tengah jalan (MITM).",
                        evidence=f"GET {http_url} -> HTTP 200 ({len(res.text)} byte)",
                        remediation="Redirect 301 semua trafik HTTP ke HTTPS di level server "
                        "(bukan hanya di aplikasi).",
                    )
                )

    # -------------------------------------------------- 2. rantai redirect
    chain = fetcher.get(url)
    if chain.ok and len(chain.history) > 3:
        findings.append(
            Finding(
                "RED-03",
                "Rantai redirect terlalu panjang",
                Severity.LOW,
                f"{len(chain.history)} lompatan redirect. Memperlambat halaman dan "
                "menyulitkan audit; sering menandakan konfigurasi berlapis yang salah.",
                evidence=" -> ".join(chain.history[:6]),
                remediation="Rapikan aturan redirect agar maksimal 1-2 lompatan.",
            )
        )
    if chain.ok and any(
        urlparse(step).scheme == "http" for step in chain.history
    ) and parsed.scheme == "https":
        findings.append(
            Finding(
                "RED-04",
                "Redirect menurunkan HTTPS ke HTTP",
                Severity.HIGH,
                "Di tengah rantai redirect, koneksi turun ke HTTP. Bagian itu bisa "
                "disadap atau dimodifikasi (SSL-strip).",
                evidence=" -> ".join(chain.history[:6]),
                remediation="Pastikan setiap langkah redirect memakai https://.",
            )
        )

    # ----------------------------------------------------- 3. open redirect
    for param in OPEN_REDIRECT_PARAMS:
        separator = "&" if "?" in url else "?"
        probe = f"{url}{separator}{param}={quote(PROBE_URL, safe='')}"
        res = fetcher.request("GET", probe, follow_redirects=False)
        if not res.ok:
            continue
        location = res.headers.get("location", "") or ""
        if res.status in (301, 302, 303, 307, 308) and is_external_redirect(location, url):
            findings.append(
                Finding(
                    "RED-05",
                    "Open redirect terdeteksi",
                    Severity.HIGH,
                    f"Parameter '{param}' menerima URL eksternal dan langsung "
                    "mengalihkan ke sana. Domain resmi bisa disalahgunakan untuk "
                    "phishing dan mencuri token (mis. OAuth callback).",
                    evidence=f"GET {probe}\nHTTP {res.status} -> Location: {location}",
                    remediation="Hanya izinkan path relatif, atau validasi tujuan "
                    "terhadap allowlist domain sendiri.",
                )
            )
            break

    return findings
