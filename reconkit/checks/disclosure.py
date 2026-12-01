"""Kebijakan publik: robots.txt, sitemap.xml, security.txt.

robots.txt sering dianggap "pengaman", padahal isinya justru peta halaman
yang ingin disembunyikan. Ini contoh klasik di mana mitigasi salah arah
menjadi kebocoran informasi.
"""

from typing import List, Tuple
from urllib.parse import urljoin

from ..fetcher import Fetcher
from ..models import Finding, Severity

# Kata kunci di direktif Disallow/Allow yang biasanya menandakan area sensitif.
SUSPICIOUS_KEYWORDS = (
    "admin", "backup", "config", "private", "internal", "secret", "debug",
    "sql", ".git", "db", "staging", "test", "old", "tmp", "dev", "api/v",
)

# security.txt yang benar berisi minimal baris "Contact:".
SECURITY_TXT_PATHS = (".well-known/security.txt", "security.txt")


def parse_robots(text: str) -> List[Tuple[str, str]]:
    """Ambil pasangan (direktif, nilai) dari robots.txt."""
    entries: List[Tuple[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key in ("disallow", "allow", "sitemap", "user-agent") and value:
            entries.append((key, value))
    return entries


def suspicious_paths(entries: List[Tuple[str, str]]) -> List[str]:
    """Path di robots.txt yang 'menarik' untuk penyerang."""
    hits: List[str] = []
    for key, value in entries:
        if key not in ("disallow", "allow"):
            continue
        low = value.lower()
        if low in ("", "/"):
            continue
        if any(keyword in low for keyword in SUSPICIOUS_KEYWORDS):
            hits.append(value)
    return sorted(set(hits))


def check_disclosure(fetcher: Fetcher, base_url: str) -> List[Finding]:
    findings: List[Finding] = []
    base = base_url if base_url.endswith("/") else base_url + "/"

    # ---------------------------------------------------------- robots.txt
    robots = fetcher.get(urljoin(base, "robots.txt"))
    if robots.ok and robots.status == 200 and "disallow" in robots.text.lower():
        entries = parse_robots(robots.text)
        hits = suspicious_paths(entries)
        if hits:
            findings.append(
                Finding(
                    "DISC-01",
                    "robots.txt membocorkan path sensitif",
                    Severity.LOW,
                    "robots.txt bukan kontrol akses: siapa pun bisa membacanya, dan "
                    "justru mendapat daftar path yang 'disembunyikan'. Kalau isinya "
                    "benar-benar sensitif, ini peta masuk untuk penyerang.",
                    evidence="Path mencurigakan: " + ", ".join(hits[:10]),
                    remediation="Jangan taruh path rahasia di robots.txt. Lindungi "
                    "halaman dengan autentikasi/otorisasi, bukan dengan meminta "
                    "crawler untuk tidak mengindeksnya.",
                )
            )
        sitemaps = [value for key, value in entries if key == "sitemap"]
        if sitemaps:
            findings.append(
                Finding(
                    "DISC-02",
                    "robots.txt mengarahkan ke sitemap",
                    Severity.INFO,
                    "Sitemap mempermudah pemetaan seluruh halaman. Bukan celah, tapi "
                    "mempercepat reconnaissance - pastikan tidak memuat halaman privat.",
                    evidence="\n".join(sitemaps[:5]),
                    remediation="Pastikan sitemap hanya berisi halaman publik.",
                )
            )

    # ----------------------------------------------------------- sitemap
    sitemap = fetcher.get(urljoin(base, "sitemap.xml"))
    if sitemap.ok and sitemap.status == 200 and "<urlset" in sitemap.text.lower():
        count = sitemap.text.lower().count("<loc>")
        findings.append(
            Finding(
                "DISC-03",
                "sitemap.xml tersedia",
                Severity.INFO,
                "Peta URL publik. Berguna untuk memastikan tidak ada halaman internal "
                "yang ikut terdaftar.",
                evidence=f"{count} URL terdaftar di sitemap.xml",
                remediation="Tinjau sitemap: hapus URL yang seharusnya internal.",
            )
        )

    # -------------------------------------------------------- security.txt
    for path in SECURITY_TXT_PATHS:
        res = fetcher.get(urljoin(base, path))
        if res.ok and res.status == 200 and "contact:" in res.text.lower():
            findings.append(
                Finding(
                    "DISC-04",
                    "security.txt tersedia (positif)",
                    Severity.INFO,
                    "Situs menyediakan jalur pelaporan celah keamanan. Ini praktik "
                    "yang baik dan memudahkan peneliti melapor secara bertanggung jawab.",
                    evidence=f"/{path}\n" + " ".join(res.text.split())[:200],
                    remediation="Tidak perlu diperbaiki. Pastikan kontaknya aktif.",
                )
            )
            break

    return findings
