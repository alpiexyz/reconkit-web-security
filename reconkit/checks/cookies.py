"""Pemeriksaan atribut cookie dari header Set-Cookie.

Tiga atribut yang paling sering jadi akar masalah:
  Secure    -> cookie tidak boleh terkirim lewat HTTP
  HttpOnly  -> JavaScript tidak boleh membaca cookie (proteksi XSS)
  SameSite  -> batasi pengiriman lintas situs (proteksi CSRF)
"""

from typing import Dict, List, Optional
from urllib.parse import urlparse

from ..models import Finding, Severity

# Nama cookie yang biasanya menyimpan sesi/login.
SESSION_HINTS = ("session", "sess", "sid", "auth", "token", "jwt", "remember", "login")


def parse_set_cookie(raw: str) -> Optional[Dict[str, object]]:
    """Parse satu baris Set-Cookie secara manual (jelas & mudah diaudit)."""
    parts = [p.strip() for p in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None

    name, _, value = parts[0].partition("=")
    name = name.strip()
    if not name:
        return None

    attrs: Dict[str, object] = {}
    for part in parts[1:]:
        if not part:
            continue
        key, _, val = part.partition("=")
        key = key.strip().lower()
        attrs[key] = val.strip() if val else True

    return {"name": name, "value": value, "attrs": attrs}


def check_cookies(raw_cookies: List[str], url: str) -> List[Finding]:
    findings: List[Finding] = []
    scheme = urlparse(url).scheme.lower()
    seen = set()

    for raw in raw_cookies:
        cookie = parse_set_cookie(raw)
        if not cookie:
            continue

        name = str(cookie["name"])
        attrs: Dict[str, object] = cookie["attrs"]  # type: ignore[assignment]

        # Cookie yang dihapus (logout) tidak perlu dinilai.
        if str(attrs.get("max-age", "")) == "0":
            continue

        key = name.lower()
        if key in seen:
            continue
        seen.add(key)

        has_secure = "secure" in attrs
        has_httponly = "httponly" in attrs
        samesite = str(attrs.get("samesite", "")).lower()
        looks_like_session = any(hint in key for hint in SESSION_HINTS)

        problems: List[str] = []
        severity = Severity.LOW

        if scheme == "https" and not has_secure:
            problems.append("tidak punya atribut Secure (bisa terkirim lewat HTTP)")
            severity = Severity.MEDIUM
        elif scheme == "http" and not has_secure:
            problems.append("dikirim lewat HTTP tanpa Secure (bisa disadap di jaringan)")
            severity = Severity.MEDIUM

        if not has_httponly:
            problems.append("tidak punya HttpOnly (bisa dibaca JavaScript saat XSS)")
            if looks_like_session:
                severity = Severity.MEDIUM

        if not samesite:
            problems.append("tidak punya SameSite (rawan CSRF)")
        elif samesite == "none" and not has_secure:
            problems.append("SameSite=None tetapi tanpa Secure (cookie akan ditolak browser modern)")
            severity = Severity.MEDIUM

        # Prefiks __Host- punya aturan ketat yang sering dilanggar.
        if name.startswith("__Host-") and (not has_secure or "domain" in attrs or attrs.get("path") != "/"):
            problems.append("prefiks __Host- dilanggar (wajib Secure, Path=/, tanpa Domain)")
            severity = Severity.MEDIUM

        if problems:
            findings.append(
                Finding(
                    f"COOKIE-{name}",
                    f"Atribut cookie '{name}' kurang aman",
                    severity,
                    "Masalah: " + "; ".join(problems) + ".",
                    evidence=raw[:300],
                    remediation="Set cookie dengan: Secure; HttpOnly; SameSite=Lax "
                    "(atau Strict untuk cookie sesi sensitif).",
                )
            )

    return findings
