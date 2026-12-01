"""Clickjacking: apakah halaman boleh ditanam di iframe situs lain?

Dua header yang relevan (salah satu cukup):
  Content-Security-Policy: frame-ancestors 'self'
  X-Frame-Options: DENY | SAMEORIGIN

Tanpa keduanya, penyerang bisa menaruh halaman target di iframe transparan
dan menipu user menekan tombol yang tidak dia lihat (clickjacking).
"""

from typing import List, Optional
from urllib.parse import urlparse

from ..fetcher import Result
from ..models import Finding, Severity


def evaluate(csp: str, xfo: str) -> Optional[Finding]:
    """Fungsi murni: mudah dites tanpa jaringan."""
    has_frame_ancestors = "frame-ancestors" in (csp or "").lower()
    xfo = (xfo or "").strip().upper()

    if has_frame_ancestors:
        return None  # CSP sudah mengatur, XFO opsional

    if not xfo:
        return Finding(
            "FRM-01",
            "Proteksi clickjacking tidak ada",
            Severity.MEDIUM,
            "Tidak ada X-Frame-Options maupun CSP frame-ancestors. Halaman bisa "
            "ditanam di iframe situs penyerang dan dipakai untuk menipu klik user.",
            evidence="X-Frame-Options: (tidak ada)\nCSP frame-ancestors: (tidak ada)",
            remediation="Tambahkan salah satu: X-Frame-Options: DENY, atau "
            "Content-Security-Policy: frame-ancestors 'self'.",
        )

    if xfo.startswith("ALLOW-FROM"):
        return Finding(
            "FRM-02",
            "X-Frame-Options memakai ALLOW-FROM (usang)",
            Severity.LOW,
            "ALLOW-FROM tidak didukung browser modern, jadi proteksinya tidak jalan "
            "sama sekali di Chrome/Firefox.",
            evidence=f"X-Frame-Options: {xfo}",
            remediation="Ganti dengan CSP: frame-ancestors 'self' https://situs-yang-boleh.",
        )

    if xfo not in ("DENY", "SAMEORIGIN"):
        return Finding(
            "FRM-03",
            "Nilai X-Frame-Options tidak valid",
            Severity.LOW,
            "Nilai yang tidak dikenal diabaikan browser, sehingga proteksi clickjacking "
            "tidak aktif.",
            evidence=f"X-Frame-Options: {xfo}",
            remediation="Gunakan DENY atau SAMEORIGIN.",
        )

    return None


def check_framing(res: Result, url: str) -> List[Finding]:
    finding = evaluate(
        res.headers.get("content-security-policy", "") or "",
        res.headers.get("x-frame-options", "") or "",
    )
    return [finding] if finding else []
