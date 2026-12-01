"""Fingerprinting ringan: menebak teknologi dari header, cookie, dan body.

Tujuannya bukan "menembak CVE", tapi memberi konteks: kalau kamu tahu
target pakai WordPress 6.2, kamu tahu harus baca advisory yang mana.
"""

import re
from typing import List, Set

from ..fetcher import Result
from ..models import Finding, Severity

GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.IGNORECASE
)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

# (nama teknologi, penanda di body)
BODY_MARKERS = [
    ("WordPress", ("/wp-content/", "/wp-includes/", "wp-json")),
    ("Drupal", ("drupal.settings", "sites/default/files", "/core/misc/drupal")),
    ("Joomla", ("/media/system/js/", "option=com_")),
    ("Laravel", ("laravel", "csrf-token")),
    ("Django", ("csrfmiddlewaretoken",)),
    ("Next.js", ("__next_data__", "/_next/static/")),
    ("React", ("data-reactroot", "react-dom")),
    ("Vue.js", ("data-v-", "vue.min.js")),
    ("Angular", ("ng-version=", "ng-app=")),
    ("Bootstrap", ("bootstrap.min.css", "bootstrap.bundle")),
    ("jQuery", ("jquery.min.js", "jquery-")),
    ("Cloudflare", ("__cf_bm", "cf-browser-verification")),
]

COOKIE_MARKERS = [
    ("WordPress", ("wordpress_", "wp-settings")),
    ("PHP", ("phpsessid",)),
    ("Laravel", ("laravel_session", "xsrf-token")),
    ("Django", ("csrftoken", "django_language")),
    ("ASP.NET", ("asp.net_sessionid", ".aspxauth")),
    ("Rails", ("_rails", "_session_id")),
    ("Java", ("jsessionid",)),
]


def detect(res: Result) -> List[str]:
    tech: Set[str] = set()
    headers = res.headers
    body = res.text.lower()

    server = headers.get("server")
    if server:
        tech.add(f"Web server: {server}")

    powered = headers.get("x-powered-by")
    if powered:
        tech.add(f"X-Powered-By: {powered}")

    infra = {
        "cf-ray": "Cloudflare",
        "x-vercel-id": "Vercel",
        "x-amz-cf-id": "AWS CloudFront",
        "x-azure-ref": "Azure Front Door",
        "x-github-request-id": "GitHub Pages",
        "x-fastly-request-id": "Fastly",
        "x-sucuri-id": "Sucuri WAF",
    }
    for header, name in infra.items():
        if headers.get(header):
            tech.add(f"CDN/WAF: {name}")

    for name, markers in BODY_MARKERS:
        if any(marker in body for marker in markers):
            tech.add(name)

    cookie_blob = " ".join(res.set_cookies).lower()
    for name, markers in COOKIE_MARKERS:
        if any(marker in cookie_blob for marker in markers):
            tech.add(name)

    match = GENERATOR_RE.search(res.text)
    if match:
        tech.add(f"Generator: {match.group(1).strip()}")

    title = TITLE_RE.search(res.text)
    if title:
        clean = " ".join(title.group(1).split())[:80]
        if clean:
            tech.add(f"Judul halaman: {clean}")

    return sorted(tech)


def check_fingerprint(res: Result) -> List[Finding]:
    tech = detect(res)
    if not tech:
        return []
    return [
        Finding(
            "FP-01",
            "Teknologi yang terdeteksi",
            Severity.INFO,
            "Ini bukan celah, tapi konteks. Cocokkan daftar ini dengan advisory "
            "keamanan versi terkait, dan pastikan komponen usang sudah di-update.",
            evidence="\n".join(tech),
            remediation="Sembunyikan versi bila memungkinkan dan rutin update dependency.",
        )
    ]
