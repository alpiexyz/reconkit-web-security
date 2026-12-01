"""Mesin scan: satu pintu masuk untuk CLI dan bot Telegram.

Semua logika "apa yang dijalankan dan dalam urutan apa" ada di sini, supaya
CLI dan bot tidak pernah beda perilaku.
"""

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlparse, urlunparse

from .checks import (
    cookies,
    disclosure,
    errors,
    fingerprint,
    framing,
    headers,
    methods,
    paths,
    redirects,
    tls,
)
from .fetcher import DEFAULT_UA, Fetcher
from .models import Finding
from .report import build_payload
from .scope import ScopeError, enforce_scope, normalize_target

ALL_CHECKS: List[str] = [
    "headers",
    "cookies",
    "cors",
    "framing",
    "tls",
    "redirects",
    "methods",
    "paths",
    "disclosure",
    "errors",
    "fingerprint",
]

CHECK_LABELS: Dict[str, str] = {
    "headers": "Header keamanan & info bocor",
    "cookies": "Atribut cookie",
    "cors": "Konfigurasi CORS",
    "framing": "Clickjacking (XFO/CSP)",
    "tls": "Sertifikat & protokol TLS",
    "redirects": "Redirect, HTTPS, open redirect",
    "methods": "Metode HTTP (TRACE/PUT)",
    "paths": "Path & file sensitif",
    "disclosure": "robots.txt, sitemap, security.txt",
    "errors": "Pesan error & directory listing",
    "fingerprint": "Deteksi teknologi",
}


@dataclass
class ScanResult:
    target: str
    final_url: str = ""
    scope: Dict[str, Any] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    tech: List[str] = field(default_factory=list)
    tls_info: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    duration: float = 0.0
    requests: int = 0
    error: Optional[str] = None
    error_kind: Optional[str] = None
    payload: Dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.error is None

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity.value == severity)


def _swap_scheme(url: str, scheme: str) -> str:
    return urlunparse(urlparse(url)._replace(scheme=scheme))


def _same_site(first: str, second: str) -> bool:
    """True kalau dua host masih satu situs (www vs apex), bukan domain lain.

    Dipakai sebelum mengikuti 'host kanonik': jangan sampai redirect ke domain
    pihak ketiga membuat kita memindai host di luar izin.
    """
    first = (first or "").lower().strip(".")
    second = (second or "").lower().strip(".")
    if not first or not second:
        return False
    return (
        first == second
        or first.endswith("." + second)
        or second.endswith("." + first)
    )


def _looks_like_cert_error(message: Optional[str]) -> bool:
    text = (message or "").upper()
    return "CERTIFICATE" in text or "SSL" in text


def run_scan(
    raw_target: str,
    *,
    checks: Sequence[str] = ALL_CHECKS,
    timeout: float = 10.0,
    delay: float = 0.4,
    verify_tls: bool = True,
    user_agent: str = DEFAULT_UA,
    max_paths: int = 45,
    have_permission: bool = False,
    allow_private: bool = False,
    auto: bool = False,
    insecure_fallback: bool = False,
    on_log: Optional[Callable[[str], None]] = None,
) -> ScanResult:
    """Jalankan seluruh pemeriksaan. Tidak pernah melempar exception ke caller:
    kegagalan di satu modul dicatat di `notes`, bukan menghentikan scan."""

    def log(message: str) -> None:
        if on_log:
            on_log(message)

    started = time.monotonic()
    result = ScanResult(target=raw_target)
    explicit_scheme = "://" in (raw_target or "")

    # ------------------------------------------------------------- 1. scope
    try:
        target = normalize_target(raw_target)
        scope = enforce_scope(
            target, have_permission=have_permission, allow_private=allow_private
        )
    except ScopeError as exc:
        result.error = str(exc)
        result.error_kind = "scope"
        result.duration = time.monotonic() - started
        return result

    selected = [c for c in checks if c in ALL_CHECKS]
    fetcher = Fetcher(
        timeout=timeout,
        delay=max(delay, 0.0),
        verify_tls=verify_tls,
        user_agent=user_agent,
    )

    # ------------------------------------------------ 2. target autodeteksi
    log(f"GET {target}")
    main_res = fetcher.get(target)

    if not main_res.ok and auto and not explicit_scheme and target.startswith("https://"):
        alternative = _swap_scheme(target, "http")
        log(f"HTTPS gagal, mencoba {alternative}")
        alternative_res = fetcher.get(alternative)
        if alternative_res.ok:
            target, main_res = alternative, alternative_res
            result.notes.append(
                "HTTPS tidak bisa dihubungi pada percobaan pertama; scan memakai HTTP. "
                "Itu sendiri temuan (lihat TLS-00)."
            )

    if not main_res.ok and insecure_fallback and _looks_like_cert_error(main_res.error):
        log("sertifikat bermasalah, melanjutkan tanpa verifikasi (read-only)")
        fetcher = Fetcher(
            timeout=timeout,
            delay=max(delay, 0.0),
            verify_tls=False,
            user_agent=user_agent,
        )
        main_res = fetcher.get(target)
        result.notes.append(
            "Sertifikat TLS tidak valid. Scan dilanjutkan tanpa verifikasi agar "
            "pemeriksaan lain tetap berjalan - jangan kirim data sensitif ke target ini."
        )

    if not main_res.ok:
        result.error = main_res.error or "tidak bisa terhubung ke target"
        result.error_kind = "connection"
        result.duration = time.monotonic() - started
        result.requests = fetcher.count
        return result

    # --------------------------------------------- 3. host kanonik (www/dll)
    final_parsed = urlparse(main_res.url)
    original_parsed = urlparse(target)
    if (
        auto
        and final_parsed.netloc
        and final_parsed.netloc.lower() != original_parsed.netloc.lower()
    ):
        if not _same_site(final_parsed.hostname or "", original_parsed.hostname or ""):
            result.notes.append(
                f"Target mengalihkan ke host lain ({final_parsed.netloc}); host itu "
                "tidak diikuti supaya scan tetap di dalam scope."
            )
        else:
            canonical = urlunparse(
                final_parsed._replace(
                    path=original_parsed.path or "/",
                    params="",
                    query="",
                    fragment="",
                )
            )
            try:
                scope = enforce_scope(
                    canonical, have_permission=have_permission, allow_private=allow_private
                )
            except ScopeError as exc:
                result.error = f"redirect keluar dari scope yang diizinkan: {exc}"
                result.duration = time.monotonic() - started
                return result
            result.notes.append(
                f"Host dialihkan ke {final_parsed.netloc}; pemeriksaan memakai host tersebut."
            )
            target = canonical

    result.target = target
    result.final_url = main_res.url
    result.scope = scope

    # ------------------------------------------------------ 4. jalankan cek
    def run(name: str, function: Callable[[], List[Finding]]) -> None:
        if name not in selected:
            return
        log(f"memeriksa {name}")
        try:
            result.findings.extend(function())
        except Exception as exc:  # modul rusak tidak boleh membunuh seluruh scan
            result.notes.append(f"modul '{name}' gagal: {type(exc).__name__}: {exc}")

    run("headers", lambda: headers.check_headers(main_res, target))
    run("cookies", lambda: cookies.check_cookies(main_res.set_cookies, target))
    run("cors", lambda: headers.check_cors(fetcher, target))
    run("framing", lambda: framing.check_framing(main_res, target))
    run("redirects", lambda: redirects.check_redirects(fetcher, target))
    run("methods", lambda: methods.check_methods(fetcher, target))

    if "tls" in selected:
        parsed = urlparse(target)
        if parsed.scheme == "https" and parsed.hostname:
            log("memeriksa tls")
            try:
                tls_findings, tls_info = tls.check_tls(
                    parsed.hostname, parsed.port or 443, timeout
                )
                result.findings.extend(tls_findings)
                result.tls_info = tls_info
            except Exception as exc:
                result.notes.append(f"modul 'tls' gagal: {type(exc).__name__}: {exc}")
        else:
            result.notes.append("Target bukan HTTPS, pemeriksaan TLS dilewati.")

    run("paths", lambda: paths.check_paths(fetcher, target, max_paths=max_paths, log=log))
    run("disclosure", lambda: disclosure.check_disclosure(fetcher, target))
    run("errors", lambda: errors.check_errors(fetcher, target))

    if "fingerprint" in selected:
        log("mendeteksi teknologi")
        try:
            result.findings.extend(fingerprint.check_fingerprint(main_res))
            result.tech = fingerprint.detect(main_res)
        except Exception as exc:
            result.notes.append(f"modul 'fingerprint' gagal: {type(exc).__name__}: {exc}")

    # ---------------------------------------------------------- 5. rangkum
    result.findings.sort(key=lambda f: (f.severity.rank, f.id))
    result.duration = time.monotonic() - started
    result.requests = fetcher.count
    result.payload = build_payload(
        target=target,
        scope_info=scope,
        findings=result.findings,
        tech=result.tech,
        tls_info=result.tls_info,
        duration=result.duration,
        requests_made=result.requests,
    )
    result.payload["notes"] = list(result.notes)
    return result
