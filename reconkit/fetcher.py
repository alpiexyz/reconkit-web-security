"""HTTP client kecil di atas urllib (stdlib, tanpa dependency).

Fitur yang penting untuk tool seperti ini:
  * rate limit (jeda antar request) supaya tidak membanjiri server,
  * batas ukuran body (jangan sampai RAM habis karena file 2 GB),
  * tidak error saat server balas 4xx/5xx (di sini status itu justru data),
  * Set-Cookie mentah tetap terbaca (CookieJar akan menyembunyikannya).
"""

import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email.message import Message
from typing import Dict, List, Optional

DEFAULT_UA = "ReconKit/1.0 (educational; authorized targets only)"


@dataclass
class Result:
    """Hasil satu request. status == 0 artinya gagal konek (lihat error)."""

    method: str
    url: str
    status: int = 0
    headers: Message = field(default_factory=Message)
    text: str = ""
    elapsed: float = 0.0
    history: List[str] = field(default_factory=list)
    set_cookies: List[str] = field(default_factory=list)
    error: Optional[str] = None
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None


class _RedirectRecorder(urllib.request.HTTPRedirectHandler):
    """Redirect handler yang mencatat tujuan redirect (untuk laporan)."""

    max_redirections = 5

    def __init__(self, sink: List[str]) -> None:
        super().__init__()
        self._sink = sink

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._sink.append(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Jangan ikuti redirect; biarkan 3xx muncul sebagai HTTPError.

    Dipakai saat memeriksa open redirect: kita butuh melihat header Location
    mentah, bukan halaman tujuan.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Fetcher:
    def __init__(
        self,
        timeout: float = 10.0,
        delay: float = 0.4,
        verify_tls: bool = True,
        user_agent: str = DEFAULT_UA,
        max_bytes: int = 512_000,
    ) -> None:
        self.timeout = timeout
        self.delay = delay
        self.verify_tls = verify_tls
        self.user_agent = user_agent
        self.max_bytes = max_bytes
        self.count = 0
        self._last_call = 0.0
        self.history: List[str] = []

        ctx = ssl.create_default_context()
        if verify_tls:
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            # Ini sengaja: kita tetap mau "lihat" sertifikat yang rusak.
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._ctx = ctx

        self.opener = urllib.request.build_opener(
            _RedirectRecorder(self.history),
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPHandler(),
            # Abaikan proxy dari environment variable, biar hasil konsisten.
            urllib.request.ProxyHandler({}),
        )
        self.no_redirect_opener = urllib.request.build_opener(
            _NoRedirect(),
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPHandler(),
            urllib.request.ProxyHandler({}),
        )

    # ------------------------------------------------------------------ util
    def _throttle(self) -> None:
        gap = self.delay - (time.monotonic() - self._last_call)
        if gap > 0:
            time.sleep(gap)
        self._last_call = time.monotonic()

    @staticmethod
    def _decode(body: bytes, headers: Message) -> str:
        encodings = []
        try:
            encodings.append(headers.get_content_charset())
        except Exception:
            pass
        encodings += ["utf-8", "latin-1"]
        for enc in encodings:
            if not enc:
                continue
            try:
                return body.decode(enc, errors="replace")
            except LookupError:
                continue
        return body.decode("utf-8", errors="replace")

    @staticmethod
    def _set_cookies(headers: Message) -> List[str]:
        try:
            return list(headers.get_all("Set-Cookie") or [])
        except AttributeError:
            value = headers.get("Set-Cookie")
            return [value] if value else []

    # --------------------------------------------------------------- request
    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
        follow_redirects: bool = True,
    ) -> Result:
        self._throttle()
        self.count += 1
        self.history = []

        req_headers = {
            "User-Agent": self.user_agent,
            "Accept": "*/*",
            # Penting: tanpa ini urllib tidak bisa decompress gzip.
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if headers:
            req_headers.update(headers)

        method = method.upper()
        request = urllib.request.Request(url, method=method, headers=req_headers)
        opener = self.opener if follow_redirects else self.no_redirect_opener
        started = time.monotonic()

        try:
            with opener.open(request, timeout=timeout or self.timeout) as resp:
                body = resp.read(self.max_bytes + 1)
                truncated = len(body) > self.max_bytes
                return Result(
                    method=method,
                    url=resp.geturl(),
                    status=resp.status,
                    headers=resp.headers,
                    text=self._decode(body[: self.max_bytes], resp.headers),
                    elapsed=time.monotonic() - started,
                    history=list(self.history),
                    set_cookies=self._set_cookies(resp.headers),
                    truncated=truncated,
                )
        except urllib.error.HTTPError as exc:
            # 4xx/5xx bukan kegagalan tool, tapi data yang kita butuhkan.
            body = b""
            try:
                body = exc.read(self.max_bytes + 1)
            except Exception:
                pass
            return Result(
                method=method,
                url=exc.geturl() or url,
                status=exc.code,
                headers=exc.headers or Message(),
                text=self._decode(body[: self.max_bytes], exc.headers or Message()),
                elapsed=time.monotonic() - started,
                history=list(self.history),
                set_cookies=self._set_cookies(exc.headers or Message()),
                truncated=len(body) > self.max_bytes,
            )
        except (urllib.error.URLError, socket.timeout, ssl.SSLError, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", exc)
            return Result(
                method=method,
                url=url,
                elapsed=time.monotonic() - started,
                history=list(self.history),
                error=f"{type(exc).__name__}: {reason}",
            )

    def get(self, url: str, **kwargs) -> Result:
        return self.request("GET", url, **kwargs)
