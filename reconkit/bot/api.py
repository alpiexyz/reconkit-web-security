"""Client tipis untuk Telegram Bot API, memakai stdlib (tanpa requests).

Hanya method yang dipakai bot ini: getMe, getUpdates, sendMessage,
sendDocument.
"""

import json
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

MAX_MESSAGE = 4000  # batas Telegram 4096, sisakan ruang


class TelegramError(Exception):
    def __init__(self, description: str, retry_after: Optional[int] = None) -> None:
        super().__init__(description)
        self.description = description
        self.retry_after = retry_after


def _multipart(fields: Dict[str, Any], files: Dict[str, Tuple[str, bytes, str]]):
    """Bangun body multipart/form-data secara manual."""
    boundary = "----ReconKit" + uuid.uuid4().hex
    chunks: List[bytes] = []

    for key, value in fields.items():
        if value is None:
            continue
        chunks.append(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n'
                f"{value}\r\n"
            ).encode("utf-8")
        )

    for key, (filename, content, content_type) in files.items():
        chunks.append(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"; '
                f'filename="{filename}"\r\nContent-Type: {content_type}\r\n\r\n'
            ).encode("utf-8")
        )
        chunks.append(content)
        chunks.append(b"\r\n")

    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


class TelegramAPI:
    def __init__(self, token: str, api_base: str = "https://api.telegram.org") -> None:
        self.token = token
        self.api_base = api_base.rstrip("/")

    # ------------------------------------------------------------------ core
    def call(
        self,
        method: str,
        payload: Optional[Dict[str, Any]] = None,
        files: Optional[Dict[str, Tuple[str, bytes, str]]] = None,
        timeout: float = 40.0,
    ) -> Any:
        url = f"{self.api_base}/bot{self.token}/{method}"

        if files:
            body, content_type = _multipart(payload or {}, files)
        else:
            body = json.dumps(payload or {}).encode("utf-8")
            content_type = "application/json"

        request = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={"Content-Type": content_type, "User-Agent": "ReconKit-Bot/1.0"},
        )

        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                raise TelegramError(f"HTTP {exc.code}: {raw[:200]}")
            parameters = parsed.get("parameters") or {}
            raise TelegramError(
                parsed.get("description") or f"HTTP {exc.code}",
                parameters.get("retry_after"),
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise TelegramError(f"tidak bisa menghubungi Telegram: {exc}")

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            raise TelegramError(f"respons bukan JSON: {raw[:200]}")

        if not parsed.get("ok"):
            raise TelegramError(parsed.get("description") or "request ditolak")
        return parsed.get("result")

    # --------------------------------------------------------------- methods
    def get_me(self) -> Dict[str, Any]:
        return self.call("getMe", timeout=15)

    def get_updates(self, offset: int, timeout: int = 25) -> List[Dict[str, Any]]:
        return self.call(
            "getUpdates",
            {
                "offset": offset,
                "timeout": timeout,
                "allowed_updates": ["message"],
            },
            timeout=timeout + 15,
        )

    def send_message(self, chat_id: int, text: str) -> Any:
        if len(text) > MAX_MESSAGE:
            text = text[: MAX_MESSAGE - 20] + "\n... (dipotong)"
        return self.call(
            "sendMessage",
            {
                "chat_id": chat_id,
                "text": text,
                "disable_web_page_preview": True,
            },
        )

    def send_document(
        self,
        chat_id: int,
        filename: str,
        content: bytes,
        caption: Optional[str] = None,
    ) -> Any:
        return self.call(
            "sendDocument",
            {"chat_id": chat_id, "caption": (caption or "")[:1000]},
            files={"document": (filename, content, "text/markdown")},
            timeout=60,
        )
