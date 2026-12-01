"""Konfigurasi bot dari environment variable.

Desain keamanan (sengaja):
  * Bot WAJIB privat: hanya user ID di TELEGRAM_ALLOWED_USERS yang dilayani.
  * Target: bisa dibebaskan total lewat RECONKIT_AUTHORIZED=1, atau dibatasi
    lewat TELEGRAM_ALLOWED_TARGETS. Kalau keduanya kosong, hanya localhost
    yang boleh dipindai.
"""

import os
from dataclasses import dataclass, field
from typing import Mapping, Optional, Set, Tuple

from ..scope import env_flag

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ConfigError(Exception):
    """Konfigurasi belum lengkap/salah."""


SETUP_HELP = """
Cara menyiapkan bot:
  1. Chat @BotFather di Telegram -> /newbot -> salin token.
  2. Di PowerShell:

       $env:TELEGRAM_BOT_TOKEN     = "123456:ABC-DEF..."
       $env:TELEGRAM_ALLOWED_USERS = "123456789"      # ID Telegram kamu
       $env:TELEGRAM_ADMIN_IDS     = "123456789"      # boleh ubah akses dari chat

  3. Jalankan: python -m reconkit.bot
  4. Kirim /start ke bot. ID kamu akan ditampilkan kalau lupa.

Target yang boleh dipindai (pilih salah satu):
  * RECONKIT_AUTHORIZED=1        -> semua domain publik boleh.
    Hanya set ini kalau kamu memang berhak atas target yang kamu pindai.
  * TELEGRAM_ALLOWED_TARGETS     -> daftar domain tertentu (lebih ketat).

Admin (TELEGRAM_ADMIN_IDS) bisa menambah/mencabut USER dari chat:
  /allow <id>   /deny <id>
"""


def _parse_ids(raw: str) -> Set[int]:
    ids: Set[int] = set()
    for chunk in raw.replace(";", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            ids.add(int(chunk))
        except ValueError:
            continue
    return ids


def _parse_targets(raw: str) -> Tuple[str, ...]:
    targets = []
    for chunk in raw.split(","):
        value = chunk.strip().lower().lstrip("*").lstrip(".")
        if not value:
            continue
        targets.append(value)
    return tuple(targets)


@dataclass
class BotConfig:
    token: str
    allowed_users: Set[int]
    allowed_targets: Tuple[str, ...] = field(default_factory=tuple)
    admin_ids: Set[int] = field(default_factory=set)
    authorized_mode: bool = False
    api_base: str = "https://api.telegram.org"
    state_file: str = "bot_state.json"
    access_file: str = "access.json"
    reports_dir: str = "reports"
    cooldown_seconds: int = 60
    scans_per_hour: int = 5
    max_paths: int = 30
    delay: float = 0.5
    timeout: float = 10.0

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "BotConfig":
        env = env or os.environ

        token = (env.get("TELEGRAM_BOT_TOKEN") or "").strip()
        if not token:
            raise ConfigError("TELEGRAM_BOT_TOKEN belum diisi.\n" + SETUP_HELP)

        allowed_users = _parse_ids(env.get("TELEGRAM_ALLOWED_USERS") or "")
        if not allowed_users:
            raise ConfigError(
                "TELEGRAM_ALLOWED_USERS belum diisi. Bot ini sengaja tidak bisa "
                "dipakai publik.\n" + SETUP_HELP
            )

        targets = _parse_targets(env.get("TELEGRAM_ALLOWED_TARGETS") or "")
        admins = _parse_ids(env.get("TELEGRAM_ADMIN_IDS") or "")
        if not admins:
            # Default: pemilik yang sudah ada di allowlist adalah admin.
            admins = set(allowed_users)

        def number(name: str, default):
            try:
                return type(default)(env.get(name) or default)
            except (TypeError, ValueError):
                return default

        return cls(
            token=token,
            allowed_users=allowed_users,
            allowed_targets=targets,
            admin_ids=admins,
            authorized_mode=env_flag("RECONKIT_AUTHORIZED", env),
            api_base=(env.get("TELEGRAM_API_BASE") or "https://api.telegram.org").rstrip("/"),
            state_file=env.get("RECONKIT_STATE_FILE") or "bot_state.json",
            access_file=env.get("RECONKIT_ACCESS_FILE") or "access.json",
            reports_dir=env.get("RECONKIT_REPORTS_DIR") or "reports",
            cooldown_seconds=number("RECONKIT_COOLDOWN", 60),
            scans_per_hour=number("RECONKIT_SCANS_PER_HOUR", 5),
            max_paths=number("RECONKIT_MAX_PATHS", 30),
            delay=float(env.get("RECONKIT_DELAY") or 0.5),
            timeout=float(env.get("RECONKIT_TIMEOUT") or 10.0),
        )

    def is_admin(self, user_id: int) -> bool:
        return user_id in self.admin_ids

    # ------------------------------------------------------------------ guards
    def can_scan_host(self, host: str) -> bool:
        host = (host or "").lower().strip("[]")
        if host in LOCAL_HOSTS:
            return True
        if self.authorized_mode:
            return True
        for allowed in self.allowed_targets:
            if host == allowed or host.endswith("." + allowed):
                return True
        return False

    def describe_targets(self) -> str:
        if self.authorized_mode:
            return "SEMUA domain publik (RECONKIT_AUTHORIZED=1)"
        if not self.allowed_targets:
            return "localhost/127.0.0.1 saja (allowlist target kosong)"
        return ", ".join(self.allowed_targets)
