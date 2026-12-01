"""Jalankan bot: `python -m reconkit.bot`."""

import sys

from .access import AccessStore
from .api import TelegramAPI, TelegramError
from .config import BotConfig, ConfigError
from .handlers import Bot


def main() -> int:
    try:
        config = BotConfig.from_env()
    except ConfigError as exc:
        print(f"[konfigurasi] {exc}", file=sys.stderr)
        return 2

    access = AccessStore.load(config.access_file)
    api = TelegramAPI(config.token, config.api_base)

    try:
        me = api.get_me()
    except TelegramError as exc:
        print(f"[telegram] token/API bermasalah: {exc}", file=sys.stderr)
        return 1

    print(f"Login sebagai @{me.get('username', '?')} (id {me.get('id', '?')})")
    print(f"Admin          : {sorted(config.admin_ids)}")
    print(f"User diizinkan : {sorted(config.allowed_users | set(access.list_users()))}")
    print(f"Mode target    : {config.describe_targets()}")
    print(f"File akses     : {config.access_file}")
    print(f"Folder laporan : {config.reports_dir}")

    if config.authorized_mode:
        print()
        print("!! MODE BEBAS AKTIF (RECONKIT_AUTHORIZED=1)")
        print("   Semua domain publik bisa dipindai oleh user yang punya akses.")
        print("   Kalau token bot bocor, orang lain ikut memakai izinmu.")
        print("   Kamu bertanggung jawab penuh atas target yang dipindai.")
        print()

    Bot(config, api, access).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
