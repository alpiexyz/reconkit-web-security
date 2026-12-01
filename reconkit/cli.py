"""Entry point CLI: `python -m reconkit https://target`."""

import argparse
import os
import sys
from datetime import datetime
from typing import Optional, Sequence
from urllib.parse import urlparse

from . import __version__
from .fetcher import DEFAULT_UA
from .report import (
    Style,
    enable_windows_ansi,
    print_report,
    write_json,
    write_markdown,
)
from .scanner import ALL_CHECKS, CHECK_LABELS, run_scan
from .scope import authorized_by_env

BANNER = r"""
  ____                       _  ___ _
 |  _ \ ___  ___ ___  _ __  | |/ (_) |_
 | |_) / _ \/ __/ _ \| '_ \ | ' /| | __|
 |  _ <  __/ (_| (_) | | | || . \| | |_
 |_| \_\___|\___\___/|_| |_||_|\_\_|\__|   v{version}
 Pemeriksaan keamanan web untuk belajar - hanya untuk target yang kamu miliki.
"""

LEGAL = """
------------------------------------------------------------
 SEBELUM LANJUT, BACA INI:
 1. Memindai sistem tanpa izin bisa dipidana (UU ITE Pasal 30
    di Indonesia, CFAA di AS, Computer Misuse Act di UK).
 2. "Publik" bukan berarti "boleh diuji". Punya izin tertulis
    atau target milik sendiri.
 3. Untuk latihan, pakai lab resmi yang memang sengaja rentan:
    DVWA, OWASP Juice Shop, PortSwigger Web Security Academy,
    atau container lokal di mesinmu.
------------------------------------------------------------
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconkit",
        description="Pemeriksaan keamanan web (read-only) untuk belajar.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Contoh:\n"
        "  python -m reconkit http://127.0.0.1:8080\n"
        "  set RECONKIT_AUTHORIZED=1  (sekali, semua target publik boleh)\n"
        "  python -m reconkit https://contoh.example --auto\n"
        "  python -m reconkit https://contoh.example --authorized --checks headers,cors,tls\n",
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="URL target, misal https://example.com",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="nyatakan berhak atas target apa pun (sama dengan RECONKIT_AUTHORIZED=1)",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="izinkan target yang resolve ke IP privat (untuk lab/VM sendiri)",
    )
    parser.add_argument(
        "--auto",
        action="store_true",
        help="mode otomatis: tebak http/https, ikuti host kanonik, simpan laporan",
    )
    parser.add_argument(
        "--checks",
        default=",".join(ALL_CHECKS),
        help=f"daftar pemeriksaan, dipisah koma (default: semua {len(ALL_CHECKS)} modul)",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="timeout per request (detik)")
    parser.add_argument(
        "--delay",
        type=float,
        default=0.4,
        help="jeda antar request (detik). Jangan dikecilkan tanpa alasan.",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="jangan verifikasi sertifikat TLS (dipakai kalau sertifikat target rusak)",
    )
    parser.add_argument("--user-agent", default=None, help="override User-Agent")
    parser.add_argument("--max-paths", type=int, default=45, help="batas jumlah path yang dicek")
    parser.add_argument("--json", dest="json_path", help="simpan hasil ke file JSON")
    parser.add_argument("--md", dest="md_path", help="simpan laporan ke file Markdown")
    parser.add_argument("--no-color", action="store_true", help="matikan warna ANSI")
    parser.add_argument("--quiet", action="store_true", help="sembunyikan banner & progress")
    parser.add_argument("--list-checks", action="store_true", help="tampilkan daftar modul lalu keluar")
    parser.add_argument("--version", action="version", version=f"ReconKit {__version__}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    color_enabled = (not args.no_color) and enable_windows_ansi()
    style = Style(color_enabled)

    if args.list_checks:
        print("Modul pemeriksaan:")
        for name in ALL_CHECKS:
            print(f"  {name:<12} {CHECK_LABELS.get(name, '')}")
        return 0

    if not args.target:
        build_parser().error("target wajib diisi (atau pakai --list-checks)")

    if not args.quiet:
        print(BANNER.format(version=__version__))
        print(LEGAL)

    selected = [c.strip().lower() for c in args.checks.split(",") if c.strip()]
    unknown = [c for c in selected if c not in ALL_CHECKS]
    if unknown:
        print(f"[error] pemeriksaan tidak dikenal: {', '.join(unknown)}", file=sys.stderr)
        print(f"        pilihan yang ada: {', '.join(ALL_CHECKS)}", file=sys.stderr)
        return 2

    def log(message: str) -> None:
        if not args.quiet:
            print(style.dim(f"  -> {message}"), flush=True)

    if args.auto and not args.quiet:
        print(style.dim(" [i] mode otomatis: deteksi skema, host kanonik, dan simpan laporan."))

    authorized = args.authorized or authorized_by_env()

    result = run_scan(
        args.target,
        checks=selected,
        timeout=args.timeout,
        delay=args.delay,
        verify_tls=not args.insecure,
        user_agent=args.user_agent or DEFAULT_UA,
        max_paths=args.max_paths,
        have_permission=authorized,
        allow_private=args.allow_private or authorized,
        auto=args.auto,
        insecure_fallback=args.auto,
        on_log=log,
    )

    if not result.ok:
        print(f"[gagal] {result.error}", file=sys.stderr)
        if result.error_kind == "connection" and not args.insecure:
            if "CERTIFICATE" in (result.error or "").upper():
                print(
                    "        sertifikat target bermasalah (itu sendiri temuan penting).\n"
                    "        ingin tetap memeriksa? tambahkan --insecure, atau pakai --auto.",
                    file=sys.stderr,
                )
        return 2 if result.error_kind == "scope" else 1

    print_report(
        target=result.target,
        scope_info=result.scope,
        findings=result.findings,
        tech=result.tech,
        duration=result.duration,
        requests_made=result.requests,
        style=style,
        notes=result.notes,
    )

    # Tentukan path laporan. Mode --auto menyimpan otomatis ke reports/.
    json_path = args.json_path
    md_path = args.md_path
    if args.auto and not json_path and not md_path:
        host = (urlparse(result.target).hostname or "target").replace(":", "_")
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        os.makedirs("reports", exist_ok=True)
        json_path = os.path.join("reports", f"{host}-{stamp}.json")
        md_path = os.path.join("reports", f"{host}-{stamp}.md")

    if json_path:
        write_json(json_path, result.payload)
        print(f"JSON disimpan   : {json_path}")
    if md_path:
        write_markdown(md_path, result.payload)
        print(f"Markdown disimpan: {md_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
