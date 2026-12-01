"""Logika bot: perintah, manajemen user, antrean scan, rate limit, format pesan."""

import json
import os
import queue
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from ..models import Severity
from ..report import write_markdown
from ..scanner import ALL_CHECKS, CHECK_LABELS, ScanResult, run_scan
from ..scope import LOCAL_NAMES, ScopeError, normalize_target
from .access import AccessStore
from .api import TelegramAPI, TelegramError
from .config import BotConfig

HELP_TEXT = """🤖 ReconKit Bot — cek keamanan web (read-only)

Pengguna:
/scan <url>   mulai pemeriksaan (11 modul)
/checks       daftar modul
/mode         mode target yang aktif
/status       status bot & kuota
/id           lihat ID Telegram kamu
/help         bantuan ini

Admin:
/access       ringkasan akses & mode
/allow <id>   beri akses ke user
/deny <id>    cabut akses user

Contoh:
/scan https://situs-saya.example
/scan http://127.0.0.1:8080

Semua pemeriksaan hanya mengamati, tidak mengeksploitasi.
Kamu bertanggung jawab atas target yang kamu pindai."""

USAGE_SCAN = (
    "Format: /scan <url>\n"
    "Contoh: /scan https://situs-saya.example\n\n"
    "Jangan lupa: hanya target yang kamu miliki / punya izin."
)


def format_result(result: ScanResult) -> str:
    """Ringkasan yang enak dibaca di layar HP."""
    if not result.ok:
        return f"❌ Gagal memindai\n\n{result.error}"

    counts = {s.value: result.count(s.value) for s in Severity}
    lines = [
        f"✅ Selesai: {result.target}",
        "",
        f"🟥 high {counts['high']}   🟧 medium {counts['medium']}   "
        f"🟦 low {counts['low']}   ⬜ info {counts['info']}",
        f"⏱ {result.duration:.1f} detik · {result.requests} request",
    ]

    if result.tech:
        lines.append("🧩 " + ", ".join(result.tech[:3]))

    interesting = [
        f for f in result.findings if f.severity in (Severity.HIGH, Severity.MEDIUM)
    ][:6]
    if interesting:
        lines += ["", "Temuan penting:"]
        for finding in interesting:
            icon = "🟥" if finding.severity is Severity.HIGH else "🟧"
            lines.append(f"{icon} {finding.id} — {finding.title}")
        remaining = len(result.findings) - len(interesting)
        if remaining > 0:
            lines.append(f"… +{remaining} temuan lain (lihat file)")
    elif result.findings:
        lines += ["", "Tidak ada temuan high/medium. Detail ada di file."]
    else:
        lines += ["", "Tidak ada temuan otomatis."]

    if result.notes:
        lines += ["", "Catatan:"]
        lines += [f"• {note}" for note in result.notes[:3]]

    return "\n".join(lines)


class Bot:
    def __init__(self, config: BotConfig, api: TelegramAPI, access: AccessStore) -> None:
        self.config = config
        self.api = api
        self.access = access
        self.queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=3)
        self.offset = self._load_offset()
        self.scans_done = 0
        self.started_at = time.time()
        self.last_scan_at: Dict[int, float] = {}
        self.hourly: Dict[int, List[float]] = {}

    # -------------------------------------------------------------- utilitas
    def _load_offset(self) -> int:
        try:
            with open(self.config.state_file, "r", encoding="utf-8") as handle:
                return int(json.load(handle).get("offset", 0))
        except (OSError, ValueError, json.JSONDecodeError, AttributeError):
            return 0

    def _save_state(self) -> None:
        try:
            with open(self.config.state_file, "w", encoding="utf-8") as handle:
                json.dump({"offset": self.offset}, handle)
        except OSError:
            pass

    def _send(self, chat_id: int, text: str) -> None:
        try:
            self.api.send_message(chat_id, text)
        except TelegramError as exc:
            print(f"[kirim gagal] {exc}", flush=True)

    def _send_document(self, chat_id: int, path: str, caption: str) -> None:
        try:
            with open(path, "rb") as handle:
                content = handle.read()
            self.api.send_document(chat_id, os.path.basename(path), content, caption)
        except (OSError, TelegramError) as exc:
            print(f"[dokumen gagal] {exc}", flush=True)

    # ----------------------------------------------------------------- akses
    def allowed_users(self) -> set:
        return set(self.config.allowed_users) | set(self.config.admin_ids) | set(
            self.access.list_users()
        )

    def can_scan_host(self, host: str) -> bool:
        return self.config.can_scan_host(host)

    def mode_description(self) -> str:
        if self.config.authorized_mode:
            return (
                "🌐 Mode bebas (RECONKIT_AUTHORIZED=1)\n"
                "Semua domain publik boleh dipindai.\n"
                "Dengan mengaktifkan ini, kamu menyatakan berhak atas setiap "
                "target yang kamu pindai. Tanggung jawab hukum ada di kamu."
            )
        targets = self.config.allowed_targets
        listing = ", ".join(targets) if targets else "(kosong)"
        return (
            "📋 Mode allowlist\n"
            f"Domain: {listing}\n"
            "localhost / 127.0.0.1 selalu boleh.\n"
            "Untuk bebas semua domain: set RECONKIT_AUTHORIZED=1 lalu restart bot."
        )

    def _require_admin(self, chat_id: int, user_id: int) -> bool:
        if self.config.is_admin(user_id):
            return True
        self._send(
            chat_id,
            "🚫 Perintah ini hanya untuk admin bot.\n"
            "Kalau kamu perlu akses, minta admin menambahkan ID kamu.",
        )
        return False

    def _rate_limit_reason(self, user_id: int) -> Optional[str]:
        now = time.time()
        last = self.last_scan_at.get(user_id, 0.0)
        if now - last < self.config.cooldown_seconds:
            wait = int(self.config.cooldown_seconds - (now - last))
            return f"⏳ Tunggu {wait} detik sebelum scan berikutnya."

        history = [t for t in self.hourly.get(user_id, []) if now - t < 3600]
        self.hourly[user_id] = history
        if len(history) >= self.config.scans_per_hour:
            return (
                f"⏳ Kuota habis: maksimal {self.config.scans_per_hour} scan per jam.\n"
                "Coba lagi nanti."
            )
        return None

    def _mark_scan(self, user_id: int) -> None:
        now = time.time()
        self.last_scan_at[user_id] = now
        self.hourly.setdefault(user_id, []).append(now)

    # ------------------------------------------------------------ dispatcher
    def handle_update(self, update: Dict[str, Any]) -> None:
        message = update.get("message") or {}
        text = (message.get("text") or "").strip()
        chat_id = (message.get("chat") or {}).get("id")
        user_id = (message.get("from") or {}).get("id")
        if not text or chat_id is None or user_id is None:
            return

        parts = text.split()
        command = parts[0].split("@")[0].lower()
        argument = parts[1] if len(parts) > 1 else ""
        if not command.startswith("/"):
            return

        print(f"[perintah] {user_id}: {text[:80]}", flush=True)

        if user_id not in self.allowed_users():
            self._send(
                chat_id,
                f"🔒 Bot ini privat.\n\nID Telegram kamu: {user_id}\n"
                "Kirim ID itu ke admin supaya ditambahkan.\n"
                "(Admin: /allow {0})".format(user_id),
            )
            return

        if command in ("/start", "/help"):
            self._send(chat_id, HELP_TEXT)
        elif command == "/id":
            role = "admin" if self.config.is_admin(user_id) else "user"
            self._send(chat_id, f"ID Telegram kamu: {user_id}\nPeran: {role}")
        elif command == "/checks":
            lines = [f"Modul pemeriksaan ({len(ALL_CHECKS)}):"]
            lines += [f"• {name} — {CHECK_LABELS.get(name, '')}" for name in ALL_CHECKS]
            lines += ["", "Semua modul dijalankan otomatis oleh /scan."]
            self._send(chat_id, "\n".join(lines))
        elif command in ("/mode", "/targets"):
            self._send(chat_id, self.mode_description())
        elif command == "/status":
            uptime = int(time.time() - self.started_at)
            self._send(
                chat_id,
                f"📊 Status\n"
                f"Uptime: {uptime // 3600}j {uptime % 3600 // 60}m\n"
                f"Scan selesai: {self.scans_done}\n"
                f"Antrean: {self.queue.qsize()}/3\n"
                f"User berakses: {len(self.allowed_users())}\n"
                f"Mode target: {'bebas' if self.config.authorized_mode else 'allowlist'}",
            )
        elif command == "/scan":
            self._handle_scan(chat_id, user_id, argument)
        elif command in ("/access", "/users"):
            if self._require_admin(chat_id, user_id):
                self._handle_access_overview(chat_id)
        elif command == "/allow":
            if self._require_admin(chat_id, user_id):
                self._handle_allow(chat_id, argument)
        elif command == "/deny":
            if self._require_admin(chat_id, user_id):
                self._handle_deny(chat_id, argument)

    # ------------------------------------------------------ perintah: akses
    def _handle_access_overview(self, chat_id: int) -> None:
        lines = [
            "🔐 Ringkasan akses",
            "",
            f"Admin: {', '.join(str(a) for a in sorted(self.config.admin_ids)) or '-'}",
            f"User dari env: {', '.join(str(u) for u in sorted(self.config.allowed_users)) or '-'}",
            f"User dari chat: {', '.join(str(u) for u in self.access.list_users()) or '-'}",
            "",
            self.mode_description(),
        ]
        self._send(chat_id, "\n".join(lines))

    def _handle_allow(self, chat_id: int, argument: str) -> None:
        try:
            target_id = int(argument)
        except (TypeError, ValueError):
            self._send(chat_id, "Format: /allow <id_telegram>\nContoh: /allow 123456789")
            return
        if target_id <= 0:
            self._send(chat_id, "ID tidak valid.")
            return
        if target_id in self.allowed_users():
            self._send(chat_id, f"ID {target_id} sudah punya akses.")
            return

        ok, message = self.access.add_user(target_id)
        if not ok:
            self._send(chat_id, f"❌ {message}")
            return

        self._send(chat_id, f"✅ {message}: ID {target_id}")
        self._send(
            target_id,
            "✅ Admin memberi kamu akses ke ReconKit Bot.\n"
            "Kirim /help untuk melihat perintah.",
        )

    def _handle_deny(self, chat_id: int, argument: str) -> None:
        try:
            target_id = int(argument)
        except (TypeError, ValueError):
            self._send(chat_id, "Format: /deny <id_telegram>")
            return

        ok, message = self.access.remove_user(target_id)
        if not ok:
            self._send(chat_id, f"❌ {message}")
            return

        self._send(chat_id, f"✅ Akses ID {target_id} dicabut.")

        if target_id in self.config.allowed_users or target_id in self.config.admin_ids:
            self._send(
                chat_id,
                "⚠️ Catatan: ID itu masih terdaftar di environment variable, "
                "jadi aksesnya belum benar-benar hilang. Hapus dari "
                "TELEGRAM_ALLOWED_USERS / TELEGRAM_ADMIN_IDS lalu restart bot.",
            )

    # ------------------------------------------------------- perintah: scan
    def _handle_scan(self, chat_id: int, user_id: int, raw_target: str) -> None:
        if not raw_target:
            self._send(chat_id, USAGE_SCAN)
            return

        try:
            target = normalize_target(raw_target)
        except ScopeError as exc:
            self._send(chat_id, f"❌ URL tidak valid: {exc}")
            return

        host = (urlparse(target).hostname or "").lower()
        if not self.can_scan_host(host):
            self._send(
                chat_id,
                f"🚫 Target '{host}' tidak diizinkan.\n\n"
                "Dua pilihan:\n"
                "• set RECONKIT_AUTHORIZED=1 lalu restart (semua domain)\n"
                "• tambahkan ke TELEGRAM_ALLOWED_TARGETS (domain tertentu)",
            )
            return

        reason = self._rate_limit_reason(user_id)
        if reason:
            self._send(chat_id, reason)
            return

        if self.queue.full():
            self._send(chat_id, "⏳ Antrean penuh (3 scan berjalan). Coba lagi sebentar.")
            return

        self._mark_scan(user_id)
        self._send(
            chat_id,
            f"🔍 Masuk antrean: {target}\n"
            f"{len(ALL_CHECKS)} modul, delay {self.config.delay}s. "
            "Biasanya 20-60 detik.",
        )
        try:
            self.queue.put_nowait({"chat_id": chat_id, "user_id": user_id, "target": target})
        except queue.Full:
            self._send(chat_id, "⏳ Antrean penuh (3 scan berjalan). Coba lagi sebentar.")

    # ---------------------------------------------------------------- worker
    def _worker(self) -> None:
        while True:
            job = self.queue.get()
            try:
                self._run_job(job)
            except Exception as exc:  # jangan sampai worker mati
                print(f"[worker] error: {type(exc).__name__}: {exc}", flush=True)
                self._send(job["chat_id"], f"❌ Error internal: {type(exc).__name__}: {exc}")
            finally:
                self.queue.task_done()

    def _run_job(self, job: Dict[str, Any]) -> None:
        chat_id = int(job["chat_id"])
        target = str(job["target"])

        self._send(chat_id, f"⚙️ Memindai {target} …")

        result = run_scan(
            target,
            checks=ALL_CHECKS,
            timeout=self.config.timeout,
            delay=self.config.delay,
            verify_tls=True,
            max_paths=self.config.max_paths,
            # Operator sudah menyatakan izin lewat setup (allowlist / authorized).
            have_permission=True,
            allow_private=self.config.authorized_mode,
            auto=True,
            insecure_fallback=True,
        )
        self.scans_done += 1

        self._send(chat_id, format_result(result))

        if result.ok and result.payload:
            host = (urlparse(result.target).hostname or "target").replace(":", "_")
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            os.makedirs(self.config.reports_dir, exist_ok=True)
            path = os.path.join(self.config.reports_dir, f"{host}-{stamp}.md")
            try:
                write_markdown(path, result.payload)
            except OSError as exc:
                print(f"[laporan] gagal menulis: {exc}", flush=True)
                return
            counts = (
                f"H{result.count('high')} M{result.count('medium')} "
                f"L{result.count('low')} I{result.count('info')}"
            )
            self._send_document(chat_id, path, f"Laporan lengkap — {result.target}\n{counts}")

    # ------------------------------------------------------------------ loop
    def run(self) -> None:
        threading.Thread(target=self._worker, daemon=True, name="reconkit-worker").start()
        print("Bot siap menerima perintah. Ctrl+C untuk berhenti.", flush=True)

        while True:
            try:
                updates = self.api.get_updates(self.offset, timeout=25)
            except TelegramError as exc:
                print(f"[telegram] {exc}", flush=True)
                time.sleep(exc.retry_after or 3)
                continue
            except KeyboardInterrupt:
                print("\nBerhenti.", flush=True)
                return

            for update in updates:
                self.offset = max(self.offset, int(update.get("update_id", 0)) + 1)
                self._save_state()
                try:
                    self.handle_update(update)
                except Exception as exc:
                    print(f"[update] error: {type(exc).__name__}: {exc}", flush=True)
