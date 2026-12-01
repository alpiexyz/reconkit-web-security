"""Penyimpanan daftar user yang punya akses ke bot (persisten di JSON).

Catatan: allowlist target sudah tidak ada di sini. Mode target diatur lewat
environment variable:
  * RECONKIT_AUTHORIZED=1  -> semua domain publik boleh dipindai
  * TELEGRAM_ALLOWED_TARGETS=domain1,domain2 -> allowlist spesifik

Sumber akses user tetap dua lapis:
  1. Environment variable  -> fondasi/owner, tidak bisa diubah dari chat.
  2. File access.json      -> bisa diubah admin lewat /allow dan /deny.
"""

import json
import os
import tempfile
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

MAX_USERS = 50


@dataclass
class AccessStore:
    path: str
    users: Set[int] = field(default_factory=set)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    # ------------------------------------------------------------------ load
    @classmethod
    def load(cls, path: str) -> "AccessStore":
        store = cls(path=path)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            return store

        if not isinstance(data, dict):
            return store

        # "targets" dari versi lama sengaja diabaikan (fitur allowtarget dihapus).
        for value in data.get("users", []) or []:
            try:
                store.users.add(int(value))
            except (TypeError, ValueError):
                continue

        return store

    # ------------------------------------------------------------------ save
    def _save_locked(self) -> None:
        payload = {"users": sorted(self.users)}
        folder = os.path.dirname(os.path.abspath(self.path)) or "."
        os.makedirs(folder, exist_ok=True)

        handle_fd, temp_path = tempfile.mkstemp(dir=folder, prefix=".access-", suffix=".tmp")
        try:
            with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
            os.replace(temp_path, self.path)  # atomik: tidak pernah setengah tertulis
        except OSError:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise

    # ----------------------------------------------------------------- users
    def has_user(self, user_id: int) -> bool:
        with self._lock:
            return user_id in self.users

    def add_user(self, user_id: int) -> Tuple[bool, str]:
        with self._lock:
            if user_id in self.users:
                return False, "ID itu sudah punya akses."
            if len(self.users) >= MAX_USERS:
                return False, f"Batas user tercapai ({MAX_USERS}). Hapus dulu yang tidak dipakai."
            self.users.add(user_id)
            try:
                self._save_locked()
            except OSError as exc:
                self.users.discard(user_id)
                return False, f"gagal menyimpan: {exc}"
            return True, "ditambahkan"

    def remove_user(self, user_id: int) -> Tuple[bool, str]:
        with self._lock:
            if user_id not in self.users:
                return False, "ID itu tidak ada di daftar akses."
            self.users.discard(user_id)
            try:
                self._save_locked()
            except OSError as exc:
                self.users.add(user_id)
                return False, f"gagal menyimpan: {exc}"
            return True, "dihapus"

    def list_users(self) -> List[int]:
        with self._lock:
            return sorted(self.users)

    def snapshot(self) -> Dict[str, List[int]]:
        with self._lock:
            return {"users": sorted(self.users)}
