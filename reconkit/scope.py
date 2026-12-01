"""Penjaga ruang lingkup (scope guard).

Sejak versi ini, verifikasi per-target (`--i-have-permission`) sudah dihapus.
Izin sekarang bersifat GLOBAL dan di-set sekali oleh operator:

  RECONKIT_AUTHORIZED=1   -> semua target boleh (publik maupun privat)
  --authorized            -> sama, untuk satu perintah CLI

Aturan yang masih berlaku:
  1. localhost / 127.0.0.1 / ::1  -> selalu boleh.
  2. target publik -> butuh mode authorized (env atau flag).
  3. target yang resolve ke IP privat/internal -> butuh mode authorized
     atau --allow-private (untuk lab sendiri).
"""

import ipaddress
import os
import re
import socket
from typing import Dict, List, Mapping, Optional
from urllib.parse import urlparse, urlunparse


class ScopeError(Exception):
    """Target di luar ruang lingkup / tidak valid."""


LOCAL_NAMES = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}

TRUTHY = {"1", "true", "yes", "on", "y"}


def env_flag(name: str, env: Optional[Mapping[str, str]] = None) -> bool:
    """Baca environment variable sebagai boolean: 1/true/yes/on."""
    source = env if env is not None else os.environ
    return (source.get(name) or "").strip().lower() in TRUTHY


def authorized_by_env() -> bool:
    """Mode izin global: di-set SEKALI oleh operator, bukan per command.

    Artinya: operator menyatakan bahwa dialah yang berhak atas setiap target
    yang dia pindai. Tool tidak bisa memverifikasi kepemilikan, jadi ini
    tanggung jawab hukum pemakai.
    """
    return env_flag("RECONKIT_AUTHORIZED")

# Hostname/DNS yang wajar: huruf, angka, titik, strip, underscore.
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")


def _validate_host(host: str) -> None:
    try:
        ipaddress.ip_address(host)
        return  # IPv4/IPv6 literal, valid
    except ValueError:
        pass
    if len(host) > 253 or not HOST_RE.match(host) or ".." in host:
        raise ScopeError(f"hostname tidak valid: '{host}'")


def normalize_target(raw: str) -> str:
    """Ubah 'example.com' menjadi 'https://example.com/'."""
    raw = (raw or "").strip()
    if not raw:
        raise ScopeError("target kosong")

    if "://" not in raw:
        raw = "https://" + raw

    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ScopeError(
            f"skema '{parsed.scheme}' tidak didukung. Gunakan http:// atau https://"
        )
    if not parsed.hostname:
        raise ScopeError("hostname tidak valid")
    _validate_host(parsed.hostname)

    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeError(f"port tidak valid: {exc}") from exc
    if port is not None and not (0 < port < 65536):
        raise ScopeError(f"port di luar rentang: {port}")

    # Pastikan ada path minimal "/" supaya urljoin bekerja benar.
    return urlunparse(parsed._replace(path=parsed.path or "/", fragment=""))


def resolve_ips(host: str, port: int = 443) -> List[ipaddress._BaseAddress]:
    """Resolve hostname ke daftar IP. Gagal -> ScopeError yang ramah."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"tidak bisa resolve hostname '{host}': {exc}") from exc

    ips: List[ipaddress._BaseAddress] = []
    for info in infos:
        addr = str(info[4][0]).split("%")[0]  # buang scope id IPv6
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip not in ips:
            ips.append(ip)
    return ips


def is_internal(ip: ipaddress._BaseAddress) -> bool:
    """IP yang tidak boleh dipindai tanpa izin eksplisit."""
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def is_valid_hostname(host: str) -> bool:
    """True kalau hostname/IP berbentuk wajar. Dipakai juga oleh bot."""
    try:
        _validate_host(host)
        return True
    except (ScopeError, ValueError):
        return False


def enforce_scope(
    url: str,
    have_permission: bool = False,
    allow_private: bool = False,
) -> Dict[str, object]:
    """Validasi target. Raise ScopeError kalau tidak boleh dilanjutkan."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ScopeError(f"port tidak valid: {exc}") from exc

    ips = resolve_ips(host, port)
    internal = [ip for ip in ips if is_internal(ip)]
    is_local = host in LOCAL_NAMES

    if is_local:
        mode = "local"
    elif internal and not allow_private:
        raise ScopeError(
            "target resolve ke alamat internal/privat:\n"
            f"  {host} -> {', '.join(str(i) for i in internal)}\n\n"
            "Kalau ini lab milikmu sendiri (VM, Docker, router sendiri),\n"
            "jalankan ulang dengan --allow-private, atau set RECONKIT_AUTHORIZED=1\n"
            "sekali untuk membebaskan semua target."
        )
    elif not have_permission:
        raise ScopeError(
            "target ini publik, dan mode authorized belum aktif.\n\n"
            "Set sekali di environment:\n"
            "  PowerShell : $env:RECONKIT_AUTHORIZED = \"1\"\n"
            "  cmd        : set RECONKIT_AUTHORIZED=1\n"
            "  bash       : export RECONKIT_AUTHORIZED=1\n\n"
            "Atau tambahkan --authorized pada perintah ini.\n\n"
            "Dengan mengaktifkannya, kamu menyatakan bahwa kamu berhak atas\n"
            "setiap target yang kamu pindai. Memindai sistem tanpa izin bisa\n"
            "pidana (di Indonesia: UU ITE Pasal 30)."
        )
    else:
        mode = "authorized"

    return {
        "host": host,
        "port": port,
        "ips": [str(ip) for ip in ips],
        "mode": mode,
        "is_internal": bool(internal),
    }
