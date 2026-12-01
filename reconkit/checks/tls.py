"""Pemeriksaan konfigurasi TLS.

Yang dicek:
  1. sertifikat valid & dipercaya (bukan self-signed / hostname salah)
  2. masa berlaku sertifikat
  3. protokol usang yang masih diaktifkan (TLS 1.0 / 1.1)
  4. kekuatan cipher yang dinegosiasikan
"""

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from ..models import Finding, Severity


def _connect(host: str, port: int, ctx: ssl.SSLContext, timeout: float):
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        return ctx.wrap_socket(sock, server_hostname=host)
    except Exception:
        sock.close()
        raise


def _make_ctx(version=None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
    try:
        # Supaya TLS 1.0/1.1 lama tetap bisa "dilihat" di OpenSSL modern.
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


def _cert_finding(message: str) -> Finding:
    """Terjemahkan pesan error verifikasi OpenSSL jadi diagnosis yang jelas."""
    low = message.lower()
    if "expired" in low:
        return Finding(
            "TLS-03",
            "Sertifikat TLS sudah kedaluwarsa",
            Severity.HIGH,
            "Sertifikat lewat tanggal berlaku; semua koneksi akan ditolak browser.",
            evidence=message,
            remediation="Perbarui sertifikat dan pasang auto-renewal (mis. certbot).",
        )
    if "hostname" in low or "not valid for" in low:
        return Finding(
            "TLS-02",
            "Sertifikat tidak cocok dengan hostname",
            Severity.HIGH,
            "Nama domain yang diakses tidak ada di CN/SAN sertifikat, sehingga browser "
            "memperingatkan dan melatih user untuk mengabaikan peringatan.",
            evidence=message,
            remediation="Terbitkan ulang sertifikat dengan SAN yang memuat semua "
            "nama domain yang dipakai.",
        )
    if "self-signed" in low or "self signed" in low:
        return Finding(
            "TLS-03",
            "Sertifikat self-signed",
            Severity.HIGH,
            "Sertifikat tidak diterbitkan CA tepercaya, jadi tidak ada yang menjamin "
            "identitas server. Rentan man-in-the-middle.",
            evidence=message,
            remediation="Ganti dengan sertifikat dari CA publik (Let's Encrypt gratis) "
            "atau CA internal yang dipercaya klien.",
        )
    if "unable to get local issuer" in low or "unable to get issuer" in low:
        return Finding(
            "TLS-02",
            "Chain sertifikat tidak lengkap",
            Severity.HIGH,
            "Sertifikat intermediate tidak dikirim server. Sebagian browser bisa "
            "gagal konek, sebagian lagi berhasil - sulit dilacak.",
            evidence=message,
            remediation="Kirim full chain: sisipkan sertifikat intermediate "
            "(fullchain.pem), bukan hanya leaf.",
        )
    return Finding(
        "TLS-02",
        "Sertifikat TLS tidak valid/tidak dipercaya",
        Severity.HIGH,
        "Browser akan menampilkan peringatan, dan user yang tetap lanjut "
        "membuka peluang man-in-the-middle.",
        evidence=message,
        remediation="Gunakan sertifikat dari CA tepercaya dan pastikan hostname "
        "cocok dengan CN/SAN.",
    )


def check_tls(host: str, port: int = 443, timeout: float = 10.0) -> Tuple[List[Finding], Dict[str, Any]]:
    findings: List[Finding] = []
    info: Dict[str, Any] = {"reachable": False}
    cert: Dict[str, Any] = {}

    # ---------------------------------------------------------- 1. handshake
    try:
        with _connect(host, port, _make_ctx(), timeout) as sock:
            negotiated = sock.version()
            cipher = sock.cipher()
    except (OSError, ssl.SSLError) as exc:
        findings.append(
            Finding(
                "TLS-01",
                "Koneksi TLS gagal dibuka",
                Severity.HIGH,
                "Tidak bisa menyelesaikan handshake TLS. Bisa jadi port tertutup, "
                "bukan HTTPS, atau konfigurasi TLS rusak.",
                evidence=f"{type(exc).__name__}: {exc}",
                remediation="Pastikan layanan HTTPS hidup dan mendukung TLS 1.2/1.3.",
            )
        )
        return findings, info

    info.update(
        {
            "reachable": True,
            "version": negotiated,
            "cipher": cipher[0] if cipher else None,
            "cipher_bits": cipher[2] if cipher else None,
        }
    )

    # ------------------------------------------------- 2. validitas sertifikat
    # Catatan: getpeercert() hanya mengembalikan data kalau sertifikat
    # diverifikasi. Jadi kita lakukan handshake kedua dengan verifikasi aktif,
    # lalu menerjemahkan pesan error-nya menjadi diagnosis yang bisa dibaca.
    try:
        with _connect(host, port, ssl.create_default_context(), timeout) as sock:
            cert = sock.getpeercert() or {}
        info["cert_valid"] = True
        info["issuer"] = dict(x[0] for x in cert.get("issuer", []))
        info["subject"] = dict(x[0] for x in cert.get("subject", []))
    except ssl.SSLCertVerificationError as exc:
        message = exc.verify_message or str(exc)
        info["cert_valid"] = False
        info["cert_error"] = message
        findings.append(_cert_finding(message))
    except (OSError, ssl.SSLError) as exc:
        info["cert_valid"] = False
        findings.append(
            Finding(
                "TLS-02",
                "Sertifikat TLS tidak bisa diverifikasi",
                Severity.HIGH,
                "Verifikasi sertifikat gagal di luar masalah hostname/CA.",
                evidence=str(exc),
                remediation="Periksa chain sertifikat (intermediate) dan tanggal sistem server.",
            )
        )

    # ------------------------------------------------------- 3. masa berlaku
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
            days_left = (expires - datetime.now(timezone.utc)).days
            info["expires"] = expires.isoformat()
            info["days_left"] = days_left
            if days_left < 0:
                findings.append(
                    Finding(
                        "TLS-03",
                        "Sertifikat TLS sudah kedaluwarsa",
                        Severity.HIGH,
                        "Sertifikat lewat tanggal berlaku; semua koneksi akan ditolak browser.",
                        evidence=f"notAfter: {not_after}",
                        remediation="Perbarui sertifikat dan pasang auto-renewal (mis. certbot).",
                    )
                )
            elif days_left <= 30:
                findings.append(
                    Finding(
                        "TLS-04",
                        "Sertifikat TLS hampir kedaluwarsa",
                        Severity.MEDIUM,
                        f"Sisa {days_left} hari lagi. Kalau lupa diperpanjang, situs langsung mati.",
                        evidence=f"notAfter: {not_after}",
                        remediation="Perpanjang sekarang dan otomatiskan perpanjangan.",
                    )
                )
        except (ValueError, TypeError):
            pass

    # ------------------------------------------------ 4. protokol usang aktif
    probes = [
        ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None), Severity.HIGH),
        ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None), Severity.MEDIUM),
    ]
    supported = []
    for label, version, severity in probes:
        if version is None:
            continue
        try:
            ctx = _make_ctx(version)
        except (ValueError, ssl.SSLError):
            continue
        try:
            with _connect(host, port, ctx, timeout):
                supported.append((label, severity))
        except Exception:
            continue

    for label, severity in supported:
        findings.append(
            Finding(
                "TLS-05",
                f"Protokol usang {label} masih aktif",
                severity,
                f"{label} sudah deprecated dan rentan (BEAST/POODLE serta serangan downgrade).",
                evidence=f"Server menerima handshake {label}",
                remediation="Matikan TLS 1.0/1.1, sisakan TLS 1.2 dan 1.3 saja.",
            )
        )

    info["legacy_protocols"] = [label for label, _ in supported]

    # -------------------------------------------------------- 5. cipher lemah
    bits = info.get("cipher_bits")
    if isinstance(bits, int) and bits < 128:
        findings.append(
            Finding(
                "TLS-06",
                "Cipher suite lemah",
                Severity.MEDIUM,
                f"Cipher yang dipakai hanya {bits} bit, jauh di bawah standar 128 bit.",
                evidence=f"{info.get('cipher')} ({bits} bit)",
                remediation="Batasi cipher ke AEAD modern (AES-GCM/CHACHA20).",
            )
        )

    return findings, info
