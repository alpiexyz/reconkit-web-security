"""Output: ringkasan di terminal, file JSON, dan laporan Markdown."""

import json
import os
from datetime import datetime
from typing import Any, Dict, List, Sequence

from .models import Finding, Severity

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
SEV_COLOR = {
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[96m",
    "info": "\033[90m",
}
GREEN = "\033[92m"


def enable_windows_ansi() -> bool:
    """Windows 10+ butuh VT mode diaktifkan manual untuk ANSI escape."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


class Style:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap(BOLD, text)

    def dim(self, text: str) -> str:
        return self._wrap(DIM, text)

    def green(self, text: str) -> str:
        return self._wrap(GREEN, text)

    def severity(self, severity: Severity) -> str:
        return self._wrap(SEV_COLOR[severity.value], severity.label)


def summarize(findings: Sequence[Finding]) -> Dict[str, int]:
    summary = {s.value: 0 for s in Severity}
    for finding in findings:
        summary[finding.severity.value] += 1
    return summary


def print_report(
    target: str,
    scope_info: Dict[str, Any],
    findings: Sequence[Finding],
    tech: Sequence[str],
    duration: float,
    requests_made: int,
    style: Style,
    notes: Sequence[str] = (),
) -> None:
    line = "=" * 66
    print()
    print(style.bold(line))
    print(style.bold(" ReconKit 1.0 - laporan pemeriksaan"))
    print(f" Target      : {target}")
    print(f" Resolve     : {', '.join(scope_info.get('ips', [])) or '-'}")
    print(f" Waktu       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f" Durasi      : {duration:.1f} detik, {requests_made} request")
    if tech:
        print(f" Teknologi   : {', '.join(tech[:4])}")
    print(style.bold(line))

    if notes:
        for note in notes:
            print(style.dim(f" catatan: {note}"))
        print()

    if not findings:
        print(style.green(" Tidak ada temuan otomatis. Bukan berarti situs aman -"))
        print(style.green(" pemeriksaan otomatis tidak bisa menggantikan review manual."))
        return

    for finding in findings:
        print()
        print(f" [{style.severity(finding.severity)}] {style.bold(finding.title)}  {style.dim(finding.id)}")
        for chunk in _wrap(finding.detail, 78):
            print(f"   {chunk}")
        if finding.evidence:
            for chunk in finding.evidence.splitlines():
                print(style.dim(f"   > {chunk}"))
        if finding.remediation:
            for chunk in _wrap("Fix: " + finding.remediation, 78):
                print(f"   {chunk}")

    summary = summarize(findings)
    print()
    print(style.bold(line))
    print(
        " Ringkasan: "
        + f"{style.severity(Severity.HIGH)} {summary['high']}  "
        + f"{style.severity(Severity.MEDIUM)} {summary['medium']}  "
        + f"{style.severity(Severity.LOW)} {summary['low']}  "
        + f"{style.severity(Severity.INFO)} {summary['info']}"
    )
    print(style.bold(line))
    print()


def _wrap(text: str, width: int) -> List[str]:
    """Pembungkusan baris sederhana tanpa library eksternal."""
    words = str(text).split()
    lines: List[str] = []
    current = ""
    for word in words:
        if len(current) + len(word) + 1 > width and current:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines or [""]


def build_payload(
    target: str,
    scope_info: Dict[str, Any],
    findings: Sequence[Finding],
    tech: Sequence[str],
    tls_info: Dict[str, Any],
    duration: float,
    requests_made: int,
) -> Dict[str, Any]:
    return {
        "tool": "ReconKit",
        "version": "1.0.0",
        "target": target,
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "duration_seconds": round(duration, 2),
        "requests": requests_made,
        "scope": scope_info,
        "tls": tls_info,
        "technologies": list(tech),
        "summary": summarize(findings),
        "findings": [f.to_dict() for f in findings],
    }


def write_json(path: str, payload: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def write_markdown(path: str, payload: Dict[str, Any]) -> None:
    findings = payload["findings"]
    summary = payload["summary"]

    lines = [
        f"# Laporan ReconKit - {payload['target']}",
        "",
        f"- Tanggal: {payload['timestamp']}",
        f"- Durasi: {payload['duration_seconds']} detik ({payload['requests']} request)",
        f"- IP target: {', '.join(payload['scope'].get('ips', [])) or '-'}",
        "",
        "## Ringkasan",
        "",
        "| Severity | Jumlah |",
        "| --- | --- |",
        f"| High | {summary['high']} |",
        f"| Medium | {summary['medium']} |",
        f"| Low | {summary['low']} |",
        f"| Info | {summary['info']} |",
        "",
    ]

    if payload.get("technologies"):
        lines += ["## Teknologi terdeteksi", ""]
        lines += [f"- {item}" for item in payload["technologies"]]
        lines += [""]

    if payload.get("tls", {}).get("reachable"):
        tls = payload["tls"]
        lines += [
            "## TLS",
            "",
            f"- Versi dinegosiasikan: {tls.get('version')}",
            f"- Cipher: {tls.get('cipher')} ({tls.get('cipher_bits')} bit)",
            f"- Sertifikat valid: {tls.get('cert_valid')}",
            f"- Kedaluwarsa: {tls.get('expires') or '-'}",
        ]
        if tls.get("cert_error"):
            lines.append(f"- Error sertifikat: {tls['cert_error']}")
        lines += [""]

    if payload.get("notes"):
        lines += ["## Catatan", ""]
        lines += [f"- {note}" for note in payload["notes"]]
        lines += [""]

    lines += ["## Temuan", ""]
    if not findings:
        lines.append("Tidak ada temuan otomatis.")
    for item in findings:
        lines += [
            f"### [{item['severity'].upper()}] {item['title']} (`{item['id']}`)",
            "",
            item["detail"],
            "",
        ]
        if item["evidence"]:
            lines += ["```", item["evidence"], "```", ""]
        if item["remediation"]:
            lines += [f"**Perbaikan:** {item['remediation']}", ""]

    lines += [
        "---",
        "",
        "> Tool ini hanya melakukan pengamatan otomatis (bukan eksploitasi).",
        "> Hasil bersih bukan jaminan situs aman.",
        "",
    ]

    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
