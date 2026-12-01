"""Pemeriksaan metode HTTP yang diizinkan server.

Catatan etika: modul ini SENGAJA tidak mengirim PUT/DELETE/POST ke path
apa pun. Mengirim metode yang mengubah data ke server orang lain bukan
"pengamatan" lagi, itu sudah tindakan. Yang kita lakukan:
  * OPTIONS -> baca header Allow (server memberi tahu sendiri)
  * TRACE   -> metode diagnosa yang aman & idempoten, untuk cek XST
"""

from typing import List

from ..fetcher import Fetcher
from ..models import Finding, Severity

RISKY_METHODS = {"PUT", "DELETE", "PATCH", "CONNECT", "TRACE"}


def check_methods(fetcher: Fetcher, url: str) -> List[Finding]:
    findings: List[Finding] = []

    res = fetcher.request("OPTIONS", url)
    if res.ok and res.status < 500:
        allow = res.headers.get("allow")
        if allow:
            methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
            risky = sorted(set(methods) & RISKY_METHODS)
            if risky:
                findings.append(
                    Finding(
                        "MTH-01",
                        "Metode HTTP berisiko diumumkan",
                        Severity.LOW,
                        "Header Allow menyebut metode yang bisa mengubah atau "
                        "membaca ulang request. Kalau tidak dipakai aplikasi, "
                        "ini memperluas permukaan serangan.",
                        evidence=f"Allow: {allow}",
                        remediation="Batasi metode di reverse proxy: hanya GET/HEAD/POST "
                        "(atau OPTIONS bila perlu CORS preflight).",
                    )
                )

    # TRACE: kalau aktif, request akan dipantulkan kembali (Cross-Site Tracing).
    trace_res = fetcher.request("TRACE", url)
    if trace_res.ok and trace_res.status == 200:
        echoed = "TRACE /" in trace_res.text or "TRACE " in trace_res.text
        if echoed:
            findings.append(
                Finding(
                    "MTH-02",
                    "Metode TRACE aktif (Cross-Site Tracing)",
                    Severity.MEDIUM,
                    "TRACE memantulkan request apa adanya. Digabung dengan XSS, "
                    "penyerang bisa membaca header yang seharusnya tersembunyi "
                    "(termasuk cookie HttpOnly di browser lama).",
                    evidence=f"TRACE {url} -> 200 (body memantulkan request)",
                    remediation="Matikan TRACE: TraceEnable off (Apache) / "
                    "limit_except di nginx.",
                )
            )

    return findings
