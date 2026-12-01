"""Struktur data dasar: satu temuan (Finding) dan tingkat keparahannya."""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict


class Severity(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Dipakai untuk sorting: high paling atas."""
        return {"high": 0, "medium": 1, "low": 2, "info": 3}[self.value]

    @property
    def label(self) -> str:
        return self.value.upper()


@dataclass
class Finding:
    """Satu hasil pemeriksaan.

    id          : kode unik, misal HDR-02 (enak buat dirujuk di laporan)
    title       : judul singkat masalahnya
    severity    : high / medium / low / info
    detail      : kenapa ini masalah (bahasa manusia)
    evidence    : bukti mentah (header, status code, potongan body)
    remediation : cara memperbaikinya dari sisi server
    """

    id: str
    title: str
    severity: Severity
    detail: str
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "detail": self.detail,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }
