"""Common finding type for skillguard's own rules."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int | None
    message: str
    evidence: str = ""
    details: dict = field(default_factory=dict)
    source: str = "skillguard"

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
            "details": self.details,
            "source": self.source,
        }
