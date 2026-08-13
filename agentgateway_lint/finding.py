"""Finding model shared across rules and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

ERROR = "error"
WARNING = "warning"
INFO = "info"

_ORDER = {ERROR: 0, WARNING: 1, INFO: 2}
_WEIGHT = {ERROR: 12, WARNING: 4, INFO: 1}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    where: str = "config"

    def sort_key(self):
        return (_ORDER.get(self.severity, 99), self.rule, self.where)


@dataclass
class Result:
    findings: List[Finding] = field(default_factory=list)
    fatal: bool = False

    def add(self, rule: str, severity: str, message: str, where: str = "config") -> None:
        self.findings.append(Finding(rule, severity, message, where))

    def counts(self):
        out = {ERROR: 0, WARNING: 0, INFO: 0}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def penalty(self) -> int:
        return sum(_WEIGHT.get(f.severity, 0) for f in self.findings)

    def score(self) -> int:
        if self.fatal:
            return 0
        score = 100 - self.penalty()
        return max(0, min(100, score))

    def grade(self) -> str:
        s = self.score()
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 70:
            return "C"
        if s >= 60:
            return "D"
        return "F"

    def sorted(self) -> List[Finding]:
        return sorted(self.findings, key=lambda f: f.sort_key())
