"""Data model for scan findings and the scoring logic that turns them into a verdict."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Severity levels. The integer value is also the weight used for scoring."""

    INFO = 0
    LOW = 1
    MEDIUM = 3
    HIGH = 7
    CRITICAL = 12

    @classmethod
    def from_name(cls, name: str) -> "Severity":
        try:
            return cls[name.upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity '{name}' (expected one of: {valid})") from exc


class Verdict:
    CLEAN = "no-strong-indicators"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "likely-malicious"

    ORDER = {CLEAN: 0, SUSPICIOUS: 1, MALICIOUS: 2}


# Score thresholds. Tuned against the test fixtures so that a single "noisy"
# medium finding (e.g. an npm postinstall running node-gyp) does not flag a package.
SUSPICIOUS_THRESHOLD = 7
MALICIOUS_THRESHOLD = 18


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    file: str
    line: int | None = None
    evidence: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name.lower()
        return data


@dataclass
class ScanResult:
    target: str
    ecosystem: str
    package_name: str | None
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        # Count each rule at most 3 times so one noisy rule cannot dominate the score.
        # INFO and LOW findings are context only: they are reported but not scored,
        # because large legitimate packages produce many of them.
        per_rule: dict[str, int] = {}
        total = 0
        for f in sorted(self.findings, key=lambda x: -x.severity):
            if f.severity <= Severity.LOW:
                continue
            seen = per_rule.get(f.rule_id, 0)
            if seen < 3:
                total += int(f.severity)
                per_rule[f.rule_id] = seen + 1
        return total

    @property
    def verdict(self) -> str:
        if any(f.severity == Severity.CRITICAL for f in self.findings) or self.score >= MALICIOUS_THRESHOLD:
            return Verdict.MALICIOUS
        if self.score >= SUSPICIOUS_THRESHOLD:
            return Verdict.SUSPICIOUS
        return Verdict.CLEAN

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "ecosystem": self.ecosystem,
            "package_name": self.package_name,
            "files_scanned": self.files_scanned,
            "score": self.score,
            "verdict": self.verdict,
            "findings": [f.to_dict() for f in sorted(self.findings, key=lambda x: (-x.severity, x.file, x.line or 0))],
            "errors": self.errors,
        }
