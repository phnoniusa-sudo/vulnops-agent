"""Normalized finding model shared by all parsers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")

# Used only when a scanner gives no CVSS-like number.
SEVERITY_TO_CVSS = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}


def cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


@dataclass
class Finding:
    """One normalized finding.

    Text fields that come from scanners (title, description, evidence) are
    attacker-influenced: they can contain content from the scanned app or
    package metadata. They are passed to the LLM only through guard.py.
    """

    source: str  # tool name, e.g. "semgrep", "codeql", "trivy", "zap", "cve-list"
    kind: str  # sast | dast | sca | iac | cve
    rule_id: str
    title: str
    severity: str
    cvss: float | None = None
    cves: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    file: str | None = None
    line: int | None = None
    url: str | None = None
    param: str | None = None
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    resource: str | None = None
    target: str | None = None
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    # filled in by later stages
    asset: str | None = None
    sources: list[str] = field(default_factory=list)
    id: str = ""
    epss: float | None = None
    kev: bool = False
    kev_due_date: str | None = None
    corroborated_by: list[str] = field(default_factory=list)
    score: float = 0.0
    priority: str = ""
    score_breakdown: dict[str, float] = field(default_factory=dict)
    untrusted_text_flags: list[str] = field(default_factory=list)
    ai_summary: str = ""
    ai_fix_hint: str = ""
    ai_status: str = ""
    needs_human_review: bool = False

    def __post_init__(self) -> None:
        self.severity = self.severity.lower()
        if self.severity not in SEVERITIES:
            self.severity = "info"
        if not self.sources:
            self.sources = [self.source]

    def effective_cvss(self) -> float:
        return self.cvss if self.cvss is not None else SEVERITY_TO_CVSS[self.severity]

    def location(self) -> str:
        if self.file:
            return f"{self.file}:{self.line}" if self.line else self.file
        if self.url:
            return f"{self.url} (param {self.param})" if self.param else self.url
        if self.package:
            return (
                f"{self.package} {self.installed_version or ''} in {self.target or self.asset or '?'}".strip()
            )
        if self.resource:
            return f"{self.resource} in {self.target or '?'}"
        return self.target or "?"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
