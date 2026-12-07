"""OWASP ZAP JSON report parser (DAST)."""

from __future__ import annotations

import html
import re
from typing import Any

from ..models import Finding

_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}
_TAG = re.compile(r"<[^>]+>")


def _text(s: str) -> str:
    return html.unescape(_TAG.sub(" ", s or "")).strip()


def parse_zap(doc: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for site in doc.get("site", []):
        for alert in site.get("alerts", []):
            cwe = str(alert.get("cweid", "")).strip()
            for inst in alert.get("instances", []) or [{}]:
                findings.append(
                    Finding(
                        source="zap",
                        kind="dast",
                        rule_id=str(alert.get("pluginid", "")),
                        title=alert.get("name") or alert.get("alert", ""),
                        severity=_RISK.get(str(alert.get("riskcode", "0")), "info"),
                        cwes=[f"CWE-{cwe}"] if cwe and cwe not in ("0", "-1") else [],
                        url=inst.get("uri"),
                        param=inst.get("param") or None,
                        target=site.get("@name"),
                        description=_text(alert.get("desc", "")),
                        evidence=" ".join(
                            x for x in (inst.get("evidence", ""), _text(alert.get("otherinfo", ""))) if x
                        ),
                        remediation=_text(alert.get("solution", "")),
                    )
                )
    return findings
