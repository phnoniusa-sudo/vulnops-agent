"""SARIF 2.1.0 parser (Semgrep, CodeQL and other SAST tools)."""

from __future__ import annotations

import re
from typing import Any

from ..models import Finding, cvss_to_severity

_CWE_RE = re.compile(r"cwe[-/_]?0*(\d+)", re.IGNORECASE)
_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def _cwes(tags: list[str]) -> list[str]:
    out = []
    for t in tags:
        m = _CWE_RE.search(t)
        if m and f"CWE-{m.group(1)}" not in out:
            out.append(f"CWE-{m.group(1)}")
    return out


def _tool_name(run: dict[str, Any]) -> str:
    name = run.get("tool", {}).get("driver", {}).get("name", "sarif").lower()
    if "semgrep" in name:
        return "semgrep"
    if "codeql" in name:
        return "codeql"
    return name.split()[0]


def parse_sarif(doc: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for run in doc.get("runs", []):
        tool = _tool_name(run)
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rule = rules.get(res.get("ruleId"), {})
            props = rule.get("properties", {}) or {}
            tags = list(props.get("tags", [])) + list(res.get("properties", {}).get("tags", []))
            sec = props.get("security-severity")
            cvss = float(sec) if sec not in (None, "") else None
            level = res.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
            severity = cvss_to_severity(cvss) if cvss is not None else _LEVEL.get(level, "medium")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            title = (rule.get("shortDescription") or {}).get("text") or res.get("ruleId", "")
            findings.append(
                Finding(
                    source=tool,
                    kind="sast",
                    rule_id=res.get("ruleId", ""),
                    title=title,
                    severity=severity,
                    cvss=cvss,
                    cwes=_cwes(tags),
                    file=loc.get("artifactLocation", {}).get("uri"),
                    line=loc.get("region", {}).get("startLine"),
                    description=(res.get("message") or {}).get("text", ""),
                    remediation=(rule.get("help") or {}).get("text", ""),
                )
            )
    return findings
