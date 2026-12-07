"""Cross-tool deduplication and correlation.

Rules (documented so reviewers can predict the outcome):

* SAST: same asset + file + line and at least one shared CWE -> one finding
  (e.g. Semgrep and CodeQL; CodeQL often tags several CWEs per rule)
* SCA/CVE: same asset + CVE + package   -> one finding (e.g. Trivy and the CVE list)
* IaC: same asset + rule + resource     -> one finding
* DAST: same asset + rule + URL path + param -> one finding
* SAST and DAST findings on the same asset with the same CWE are not merged
  (different locations) but are cross-linked as corroborating each other.
"""

from __future__ import annotations

import hashlib
from urllib.parse import urlparse

from .models import SEVERITIES, Finding


def dedupe_key(f: Finding) -> str:
    cwe = f.cwes[0] if f.cwes else f.rule_id
    if f.kind == "sast":
        return f"sast|{f.asset}|{f.file}|{f.line}|{cwe}"
    if f.kind in ("sca", "cve") and f.cves:
        return f"vuln|{f.asset}|{f.cves[0]}|{(f.package or '').lower()}"
    if f.kind == "iac":
        return f"iac|{f.asset}|{f.rule_id}|{f.resource}"
    if f.kind == "dast":
        path = urlparse(f.url or "").path
        return f"dast|{f.asset}|{f.rule_id}|{path}|{f.param}"
    return f"{f.kind}|{f.asset}|{f.rule_id}|{f.location()}"


def finding_id(key: str) -> str:
    return "VO-" + hashlib.sha256(key.encode()).hexdigest()[:10]


def _merge(a: Finding, b: Finding) -> None:
    for s in b.sources:
        if s not in a.sources:
            a.sources.append(s)
    if SEVERITIES.index(b.severity) < SEVERITIES.index(a.severity):
        a.severity = b.severity
    if b.cvss is not None and (a.cvss is None or b.cvss > a.cvss):
        a.cvss = b.cvss
    for c in b.cwes:
        if c not in a.cwes:
            a.cwes.append(c)
    a.fixed_version = a.fixed_version or b.fixed_version
    a.remediation = a.remediation or b.remediation
    a.installed_version = a.installed_version or b.installed_version


def _sast_id(f: Finding) -> str:
    primary = min(f.cwes, key=lambda c: int(c.split("-")[1])) if f.cwes else f.rule_id
    return finding_id(f"sast|{f.asset}|{f.file}|{f.line}|{primary}")


def dedupe(findings: list[Finding]) -> list[Finding]:
    merged: dict[str, Finding] = {}
    sast_by_loc: dict[tuple, list[Finding]] = {}
    for f in findings:
        if f.kind == "sast":
            cluster = sast_by_loc.setdefault((f.asset, f.file, f.line), [])
            match = next(
                (
                    c
                    for c in cluster
                    if set(c.cwes) & set(f.cwes) or (not c.cwes and not f.cwes and c.rule_id == f.rule_id)
                ),
                None,
            )
            if match:
                _merge(match, f)
            else:
                cluster.append(f)
            continue
        key = dedupe_key(f)
        if key in merged:
            _merge(merged[key], f)
        else:
            f.id = finding_id(key)
            merged[key] = f
    out = list(merged.values())
    for cluster in sast_by_loc.values():
        for f in cluster:
            f.id = _sast_id(f)
            out.append(f)
    _correlate(out)
    return out


def _correlate(findings: list[Finding]) -> None:
    sast = [f for f in findings if f.kind == "sast"]
    dast = [f for f in findings if f.kind == "dast"]
    for s in sast:
        for d in dast:
            if s.asset == d.asset and set(s.cwes) & set(d.cwes):
                s.corroborated_by.append(d.id)
                d.corroborated_by.append(s.id)
