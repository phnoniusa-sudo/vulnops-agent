"""Trivy JSON parser: image/filesystem vulnerabilities and IaC misconfigurations."""

from __future__ import annotations

from typing import Any

from ..models import Finding


def _cvss(v: dict[str, Any]) -> float | None:
    scores = []
    for vendor in ("nvd", "ghsa", "redhat"):
        s = (v.get("CVSS") or {}).get(vendor, {}).get("V3Score")
        if s is not None:
            scores.append(float(s))
    return scores[0] if scores else None


def parse_trivy(doc: dict[str, Any]) -> list[Finding]:
    artifact = doc.get("ArtifactName", "")
    findings: list[Finding] = []
    for result in doc.get("Results", []) or []:
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities", []) or []:
            vid = v.get("VulnerabilityID", "")
            findings.append(
                Finding(
                    source="trivy",
                    kind="sca",
                    rule_id=vid,
                    title=v.get("Title") or vid,
                    severity=v.get("Severity", "unknown"),
                    cvss=_cvss(v),
                    cves=[vid] if vid.startswith("CVE-") else [],
                    cwes=list(v.get("CweIDs") or []),
                    package=v.get("PkgName"),
                    installed_version=v.get("InstalledVersion"),
                    fixed_version=v.get("FixedVersion") or None,
                    target=artifact or target,
                    description=v.get("Description", ""),
                )
            )
        for m in result.get("Misconfigurations", []) or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            cause = m.get("CauseMetadata") or {}
            findings.append(
                Finding(
                    source="trivy",
                    kind="iac",
                    rule_id=m.get("AVDID") or m.get("ID", ""),
                    title=m.get("Title", ""),
                    severity=m.get("Severity", "unknown"),
                    file=f"{artifact.rstrip('/')}/{target}" if artifact else target,
                    line=cause.get("StartLine"),
                    resource=cause.get("Resource"),
                    target=artifact or target,
                    description=m.get("Message") or m.get("Description", ""),
                    remediation=m.get("Resolution", ""),
                )
            )
    return findings
