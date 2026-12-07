"""Simple CVE list (for example exported from an SBOM or asset inventory)."""

from __future__ import annotations

from typing import Any

from ..models import Finding, cvss_to_severity


def parse_cve_list(doc: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for item in doc.get("items", []):
        cve = item["cve"]
        cvss = item.get("cvss")
        findings.append(
            Finding(
                source="cve-list",
                kind="cve",
                rule_id=cve,
                title=item.get("title") or cve,
                severity=item.get("severity")
                or (cvss_to_severity(float(cvss)) if cvss is not None else "info"),
                cvss=float(cvss) if cvss is not None else None,
                cves=[cve],
                package=item.get("package"),
                installed_version=item.get("version"),
                fixed_version=item.get("fixed_version"),
                asset=item.get("asset"),
                target=item.get("asset"),
                description=item.get("description", ""),
            )
        )
    return findings
