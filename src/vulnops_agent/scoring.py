"""Transparent, deterministic prioritization.

score (0-100) = severity  (CVSS x 4, max 40)
              + epss      (EPSS probability x 20, max 20)
              + kev       (20 if listed in CISA KEV)
              + exposure  (internet 10, internal 5, dev 1)
              + asset     (criticality 1-5 x 2, max 10)
              + evidence  (5 if confirmed by more than one tool or corroborated by SAST+DAST)
capped at 100.

Priority: P1 if score >= 70, or KEV on an internet-facing asset
          P2 if score >= 50
          P3 if score >= 30
          P4 otherwise

The LLM never changes scores or priorities. It only writes summaries.
"""

from __future__ import annotations

from .assets import Asset
from .models import Finding

EXPOSURE_POINTS = {"internet": 10.0, "internal": 5.0, "dev": 1.0}
SLA_DAYS = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}


def score_finding(f: Finding, asset: Asset) -> None:
    b = {
        "severity": round(min(f.effective_cvss(), 10.0) * 4, 1),
        "epss": round((f.epss or 0.0) * 20, 1),
        "kev": 20.0 if f.kev else 0.0,
        "exposure": EXPOSURE_POINTS[asset.exposure],
        "asset": float(asset.criticality * 2),
        "evidence": 5.0 if (len(f.sources) > 1 or f.corroborated_by) else 0.0,
    }
    f.score_breakdown = b
    f.score = round(min(sum(b.values()), 100.0), 1)
    if f.score >= 70 or (f.kev and asset.exposure == "internet"):
        f.priority = "P1"
    elif f.score >= 50:
        f.priority = "P2"
    elif f.score >= 30:
        f.priority = "P3"
    else:
        f.priority = "P4"


def prioritize(findings: list[Finding], assets: dict[str, Asset]) -> list[Finding]:
    for f in findings:
        score_finding(f, assets[f.asset or "unmapped"])
    return sorted(findings, key=lambda f: (f.priority, -f.score, f.id))
