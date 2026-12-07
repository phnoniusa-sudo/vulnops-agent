"""EPSS and CISA KEV enrichment from cached local files (works offline).

Refreshing the cache is a separate, explicit step (see README); triage itself
never reaches the network, so results are reproducible and auditable.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path

from .models import Finding


@dataclass
class ThreatIntel:
    epss: dict[str, float]
    kev: dict[str, dict]
    epss_date: str = ""
    kev_version: str = ""

    @classmethod
    def load(cls, data_dir: Path) -> ThreatIntel:
        epss: dict[str, float] = {}
        epss_date = ""
        with open(data_dir / "epss-sample.csv", encoding="utf-8") as fh:
            first = fh.readline()
            if first.startswith("#"):
                epss_date = first.strip("# \n")
            else:
                fh.seek(0)
            for row in csv.DictReader(fh):
                epss[row["cve"].upper()] = float(row["epss"])
        kev_doc = json.loads((data_dir / "kev-sample.json").read_text(encoding="utf-8"))
        kev = {v["cveID"].upper(): v for v in kev_doc.get("vulnerabilities", [])}
        return cls(epss=epss, kev=kev, epss_date=epss_date, kev_version=kev_doc.get("catalogVersion", ""))

    def enrich(self, findings: list[Finding]) -> None:
        for f in findings:
            scores = [self.epss[c] for c in f.cves if c in self.epss]
            f.epss = max(scores) if scores else None
            kev_hits = [self.kev[c] for c in f.cves if c in self.kev]
            f.kev = bool(kev_hits)
            f.kev_due_date = min((k.get("dueDate", "") for k in kev_hits), default=None) or None
