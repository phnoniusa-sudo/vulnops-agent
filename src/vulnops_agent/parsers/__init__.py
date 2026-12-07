"""Scanner output parsers. Each returns a list of Finding objects."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding
from .cvelist import parse_cve_list
from .sarif import parse_sarif
from .trivy import parse_trivy
from .zap import parse_zap

__all__ = ["detect_and_parse", "parse_cve_list", "parse_sarif", "parse_trivy", "parse_zap", "parse_dir"]


def detect_and_parse(path: Path) -> list[Finding]:
    """Detect the format from the document's structure (not the file name)."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(doc, dict) and "runs" in doc and str(doc.get("version", "")).startswith("2."):
        return parse_sarif(doc)
    if isinstance(doc, dict) and "SchemaVersion" in doc and "Results" in doc:
        return parse_trivy(doc)
    if isinstance(doc, dict) and "site" in doc and ("@programName" in doc or "@version" in doc):
        return parse_zap(doc)
    if isinstance(doc, dict) and doc.get("format") == "vulnops-cve-list":
        return parse_cve_list(doc)
    raise ValueError(f"{path}: unrecognized scanner format")


def parse_dir(directory: Path) -> list[Finding]:
    findings: list[Finding] = []
    for p in sorted(directory.iterdir()):
        if p.suffix.lower() in {".json", ".sarif"}:
            findings.extend(detect_and_parse(p))
    return findings
