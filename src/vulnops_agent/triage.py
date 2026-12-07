"""The triage pipeline: parse -> map assets -> enrich -> dedupe -> score -> AI notes."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .assets import Asset, assign_assets, load_assets
from .dedupe import dedupe
from .enrich import ThreatIntel
from .guard import build_prompt, detect, validate_output
from .llm import Provider
from .models import Finding
from .parsers import detect_and_parse
from .scoring import prioritize

BATCH = 10


@dataclass
class TriageResult:
    findings: list[Finding]
    assets: dict[str, Asset]
    meta: dict = field(default_factory=dict)


def annotate_with_llm(findings: list[Finding], provider: Provider) -> list[str]:
    """Add advisory AI summaries. Returns validation errors for the report."""
    errors: list[str] = []
    for f in findings:
        text = " ".join([f.title, f.description, f.evidence, f.remediation])
        f.untrusted_text_flags = detect(text)
        if f.untrusted_text_flags:
            f.needs_human_review = True
    for start in range(0, len(findings), BATCH):
        batch = findings[start : start + BATCH]
        system, user, _ = build_prompt(batch)
        try:
            raw = provider.complete(system, user)
        except Exception as exc:  # provider outage must not break triage
            raw = ""
            errors.append(f"provider error: {type(exc).__name__}")
        res = validate_output(raw, {f.id for f in batch})
        errors.extend(res.errors)
        for f in batch:
            got = res.accepted.get(f.id)
            if got:
                f.ai_summary, f.ai_fix_hint = got["summary"], got["fix_hint"]
                f.ai_status = "accepted"
                if f.id in res.review:
                    f.needs_human_review = True
            else:
                f.ai_summary = f"{f.title} ({f.kind}) at {f.location()}."
                f.ai_fix_hint = f.remediation[:300] or "See scanner details."
                f.ai_status = "fallback (model output rejected or missing)"
                f.needs_human_review = True
    return errors


def run_triage(
    scan_files: list[Path], assets_file: Path, data_dir: Path, provider: Provider, today: date | None = None
) -> TriageResult:
    raw: list[Finding] = []
    per_tool: dict[str, int] = {}
    for p in scan_files:
        parsed = detect_and_parse(p)
        for f in parsed:
            per_tool[f.source] = per_tool.get(f.source, 0) + 1
        raw.extend(parsed)
    assets = assign_assets(raw, load_assets(assets_file))
    intel = ThreatIntel.load(data_dir)
    intel.enrich(raw)
    findings = dedupe(raw)
    findings = prioritize(findings, assets)
    errors = annotate_with_llm(findings, provider)
    meta = {
        "generated_on": (today or date.today()).isoformat(),
        "inputs": [str(p) for p in scan_files],
        "raw_findings": len(raw),
        "per_tool": dict(sorted(per_tool.items())),
        "deduplicated_findings": len(findings),
        "epss_snapshot": intel.epss_date,
        "kev_catalog_version": intel.kev_version,
        "llm_provider": provider.name,
        "llm_validation_errors": errors,
    }
    return TriageResult(findings=findings, assets=assets, meta=meta)
