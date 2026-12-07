"""Markdown and JSON report writers."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .scoring import SLA_DAYS
from .triage import TriageResult


def to_json(result: TriageResult) -> dict:
    return {
        "meta": result.meta,
        "scoring": "see docs/scoring in README; deterministic, the LLM cannot change it",
        "findings": [f.to_dict() for f in result.findings],
    }


def write_json(result: TriageResult, path: Path) -> None:
    path.write_text(json.dumps(to_json(result), indent=2) + "\n", encoding="utf-8")


def _md_escape(s: str) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


def render_markdown(result: TriageResult, top: int = 25) -> str:
    m = result.meta
    pc = Counter(f.priority for f in result.findings)
    lines = [
        "# Vulnerability triage report",
        "",
        f"Generated on {m['generated_on']} by vulnops-agent. "
        "Scores and priorities are deterministic; AI text is advisory and was validated before use.",
        "",
        "## Run summary",
        "",
        "| Item | Value |",
        "|---|---|",
        f"| Raw findings | {m['raw_findings']} ({', '.join(f'{k}: {v}' for k, v in m['per_tool'].items())}) |",
        f"| After cross-tool dedupe | {m['deduplicated_findings']} |",
        f"| EPSS snapshot | {m['epss_snapshot']} |",
        f"| KEV catalog | {m['kev_catalog_version']} |",
        f"| LLM provider | {m['llm_provider']} |",
        f"| Model outputs rejected by validator | {len(m['llm_validation_errors'])} |",
        f"| Findings needing human review | {sum(f.needs_human_review for f in result.findings)} |",
        "",
        "| Priority | Count | Target fix time |",
        "|---|---|---|",
    ]
    for p in ("P1", "P2", "P3", "P4"):
        lines.append(f"| {p} | {pc.get(p, 0)} | {SLA_DAYS[p]} days |")
    lines += [
        "",
        "## Prioritized findings",
        "",
        "| # | ID | Pri | Score | Finding | Asset | Location | Sources | KEV | EPSS |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for i, f in enumerate(result.findings[:top], 1):
        lines.append(
            f"| {i} | `{f.id}` | {f.priority} | {f.score} | {_md_escape(f.title)[:70]} | {f.asset} | "
            f"{_md_escape(f.location())[:60]} | {', '.join(f.sources)} | {'yes' if f.kev else ''} | "
            f"{'' if f.epss is None else f'{f.epss:.2f}'} |"
        )
    lines += ["", "## Details (P1 and P2)", ""]
    for f in result.findings:
        if f.priority not in ("P1", "P2"):
            continue
        b = f.score_breakdown
        lines += [
            f"### {f.priority} `{f.id}`: {_md_escape(f.title)}",
            "",
            f"- **Asset:** {f.asset} ({result.assets[f.asset].exposure}, "
            f"criticality {result.assets[f.asset].criticality})",
            f"- **Location:** {_md_escape(f.location())}",
            f"- **Identifiers:** {', '.join(f.cves + f.cwes) or f.rule_id}",
            f"- **Sources:** {', '.join(f.sources)}"
            + (f"; corroborated by {', '.join(f.corroborated_by)}" if f.corroborated_by else ""),
            f"- **Score {f.score}** = severity {b['severity']} + EPSS {b['epss']} + KEV {b['kev']} + "
            f"exposure {b['exposure']} + asset {b['asset']} + evidence {b['evidence']}",
        ]
        if f.kev:
            lines.append(f"- **CISA KEV:** listed (due date in catalog: {f.kev_due_date})")
        if f.fixed_version:
            lines.append(f"- **Fixed version:** {f.package} {f.fixed_version}")
        lines += [
            f"- **AI summary ({f.ai_status}):** {_md_escape(f.ai_summary)}",
            f"- **AI fix hint:** {_md_escape(f.ai_fix_hint)}",
        ]
        if f.untrusted_text_flags:
            lines.append(
                f"- **Untrusted input warning:** scanner text contains {', '.join(f.untrusted_text_flags)}"
            )
        if f.needs_human_review:
            lines.append("- **Needs human review** before any status change")
        lines.append("")
    flagged = [f for f in result.findings if f.untrusted_text_flags]
    if flagged:
        lines += [
            "## Untrusted input warnings",
            "",
            "These findings contain instruction-like text in scanner output. It was passed to the model "
            "only as delimited data, and the findings are held for human review.",
            "",
        ]
        for f in flagged:
            lines.append(
                f"- `{f.id}` {_md_escape(f.title)} ({f.source}): {', '.join(f.untrusted_text_flags)}"
            )
        lines.append("")
    if m["llm_validation_errors"]:
        lines += (
            ["## Rejected model output", ""]
            + [f"- {_md_escape(e)}" for e in m["llm_validation_errors"]]
            + [""]
        )
    return "\n".join(lines)


def write_markdown(result: TriageResult, path: Path) -> None:
    path.write_text(render_markdown(result), encoding="utf-8")
