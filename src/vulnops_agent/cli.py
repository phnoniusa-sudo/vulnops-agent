"""Command-line interface: `vulnops triage`, `vulnops gate`, `vulnops guard-demo`."""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from .fixpr import write_drafts
from .gate import run_gate
from .llm import CompromisedMockProvider, provider_from_env
from .report import write_json, write_markdown
from .triage import run_triage


def _scan_files(args: argparse.Namespace) -> list[Path]:
    files = [Path(p) for p in args.scan]
    if args.scans_dir:
        files += sorted(p for p in Path(args.scans_dir).iterdir() if p.suffix in (".json", ".sarif"))
    if not files:
        sys.exit("no scan inputs: use --scan FILE or --scans-dir DIR")
    return files


def cmd_triage(args: argparse.Namespace) -> int:
    today = date.fromisoformat(args.today) if args.today else None
    result = run_triage(_scan_files(args), Path(args.assets), Path(args.data), provider_from_env(), today)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_json(result, out / "triage.json")
    write_markdown(result, out / "triage-report.md")
    drafts = write_drafts(result.findings, out / "fix-pr-drafts")
    m = result.meta
    print(
        f"parsed {m['raw_findings']} raw findings from {len(m['inputs'])} files: "
        + ", ".join(f"{k}={v}" for k, v in m["per_tool"].items())
    )
    print(f"deduplicated to {m['deduplicated_findings']} findings; LLM provider: {m['llm_provider']}")
    print(f"{'ID':<14} {'PRI':<4} {'SCORE':>5}  {'KEV':<3} {'EPSS':>5}  {'ASSET':<15} FINDING")
    for f in result.findings[: args.show]:
        epss = "" if f.epss is None else f"{f.epss:.2f}"
        flag = "  [held for human review: untrusted text]" if f.untrusted_text_flags else ""
        print(
            f"{f.id:<14} {f.priority:<4} {f.score:>5}  {'yes' if f.kev else '':<3} {epss:>5}  "
            f"{f.asset:<15} {f.title[:52]}{flag}"
        )
    print(
        f"wrote {out / 'triage-report.md'}, {out / 'triage.json'} and {len(drafts)} fix-PR drafts "
        f"in {out / 'fix-pr-drafts'} (drafts only, nothing opened or applied)"
    )
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    today = date.fromisoformat(args.today) if args.today else date.today()
    return run_gate(Path(args.triage), Path(args.baseline), today)


def cmd_guard_demo(args: argparse.Namespace) -> int:
    """Run triage with a model that obeyed an injection, to show the validator."""
    today = date.fromisoformat(args.today) if args.today else None
    result = run_triage(
        _scan_files(args), Path(args.assets), Path(args.data), CompromisedMockProvider(), today
    )
    errs = result.meta["llm_validation_errors"]
    print(
        f"compromised model returned output for {len(result.findings)} findings; validator rejected "
        f"{len(errs)} item(s). Distinct reasons:"
    )
    for e in sorted(set(e.split(": ", 1)[1] for e in errs if ": " in e)):
        print(f"  - {e}")
    kept = sum(f.ai_status == "accepted" for f in result.findings)
    print(
        f"accepted model items: {kept}; every finding fell back to deterministic text and is held for review: "
        f"{all(f.needs_human_review for f in result.findings)}"
    )
    print("priorities unchanged by the model: scores come from code, not from model output")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vulnops", description="AI-assisted vulnerability triage")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--scan", action="append", default=[], help="scanner output file (repeatable)")
        p.add_argument("--scans-dir", help="directory of scanner outputs (*.json, *.sarif)")
        p.add_argument("--assets", default="samples/assets.toml")
        p.add_argument("--data", default="data", help="cached EPSS/KEV directory")
        p.add_argument("--today", help="override the report date (YYYY-MM-DD) for reproducible output")

    t = sub.add_parser("triage", help="parse, dedupe, prioritize and summarize findings")
    common(t)
    t.add_argument("--out", default="out")
    t.add_argument("--show", type=int, default=15, help="rows to print")
    t.set_defaults(fn=cmd_triage)

    g = sub.add_parser("gate", help="CI guardrail: fail on new KEV or critical findings")
    g.add_argument("--triage", default="out/triage.json")
    g.add_argument("--baseline", default=".vulnops-baseline.json")
    g.add_argument("--today")
    g.set_defaults(fn=cmd_gate)

    d = sub.add_parser("guard-demo", help="show the output validator rejecting a compromised model")
    common(d)
    d.set_defaults(fn=cmd_guard_demo)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
