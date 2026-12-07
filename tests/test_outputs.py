import json
from datetime import date
from pathlib import Path

from vulnops_agent.cli import main
from vulnops_agent.fixpr import write_drafts
from vulnops_agent.gate import gate_triage
from vulnops_agent.llm import CompromisedMockProvider, OpenAICompatibleProvider, provider_from_env
from vulnops_agent.report import render_markdown, to_json
from vulnops_agent.triage import run_triage

from .conftest import ROOT, SCANS


def test_markdown_report(result):
    md = render_markdown(result)
    assert "| P1 | 4 |" in md and "Untrusted input warnings" in md
    assert "<!--" not in md  # scanner HTML is escaped, not rendered


def test_json_report_roundtrip(result):
    doc = json.loads(json.dumps(to_json(result)))
    assert len(doc["findings"]) == 20 and doc["meta"]["llm_provider"].startswith("mock")


def test_fix_pr_drafts_are_drafts(result, tmp_path):
    paths = write_drafts(result.findings, tmp_path)
    assert paths
    for p in paths:
        text = p.read_text()
        assert "DRAFT" in text and "Not opened, not applied" in text and "needs-human-review" in text


def test_gate(result):
    triage = to_json(result)
    baseline = json.loads((ROOT / "samples/baseline.json").read_text())
    assert gate_triage(triage, baseline, date(2026, 12, 7)).ok
    # remove one KEV acceptance -> fail
    kev_id = next(f.id for f in result.findings if f.kev)
    trimmed = {"accepted": [a for a in baseline["accepted"] if a["id"] != kev_id]}
    res = gate_triage(triage, trimmed, date(2026, 12, 7))
    assert not res.ok and [f["id"] for f in res.failing] == [kev_id]
    # expired acceptances stop counting
    assert not gate_triage(triage, baseline, date(2027, 7, 1)).ok
    # acceptance without an approver is ignored
    bad = {"accepted": [dict(a, approved_by="") for a in baseline["accepted"]]}
    assert not gate_triage(triage, bad, date(2026, 12, 7)).ok


def test_compromised_provider_end_to_end():
    r = run_triage(
        sorted(SCANS.iterdir()), ROOT / "samples/assets.toml", ROOT / "data", CompromisedMockProvider()
    )
    assert all(f.ai_status.startswith("fallback") and f.needs_human_review for f in r.findings)
    assert [f.priority for f in r.findings].count("P1") == 4  # priorities unaffected


def test_provider_from_env():
    assert provider_from_env({}).name.startswith("mock")
    p = provider_from_env(
        {
            "VULNOPS_LLM_PROVIDER": "openai-compatible",
            "VULNOPS_LLM_API_KEY": "placeholder",
            "VULNOPS_LLM_MODEL": "m",
        }
    )
    assert isinstance(p, OpenAICompatibleProvider) and "placeholder" not in repr(p)
    import pytest

    with pytest.raises(ValueError):
        provider_from_env({"VULNOPS_LLM_PROVIDER": "openai-compatible"})
    with pytest.raises(ValueError):
        provider_from_env({"VULNOPS_LLM_PROVIDER": "other"})
    with pytest.raises(ValueError):
        OpenAICompatibleProvider("http://insecure.example", "m", "k")


def test_cli_triage_and_gate(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("VULNOPS_LLM_PROVIDER", raising=False)
    out = tmp_path / "out"
    args = [
        "--scans-dir",
        str(SCANS),
        "--assets",
        str(ROOT / "samples/assets.toml"),
        "--data",
        str(ROOT / "data"),
    ]
    assert main(["triage", *args, "--out", str(out), "--today", "2026-12-07"]) == 0
    assert (out / "triage.json").exists() and (out / "triage-report.md").exists()
    rc = main(
        [
            "gate",
            "--triage",
            str(out / "triage.json"),
            "--baseline",
            str(ROOT / "samples/baseline.json"),
            "--today",
            "2026-12-07",
        ]
    )
    assert rc == 0
    assert (
        main(["gate", "--triage", str(out / "triage.json"), "--baseline", str(Path(tmp_path / "none.json"))])
        == 1
    )
    assert main(["guard-demo", *args]) == 0
    assert "validator rejected" in capsys.readouterr().out
