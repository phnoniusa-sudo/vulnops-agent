from vulnops_agent.assets import DEFAULT_ASSET, Asset, load_assets
from vulnops_agent.dedupe import dedupe
from vulnops_agent.models import Finding
from vulnops_agent.scoring import score_finding


def by_title(result, text):
    return next(f for f in result.findings if text in f.title)


def test_counts(result):
    assert result.meta["raw_findings"] == 24
    assert result.meta["deduplicated_findings"] == 20


def test_sast_merged_across_tools(result):
    sqli = by_title(result, "SQL query built")
    assert sorted(sqli.sources) == ["codeql", "semgrep"]
    debug = by_title(result, "debug mode")  # CodeQL tags CWE-215 and CWE-489, Semgrep only CWE-489
    assert sorted(debug.sources) == ["codeql", "semgrep"]


def test_cve_merged_across_tools_but_not_across_assets(result):
    webp = [f for f in result.findings if "CVE-2023-4863" in f.cves]
    assert len(webp) == 1 and sorted(webp[0].sources) == ["cve-list", "trivy"]
    curl = [f for f in result.findings if "CVE-2023-38545" in f.cves]
    assert sorted(f.asset for f in curl) == ["build-runner", "shop-api"]


def test_sast_dast_corroboration(result):
    sast = by_title(result, "SQL query built")
    dast = next(f for f in result.findings if f.title == "SQL Injection")
    assert dast.id in sast.corroborated_by and sast.id in dast.corroborated_by


def test_ids_stable_and_unique(result):
    ids = [f.id for f in result.findings]
    assert len(ids) == len(set(ids)) and all(i.startswith("VO-") for i in ids)


def test_kev_internet_is_p1_and_order(result):
    p1 = [f for f in result.findings if f.priority == "P1"]
    assert {c for f in p1 for c in f.cves} == {
        "CVE-2021-44228",
        "CVE-2022-22965",
        "CVE-2023-4863",
        "CVE-2023-44487",
    }
    scores = [f.score for f in result.findings if f.priority == "P2"]
    assert scores == sorted(scores, reverse=True)


def test_score_breakdown_sums(result):
    for f in result.findings:
        assert abs(min(sum(f.score_breakdown.values()), 100) - f.score) < 0.11


def test_score_formula():
    f = Finding(
        source="t", kind="cve", rule_id="CVE-1", title="t", severity="critical", cvss=10.0, cves=["CVE-1"]
    )
    f.epss, f.kev = 1.0, True
    score_finding(f, Asset("a", 5, "internet"))
    assert f.score == 100.0 and f.priority == "P1"
    g = Finding(source="t", kind="sast", rule_id="r", title="t", severity="low")
    score_finding(g, Asset("b", 1, "dev"))
    assert g.score_breakdown["severity"] == 10.0 and g.priority == "P4"
    h = Finding(source="t", kind="cve", rule_id="CVE-2", title="t", severity="medium", cvss=5.0)
    h.kev = True
    score_finding(h, Asset("c", 1, "internet"))  # KEV on internet asset is always P1
    assert h.score < 70 and h.priority == "P1"


def test_unmapped_asset_default():
    f = Finding(source="t", kind="sast", rule_id="r", title="t", severity="high", file="elsewhere.py", line=1)
    from vulnops_agent.assets import match_asset

    assert match_asset(f, []) is DEFAULT_ASSET


def test_asset_validation(tmp_path):
    p = tmp_path / "a.toml"
    p.write_text('[[asset]]\nname="x"\ncriticality=9\nexposure="internet"\n')
    import pytest

    with pytest.raises(ValueError):
        load_assets(p)
    p.write_text('[[asset]]\nname="x"\ncriticality=2\nexposure="moon"\n')
    with pytest.raises(ValueError):
        load_assets(p)


def test_dedupe_keeps_highest_severity():
    a = Finding(
        source="x", kind="sast", rule_id="r1", title="t", severity="medium", cwes=["CWE-1"], file="f", line=1
    )
    b = Finding(
        source="y",
        kind="sast",
        rule_id="r2",
        title="t",
        severity="critical",
        cvss=9.1,
        cwes=["CWE-1"],
        file="f",
        line=1,
    )
    c = Finding(
        source="z", kind="sast", rule_id="r3", title="t", severity="low", cwes=["CWE-2"], file="f", line=1
    )
    out = dedupe([a, b, c])
    assert len(out) == 2
    merged = next(f for f in out if "CWE-1" in f.cwes)
    assert merged.severity == "critical" and merged.cvss == 9.1 and merged.sources == ["x", "y"]
