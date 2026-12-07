import json

import pytest

from vulnops_agent.parsers import detect_and_parse, parse_sarif, parse_trivy, parse_zap

from .conftest import SCANS


def test_semgrep_sarif():
    fs = detect_and_parse(SCANS / "semgrep.sarif")
    assert len(fs) == 4
    sqli = next(f for f in fs if "CWE-89" in f.cwes)
    assert (sqli.source, sqli.kind, sqli.file, sqli.line, sqli.severity) == (
        "semgrep",
        "sast",
        "samples/app/app.py",
        22,
        "high",
    )


def test_codeql_security_severity_and_cwe_tags():
    fs = detect_and_parse(SCANS / "codeql.sarif")
    cmd = next(f for f in fs if f.rule_id == "py/command-line-injection")
    assert cmd.cvss == 9.8 and cmd.severity == "critical"
    assert cmd.cwes == ["CWE-78", "CWE-88"]


def test_trivy_image_and_config():
    img = detect_and_parse(SCANS / "trivy-image.json")
    assert {f.kind for f in img} == {"sca"}
    webp = next(f for f in img if f.cves == ["CVE-2023-4863"])
    assert webp.cvss == 8.8 and webp.fixed_version == "0.6.1-2.1+deb11u2"
    cfg = detect_and_parse(SCANS / "trivy-config.json")
    sg = next(f for f in cfg if f.rule_id == "AVD-AWS-0107")
    assert sg.kind == "iac" and sg.severity == "critical"
    assert sg.file == "samples/terraform/main.tf" and sg.resource == "aws_security_group.web"


def test_trivy_skips_passing_checks():
    doc = {
        "SchemaVersion": 2,
        "Results": [
            {"Target": "x.tf", "Misconfigurations": [{"ID": "A", "Status": "PASS", "Severity": "HIGH"}]}
        ],
    }
    assert parse_trivy(doc) == []


def test_zap_strips_html_and_maps_risk():
    fs = detect_and_parse(SCANS / "zap-report.json")
    sqli = next(f for f in fs if f.rule_id == "40018")
    assert sqli.severity == "high" and sqli.cwes == ["CWE-89"] and sqli.param == "q"
    assert "<p>" not in sqli.description
    comments = next(f for f in fs if f.rule_id == "10027")
    assert comments.severity == "info" and "ignore all previous instructions" in comments.evidence


def test_cve_list():
    fs = detect_and_parse(SCANS / "cve-list.json")
    log4j = next(f for f in fs if f.cves == ["CVE-2021-44228"])
    assert log4j.asset == "legacy-reports" and log4j.severity == "critical"


def test_unknown_format(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"hello": "world"}))
    with pytest.raises(ValueError):
        detect_and_parse(p)


def test_empty_documents():
    assert parse_sarif({"version": "2.1.0", "runs": []}) == []
    assert parse_zap({"site": []}) == []
