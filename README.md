# vulnops-agent

[![ci](https://github.com/phnoniusa-sudo/vulnops-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/phnoniusa-sudo/vulnops-agent/actions/workflows/ci.yml)
[![vuln-gate](https://github.com/phnoniusa-sudo/vulnops-agent/actions/workflows/vuln-gate.yml/badge.svg)](https://github.com/phnoniusa-sudo/vulnops-agent/actions/workflows/vuln-gate.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-3776AB)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

AI-assisted vulnerability triage. It takes findings from SAST (SARIF from
Semgrep or CodeQL), container and IaC scanning (Trivy), DAST (OWASP ZAP) and
CVE lists, normalizes and deduplicates them across tools, enriches them with
EPSS and CISA KEV, and ranks them with a transparent score. An LLM step then
writes short summaries and fix hints, behind guardrails that treat scanner
text as untrusted input.

The design rule: **code decides, the model explains, people act.** Scores,
priorities and CI gate decisions are deterministic. The model only writes
advisory text, which is validated before use. Nothing is auto-merged or
auto-applied.

Runs fully offline by default (cached threat-intel data and a deterministic
mock LLM). No API key needed. No runtime dependencies beyond the Python
standard library.

## Architecture

```mermaid
flowchart LR
  subgraph IN["Scanner outputs (untrusted)"]
    S1["SARIF<br/>Semgrep, CodeQL"]
    S2["Trivy JSON<br/>image + Terraform"]
    S3["ZAP JSON"]
    S4["CVE list"]
  end
  IN --> P["Parsers<br/>normalize"]
  P --> A["Asset mapping<br/>criticality, exposure"]
  TI[("Cached EPSS + KEV")] --> E["Enrich"]
  A --> E --> D["Cross-tool dedupe<br/>+ SAST/DAST correlation"]
  D --> SC["Transparent score<br/>P1..P4 (deterministic)"]
  SC --> G1["Guard: sanitize, detect,<br/>random delimiters"]
  G1 --> LLM["LLM provider<br/>(mock default)"]
  LLM --> G2["Guard: strict output<br/>schema validation"]
  G2 --> R["Triage report<br/>Markdown + JSON"]
  SC --> R
  R --> FX["Draft fix-PR text<br/>(never opened)"]
  R --> GATE["CI gate<br/>new KEV/critical fails"]
  R --> H["Human review"]
```

| Path | Purpose |
|---|---|
| `src/vulnops_agent/parsers/` | SARIF, Trivy (vulnerabilities and misconfigurations), ZAP, CVE list |
| `src/vulnops_agent/enrich.py` | EPSS and KEV from `data/` (offline) |
| `src/vulnops_agent/dedupe.py` | Cross-tool dedupe rules and SAST/DAST corroboration |
| `src/vulnops_agent/scoring.py` | Score formula and priority buckets |
| `src/vulnops_agent/guard.py` | Untrusted-input handling and output validation |
| `src/vulnops_agent/llm/` | Provider interface, deterministic mock, OpenAI-compatible provider |
| `src/vulnops_agent/fixpr.py` | Draft fix-PR descriptions |
| `src/vulnops_agent/gate.py` | CI guardrail with expiring risk acceptances |
| `samples/` | Small vulnerable app, Terraform, and pre-generated scanner outputs |
| `docs/` | AI risk review, vendor assessment template, HITL policy, demo output |

## Scoring

| Component | Points |
|---|---|
| Severity | CVSS (or mapped severity) x 4, max 40 |
| EPSS | probability x 20, max 20 |
| CISA KEV | 20 if listed |
| Exposure | internet 10, internal 5, dev 1 |
| Asset criticality | 1 to 5, x 2, max 10 |
| Evidence | 5 if found by more than one tool or corroborated by SAST and DAST |

Priority: **P1** at 70 or more, or any KEV finding on an internet-facing asset;
**P2** at 50 or more; **P3** at 30 or more; **P4** below. Target fix times are 7,
30, 90 and 180 days. Every finding in the report shows its breakdown.

## Setup

Requires Python 3.11 or newer.

```bash
git clone https://github.com/phnoniusa-sudo/vulnops-agent && cd vulnops-agent
make setup     # creates .venv and installs with dev extras (pytest, ruff)
make test      # pytest with coverage
make lint      # ruff check + format check
```

Run on your own scanner output:

```bash
vulnops triage --scan semgrep.sarif --scan trivy.json --scan zap.json \
  --assets assets.toml --data data --out out
vulnops gate --triage out/triage.json --baseline .vulnops-baseline.json
```

### Using a real LLM (optional)

The mock provider is the default. To use any OpenAI-compatible endpoint, set
environment variables (never commit them):

```bash
export VULNOPS_LLM_PROVIDER=openai-compatible
export VULNOPS_LLM_BASE_URL=https://api.example.com/v1   # https only
export VULNOPS_LLM_MODEL=<model-name>
export VULNOPS_LLM_API_KEY=<read from your secrets manager>
```

Complete the [model and vendor risk assessment](docs/model-vendor-risk-assessment.md)
first. The guardrails apply the same way to every provider.

## Demo

```bash
make demo      # or: ./scripts/demo.sh
```

The demo triages the bundled samples (24 raw findings from 5 tools, 20 after
dedupe), explains the top score, shows a planted instruction in ZAP evidence
being flagged, runs a simulated model that obeyed that instruction and shows
the validator rejecting all of its output, runs the CI gate in both passing
and failing cases, and prints a draft fix-PR description.

- Full output: [docs/demo-output.md](docs/demo-output.md)
- Sample report: [docs/sample-triage-report.md](docs/sample-triage-report.md) ([JSON](docs/sample-triage.json))
- Sample fix-PR draft: [docs/sample-fix-pr-draft.md](docs/sample-fix-pr-draft.md)

![vulnops-agent demo output](docs/demo.png)

## Governance artifacts

- [AI risk review](docs/ai-risk-review.md): OWASP Top 10 for LLM Applications 2025 review of this agent.
- [Model and vendor risk assessment template](docs/model-vendor-risk-assessment.md) with NIST AI RMF, ISO/IEC 42001 and SOC 2 alignment.
- [Human-in-the-loop policy](docs/human-in-the-loop-policy.md): never auto-merge, never auto-apply, expiring risk acceptances.
- [Untrusted input handling](docs/untrusted-input-handling.md): how scanner text is guarded before and after the model.

## CI

- `.github/workflows/ci.yml`: ruff, pytest with coverage on Python 3.11 to 3.13, and the end-to-end demo.
- `.github/workflows/vuln-gate.yml`: example guardrail for a service repo. It triages scanner output, fails on new KEV-listed or critical findings that lack an approved, unexpired acceptance, and uploads the report and draft fix-PR text as artifacts. It needs no secrets and has read-only permissions. The sample acceptances expire on 2027-06-30, after which the example gate fails until someone renews them, which is the intended behavior.

## What this demonstrates

Mapped to the requirements in three public job postings.

**Fastly, Sr. Security Engineer, Vulnerability Management**

| Requirement | Where |
|---|---|
| Vulnerability management across cloud, infrastructure and applications | One pipeline for app code (SAST, DAST), containers and dependencies (SCA), and Terraform (IaC) |
| Agentic workflows / AI agents for security tasks | LLM triage step with a provider interface, batching and fallbacks |
| Python | Whole codebase, typed, standard library only at runtime |
| CI/CD guardrails | `vulnops gate` and the example workflow; fails closed on new KEV or critical findings |
| Terraform | Sample Terraform and Trivy misconfiguration parsing and prioritization |
| SAST/DAST triage (bonus) | SARIF and ZAP parsers, cross-tool dedupe, SAST/DAST corroboration |
| LLM-generated fix PRs (bonus) | Draft fix-PR descriptions with reviewer checklists, never opened automatically |
| Prioritization with threat intel | EPSS, CISA KEV, exposure and asset criticality in a transparent score |

**Affirm, Staff Security Engineer, Enterprise AI**

| Requirement | Where |
|---|---|
| AI/LLM security architecture | Model isolated to advisory text; deterministic decisions; guard before and after the model |
| Threat modeling against the OWASP Top 10 for LLMs | [AI risk review](docs/ai-risk-review.md) covering LLM01 to LLM10 |
| AI governance artifacts | Risk review, human-in-the-loop policy, untrusted-input standard |
| Vendor and model risk assessments | [Assessment template](docs/model-vendor-risk-assessment.md) |
| Regulated environments (plus) | SOC 2 and ISO/IEC 42001 alignment in the vendor template; expiring, approved risk acceptances |

**Tailscale, Security Software Engineer**

| Requirement | Where |
|---|---|
| Threat modeling and prioritization | Risk review and the scoring model |
| Application security | Sample findings across injection, deserialization, CSRF and headers, with remediation guidance |
| Defense in depth | Five layers in `guard.py`, plus the deterministic gate |

See also the companion project [mcp-guard](https://github.com/phnoniusa-sudo/mcp-guard) (Go security proxy for MCP servers).

## Limitations

Portfolio project. The sample scanner outputs are hand-curated to match the
sample app; EPSS and KEV files are small illustrative snapshots, not live
feeds. The injection detector is a tripwire, not a guarantee; the real
protection is that the model has no authority.

## License

MIT. See [LICENSE](LICENSE).
