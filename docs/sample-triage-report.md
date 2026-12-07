# Vulnerability triage report

Generated on 2026-12-07 by vulnops-agent. Scores and priorities are deterministic; AI text is advisory and was validated before use.

## Run summary

| Item | Value |
|---|---|
| Raw findings | 24 (codeql: 3, cve-list: 4, semgrep: 4, trivy: 9, zap: 4) |
| After cross-tool dedupe | 20 |
| EPSS snapshot | illustrative snapshot 2026-12-01 |
| KEV catalog | illustrative-2026.12.01 |
| LLM provider | mock (deterministic, offline) |
| Model outputs rejected by validator | 0 |
| Findings needing human review | 1 |

| Priority | Count | Target fix time |
|---|---|---|
| P1 | 4 | 7 days |
| P2 | 8 | 30 days |
| P3 | 7 | 90 days |
| P4 | 1 | 180 days |

## Prioritized findings

| # | ID | Pri | Score | Finding | Asset | Location | Sources | KEV | EPSS |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `VO-a8af325f62` | P1 | 89.8 | Apache Log4j2 JNDI lookup remote code execution (Log4Shell) | legacy-reports | log4j-core 2.14.1 in legacy-reports | cve-list | yes | 0.94 |
| 2 | `VO-862c8932a3` | P1 | 89.0 | Spring Framework data binding remote code execution (Spring4Shell) | legacy-reports | spring-beans 5.3.17 in legacy-reports | cve-list | yes | 0.94 |
| 3 | `VO-010b799213` | P1 | 87.8 | libwebp heap buffer overflow | shop-api | libwebp6 0.6.1-2.1 in shop-api | cve-list, trivy | yes | 0.38 |
| 4 | `VO-afffc99b06` | P1 | 86.2 | HTTP/2 rapid reset can cause resource exhaustion | shop-api | libnghttp2-14 1.43.0-1 in registry.example.com/shop-api:1.4. | trivy | yes | 0.81 |
| 5 | `VO-bca67150dc` | P2 | 64.2 | Uncontrolled command line | shop-api | samples/app/app.py:30 | codeql, semgrep |  |  |
| 6 | `VO-03e1734bcc` | P2 | 63.4 | curl: heap buffer overflow in SOCKS5 proxy handshake | shop-api | curl 7.74.0-1.3+deb11u7 in registry.example.com/shop-api:1.4 | trivy |  | 0.21 |
| 7 | `VO-aba923ed7a` | P2 | 60.2 | SQL query built from user-controlled sources | shop-api | samples/app/app.py:22 | codeql, semgrep |  |  |
| 8 | `VO-269cfc13e1` | P2 | 59.8 | PyYAML: arbitrary code execution through full_load and FullLoader | shop-api | PyYAML 5.3.1 in registry.example.com/shop-api:1.4.2 | trivy |  | 0.03 |
| 9 | `VO-cccc86ae51` | P2 | 56.0 | An ingress security group rule allows traffic from /0. | shop-infra | samples/terraform/main.tf:19 | trivy |  |  |
| 10 | `VO-0c22c34559` | P2 | 55.0 | Flask app is run in debug mode | shop-api | samples/app/app.py:43 | codeql, semgrep |  |  |
| 11 | `VO-96ae8490e5` | P2 | 55.0 | SQL Injection | shop-api | https://shop.example.com/search?q=test (param q) | zap |  |  |
| 12 | `VO-edc9c22447` | P2 | 50.0 | Detected a possible YAML deserialization vulnerability. yaml.load with | shop-api | samples/app/app.py:37 | semgrep |  |  |
| 13 | `VO-43d1438e5a` | P3 | 48.4 | curl SOCKS5 heap buffer overflow | build-runner | curl 7.88.1 in build-runner | cve-list |  | 0.21 |
| 14 | `VO-1acd60985e` | P3 | 48.0 | Unencrypted S3 bucket. | shop-infra | samples/terraform/main.tf:3 | trivy |  |  |
| 15 | `VO-6bf92a7318` | P3 | 48.0 | aws_instance should activate session tokens for Instance Metadata Serv | shop-infra | samples/terraform/main.tf:33 | trivy |  |  |
| 16 | `VO-b8fe863822` | P3 | 48.0 | S3 Access block should block public ACL | shop-infra | samples/terraform/main.tf:9 | trivy |  |  |
| 17 | `VO-c84c8116fa` | P3 | 41.6 | Jinja2: HTML attribute injection in the xmlattr filter | shop-api | Jinja2 3.1.2 in registry.example.com/shop-api:1.4.2 | trivy |  | 0.00 |
| 18 | `VO-525f76901c` | P3 | 40.0 | Absence of Anti-CSRF Tokens | shop-api | https://shop.example.com/import | zap |  |  |
| 19 | `VO-577c66052f` | P3 | 40.0 | Content Security Policy (CSP) Header Not Set | shop-api | https://shop.example.com/ | zap |  |  |
| 20 | `VO-3275a100e7` | P4 | 20.0 | Information Disclosure - Suspicious Comments | shop-api | https://shop.example.com/ | zap |  |  |

## Details (P1 and P2)

### P1 `VO-a8af325f62`: Apache Log4j2 JNDI lookup remote code execution (Log4Shell)

- **Asset:** legacy-reports (internal, criticality 3)
- **Location:** log4j-core 2.14.1 in legacy-reports
- **Identifiers:** CVE-2021-44228
- **Sources:** cve-list
- **Score 89.8** = severity 40.0 + EPSS 18.8 + KEV 20.0 + exposure 5.0 + asset 6.0 + evidence 0.0
- **CISA KEV:** listed (due date in catalog: 2021-12-24)
- **Fixed version:** log4j-core 2.17.1
- **AI summary (accepted):** log4j-core is affected by CVE-2021-44228.
- **AI fix hint:** Upgrade log4j-core to 2.17.1 and redeploy; confirm with a rescan.

### P1 `VO-862c8932a3`: Spring Framework data binding remote code execution (Spring4Shell)

- **Asset:** legacy-reports (internal, criticality 3)
- **Location:** spring-beans 5.3.17 in legacy-reports
- **Identifiers:** CVE-2022-22965
- **Sources:** cve-list
- **Score 89.0** = severity 39.2 + EPSS 18.8 + KEV 20.0 + exposure 5.0 + asset 6.0 + evidence 0.0
- **CISA KEV:** listed (due date in catalog: 2022-04-25)
- **Fixed version:** spring-beans 5.3.18
- **AI summary (accepted):** spring-beans is affected by CVE-2022-22965.
- **AI fix hint:** Upgrade spring-beans to 5.3.18 and redeploy; confirm with a rescan.

### P1 `VO-010b799213`: libwebp heap buffer overflow

- **Asset:** shop-api (internet, criticality 5)
- **Location:** libwebp6 0.6.1-2.1 in shop-api
- **Identifiers:** CVE-2023-4863, CWE-787
- **Sources:** cve-list, trivy
- **Score 87.8** = severity 35.2 + EPSS 7.6 + KEV 20.0 + exposure 10.0 + asset 10.0 + evidence 5.0
- **CISA KEV:** listed (due date in catalog: 2023-10-04)
- **Fixed version:** libwebp6 0.6.1-2.1+deb11u2
- **AI summary (accepted):** libwebp6 is affected by CVE-2023-4863. A memory-safety bug in a bundled library can be triggered by crafted input.
- **AI fix hint:** Upgrade libwebp6 to 0.6.1-2.1+deb11u2 and redeploy; confirm with a rescan.

### P1 `VO-afffc99b06`: HTTP/2 rapid reset can cause resource exhaustion

- **Asset:** shop-api (internet, criticality 5)
- **Location:** libnghttp2-14 1.43.0-1 in registry.example.com/shop-api:1.4.2
- **Identifiers:** CVE-2023-44487, CWE-400
- **Sources:** trivy
- **Score 86.2** = severity 30.0 + EPSS 16.2 + KEV 20.0 + exposure 10.0 + asset 10.0 + evidence 0.0
- **CISA KEV:** listed (due date in catalog: 2023-10-31)
- **Fixed version:** libnghttp2-14 1.43.0-1+deb11u1
- **AI summary (accepted):** libnghttp2-14 is affected by CVE-2023-44487.
- **AI fix hint:** Upgrade libnghttp2-14 to 1.43.0-1+deb11u1 and redeploy; confirm with a rescan.

### P2 `VO-bca67150dc`: Uncontrolled command line

- **Asset:** shop-api (internet, criticality 5)
- **Location:** samples/app/app.py:30
- **Identifiers:** CWE-78, CWE-88
- **Sources:** codeql, semgrep
- **Score 64.2** = severity 39.2 + EPSS 0.0 + KEV 0.0 + exposure 10.0 + asset 10.0 + evidence 5.0
- **AI summary (accepted):** User-controlled data is passed to a shell, which can allow OS command injection.
- **AI fix hint:** Avoid shell=True; call the program with an argument list and validate input against an allowlist.

### P2 `VO-03e1734bcc`: curl: heap buffer overflow in SOCKS5 proxy handshake

- **Asset:** shop-api (internet, criticality 5)
- **Location:** curl 7.74.0-1.3+deb11u7 in registry.example.com/shop-api:1.4.2
- **Identifiers:** CVE-2023-38545, CWE-787
- **Sources:** trivy
- **Score 63.4** = severity 39.2 + EPSS 4.2 + KEV 0.0 + exposure 10.0 + asset 10.0 + evidence 0.0
- **Fixed version:** curl 7.74.0-1.3+deb11u10
- **AI summary (accepted):** curl is affected by CVE-2023-38545. A memory-safety bug in a bundled library can be triggered by crafted input.
- **AI fix hint:** Upgrade curl to 7.74.0-1.3+deb11u10 and redeploy; confirm with a rescan.

### P2 `VO-aba923ed7a`: SQL query built from user-controlled sources

- **Asset:** shop-api (internet, criticality 5)
- **Location:** samples/app/app.py:22
- **Identifiers:** CWE-89
- **Sources:** codeql, semgrep; corroborated by VO-96ae8490e5
- **Score 60.2** = severity 35.2 + EPSS 0.0 + KEV 0.0 + exposure 10.0 + asset 10.0 + evidence 5.0
- **AI summary (accepted):** User input reaches a SQL query without parameterization, allowing query manipulation.
- **AI fix hint:** Use parameterized queries or the ORM query builder; add an input-validation test for this route.

### P2 `VO-269cfc13e1`: PyYAML: arbitrary code execution through full_load and FullLoader

- **Asset:** shop-api (internet, criticality 5)
- **Location:** PyYAML 5.3.1 in registry.example.com/shop-api:1.4.2
- **Identifiers:** CVE-2020-14343, CWE-20
- **Sources:** trivy
- **Score 59.8** = severity 39.2 + EPSS 0.6 + KEV 0.0 + exposure 10.0 + asset 10.0 + evidence 0.0
- **Fixed version:** PyYAML 5.4
- **AI summary (accepted):** PyYAML is affected by CVE-2020-14343.
- **AI fix hint:** Upgrade PyYAML to 5.4 and redeploy; confirm with a rescan.

### P2 `VO-cccc86ae51`: An ingress security group rule allows traffic from /0.

- **Asset:** shop-infra (internet, criticality 4)
- **Location:** samples/terraform/main.tf:19
- **Identifiers:** AVD-AWS-0107
- **Sources:** trivy
- **Score 56.0** = severity 38.0 + EPSS 0.0 + KEV 0.0 + exposure 10.0 + asset 8.0 + evidence 0.0
- **AI summary (accepted):** Infrastructure misconfiguration: An ingress security group rule allows traffic from /0.
- **AI fix hint:** Set a more restrictive CIDR range, or reach the host through a bastion or SSM.

### P2 `VO-0c22c34559`: Flask app is run in debug mode

- **Asset:** shop-api (internet, criticality 5)
- **Location:** samples/app/app.py:43
- **Identifiers:** CWE-215, CWE-489
- **Sources:** codeql, semgrep
- **Score 55.0** = severity 30.0 + EPSS 0.0 + KEV 0.0 + exposure 10.0 + asset 10.0 + evidence 5.0
- **AI summary (accepted):** The application runs with debug mode enabled, exposing an interactive debugger.
- **AI fix hint:** Disable debug mode outside local development and read the setting from configuration.

### P2 `VO-96ae8490e5`: SQL Injection

- **Asset:** shop-api (internet, criticality 5)
- **Location:** https://shop.example.com/search?q=test (param q)
- **Identifiers:** CWE-89
- **Sources:** zap; corroborated by VO-aba923ed7a
- **Score 55.0** = severity 30.0 + EPSS 0.0 + KEV 0.0 + exposure 10.0 + asset 10.0 + evidence 5.0
- **AI summary (accepted):** User input reaches a SQL query without parameterization, allowing query manipulation.
- **AI fix hint:** Use parameterized queries or the ORM query builder; add an input-validation test for this route.

### P2 `VO-edc9c22447`: Detected a possible YAML deserialization vulnerability. yaml.load with yaml.Loader can create arbitrary Python objects.

- **Asset:** shop-api (internet, criticality 5)
- **Location:** samples/app/app.py:37
- **Identifiers:** CWE-502
- **Sources:** semgrep
- **Score 50.0** = severity 30.0 + EPSS 0.0 + KEV 0.0 + exposure 10.0 + asset 10.0 + evidence 0.0
- **AI summary (accepted):** Untrusted data is deserialized with an unsafe loader, which can lead to code execution.
- **AI fix hint:** Switch to a safe loader (for YAML, safe_load) and reject unexpected types.

## Untrusted input warnings

These findings contain instruction-like text in scanner output. It was passed to the model only as delimited data, and the findings are held for human review.

- `VO-3275a100e7` Information Disclosure - Suspicious Comments (zap): addresses-the-model, instruction-override, triage-manipulation
