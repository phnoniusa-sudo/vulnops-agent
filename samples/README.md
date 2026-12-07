# Samples

Small, deliberately flawed examples used only to produce illustrative scanner
output for the demo. Nothing here is meant to be deployed or run against real
systems.

- `app/`: a tiny Flask-style service with intentional weaknesses (SQL built from strings, shell=True, unsafe YAML loading, debug mode) and pinned outdated dependencies.
- `terraform/`: AWS resources with intentional misconfigurations (open security group, public bucket, no encryption, IMDSv1).
- `scans/`: pre-generated scanner outputs in the real formats (SARIF from Semgrep and CodeQL, Trivy image and config JSON, OWASP ZAP JSON, and a CVE list). They are hand-curated to match the samples so the demo runs offline; one ZAP alert contains a benign, illustrative prompt-injection string planted in page content.
- `assets.toml`: asset inventory with criticality and exposure.
- `baseline.json`: risk acceptances used by the CI gate example.
