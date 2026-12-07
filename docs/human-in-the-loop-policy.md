# Human-in-the-loop policy for AI-assisted vulnerability triage

Applies to vulnops-agent and to any automation that uses its output.

## 1. Principle

AI assists, people decide. Model output is advisory text. It never changes
the state of a finding, a codebase, a ticket or a risk acceptance.

## 2. What automation may do

- Parse scanner output, deduplicate, enrich and compute deterministic scores and priorities.
- Write advisory summaries and fix hints, labeled as AI text with their validation status.
- Write **draft** fix-PR descriptions as files or CI artifacts.
- Fail a CI pipeline (the gate) on new KEV-listed or critical findings without an approved acceptance. Failing closed is allowed because it blocks change rather than making one.

## 3. What automation must never do

| Never | Why |
|---|---|
| Auto-merge or auto-approve any PR | Code changes need an accountable engineer and normal review |
| Auto-apply fixes (dependency bumps, IaC changes, code edits) | A wrong fix can cause outages or hide a vulnerability |
| Open PRs or tickets on its own | Keeps humans in control of what enters team queues |
| Close, suppress, downgrade or mark a finding as a false positive | These are risk decisions with an owner |
| Create, extend or renew a risk acceptance | Acceptances need a named approver, a reason and an expiry |
| Change scores or priorities based on model text | Prioritization must be explainable and reproducible |

These are enforced in code where possible: the model has no tools and no
write access, scores are computed before the model is called, the output
validator rejects extra fields, and fix-PR output is plain text.

## 4. Required human reviews

| Situation | Reviewer | Before |
|---|---|---|
| Any finding flagged with untrusted-input warnings | Security engineer | any status change |
| Model text claims "false positive", "no action" or similar (auto-flagged) | Security engineer | any status change |
| Model output rejected (fallback text shown) | Security engineer | relying on the summary |
| Fix-PR draft turned into a real PR | Service owner + code reviewer | opening and merging |
| Risk acceptance for KEV or critical findings | Security lead + asset owner | adding to the baseline |
| Enabling a real LLM provider | Security + privacy | first use (see vendor assessment) |

## 5. Risk acceptance rules

- Each baseline entry needs `reason`, `approved_by` and `expires`; entries missing a reason or approver are ignored by the gate.
- Maximum acceptance length: 90 days for KEV-listed findings, 180 days for other critical findings.
- Expired acceptances automatically stop counting and the gate fails again.

## 6. Accountability and records

- Reports record the provider, validation errors and the data snapshot dates.
- Baseline changes go through pull requests, so approvals are in version control.
- Quarterly: sample 10 AI summaries and compare against the findings; record accuracy and any injection near-misses.

## 7. Exceptions

Exceptions to this policy require written approval from the security lead,
a defined end date, and an entry in the risk register.
