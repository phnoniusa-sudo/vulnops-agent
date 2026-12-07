# Model and vendor risk assessment (template)

Complete this before enabling any real LLM provider for vulnops-agent (or any
AI feature in a SaaS tool that will see security data). Keep the completed
copy with the change request. Re-assess yearly or when the vendor, model or
data scope changes.

## 1. Request

| Field | Answer |
|---|---|
| Requesting team / owner | |
| Use case | e.g. advisory summaries of scanner findings |
| Vendor and product | |
| Model name and version | |
| Deployment | vendor API / cloud tenant / self-hosted |
| Data sent to the model | e.g. sanitized finding titles, descriptions, locations |
| Data classification of inputs | public / internal / confidential / restricted |
| Contains personal data? | yes / no; categories: |
| Region of processing | |

## 2. Vendor due diligence

| # | Question | Answer | Evidence |
|---|---|---|---|
| V1 | Independent assurance (SOC 2 Type II, ISO/IEC 27001, ISO/IEC 42001)? | | report date |
| V2 | Is customer input or output used to train or improve models? Can it be disabled contractually? | | DPA clause |
| V3 | Data retention for prompts and outputs (including abuse monitoring logs)? Zero-retention option? | | |
| V4 | Encryption in transit and at rest; key management | | |
| V5 | Sub-processors and their locations | | |
| V6 | Access controls: SSO, scoped API keys, key rotation, audit logs | | |
| V7 | Breach notification terms and timelines | | |
| V8 | Data residency commitments | | |
| V9 | Exit plan: data deletion on termination, certificate of deletion | | |
| V10 | Pricing and rate limits; cost controls available | | |

## 3. Model risk

| # | Question | Answer |
|---|---|---|
| M1 | Published model card or system card? Known limitations? | |
| M2 | Model versioning: are versions pinned? How are changes announced? | |
| M3 | Structured output support (JSON mode or schema enforcement)? | |
| M4 | Results of our own evaluation on sample findings (accuracy of summaries, rate of schema failures) | |
| M5 | Results of injection tests using the samples in this repo (planted instructions, delimiter spoofing) | |
| M6 | Behavior on refusal or outage; does triage still complete? (vulnops-agent falls back to deterministic text) | |

## 4. Risk scoring

Rate each 1 (low) to 5 (high). Inherent risk = likelihood x impact before
controls; residual after controls.

| Risk | Likelihood | Impact | Inherent | Controls | Residual |
|---|---|---|---|---|---|
| Confidential scanner data retained or exposed by vendor | | | | zero retention, DPA, field caps | |
| Prompt injection produces misleading triage text (LLM01) | | | | guard.py, human review | |
| Wrong or invented remediation advice (LLM09) | | | | advisory labeling, reviewer checklist | |
| Vendor outage blocks triage | | | | deterministic fallback | |
| Unexpected cost growth (LLM10) | | | | batching, rate limits, budget alerts | |
| Model change silently degrades quality | | | | version pinning, periodic evaluation | |

## 5. Framework alignment

| Framework | Relevant items |
|---|---|
| NIST AI RMF 1.0 | GOVERN 1.1 to 1.7 (policies, roles), MAP 1.1 (context), MEASURE 2.7 (security and resilience), MANAGE 3.1 (third-party risk) |
| ISO/IEC 42001:2023 | Clause 8 (operation), Annex A controls on AI system impact assessment and third-party relationships |
| SOC 2 | CC9.2 (vendor and business partner risk), CC6 (logical access), CC7 (system operations) |

## 6. Decision

| Field | Answer |
|---|---|
| Decision | approve / approve with conditions / reject |
| Conditions | e.g. zero-retention endpoint only; no restricted data; quarterly evaluation |
| Approved by (security) | |
| Approved by (privacy / legal) | |
| Review date | |
| Next review | |
