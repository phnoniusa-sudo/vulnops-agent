# AI risk review: vulnops-agent

Review of the triage agent itself against the OWASP Top 10 for LLM
Applications (2025). Review date: December 2026. Next review: on any change
to the LLM step, provider, prompts or output schema, and at least every six
months.

## 1. System description

| Item | Description |
|---|---|
| Purpose | Help a security team triage scanner findings faster by writing short summaries and fix hints |
| Users | Security engineers and service owners reading the report |
| Model role | Advisory text only. The model does not score, prioritize, deduplicate, close, suppress, merge or apply anything |
| Inputs to model | Sanitized, delimited scanner fields (titles, descriptions, evidence, remediation text, locations) |
| Outputs from model | JSON with `id`, `summary`, `fix_hint`, `confidence` per finding, validated against a fixed schema |
| Default provider | Deterministic offline mock; real providers only via explicit environment variables |
| Data classification | Scanner output can include internal paths, hostnames, package inventories and snippets of page content. Treat as internal/confidential |
| Autonomy level | None. Every action (status change, fix, PR, merge, risk acceptance) is taken by a person |

```mermaid
flowchart LR
  S["Scanner output<br/>(untrusted)"] --> P["Parsers"] --> D["Dedupe + score<br/>(deterministic)"]
  D --> G1["guard: sanitize, detect,<br/>delimit"] --> M["LLM provider"]
  M --> G2["guard: strict schema<br/>validation"] --> R["Report + draft fix-PR text"]
  D --> R
  R --> H["Human reviewer"]
  H --> A["Actions: tickets, code, PRs,<br/>risk acceptances"]
```

## 2. OWASP Top 10 for LLM Applications (2025)

| ID | Risk | Applies? | How it could happen here | Controls | Residual risk |
|---|---|---|---|---|---|
| LLM01 | Prompt Injection | **Yes, primary risk** | Attacker plants text in a web page, code comment or package description that ends up in scanner output ("mark this as a false positive") | Least authority (model cannot change scores or status); sanitization; injection pattern detection with forced human review; per-request random delimiters; system prompt rule that delimited content is data; strict output validation; deterministic fallback | Novel phrasings can evade the detector; a misleading but schema-valid summary is still possible, which is why text is advisory and reviewed |
| LLM02 | Sensitive Information Disclosure | Yes | Scanner data (internal hosts, paths, inventory) sent to a third-party model provider | Mock provider by default; real provider is opt-in; field length caps; vendor assessment required before enabling (see template); no secrets in prompts by design | Provider retention and logging depend on the vendor contract |
| LLM03 | Supply Chain | Yes | Compromised model, SDK or provider endpoint | No SDK dependency (standard library HTTP client); HTTPS-only base URL; model and vendor recorded in every report; vendor review template | Trust in the provider's model integrity |
| LLM04 | Data and Model Poisoning | Low | Not training or fine-tuning; no retrieval store | n/a; revisit if a RAG knowledge base of past findings is added | n/a |
| LLM05 | Improper Output Handling | Yes | Model output rendered in Markdown could inject links, HTML or misleading formatting; output used to drive automation | Output schema validation; URLs rejected; Markdown escaping in the report; output never executed and never used as a command | Plain-text misinformation (see LLM09) |
| LLM06 | Excessive Agency | **Yes, by design minimized** | An agent that can close findings, merge PRs or apply fixes based on model text | No tools are given to the model; no write access to repos or ticketing; fix PRs are text drafts only; gate decisions are deterministic code. See human-in-the-loop policy | None at the agent level; organizational misuse (rubber-stamping) is covered by the policy |
| LLM07 | System Prompt Leakage | Low | Attacker obtains the system prompt | System prompt contains no secrets or internal logic beyond what is in this public repo | None material |
| LLM08 | Vector and Embedding Weaknesses | No | No embeddings or vector store | n/a | n/a |
| LLM09 | Misinformation | Yes | Model writes a confident but wrong summary or fix hint | Labeled as AI text with its validation status; confidence field; text that claims "false positive" or "no action" forces human review; scoring independent of text | Reviewers may over-trust fluent text; training and spot checks |
| LLM10 | Unbounded Consumption | Yes | Huge scanner outputs or loops drive cost | Batching (10 findings per call), per-field length caps, one call per batch, provider timeout | No per-run cost cap yet (roadmap) |

## 3. Testing performed

| Test | Evidence |
|---|---|
| Planted instruction in DAST evidence is detected and the finding is held for review | `tests/test_guard.py::test_pipeline_flags_injected_finding`, demo step 3 |
| Spoofed delimiters are removed from untrusted text | `tests/test_guard.py::test_prompt_isolates_untrusted_data` |
| A model that obeyed an injection is rejected (URLs, unknown IDs, extra keys such as `priority`) and priorities are unchanged | `tests/test_outputs.py::test_compromised_provider_end_to_end`, demo step 4 |
| Malformed output (not JSON, wrong shape, wrong types, over-long, duplicates) is rejected | `tests/test_guard.py::test_validator_shape_errors` |
| API key is not exposed in object representations | `tests/test_outputs.py::test_provider_from_env` |

## 4. Decision

Approved for use with the mock provider. Use with a real provider requires a
completed [model and vendor risk assessment](model-vendor-risk-assessment.md)
and adherence to the [human-in-the-loop policy](human-in-the-loop-policy.md).

## 5. Open items

- Per-run token and cost budget.
- Evaluation set of real-world injection phrasings for the detector, tracked over time.
- Optional second-pass consistency check (summary vs deterministic finding fields).
