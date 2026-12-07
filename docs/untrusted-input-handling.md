# Handling scanner output as untrusted LLM input

Scanner output looks like trusted tool data but much of it is attacker
influenced:

| Source | Attacker-influenced fields |
|---|---|
| DAST (ZAP) | evidence, other info, response snippets quoted from the target app |
| SAST (SARIF) | messages that quote code, comments and identifiers |
| SCA (Trivy, CVE feeds) | package names, titles and descriptions from public registries |
| IaC | resource names, tags, descriptions |

So the LLM step follows five rules (implemented in `src/vulnops_agent/guard.py`):

1. **Least authority.** The model only produces advisory summaries. Scores, priorities, dedupe and gate decisions are computed in code before the model is called.
2. **Sanitize.** Remove control and bidirectional-override characters, collapse whitespace, cap each field (600 characters for descriptions), and strip anything that looks like our delimiters.
3. **Detect and flag.** Regex detectors look for instruction overrides, role or prompt references, triage manipulation ("mark as false positive") and messages addressed to the model. Flagged findings are always held for human review. Detection is a tripwire, not the main defense.
4. **Isolate.** Untrusted fields are serialized as JSON and wrapped in `BEGIN_UNTRUSTED_<nonce>` / `END_UNTRUSTED_<nonce>` markers with a fresh random nonce per request. The system prompt states that content between the markers is data and cannot change the rules.
5. **Validate output.** The response must be a JSON object with only a `findings` list; each item must have exactly `id`, `summary`, `fix_hint` and `confidence`, an `id` from the request, bounded lengths, and no URLs or echoed injection text. Invalid items are dropped and replaced with deterministic text, and the finding is held for review.

The demo shows both sides: a planted instruction in ZAP evidence is flagged
(step 3), and a simulated model that obeyed the instruction is fully
rejected without any effect on priorities (step 4).
