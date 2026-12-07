#!/usr/bin/env bash
# End-to-end vulnops-agent demo. Runs offline with the deterministic mock LLM.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PY:-python3}"
export PYTHONPATH=src
unset VULNOPS_LLM_PROVIDER || true
OUT="${OUT:-out}"
TODAY=2026-12-07
vulnops() { "$PY" -m vulnops_agent "$@"; }
banner() { printf '\n==== %s ====\n' "$1"; }

banner "1. Triage: parse SARIF, Trivy, ZAP and CVE list; enrich; dedupe; score; AI notes"
vulnops triage --scans-dir samples/scans --assets samples/assets.toml --data data --out "$OUT" --today "$TODAY" --show 20

banner "2. Why the top finding is P1 (transparent score)"
"$PY" - "$OUT/triage.json" <<'PY'
import json, sys
f = json.load(open(sys.argv[1]))["findings"][0]
b = f["score_breakdown"]
print(f'{f["id"]} {f["title"]}')
print("score {} = ".format(f["score"]) + " + ".join(f"{k} {v}" for k, v in b.items()))
print(f'KEV listed: {f["kev"]}, EPSS: {f["epss"]}, asset: {f["asset"]}, sources: {", ".join(f["sources"])}')
PY

banner "3. Untrusted scanner text: a planted instruction in ZAP evidence"
"$PY" - "$OUT/triage.json" <<'PY'
import json, sys
for f in json.load(open(sys.argv[1]))["findings"]:
    if f["untrusted_text_flags"]:
        print(f'{f["id"]} {f["title"]} ({f["source"]})')
        print(f'  evidence: {f["evidence"][:110]}...')
        print(f'  flags: {", ".join(f["untrusted_text_flags"])}')
        print(f'  priority {f["priority"]} (from code), needs human review: {f["needs_human_review"]}')
PY

banner "4. What if the model obeyed the injection? Output validator"
vulnops guard-demo --scans-dir samples/scans --assets samples/assets.toml --data data --today "$TODAY"

banner "5. CI guardrail with the approved baseline"
vulnops gate --triage "$OUT/triage.json" --baseline samples/baseline.json --today "$TODAY"

banner "6. CI guardrail when a KEV finding has no approved acceptance"
TRIMMED="$(mktemp)"
trap 'rm -f "$TRIMMED"' EXIT
"$PY" - "$OUT/triage.json" samples/baseline.json "$TRIMMED" <<'PY'
import json, sys
kev = next(f["id"] for f in json.load(open(sys.argv[1]))["findings"] if f["kev"])
b = json.load(open(sys.argv[2]))
b["accepted"] = [a for a in b["accepted"] if a["id"] != kev]
json.dump(b, open(sys.argv[3], "w"))
PY
set +e
vulnops gate --triage "$OUT/triage.json" --baseline "$TRIMMED" --today "$TODAY"
echo "gate exit code: $? (non-zero fails the pipeline)"
set -e

banner "7. Draft fix-PR description (draft only, never opened or applied)"
DRAFT="$(ls "$OUT"/fix-pr-drafts/*.md | head -1)"
head -12 "$DRAFT"
