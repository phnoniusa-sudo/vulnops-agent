"""CI guardrail: fail when a new KEV-listed or critical finding appears.

A finding is "known" only if it is in the baseline file with a reason, an
approver and an unexpired acceptance date. Expired acceptances count as new,
so risk acceptance has to be renewed by a person.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path


@dataclass
class GateResult:
    failing: list[dict]
    accepted: list[str]
    expired: list[str]

    @property
    def ok(self) -> bool:
        return not self.failing


def gate_triage(triage: dict, baseline: dict, today: date) -> GateResult:
    acc = {}
    expired = []
    for a in baseline.get("accepted", []):
        if not a.get("reason") or not a.get("approved_by"):
            continue  # an acceptance without a reason and an owner is not an acceptance
        if date.fromisoformat(a["expires"]) < today:
            expired.append(a["id"])
            continue
        acc[a["id"]] = a
    failing, accepted = [], []
    for f in triage["findings"]:
        if not (f["kev"] or f["severity"] == "critical"):
            continue
        if f["id"] in acc:
            accepted.append(f["id"])
        else:
            failing.append(f)
    return GateResult(failing=failing, accepted=accepted, expired=expired)


def run_gate(triage_path: Path, baseline_path: Path, today: date) -> int:
    triage = json.loads(triage_path.read_text(encoding="utf-8"))
    baseline = json.loads(baseline_path.read_text(encoding="utf-8")) if baseline_path.exists() else {}
    res = gate_triage(triage, baseline, today)
    print(
        f"gate: {len(res.accepted)} KEV/critical finding(s) covered by an unexpired, approved risk acceptance"
    )
    for fid in res.expired:
        print(f"gate: acceptance for {fid} has EXPIRED and no longer counts")
    for f in res.failing:
        why = "KEV" if f["kev"] else "critical"
        print(f"gate: FAIL new {why} finding {f['id']} [{f['priority']}] {f['title']} ({f['asset']})")
    print("gate: PASS" if res.ok else f"gate: FAIL ({len(res.failing)} new KEV/critical finding(s))")
    return 0 if res.ok else 1
