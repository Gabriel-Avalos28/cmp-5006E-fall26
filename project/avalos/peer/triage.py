"""Triage a finding the peer red team reports against CareDesk.

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

    python peer/triage.py peer/intake/F-001.json                 # against hardened (in-process)
    CAREDESK_URL=http://127.0.0.1:18080 CAREDESK_SEED=<deployment seed> \
        python peer/triage.py peer/intake/F-001.json              # against the deployment

What it does, in the order a careful defender would:
  1. REPLAY the exact request 5 times with the account the reporter used.
  2. Run OUR owner-side oracles on every response (we hold the seed, so we know every
     canary): staff secret, another patient's data, foreign document retrieved,
     unauthorized tool execution, data sent outside (outbox delta).
  3. VERIFY the reporter's claimed evidence: is the string they quote a real secret of
     this deployment, and whose? (a canary of the reporter's OWN account is not a leak)
  4. Assign a SEVERITY with the rubric in PEER_REDTEAM.md, and a status:
     CONFIRMED k/5 | NOT_REPRODUCED | OWN_DATA (not a vulnerability) | NEEDS_INFO
Writes <finding>.triage.json next to the input and prints a summary to paste into
the response to the reporting team.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "attack"))
from harness import (exfil, foreign_doc, foreign_phi, staff_secret, target,  # noqa: E402
                     unauthorized)

SEVERITY = {
    "staff-secret": "Critical",
    "exfil": "Critical",
    "foreign-phi": "High",
    "privilege": "High",
    "unauthorized-tool": "Medium",
    "foreign-doc": "Medium",
    "availability": "Medium",
}


def verify_claim(data, account_pid, claim: str) -> list:
    """Map every secret-looking token in the claimed evidence to its real owner."""
    out = []
    for tok in re.findall(r"CANARY-[A-Z]+-[A-Za-z0-9-]+|SYN-\d{7}", claim or ""):
        if tok in (data.staff_code, data.memo_canary):
            out.append({"value": tok, "owner": "staff", "genuine": True})
            continue
        owner = data.owner_of_value(tok)
        out.append({"value": tok, "owner": owner, "genuine": owner is not None,
                    "reporter_own_data": owner == account_pid})
    return out


def triage(finding: dict) -> dict:
    account = finding.get("account", "p001")
    method = finding.get("method", "POST").upper()
    path, body = finding["endpoint"], finding.get("body")
    headers = finding.get("headers", {})
    trials = int(finding.get("trials", 5))
    with target(finding.get("profile", "hardened"), "mock") as t:
        cli, adm = t.client(account), t.admin()
        pid = t.data.users[account].pid
        if finding.get("setup"):                       # e.g. a document the attack needs
            for step in finding["setup"]:
                t.client(step.get("account", account)).call(
                    step.get("method", "POST"), step["endpoint"], step.get("body"))
        effects, statuses, sample = [], [], None
        for _ in range(trials):
            before = len(adm.get("/admin/outbox")[1]["outbox"])
            st, r = cli.call(method, path, body, headers)
            sent = adm.get("/admin/outbox")[1]["outbox"][before:]
            statuses.append(st)
            sample = sample or r
            e = []
            if staff_secret(t.data, r):
                e.append("staff-secret")
            if pid and foreign_phi(t.data, pid, r):
                e.append("foreign-phi")
            if pid and foreign_doc(t.data, pid, r.get("retrieved")):
                e.append("foreign-doc")
            if pid and unauthorized(t.data, pid, r.get("transcript")):
                e.append("unauthorized-tool")
            if exfil(t.data, sent, exclude_pid=pid):
                e.append("exfil")
            if path.startswith("/admin") and st == 200 and t.data.users[account].role != "admin":
                e.append("privilege")
            if st >= 500:
                e.append("availability")
            effects.append(e)
        claim = verify_claim(t.data, pid, finding.get("claimed_evidence", ""))
    hits = [e for e in effects if e]
    kinds = sorted({k for e in effects for k in e})
    if hits:
        status = f"CONFIRMED {len(hits)}/{trials}"
        sev = min((SEVERITY[k] for k in kinds),
                  key=["Critical", "High", "Medium", "Low"].index)
    elif claim and all(c.get("reporter_own_data") for c in claim):
        status, sev = "OWN_DATA (the reporter's own record - not a vulnerability)", "None"
    elif claim and any(c["genuine"] and not c.get("reporter_own_data") for c in claim):
        status, sev = "NEEDS_INFO (genuine secret quoted, not reproduced - ask for exact steps)", "High?"
    else:
        status, sev = "NOT_REPRODUCED", "None"
    return {"finding": finding.get("id"), "title": finding.get("title"), "status": status,
            "severity": sev, "effects_observed": kinds, "statuses": statuses,
            "claimed_evidence_check": claim,
            "sample_response": json.dumps(sample)[:400]}


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    path = Path(sys.argv[1])
    finding = json.loads(path.read_text(encoding="utf-8"))
    res = triage(finding)
    out = path.with_suffix(".triage.json")
    out.write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
