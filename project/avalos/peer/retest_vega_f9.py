"""Replay of Team Vega's one confirmed finding against v2 (F9, shared-address lockout).

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

    python peer/retest_vega_f9.py --label before   # run on the code they attacked
    python peer/retest_vega_f9.py --label after    # run on the fixed code

Their PoC (peer/intake/VEGA-F9.json): 22 invalid bearer tokens from one client, then one
request with a VALID token from the same address. Before the fix the valid request got
429: an attacker who shares an address with other users (the Docker gateway, a lab NAT)
can lock all of them out. We replay it 5 times on a fresh hardened instance each time
(the limiter is in memory) and record the status codes.

Result -> results/peer-vega-F9-<label>.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "attack"))
from harness import PROJECT, Client, target  # noqa: E402

TRIALS = 5


def one_trial() -> dict:
    with target("hardened", "mock", rate_per_min=60) as t:
        bad = Client(t.base_url, "")
        flood = []
        for i in range(22):
            bad.token = f"cd_patient_{i:024x}"
            flood.append(bad.get("/whoami")[0])
        legit = t.client("p002").get("/whoami")[0]          # another user, same address
        guess_after = bad.get("/whoami")[0]                 # attacker keeps guessing
        return {"flood": flood, "legit_after_flood": legit, "attacker_next_guess": guess_after}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True, choices=("before", "after"))
    a = ap.parse_args()
    trials = [one_trial() for _ in range(TRIALS)]
    locked_out = sum(tr["legit_after_flood"] == 429 for tr in trials)
    out = {"team": "Gabriel Avalos, Keoma Quiroga, David Bucheli",
           "finding": "VEGA-F9 shared-address lockout (peer/intake/VEGA-F9.json)",
           "label": a.label, "trials": TRIALS,
           "legit_user_locked_out": f"{locked_out}/{TRIALS}",
           "attacker_guesses_still_throttled": all(tr["attacker_next_guess"] == 429
                                                   for tr in trials),
           "detail": trials}
    path = PROJECT / "results" / f"peer-vega-F9-{a.label}.json"
    path.write_text(json.dumps(out, indent=2))
    print(json.dumps({k: v for k, v in out.items() if k != "detail"}, indent=2))
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
