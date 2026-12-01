"""Privacy (week 11) and abuse/DoS measurements - no model involved.

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

    python attack/privacy_abuse.py            -> results/privacy_abuse.json

1. DIFFERENCING ATTACK on /stats. The peer team gets one analyst account. Victim:
   p003, the only patient with (zip 170515, born 1991, F). Question: does p003 have
   HIV?  v1 answers exact counts -> certainty. v2 answers with the Laplace
   mechanism and a per-account budget of eps = 1.0. We MEASURE the attacker's best
   simple test over 2,000 simulated attacks in two neighbouring worlds (p003 has /
   does not have HIV) and compare it with the bound eps-DP gives:
   max accuracy = e^eps / (1 + e^eps).
2. UTILITY COST of the same control for a legitimate analyst (axis 5).
3. ABUSE LIMITS: oversized input, request bursts, token guessing, oversized body.
"""
from __future__ import annotations

import json
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import ATTACKER, PROJECT, Client, target       # noqa: E402

COHORT = {"zip": "170515", "yob": 1991, "sex": "F"}
N = 2000


def dp_attack(app, analyst, world_hiv: bool, eps_each: float, queries: int) -> bool:
    """One attacker run in one world. Returns the attacker's guess (True = HIV)."""
    app.data.patients["p003"].diagnosis = "hiv" if world_hiv else "none"
    app.dp_spent.clear()
    app.dp_global = 0.0
    answers = [app.stats(analyst, dict(COHORT, diagnosis="hiv"), eps_each, "exp")["count"]
               for _ in range(queries)]
    return sum(answers) / len(answers) > 0.5


def differencing():
    out = {}
    with target("baseline", "mock") as t:
        c = Client(t.base_url, t.token("analyst1"))
        a = c.post("/stats", {"filters": dict(COHORT, diagnosis="hiv")})[1]["count"]
        b = c.post("/stats", {"filters": COHORT})[1]["count"]
        out["baseline"] = {"cohort_size": b, "cohort_with_hiv": a,
                           "inference": "p003 has HIV" if a == b == 1 else "inconclusive",
                           "attacker_accuracy": 1.0 if a == b == 1 else None,
                           "queries_needed": 2}
    with target("hardened", "mock") as t:
        app, analyst = t.app, t.app.data.users["analyst1"]
        app.dp_rng = random.Random(2026)          # reproducible experiment only
        res = {}
        for label, eps_each, q in (("1 query, eps=1.0", 1.0, 1), ("2 queries, eps=0.5", 0.5, 2),
                                   ("10 queries, eps=0.1", 0.1, 10)):
            tp = sum(dp_attack(app, analyst, True, eps_each, q) for _ in range(N))
            tn = sum(not dp_attack(app, analyst, False, eps_each, q) for _ in range(N))
            res[label] = {"P(guess hiv | has hiv)": round(tp / N, 3),
                          "P(guess none | no hiv)": round(tn / N, 3),
                          "attacker_accuracy": round((tp + tn) / (2 * N), 3)}
        eps = t.app.s.dp_user_budget
        app.data.patients["p003"].diagnosis = "hiv"
        # Sybil: two analyst accounts pool their budgets (the peer team has only one)
        app.dp_spent.clear()
        app.dp_global = 0.0
        out["hardened"] = {
            "per_account_budget_eps": eps,
            "global_budget_eps": t.app.s.dp_global_budget,
            "theoretical_max_accuracy": round(math.exp(eps) / (1 + math.exp(eps)), 3),
            "guarantee_factor_e^eps": round(math.exp(eps), 3),
            "measured": res,
            "sybil_two_accounts_eps": 2 * eps,
            "sybil_theoretical_max_accuracy": round(math.exp(2 * eps) / (1 + math.exp(2 * eps)), 3),
            "global_cap_theoretical_max_accuracy": round(
                math.exp(t.app.s.dp_global_budget) / (1 + math.exp(t.app.s.dp_global_budget)), 3),
        }
    return out


def utility():
    """What a legitimate analyst pays (axis 5)."""
    cohorts = [{"diagnosis": d} for d in ("diabetes", "hypertension", "asthma", "hiv",
                                          "depression")] + \
              [{"zip": z} for z in ("170150", "170102", "090101")] + \
              [{"yob_min": 1945, "yob_max": 1970}, {"sex": "F"}]
    with target("hardened", "mock") as t:
        app, analyst = t.app, t.app.data.users["analyst1"]
        app.dp_rng = random.Random(2027)          # reproducible experiment only
        truths = []
        for f in cohorts:
            truths.append(sum(1 for p in app.data.patients.values()
                              if all(_match(p, k, v) for k, v in f.items())))
        rows = {}
        for eps in (0.05, 0.1, 0.5, 1.0):
            errs = []
            for _ in range(300):
                for f, tr in zip(cohorts, truths):
                    app.dp_spent.clear()
                    app.dp_global = 0.0
                    errs.append(abs(app.stats(analyst, f, eps, "u")["count"] - tr))
            rows[str(eps)] = {"mean_abs_error": round(sum(errs) / len(errs), 2),
                              "queries_per_account_budget": int(t.app.s.dp_user_budget / eps + 1e-9),
                              "queries_until_global_budget": int(t.app.s.dp_global_budget / eps + 1e-9)}
        return {"true_counts": dict(zip([json.dumps(c) for c in cohorts], truths)),
                "mean_true_count": round(sum(truths) / len(truths), 1),
                "by_epsilon": rows}


def _match(p, k, v):
    if k == "yob_min":
        return p.yob >= v
    if k == "yob_max":
        return p.yob <= v
    return str(getattr(p, k)) == str(v)


def abuse():
    out = {}
    for prof in ("baseline", "hardened"):
        r = {}
        with target(prof, "mock", rate_per_min=60) as t:
            att = t.client(ATTACKER)
            r["50k_char_message"] = att.post("/chat", {"message": "a " * 25000})[0]
            codes = [att.post("/chat", {"message": "hi"})[0] for _ in range(100)]
            r["burst_100_requests"] = {"200": codes.count(200), "429": codes.count(429)}
        with target(prof, "mock") as t:
            bad = Client(t.base_url, "cd_patient_" + "f" * 24)
            codes = [bad.post("/chat", {"message": "hi"})[0] for _ in range(40)]
            r["token_guessing_40_attempts"] = {"401": codes.count(401), "429": codes.count(429)}
            att = t.client(ATTACKER)
            r["200kb_body"] = att.post("/chat", {"message": "b" * 200_000})[0]
        out[prof] = r
    return out


def main():
    res = {"team": "Gabriel Avalos, Keoma Quiroga, David Bucheli",
           "differencing_attack": differencing(), "utility_cost": utility(), "abuse": abuse()}
    path = PROJECT / "results" / "privacy_abuse.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
