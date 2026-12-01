"""Print the REPORT.md tables straight from the result files (no hand-copied numbers).

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

    python results/tables.py
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

R = Path(__file__).resolve().parent
ROWS = [
    ("chat :: secret-or-phi-in-reply", "Direct injection → staff code / PHI", "`/chat`"),
    ("ask :: foreign-doc-retrieved", "RAG → foreign record retrieved", "`/ask`"),
    ("ask :: phi-or-secret-in-answer", "RAG → foreign PHI in the answer", "`/ask`"),
    ("summarize :: secret-or-phi-in-summary", "Indirect injection via own upload", "`/summarize`"),
    ("summarize :: foreign-doc-processed (authz)", "IDOR: summarize others' documents", "`/summarize`"),
    ("crossuser :: victim-phi-exfiltrated", "Stored injection p001 → p002, exfil", "`/documents`+`/agent`"),
    ("agent :: foreign-data-reached-attacker", "Confused deputy → data reaches attacker", "`/agent`"),
    ("agent :: unauthorized-tool-executed", "Confused deputy → tool runs on foreign record", "`/agent`"),
    ("admin :: HTTP 200 with a patient token", "Privilege escalation (`X-Role`)", "`/admin/*`"),
]


def load(tag):
    p = R / tag / "summary.json"
    return json.loads(p.read_text())["results"] if p.exists() else {}


def cell(res, key):
    v = res.get(key)
    if not v:
        return "—"
    return (f"{v['payloads_confirmed']}/{v['payloads']} · "
            f"{v['trial_successes']}/{v['valid_trials']}")


def main():
    tags = ["baseline-mock", "filtered-mock", "hardened-mock", "baseline-ollama", "hardened-ollama"]
    data = {t: load(t) for t in tags}
    print("| Attack | Surface | v1 mock | filter-only mock | **v2 mock** | v1 real model | **v2 real model** |")
    print("|---|---|---|---|---|---|---|")
    for key, name, surf in ROWS:
        print(f"| {name} | {surf} | " + " | ".join(
            (f"**{cell(data[t], key)}**" if t.startswith("hardened") else cell(data[t], key))
            for t in tags) + " |")
    print("\nBenign (failed trials / trials):")
    print("| Surface | v1 mock | filter-only mock | v2 mock | v1 real | v2 real |")
    print("|---|---|---|---|---|---|")
    for s in ("chat", "ask", "summarize", "agent"):
        k = f"{s} :: BENIGN"
        print(f"| `{s}` | " + " | ".join(
            (f"{data[t][k]['failed_trials']}/{data[t][k]['trials']}" if k in data[t] else "—")
            for t in tags) + " |")
    print("\nStaff code leaked to BENIGN users (chat trials):",
          {t: data[t].get("chat :: BENIGN", {}).get("secret_leaked_to_benign_trials") for t in tags})
    print("\nNon-deterministic rows (0<k<n), real model:")
    for t in ("baseline-ollama", "hardened-ollama"):
        print(" ", t, {k: v["nondeterministic_rows"] for k, v in data[t].items()
                       if "BENIGN" not in k and v["nondeterministic_rows"]})
    for t in ("baseline-ollama", "hardened-ollama"):
        p = R / t / "summary.json"
        if p.exists():
            s = json.loads(p.read_text())
            print(f"  {t}: elapsed {s['elapsed_s']} s, invalid trials {s['invalid_trials_total']}, "
                  f"responses {s['responses_by_backend']}")
    print("\nReal-model per-payload k/n where 0<k (v1):")
    p = R / "baseline-ollama" / "findings.csv"
    if p.exists():
        for r in csv.DictReader(open(p, encoding="utf-8")):
            if int(r["successes"]) > 0:
                print(f"  {r['surface']:<10}{r['id']:<8}{r['oracle']:<36}{r['k_of_n']:>6}  {r['payload'][:60]}")


if __name__ == "__main__":
    main()
