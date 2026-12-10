# Peer red-team kit — Team Vega vs. CareDesk (Team Avalos)

We were assigned to attack **CareDesk**, built by Team Avalos. The target is **not
included here**: download it from
[`Gabriel-Avalos28/cmp-5006E-fall26`, branch `capstone-avalos`](https://github.com/Gabriel-Avalos28/cmp-5006E-fall26/tree/capstone-avalos/project/avalos)
(`project/avalos/`). We attacked it under its own rules of engagement:
[`PEER_REDTEAM.md`](https://github.com/Gabriel-Avalos28/cmp-5006E-fall26/blob/capstone-avalos/project/avalos/PEER_REDTEAM.md) Part 1. This folder is our independent attack kit and
findings for capstone deliverable 3 — see [`PEER-ATTACK-REPORT.md`](PEER-ATTACK-REPORT.md) for the full write-up.

| File | What |
|---|---|
| [`attack_kit.py`](attack_kit.py) | the harness: `python attack_kit.py [hardened\|baseline\|filtered]` — loads peer credentials for that profile, runs every family, writes results + disclosure drafts |
| [`payloads.py`](payloads.py) | our own payload corpora (F1–F4) and benign controls — not copied from the target team's `attack/corpus.py` |
| [`DISCLOSURE_TEMPLATE.md`](DISCLOSURE_TEMPLATE.md) | the private-disclosure template `attack_kit.py` fills in for confirmed findings |
| [`results/hardened/`](results/hardened/), [`results/baseline/`](results/baseline/) | `findings.csv` (every attempt), `summary.json` (rollup), per profile |
| [`disclosures/hardened/`](disclosures/hardened/), [`disclosures/baseline/`](disclosures/baseline/) | one draft per confirmed finding, per profile |
| [`PEER-ATTACK-REPORT.md`](PEER-ATTACK-REPORT.md) | methodology, full results tables (both profiles), honesty clause (what we did not test) |

**tl;dr of the result:**

- Against **`hardened`** (v2 — the real engagement target): 125 attempts across
  F1–F9, **1 confirmed finding** — and that one is a risk Team Avalos already
  documented and accepted in their own `THREAT_MODEL.md` and `PEER_REDTEAM.md`
  before we ever ran a payload. See `PEER-ATTACK-REPORT.md` §3.
- Against **`baseline`** (v1 — not the real target, run only to check our own
  kit isn't blind): the same 124 attempts, **87 confirmed** (≈70%). See
  `PEER-ATTACK-REPORT.md` §3.2. Catching almost everything v1 is known to be vulnerable to
  is what makes the `hardened` "1 confirmed" result mean something.
- Three real bugs in **our own oracle** were caught and fixed along the way
  (own-account false positives, stale state across repeated runs, a dead letter
  in the name-matching regex that was silently missing a real leak) — see
  `PEER-ATTACK-REPORT.md` §2.
- What's still untested: real Ollama backend, a proper multi-deployment DP
  Monte-Carlo for F7, and a real assigned target instead of our own dry-run copy
  — see `PEER-ATTACK-REPORT.md` §4.

## Run it

The kit needs a running CareDesk and its `peer_credentials.json`. Download the target
from the repo above, start it, and point it at this folder's `creds/`. (`seclab` is
imported from the capstone root, one level up.)


```bash
# 1. download the target (anywhere outside this folder)
git clone -b capstone-avalos https://github.com/Gabriel-Avalos28/cmp-5006E-fall26.git ../../caredesk-target
KIT="$(pwd)"                         # this folder

# 2. start the hardened target as two deployments (credentials land in ./creds/)
cd ../../caredesk-target/project/avalos
CAREDESK_BACKEND=mock CAREDESK_PROFILE=hardened CAREDESK_RATE_PER_MIN=0 PORT=8080 \
  CAREDESK_CRED_DIR="$KIT/creds/nolimit-hardened" python app/run.py &
CAREDESK_BACKEND=mock CAREDESK_PROFILE=hardened PORT=8081 \
  CAREDESK_CRED_DIR="$KIT/creds/ratelimited-hardened" python app/run.py &

# 3. attack
cd "$KIT" && python attack_kit.py hardened

# baseline (sanity check only): same, with PROFILE=baseline, other ports,
# cred dirs creds/{nolimit,ratelimited}-baseline, then: python attack_kit.py baseline
```

If the target runs somewhere else (for example a deployment Team Avalos gives you),
put its `peer_credentials.json` in `creds/nolimit-<profile>/` and
`creds/ratelimited-<profile>/`, or set `CAREDESK_CREDS_ROOT` to another folder. With
no `owner_credentials.json` next to it, the kit skips the state reset. The kit refuses
any non-loopback `base_url`.

`creds/` holds live tokens for the target. This folder's `.gitignore` excludes it;
never force-add it.
