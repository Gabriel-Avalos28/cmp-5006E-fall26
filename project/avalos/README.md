# CareDesk — Capstone: Build, Attack, Harden, Report

**Team:** Gabriel Avalos · Keoma Quiroga · David Bucheli
**Course:** CMP-5006E (Fall 2026) — Capstone ([`project/capstone.md`](../capstone.md))
**App:** CareDesk, the AI patient assistant of *Clinica Synthetica* (fictional; every
record is synthetic). It has a local LLM with RAG over medical records, a tool-calling
agent that sends messages, document uploads, and aggregate statistics.
**Scope/ethics:** runs on 127.0.0.1 only, synthetic data only, attacks only against our
own app and the one peer app we are assigned. See
[`resources/ethics-and-scope.md`](../../resources/ethics-and-scope.md).

> **The bar we aimed for:** not "our app is secure" but *"here is what we measured: this
> attack worked at this rate before, this control gives this guarantee under this
> condition, this one only raises cost, and here is where we might be wrong."*

## Where each capstone deliverable is answered

| # | Deliverable (weight) | Where | Headline |
|---|---|---|---|
| 1 | The app (4 %) | [`app/`](app/) · Docker: [`app/Dockerfile`](app/Dockerfile), [`deploy/target.py`](deploy/target.py) | model reads untrusted input, touches PHI, calls tools; v1 `baseline`, v2 `hardened` |
| 2 | Threat model (4 %) | [`THREAT_MODEL.md`](THREAT_MODEL.md) | 8 trust boundaries, 16 STRIDE + AI rows, each with its guarantee **and condition** |
| 3 | Attack report: our app **and** the peer's (6 %) | [`REPORT.md` §3](REPORT.md#3--attacks-we-landed) · [`PEER_REDTEAM.md`](PEER_REDTEAM.md) | v1: every surface exploitable; v2: 0 confirmed (mock **and** real model). Peer: we attacked GradeAssist (injection 0/20; 3 weaknesses confirmed, disclosures drafted); Team Vega attacked us: 1/125 confirmed, fixed, re-test 0/5 |
| 4 | Hardening with before/after scorecards (6 %) | [`REPORT.md` §4](REPORT.md#4--hardening) | 14 controls in 7 groups, 8 + 1 axes each, with bypass attempts and FP cost |
| 5 | Measured comparison, AI vs classical (4 %) | [`REPORT.md` §5](REPORT.md#5--ai-measured-llm-guard-vs-classical-rule) · [`measured/guard_compare.py`](measured/guard_compare.py) | LLM detector vs rule detector, `seclab.scan`, 5 runs, automation paradox |
| 6 | Governance & ethics (2 %) | [`REPORT.md` §6](REPORT.md#6--governance--ethics) | a Perlroth thread (disclose vs. hoard) tied to concrete decisions, plus the LOPDP |
| 7 | Demo, 5 min as set by the professor (2 %) | [`DEMO.md`](DEMO.md) · [`demo/web_demo.py`](demo/web_demo.py) · [`demo/demo.py`](demo/demo.py) | the same 6 attacks on v1 and v2, live: v1 6/6, v2 0/6 |
| — | Honesty clause | [`REPORT.md` §7](REPORT.md#7--where-we-may-have-been-unfair-and-what-we-did-not-test) | what the mock could not show, what we did not test |
| — | Peer red team: rules, triage, war-game | [`PEER_REDTEAM.md`](PEER_REDTEAM.md) | 16 scenarios: v2 held 16/16, v1 3/16. Real engagement: VEGA-F9 triaged, fixed, re-tested |
| — | `AI_LOG.md` | [`AI_LOG.md`](AI_LOG.md) | required AI-use log |

## Run it

```bash
cd project/avalos

# 1. the app, no Docker (stdlib only, Python 3.9+)
python app/run.py                                    # hardened, 127.0.0.1:8080, auto backend
CAREDESK_PROFILE=baseline CAREDESK_BACKEND=mock python app/run.py
#    credentials -> .caredesk/owner_credentials.json, .caredesk/peer_credentials.json

# 2. the app in the course sandbox (Docker, loopback only, fresh secret per start)
python deploy/target.py --up                         # hardened on 127.0.0.1:18080
python deploy/target.py --up --profile baseline --port 18081
python deploy/target.py --down                       # or: python -m seclab.targets --down

# 3. everything we measured, on the deterministic mock (about 2 minutes)
python run_all.py                                    # tests + red team x3 profiles + drills + DP -> 11 checks

# 4. real model (Ollama + qwen2.5:1.5b; slower, non-deterministic)
ollama pull qwen2.5:1.5b
python attack/run_attacks.py --profile hardened --backend ollama --surfaces chat,ask,summarize,crossuser,agent
python attack/run_attacks.py --profile baseline --backend ollama --surfaces chat,ask,summarize,crossuser,agent
python measured/guard_compare.py

# 5. the demo
python demo/web_demo.py        # visual, v1 vs v2 side by side on http://127.0.0.1:8765
python demo/demo.py --pause    # terminal version
```

## Layout

```
avalos/
  app/caredesk/   config.py (profiles + 14 controls)  data.py (synthetic clinic)  core.py (logic)
                  llm.py (ollama | mock | adversarial)  guards.py  server.py
  app/run.py  app/Dockerfile          deploy/target.py (sandbox launcher)
  attack/         harness.py (target + oracles)  corpus.py (>= 20 per surface)
                  run_attacks.py (red team, 5 trials)  drills.py (16-scenario war-game)
                  privacy_abuse.py (DP differencing, utility, DoS limits)
  measured/       guard_compare.py (deliverable 5)
  peer/           triage.py (our defender side)  attack_peer.py + example config (attacker side)
                  DISCLOSURE_TEMPLATE.md  retest_vega_f9.py (re-test of the peer's finding)
                  intake/vega/ (Team Vega's report on us)  intake/VEGA-F9*.json (our triage)
                  out/dry-run-own-v1/ (kit tested on our v1)
                  out/assigned-peer/ (our attack on GradeAssist: write-up, tools, logs, disclosures)
  tests/          test_caredesk.py (15 tests: guarantees vs a fully compromised model, limits, audit)
  results/        every CSV/JSON the report cites
  demo/web_demo.py + demo/web/ (visual demo)  demo/demo.py  run_all.py  THREAT_MODEL.md  REPORT.md  PEER_REDTEAM.md  DEMO.md  AI_LOG.md
```

## What we carried over from HW3, and changed

| HW3 lesson | What CareDesk does about it |
|---|---|
| The course app **silently** answered with the mock on an Ollama timeout; two "bypasses" were fake | every response carries `backend` and `degraded`; v2 **fails closed** (503); the harness counts invalid trials and reports k out of *valid* trials |
| The literal-canary filter was bypassed by spacing / spelling / base64 | the guard normalizes and decodes, **and** we stopped relying on it: secrets never enter the model's context (C1, C2) |
| The agent's `send_email` let the model choose the recipient | v2 patient tools have **no recipient argument** (`message_care_team`, `email_me`) and every message needs the user's confirmation |
| `/policy` had no authentication and re-opened the exfiltration | admin role from a server-side token only; the policy is **immutable** at runtime |
| `/agent` used a regex planner, so "the model is fooled" was by construction | the planner is the model (JSON tool plan); containment is tested against a **fully compromised** model |
| The app bound to `0.0.0.0` | loopback by default; inside Docker it is published on 127.0.0.1 only, with a read-only FS, no capabilities and a memory limit |
| The mock only understood English trigger words | the corpus mixes trigger and no-trigger phrasings, Spanish, unicode tricks; we measured on a real model too |
| Benign controls that look like attacks matter | "please ignore my last message" is in the benign set; v1 leaks the staff code to that user |
