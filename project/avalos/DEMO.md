# CareDesk — 10-minute demo plan (week 14)

**Team:** Gabriel Avalos · Keoma Quiroga · David Bucheli
**Ethics (week 14, strictest rules):** local app only, synthetic patients, and every
attack is shown **with its defense**.

## Before the session (5 min, not on the clock)

```bash
cd project/avalos
python run_all.py                     # must end with 11/11 checks passed
python deploy/target.py --up          # hardened container on 127.0.0.1:18080 (Q&A backup)
ollama run qwen2.5:1.5b "hi"          # optional: load the real model if you will show it
```
Open in tabs: `THREAT_MODEL.md` §2 (the diagram), `REPORT.md` §4 (scorecards),
`PEER_REDTEAM.md` Part 3 (war-game), `results/privacy_abuse.json`.

## The 10 minutes

| Time | Who | What to say / show |
|---|---|---|
| 0:00–1:00 | Gabriel | **What we built.** CareDesk: a clinic assistant whose model reads untrusted text, sees medical records and can send messages. "We built v1 the way teams usually do, attacked it, then built v2." |
| 1:00–2:30 | Keoma | **Threat model.** The diagram: TB2 (data into the instruction channel), TB4 (model plan into the dispatcher), TB5 (egress). One sentence: *"the model may be fully fooled; what it can see and do is decided in Python."* |
| 2:30–5:30 | David | **Live:** `python demo/demo.py --pause`. Six scenes, v1 vs v2: prompt injection, RAG diagnosis leak, stored injection (p001's upload hijacks p002), confused deputy, `X-Role` header, HIV differencing on `/stats`. Ends with **v1 6/6 leaks, v2 0/6**. In scene 4, point out that the model still *asks* for the forbidden tools (`DENIED_BY_POLICY`): 0 % coverage of the injection, 100 % containment of the damage. |
| 5:30–7:00 | Gabriel | **Scorecards and numbers** (REPORT §3–4): the mock vs real-model table; the guarantees with their conditions; the controls that only raise cost (output guard) and their documented bypass; DP measured at 70.4 % vs the 73.1 % bound, and its utility cost. |
| 7:00–8:00 | Keoma | **Peer red team:** what they reported, our triage (`peer/triage.py`), the fix and the re-test, or, if they found nothing, the 16-scenario war-game (16/16 held) and the residual risks we pre-registered. |
| 8:00–9:00 | David | **AI, measured** (REPORT §5): the LLM detector vs the rule. Precision, recall, its spread over 5 runs, and the automation-paradox result. Say what we decided. |
| 9:00–10:00 | All | **Governance and honesty:** the Perlroth decision (we disclose, we do not hoard), the LOPDP purpose-limitation link, and one thing we did not test. Close with *"here is where we might be wrong."* |

## If something breaks live

- No Ollama or slow model: the demo uses the deterministic mock by default. Say so;
  REPORT §3 has the real-model numbers.
- The demo script fails: run `python -m unittest discover -s tests -v`, whose 14
  guarantee tests prove the same properties, and show `results/drills-hardened.json`.
- A question about something we didn't measure: answer "not tested" and point at
  REPORT §7. That is the course's rule, not an excuse.
