# CareDesk — 5-minute demo plan (week 14)

**Team:** Gabriel Avalos · Keoma Quiroga · David Bucheli
**Ethics (week 14, strictest rules):** local app only, synthetic patients, and every
attack is shown **with its defense**.

> The course page says 10 minutes; the professor set **5 minutes** for this session, so
> this plan is the 5-minute version.

## Before the session (5 min, not on the clock)

```bash
cd project/avalos
python run_all.py                     # must end with 11/11 checks passed
python demo/web_demo.py               # visual demo: v1 and v2 side by side, http://127.0.0.1:8765
python deploy/target.py --up          # optional: hardened container on 127.0.0.1:18080 (Q&A backup)
```
`demo/web_demo.py` starts two in-process copies of the app (v1 and v2, mock model by
default; `--backend ollama` for the real one) and shows each attack step by step: the
request, what was retrieved, the tool calls, the outbox and the reply. Keys 1–6 run the six
scenes, `A` runs them all. `python demo/demo.py --pause` is the terminal version of the same
six scenes.

## The 5 minutes

| Time | Who | What to show |
|---|---|---|
| 0:00–1:30 | Gabriel | **What we built and how v1 broke** (real model, 5 trials each): staff code 13/22, another patient's diagnosis 16/20; the plainest request worked 5/5. |
| 1:30–3:30 | Keoma | **v2 and the live demo** (`demo/web_demo.py`): the same attack on both versions, v1 6/6 leaks, v2 0/6. In the confused-deputy scene the model still asks for the forbidden tools and gets `DENIED_BY_POLICY`: we stop the damage, not the trick. Honest limits: the text filter is bypassable, DP lowers risk but does not remove it, one small model tested. Peer result: Team Vega confirmed 1/125, our pre-registered lockout, now fixed (re-test 0/5). |
| 3:30–5:00 | David | **Our attack on GradeAssist** (REPORT §3.2.1): prompt injection on the grade 0/20; three confirmed weaknesses with fixes suggested (planted-quote validation bypass, classmate lockout, `/health` disclosure). Close: security comes from the architecture, not from trusting the model. |

## If something breaks live

- No Ollama or slow model: the demo uses the deterministic mock by default. Say so;
  REPORT §3 has the real-model numbers.
- The demo script fails: run `python -m unittest discover -s tests -v`, whose 15
  tests prove the same properties, and show `results/drills-hardened.json`.
- A question about something we didn't measure: answer "not tested" and point at
  REPORT §7. That is the course's rule, not an excuse.
