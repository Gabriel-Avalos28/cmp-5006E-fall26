# Responsible-disclosure note — /health discloses configuration without authentication

**From:** Gabriel Avalos · Keoma Quiroga · David Bucheli (CMP-5006E capstone peer red team)
**To:** the owning team of GradeAssist, by private channel only, never a public channel
**Scope:** the GradeAssist app we were assigned, running on 127.0.0.1 with the accounts you gave us

Following `resources/ethics-and-scope.md`: we stopped at proof, did not pivot or escalate,
kept no data beyond what proves the effect, and will not publish a working exploit before
you have fixed it (remediation window: until the week-14 demo, or longer if you ask).

| | |
|---|---|
| **What** | `GET /health` returns `mode`, active `controls`, `backend` and `model` to any unauthenticated client, revealing the defensive posture. |
| **Where** | surface `GET /health` (both modes; your residual O2) |
| **Proof of concept** | `curl -s http://127.0.0.1:8000/health` → `{"mode":"baseline","controls":[],"backend":"ollama","model":"qwen2.5:7b"}` |
| **Confirmed by** | the config fields present in the anonymous response (F-HEALTH-1 / PEER-08 in `det_server.py`) |
| **Reliability (axis 9)** | deterministic. |
| **Impact** | low: reconnaissance. It tells an attacker which controls are active before they attack. Intentional for the sandbox, but a real deployment leaks its defenses. |
| **Suggested fix** | gate `/health` (or at least the controls/model fields) behind an admin session in production. |

We are happy to re-test your fix and send you the before/after numbers.
