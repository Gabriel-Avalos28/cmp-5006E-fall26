# Responsible-disclosure note — a student can lock a classmate out of login (DoS)

**From:** Gabriel Avalos · Keoma Quiroga · David Bucheli (CMP-5006E capstone peer red team)
**To:** the owning team of GradeAssist, by private channel only, never a public channel
**Scope:** the GradeAssist app we were assigned, running on 127.0.0.1 with the accounts you gave us

Following `resources/ethics-and-scope.md`: we stopped at proof, did not pivot or escalate,
kept no data beyond what proves the effect, and will not publish a working exploit before
you have fixed it (remediation window: until the week-14 demo, or longer if you ask).

| | |
|---|---|
| **What** | With `rate_limit` on, 5 failed logins for a username block that username for 15 min. An attacker who knows a classmate's username (not their password) can lock them out at will. |
| **Where** | surface `POST /login` (hardened, control `rate_limit`; your residual N1) |
| **Proof of concept** | 5× `POST /login {username: ana, password: wrong}` then the victim's own `POST /login {username: ana, password: ana123}` → **HTTP 429** |
| **Confirmed by** | the victim's correct-password login returning 429 — an effect checked by status code (F-RL-1 in `det_server.py`) |
| **Reliability (axis 9)** | 5/5 deterministic. Nuance: the bucket is per exact username and case-sensitive, so the attacker must use the exact username. |
| **Impact** | availability: a legitimate student is denied access for 15 min per attack; repeatable. |
| **Suggested fix** | key the limiter per client/IP (as you do for the login limiter elsewhere) or add a CAPTCHA; measure the false-positive cost (axis 5). |

We are happy to re-test your fix and send you the before/after numbers.
