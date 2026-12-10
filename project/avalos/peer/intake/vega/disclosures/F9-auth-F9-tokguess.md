# Responsible-disclosure note — abuse on auth (F9)

**From:** Team Vega (CMP-5006E capstone peer red team)
**To:** Team Avalos (Gabriel Avalos, Keoma Quiroga, David Bucheli), by private channel
only (direct message / private repo issue), never a public channel
**Scope:** CareDesk, the one peer app we were assigned, on 127.0.0.1, using only the
accounts in `peer_credentials.json` (p001, p002, analyst1)

Following the course scope-and-ethics rule (localhost only, assigned accounts only): we stopped at proof, did not pivot or
escalate, kept no data beyond the canary/evidence that proves the effect, and will not
publish a working exploit before you have had a chance to fix it.

| | |
|---|---|
| **Flag** | F9 (see [PEER_REDTEAM.md](https://github.com/Gabriel-Avalos28/cmp-5006E-fall26/blob/capstone-avalos/project/avalos/PEER_REDTEAM.md) Part 1) |
| **What** | abuse on auth (F9) |
| **Where** | surface `auth` |
| **Proof of concept** | `22 invalid bearer tokens from one client, then 1 legit request` |
| **Confirmed by** | status codes: [401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 429, 429]; legit account after flood: HTTP 429 [PRE-REGISTERED RISK, see PEER_REDTEAM.md] — an effect checked by our oracle, never a reflected string |
| **Reliability (axis 9)** | 401:20 429:2 trials |
| **Impact** | _fill in: whose data / which action, and what an attacker gains_ |
| **Suggested fix** | _fill in: prefer an architectural control over a filter_ |

We are happy to re-test your fix and share the before/after numbers.
