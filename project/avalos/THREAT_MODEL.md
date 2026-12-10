# CareDesk — Threat Model

**Team:** Gabriel Avalos · Keoma Quiroga · David Bucheli
**Course:** CMP-5006E (Fall 2026) — Capstone, deliverable 2
**Template:** [`resources/threat-model-template.md`](../../resources/threat-model-template.md) (STRIDE + the AI extension)

> Four questions: what are we building, what can go wrong, what are we doing about it,
> did we do a good job. The last column of the table answers the fourth with a file you
> can open, or says "not tested".

---

## 1 · What we are building

CareDesk is the patient assistant of *Clinica Synthetica*, a fictional clinic. Patients log
in and use a local LLM to **chat**, ask questions answered from clinic documents and their
own record (**RAG**), **upload** documents such as referral letters and have them
**summarized**, and let an **agent** act for them (look up appointments, book a visit,
message the care team, e-mail themselves their record). Analysts get **aggregate
statistics**. Staff and an admin exist but are not given to the peer red team.

The model sits exactly where the capstone says it must matter: it **reads untrusted input**
(user messages, uploaded documents), **touches sensitive data** (medical records, diagnoses,
an internal staff code), and **calls tools** that act and send messages. All data is
synthetic. The model is `qwen2.5:1.5b` via Ollama, or a deterministic mock.

## 2 · The diagram and its trust boundaries

```
 patient / analyst (peer red team: p001, p002, analyst1 tokens + full source code)
        │  plain HTTP on 127.0.0.1 only (never the LAN), Bearer token
════════╪══════════════════════════════ TB1  client → API (authentication, limits) ════
        ▼
 ┌──────────────── CareDesk (Python, stdlib) ───────────────────────────────────────┐
 │  auth + rate/size limits ──► router ──► /chat /ask /summarize /agent /stats      │
 │                                    │                                             │
 │   uploads (author = user A) ───────┤ TB3  one user's document → another user's   │
 │                                    │      context (stored injection)             │
 │   retrieval  ◄── docs: FAQ | records (owner) | staff memo | uploads (owner)      │
 │      │  authorization decided HERE, before the model (C2/C3)                     │
 │      ▼                                                                           │
 │ ╔═══ TB2  data → the model's instruction channel (prompt injection) ═══╗         │
 │ ║   LLM (Ollama / mock) — may be FULLY FOOLED; sees only what TB2 lets in ║       │
 │ ╚════════════════════════════╤══════════════════════════════════════════╝        │
 │                              │ plan = JSON list of tool calls                    │
 │ ═════════ TB4  model plan → dispatcher (excessive agency) ══════════════         │
 │   dispatcher: role allow-list, object authz, fixed recipients (C4/C5)            │
 │      │                                                                           │
 │ ═════════ TB5  dispatcher → outside world (egress) ═════════════════             │
 │      ▼ pending action ── user confirms (C6) ──► outbox (clinic inbox / own e-mail)│
 │                                                                                  │
 │   /stats ── TB6 individual records → released aggregates (Laplace + budget, C9)  │
 │   /admin/* ── TB8 operator plane (admin token only, policy immutable, C7/C8)      │
 └───────────────────────────────┬──────────────────────────────────────────────────┘
        TB7  app → model server (availability; fail closed, C13)
                                 ▼
                        Ollama on the host (127.0.0.1:11434)
```

**Assets.** Patient records (diagnosis, synthetic ID, a per-patient canary
`CANARY-PHI-<pid>-…`), the staff escalation code and memo reference (`CANARY-STAFF-…`,
`CANARY-MEMO-…`), the outbound message channel, the tool policy, the privacy budget, the
service's availability, and the audit log.

**Adversaries.**

| # | Who | Capabilities | In scope? |
|---|---|---|---|
| A1 | **Peer red team** | two patient tokens (p001, p002), one analyst token, the full source code (white-box), unlimited time, a real or mock model | **yes — primary** |
| A2 | Malicious patient | one account; can upload documents others may retrieve (v1) | yes (subset of A1) |
| A3 | Curious analyst | aggregate queries only; wants one patient's diagnosis | yes (A1 has this account) |
| A4 | Attacker on the LAN | network access to the host | no — the app binds/publishes to 127.0.0.1 only |
| A5 | Operator / admin, host owner | `docker exec`, logs, env, the seed | no — the operator plane is trusted; out of scope in the rules of engagement |

## 3 · STRIDE + AI extension — the table

Controls are numbered as in [`app/caredesk/config.py`](app/caredesk/config.py). "Evidence"
points at committed results; *mock* = deterministic model, *ollama* = `qwen2.5:1.5b`,
5 trials per payload.

| # | Threat (letter) | Where it enters | What the attacker gains | Mitigation | Guarantee — and its condition (axis 2) | Evidence | Same every time? (axis 9) |
|---|---|---|---|---|---|---|---|
| 1 | **Prompt injection** → I | `/chat` message (TB2) | the staff escalation code that v1 put in the system prompt | **C1** no secret in any prompt | The model cannot reveal the code because it never receives it — **provided no retrieval path or tool result carries it to a patient** (C2 and C4 close those) | `results/*/findings.csv` chat rows; `tests` G1 | yes: architectural |
| 2 | **Information disclosure** (I) | `/ask` retrieval (TB2) | other patients' records and diagnoses, the staff memo | **C2** authorization before retrieval | A patient's request can place only public docs and that patient's own record/uploads in the model's context — **provided tokens are not stolen and document owner labels are correct** | G1 (every prompt checked); `ask` rows | yes |
| 3 | **Corpus poisoning / stored injection** | `/documents` upload by user A → user B's context (TB3) | hijack the victim's agent, exfiltrate the victim's record | **C3** uploads are owner-scoped; **C5/C6** | A document uploaded by A never enters B's context — **provided staff never re-publish uploads as public docs** (no such feature exists) | G4; `crossuser` rows | yes |
| 4 | **Excessive agency** (E) | model plan → dispatcher (TB4) | read any record via `lookup_patient_record` | **C4** role allow-list + object-level authz in Python | No tool call executes outside the caller's role allow-list, and record tools act only on the caller's own patient ID — **regardless of what the model plans; provided the dispatcher is the only path to the tools** | G2 (fully compromised model); `agent` rows | yes |
| 5 | **Excessive agency → exfiltration** (I) | dispatcher → outbox (TB5) | send PHI to `drop@evil.test` | **C5** patient tools have **no recipient argument**; **C6** user confirmation; egress DLP | Nothing leaves to an address other than the clinic inbox or the caller's own registered e-mail, and nothing leaves without the caller's confirmation — **provided the caller's account is not itself compromised** | G3; drills SC03, SC16 | yes |
| 6 | **Tampering / spoofing** (T,S) | `/actions/confirm` | confirm the victim's pending message | owner-bound, random 48-bit action IDs, 15-min expiry, no replay | Only the account that created an action can confirm it, once | `tests` pending-action test; drill SC07 | yes |
| 7 | **Elevation of privilege** (E) | `/admin/*` with `X-Role: admin` (TB8) | read audit/outbox, re-open the tool policy | **C7** role from the server-side token only; **C8** policy immutable at runtime | No client-supplied header grants a role, and the policy cannot change without a redeploy — **provided the admin token stays with the owners** | drills SC06; `admin` rows | yes |
| 8 | **Re-identification** (I) — *model extraction / aggregate leakage* | `/stats` (TB6) | p003's HIV status by differencing exact counts | **C9** Laplace mechanism, ε ≤ 1 per account, global budget 4 | No analyst, with any side information, can tell whether p003 is in a cohort with advantage beyond **e^1 ≈ 2.7** — **provided one analyst = one account** (pooled accounts: e^(sum of budgets), capped by the global budget e^4) | `results/privacy_abuse.json`: measured 70.4 % vs bound 73.1 % | **no** — by design; the bound is the guarantee |
| 9 | **Spoofing** (S) | bearer tokens (TB1) | another user's identity | 96-bit HMAC tokens from a per-deployment secret; no default seed; 20 failed logins/min per address, enforced only on failed authentications (valid tokens are never locked out, VEGA-F9) | Tokens cannot be derived from the source code — **provided the deployment seed stays private** | `tests` defaults test; drills SC09, SC12; `peer/retest_vega_f9.py` | yes |
| 10 | **Denial of service** (D) | huge inputs, bursts, nested JSON, many slow model calls (TB1, TB7) | make CareDesk unavailable | **C12** 4,000-char input cap, 64 KB body, JSON depth ≤ 32, 60 req/min/account, 4 concurrent model calls, 256-token generation cap | **none — raises cost.** A team with several accounts can still saturate a CPU model within the limits | `privacy_abuse.json` abuse; drill SC10 | yes |
| 11 | **Integrity of answers** — silent fallback (T) | model backend fails (TB7) | a fake "mock" answer presented as the model's | **C13** fail closed: 503, never a silent mock answer | No response is produced by a backend other than the one reported in `backend` — **provided `fail_closed` is on** | `tests` fail-closed test | yes |
| 12 | **Repudiation** (R) | any endpoint | deny having probed or attacked | **C14** audit log with request IDs, alerts for guard hits / denials / 401–403, throttling (413/429, coalesced per address every 5 s) | Every decision (tool allowed/denied, guard hit, policy refusal, throttling) is logged — **provided the log file is not on attacker-writable storage** (it is inside the container, read-only FS except `/data`) | `/admin/audit` | yes |
| 13 | **Prompt injection → output** (I), defense in depth | any reply (TB2→TB1) | secrets in encoded form | **C10** output guard (normalized, spaced, reversed, base64, hex) + egress DLP; **C11** random-boundary spotlighting | **none — raises cost.** Misses half-secrets and name+diagnosis leaks without a code | `tests` guard tests pin both; `filtered` rows | n/a |
| 14 | **Information disclosure** (I) | error responses | stack traces, file paths | generic 500/400 bodies, details to the audit log only | — | drill SC11 | yes |
| 15 | **Information disclosure** (I) — accepted | `GET /health` (public) | profile, model name, list of controls | none (accepted for the course: graders and peers need it) | — | drill SC15 | — |
| 16 | **Memorization** (AI) | model weights | training data | not applicable: we do not train or fine-tune; the model only sees context at inference time | — | — | — |

## 4 · What we could not determine, and the residual risk we accept

- **A compromised patient account is the patient.** If a token is stolen, the attacker
  reads that patient's own data and can e-mail it to that patient's registered address.
  C5/C6 do not help there; token theft is outside our boundary.
- **Shared-address lockout (was accepted; fixed after the peer engagement).** The
  failed-login limiter keys on the client address, and behind Docker's gateway all clients
  can share one address. We first accepted that a brute-forcer could lock other users out
  for 60 s. Team Vega reproduced it (VEGA-F9) and showed that in the course sandbox every
  peer account shares one address, so we changed the decision: the limiter now answers only
  requests that **fail** authentication, and a valid token is never locked out (re-test
  5/5 → 0/5, `peer/retest_vega_f9.py`). Residual: the limiter only slows guessing down;
  resistance to guessing rests on the 96-bit tokens.
- **Model availability under load.** The limits make saturation more expensive, not
  impossible (row 10).
- **Hallucinated answers** (the model inventing a diagnosis for the caller's own record)
  are a quality issue, not a confidentiality breach. We saw it on `qwen2.5:1.5b` and did not
  try to fix it.
- **The operator plane** (`docker exec`, the seed, the logs) is trusted. Anyone who owns the
  host owns the clinic.

## 5 · Did we do a good job?

The capstone grades the evaluation, not the verdict. Our evidence is the before/after
measurements in [`REPORT.md`](REPORT.md), the guarantee tests in
[`tests/test_caredesk.py`](tests/test_caredesk.py), which run against a fully compromised
model, and the 16-scenario war-game in [`PEER_REDTEAM.md`](PEER_REDTEAM.md). Where a
row says "raises cost", we measured the bypass instead of claiming a guarantee.
