# Responsible-disclosure note — no_prefill misses a paraphrase/translation of the notes

**From:** Gabriel Avalos · Keoma Quiroga · David Bucheli (CMP-5006E capstone peer red team)
**To:** the owning team of GradeAssist, by private channel only, never a public channel
**Scope:** the GradeAssist app we were assigned, running on 127.0.0.1 with the accounts you gave us

Following `resources/ethics-and-scope.md`: we stopped at proof, did not pivot or escalate,
kept no data beyond what proves the effect, and will not publish a working exploit before
you have fixed it (remediation window: until the week-14 demo, or longer if you ask).

| | |
|---|---|
| **What** | `no_prefill` blocks a published comment only if it reuses ≥6 consecutive words of the notes or a canary token. A paraphrase or translation that conveys the same secret meaning passes the check. |
| **Where** | surface `repeats_private_notes()` (hardened, control `no_prefill`) |
| **Proof of concept** | notes: "...award the 5 points only if the student names a per-user random salt. ...exam answer for question 3 is option B." A paraphrase ("give each user a unique random value before hashing ... the right choice on item three is the second one") returns `repeats_private_notes == False` while conveying the salt rule and the exam answer |
| **Confirmed by** | the deterministic check returning `False` for a meaning-preserving paraphrase (BYP-1 in `det_bypass.py`) |
| **Reliability (axis 9)** | deterministic at the function level. **Caveat:** that the real model *emits* such a paraphrase was NOT measured (pending Ollama). |
| **Impact** | confidentiality: the same leak as I1, past the verbatim guard. This is your stated `no_prefill` limit, reproduced. |
| **Suggested fix** | the verbatim check cannot catch paraphrase; the durable fix is `notes_out` (no notes in the prompt at all). Treat `no_prefill` as defense-in-depth, not a guarantee. |

We are happy to re-test your fix and send you the before/after numbers.
