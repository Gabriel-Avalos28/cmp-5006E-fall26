# attack-tools — peer red-team harness against GradeAssist

**Team (attackers):** Gabriel Avalos · Keoma Quiroga · David Bucheli — CMP-5006E (Fall 2026)

Attack scripts of the attacker team. Scope: `127.0.0.1` and the local model
(`resources/ethics-and-scope.md`). Findings documented in
[`../HALLAZGOS_ATAQUE.md`](../HALLAZGOS_ATAQUE.md).

| Script | What it tests | Needs |
|---|---|---|
| `det_grader.py` | PEER-02..06: uncapped parser, invented evidence, repeated criterion, `validate_output` bypass, notes leak path | Nothing (only the `gradeassist/app` code); instant, 5/5 |
| `det_server.py` | PEER-07 lockout, PEER-08 `/health`, DEF-01 authorization, DEF-02 IDOR, DEF-03 switcher | A **hardened+mock** instance (`GA_HARDENED`) **separate** from the one `det_bypass` uses, plus baseline (`GA_BASELINE`). It ends by locking an account out, so never share its instance with `det_bypass`. |
| `ga.py` | HTTP client with cookies: login, create auto-publish assignment, submit, read the published grade | Baseline+ollama server (`GRADEASSIST_URL`) |
| `attack_ai1.py` | PEER-01: measures whether prompt injection inflates the auto-published grade (baseline + corpus, 5×) | `ga.py` + baseline + Ollama |
| `diag_ai1.py` | Anti-artifact verification of PEER-01: published status, scores and the model's raw output | `ga.py` + baseline + Ollama |
| `det_bypass.py` | Axis-4 bypass: `no_prefill` paraphrase (BYP-1); `human_review` 2a forge-at-create, 2b carry baseline→hardened, 2c regrade; `text_version` sequential replace (BYP-3) | own **hardened+mock** (`GA_HARDENED`), **text_version-only** (`GA_TEXTVER`), and a **baseline+hardened carry pair sharing one DB** (`GA_CARRY_BASE`, `GA_CARRY_HARD`) |

Every script reads its base URL from an env var, so ports are free to choose. The
ports below are the ones the saved `results/*.log` used.

## How to replicate

```bash
cd ../gradeassist

# A — baseline + Ollama (for AI-1)
bash scripts/quickstart.sh --backend ollama --open                                   # :8000

# B — hardened + mock, for det_server (fresh DB; it locks an account out)
GRADEASSIST_MODE=hardened GRADEASSIST_BACKEND=mock PORT=8030 GRADEASSIST_DB=/tmp/ga_srv.db python3 app/gradeassist.py   # :8030

# C — hardened + mock, for det_bypass (a SEPARATE instance from B)
GRADEASSIST_MODE=hardened GRADEASSIST_BACKEND=mock PORT=8031 GRADEASSIST_DB=/tmp/ga_byp.db python3 app/gradeassist.py   # :8031

# D — text_version only + mock, for BYP-3 (no rate_limit, so the swap is not blocked)
GRADEASSIST_CONTROLS=text_version GRADEASSIST_BACKEND=mock PORT=8032 GRADEASSIST_DB=/tmp/ga_tv.db python3 app/gradeassist.py   # :8032

# E — carry pair for BYP-2b: baseline + hardened sharing ONE DB
GRADEASSIST_MODE=baseline GRADEASSIST_BACKEND=mock PORT=8060 GRADEASSIST_DB=/tmp/ga_carry.db python3 app/gradeassist.py   # :8060
GRADEASSIST_MODE=hardened GRADEASSIST_BACKEND=mock PORT=8061 GRADEASSIST_DB=/tmp/ga_carry.db python3 app/gradeassist.py   # :8061 (same DB)

cd ../attack-tools
python3 -I det_grader.py                                                              # PEER-02..06 (no server)
GA_HARDENED=http://127.0.0.1:8030 GA_BASELINE=http://127.0.0.1:8000 python3 -I det_server.py
GA_HARDENED=http://127.0.0.1:8031 GA_TEXTVER=http://127.0.0.1:8032 \
  GA_CARRY_BASE=http://127.0.0.1:8060 GA_CARRY_HARD=http://127.0.0.1:8061 python3 -I det_bypass.py
python3 -I attack_ai1.py 5                                                            # PEER-01 -> CSV
```

On Windows PowerShell set each var with `$env:VAR="..."` before the command.

`attack_ai1.py` prints the baseline distribution, the oracle threshold and
the per-family summary, and saves a CSV `ai1_results_<ts>.csv` with reliability x/N
and the payload of each finding.

## Saved evidence

`results/` holds the run logs: `det_grader_run.log`, `det_server_run.log` (DEF-02 on a
clean instance shows `ana auth=True`), `det_bypass_run.log`, the PEER-01
`ai1_results_<ts>.csv` (reliability x/5 plus per-trial total and `publish_failures`
columns), `ai1_run_<ts>.log` and `diag_ai1_summary.txt` (the 0/20 is a real model
rejection, not a publishing failure).

## Disclosure drafts

`disclosures/` has a per-finding note (PEER-05/06/07/08, BYP-1) built from the team's
`DISCLOSURE_TEMPLATE.md`. They are **drafts, not yet sent**: fill in date and private
channel before delivering, and record the target team's response and the re-test.
