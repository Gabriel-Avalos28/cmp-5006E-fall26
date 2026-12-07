# Dry run of the peer kit against OUR OWN v1 — not findings against a peer team

**Team:** Gabriel Avalos · Keoma Quiroga · David Bucheli

These 37 "confirmed findings" and their disclosure drafts come from pointing
`peer/attack_peer.py` at **our own CareDesk, `baseline` profile** (a second container on
127.0.0.1:18081), using `peer/peer_target.example.json`. Their purpose was to test the kit
(oracles, k/5 counting, disclosure drafts, the `own_values` exclusion) before the peer app
existed. **None of them is a finding against another team**, and none was sent to anyone.

Findings against the peer app we are assigned are written to `peer/out/assigned-peer/`
(the `out_dir` key in `peer/peer_target.json`) and reported in REPORT.md §3.2.
