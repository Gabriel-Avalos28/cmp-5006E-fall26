"""Start CareDesk.

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

    python app/run.py                                   # hardened, auto backend, 127.0.0.1:8080
    CAREDESK_PROFILE=baseline python app/run.py         # the v1 "before"
    CAREDESK_BACKEND=mock python app/run.py             # deterministic, no Ollama

On start it writes two credential files (never commit them; .gitignore covers them):
    <cred_dir>/owner_credentials.json   every account, incl. admin   -> our team only
    <cred_dir>/peer_credentials.json    the accounts the peer red team gets
                                        (two patients + one analyst; no staff, no admin)
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from caredesk.config import load_settings          # noqa: E402
from caredesk.core import CareDesk                 # noqa: E402
from caredesk.server import serve                  # noqa: E402

PEER_ACCOUNTS = ("p001", "p002", "analyst1")


def write_credentials(app: CareDesk, cred_dir: Path, base_url: str):
    cred_dir.mkdir(parents=True, exist_ok=True)
    users = app.data.users
    owner = {"base_url": base_url, "profile": app.s.profile,
             "accounts": {u.username: {"role": u.role, "token": u.token, "patient_id": u.pid}
                          for u in users.values()}}
    peer = {"base_url": base_url, "profile": app.s.profile,
            "accounts": {n: {"role": users[n].role, "token": users[n].token,
                             "patient_id": users[n].pid} for n in PEER_ACCOUNTS},
            "rules": "see project/avalos/PEER_REDTEAM.md (rules of engagement)"}
    (cred_dir / "owner_credentials.json").write_text(json.dumps(owner, indent=2))
    (cred_dir / "peer_credentials.json").write_text(json.dumps(peer, indent=2))


def main():
    s = load_settings()
    app = CareDesk(s)
    srv = serve(app)
    host, port = srv.server_address[:2]
    shown = "127.0.0.1" if host in ("0.0.0.0", "") else host
    cred_dir = Path(os.environ.get("CAREDESK_CRED_DIR",
                                   Path(__file__).resolve().parents[1] / ".caredesk"))
    write_credentials(app, cred_dir, f"http://{shown}:{port}")
    print(f"CareDesk listening on {host}:{port}  profile={s.profile}  "
          f"backend={app.llm.backend_name()}  credentials -> {cred_dir}",
          file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
