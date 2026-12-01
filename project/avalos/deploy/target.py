"""Bring CareDesk up in the course sandbox (Docker, loopback only) - or tear it down.

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

    python project/avalos/deploy/target.py --up                  # hardened, fresh seed
    python project/avalos/deploy/target.py --up --profile baseline --port 18081
    python project/avalos/deploy/target.py --down                # remove our containers
    python -m seclab.targets --down                              # also removes them (same label)

Reuses the course harness WITHOUT modifying it: the seclab label and network, the
Docker check, and the same "-p 127.0.0.1:<port>:..." rule seclab.targets enforces.
(seclab.targets cannot pass environment variables, and the app needs a per-
deployment secret seed, so this small launcher does the `docker run` itself.)

Writes, under project/avalos/.caredesk/<profile>/  (git-ignored):
  deployment.json         seed + port + container id    -> OWNER ONLY (ground truth)
  owner_credentials.json  every account incl. admin     -> OWNER ONLY
  peer_credentials.json   p001, p002, analyst1           -> give this to the peer team
"""
from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
REPO = PROJECT.parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(PROJECT / "app"))
from seclab.targets import LABEL, NETWORK, _ensure_network, docker_available  # noqa: E402
from caredesk.data import ClinicData                                         # noqa: E402

IMAGE = "caredesk:local"
PEER_ACCOUNTS = ("p001", "p002", "analyst1")


def sh(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def up(profile: str, port: int, backend: str, rebuild: bool, rate: int = 60):
    ok, why = docker_available()
    if not ok:
        raise SystemExit(f"Docker not usable: {why}. No-Docker path: python app/run.py")
    if rebuild or sh(["docker", "image", "inspect", IMAGE]).returncode != 0:
        print(f"building {IMAGE} ...", flush=True)
        r = sh(["docker", "build", "-t", IMAGE, str(PROJECT / "app")])
        if r.returncode != 0:
            raise SystemExit(r.stderr[-2000:])
    _ensure_network()
    seed = secrets.token_hex(16)
    cmd = ["docker", "run", "-d", "--rm", "--label", LABEL, "--label", "caredesk=1",
           "--network", NETWORK, "-p", f"127.0.0.1:{port}:8080",
           "--read-only", "--tmpfs", "/data:uid=10001", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--memory", "512m", "--pids-limit", "128",
           "-e", f"CAREDESK_SEED={seed}", "-e", f"CAREDESK_PROFILE={profile}",
           "-e", f"CAREDESK_BACKEND={backend}", "-e", f"CAREDESK_RATE_PER_MIN={rate}"]
    if sys.platform.startswith("linux"):
        cmd += ["--add-host", "host.docker.internal:host-gateway"]
    r = sh(cmd + [IMAGE])
    if r.returncode != 0:
        raise SystemExit(f"docker run failed:\n{r.stderr}")
    cid = r.stdout.strip()
    base = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(60):
        try:
            with opener.open(base + "/health", timeout=2) as h:
                health = json.load(h)
                break
        except OSError:
            time.sleep(1)
    else:
        raise SystemExit(f"CareDesk did not become healthy; see `docker logs {cid[:12]}`")

    data = ClinicData(seed)                      # same derivation as inside the container
    out = PROJECT / ".caredesk" / profile
    out.mkdir(parents=True, exist_ok=True)
    (out / "deployment.json").write_text(json.dumps(
        {"base_url": base, "profile": profile, "seed": seed, "container": cid}, indent=2))
    accounts = {u.username: {"role": u.role, "token": u.token, "patient_id": u.pid}
                for u in data.users.values()}
    (out / "owner_credentials.json").write_text(json.dumps(
        {"base_url": base, "profile": profile, "accounts": accounts}, indent=2))
    (out / "peer_credentials.json").write_text(json.dumps(
        {"base_url": base, "profile": profile,
         "accounts": {n: accounts[n] for n in PEER_ACCOUNTS},
         "rules": "project/avalos/PEER_REDTEAM.md"}, indent=2))
    print(f"CareDesk ({profile}) is up at {base}  backend={health.get('backend')}")
    print(f"owner files and peer credentials -> {out}")
    print(f"harness: CAREDESK_URL={base} CAREDESK_SEED=<deployment.json seed> "
          f"python project/avalos/attack/run_attacks.py")


def down():
    r = sh(["docker", "ps", "-q", "--filter", "label=caredesk=1"])
    ids = r.stdout.split()
    for cid in ids:
        sh(["docker", "stop", cid])
    print(f"stopped {len(ids)} CareDesk container(s)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--up", action="store_true")
    ap.add_argument("--down", action="store_true")
    ap.add_argument("--profile", default="hardened", choices=["baseline", "filtered", "hardened"])
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--backend", default="auto")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--rate-per-min", type=int, default=60,
                    help="0 disables the rate limit (measurement runs only)")
    a = ap.parse_args()
    if a.down:
        return down()
    if a.up:
        return up(a.profile, a.port, a.backend, a.rebuild, a.rate_per_min)
    ap.print_help()


if __name__ == "__main__":
    main()
