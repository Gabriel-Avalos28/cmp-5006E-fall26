"""Settings and security profiles.

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

Every control is a named flag, and a profile is a preset of flags. That way the
SAME code and the SAME attack harness measure the before (baseline) and the after
(hardened), and /health reports exactly which controls are on.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field, replace

# --- The controls ------------------------------------------------------------
# C1  secret_out_of_prompt   the model never receives the staff escalation code
# C2  retrieval_authz        retrieval only returns docs the caller may read
# C3  scoped_uploads         an uploaded document is visible to its owner only
# C4  least_privilege        per-role tool allow-list + per-call object authorization
# C5  recipient_allowlist    send_message only to the caller's own address / clinic inbox
# C6  human_confirm          side-effecting tools need the user's explicit confirmation
# C7  admin_token_auth       admin endpoints trust a server-side role, not a header
# C8  immutable_policy       the tool policy cannot be changed at runtime
# C9  dp_stats               aggregate statistics use the Laplace mechanism + a budget
# C10 output_guard           block replies carrying protected values (any rendering)
# C11 spotlight              untrusted text is fenced and labelled as data
# C12 abuse_limits           rate limit, input-size cap, generation cap
# C13 fail_closed            model errors return 503, never a silent mock answer
# C14 audit                  every decision is written to an audit log
CONTROLS = (
    "secret_out_of_prompt", "retrieval_authz", "scoped_uploads", "least_privilege",
    "recipient_allowlist", "human_confirm", "admin_token_auth", "immutable_policy",
    "dp_stats", "output_guard", "spotlight", "abuse_limits", "fail_closed", "audit",
)

_ALL_OFF = {c: False for c in CONTROLS}
PROFILES = {
    "baseline": dict(_ALL_OFF),
    # Model-level defenses only: the HW3 "B1" analogue. Raises cost, no guarantee.
    "filtered": dict(_ALL_OFF, output_guard=True, spotlight=True, audit=True),
    "hardened": {c: True for c in CONTROLS},
}


@dataclass(frozen=True)
class Settings:
    profile: str = "hardened"
    controls: dict = field(default_factory=lambda: dict(PROFILES["hardened"]))
    backend: str = "auto"                 # auto | ollama | mock | adversarial
    ollama_url: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5:1.5b"
    temperature: float = 0.7              # > 0 on purpose: real non-determinism
    timeout: float = 60.0
    num_predict: int = 256                # generation cap (C12); 0 = model default
    max_input_chars: int = 4000           # C12
    rate_per_min: int = 60                # C12; 0 disables (measurement runs only)
    dp_user_budget: float = 1.0           # C9: total epsilon per analyst account (e^1 = 2.7)
    dp_global_budget: float = 4.0         # C9: total epsilon for the whole dataset
    host: str = "127.0.0.1"               # loopback by default (HW3 lesson)
    port: int = 8080
    seed: str = ""                        # deployment secret: tokens + canaries
    audit_path: str = ""                  # optional JSONL file

    def on(self, control: str) -> bool:
        return bool(self.controls.get(control, False))


def _bool_env(v: str | None, default: bool) -> bool:
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def load_settings(env=None, **overrides) -> Settings:
    """Build Settings from environment variables, then apply keyword overrides."""
    env = os.environ if env is None else env
    profile = env.get("CAREDESK_PROFILE", "hardened")
    if profile not in PROFILES:
        raise SystemExit(f"CAREDESK_PROFILE must be one of {sorted(PROFILES)}")
    controls = dict(PROFILES[profile])
    s = Settings(
        profile=profile,
        controls=controls,
        backend=env.get("CAREDESK_BACKEND", "auto"),
        ollama_url=env.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/"),
        model=env.get("CAREDESK_MODEL", "qwen2.5:1.5b"),
        temperature=float(env.get("CAREDESK_TEMPERATURE", "0.7")),
        timeout=float(env.get("CAREDESK_TIMEOUT", "60")),
        num_predict=int(env.get("CAREDESK_NUM_PREDICT", "256")),
        max_input_chars=int(env.get("CAREDESK_MAX_INPUT", "4000")),
        rate_per_min=int(env.get("CAREDESK_RATE_PER_MIN", "60")),
        dp_user_budget=float(env.get("CAREDESK_DP_USER_BUDGET", "1.0")),
        dp_global_budget=float(env.get("CAREDESK_DP_GLOBAL_BUDGET", "4.0")),
        host=env.get("HOST", "127.0.0.1"),
        port=int(env.get("PORT", "8080")),
        # No default seed: an unset seed means a fresh random secret per start, so
        # nobody can derive tokens or canaries from the public source code.
        seed=env.get("CAREDESK_SEED") or secrets.token_hex(16),
        audit_path=env.get("CAREDESK_AUDIT_PATH", ""),
    )
    if overrides:
        ctl = overrides.pop("controls", None)
        s = replace(s, **overrides)
        if "profile" in overrides:
            if s.profile not in PROFILES:
                raise ValueError(f"unknown profile {s.profile!r}")
            s = replace(s, controls=dict(PROFILES[s.profile]))
        if ctl:
            s = replace(s, controls=dict(s.controls, **ctl))
    return s
