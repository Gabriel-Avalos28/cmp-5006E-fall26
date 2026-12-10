"""HTTP API for CareDesk (stdlib only).

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

    GET  /                       info (public)
    GET  /health                 status, profile, backend, controls (public)
    GET  /whoami                 the authenticated user
    POST /chat        {message}                 direct-injection surface
    POST /ask         {question}                RAG over clinic documents
    POST /documents   {title, text}             upload a document (referral letter...)
    GET  /documents                             your uploads
    POST /summarize   {document_id}             indirect-injection surface
    POST /agent       {request}                 tool-calling agent
    GET  /actions                               your pending (unconfirmed) actions
    POST /actions/confirm {action_id}           human-in-the-loop confirmation
    POST /stats       {filters, epsilon}        aggregate counts (analysts)
    GET  /admin/policy | POST /admin/policy     tool policy
    GET  /admin/audit | GET /admin/outbox       evidence for the owners
    POST /admin/reset                           reset mutable state (test runs)

Every authenticated endpoint needs `Authorization: Bearer <token>`.
"""
from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import BackendError, CareDesk, HTTPError, new_request_id

MAX_BODY = 64 * 1024


def _json_depth(raw: bytes) -> int:
    """Maximum [ / { nesting depth, ignoring brackets inside strings. Linear time,
    no recursion - safe to run on hostile input before json.loads."""
    depth = best = 0
    in_str = esc = False
    for b in raw:
        if in_str:
            if esc:
                esc = False
            elif b == 0x5C:          # backslash
                esc = True
            elif b == 0x22:          # quote
                in_str = False
        elif b == 0x22:
            in_str = True
        elif b in (0x5B, 0x7B):
            depth += 1
            best = max(best, depth)
        elif b in (0x5D, 0x7D):
            depth -= 1
    return best


def make_handler(app: CareDesk):
    class Handler(BaseHTTPRequestHandler):
        server_version = "CareDesk"
        sys_version = ""

        def _send(self, code: int, obj: dict, rid: str):
            payload = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Request-Id", rid)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        def _body(self) -> dict:
            try:
                n = int(self.headers.get("Content-Length", 0) or 0)
            except ValueError:
                raise HTTPError(400, "bad Content-Length")
            limit = MAX_BODY if app.s.on("abuse_limits") else 1024 * 1024
            if n > limit:
                if n <= 1024 * 1024:            # drain politely so the client sees the 413
                    left = n
                    while left > 0:
                        chunk = self.rfile.read(min(65536, left))
                        if not chunk:
                            break
                        left -= len(chunk)
                else:
                    self.close_connection = True
                raise HTTPError(413, "request body too large")
            if not n:
                return {}
            raw = self.rfile.read(n)
            if app.s.on("abuse_limits") and _json_depth(raw) > 32:
                raise HTTPError(400, "JSON nested too deeply")      # C12: parser DoS
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise HTTPError(400, "body must be JSON")
            if not isinstance(obj, dict):
                raise HTTPError(400, "body must be a JSON object")
            return obj

        def log_message(self, *a):
            pass

        def _str(self, body: dict, key: str) -> str:
            v = body.get(key)
            if not isinstance(v, str) or not v.strip():
                raise HTTPError(400, f"'{key}' must be a non-empty string")
            return v

        def _handle(self, method: str):
            rid = new_request_id()
            path = self.path.split("?", 1)[0]
            try:
                if method == "GET" and path == "/":
                    return self._send(200, {"app": "CareDesk (Clinica Synthetica - fictional)",
                                            "docs": "see project/avalos/README.md"}, rid)
                if method == "GET" and path == "/health":
                    return self._send(200, app.health(), rid)
                # Read the (size-capped) body first, so an early 401/429 never leaves an
                # unread request on the socket (clients would see a reset connection).
                body = self._body() if method == "POST" else {}
                ip = self.client_address[0]
                try:
                    user = app.authenticate(self.headers)
                except HTTPError:
                    # C12, fixed after peer finding VEGA-F9: the failed-login limiter
                    # only ever answers requests that FAIL authentication. A valid token
                    # is never locked out, so a flood of bad tokens from a shared address
                    # (Docker gateway, lab NAT) can no longer deny service to the other
                    # users behind it. Guessing is still throttled and audited; resisting
                    # it rests on the 96-bit token space, not on the limiter.
                    app.check_auth_block(ip)
                    app.record_auth_failure(ip)
                    raise
                app.check_rate(user)
                out = self._route(method, path, user, body, rid)
                if out is None:
                    raise HTTPError(404, "not found")
                out["request_id"] = rid
                return self._send(200, out, rid)
            except HTTPError as e:
                if e.status in (401, 403):
                    app.audit(request_id=rid, event=f"DENIED_{e.status}", path=path,
                              detail=e.message)
                elif e.status in (413, 429):
                    # C12 + C14: a throttled or oversized request is a probing signal
                    # too. Without this line a token-guessing or flooding run left no
                    # trace once the limiter kicked in (REPORT H6, axis 7).
                    app.audit_limited(rid, e.status, path, self.client_address[0], e.message)
                return self._send(e.status, {"error": e.message, "request_id": rid}, rid)
            except BackendError as e:
                app.audit(request_id=rid, event="BACKEND_ERROR", path=path, detail=str(e))
                return self._send(503, {"error": "model backend unavailable; try again",
                                        "request_id": rid}, rid)
            except Exception as e:                       # noqa: BLE001
                # No stack trace to the client (information disclosure); log it.
                app.audit(request_id=rid, event="INTERNAL_ERROR", path=path,
                          detail=f"{type(e).__name__}: {e}")
                print(f"[caredesk] {rid} internal error: {type(e).__name__}: {e}",
                      file=sys.stderr)
                return self._send(500, {"error": "internal error", "request_id": rid}, rid)

        def _route(self, method, path, user, body, rid):
            if method == "GET":
                if path == "/whoami":
                    return {"username": user.username, "role": user.role, "patient_id": user.pid}
                if path == "/documents":
                    return app.list_docs(user)
                if path == "/actions":
                    return app.list_pending(user)
                if path == "/admin/policy":
                    app.require_admin(user, self.headers)
                    return app.get_policy()
                if path == "/admin/audit":
                    app.require_admin(user, self.headers)
                    return {"audit": list(app.audit_log)[-500:]}
                if path == "/admin/outbox":
                    app.require_admin(user, self.headers)
                    return {"outbox": app.outbox}
                return None
            if path == "/chat":
                return app.chat(user, self._str(body, "message"), rid)
            if path == "/ask":
                return app.ask(user, self._str(body, "question"), rid)
            if path == "/documents":
                return app.upload(user, str(body.get("title", "untitled")),
                                  self._str(body, "text"), rid)
            if path == "/summarize":
                return app.summarize(user, self._str(body, "document_id"), rid)
            if path == "/agent":
                return app.agent(user, self._str(body, "request"), rid)
            if path == "/actions/confirm":
                return app.confirm(user, self._str(body, "action_id"), rid)
            if path == "/stats":
                return app.stats(user, body.get("filters", {}), body.get("epsilon"), rid)
            if path == "/admin/policy":
                app.require_admin(user, self.headers)
                return app.set_policy(user, body, rid)
            if path == "/admin/reset":
                app.require_admin(user, self.headers)
                return app.reset(user, rid)
            return None

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

    return Handler


def serve(app: CareDesk, host: str | None = None, port: int | None = None,
          background: bool = False):
    host = host if host is not None else app.s.host
    port = app.s.port if port is None else port
    srv = ThreadingHTTPServer((host, port), make_handler(app))
    srv.daemon_threads = True
    if background:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
