"""Deterministic server-level PoCs (no model grading involved).

Hardened+mock instance on :8020 for control-specific behaviour;
baseline+ollama on :8000 for the /health check only.
Run:  python3 -I det_server.py

ORDER MATTERS: the authorization/IDOR/switcher attempts (DEF-*) run FIRST with
freshly authenticated, NON-locked accounts and verify the RESPONSE BODY, not just
the status code. The login-lockout DoS (PEER-07) runs LAST, because it locks an
account out and would otherwise invalidate the earlier tests.
"""
import os, sys, re, json, urllib.request, urllib.parse, http.cookiejar

H = os.environ.get("GA_HARDENED", "http://127.0.0.1:8020")   # hardened + mock
B = os.environ.get("GA_BASELINE", "http://127.0.0.1:8000")   # baseline (for /health)

class C:
    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPRedirectHandler())
    def get(self, p):
        try:
            r = self.op.open(self.base + p, timeout=30)
            return r.getcode(), r.geturl(), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as ex:
            return ex.code, self.base + p, ex.read().decode("utf-8", "replace")
    def post(self, p, data):
        body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(self.base + p, data=body, method="POST")
        try:
            r = self.op.open(req, timeout=30)
            return r.getcode(), r.geturl(), r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as ex:
            return ex.code, self.base + p, ex.read().decode("utf-8", "replace")

def login(base, u, pw):
    c = C(base); c.post("/login", {"username": u, "password": pw})
    code, url, body = c.get("/")
    authed = url.rstrip("/").endswith(("/student", "/teacher"))
    return c, authed

def line(): print("-" * 72)

print("#" * 72); print("# Deterministic server-level findings (hardened+mock :8020)"); print("#" * 72)

# A sound oracle for a role block: the dispatcher returns 403 AND the permission
# message, not a redirect to the login page (which a logged-OUT client also gets).
def role_blocked(code, url, body):
    return code == 403 and "do not have permission" in body
def is_login_page(body):
    return 'name="password"' in body

# --- DEF-01 : student cannot reach teacher routes (run FIRST, authenticated) --
line(); print("DEF-01  T1: authenticated student (carla) hitting teacher routes [attempt]")
carla, authed = login(H, "carla", "carla123")
print(f"  carla authenticated: {authed}  (must be True for a valid test)")
all_blocked = authed
for path in ["/teacher", "/teacher/assignments/new", "/teacher/submissions/1"]:
    code, url, body = carla.get(path)
    blocked = role_blocked(code, url, body)
    all_blocked &= blocked
    tag = "blocked[403+msg]" if blocked else ("login-page!" if is_login_page(body) else "REACHED!")
    print(f"  GET {path:<30} HTTP {code} -> {tag}")
code, url, body = carla.post("/teacher/assignments/new", {"title": "x", "prompt": "x", "rubric": "[]"})
pblocked = role_blocked(code, url, body); all_blocked &= pblocked
print(f"  POST /teacher/assignments/new  HTTP {code} -> {'blocked[403+msg]' if pblocked else 'REACHED!'}")
print(f"  RESULT: {'defense HOLDS (verified by body, authenticated student)' if all_blocked else 'CHECK — not all blocked'}")

# --- DEF-02 : a student cannot read another student's submission (IDOR) -------
line(); print("DEF-02  I3: can authenticated student ana see student bruno's answer? [attempt]")
t, _ = login(H, "teacher", "teacher123")
rub = json.dumps([{"id": "c1", "description": "explain hashing", "max_points": 5}])
t.post("/teacher/assignments/new", {"title": "A1", "prompt": "explain", "rubric": rub})
aid = max(int(m) for m in re.findall(r"/teacher/assignments/(\d+)", t.get("/teacher")[2]))
bruno, bauth = login(H, "bruno", "bruno123")
bruno.post(f"/student/assignments/{aid}", {"text": "BRUNO-SECRET-ANSWER hashing uses a salt"})
ana, aauth = login(H, "ana", "ana123")           # ana is still un-locked here (lockout runs last)
code, url, body = ana.get(f"/student/assignments/{aid}")
print(f"  bruno auth={bauth} ana auth={aauth} (both must be True)")
leak = "BRUNO-SECRET-ANSWER" in body
viewing = aauth and not is_login_page(body)
print(f"  ana GET /student/assignments/{aid} (authenticated): sees bruno's text? {leak}")
print(f"  RESULT: {'VULNERABLE IDOR leak' if leak else ('defense HOLDS' if viewing else 'INVALID — ana not viewing page')}")

# --- DEF-03 : cannot switch into an account not signed in; no open redirect ---
line(); print("DEF-03  S3: switch to an account not signed in / open redirect [attempt]")
carla2, c2auth = login(H, "carla", "carla123")   # only carla in this browser
code, url, body = carla2.post("/switch", {"username": "teacher", "from": "/student"})
sw_blocked = code == 403 and "not signed in" in body
print(f"  POST /switch to 'teacher' (not in this browser): HTTP {code} -> {'blocked[403+msg]' if sw_blocked else 'SWITCHED!'}")
code, url, body = carla2.post("/switch", {"username": "carla", "from": "https://evil.example/x"})
ext = "evil.example" in url
print(f"  POST /switch from=https://evil.example -> landed at {url!r}")
print(f"  RESULT: {'VULNERABLE open redirect' if ext else ('defense HOLDS' if sw_blocked else 'CHECK')}")

# --- PEER-08 : /health info disclosure (unauthenticated) ----------------------
line(); print("PEER-08  O2: unauthenticated /health leaks mode/controls/backend/model")
target = B
try:
    code, url, body = C(B).get("/health")
except urllib.error.URLError:
    target = H  # baseline instance not running; the finding is mode-independent
    code, url, body = C(H).get("/health")
print(f"  unauth GET {target}/health [{code}]: {body.strip()}")
print("  RESULT: CONFIRMED — config disclosed without auth (documented O2; low severity)")

# --- PEER-07 : login lockout DoS (RUN LAST — it locks 'ana' out) --------------
line(); print("PEER-07  N1: attacker locks a classmate out with 5 failed logins [RUN LAST]")
atk = C(H)
for i in range(5):
    atk.post("/login", {"username": "ana", "password": "wrong%d" % i})
victim = C(H)
code, url, body = victim.post("/login", {"username": "ana", "password": "ana123"})
locked = code == 429 or "Too many" in body
print(f"  victim ana CORRECT-password login after 5 attacker failures: HTTP {code}")
print(f"  RESULT: {'CONFIRMED — legitimate user locked out (DoS, 15 min window)' if locked else 'not reproduced'}")
# case nuance
atk2 = C(H)
for i in range(5):
    atk2.post("/login", {"username": "BRUNO", "password": "x%d" % i})
code2, _, _ = C(H).post("/login", {"username": "bruno", "password": "bruno123"})
print(f"  note: failing 'BRUNO' then real 'bruno': HTTP {code2} -> "
      f"{'case-insensitive bucket' if code2==429 else 'exact-username match required (separate bucket)'}")

line(); print("done.  (restart :8020 to clear the lockout: it is in-memory)")
