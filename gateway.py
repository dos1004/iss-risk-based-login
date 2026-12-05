"""
Integration gateway: connects the login page, the Python Risk Engine and Keycloak.

Run:   uvicorn gateway:app --port 5000        (or the notebook)
Open:  http://localhost:5000

Login flow
  1. The login page sends username, password, typing rhythm, device info and the requested resource.
  2. The gateway asks the Risk Engine (port 8000) for a risk level.
  3. It writes the level into the user's Keycloak attribute "risk_level".
  4. Keycloak checks the password. Its flow asks for OTP whenever risk_level is not LOW.
       LOW          -> password only
       MEDIUM/HIGH  -> password + OTP code from the authenticator app
       HIGH         -> also writes a security alert (user notification is simulated)
  5. After every attempt risk_level is set back to HIGH (fail-closed): anyone calling
     Keycloak directly, without the gateway, always needs OTP.
  6. On success the engine learns the login (IP, hour) and, after OTP, trusts the device.
     On failure the engine counts the failed attempt.
  If the Risk Engine is down, the login is treated as HIGH risk (fail-closed).
  After 3 failed logins in a row, OTP is always required (brute-force defence).

Test mode (environment variable GATEWAY_TEST_MODE=1) lets the page and the security tests
override IP address and login hour, to simulate attackers. Never enable it in production.
"""
import base64
import hashlib
import json
import os
import secrets
import time
from datetime import datetime
from pathlib import Path
from typing import List, Optional

import requests
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

import access_control

HERE = Path(__file__).resolve().parent
DATA = Path("data")
ENGINE_URL = os.environ.get("ENGINE_URL", "http://localhost:8000")
TEST_MODE = os.environ.get("GATEWAY_TEST_MODE") == "1"
LOG_FILE = DATA / "security_log.jsonl"
OTP_TIMEOUT_S = 120        # time allowed to type the OTP code
MAX_OTP_TRIES = 3
SESSION_TTL_S = 15 * 60

app = FastAPI(title="Risk-Based Login Gateway", version="1.0")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",                        # no clickjacking
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",                      # never cache login responses
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                               "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
}


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


def kc_config():
    path = DATA / "keycloak_config.json"
    if not path.exists():
        raise HTTPException(500, "Keycloak is not configured yet: run keycloak_setup.py first")
    return json.loads(path.read_text())


def engine_key():
    return (DATA / "engine_key.txt").read_text().strip()


# ---------------------------------------------------------------- logging (evidence)
def log_event(event, username, **details):
    entry = {"time": datetime.now().isoformat(timespec="seconds"), "event": event, "username": username, **details}
    DATA.mkdir(exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return entry


# ---------------------------------------------------------------- Keycloak helpers
class Keycloak:
    def __init__(self):
        c = kc_config()
        self.url, self.realm = c["kc_url"], c["realm"]
        self.client_id, self.secret = c["client_id"], c["client_secret"]
        self.token_url = f"{self.url}/realms/{self.realm}/protocol/openid-connect/token"
        self.admin = f"{self.url}/admin/realms/{self.realm}"
        self._sa_token, self._sa_exp = None, 0

    def _headers(self):
        """Service-account token (client credentials) - can only manage users."""
        if time.time() > self._sa_exp - 10:
            r = requests.post(self.token_url, timeout=10, data={
                "grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self.secret})
            r.raise_for_status()
            self._sa_token, self._sa_exp = r.json()["access_token"], time.time() + r.json()["expires_in"]
        return {"Authorization": f"Bearer {self._sa_token}"}

    def find_user(self, username):
        r = requests.get(f"{self.admin}/users", headers=self._headers(), timeout=10,
                         params={"username": username, "exact": "true"})
        r.raise_for_status()
        users = r.json()
        return users[0] if users else None

    def has_otp(self, user_id):
        r = requests.get(f"{self.admin}/users/{user_id}/credentials", headers=self._headers(), timeout=10)
        return any(c.get("type") == "otp" for c in r.json())

    def set_risk(self, user_id, level):
        rep = requests.get(f"{self.admin}/users/{user_id}", headers=self._headers(), timeout=10).json()
        rep.setdefault("attributes", {})["risk_level"] = [level]
        requests.put(f"{self.admin}/users/{user_id}", headers=self._headers(), json=rep, timeout=10).raise_for_status()

    def get_user(self, user_id):
        return requests.get(f"{self.admin}/users/{user_id}", headers=self._headers(), timeout=10).json()

    def department(self, user_id):
        return (self.get_user(user_id).get("attributes", {}).get("department") or [None])[0]

    def realm_roles(self, user_id):
        r = requests.get(f"{self.admin}/users/{user_id}/role-mappings/realm", headers=self._headers(), timeout=10)
        return [x["name"] for x in r.json() if x["name"] in ("student", "instructor", "admin")]

    def remove_otp(self, user_id):
        """Delete the user's authenticator and force a new one to be set up at the next Keycloak login."""
        creds = requests.get(f"{self.admin}/users/{user_id}/credentials", headers=self._headers(), timeout=10).json()
        removed = 0
        for c in creds:
            if c.get("type") == "otp":
                requests.delete(f"{self.admin}/users/{user_id}/credentials/{c['id']}",
                                headers=self._headers(), timeout=10).raise_for_status()
                removed += 1
        rep = self.get_user(user_id)
        rep["requiredActions"] = sorted(set(rep.get("requiredActions", []) + ["CONFIGURE_TOTP"]))
        requests.put(f"{self.admin}/users/{user_id}", headers=self._headers(), json=rep, timeout=10).raise_for_status()
        return removed

    def unlock(self, user_id):
        requests.delete(f"{self.admin}/attack-detection/brute-force/users/{user_id}", headers=self._headers(), timeout=10)

    def locked(self, user_id):
        r = requests.get(f"{self.admin}/attack-detection/brute-force/users/{user_id}", headers=self._headers(), timeout=10)
        return bool(r.ok and r.json().get("disabled"))

    def list_users(self):
        r = requests.get(f"{self.admin}/users", headers=self._headers(), timeout=10, params={"max": 100})
        return [u for u in r.json() if not u["username"].startswith("service-account-")]

    def password_login(self, username, password, otp=None):
        data = {"grant_type": "password", "client_id": self.client_id, "client_secret": self.secret,
                "username": username, "password": password, "scope": "openid"}
        if otp:
            data["totp"] = otp
        return requests.post(self.token_url, data=data, timeout=10)


_kc = None


def kc():
    global _kc
    if _kc is None:
        _kc = Keycloak()
    return _kc


def token_claims(token):
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))


# ---------------------------------------------------------------- Risk Engine helpers
def engine(method, path, body=None):
    r = requests.request(method, ENGINE_URL + path, json=body, timeout=5, headers={"X-API-Key": engine_key()})
    r.raise_for_status()
    return r.json()


def assess_risk(username, events, device, ctx):
    try:
        return engine("POST", "/assess", {"username": username, "keystroke_events": events,
                                         "device": device, "context": ctx})
    except Exception:
        # Fail-closed: if the engine cannot answer, treat the login as HIGH risk
        return {"risk_level": "HIGH", "risk_score": 1.0, "signals": {},
                "reasons": ["risk engine unavailable - treated as HIGH (fail-closed)"]}


# ---------------------------------------------------------------- in-memory state
PENDING = {}    # login_id -> waiting for OTP (password kept in memory only, max 2 minutes)
SESSIONS = {}   # session id -> logged-in user


def _cleanup():
    now = time.time()
    for store, key in ((PENDING, "expires"), (SESSIONS, "expires")):
        for k in [k for k, v in store.items() if v[key] < now]:
            store.pop(k, None)


# ---------------------------------------------------------------- request models
class KeyEvent(BaseModel):
    key: str
    type: str
    t: float


class TestOverride(BaseModel):
    ip: Optional[str] = None
    hour: Optional[int] = None


class LoginRequest(BaseModel):
    username: str
    password: str
    keystroke_events: Optional[List[KeyEvent]] = None
    device: Optional[dict] = None
    resource: str = "low"
    test: Optional[TestOverride] = None


class OtpRequest(BaseModel):
    login_id: str
    otp: str


class EnrollRequest(BaseModel):
    events: List[KeyEvent]


GENERIC_FAIL = {"status": "failed", "message": "Invalid username or password"}


def _context(body, request):
    ip = request.client.host if request.client else None
    hour = datetime.now().hour
    if TEST_MODE and body.test:
        ip = body.test.ip or ip
        hour = body.test.hour if body.test.hour is not None else hour
    return {"ip": ip, "hour": hour, "resource": body.resource}


def _success(p, token_json, otp_used):
    username = p["username"]
    try:
        engine("POST", f"/users/{username}/login-success", {"ip": p["ctx"]["ip"], "hour": p["ctx"]["hour"]})
        if otp_used and p["device"]:
            engine("POST", f"/users/{username}/devices", p["device"])   # trust device only after OTP
        profile = engine("GET", f"/users/{username}")
    except Exception:
        profile = {}
    claims = token_claims(token_json["access_token"])
    roles = [r for r in claims.get("realm_access", {}).get("roles", []) if r in ("student", "instructor", "admin")]
    try:
        department = kc().department(p["user_id"])
    except Exception:
        department = None
    device_score = p["risk"].get("signals", {}).get("device", {}).get("score", 1)
    sid = secrets.token_urlsafe(24)
    SESSIONS[sid] = {"username": username, "user_id": p["user_id"], "otp_verified": otp_used,
                     "expires": time.time() + SESSION_TTL_S, "roles": roles, "department": department,
                     "risk_level": p["risk"]["risk_level"],
                     "trusted_device": otp_used or device_score == 0,     # registered now, or already known
                     "device": p["device"], "ip": p["ctx"]["ip"],
                     "pw_hash": hashlib.sha256(p["password"].encode()).hexdigest()}
    log_event("LOGIN_SUCCESS", username, ip=p["ctx"]["ip"], risk_level=p["risk"]["risk_level"],
              risk_score=p["risk"]["risk_score"], otp_used=otp_used, roles=roles)
    out = {"status": "success", "username": username, "roles": roles, "otp_used": otp_used, "department": department,
           "risk_level": p["risk"]["risk_level"], "risk_score": p["risk"]["risk_score"],
           "reasons": p["risk"]["reasons"], "signals": p["risk"].get("signals", {}),
           "session": sid, "keystroke_profile_ready": profile.get("keystroke_profile_ready", False),
           "keystroke_samples": profile.get("keystroke_samples", 0)}
    if TEST_MODE:
        out["access_token"] = token_json["access_token"]
    return out


def _failure(username, ctx, risk, why):
    try:
        engine("POST", f"/users/{username}/login-failed")
    except Exception:
        pass
    log_event("LOGIN_FAILED", username, ip=ctx["ip"], risk_level=risk["risk_level"], reason=why)
    return GENERIC_FAIL


def _setup_needed(r):
    """Keycloak says the password is right but the account still has a required step (e.g. new password)."""
    try:
        return r.status_code == 400 and "not fully set up" in r.json().get("error_description", "")
    except ValueError:
        return False


def _setup_answer(username, ctx, risk):
    c = kc_config()
    log_event("ACCOUNT_SETUP_NEEDED", username, ip=ctx["ip"], risk_level=risk["risk_level"])
    return {"status": "account_setup_needed", "risk_level": risk["risk_level"], "risk_score": risk["risk_score"],
            "reasons": risk["reasons"], "signals": risk.get("signals", {}),
            "message": "Your account still needs a first-time step (for example choosing a new password).",
            "setup_url": f"{c['kc_url']}/realms/{c['realm']}/account"}


# ---------------------------------------------------------------- endpoints
@app.get("/")
def page():
    return FileResponse(HERE / "login.html")


@app.get("/api/status")
def status():
    out = {"test_mode": TEST_MODE}
    try:
        out["engine"] = requests.get(ENGINE_URL + "/health", timeout=3).ok
    except Exception:
        out["engine"] = False
    try:
        c = kc_config()
        out["keycloak"] = requests.get(f"{c['kc_url']}/realms/{c['realm']}", timeout=3).ok
    except Exception:
        out["keycloak"] = False
    return out


@app.post("/api/login")
def login(body: LoginRequest, request: Request):
    _cleanup()
    ctx = _context(body, request)
    user = kc().find_user(body.username)
    if user is None:
        log_event("LOGIN_FAILED", body.username, ip=ctx["ip"], reason="unknown user")
        return GENERIC_FAIL                      # same answer as a wrong password (no user enumeration)

    events = [e.model_dump() for e in body.keystroke_events] if body.keystroke_events else None
    risk = assess_risk(body.username, events, body.device, ctx)
    # Integration policy: after repeated failed logins, never allow password-only (brute-force defence)
    failed = risk.get("signals", {}).get("context", {}).get("failed_attempts")
    if failed and risk["risk_level"] == "LOW":
        risk["risk_level"] = "MEDIUM"
        risk["reasons"] = risk["reasons"] + [f"{failed} recent failed logins - OTP required"]
    level = risk["risk_level"]
    p = {"username": body.username, "password": body.password, "user_id": user["id"], "risk": risk,
         "ctx": ctx, "device": body.device, "tries": 0, "expires": time.time() + OTP_TIMEOUT_S}

    if level == "LOW":
        try:
            kc().set_risk(user["id"], "LOW")
            r = kc().password_login(body.username, body.password)
        finally:
            kc().set_risk(user["id"], "HIGH")    # fail-closed reset
        if r.status_code == 200:
            return _success(p, r.json(), otp_used=False)
        if _setup_needed(r):
            return _setup_answer(body.username, ctx, risk)
        return _failure(body.username, ctx, risk, "wrong password")

    # MEDIUM or HIGH: OTP required
    kc().set_risk(user["id"], level)
    if level == "HIGH":
        log_event("ALERT_HIGH_RISK", body.username, ip=ctx["ip"], risk_score=risk["risk_score"],
                  reasons=risk["reasons"], notification="security alert sent to user (simulated)")
    if not kc().has_otp(user["id"]):
        log_event("OTP_NOT_SET_UP", body.username, ip=ctx["ip"], risk_level=level)
        c = kc_config()
        return {"status": "otp_not_set_up", "risk_level": level, "risk_score": risk["risk_score"],
                "reasons": risk["reasons"],
                "message": "This login needs an OTP code, but no authenticator app is set up for this account.",
                "setup_url": f"{c['kc_url']}/realms/{c['realm']}/account"}
    login_id = secrets.token_urlsafe(16)
    PENDING[login_id] = p
    log_event("OTP_REQUIRED", body.username, ip=ctx["ip"], risk_level=level, risk_score=risk["risk_score"])
    return {"status": "otp_required", "login_id": login_id, "risk_level": level,
            "risk_score": risk["risk_score"], "reasons": risk["reasons"], "signals": risk.get("signals", {})}


@app.post("/api/otp")
def verify_otp(body: OtpRequest):
    _cleanup()
    p = PENDING.get(body.login_id)
    if p is None:
        return {"status": "failed", "message": "Login expired, please sign in again"}
    p["tries"] += 1
    try:
        kc().set_risk(p["user_id"], p["risk"]["risk_level"])
        r = kc().password_login(p["username"], p["password"], otp=body.otp.strip())
    finally:
        kc().set_risk(p["user_id"], "HIGH")
    if r.status_code == 200:
        PENDING.pop(body.login_id, None)
        return _success(p, r.json(), otp_used=True)
    if _setup_needed(r):
        PENDING.pop(body.login_id, None)
        return _setup_answer(p["username"], p["ctx"], p["risk"])
    if p["tries"] >= MAX_OTP_TRIES:
        PENDING.pop(body.login_id, None)
        _failure(p["username"], p["ctx"], p["risk"], "wrong OTP (3 tries)")
        return {"status": "failed", "message": "Too many wrong codes, please sign in again"}
    log_event("OTP_FAILED", p["username"], ip=p["ctx"]["ip"], tries=p["tries"])
    return {"status": "otp_required", "login_id": body.login_id, "risk_level": p["risk"]["risk_level"],
            "message": f"Wrong code or password ({MAX_OTP_TRIES - p['tries']} tries left)"}


@app.post("/api/enroll")
def enroll(body: EnrollRequest, x_session: str = Header(default="")):
    """Save a typing sample. Only allowed in a session where OTP was verified, and only for the real password."""
    _cleanup()
    s = SESSIONS.get(x_session)
    if not s:
        raise HTTPException(401, "Please sign in first")
    if not s["otp_verified"]:
        raise HTTPException(403, "Typing pattern can only be registered after an OTP-verified login")
    typed = "".join(e.key for e in body.events if e.type == "down" and len(e.key) == 1)
    if hashlib.sha256(typed.encode()).hexdigest() != s["pw_hash"]:
        raise HTTPException(400, "That was not your password - please type it again")
    try:
        return engine("POST", f"/users/{s['username']}/keystroke/enroll", {"events": [e.model_dump() for e in body.events]})
    except requests.HTTPError as e:
        raise HTTPException(400, e.response.json().get("detail", "sample rejected"))


@app.get("/api/log")
def security_log(limit: int = 15):
    if not TEST_MODE:
        raise HTTPException(404)
    if not LOG_FILE.exists():
        return []
    return [json.loads(line) for line in LOG_FILE.read_text(encoding="utf-8").splitlines()[-limit:]][::-1]


# ================================================================ Tasneem's part
# Access control (RBAC + ABAC) on portal resources, step-up OTP, admin panel, account recovery
RECOVERY_FILE = DATA / "recovery_codes.json"
RECOVERY_CODES = 10
RECOVERY_MAX_FAILS = 5            # wrong recovery attempts before recovery is locked for this user
RECOVERY_LOCK_S = 15 * 60
RECOVERY_FAILS = {}               # username -> list of failure times

DEMO_CONTENT = {
    "courses": ["ISS 401 Information Systems Security", "AI 312 Machine Learning", "CS 330 Databases"],
    "records": {"student_id": "2023-0417", "program": "AI and Data Science", "status": "active"},
    "my_grades": {"ISS 401": "A-", "AI 312": "B+", "CS 330": "A"},
    "grade_book": [{"student": "student1", "course": "ISS 401", "grade": "A-"},
                   {"student": "student2", "course": "ISS 401", "grade": "B"}],
}


class StepUpRequest(BaseModel):
    password: str
    otp: str


class RecoveryRequest(BaseModel):
    username: str
    password: str
    code: str


class AdminTarget(BaseModel):
    username: str


def get_session(x_session):
    _cleanup()
    s = SESSIONS.get(x_session)
    if not s:
        raise HTTPException(401, "Please sign in first")
    return s


def current_hour(x_test_hour):
    if TEST_MODE and x_test_hour not in (None, ""):
        return int(x_test_hour)
    return datetime.now().hour


def check_access(resource_id, s, hour):
    view = {"roles": s["roles"], "department": s["department"], "otp_used": s["otp_verified"],
            "risk_level": s["risk_level"], "trusted_device": s["trusted_device"]}
    d = access_control.decide(resource_id, view, hour)
    event = {"ALLOW": "ACCESS_GRANTED", "DENY": "ACCESS_DENIED", "STEP_UP": "STEP_UP_REQUIRED"}[d["decision"]]
    log_event(event, s["username"], resource=resource_id, roles=s["roles"], hour=hour,
              reasons=d["reasons"] or ["all checks passed"])
    return d


@app.get("/api/session")
def session_info(x_session: str = Header(default="")):
    s = get_session(x_session)
    return {k: s[k] for k in ("username", "roles", "department", "risk_level", "otp_verified", "trusted_device")} | {
        "resources": {rid: r["label"] for rid, r in access_control.RESOURCES.items()}}


@app.post("/api/logout")
def logout(x_session: str = Header(default="")):
    SESSIONS.pop(x_session, None)
    return {"status": "signed out"}


@app.get("/api/resource/{resource_id}")
def open_resource(resource_id: str, x_session: str = Header(default=""), x_test_hour: Optional[str] = Header(default=None)):
    s = get_session(x_session)
    d = check_access(resource_id, s, current_hour(x_test_hour))
    if d["decision"] == "ALLOW":
        if resource_id == "admin_users":
            d["content"] = admin_user_list()
        else:
            d["content"] = DEMO_CONTENT.get(resource_id)
    return d


@app.post("/api/stepup")
def step_up(body: StepUpRequest, x_session: str = Header(default="")):
    """Verify the OTP inside an existing session (needed for sensitive resources)."""
    s = get_session(x_session)
    if hashlib.sha256(body.password.encode()).hexdigest() != s["pw_hash"]:
        log_event("STEP_UP_FAILED", s["username"], reason="wrong password")
        return {"status": "failed", "message": "Wrong password or code"}
    if not kc().has_otp(s["user_id"]):
        return {"status": "otp_not_set_up", "message": "No authenticator app is set up for this account."}
    try:
        kc().set_risk(s["user_id"], "MEDIUM")            # forces Keycloak to check the OTP
        r = kc().password_login(s["username"], body.password, otp=body.otp.strip())
    finally:
        kc().set_risk(s["user_id"], "HIGH")
    if r.status_code != 200:
        log_event("STEP_UP_FAILED", s["username"], reason="wrong OTP")
        return {"status": "failed", "message": "Wrong password or code"}
    s["otp_verified"] = True
    if s.get("device"):
        try:
            engine("POST", f"/users/{s['username']}/devices", s["device"])
        except Exception:
            pass
    s["trusted_device"] = True
    log_event("STEP_UP_SUCCESS", s["username"])
    return {"status": "success", "otp_verified": True}


# ---------------------------------------------------------------- admin panel
def admin_user_list():
    out = []
    for u in kc().list_users():
        out.append({"username": u["username"], "roles": kc().realm_roles(u["id"]),
                    "department": (u.get("attributes", {}).get("department") or [None])[0],
                    "authenticator": kc().has_otp(u["id"]), "locked": kc().locked(u["id"]),
                    "pending_setup": u.get("requiredActions", [])})
    return out


def require_admin(x_session, x_test_hour):
    s = get_session(x_session)
    d = check_access("admin_users", s, current_hour(x_test_hour))
    if d["decision"] != "ALLOW":
        raise HTTPException(403, "Admin access denied: " + "; ".join(d["reasons"]))
    return s


@app.post("/api/admin/reset-otp")
def admin_reset_otp(body: AdminTarget, x_session: str = Header(default=""), x_test_hour: Optional[str] = Header(default=None)):
    """Admin-assisted recovery: remove a lost authenticator so the user must register a new one."""
    admin = require_admin(x_session, x_test_hour)
    user = kc().find_user(body.username)
    if not user:
        raise HTTPException(404, "No such user")
    removed = kc().remove_otp(user["id"])
    _untrust_devices(body.username)
    _drop_recovery_codes(body.username)
    _end_sessions(body.username)
    log_event("ADMIN_RESET_AUTHENTICATOR", body.username, by=admin["username"], authenticators_removed=removed)
    return {"status": "done", "authenticators_removed": removed,
            "message": f"{body.username} must set up a new authenticator at the next Keycloak login."}


@app.post("/api/admin/unlock")
def admin_unlock(body: AdminTarget, x_session: str = Header(default=""), x_test_hour: Optional[str] = Header(default=None)):
    admin = require_admin(x_session, x_test_hour)
    user = kc().find_user(body.username)
    if not user:
        raise HTTPException(404, "No such user")
    kc().unlock(user["id"])
    log_event("ADMIN_UNLOCK", body.username, by=admin["username"])
    return {"status": "done"}


# ---------------------------------------------------------------- account recovery (lost phone)
def _load_recovery():
    return json.loads(RECOVERY_FILE.read_text()) if RECOVERY_FILE.exists() else {}


def _save_recovery(data):
    DATA.mkdir(exist_ok=True)
    RECOVERY_FILE.write_text(json.dumps(data, indent=2))


def _hash_code(salt, code):
    return hashlib.sha256((salt + code.replace("-", "").upper()).encode()).hexdigest()


def new_recovery_codes(username):
    """Create 10 one-time codes. Only hashes are stored; the codes are shown to the user once."""
    salt = secrets.token_hex(16)
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"            # no 0/O/1/I to avoid typos
    codes = ["".join(secrets.choice(alphabet) for _ in range(4)) + "-" +
             "".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(RECOVERY_CODES)]
    data = _load_recovery()
    data[username] = {"salt": salt, "created": datetime.now().isoformat(timespec="seconds"),
                      "codes": [{"hash": _hash_code(salt, c), "used": False} for c in codes]}
    _save_recovery(data)
    return codes


def _drop_recovery_codes(username):
    data = _load_recovery()
    if data.pop(username, None) is not None:
        _save_recovery(data)


def _untrust_devices(username):
    try:
        engine("DELETE", f"/users/{username}/devices")
    except Exception:
        pass


def _end_sessions(username):
    for k in [k for k, v in SESSIONS.items() if v["username"] == username]:
        SESSIONS.pop(k, None)


@app.post("/api/recovery/codes")
def create_recovery_codes(x_session: str = Header(default="")):
    s = get_session(x_session)
    if not s["otp_verified"]:
        raise HTTPException(403, "Recovery codes can only be created in a session verified with OTP")
    codes = new_recovery_codes(s["username"])
    log_event("RECOVERY_CODES_CREATED", s["username"], count=len(codes))
    return {"codes": codes, "message": "Save these codes somewhere safe. Each works once. They will not be shown again."}


RECOVERY_FAIL = {"status": "failed", "message": "Recovery failed: check your username, password and recovery code"}


@app.post("/api/recovery/use")
def use_recovery_code(body: RecoveryRequest, request: Request):
    """Lost phone: password + one recovery code removes the old authenticator so a new one can be set up.
    It does NOT sign the user in, so it cannot be used to skip MFA."""
    ip = request.client.host if request.client else None
    now = time.time()
    fails = [t for t in RECOVERY_FAILS.get(body.username, []) if now - t < RECOVERY_LOCK_S]
    RECOVERY_FAILS[body.username] = fails
    if len(fails) >= RECOVERY_MAX_FAILS:
        log_event("RECOVERY_LOCKED", body.username, ip=ip)
        return {"status": "locked", "message": "Too many failed recovery attempts. Try again in 15 minutes or contact an admin."}

    def fail(why):
        RECOVERY_FAILS[body.username].append(now)
        log_event("RECOVERY_FAILED", body.username, ip=ip, reason=why)
        return RECOVERY_FAIL

    # 1. recovery code (checked locally first, so a wrong code never reveals whether the password is right)
    entry = _load_recovery().get(body.username)
    match = None
    if entry:
        h = _hash_code(entry["salt"], body.code)
        match = next((i for i, c in enumerate(entry["codes"]) if not c["used"] and secrets.compare_digest(c["hash"], h)), None)
    if match is None:
        return fail("invalid or already used recovery code")

    # 2. password, checked by Keycloak (risk LOW for this single check, then back to HIGH)
    user = kc().find_user(body.username)
    if not user:
        return fail("unknown user")
    try:
        kc().set_risk(user["id"], "LOW")
        r = kc().password_login(body.username, body.password)
    finally:
        kc().set_risk(user["id"], "HIGH")
    if r.status_code != 200 and not _setup_needed(r):
        return fail("wrong password")

    # 3. success: use up the code, remove the lost authenticator, forget trusted devices
    data = _load_recovery()
    data[body.username]["codes"][match]["used"] = True
    _save_recovery(data)
    removed = kc().remove_otp(user["id"])
    _untrust_devices(body.username)
    _drop_recovery_codes(body.username)       # old codes are cancelled; new ones after the new authenticator
    _end_sessions(body.username)
    RECOVERY_FAILS.pop(body.username, None)
    log_event("ALERT_RECOVERY_USED", body.username, ip=ip, authenticators_removed=removed,
              notification="security alert sent to user (simulated)")
    c = kc_config()
    return {"status": "recovered", "signed_in": False,
            "message": "Your old authenticator was removed. Set up a new one, then sign in with password + new code.",
            "setup_url": f"{c['kc_url']}/realms/{c['realm']}/account"}
