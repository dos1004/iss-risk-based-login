"""
Integration and security tests for the risk-based login.

Needs: Keycloak running, keycloak_setup.py done, and the engine + gateway running
(the gateway in test mode: GATEWAY_TEST_MODE=1). The notebook starts them for you.

    python security_tests.py

Writes:
  results/integration_tests.csv   every test: what was expected, what happened, PASS / FAIL / INFO
  results/nmap_scan.txt           port scan (if Nmap is installed on this computer)
  results/architecture.png        diagram of the integrated system

Test users: the script creates robot accounts ("secbot" and bot_*) so your real users are not touched.
The bots get a known authenticator secret, so the tests can type real OTP codes without a phone.
"""
import csv
import json
import os
import shutil
import subprocess
import time
from datetime import datetime

import numpy as np
import requests

GATEWAY = "http://localhost:5000"
ENGINE = "http://localhost:8000"
DATA, RESULTS = "data", "results"
BOT, BOT_PW = "secbot", "Robot#Pass2026"
# used only for the wrong-OTP test (S8): a user who has set up the authenticator app.
# Set OTP_USER_PASSWORD to the password you chose for student1 (see notebook B6).
OTP_USER = ("student1", os.environ.get("OTP_USER_PASSWORD", "Student#2026"))
HOME_IP, ATTACKER_IP = "10.0.0.5", "185.20.30.40"

rng = np.random.default_rng(7)
N = len(BOT_PW)
OWNER = (rng.uniform(80, 120, N), rng.uniform(150, 260, N))      # secbot's typing rhythm (ms)
OTHER = (rng.uniform(60, 160, N), rng.uniform(90, 400, N))       # someone else's rhythm
LAPTOP = {"user_agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/131", "platform": "Windows",
          "screen": "1920x1080", "timezone": "Asia/Amman", "language": "en-US"}
ATTACKER_PC = {"user_agent": "Mozilla/5.0 (X11; Linux) Firefox/128", "platform": "Linux",
               "screen": "1366x768", "timezone": "Europe/Berlin", "language": "de-DE"}

rows = []


def typing(rhythm, text=BOT_PW):
    hold, gap = rhythm
    events, t = [], 0.0
    for i, ch in enumerate(text):
        h = hold[i % len(hold)] * rng.lognormal(0, 0.08)
        events += [{"key": ch, "type": "down", "t": t}, {"key": ch, "type": "up", "t": t + h}]
        t += gap[i % len(gap)] * rng.lognormal(0, 0.08)
    return events


def record(tid, category, name, expected, actual, passed, evidence=""):
    result = "PASS" if passed is True else "FAIL" if passed is False else passed
    rows.append({"id": tid, "category": category, "test": name, "expected": expected,
                 "actual": actual, "result": result, "evidence": evidence})
    print(f"[{result:7s}] {tid:4s} {name}")


def login(user, pw, rhythm, device, ip, hour, resource="low"):
    body = {"username": user, "password": pw, "keystroke_events": typing(rhythm, pw) if rhythm else None,
            "device": device, "resource": resource, "test": {"ip": ip, "hour": hour}}
    return requests.post(f"{GATEWAY}/api/login", json=body, timeout=15).json()


def otp_enforced(r):
    return r.get("status") in ("otp_required", "otp_not_set_up")


def curl(*args):
    exe = shutil.which("curl")
    if not exe:
        return None, "curl not found"
    cmd = [exe, "-s", "-o", "-", "-w", "\nHTTP_STATUS:%{http_code}", *args]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    body, _, code = out.rpartition("HTTP_STATUS:")
    return int(code or 0), body.strip()


def cmd_text(args):
    return "curl " + " ".join(a if " " not in a else f'"{a}"' for a in args)


# ------------------------------------------------------------------ setup
def setup():
    cfg = json.load(open(os.path.join(DATA, "keycloak_config.json")))
    key = open(os.path.join(DATA, "engine_key.txt")).read().strip()
    kc, realm = cfg["kc_url"], cfg["realm"]
    # create secbot in Keycloak (with the gateway's service account)
    sa = requests.post(f"{kc}/realms/{realm}/protocol/openid-connect/token", data={
        "grant_type": "client_credentials", "client_id": cfg["client_id"], "client_secret": cfg["client_secret"]}).json()
    H = {"Authorization": f"Bearer {sa['access_token']}"}
    r = requests.get(f"{kc}/admin/realms/{realm}/users", headers=H, params={"username": BOT, "exact": "true"})
    if r.status_code == 401:
        raise SystemExit("Keycloak refused the gateway's service account (401). Run keycloak_setup.py again.")
    r.raise_for_status()
    users = r.json()
    if not users:
        requests.post(f"{kc}/admin/realms/{realm}/users", headers=H, json={
            "username": BOT, "enabled": True, "email": "secbot@iss-university.test", "emailVerified": True,
            "firstName": "Security", "lastName": "Bot",
            "credentials": [{"type": "password", "value": BOT_PW, "temporary": False}]}).raise_for_status()
    clear_lockouts(cfg)
    # fresh engine profile: typing, device, usual IP + hours
    E = {"X-API-Key": key}
    requests.delete(f"{ENGINE}/users/{BOT}", headers=E)
    for _ in range(10):
        requests.post(f"{ENGINE}/users/{BOT}/keystroke/enroll", headers=E, json={"events": typing(OWNER)}).raise_for_status()
    requests.post(f"{ENGINE}/users/{BOT}/devices", headers=E, json=LAPTOP).raise_for_status()
    for h in [9, 11, 13, 15, 17, 19]:
        requests.post(f"{ENGINE}/users/{BOT}/login-success", headers=E, json={"ip": HOME_IP, "hour": h})
    return cfg, key


def clear_lockouts(cfg):
    """Keycloak brute-force protection may temporarily lock the test accounts - unlock them."""
    kc, realm = cfg["kc_url"], cfg["realm"]
    sa = requests.post(f"{kc}/realms/{realm}/protocol/openid-connect/token", data={
        "grant_type": "client_credentials", "client_id": cfg["client_id"], "client_secret": cfg["client_secret"]}).json()
    H = {"Authorization": f"Bearer {sa['access_token']}"}
    for name in (BOT, OTP_USER[0], "bot_student", "bot_instructor", "bot_instructor_math", "bot_admin",
                 "bot_admin_risky", "bot_recover"):
        found = requests.get(f"{kc}/admin/realms/{realm}/users", headers=H, params={"username": name, "exact": "true"}).json()
        if found:
            requests.delete(f"{kc}/admin/realms/{realm}/attack-detection/brute-force/users/{found[0]['id']}", headers=H)


# ------------------------------------------------------------------ tests
def scenario_tests(cfg, key):
    print("\n--- Login scenarios (through the gateway) ---")
    r = login(BOT, BOT_PW, OWNER, LAPTOP, HOME_IP, 14)
    record("S1", "Scenario", "Normal login: own typing, known device, home IP, 14:00",
           "LOW, password only", f"{r.get('risk_level')}, status={r.get('status')}, otp_used={r.get('otp_used')}",
           r.get("status") == "success" and r.get("risk_level") == "LOW" and r.get("otp_used") is False)
    low_session = r.get("session")

    r = login(BOT, BOT_PW, OWNER, ATTACKER_PC, HOME_IP, 14)
    record("S2", "Scenario", "Real user on a new device", "MEDIUM, OTP required",
           f"{r.get('risk_level')}, status={r.get('status')}", r.get("risk_level") == "MEDIUM" and otp_enforced(r))

    r = login(BOT, BOT_PW, OTHER, ATTACKER_PC, ATTACKER_IP, 3, "high")
    alert = any(e["event"] == "ALERT_HIGH_RISK" and e["username"] == BOT for e in requests.get(f"{GATEWAY}/api/log?limit=5").json())
    record("S3", "Scenario", "Stolen password: other typing, attacker PC, foreign IP, 03:00",
           "HIGH, OTP required, alert logged", f"{r.get('risk_level')}, status={r.get('status')}, alert={alert}",
           r.get("risk_level") == "HIGH" and otp_enforced(r) and alert)

    r = login(BOT, BOT_PW, OWNER, LAPTOP, HOME_IP, 14)    # to keep the profile in a normal state
    r1 = login(BOT, "WrongPassword1!", None, LAPTOP, HOME_IP, 14)
    r2 = login("no_such_user_xyz", "WrongPassword1!", None, LAPTOP, HOME_IP, 14)
    record("S4", "Scenario", "Wrong password", "login refused", f"status={r1.get('status')}", r1.get("status") == "failed")
    record("S5", "Security", "Unknown username gives the same answer (no user enumeration)",
           "identical message", f"'{r1.get('message')}' vs '{r2.get('message')}'", r1 == r2)

    for _ in range(2):
        login(BOT, "WrongPassword1!", None, LAPTOP, HOME_IP, 14)
    r = login(BOT, BOT_PW, OWNER, LAPTOP, HOME_IP, 14)
    record("S6", "Security", "After 3 failed passwords, even a normal login needs OTP",
           "not LOW, OTP required", f"{r.get('risk_level')}, status={r.get('status')}",
           r.get("risk_level") != "LOW" and otp_enforced(r))
    requests.post(f"{ENGINE}/users/{BOT}/login-success", headers={"X-API-Key": key}, json={"ip": HOME_IP, "hour": 14})

    # enrollment protection
    ev = {"events": typing(OTHER)}
    a = requests.post(f"{GATEWAY}/api/enroll", json=ev).status_code
    b = requests.post(f"{GATEWAY}/api/enroll", json=ev, headers={"X-Session": low_session or ""}).status_code
    record("S7", "Security", "Attacker cannot register their own typing pattern",
           "401 without login, 403 without OTP", f"{a} without login, {b} after password-only login", a == 401 and b == 403)

    # wrong OTP (needs a user with an authenticator app)
    u, pw = OTP_USER
    r = login(u, pw, OTHER, ATTACKER_PC, ATTACKER_IP, 3)
    if r.get("status") == "otp_required":
        lid, res = r["login_id"], None
        for _ in range(3):
            res = requests.post(f"{GATEWAY}/api/otp", json={"login_id": lid, "otp": "000000"}).json()
        again = requests.post(f"{GATEWAY}/api/otp", json={"login_id": lid, "otp": "000000"}).json()
        record("S8", "Security", f"Wrong OTP 3 times ({u}) blocks that login attempt",
               "refused, login cancelled", f"{res.get('message')} / then: {again.get('message')}",
               res.get("status") == "failed" and "expired" in again.get("message", ""))
    else:
        record("S8", "Security", f"Wrong OTP 3 times ({u})", "refused", f"skipped: {r.get('status')} "
               "(set up the authenticator app for this user first)", "SKIP")

    # fail-closed when the engine is down (tested inside the gateway code)
    import gateway
    old = gateway.ENGINE_URL
    gateway.ENGINE_URL = "http://localhost:9"
    risk = gateway.assess_risk(BOT, None, LAPTOP, {"ip": HOME_IP, "hour": 14, "resource": "low"})
    gateway.ENGINE_URL = old
    record("S9", "Security", "Risk engine down -> login treated as HIGH (fail-closed)",
           "HIGH", risk["risk_level"], risk["risk_level"] == "HIGH")

    # risk_level attribute is admin-only
    sa = requests.post(f"{cfg['kc_url']}/realms/{cfg['realm']}/protocol/openid-connect/token", data={
        "grant_type": "client_credentials", "client_id": cfg["client_id"], "client_secret": cfg["client_secret"]}).json()
    prof = requests.get(f"{cfg['kc_url']}/admin/realms/{cfg['realm']}/users/profile",
                        headers={"Authorization": f"Bearer {sa['access_token']}"}).json()
    perm = next((a["permissions"] for a in prof["attributes"] if a["name"] == "risk_level"), {})
    record("S10", "Security", "Users cannot see or edit their own risk_level in Keycloak",
           "view/edit = admin only", json.dumps(perm), perm.get("edit") == ["admin"] and perm.get("view") == ["admin"])


def curl_tests(cfg, key):
    print("\n--- cURL security tests ---")
    kc, realm = cfg["kc_url"], cfg["realm"]
    token_url = f"{kc}/realms/{realm}/protocol/openid-connect/token"

    args = ["-X", "POST", f"{ENGINE}/assess", "-H", "Content-Type: application/json", "-d", '{"username":"secbot"}']
    code, _ = curl(*args)
    record("C1", "cURL", "Call the risk engine without the API key", "401 refused", f"HTTP {code}", code == 401, cmd_text(args))

    args = ["-X", "DELETE", f"{ENGINE}/users/secbot"]
    code, _ = curl(*args)
    record("C2", "cURL", "Try to delete a user's risk profile without the key", "401 refused", f"HTTP {code}", code == 401, cmd_text(args))

    args = ["-X", "POST", token_url, "-d", "grant_type=password", "-d", f"client_id={cfg['client_id']}",
            "-d", "client_secret=<secret>", "-d", f"username={BOT}", "-d", "password=<correct password>"]
    real = [a.replace("<secret>", cfg["client_secret"]).replace("<correct password>", BOT_PW) for a in args]
    code, body = curl(*real)
    record("C3", "cURL", "Bypass the gateway: correct password straight to Keycloak", "refused (OTP needed)",
           f"HTTP {code}", code in (400, 401, 500) and "access_token" not in body, cmd_text(args))

    args = ["-X", "POST", token_url, "-d", "grant_type=password", "-d", "client_id=admin-cli",
            "-d", f"username={BOT}", "-d", "password=<correct password>"]
    real = [a.replace("<correct password>", BOT_PW) for a in args]
    code, body = curl(*real)
    record("C4", "cURL", "Bypass with another client (admin-cli) in the realm", "refused",
           f"HTTP {code}", "access_token" not in body, cmd_text(args))

    args = ["-X", "POST", f"{GATEWAY}/api/login", "-H", "Content-Type: application/json",
            "-d", '{"username":"\' OR 1=1 --","password":"x"}']
    code, body = curl(*args)
    record("C5", "cURL", "SQL-injection style username", "normal refusal, no error",
           f"HTTP {code}, {body[:60]}", code == 200 and '"failed"' in body, cmd_text(args))

    args = ["-s", "-D", "-", "-o", os.devnull, f"{GATEWAY}/"]
    exe = shutil.which("curl")
    headers = subprocess.run([exe, *args], capture_output=True, text=True).stdout.lower() if exe else ""
    need = ["x-frame-options", "x-content-type-options", "content-security-policy", "referrer-policy"]
    missing = [h for h in need if h not in headers]
    record("C6", "cURL", "Gateway sends security headers", "all present",
           "missing: " + ", ".join(missing) if missing else "all present", not missing, "curl -I " + f"{GATEWAY}/")

    args = [f"{kc}/realms/{realm}/.well-known/openid-configuration"]
    code, _ = curl(*args)
    record("C7", "cURL", "Keycloak OpenID configuration is public", "public by design", f"HTTP {code}", "INFO", cmd_text(args))

    args = [f"{kc}/admin/master/console/"]
    code, _ = curl(*args)
    record("C8", "cURL", "Keycloak admin console reachable on the same port", "should be restricted in production",
           f"HTTP {code}", "FINDING" if code == 200 else True, cmd_text(args))

    record("C9", "Config", "Keycloak runs on plain HTTP (dev mode)", "HTTPS in production",
           kc.split(":")[0].upper(), "FINDING" if kc.startswith("http://") else True)


def nmap_scan():
    print("\n--- Nmap ---")
    exe = shutil.which("nmap")
    if not exe:
        record("N1", "Nmap", "Port scan of the system", "only 5000 / 8000 / 8080 open",
               "Nmap not installed on Windows - run the scan from Kali (see notebook)", "SKIP",
               "nmap -sV -p 5000,8000,8080 localhost")
        return
    out = subprocess.run([exe, "-sV", "-p", "1-10000", "127.0.0.1"], capture_output=True, text=True, timeout=600).stdout
    with open(os.path.join(RESULTS, "nmap_scan.txt"), "w", encoding="utf-8") as f:
        f.write(out)
    ports = [line.split()[0] for line in out.splitlines() if "/tcp" in line and " open " in line]
    record("N1", "Nmap", "Open ports on this computer (1-10000)", "5000, 8000, 8080",
           ", ".join(ports), "INFO", "nmap -sV -p 1-10000 127.0.0.1")


# ------------------------------------------------------------------ Tasneem's part: access control + recovery
def otp_now(secret, used):
    """Current OTP code; waits for the next 30-second window if this code was already used (replay protection)."""
    import pyotp
    code = pyotp.TOTP(secret).now()
    while code in used:
        time.sleep(31 - time.time() % 30)
        code = pyotp.TOTP(secret).now()
    used.add(code)
    return code


def bot_login(name, bots, used, rhythm=None, device=LAPTOP, ip=HOME_IP, hour=14, resource="low"):
    """Sign a robot in through the gateway, typing the OTP code if asked. Returns the gateway answer."""
    b = bots[name]
    r = login(name, b["password"], rhythm, device, ip, hour, resource)
    if r.get("status") == "otp_required":
        r2 = requests.post(f"{GATEWAY}/api/otp", json={"login_id": r["login_id"], "otp": otp_now(b["otp_secret"], used)}).json()
        r2["first_risk_level"] = r.get("risk_level")
        return r2
    return r


def res(session, rid, hour=10):
    h = {"X-Session": session or "", "X-Test-Hour": str(hour)}
    r = requests.get(f"{GATEWAY}/api/resource/{rid}", headers=h)
    return r.json() if r.ok else {"decision": f"HTTP {r.status_code}", "reasons": [r.text[:80]]}


def access_tests(cfg, key, bots, used):
    print("\n--- Access control: RBAC + ABAC (Tasneem) ---")
    E = {"X-API-Key": key}
    # known typing / device / IP for bots that should be able to log in at LOW (password only)
    for name in ("bot_student", "bot_instructor"):
        requests.delete(f"{ENGINE}/users/{name}", headers=E)
        for _ in range(10):
            requests.post(f"{ENGINE}/users/{name}/keystroke/enroll", headers=E,
                          json={"events": typing(OWNER, bots[name]["password"])}).raise_for_status()
        requests.post(f"{ENGINE}/users/{name}/devices", headers=E, json=LAPTOP).raise_for_status()
        for h in [9, 11, 13, 15, 17, 19]:
            requests.post(f"{ENGINE}/users/{name}/login-success", headers=E, json={"ip": HOME_IP, "hour": h})
    for name in ("bot_instructor_math", "bot_admin", "bot_admin_risky", "bot_recover"):
        requests.delete(f"{ENGINE}/users/{name}", headers=E)

    st = bot_login("bot_student", bots, used, OWNER)
    sess_st = st.get("session")
    record("A1", "RBAC", "Student signs in (normal conditions, password only)", "success, LOW",
           f"{st.get('status')}, {st.get('risk_level')}, roles={st.get('roles')}", st.get("status") == "success")
    for tid, rid, exp in [("A2", "courses", "ALLOW"), ("A3", "my_grades", "ALLOW"),
                          ("A4", "grade_book", "DENY"), ("A5", "admin_users", "DENY")]:
        d = res(sess_st, rid)
        record(tid, "RBAC", f"Student opens '{rid}'", exp, f"{d['decision']} ({'; '.join(d['reasons']) or 'all checks passed'})",
               d["decision"] == exp)
    code = requests.get(f"{GATEWAY}/api/resource/courses").status_code
    record("A6", "RBAC", "Open a resource without signing in", "401", f"HTTP {code}", code == 401)
    code = requests.post(f"{GATEWAY}/api/admin/reset-otp", json={"username": "bot_recover"},
                         headers={"X-Session": sess_st, "X-Test-Hour": "10"}).status_code
    record("A7", "RBAC", "Student calls an admin action (reset someone's authenticator)", "403", f"HTTP {code}", code == 403)

    ins = bot_login("bot_instructor", bots, used, OWNER)
    sess_in = ins.get("session")
    d = res(sess_in, "my_grades")
    record("A8", "RBAC", "Instructor opens the student-only 'my_grades'", "DENY", d["decision"], d["decision"] == "DENY")
    d = res(sess_in, "grade_book", 10)
    record("B1", "ABAC", "Instructor, password-only session, opens grade book", "STEP_UP (OTP needed)",
           f"{d['decision']} ({'; '.join(d['reasons'])})", d["decision"] == "STEP_UP")
    r = requests.post(f"{GATEWAY}/api/stepup", headers={"X-Session": sess_in},
                      json={"password": bots["bot_instructor"]["password"], "otp": "000000"}).json()
    record("B2", "ABAC", "Step-up with a wrong OTP code", "refused", r.get("status"), r.get("status") == "failed")
    r = requests.post(f"{GATEWAY}/api/stepup", headers={"X-Session": sess_in},
                      json={"password": bots["bot_instructor"]["password"],
                            "otp": otp_now(bots["bot_instructor"]["otp_secret"], used)}).json()
    d = res(sess_in, "grade_book", 10)
    record("B3", "ABAC", "Step-up with the right OTP, then grade book at 10:00", "ALLOW",
           f"step-up {r.get('status')}, {d['decision']}", r.get("status") == "success" and d["decision"] == "ALLOW")
    d = res(sess_in, "grade_book", 22)
    record("B4", "ABAC", "Same instructor opens grade book at 22:00", "DENY (working hours)",
           f"{d['decision']} ({'; '.join(d['reasons'])})", d["decision"] == "DENY")

    m = bot_login("bot_instructor_math", bots, used)
    d = res(m.get("session"), "grade_book", 10)
    record("B5", "ABAC", "Mathematics instructor (OTP) opens the Computer Science grade book", "DENY (department)",
           f"{d['decision']} ({'; '.join(d['reasons'])})", d["decision"] == "DENY")

    ad = bot_login("bot_admin", bots, used)
    sess_ad = ad.get("session")
    d = res(sess_ad, "admin_users", 10)
    names = [u["username"] for u in (d.get("content") or [])]
    record("B6", "ABAC", "Admin (OTP, trusted device) opens the admin panel", "ALLOW, user list shown",
           f"{d['decision']}, {len(names)} users", d["decision"] == "ALLOW" and "student1" in names)

    rk = bot_login("bot_admin_risky", bots, used, OTHER, ATTACKER_PC, ATTACKER_IP, 3, "high")
    d = res(rk.get("session"), "admin_users", 10)
    record("B7", "ABAC", "Admin whose login was HIGH risk (passed OTP) opens the admin panel", "DENY (high-risk session)",
           f"login {rk.get('first_risk_level')}, {d['decision']} ({'; '.join(d['reasons'])})",
           rk.get("first_risk_level") == "HIGH" and d["decision"] == "DENY")

    # pure policy checks (no network)
    import access_control as ac
    base = {"roles": ["admin"], "department": "IT Services", "otp_used": True, "risk_level": "MEDIUM", "trusted_device": True}
    cases = [
        ("U1", "OTP session on an untrusted device -> admin panel", {**base, "trusted_device": False}, "admin_users", 10, "DENY"),
        ("U2", "Password-only session on a new device -> admin panel", {**base, "otp_used": False, "trusted_device": False}, "admin_users", 10, "STEP_UP"),
        ("U3", "User with no role -> courses", {**base, "roles": []}, "courses", 10, "DENY"),
        ("U4", "Unknown resource", base, "salary_db", 10, "DENY"),
        ("U5", "Instructor at 19:00 vs 20:00 (boundary)", {**base, "roles": ["instructor"], "department": "Computer Science"}, "grade_book", 19, "ALLOW"),
        ("U6", "Instructor at 20:00 (boundary)", {**base, "roles": ["instructor"], "department": "Computer Science"}, "grade_book", 20, "DENY"),
    ]
    for tid, name, sess, rid, hour, exp in cases:
        got = ac.decide(rid, sess, hour)["decision"]
        record(tid, "Policy", name, exp, got, got == exp)
    return sess_st, sess_ad


def recovery_tests(cfg, bots, used, sess_st, sess_ad):
    print("\n--- Account recovery (Tasneem) ---")
    kc, realm = cfg["kc_url"], cfg["realm"]
    sa = requests.post(f"{kc}/realms/{realm}/protocol/openid-connect/token", data={
        "grant_type": "client_credentials", "client_id": cfg["client_id"], "client_secret": cfg["client_secret"]}).json()
    H = {"Authorization": f"Bearer {sa['access_token']}"}

    def kc_user(name):
        u = requests.get(f"{kc}/admin/realms/{realm}/users", headers=H, params={"username": name, "exact": "true"}).json()[0]
        creds = requests.get(f"{kc}/admin/realms/{realm}/users/{u['id']}/credentials", headers=H).json()
        rep = requests.get(f"{kc}/admin/realms/{realm}/users/{u['id']}", headers=H).json()
        return any(c["type"] == "otp" for c in creds), rep.get("requiredActions", [])

    code = requests.post(f"{GATEWAY}/api/recovery/codes", headers={"X-Session": sess_st}).status_code
    record("R1", "Recovery", "Create recovery codes in a password-only session", "403", f"HTTP {code}", code == 403)

    rv = bot_login("bot_recover", bots, used)
    sess_rv = rv.get("session")
    codes = requests.post(f"{GATEWAY}/api/recovery/codes", headers={"X-Session": sess_rv}).json().get("codes", [])
    stored = json.load(open(os.path.join(DATA, "recovery_codes.json"))).get("bot_recover", {})
    plain_stored = any(c.replace("-", "") in json.dumps(stored) for c in codes)
    record("R2", "Recovery", "Create recovery codes after an OTP login", "10 codes, stored only as hashes",
           f"{len(codes)} codes, plain text stored: {plain_stored}", len(codes) == 10 and not plain_stored)

    pw = bots["bot_recover"]["password"]
    use = lambda c, p: requests.post(f"{GATEWAY}/api/recovery/use", json={"username": "bot_recover", "password": p, "code": c}).json()
    r = use("AAAA-BBBB", pw)
    record("R3", "Recovery", "Recovery with an invalid code", "refused", r.get("status"), r.get("status") == "failed")
    r = use(codes[0], "Wrong#Pass2026")
    record("R4", "Recovery", "Valid code but wrong password", "refused", r.get("status"), r.get("status") == "failed")
    time.sleep(1.2)
    r = use(codes[0], pw)
    has_otp, actions = kc_user("bot_recover")
    devices = requests.get(f"{ENGINE}/users/bot_recover", headers={"X-API-Key": open(os.path.join(DATA, "engine_key.txt")).read().strip()}).json()["devices"]
    old_session = requests.get(f"{GATEWAY}/api/session", headers={"X-Session": sess_rv}).status_code
    alert = any(e["event"] == "ALERT_RECOVERY_USED" for e in requests.get(f"{GATEWAY}/api/log?limit=5").json())
    record("R5", "Recovery", "Valid code + right password removes the lost authenticator",
           "not signed in, OTP removed, re-setup required, devices untrusted, sessions ended, alert",
           f"signed_in={r.get('signed_in')}, otp={has_otp}, actions={actions}, devices={len(devices)}, old session HTTP {old_session}, alert={alert}",
           r.get("status") == "recovered" and r.get("signed_in") is False and not has_otp
           and "CONFIGURE_TOTP" in actions and not devices and old_session == 401 and alert)
    r = use(codes[0], pw)
    r2 = use(codes[1], pw)
    record("R6", "Recovery", "Reuse the same code / use another old code", "both refused",
           f"{r.get('status')} / {r2.get('status')}", r.get("status") == "failed" and r2.get("status") == "failed")
    g = login("bot_recover", pw, None, LAPTOP, HOME_IP, 14)
    args = ["-X", "POST", f"{kc}/realms/{realm}/protocol/openid-connect/token", "-d", "grant_type=password",
            "-d", f"client_id={cfg['client_id']}", "-d", f"client_secret={cfg['client_secret']}",
            "-d", "username=bot_recover", "-d", f"password={pw}"]
    status, body = curl(*args)
    record("R7", "Recovery", "After recovery: sign in with only the password (gateway and direct)", "no access without a new authenticator",
           f"gateway {g.get('status')}, Keycloak direct HTTP {status}",
           g.get("status") != "success" and "access_token" not in body)
    results = [requests.post(f"{GATEWAY}/api/recovery/use", json={"username": "bot_student", "password": "x", "code": f"ZZZZ-{i:04d}"}).json()["status"]
               for i in range(6)]
    record("R8", "Recovery", "6 wrong recovery codes in a row", "locked after 5", " ".join(results), results[-1] == "locked")
    r = requests.post(f"{GATEWAY}/api/admin/reset-otp", json={"username": "bot_instructor_math"},
                      headers={"X-Session": sess_ad, "X-Test-Hour": "10"})
    has_otp, actions = kc_user("bot_instructor_math")
    record("R9", "Recovery", "Admin removes a user's lost authenticator", "OTP removed, user must set up a new one",
           f"HTTP {r.status_code}, otp={has_otp}, actions={actions}", r.ok and not has_otp and "CONFIGURE_TOTP" in actions)
    r = requests.post(f"{GATEWAY}/api/admin/unlock", json={"username": "bot_student"}, headers={"X-Session": sess_ad, "X-Test-Hour": "10"})
    record("R10", "Recovery", "Admin unlocks a locked account", "done", f"HTTP {r.status_code}", r.ok)


# ------------------------------------------------------------------ diagram
def architecture_diagram():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyBboxPatch

    fig, ax = plt.subplots(figsize=(12, 6.2), facecolor="#fcfcfb")
    ax.set_xlim(0, 12); ax.set_ylim(0, 6.2); ax.axis("off")
    INK, MUTED = "#0b0b0b", "#52514e"

    def box(x, y, w, h, title, lines, color):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.12",
                                    fc="white", ec=color, lw=2))
        ax.text(x + w / 2, y + h - 0.28, title, ha="center", va="top", fontsize=11.5, weight="bold", color=INK)
        for i, t in enumerate(lines):
            ax.text(x + w / 2, y + h - 0.72 - i * 0.3, t, ha="center", va="top", fontsize=9, color=MUTED)

    def arrow(p1, p2, label, at, ha="center"):
        ax.annotate("", xy=p2, xytext=p1, arrowprops=dict(arrowstyle="-|>", color=MUTED, lw=1.4))
        ax.text(*at, label, ha=ha, va="center", fontsize=8.8, color=INK)

    box(0.3, 2.3, 2.5, 1.8, "User", ["login page in the browser", "records typing rhythm", "+ device info"], "#2a78d6")
    box(0.3, 0.25, 2.5, 1.25, "Phone", ["authenticator app", "(6-digit TOTP code)"], MUTED)
    box(4.4, 2.3, 2.6, 1.8, "Gateway :5000", ["gateway.py + access_control.py", "login · RBAC/ABAC · recovery", "fail-closed · logs events"], "#eb6834")
    box(8.7, 4.0, 3.0, 1.8, "Risk Engine :8000", ["risk_engine.py + api.py", "keystroke · device · context", "-> LOW / MEDIUM / HIGH"], "#1baf7a")
    box(8.7, 0.45, 3.0, 2.3, "Keycloak :8080", ["realm ISS-University", "password, then OTP", "only if risk_level is not LOW", "roles student / instructor / admin"], "#2a78d6")

    arrow((2.8, 3.75), (4.4, 3.75), "1. username, password,\ntyping, device", (3.6, 4.2))
    arrow((4.4, 2.65), (2.8, 2.65), "6. OTP code needed\n(MEDIUM / HIGH)", (3.6, 2.2))
    arrow((7.0, 3.85), (8.7, 4.85), "2. /assess  (API key)", (7.55, 4.65), ha="right")
    arrow((8.7, 4.3), (7.0, 3.5), "3. risk level + reasons", (8.0, 3.62), ha="left")
    arrow((7.0, 2.9), (8.7, 2.3), "4. set risk_level", (7.95, 2.85), ha="left")
    arrow((7.0, 2.5), (8.7, 1.35), "5. password (+ OTP code)", (7.6, 1.55), ha="right")
    arrow((1.55, 1.5), (1.55, 2.3), "user reads the code", (1.7, 1.9), ha="left")

    ax.text(6.0, 0.05, "After every attempt the gateway resets risk_level to HIGH, so logging in to Keycloak directly always needs OTP.",
            ha="center", fontsize=8.8, color=MUTED)
    ax.set_title("Integrated risk-based login architecture", loc="left", fontsize=13.5, color=INK)
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS, "architecture.png"), dpi=200)
    plt.close(fig)


def main():
    os.makedirs(RESULTS, exist_ok=True)
    print(f"Integration & security tests - {datetime.now():%Y-%m-%d %H:%M}")
    try:
        st = requests.get(f"{GATEWAY}/api/status", timeout=5).json()
    except Exception:
        raise SystemExit("Gateway is not running on port 5000 - start it first (notebook part B).")
    if not st.get("test_mode"):
        raise SystemExit("Start the gateway in test mode (GATEWAY_TEST_MODE=1) to run the tests.")
    if not (st.get("engine") and st.get("keycloak")):
        raise SystemExit(f"Not everything is running: {st}")

    cfg, key = setup()
    import keycloak_setup
    bots = keycloak_setup.ensure_test_bots()
    used = set()
    scenario_tests(cfg, key)
    curl_tests(cfg, key)
    sess_st, sess_ad = access_tests(cfg, key, bots, used)
    recovery_tests(cfg, bots, used, sess_st, sess_ad)
    nmap_scan()
    clear_lockouts(cfg)
    architecture_diagram()

    path = os.path.join(RESULTS, "integration_tests.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
    counts = {k: sum(r["result"] == k for r in rows) for k in ("PASS", "FAIL", "FINDING", "INFO", "SKIP")}
    print("\nSummary:", ", ".join(f"{v} {k}" for k, v in counts.items() if v))
    print(f"Saved: {path}, results/architecture.png")


if __name__ == "__main__":
    main()
