"""
Keycloak setup for the risk-based login (integration part).

Run once, while Keycloak is running:
    python keycloak_setup.py                  (keeps the existing realm)
    python keycloak_setup.py --import-lydia   (replaces the realm with Lydia's ISS-University-realm.json)

It is safe to run again: anything that already exists is kept.

What it configures in the realm (through Keycloak's admin REST API):
  1. Realm "ISS-University" (only created if it does not exist yet)
  2. User attribute "risk_level" - only admins can see or change it
  3. Roles student / instructor / admin and test users (only if missing)
  4. Authentication flow "risk based direct grant":
         username -> password -> [OTP]   where OTP runs only when risk_level is NOT "LOW"
     A missing risk_level also means OTP is required (fail-closed).
  5. The flow becomes the realm default for direct logins (so no client can skip it)
     and is used by client "risk-gateway" (gateway.py):
         - may log users in with username + password (+ OTP)
         - uses the flow above
         - has a service account that can only manage users (to set risk_level)
  6. Saves the client secret to data/keycloak_config.json for gateway.py
"""
import json
import os
import sys

import requests

KC_URL = os.environ.get("KC_URL", "http://localhost:8080")
ADMIN_USER = os.environ.get("KC_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("KC_ADMIN_PASS", "admin")
REALM = os.environ.get("KC_REALM", "ISS-University")
CLIENT_ID = "risk-gateway"
FLOW_NAME = "risk based direct grant"
CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "keycloak_config.json")

# Test accounts (created only if they do not exist; change passwords as you like)
TEST_USERS = [
    {"username": "student1", "password": "Student#2026", "role": "student", "department": "Computer Science"},
    {"username": "instructor1", "password": "Instructor#2026", "role": "instructor", "department": "Computer Science"},
    {"username": "admin1", "password": "Admin#2026", "role": "admin", "department": "IT Services"},
]

# Robot accounts for security_tests.py. They get a KNOWN authenticator secret so the tests can
# type real OTP codes without a phone. Test-only: never do this for real users.
TEST_BOTS = [
    {"username": "bot_student", "role": "student", "department": "Computer Science"},
    {"username": "bot_instructor", "role": "instructor", "department": "Computer Science"},
    {"username": "bot_instructor_math", "role": "instructor", "department": "Mathematics"},
    {"username": "bot_admin", "role": "admin", "department": "IT Services"},
    {"username": "bot_admin_risky", "role": "admin", "department": "IT Services"},
    {"username": "bot_recover", "role": "student", "department": "Computer Science"},
]
BOT_PASSWORD = "Bot#Tests2026"
BOTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "test_bots.json")


class KC:
    def __init__(self):
        r = requests.post(f"{KC_URL}/realms/master/protocol/openid-connect/token",
                          data={"grant_type": "password", "client_id": "admin-cli",
                                "username": ADMIN_USER, "password": ADMIN_PASS}, timeout=10)
        if r.status_code != 200:
            sys.exit(f"Could not log in to Keycloak as '{ADMIN_USER}' ({r.status_code}). "
                     "Is Keycloak running on port 8080 and is the admin password right?")
        self.h = {"Authorization": f"Bearer {r.json()['access_token']}"}
        self.base = f"{KC_URL}/admin/realms/{REALM}"

    def get(self, path, **kw):
        return requests.get(self.base + path, headers=self.h, timeout=10, **kw)

    def post(self, path, body=None, **kw):
        return requests.post(self.base + path, headers=self.h, json=body, timeout=10, **kw)

    def put(self, path, body):
        return requests.put(self.base + path, headers=self.h, json=body, timeout=10)

    def delete(self, path):
        return requests.delete(self.base + path, headers=self.h, timeout=10)


def ok(msg):
    print("  [OK]", msg)


def setup():
    print(f"Keycloak: {KC_URL}   realm: {REALM}")
    kc = KC()

    # 1. Realm - use Lydia's realm file if it is in this folder
    realm_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ISS-University-realm.json")
    exists = requests.get(kc.base, headers=kc.h, timeout=10).status_code != 404
    if "--import-lydia" in sys.argv:
        if not os.path.exists(realm_file):
            sys.exit("ISS-University-realm.json (Lydia's realm) is not in this folder.")
        if exists:
            requests.delete(kc.base, headers=kc.h, timeout=30).raise_for_status()
            ok("old realm deleted")
        exists = False
    if not exists and os.path.exists(realm_file):
        with open(realm_file, encoding="utf-8") as f:
            requests.post(f"{KC_URL}/admin/realms", headers=kc.h, json=json.load(f), timeout=60).raise_for_status()
        ok("Lydia's realm imported from ISS-University-realm.json")
    elif requests.get(kc.base, headers=kc.h, timeout=10).status_code == 404:
        r = requests.post(f"{KC_URL}/admin/realms", headers=kc.h, timeout=10,
                          json={"realm": REALM, "enabled": True})
        r.raise_for_status()
        ok("realm created")
    else:
        ok("realm already exists (kept)")

    # 2. risk_level attribute in the user profile, admin-only
    prof = kc.get("/users/profile").json()
    if not any(a["name"] == "risk_level" for a in prof.get("attributes", [])):
        prof["attributes"].append({
            "name": "risk_level", "displayName": "Risk level (set by risk engine)",
            "permissions": {"view": ["admin"], "edit": ["admin"]}, "multivalued": False,
        })
        kc.put("/users/profile", prof).raise_for_status()
        ok("risk_level attribute added (only admins can view/edit it)")
    else:
        ok("risk_level attribute already exists")

    # 2b. department attribute (used by access control / ABAC). Keycloak 26 drops undeclared attributes,
    #     so it must be declared in the user profile. Users can see it, only admins can change it.
    prof = kc.get("/users/profile").json()
    if not any(a["name"] == "department" for a in prof.get("attributes", [])):
        prof["attributes"].append({
            "name": "department", "displayName": "Department",
            "permissions": {"view": ["admin", "user"], "edit": ["admin"]}, "multivalued": False,
        })
        kc.put("/users/profile", prof).raise_for_status()
        ok("department attribute declared in the user profile (users can view, only admins edit)")
    else:
        ok("department attribute already declared")

    # 3. Roles and test users
    for role in ["student", "instructor", "admin"]:
        if kc.get(f"/roles/{role}").status_code == 404:
            kc.post("/roles", {"name": role}).raise_for_status()
    ok("roles student / instructor / admin ready")

    for u in TEST_USERS:
        found = kc.get("/users", params={"username": u["username"], "exact": "true"}).json()
        if found:
            ok(f"user {u['username']} already exists (kept)")
            rep = kc.get(f"/users/{found[0]['id']}").json()
            if not (rep.get("attributes") or {}).get("department"):
                rep.setdefault("attributes", {})["department"] = [u["department"]]
                kc.put(f"/users/{found[0]['id']}", rep).raise_for_status()
                ok(f"  department of {u['username']} set to {u['department']}")
            continue
        r = kc.post("/users", {
            "username": u["username"], "enabled": True, "emailVerified": True,
            "email": f"{u['username']}@iss-university.test",
            "firstName": u["username"].rstrip("1").capitalize(), "lastName": "Test",
            "credentials": [{"type": "password", "value": u["password"], "temporary": False}],
            "attributes": {"department": [u["department"]]},
        })
        r.raise_for_status()
        uid = kc.get("/users", params={"username": u["username"], "exact": "true"}).json()[0]["id"]
        role = kc.get(f"/roles/{u['role']}").json()
        kc.post(f"/users/{uid}/role-mappings/realm", [role]).raise_for_status()
        ok(f"user {u['username']} created (password {u['password']}, role {u['role']})")

    # 4. Authentication flow
    flows = kc.get("/authentication/flows").json()
    flow = next((f for f in flows if f["alias"] == FLOW_NAME), None)
    if flow is None:
        kc.post("/authentication/flows/direct%20grant/copy", {"newName": FLOW_NAME}).raise_for_status()
        execs = kc.get(f"/authentication/flows/{FLOW_NAME}/executions").json()
        sub = next(e for e in execs if e.get("authenticationFlow") and e["level"] == 0)
        sub_alias = sub["displayName"]
        # remove "Condition - user configured" (it would skip OTP for users without OTP)
        for e in execs:
            if e.get("providerId") == "conditional-user-configured":
                kc.delete(f"/authentication/executions/{e['id']}").raise_for_status()
        # add "Condition - user attribute": risk_level is NOT "LOW"
        kc.post(f"/authentication/flows/{requests.utils.quote(sub_alias)}/executions/execution",
                {"provider": "conditional-user-attribute"}).raise_for_status()
        execs = kc.get(f"/authentication/flows/{FLOW_NAME}/executions").json()
        cond = next(e for e in execs if e.get("providerId") == "conditional-user-attribute")
        kc.put(f"/authentication/flows/{FLOW_NAME}/executions",
               {"id": cond["id"], "requirement": "REQUIRED"}).raise_for_status()
        kc.post(f"/authentication/executions/{cond['id']}/config", {
            "alias": "risk-level-not-low",
            "config": {"attribute_name": "risk_level", "attribute_expected_value": "LOW", "not": "true"},
        }).raise_for_status()
        kc.post(f"/authentication/executions/{cond['id']}/raise-priority")   # condition before OTP
        flows = kc.get("/authentication/flows").json()
        flow = next(f for f in flows if f["alias"] == FLOW_NAME)
        ok(f"flow '{FLOW_NAME}' created: OTP only when risk_level != LOW")
    else:
        ok(f"flow '{FLOW_NAME}' already exists")

    # 5. Client used by the gateway
    clients = kc.get("/clients", params={"clientId": CLIENT_ID}).json()
    body = {
        "clientId": CLIENT_ID, "name": "Risk-based login gateway", "enabled": True,
        "publicClient": False, "directAccessGrantsEnabled": True, "serviceAccountsEnabled": True,
        "standardFlowEnabled": False,
        "authenticationFlowBindingOverrides": {"direct_grant": flow["id"]},
    }
    if not clients:
        kc.post("/clients", body).raise_for_status()
        clients = kc.get("/clients", params={"clientId": CLIENT_ID}).json()
        ok(f"client '{CLIENT_ID}' created")
    else:
        kc.put(f"/clients/{clients[0]['id']}", {**clients[0], **body}).raise_for_status()
        ok(f"client '{CLIENT_ID}' already exists (settings refreshed)")
    cid = clients[0]["id"]

    # make the risk flow the realm default for direct logins, so no other client can skip it
    realm_rep = requests.get(kc.base, headers=kc.h, timeout=10).json()
    if realm_rep.get("directGrantFlow") != FLOW_NAME:
        kc.put("", {**realm_rep, "directGrantFlow": FLOW_NAME}).raise_for_status()
    ok("risk flow is the realm default for direct logins (no bypass through other clients)")

    # service account: only user-management roles
    sa = kc.get(f"/clients/{cid}/service-account-user").json()
    rm = kc.get("/clients", params={"clientId": "realm-management"}).json()[0]
    roles = [kc.get(f"/clients/{rm['id']}/roles/{n}").json() for n in ("manage-users", "view-users", "query-users")]
    kc.post(f"/users/{sa['id']}/role-mappings/clients/{rm['id']}", roles).raise_for_status()
    ok("service account limited to manage-users / view-users / query-users")

    # Keycloak 26.8+: the Admin API only accepts tokens that carry the "kc-admin-api" client scope
    scope = next((c for c in kc.get("/client-scopes").json() if c["name"] == "kc-admin-api"), None)
    if scope:
        kc.put(f"/clients/{cid}/default-client-scopes/{scope['id']}", {}).raise_for_status()
        ok("kc-admin-api scope added (needed by Keycloak 26.8+ for admin API calls)")

    secret = kc.get(f"/clients/{cid}/client-secret").json()["value"]
    os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump({"kc_url": KC_URL, "realm": REALM, "client_id": CLIENT_ID, "client_secret": secret}, f, indent=2)
    ok("client secret saved to data/keycloak_config.json")

    print("\nNext: each test user must set up OTP once (Google Authenticator):")
    print(f"  {KC_URL}/realms/{REALM}/account   -> Signing in -> Set up Authenticator application")


def ensure_test_bots():
    """(Re)create the robot accounts with fresh passwords and authenticators. Used by security_tests.py."""
    import base64
    import secrets as _secrets
    kc = KC()
    bots, users = {}, []
    for b in TEST_BOTS:
        raw = _secrets.token_hex(10)
        bots[b["username"]] = {"password": BOT_PASSWORD, "otp_secret": base64.b32encode(raw.encode()).decode(),
                               "role": b["role"], "department": b["department"]}
        users.append({
            "username": b["username"], "enabled": True, "emailVerified": True,
            "email": f"{b['username']}@iss-university.test", "firstName": "Test", "lastName": "Robot",
            "attributes": {"department": [b["department"]]}, "realmRoles": [b["role"], f"default-roles-{REALM.lower()}"],
            "credentials": [
                {"type": "password", "value": BOT_PASSWORD, "temporary": False},
                {"type": "otp", "userLabel": "test robot", "secretData": json.dumps({"value": raw}),
                 "credentialData": json.dumps({"subType": "totp", "digits": 6, "counter": 0,
                                               "period": 30, "algorithm": "HmacSHA1"})}],
        })
    r = kc.post("/partialImport", {"ifResourceExists": "OVERWRITE", "users": users})
    r.raise_for_status()
    os.makedirs(os.path.dirname(BOTS_FILE), exist_ok=True)
    with open(BOTS_FILE, "w", encoding="utf-8") as f:
        json.dump(bots, f, indent=2)
    return bots


if __name__ == "__main__":
    setup()
