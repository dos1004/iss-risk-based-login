"""
Access control (Tasneem's part): RBAC + ABAC.

Every portal resource is checked in two stages:

1. RBAC - role-based access control
   The user's Keycloak role (student / instructor / admin) must have permission for the resource.

2. ABAC - attribute-based access control
   Rules that look at attributes of the USER, the RESOURCE and the ENVIRONMENT:
     user:        department, did they verify with OTP in this session, login risk level
     resource:    sensitivity (low / medium / high), owning department, working-hours-only
     environment: current hour, is the device trusted (registered after an OTP login)

   ABAC-1  high-sensitivity resources need an OTP-verified session          -> else STEP_UP
   ABAC-2  high-sensitivity resources need a trusted device                 -> else DENY
   ABAC-3  a session that started as HIGH risk cannot open high resources   -> DENY
   ABAC-4  department-owned resources: user department must match           -> else DENY
   ABAC-5  working-hours resources: only 08:00-19:59                        -> else DENY

Decision: ALLOW, DENY, or STEP_UP (ask for the OTP code now, then try again).
The function is pure (no network), so it is easy to test and to explain.
"""

WORKING_HOURS = range(8, 20)   # 08:00 - 19:59

# ---------------------------------------------------------------- RBAC: permissions per role
ROLE_PERMISSIONS = {
    "student":    {"courses:view", "grades:view_own", "records:view_own"},
    "instructor": {"courses:view", "grades:edit", "records:view_own"},
    "admin":      {"courses:view", "users:manage", "records:view_own"},
}

# ---------------------------------------------------------------- resources and their attributes
RESOURCES = {
    "courses": {
        "label": "My courses", "permission": "courses:view", "sensitivity": "low",
    },
    "records": {
        "label": "My personal records", "permission": "records:view_own", "sensitivity": "medium",
    },
    "my_grades": {
        "label": "My grades", "permission": "grades:view_own", "sensitivity": "medium",
    },
    "grade_book": {
        "label": "Grade book (edit grades)", "permission": "grades:edit", "sensitivity": "high",
        "department": "Computer Science", "working_hours_only": True,
    },
    "admin_users": {
        "label": "Admin panel: manage users", "permission": "users:manage", "sensitivity": "high",
    },
}


def permissions_for(roles):
    perms = set()
    for r in roles:
        perms |= ROLE_PERMISSIONS.get(r, set())
    return perms


def decide(resource_id, session, hour):
    """
    session: {"roles": [...], "department": str|None, "otp_used": bool,
              "risk_level": "LOW|MEDIUM|HIGH", "trusted_device": bool}
    hour:    current hour (0-23)
    Returns {"decision": ALLOW|DENY|STEP_UP, "resource": ..., "checks": [ {rule, passed, detail} ], "reasons": [...]}
    """
    res = RESOURCES.get(resource_id)
    if res is None:
        return {"decision": "DENY", "resource": resource_id, "checks": [], "reasons": ["unknown resource"]}

    checks = []

    def check(rule, passed, detail):
        checks.append({"rule": rule, "passed": bool(passed), "detail": detail})
        return passed

    # 1. RBAC
    roles = [r for r in session.get("roles", []) if r in ROLE_PERMISSIONS]
    rbac_ok = check("RBAC", res["permission"] in permissions_for(roles),
                    f"role {', '.join(roles) or 'none'} {'has' if res['permission'] in permissions_for(roles) else 'lacks'}"
                    f" permission {res['permission']}")

    # 2. ABAC (evaluated even when RBAC fails, so the report shows every check)
    high = res["sensitivity"] == "high"
    step_up = deny = False
    if high:
        if not check("ABAC-1 OTP for sensitive resources", session.get("otp_used"),
                     "session verified with OTP" if session.get("otp_used") else "session used password only"):
            step_up = True
        if not check("ABAC-2 trusted device", session.get("trusted_device"),
                     "trusted device" if session.get("trusted_device") else "device not trusted"):
            # verifying with OTP makes the device trusted, so ask for OTP; after OTP it must already be trusted
            if session.get("otp_used"):
                deny = True
            else:
                step_up = True
        if not check("ABAC-3 no high-risk sessions", session.get("risk_level") != "HIGH",
                     f"login risk was {session.get('risk_level')}"):
            deny = True
    if res.get("department"):
        if not check("ABAC-4 same department", session.get("department") == res["department"],
                     f"user {session.get('department') or 'no department'} / resource {res['department']}"):
            deny = True
    if res.get("working_hours_only"):
        if not check("ABAC-5 working hours", hour in WORKING_HOURS, f"{hour:02d}:00 (allowed 08:00-19:59)"):
            deny = True

    if not rbac_ok or deny:
        decision = "DENY"
    elif step_up:
        decision = "STEP_UP"
    else:
        decision = "ALLOW"
    reasons = [c["detail"] for c in checks if not c["passed"]]
    return {"decision": decision, "resource": resource_id, "label": res["label"],
            "sensitivity": res["sensitivity"], "checks": checks, "reasons": reasons}
