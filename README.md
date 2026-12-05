# ISS Project – Risk-Based Login

Open **run_project.ipynb** in Jupyter and run the cells in order.
**Part A** = Python Risk Engine (Firdous) · **Part B** = Integration & security testing (Yaser) ·
**Part C** = Access control & account recovery (Tasneem) · Keycloak realm = Lydia

## Files

| File | Part | What it is for |
|---|---|---|
| `run_project.ipynb` | A + B | Runs everything |
| `risk_engine.py` | A | The engine: keystroke, device, context, risk calculator. Weights and thresholds at the top. |
| `api.py` | A | Engine server (port 8000). Needs the API key in `data/engine_key.txt`. |
| `simulation.py` | A | CMU dataset simulation: result tables and charts |
| `gateway.py` | B | Integration server (port 5000): connects login page, engine and Keycloak |
| `login.html` | B, C | Login page + university portal (OTP step, typing registration, access decisions, admin panel, recovery) |
| `access_control.py` | C | RBAC permissions, resources and ABAC rules (`decide()` gives ALLOW / DENY / STEP_UP) |
| `keycloak_setup.py` | B | Adds the gateway's settings to Keycloak (risk flow, client). `--import-lydia` first loads Lydia's realm |
| `ISS-University-realm.json` | Lydia | Lydia's realm (users, roles, password policy, lockout, step-up flow) |
| `security_tests.py` | B, C | Scenario, cURL, Nmap, RBAC, ABAC and recovery tests + architecture diagram |
| `requirements.txt` | | Python packages |
| `data/` | | Dataset, profiles, Keycloak client secret, engine key, security log |
| `results/` | | Charts, tables, `integration_tests.csv`, `architecture.png` |

## Model (Part A)
`R = 0.40·keystroke + 0.35·device + 0.25·context` → LOW < 0.30 ≤ MEDIUM < 0.70 ≤ HIGH

## Integration (Part B)

Built on top of **Lydia's realm** (`ISS-University-realm.json`): her users, roles, password policy,
lockout after 5 wrong attempts and her browser step-up flow all stay as they are. The gateway adds
its own client (`risk-gateway`), the `risk_level` attribute and the flow below.

| Risk level | Login |
|---|---|
| LOW | Password only |
| MEDIUM | Password + OTP |
| HIGH | Password + OTP + security alert (user notification simulated) |

How it is enforced:
- The gateway asks the engine for the risk level and writes it to the user's Keycloak attribute `risk_level`.
- Keycloak's flow **risk based direct grant** asks for OTP whenever `risk_level` is not `LOW`.
  It is the realm default for direct logins, so no client can skip it.
- After every attempt `risk_level` is set back to `HIGH`: going to Keycloak directly always needs OTP.
- Fail-closed: engine down → HIGH. After 3 failed logins → OTP always required.
- A device becomes trusted, and a typing pattern can be registered, **only after an OTP-verified login**.
- The engine API needs a secret key, so only the gateway can call it.
- Only admins can see or change `risk_level` in Keycloak.

### API contract

**Gateway (browser → port 5000)**

| Endpoint | In | Out |
|---|---|---|
| `POST /api/login` | username, password, keystroke_events, device, resource | `success` / `otp_required` + login_id / `otp_not_set_up` / `failed` |
| `POST /api/otp` | login_id, otp | `success` / `otp_required` (tries left) / `failed` |
| `POST /api/enroll` | events (header `X-Session`) | samples saved, profile ready |
| `GET /api/status` | – | engine / Keycloak up, test mode |

**Engine (gateway → port 8000, header `X-API-Key`)**

| Endpoint | Purpose |
|---|---|
| `POST /assess` | login signals → risk score, LOW / MEDIUM / HIGH, reasons |
| `POST /users/{u}/keystroke/enroll` | save one typing sample |
| `POST /users/{u}/devices` | trust a device (after OTP) |
| `POST /users/{u}/login-success` | learn usual IP and hour |
| `POST /users/{u}/login-failed` | count failed attempts |

## Access control & account recovery (Part C)

**RBAC – permissions per role**

| Role | Permissions |
|---|---|
| student | courses:view, grades:view_own, records:view_own |
| instructor | courses:view, grades:edit, records:view_own |
| admin | courses:view, users:manage, records:view_own |

**Resources**

| Resource | Permission | Sensitivity | Extra attributes |
|---|---|---|---|
| My courses | courses:view | low | |
| My personal records | records:view_own | medium | |
| My grades | grades:view_own | medium | |
| Grade book (edit grades) | grades:edit | high | department Computer Science, working hours only |
| Admin panel | users:manage | high | |

**ABAC rules** – ABAC-1 sensitive pages need an OTP-verified session (else STEP_UP) · ABAC-2 trusted device ·
ABAC-3 no HIGH-risk sessions · ABAC-4 same department · ABAC-5 working hours 08:00–19:59.

**Account recovery**
- 10 one-time recovery codes, created only in an OTP-verified session, stored only as salted hashes.
- Lost phone: password + one code removes the authenticator. It does **not** sign the user in, cancels the
  other codes, untrusts all devices, ends open sessions and raises an alert. Keycloak then forces a new
  authenticator at the next login. 5 wrong attempts lock recovery for 15 minutes.
- Admin-assisted: an admin (OTP session, trusted device, not HIGH risk) can reset a user's authenticator or unlock an account.
- `department` is declared in Keycloak's user profile (Keycloak 26 drops undeclared attributes).

## Test results (security_tests.py)
Results are saved in `results/integration_tests.csv`.
- S1–S10: login scenarios and security rules (normal, new device, stolen password, wrong password,
  user enumeration, brute force, enrollment protection, wrong OTP, fail-closed, attribute permissions)
- C1–C9: cURL tests (engine without key, bypassing the gateway, other clients, injection, headers, exposure)
- N1: Nmap (from Kali, see notebook B7)
- A1–A8: RBAC (each role vs each resource, no session, admin actions)
- B1–B7: ABAC (step-up, wrong OTP, working hours, department, high-risk session) · U1–U6: policy edge cases
- R1–R10: account recovery (code creation, invalid / reused codes, wrong password, MFA cannot be bypassed,
  lockout, admin reset and unlock)

Found and fixed during testing:
1. Another client in the realm (`admin-cli`) could log in with only the password → the risk flow is now the realm default.
2. Failed logins barely changed the risk → OTP is now required after 3 failed logins.

Open findings (lab setup, recommendations for production): Keycloak admin console on the same port, plain HTTP (dev mode).
