"""
API server for the Risk Assessment Engine: receives login signals and returns a risk decision.

Run:   uvicorn api:app --reload --port 8000   (or cell 5 of the notebook)
Docs:  http://localhost:8000/docs   (interactive API page, good for screenshots)
Access: every endpoint except /health and /docs needs the header X-API-Key (key in data/engine_key.txt)

Endpoints (the exact API contract is agreed with the integration team):
  POST /assess                      login signals in -> risk score, LOW / MEDIUM / HIGH, reasons out
  POST /users/{u}/keystroke/enroll  save one typing sample (registration of typing pattern)
  POST /users/{u}/devices           register a device (should happen only after MFA)
  POST /users/{u}/login-success     learn the user's usual IP and login hour
  POST /users/{u}/login-failed      count failed attempts
  DELETE /users/{u}/devices         forget trusted devices (after account recovery)
"""
from datetime import datetime
from pathlib import Path
from typing import List, Optional

import os
import secrets

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import risk_engine as eng

app = FastAPI(title="Risk Assessment Engine", version="1.0",
              description="Risk-based authentication: keystroke dynamics + device recognition + context.")
store = eng.Storage()

# ---------- API key: only the gateway (which knows the key) may call the engine ----------
KEY_FILE = Path("data/engine_key.txt")
if not KEY_FILE.exists():
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    KEY_FILE.write_text(secrets.token_urlsafe(32))
API_KEY = KEY_FILE.read_text().strip()
OPEN_PATHS = {"/health", "/docs", "/openapi.json"}


@app.middleware("http")
async def require_api_key(request: Request, call_next):
    if request.url.path not in OPEN_PATHS:
        if not secrets.compare_digest(request.headers.get("X-API-Key", ""), API_KEY):
            return JSONResponse({"detail": "missing or wrong API key"}, status_code=401)
    return await call_next(request)


# ---------- request models ----------
class KeyEvent(BaseModel):
    key: str
    type: str = Field(description="'down' or 'up'")
    t: float = Field(description="timestamp in milliseconds")


class DeviceInfo(BaseModel):
    user_agent: str = ""
    platform: str = ""
    screen: str = ""
    timezone: str = ""
    language: str = ""


class ContextInfo(BaseModel):
    ip: Optional[str] = None
    hour: Optional[int] = Field(None, ge=0, le=23)
    resource: str = Field("low", description="low | medium | high")


class EnrollRequest(BaseModel):
    events: List[KeyEvent]


class AssessRequest(BaseModel):
    username: str
    keystroke_events: Optional[List[KeyEvent]] = None
    device: Optional[DeviceInfo] = None
    context: Optional[ContextInfo] = None


class LoginSuccess(BaseModel):
    ip: Optional[str] = None
    hour: Optional[int] = Field(None, ge=0, le=23)


# ---------- helpers ----------
def _fill_context(ctx: Optional[ContextInfo], request: Request) -> dict:
    c = ctx.model_dump() if ctx else {"resource": "low"}
    if not c.get("ip") and request.client:
        c["ip"] = request.client.host
    if c.get("hour") is None:
        c["hour"] = datetime.now().hour
    return c


# ---------- endpoints ----------
@app.get("/health")
def health():
    return {"status": "ok", "users": len(store.list_users())}


@app.get("/config")
def get_config():
    return {
        "weights": {"keystroke": eng.W_KEYSTROKE, "device": eng.W_DEVICE, "context": eng.W_CONTEXT},
        "thresholds": {"low": eng.LOW_THRESHOLD, "high": eng.HIGH_THRESHOLD},
        "min_enroll_samples": eng.MIN_ENROLL_SAMPLES,
    }


@app.post("/users/{username}/keystroke/enroll")
def enroll_keystroke(username: str, body: EnrollRequest):
    """Add one typing sample of the user's password. The profile is (re)built once enough samples exist."""
    try:
        feats, info = eng.extract_features([e.model_dump() for e in body.events])
    except ValueError as e:
        raise HTTPException(400, str(e))

    user = store.get_user(username)
    samples = user["keystroke"]["samples"]
    if samples and len(samples[0]) != len(feats):
        raise HTTPException(400, "sample length differs from earlier samples (different password or typo)")
    samples.append(feats.tolist())

    if len(samples) >= eng.MIN_ENROLL_SAMPLES:
        user["keystroke"]["profile"] = eng.build_profile(samples)
    store.save_user(username, user)
    return {
        "samples": len(samples),
        "profile_ready": user["keystroke"]["profile"] is not None,
        "needed": max(0, eng.MIN_ENROLL_SAMPLES - len(samples)),
        "sample_info": info,
    }


@app.post("/users/{username}/devices")
def register_device(username: str, body: DeviceInfo):
    """Register the current device as trusted. Call ONLY after the user has passed MFA."""
    user = store.get_user(username)
    record = eng.make_device_record(body.model_dump())
    if any(d["fingerprint"] == record["fingerprint"] for d in user["devices"]):
        return {"registered": False, "message": "device already registered", "devices": len(user["devices"])}
    user["devices"].append(record)
    store.save_user(username, user)
    return {"registered": True, "fingerprint": record["fingerprint"][:12], "devices": len(user["devices"])}


@app.post("/assess")
def assess(body: AssessRequest, request: Request):
    """Main endpoint: returns the risk score, LOW / MEDIUM / HIGH and the reasons."""
    user = store.get_user(body.username)
    events = [e.model_dump() for e in body.keystroke_events] if body.keystroke_events else None
    device = body.device.model_dump() if body.device else None
    ctx = _fill_context(body.context, request)
    result = eng.assess(user, events, device, ctx)
    result["username"] = body.username
    return result


@app.delete("/users/{username}/devices")
def forget_devices(username: str):
    """Untrust all devices (used after account recovery or an admin authenticator reset)."""
    user = store.get_user(username)
    n = len(user["devices"])
    user["devices"] = []
    store.save_user(username, user)
    return {"devices_removed": n}


@app.post("/users/{username}/login-success")
def login_success(username: str, body: LoginSuccess, request: Request):
    """Learn the user's normal context (IP and hour) after a successful login."""
    user = store.get_user(username)
    ip = body.ip or (request.client.host if request.client else None)
    hour = body.hour if body.hour is not None else datetime.now().hour
    c = user["context"]
    if ip and ip not in c["known_ips"]:
        c["known_ips"].append(ip)
    c["login_hours"] = (c["login_hours"] + [hour])[-50:]   # keep the last 50 logins
    c["failed_attempts"] = 0
    store.save_user(username, user)
    return {"known_ips": c["known_ips"], "logins_recorded": len(c["login_hours"])}


@app.post("/users/{username}/login-failed")
def login_failed(username: str):
    user = store.get_user(username)
    user["context"]["failed_attempts"] += 1
    store.save_user(username, user)
    return {"failed_attempts": user["context"]["failed_attempts"]}


@app.get("/users/{username}")
def get_user(username: str):
    u = store.get_user(username)
    return {
        "username": username,
        "keystroke_samples": len(u["keystroke"]["samples"]),
        "keystroke_profile_ready": u["keystroke"]["profile"] is not None,
        "devices": [{"fingerprint": d["fingerprint"][:12], **d["attributes"], "registered_at": d["registered_at"]}
                    for d in u["devices"]],
        "context": u["context"],
    }


@app.delete("/users/{username}")
def delete_user(username: str):
    store.delete_user(username)
    return {"deleted": username}

