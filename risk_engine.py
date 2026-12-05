"""
Risk Assessment Engine - all the logic in one file.

Sections:
  1. Settings          weights, thresholds, parameters
  2. Storage           saves profiles to data/profiles.json
  3. Keystroke         typing rhythm -> score 0..1
  4. Device            device fingerprint -> score 0..1
  5. Context           time, IP, resource -> score 0..1
  6. Risk calculator   R = 0.40*keystroke + 0.35*device + 0.25*context -> LOW / MEDIUM / HIGH
"""
import hashlib
import json
import math
import numpy as np
import os
import threading
from datetime import datetime, timezone


# ======================================================================
# SETTINGS (all weights, thresholds and parameters)
# ======================================================================
# Central settings for the Risk Assessment Engine.
#
# Every number the model depends on lives here, so the report's
# "Components and Parameters" section can point to one place, and the
# simulation can change them without editing the logic.

# ---------------------------------------------------------------
# 1. Signal weights (must add up to 1.0)
#    R = W_KEYSTROKE * S_k + W_DEVICE * S_d + W_CONTEXT * S_c
#    Keystroke is the largest weight but stays below 0.5, so typing
#    alone can never decide a login (typing can be forged, Yu et al. [15]).
# ---------------------------------------------------------------
W_KEYSTROKE = 0.40
W_DEVICE = 0.35
W_CONTEXT = 0.25

# ---------------------------------------------------------------
# 2. Risk thresholds
#    R <  LOW_THRESHOLD                 -> LOW    -> allow
#    LOW_THRESHOLD <= R < HIGH_THRESHOLD -> MEDIUM -> ask for OTP
#    R >= HIGH_THRESHOLD                 -> HIGH   -> OTP + deny admin + notify
# ---------------------------------------------------------------
LOW_THRESHOLD = 0.30
HIGH_THRESHOLD = 0.70

# ---------------------------------------------------------------
# 3. Keystroke dynamics
# ---------------------------------------------------------------
MIN_ENROLL_SAMPLES = 5      # samples needed before a profile is usable (10+ is better)
KEYSTROKE_STEEPNESS = 4.0   # how sharply the score rises once typing looks unfamiliar
CALIBRATION_PERCENTILE = 95 # genuine distance at this percentile maps to score 0.5
MISSING_SIGNAL_SCORE = 0.5  # used when a signal is unavailable (e.g. no profile yet)

# ---------------------------------------------------------------
# 4. Device recognition
#    Attributes compared between the current device and known devices.
# ---------------------------------------------------------------
DEVICE_ATTRIBUTES = ["user_agent", "platform", "screen", "timezone", "language"]

# ---------------------------------------------------------------
# 5. Context security
# ---------------------------------------------------------------
DEFAULT_USUAL_HOURS = list(range(7, 24))   # 07:00-23:59 until the user has history
MIN_HOURS_HISTORY = 5                      # logins needed before learning own hours
CONTEXT_WEIGHTS = {"time": 0.35, "ip": 0.35, "resource": 0.30}
RESOURCE_SENSITIVITY = {"low": 0.0, "medium": 0.5, "high": 1.0}
FAILED_ATTEMPTS_LIMIT = 3                  # recent failures before extra context risk
FAILED_ATTEMPTS_PENALTY = 0.30


# ---------------------------------------------------------------
# 6. Storage
# ---------------------------------------------------------------
DATA_FILE = "data/profiles.json"


# ======================================================================
# STORAGE (user profiles saved in data/profiles.json)
# ======================================================================
# Very small JSON-file storage for user profiles.
#
# Each user has:
#   keystroke: {"samples": [...], "profile": {...}}
#   devices:   [ {fingerprint, attributes, registered_at}, ... ]
#   context:   {"known_ips": [...], "login_hours": [...], "failed_attempts": int}
#
# A real deployment would use a database; a JSON file is enough for a lab prototype
# and is easy to open and show in the report.

_lock = threading.Lock()


def _empty_user():
    return {
        "keystroke": {"samples": [], "profile": None},
        "devices": [],
        "context": {"known_ips": [], "login_hours": [], "failed_attempts": 0},
    }


class Storage:
    def __init__(self, path=DATA_FILE):
        self.path = path
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        if not os.path.exists(path):
            self._write({})

    def _read(self):
        with open(self.path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write(self, data):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def get_user(self, username):
        with _lock:
            data = self._read()
            return data.get(username, _empty_user())

    def save_user(self, username, user):
        with _lock:
            data = self._read()
            data[username] = user
            self._write(data)

    def list_users(self):
        with _lock:
            return list(self._read().keys())

    def delete_user(self, username):
        with _lock:
            data = self._read()
            data.pop(username, None)
            self._write(data)


# ======================================================================
# SIGNAL 1: KEYSTROKE DYNAMICS
# ======================================================================
# Signal 1: Keystroke dynamics (how the user types).
#
# Features (same layout as the CMU Keystroke Dynamics dataset):
#   H   = hold time         : key up   - key down   (same key)
#   DD  = down-down time    : next key down - this key down
#   UD  = up-down (flight)  : next key down - this key up   (can be negative)
#
# For a password of n keys the vector is:
#   [H1, DD1-2, UD1-2, H2, DD2-3, UD2-3, ..., Hn]   -> 3n - 2 values
#
# Matching uses the "scaled Manhattan" detector, one of the best simple detectors
# in Killourhy & Maxion (2009):
#   distance = mean( |x_i - mean_i| / mad_i )
# where mad_i is the mean absolute deviation of feature i in the user's own samples.
# The distance is turned into a 0..1 score with a logistic curve calibrated on
# the user's own enrollment samples.

# ---------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------
def extract_features(events):
    """
    events: list of {"key": "a", "type": "down"|"up", "t": milliseconds}
    as captured by the browser (keydown / keyup + performance.now()).

    Returns (feature_vector_in_seconds, info_dict).
    Raises ValueError if the events cannot be paired (e.g. a missed key-up).
    """
    if not events:
        raise ValueError("no keystroke events")

    events = sorted(events, key=lambda e: e["t"])
    presses = []          # list of [key, down_time, up_time]
    open_keys = {}        # key -> index in presses waiting for its key-up

    for e in events:
        key, kind, t = e["key"], e["type"], float(e["t"])
        if key in ("Shift", "Control", "Alt", "Meta", "CapsLock", "Tab"):
            continue  # modifier keys are ignored; only typed characters count
        if kind == "down":
            if key in open_keys:          # auto-repeat while holding: ignore
                continue
            open_keys[key] = len(presses)
            presses.append([key, t, None])
        elif kind == "up" and key in open_keys:
            presses[open_keys.pop(key)][2] = t

    if not presses or any(p[2] is None for p in presses):
        raise ValueError("unmatched key events (a key-up was missed)")
    if any(p[0] == "Backspace" for p in presses):
        raise ValueError("sample contains Backspace; please retype without corrections")

    feats = []
    for i, (_, down, up) in enumerate(presses):
        feats.append((up - down) / 1000.0)                     # H
        if i < len(presses) - 1:
            nxt_down = presses[i + 1][1]
            feats.append((nxt_down - down) / 1000.0)           # DD
            feats.append((nxt_down - up) / 1000.0)             # UD (flight)

    total_time = (presses[-1][2] - presses[0][1]) / 1000.0
    info = {
        "keys": len(presses),
        "total_time_s": round(total_time, 3),
        "typing_speed_cps": round(len(presses) / total_time, 2) if total_time > 0 else None,
        "mean_hold_s": round(float(np.mean(feats[0::3])), 4),
    }
    return np.array(feats, dtype=float), info


# ---------------------------------------------------------------
# Profile building and scoring
# ---------------------------------------------------------------
def scaled_manhattan(x, mean, mad):
    return float(np.mean(np.abs(np.asarray(x) - mean) / mad))


def build_profile(samples):
    """samples: list of feature vectors (all the same length)."""
    X = np.array(samples, dtype=float)
    if len(X) < MIN_ENROLL_SAMPLES:
        raise ValueError(f"need at least {MIN_ENROLL_SAMPLES} samples, got {len(X)}")
    mean = X.mean(axis=0)
    mad = np.mean(np.abs(X - mean), axis=0)
    mad = np.maximum(mad, 1e-3)   # avoid division by ~0 for very stable features

    # Calibration: leave-one-out distances of the user's own samples.
    # A new sample at the 95th percentile of these gets score 0.5.
    dists = []
    for i in range(len(X)):
        rest = np.delete(X, i, axis=0)
        m = rest.mean(axis=0)
        d = np.maximum(np.mean(np.abs(rest - m), axis=0), 1e-3)
        dists.append(scaled_manhattan(X[i], m, d))
    threshold = float(np.percentile(dists, CALIBRATION_PERCENTILE))

    return {
        "length": int(X.shape[1]),
        "mean": mean.tolist(),
        "mad": mad.tolist(),
        "threshold": max(threshold, 1e-6),
        "n_samples": int(len(X)),
    }


def distance_to_score(distance, threshold):
    """Logistic mapping: distance == threshold -> 0.5; far above -> close to 1."""
    z = KEYSTROKE_STEEPNESS * (distance / threshold - 1.0)
    return 1.0 / (1.0 + math.exp(-z))


def score_sample(features, profile):
    """Returns (score 0..1, details dict)."""
    if profile is None:
        return MISSING_SIGNAL_SCORE, {"reason": "no keystroke profile enrolled"}
    if len(features) != profile["length"]:
        return 1.0, {"reason": "typed a different number of keys than the enrolled password"}
    d = scaled_manhattan(features, np.array(profile["mean"]), np.array(profile["mad"]))
    s = distance_to_score(d, profile["threshold"])
    return s, {"distance": round(d, 4), "threshold": round(profile["threshold"], 4)}


# ======================================================================
# SIGNAL 2: DEVICE RECOGNITION
# ======================================================================
# Signal 2: Device recognition.
#
# The browser sends a few attributes (user agent, platform, screen size,
# time zone, language). They are hashed into a fingerprint.
#
# Score:
#   0.0  -> exact match with a registered device
#   0..1 -> partial match (e.g. same laptop, browser updated) = 1 - best similarity
#   1.0  -> nothing in common with any registered device / no device registered
#
# A device should only be registered AFTER the user passes MFA, so an attacker
# cannot make their own device "trusted" with just a stolen password.

def normalize(device):
    return {a: str(device.get(a, "")).strip().lower() for a in DEVICE_ATTRIBUTES}


def fingerprint(device):
    norm = normalize(device)
    raw = "|".join(norm[a] for a in DEVICE_ATTRIBUTES)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def similarity(a, b):
    """Fraction of attributes that match exactly."""
    return sum(a[k] == b[k] for k in DEVICE_ATTRIBUTES) / len(DEVICE_ATTRIBUTES)


def score_device(device, known_devices):
    """Returns (score 0..1, details dict)."""
    if not device:
        return MISSING_SIGNAL_SCORE, {"reason": "no device information sent"}
    fp = fingerprint(device)
    if not known_devices:
        return 1.0, {"fingerprint": fp[:12], "match": "no registered devices"}
    for d in known_devices:
        if d["fingerprint"] == fp:
            return 0.0, {"fingerprint": fp[:12], "match": "known device"}
    norm = normalize(device)
    best = max(similarity(norm, d["attributes"]) for d in known_devices)
    return round(1.0 - best, 3), {"fingerprint": fp[:12], "match": f"partial ({best:.0%} similar)"}


def make_device_record(device):
    return {
        "fingerprint": fingerprint(device),
        "attributes": normalize(device),
        "registered_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


# ======================================================================
# SIGNAL 3: CONTEXT SECURITY
# ======================================================================
# Signal 3: Context security (the circumstances of the login).
#
# Sub-signals (each 0..1):
#   time      : 0 if the login hour is one of the user's usual hours, else 1
#   ip        : 0 known IP, 0.5 same /24 network as a known IP, 1 new IP
#   resource  : low 0, medium 0.5, high 1 (e.g. admin panel, grades database)
#
#   S_c = 0.35*time + 0.35*ip + 0.30*resource  (+0.30 after 3 recent failed logins, capped at 1)
#
# Usual hours and known IPs are learned from the user's successful logins.

def _subnet(ip):
    parts = ip.split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else ip


def usual_hours(ctx_profile):
    hours = ctx_profile.get("login_hours", [])
    if len(hours) < MIN_HOURS_HISTORY:
        return set(DEFAULT_USUAL_HOURS)
    # usual = any hour seen before, plus one hour either side
    usual = set()
    for h in hours:
        usual.update({(h - 1) % 24, h, (h + 1) % 24})
    return usual


def score_context(ctx, ctx_profile):
    """
    ctx: {"ip": "192.168.1.5", "hour": 14, "resource": "low"|"medium"|"high"}
    Returns (score 0..1, details dict).
    """
    details = {}

    hour = ctx.get("hour")
    if hour is None:
        time_s = MISSING_SIGNAL_SCORE
        details["time"] = "unknown hour"
    else:
        time_s = 0.0 if int(hour) in usual_hours(ctx_profile) else 1.0
        details["time"] = f"{int(hour):02d}:00 " + ("usual" if time_s == 0 else "unusual")

    ip = ctx.get("ip")
    known = ctx_profile.get("known_ips", [])
    if not ip:
        ip_s = MISSING_SIGNAL_SCORE
        details["ip"] = "unknown IP"
    elif ip in known:
        ip_s, details["ip"] = 0.0, "known IP"
    elif _subnet(ip) in {_subnet(k) for k in known}:
        ip_s, details["ip"] = 0.5, "same network as a known IP"
    else:
        ip_s, details["ip"] = 1.0, "new IP"

    resource = ctx.get("resource", "low")
    res_s = RESOURCE_SENSITIVITY.get(resource, RESOURCE_SENSITIVITY["medium"])
    details["resource"] = resource

    w = CONTEXT_WEIGHTS
    score = w["time"] * time_s + w["ip"] * ip_s + w["resource"] * res_s

    if ctx_profile.get("failed_attempts", 0) >= FAILED_ATTEMPTS_LIMIT:
        score += FAILED_ATTEMPTS_PENALTY
        details["failed_attempts"] = ctx_profile["failed_attempts"]

    details["parts"] = {"time": time_s, "ip": ip_s, "resource": res_s}
    return min(score, 1.0), details


# ======================================================================
# RISK CALCULATOR (combines the three signals)
# ======================================================================
# The Risk Calculator: combines the three signals into one decision.
#
#   R = 0.40 * S_keystroke + 0.35 * S_device + 0.25 * S_context
#
#   R < 0.30         -> LOW
#   0.30 <= R < 0.70 -> MEDIUM
#   R >= 0.70        -> HIGH
#
# The engine only returns the risk level. What happens next (OTP, blocking,
# access rules) is decided by the Keycloak flow and access control modules.


def level_for(score, low=None, high=None):
    low = LOW_THRESHOLD if low is None else low
    high = HIGH_THRESHOLD if high is None else high
    if score < low:
        return "LOW"
    if score < high:
        return "MEDIUM"
    return "HIGH"


def combine(s_k, s_d, s_c, low=None, high=None):
    """Weighted sum of the three signal scores -> (risk score, risk level)."""
    score = W_KEYSTROKE * s_k + W_DEVICE * s_d + W_CONTEXT * s_c
    return round(score, 4), level_for(score, low, high)


def assess(user, keystroke_events, device, context):
    """
    user: stored profile (see storage.py)
    Returns the risk score, risk level, each signal's details and the reasons.
    """
    reasons = []

    # 1. Keystroke
    ks_info = {}
    if keystroke_events:
        try:
            feats, ks_info = extract_features(keystroke_events)
            s_k, ks_det = score_sample(feats, user["keystroke"]["profile"])
        except ValueError as e:
            s_k, ks_det = 1.0, {"reason": str(e)}
    else:
        s_k, ks_det = MISSING_SIGNAL_SCORE, {"reason": "no keystroke data sent"}
    ks_det.update(ks_info)

    # 2. Device
    s_d, dev_det = score_device(device, user["devices"])

    # 3. Context
    s_c, ctx_det = score_context(context or {}, user["context"])

    score, level = combine(s_k, s_d, s_c)

    if s_k >= 0.5:
        if "distance" in ks_det:
            reasons.append("typing pattern does not match the user's profile")
        else:
            reasons.append(ks_det.get("reason", "keystroke data unusable"))
    if s_d >= 0.5:
        reasons.append("unrecognised device")
    if ctx_det.get("parts", {}).get("time") == 1.0:
        reasons.append("unusual login time")
    if ctx_det.get("parts", {}).get("ip") == 1.0:
        reasons.append("new IP address")

    return {
        "risk_score": score,
        "risk_level": level,
        "signals": {
            "keystroke": {"score": round(s_k, 3), **ks_det},
            "device": {"score": round(s_d, 3), **dev_det},
            "context": {"score": round(s_c, 3), **ctx_det},
        },
        "weights": {"keystroke": W_KEYSTROKE, "device": W_DEVICE, "context": W_CONTEXT},
        "reasons": reasons,
    }
