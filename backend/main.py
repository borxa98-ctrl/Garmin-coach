import base64
import datetime
import hashlib
import json
import math
import os
import random
import re
import secrets
import contextlib
import threading
import time
import zoneinfo
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Header
from pydantic import BaseModel, Field, field_validator

MFA_TTL = 300
MFA_MAX_TRIES = 3
AUTH_MAX_FAILS = 5
AUTH_LOCK_S = 900
UNSUPPORTED = {"Senderismo", "Caminata", "Andar", "Caminar", "Hiking", "Walking"}
KINDS = {"Running": "running", "Triatlón": "running", "Ciclismo": "cycling", "Natación": "swimming", "Fuerza": "strength"}
SPORT_IDS = {
    "running": {"sportTypeId": 1, "sportTypeKey": "running", "displayOrder": 1},
    "cycling": {"sportTypeId": 2, "sportTypeKey": "cycling", "displayOrder": 2},
    "swimming": {"sportTypeId": 4, "sportTypeKey": "swimming", "displayOrder": 4},
    "strength": {"sportTypeId": 5, "sportTypeKey": "strength_training", "displayOrder": 5},
}
HR_ZONE = {"workoutTargetTypeId": 4, "workoutTargetTypeKey": "heart.rate.zone", "displayOrder": 4}
STRENGTH_CATEGORIES = [
    ("calent", "WARM_UP"), ("sentadilla", "SQUAT"), ("squat", "SQUAT"), ("zancada", "LUNGE"), ("lunge", "LUNGE"),
    ("plancha", "PLANK"), ("flexion", "PUSH_UP"), ("flexión", "PUSH_UP"), ("core", "CORE"), ("abdom", "CORE"),
]


FS_TIMEOUT = 20


class FirestoreStore:
    def __init__(self):
        import firebase_admin
        from firebase_admin import credentials, firestore

        raw = (os.environ.get("FIREBASE_CREDENTIALS") or "").strip()
        if not raw:
            raise Failure("Falta la variable FIREBASE_CREDENTIALS en Render.", 503, "config")
        try:
            info = json.loads(raw)
        except ValueError:
            try:
                info = json.loads(base64.b64decode(raw).decode("utf-8"))
            except Exception:
                raise Failure("FIREBASE_CREDENTIALS no es un JSON válido (pega el JSON de la cuenta de servicio).", 503, "config")
        if not firebase_admin._apps:
            firebase_admin.initialize_app(credentials.Certificate(info))
        self.db = firestore.client()

    def get(self, collection, doc_id):
        snap = self.db.collection(collection).document(doc_id).get(timeout=FS_TIMEOUT)
        return snap.to_dict() if snap.exists else None

    def set(self, collection, doc_id, data):
        self.db.collection(collection).document(doc_id).set(data, timeout=FS_TIMEOUT)

    def delete(self, collection, doc_id):
        self.db.collection(collection).document(doc_id).delete(timeout=FS_TIMEOUT)

    def where(self, collection, field, value):
        return {s.id: s.to_dict() for s in self.db.collection(collection).where(field, "==", value).stream(timeout=FS_TIMEOUT * 2)}


_sync_lock = threading.Lock()

class Failure(Exception):
    def __init__(self, message, status=400, kind="error", retry_after=None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.kind = kind
        self.retry_after = retry_after


class LoginIn(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=1, max_length=200)

    @field_validator("email", "password", mode="before")
    @classmethod
    def trim(cls, v):
        return v.strip() if isinstance(v, str) else v


class MfaIn(BaseModel):
    code: str = Field(..., min_length=4, max_length=12)

    @field_validator("code", mode="before")
    @classmethod
    def clean(cls, v):
        return re.sub(r"\s+", "", v) if isinstance(v, str) else v


class TokenIn(BaseModel):
    tokens: str = Field(..., min_length=20, max_length=60000)


class SyncIn(BaseModel):
    week: int = Field(..., ge=0, le=11)
    day: int = Field(..., ge=0, le=6)
    sport: Optional[str] = Field("Running", max_length=30)
    force: bool = False
    tz: Optional[str] = Field(None, max_length=64)


BACKOFF_STEPS = (600, 900, 1200)
BACKOFF_MAX = 1200
BACKOFF_RESET_S = 3600


def retry_after(exc):
    seen = [exc, getattr(exc, "__cause__", None), getattr(exc, "__context__", None)]
    for e in seen:
        headers = getattr(getattr(e, "response", None), "headers", None) or {}
        try:
            v = headers.get("Retry-After")
            if v and str(v).strip().isdigit():
                return min(int(v), BACKOFF_MAX)
        except Exception:
            pass
    m = re.search(r"retry[- ]after\D{0,5}(\d+)", str(exc), re.I)
    return min(int(m.group(1)), BACKOFF_MAX) if m else 0


def explain(exc):
    text = str(exc)
    low = text.lower()
    name = type(exc).__name__
    if "429" in low or "too many" in low or name == "GarminConnectTooManyRequestsError":
        return Failure("Garmin ha limitado temporalmente los intentos (429). Se pausan las peticiones a Garmin unos minutos; el resto de la app sigue funcionando.", 429, "rate_limited", retry_after(exc))
    if "403" in low or "cloudflare" in low or "forbidden" in low or "blocked" in low:
        return Failure("Garmin/Cloudflare ha bloqueado la IP del servidor (403). Reintenta en unos minutos; el resto de la app sigue funcionando.", 403, "blocked")
    if "mfa" in low or "verification" in low or "code" in low and "invalid" in low:
        return Failure("Código de verificación incorrecto o caducado. Inicia la conexión de nuevo.", 400, "mfa_invalid")
    if name == "GarminConnectAuthenticationError" or "401" in low or "credential" in low or "password" in low or "unauthorized" in low:
        return Failure("Garmin rechazó las credenciales o la sesión caducó. Revisa tu correo y contraseña de Garmin y vuelve a conectar.", 401, "auth")
    if name == "GarminConnectConnectionError" or "timeout" in low or "connection" in low:
        return Failure("No se pudo contactar con Garmin. Inténtalo de nuevo en un momento.", 502, "network")
    return Failure("Garmin respondió con un error: " + text[:200], 502, "garmin")


def now():
    return time.time()


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def local_today(tz):
    try:
        return datetime.datetime.now(zoneinfo.ZoneInfo(tz or "Europe/Madrid")).date()
    except Exception:
        return datetime.datetime.now(zoneinfo.ZoneInfo("Europe/Madrid")).date()


_inflight = {}
_last_login = {}
_gate = threading.Lock()


CACHE_TTL = 7200
CALL_GAP = 0.7


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else None


def _find(obj, names):
    queue = [obj]
    while queue:
        node = queue.pop(0)
        if isinstance(node, dict):
            for n in names:
                if _num(node.get(n)) is not None:
                    return node[n]
            queue.extend(node.values())
        elif isinstance(node, list):
            queue.extend(node)
    return None


def _bb_last(data):
    level = None
    for day in data or []:
        for pair in (day.get("bodyBatteryValuesArray") or []) if isinstance(day, dict) else []:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2 and _num(pair[1]) is not None:
                level = pair[1]
    return level


def collect_metrics(client, today, gap=CALL_GAP):
    yesterday = today - datetime.timedelta(days=1)
    t, y = today.isoformat(), yesterday.isoformat()
    state = {"n": 0}

    def call(fn, *a):
        if state["n"]:
            time.sleep(gap)
        state["n"] += 1
        try:
            return fn(*a)
        except Exception as e:
            f = explain(e)
            if f.kind in ("rate_limited", "blocked", "needs_login", "auth"):
                raise f
            return None

    stats = call(client.get_stats, t) or {}
    rhr = _num(stats.get("restingHeartRate"))
    bb = _num(stats.get("bodyBatteryMostRecentValue"))
    if bb is None:
        bb = _num(stats.get("bodyBatteryHighestValue"))
    sleep = call(client.get_sleep_data, t) or {}
    dto = sleep.get("dailySleepDTO") or {}
    seconds = _num(dto.get("sleepTimeSeconds"))
    score = _num(((dto.get("sleepScores") or {}).get("overall") or {}).get("value"))
    if rhr is None:
        rhr = _num(dto.get("restingHeartRate"))
    hrv = call(client.get_hrv_data, t) or {}
    summ = hrv.get("hrvSummary") or {}
    acts = []
    for a in (call(client.get_activities, 0, 5) or [])[:5]:
        if not isinstance(a, dict):
            continue
        dist, dur, hr = a.get("distance"), a.get("duration"), a.get("averageHR")
        acts.append({
            "id": str(a.get("activityId")) if a.get("activityId") is not None else None,
            "name": a.get("activityName"),
            "type": (a.get("activityType") or {}).get("typeKey") if isinstance(a.get("activityType"), dict) else None,
            "date": a.get("startTimeLocal"),
            "distance_km": round(dist / 1000, 2) if _num(dist) is not None else None,
            "duration_min": round(dur / 60, 1) if _num(dur) is not None else None,
            "avg_hr": round(hr) if _num(hr) is not None else None,
        })
    if rhr is None:
        for d in (t, y):
            v = _find(call(client.get_rhr_day, d), ["restingHeartRate", "value"])
            if _num(v) is not None:
                rhr = v
                break
    if bb is None:
        for d in (t, y):
            v = _bb_last(call(client.get_body_battery, d, d))
            if v is not None:
                bb = v
                break
    return {
        "fecha": t,
        "sleep_hours": round(seconds / 3600, 1) if seconds else None,
        "sleep_score": score,
        "resting_hr": int(rhr) if rhr is not None else None,
        "hrv": _num(summ.get("lastNightAvg")),
        "hrv_status": summ.get("status"),
        "body_battery": int(bb) if bb is not None else None,
        "activities": acts,
    }


GLOBAL_GAP = 3.5
GAP_JITTER = (0.5, 1.5)
_gate_lock = threading.Lock()
_gate_last = [0.0]
_gate_gap = [GLOBAL_GAP]


@contextlib.contextmanager
def global_garmin_lock():
    with _gate_lock:
        wait = _gate_last[0] + _gate_gap[0] - time.time()
        if wait > 0:
            time.sleep(wait)
        try:
            yield
        finally:
            _gate_last[0] = time.time()
            _gate_gap[0] = GLOBAL_GAP + random.uniform(*GAP_JITTER)


LIVE_INTERVAL = 900
FORCE_MIN_INTERVAL = 120
ACT_GAP = 0.8


def summarize_acts(raw):
    out = []
    for a in raw or []:
        if not isinstance(a, dict):
            continue
        dist, dur, hr = a.get("distance"), a.get("duration"), a.get("averageHR")
        out.append({
            "id": str(a.get("activityId")) if a.get("activityId") is not None else None,
            "name": a.get("activityName"),
            "type": (a.get("activityType") or {}).get("typeKey") if isinstance(a.get("activityType"), dict) else None,
            "date": a.get("startTimeLocal"),
            "distance_km": round(dist / 1000, 2) if _num(dist) is not None else None,
            "duration_min": round(dur / 60, 1) if _num(dur) is not None else None,
            "avg_hr": round(hr) if _num(hr) is not None else None,
        })
    return out


ALIASES = {
    "speed": ("averageSpeed", "avgSpeed"),
    "dist": ("distance",),
    "secs": ("duration", "elapsedDuration", "movingDuration"),
    "hr": ("averageHR", "avgHR", "averageHeartRate"),
    "mhr": ("maxHR", "maxHeartRate"),
    "cad": ("averageRunCadence", "averageRunningCadenceInStepsPerMinute", "avgRunCadence", "avgRunningCadenceInStepsPerMinute", "averageBikeCadence", "averageBikingCadenceInRevPerMinute"),
    "mcad": ("maxRunCadence", "maxRunningCadenceInStepsPerMinute", "maxBikeCadence", "maxBikingCadenceInRevPerMinute"),
    "power": ("averagePower", "avgPower", "averagePowerInWatts"),
    "mpower": ("maxPower", "maxPowerInWatts"),
    "stride": ("strideLength", "avgStrideLength", "averageStrideLength"),
    "gct": ("groundContactTime", "avgGroundContactTime", "averageGroundContactTime"),
    "vosc": ("verticalOscillation", "avgVerticalOscillation", "averageVerticalOscillation"),
    "vratio": ("verticalRatio", "avgVerticalRatio", "averageVerticalRatio"),
    "gain": ("elevationGain",),
    "stam_ini": ("beginningPotentialStamina", "beginPotentialStamina", "startPotentialStamina"),
    "stam_fin": ("endingPotentialStamina", "endPotentialStamina", "finishPotentialStamina"),
}


FUZZY = {
    "vosc": (("vertical", "oscil"), ("ratio", "max", "min", "balance", "stddev")),
    "vratio": (("vertical", "ratio"), ("max", "min", "balance", "stddev")),
    "gct": (("ground", "contact"), ("balance", "max", "min", "stddev", "percent")),
    "stride": (("stride",), ("max", "min", "stddev", "count")),
    "power": (("power",), ("max", "min", "norm", "zone", "ftp", "threshold", "weight", "time", "balance", "left", "right", "curve", "ratio", "stddev")),
    "mpower": (("power", "max"), ("time", "zone", "norm", "ftp", "threshold", "weight", "balance", "left", "right", "curve", "ratio", "20min", "1min", "5min")),
    "cad": (("cadence",), ("max", "min", "total", "time", "zone", "stddev", "ratio", "percent")),
    "mcad": (("cadence", "max"), ("time", "zone", "stddev", "ratio", "percent")),
    "stam_ini": (("stamina", "begin"), ("end", "finish", "final", "minimum", "max")),
    "stam_fin": (("stamina", "end"), ("begin", "start", "minimum", "max")),
}
FUZZY_EXTRA = {
    "stam_ini": (("stamina", "start"), ("stamina", "initial")),
    "stam_fin": (("stamina", "finish"), ("stamina", "final"), ("stamina", "last")),
}


def _norm(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def fuzzy_pick(d, key):
    rule = FUZZY.get(key)
    if not rule:
        return None
    need, deny = rule
    groups = [need] + list(FUZZY_EXTRA.get(key, ()))
    found = []
    for name, value in d.items():
        v = _num(value)
        if v is None:
            continue
        n = _norm(name)
        if any(all(w in n for w in g) for g in groups) and not any(w in n for w in deny):
            found.append((0 if ("avg" in n or "average" in n) else 1, len(n), n, v))
    if not found:
        return None
    found.sort()
    return found[0][3]


def pick(d, key):
    if not isinstance(d, dict):
        return None
    for name in ALIASES[key]:
        v = _num(d.get(name))
        if v is not None:
            return v
    return fuzzy_pick(d, key)


def flat_activity(a):
    if not isinstance(a, dict):
        return {}
    out = dict(a)
    for k in ("summaryDTO", "summary"):
        if isinstance(a.get(k), dict):
            for kk, vv in a[k].items():
                out.setdefault(kk, vv)
    return out


def _find_laps(obj):
    queue = [obj]
    while queue:
        node = queue.pop(0)
        if isinstance(node, dict):
            if isinstance(node.get("lapDTOs"), list):
                return node["lapDTOs"]
            queue.extend(node.values())
        elif isinstance(node, list):
            queue.extend(node)
    return None


def parse_laps(splits, limit=100):
    laps = _find_laps(splits) if splits else None
    if not isinstance(laps, list):
        return None
    out = []
    for i, lap in enumerate(laps[:limit]):
        if not isinstance(lap, dict):
            continue
        lap = flat_activity(lap)
        speed, hr, dist, secs = pick(lap, "speed"), pick(lap, "hr"), pick(lap, "dist"), pick(lap, "secs")
        cad, mcad = pick(lap, "cad"), pick(lap, "mcad")
        mhr, gain = pick(lap, "mhr"), pick(lap, "gain")
        power, mpower = pick(lap, "power"), pick(lap, "mpower")
        stride, gct = pick(lap, "stride"), pick(lap, "gct")
        vosc, vrat = pick(lap, "vosc"), pick(lap, "vratio")
        sini, sfin = pick(lap, "stam_ini"), pick(lap, "stam_fin")
        kind = lap.get("intensityType")
        row = {
            "n": i + 1,
            "km": round(dist / 1000, 2) if dist else None,
            "time_s": round(secs) if secs else None,
            "pace": round(1000 / 60 / speed, 2) if speed else None,
            "hr": round(hr) if hr else None,
            "max_hr": round(mhr) if mhr else None,
            "cad": round(cad) if cad else None,
            "max_cad": round(mcad) if mcad else None,
            "power": round(power) if power else None,
            "max_power": round(mpower) if mpower else None,
            "stride": round(stride / 100, 2) if stride and stride > 10 else (round(stride, 2) if stride else None),
            "gct": round(gct) if gct else None,
            "vosc": round(vosc, 1) if vosc else None,
            "vratio": round(vrat, 1) if vrat else None,
            "elev": round(gain) if gain else None,
            "stamina_ini": round(sini) if sini is not None else None,
            "stamina_fin": round(sfin) if sfin is not None else None,
            "kind": str(kind).lower() if kind else None,
        }
        out.append({k: v for k, v in row.items() if v is not None})
    return out if out and any(x.get("pace") or x.get("hr") for x in out) else None


DETAIL_MAX = 2


def sync_details(client, items, gap=ACT_GAP):
    out = {}
    for a in (items or [])[:DETAIL_MAX]:
        aid = a.get("activityId") if isinstance(a, dict) else None
        if aid is None:
            continue
        time.sleep(gap)
        splits = _guard(client.get_activity_splits, aid)
        if splits is not None:
            out[str(aid)] = parse_laps(splits) or []
    return out


def _guard(fn, *a):
    try:
        return fn(*a)
    except Exception as e:
        f = explain(e)
        if f.kind in ("rate_limited", "blocked", "needs_login", "auth"):
            raise f
        return None


def sync_live(client, today, gap=ACT_GAP):
    stats = _guard(client.get_stats, today.isoformat()) or {}
    bb = _num(stats.get("bodyBatteryMostRecentValue"))
    if bb is None:
        bb = _num(stats.get("bodyBatteryHighestValue"))
    rhr = _num(stats.get("restingHeartRate"))
    stress = _num(stats.get("averageStressLevel"))
    steps = _num(stats.get("totalSteps"))
    time.sleep(gap)
    raw = _guard(client.get_activities, 0, 2) or []
    live = {"body_battery": int(bb) if bb is not None else None, "resting_hr": int(rhr) if rhr is not None else None,
            "steps": int(steps) if steps is not None else None, "stress": int(stress) if stress is not None else None}
    return live, [a for a in raw if isinstance(a, dict)][:2]


def sync_full(client, today, live=None, gap=CALL_GAP):
    t, y = today.isoformat(), (today - datetime.timedelta(days=1)).isoformat()
    out = {}
    time.sleep(gap)
    sleep = _guard(client.get_sleep_data, t) or {}
    dto = sleep.get("dailySleepDTO") or {}
    seconds = _num(dto.get("sleepTimeSeconds"))
    out["sleep_hours"] = round(seconds / 3600, 1) if seconds else None
    out["sleep_score"] = _num(((dto.get("sleepScores") or {}).get("overall") or {}).get("value"))
    time.sleep(gap)
    summ = (_guard(client.get_hrv_data, t) or {}).get("hrvSummary") or {}
    out["hrv"] = _num(summ.get("lastNightAvg"))
    out["hrv_status"] = summ.get("status")
    live = live or {}
    if live.get("resting_hr") is None:
        for d in (t, y):
            time.sleep(gap)
            v = _find(_guard(client.get_rhr_day, d), ["restingHeartRate", "value"])
            if _num(v) is not None:
                out["resting_hr"] = int(v)
                break
    if live.get("body_battery") is None:
        for d in (t, y):
            time.sleep(gap)
            v = _bb_last(_guard(client.get_body_battery, d, d))
            if v is not None:
                out["body_battery"] = int(v)
                break
    return out


def create_router(deps, store_factory: Optional[Callable[[], Any]] = None, garmin_factory: Optional[Callable[..., Any]] = None):
    router = APIRouter()
    holder = {}

    def store():
        if "s" not in holder:
            holder["s"] = (store_factory or FirestoreStore)()
        return holder["s"]

    def new_garmin(**kw):
        if garmin_factory:
            return garmin_factory(**kw)
        from garminconnect import Garmin
        return Garmin(**kw)

    def save_tokens(uid, client, email=None):
        dumped = client.client.dumps()
        prev = store().get("garmin_auth", uid) or {}
        doc = {"tokens": deps.enc(dumped), "updated_at": now(), "uid": uid}
        if email:
            doc["email"] = deps.enc(email)
        elif prev.get("email"):
            doc["email"] = prev["email"]
        store().set("garmin_auth", uid, doc)
        return dumped

    def safe_get(col, doc_id):
        try:
            return store().get(col, doc_id)
        except Exception:
            return None

    def lock_id(scope, ident):
        return "lock_" + scope + "_" + hashlib.sha256(str(ident).strip().lower().encode()).hexdigest()[:24]

    def lock_ids(uid, email=None):
        ids = [lock_id("uid", uid)]
        if email:
            ids.append(lock_id("mail", email))
        return ids

    def lock_check(ids):
        for i in ids:
            until = float((safe_get("garmin_meta", i) or {}).get("until") or 0)
            if until > now():
                raise Failure("Demasiados intentos fallidos. Inténtalo de nuevo en " + str(max(1, math.ceil((until - now()) / 60))) + " min.", 429, "locked", int(until - now()))

    def lock_fail(ids):
        for i in ids:
            try:
                d = safe_get("garmin_meta", i) or {}
                fresh = now() - float(d.get("at") or 0) < AUTH_LOCK_S
                count = (int(d.get("count") or 0) if fresh else 0) + 1
                if count >= AUTH_MAX_FAILS:
                    store().set("garmin_meta", i, {"count": 0, "at": now(), "until": now() + AUTH_LOCK_S})
                else:
                    store().set("garmin_meta", i, {"count": count, "at": now(), "until": 0})
            except Exception:
                pass

    def lock_clear(ids):
        for i in ids:
            try:
                if safe_get("garmin_meta", i):
                    store().delete("garmin_meta", i)
            except Exception:
                pass

    def mark_expired(uid, reason, doc=None):
        try:
            mark = {"uid": uid, "state": "expired", "reason": str(reason)[:200], "expired_at": now()}
            if doc and doc.get("email"):
                mark["email"] = doc["email"]
            store().set("garmin_auth", uid, mark)
        except Exception as e:
            print("[garmin] no se pudo marcar la sesión como caducada: " + type(e).__name__, flush=True)

    def connected_client(uid):
        doc = store().get("garmin_auth", uid)
        if not doc or not doc.get("tokens"):
            raise Failure("Sesión no iniciada, conecta en Ajustes", 401, "needs_login")
        tokens = deps.dec(doc["tokens"])
        client = new_garmin()
        try:
            client.login(tokenstore=tokens)
        except Exception as e:
            err = explain(e)
            if err.kind == "auth":
                mark_expired(uid, err.message, doc)
                err = Failure("Sesión no iniciada, conecta en Ajustes (la sesión de Garmin caducó)", 401, "needs_login")
            raise err
        client._loaded_tokens = tokens
        persist(uid, client)
        return client

    def persist(uid, client):
        try:
            fresh = client.client.dumps()
            if fresh and fresh != getattr(client, "_loaded_tokens", None):
                save_tokens(uid, client)
                client._loaded_tokens = fresh
        except Exception:
            pass

    def who(authorization, x_api_key):
        want = os.environ.get("API_SECRET_KEY") or os.environ.get("APP_API_KEY") or ""
        if want and not secrets.compare_digest(want.encode(), (x_api_key or "").encode()):
            raise deps.ApiError("Enlace de acceso inválido o caducado. Pide un enlace nuevo a quien te lo envió.", 401)
        return deps.current_user(authorization)

    def pause_key(uid):
        return "pause_" + uid

    def pause_until_ts(d):
        if not d:
            return 0.0
        if d.get("until_iso"):
            return datetime.datetime.fromisoformat(d["until_iso"]).timestamp()
        return float(d.get("until") or 0)

    def drop_legacy_pause():
        try:
            if store().get("garmin_meta", "pause"):
                store().delete("garmin_meta", "pause")
        except Exception:
            pass

    def expire_pause(uid, d):
        try:
            if not d or pause_until_ts(d) > now():
                return
            if now() - float(d.get("set_at") or 0) >= BACKOFF_RESET_S:
                store().delete("garmin_meta", pause_key(uid))
            elif d.get("until") or d.get("until_iso"):
                store().set("garmin_meta", pause_key(uid), {"count": int(d.get("count") or 0), "set_at": d.get("set_at"), "uid": uid, "scope": "uid", "until": 0})
        except Exception:
            pass

    def check_pause(uid):
        drop_legacy_pause()
        d = store().get("garmin_meta", pause_key(uid))
        until = pause_until_ts(d)
        if now() >= until:
            expire_pause(uid, d)
            return
        mins = max(1, math.ceil((until - now()) / 60))
        raise Failure("Garmin pidió esperar (429). Tus peticiones a Garmin se reanudan en " + str(mins // 60) + " h " + str(mins % 60) + " min; mientras, la app sigue funcionando.", 429, "rate_limited", int(until - now()))

    def pause_info(uid):
        d = store().get("garmin_meta", pause_key(uid))
        until = pause_until_ts(d)
        if until > now():
            return until
        expire_pause(uid, d)
        return None

    def set_pause(f, uid):
        if not uid or f.kind != "rate_limited":
            return
        try:
            prev = store().get("garmin_meta", pause_key(uid)) or {}
            if pause_until_ts(prev) > now():
                return
            recent = now() - float(prev.get("set_at") or 0) < BACKOFF_RESET_S
            count = (int(prev.get("count") or 0) if recent else 0) + 1
            step = BACKOFF_STEPS[min(count - 1, len(BACKOFF_STEPS) - 1)]
            seconds = min(max(step, int(f.retry_after or 0)), BACKOFF_MAX)
            until = utcnow() + datetime.timedelta(seconds=seconds)
            store().set("garmin_meta", pause_key(uid), {"until": until.timestamp(), "until_iso": until.isoformat(), "blocked_until": until.isoformat(), "scope": "uid", "uid": uid, "count": count, "set_at": now()})
        except Exception:
            pass

    def safe_pause(uid):
        try:
            return pause_info(uid)
        except Exception:
            return None

    def reply(f, uid=None):
        set_pause(f, uid)
        body = {"error": f.message, "kind": f.kind}
        if f.kind in ("rate_limited", "blocked"):
            until = safe_pause(uid) if uid else None
            if until:
                body["retry_at"] = until
                body["blocked_until"] = until
        return deps.json(body, f.status)

    def run(fn, garmin=False, uid=None):
        try:
            if garmin:
                check_pause(uid)
                with global_garmin_lock():
                    return fn()
            return fn()
        except Failure as f:
            return reply(f, uid)
        except deps.ApiError:
            raise
        except Exception as e:
            return reply(explain(e), uid)

    @router.api_route("/api/health", methods=["GET", "HEAD"])
    def health(deep: int = 0):
        info = {"status": "ok"}
        if deep:
            info["firebase_env"] = bool(os.environ.get("FIREBASE_CREDENTIALS"))
            try:
                store().get("garmin_auth", "__health__")
                info["firestore"] = True
            except Exception as e:
                info["firestore"] = False
                print("[HEALTH_ERROR] " + type(e).__name__, flush=True)
        return info

    @router.get("/api/auth/status")
    def auth_status(authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)

        def go():
            doc = store().get("garmin_auth", uid)
            pending = store().get("garmin_mfa", uid)
            if pending and now() - pending.get("created_at", 0) >= MFA_TTL:
                store().delete("garmin_mfa", uid)
                pending = None
            flag = safe_get("garmin_meta", "reauth_" + uid)
            reauth = bool(doc and doc.get("state") == "expired") or bool(flag and flag.get("at"))
            reason = (doc or {}).get("reason") or (flag or {}).get("reason")
            return {
                "reauth": reauth,
                "reauth_reason": reason if reauth else None,
                "connected": bool(doc and doc.get("tokens")),
                "awaiting_mfa": bool(pending and now() - pending.get("created_at", 0) < MFA_TTL),
                "email": deps.dec(doc["email"]) if doc and doc.get("email") else None,
                "paused_until": safe_pause(uid),
            }
        return run(go, uid=uid)

    @router.delete("/api/auth/pause")
    def auth_clear_pause(authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)

        def go():
            store().delete("garmin_meta", pause_key(uid))
            drop_legacy_pause()
            if getattr(deps, "clear_personal_pause", None):
                deps.clear_personal_pause(uid)
            return {"status": "ok"}
        return run(go, uid=uid)

    @router.delete("/api/auth/session")
    def auth_disconnect(authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)

        def go():
            for col in ("garmin_auth", "garmin_mfa"):
                store().delete(col, uid)
            return {"status": "ok"}
        return run(go, uid=uid)

    @router.post("/api/auth/login")
    def auth_login(body: LoginIn, authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)
        deps.rate_limit(uid, "garmin_login", 6, 3600)
        ids = lock_ids(uid, body.email)

        def go():
            lock_check(ids)
            existing = store().get("garmin_auth", uid)
            if existing and existing.get("tokens"):
                raise Failure("Ya estás conectado", 409, "already_connected")
            with _gate:
                last = _last_login.get(uid, 0)
                if uid in _inflight or now() - last < 10:
                    raise Failure("Ya hay un inicio de sesión en curso. Espera unos segundos.", 429, "busy")
                _inflight[uid] = True
                _last_login[uid] = now()
            try:
                return do_login()
            finally:
                _inflight.pop(uid, None)

        def do_login():
            email = body.email.strip()
            client = new_garmin(email=email, password=body.password, return_on_mfa=True)
            try:
                status, state = client.login()
            except Exception as e:
                f = explain(e)
                if f.kind == "auth":
                    lock_fail(ids)
                raise f
            if status != "needs_mfa":
                lock_clear(ids)
            if status == "needs_mfa":
                store().set("garmin_mfa", uid, {"uid": uid, "state": deps.enc(json.dumps(state)), "email": deps.enc(email), "created_at": now()})
                return {"status": "needs_mfa"}
            save_tokens(uid, client, email)
            try:
                store().delete("garmin_mfa", uid)
            except Exception:
                pass
            return {"status": "ok"}
        return run(go, True, uid)

    @router.post("/api/auth/mfa")
    def auth_mfa(body: MfaIn, authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)
        deps.rate_limit(uid, "garmin_mfa", 10, 3600)

        def go():
            lock_check(lock_ids(uid))
            with _gate:
                if uid in _inflight:
                    raise Failure("Ya hay una verificación en curso. Espera unos segundos.", 429, "busy")
                _inflight[uid] = True
            try:
                return do_mfa()
            finally:
                _inflight.pop(uid, None)

        def do_mfa():
            pending = store().get("garmin_mfa", uid)
            if pending and now() - pending.get("created_at", 0) >= MFA_TTL:
                store().delete("garmin_mfa", uid)
                pending = None
            if not pending:
                raise Failure("No hay ninguna verificación pendiente o ha caducado (5 min). Vuelve a pulsar conectar.", 400, "mfa_expired")
            email = deps.dec(pending["email"]) if pending.get("email") else None
            ids = lock_ids(uid, email)
            lock_check(ids)
            state = json.loads(deps.dec(pending["state"]))
            client = new_garmin(return_on_mfa=True)
            try:
                client.resume_login(state, body.code.strip())
            except Exception as e:
                low = str(e).lower()
                if "429" in low or "403" in low or "too many" in low or "cloudflare" in low:
                    raise explain(e)
                tries = int(pending.get("attempts") or 0) + 1
                lock_fail(ids)
                if tries >= MFA_MAX_TRIES:
                    store().delete("garmin_mfa", uid)
                    raise Failure("Has agotado los 3 intentos. Vuelve a pulsar conectar para recibir un código nuevo.", 400, "mfa_expired")
                store().set("garmin_mfa", uid, {**pending, "attempts": tries})
                raise Failure("Código incorrecto o caducado. Te quedan " + str(MFA_MAX_TRIES - tries) + " intento(s).", 400, "mfa_invalid")
            store().delete("garmin_mfa", uid)
            lock_clear(ids)
            save_tokens(uid, client, email)
            return {"status": "ok"}
        return run(go, True, uid)

    @router.post("/api/auth/import-token")
    def auth_import_token(body: TokenIn, authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)
        deps.rate_limit(uid, "garmin_import", 10, 3600)
        ids = lock_ids(uid)

        def go():
            lock_check(ids)
            try:
                out = go_import()
            except Failure as f:
                if f.kind == "token_invalid":
                    lock_fail(ids)
                raise
            lock_clear(ids)
            return out

        def go_import():
            raw = body.tokens.strip()
            try:
                data = json.loads(raw)
                if not isinstance(data, (dict, list)) or not data:
                    raise ValueError("vacío")
            except ValueError:
                raise Failure("El token no es un JSON válido. Pega el contenido completo de garmin_tokens.json.", 400, "token_invalid")
            probe = new_garmin()
            try:
                probe.client.loads(raw)
            except Exception:
                raise Failure("El JSON no tiene el formato de tokens de python-garminconnect (v0.3.21+).", 400, "token_invalid")
            store().set("garmin_auth", uid, {"tokens": deps.enc(raw), "updated_at": now(), "imported": True})
            try:
                store().delete("garmin_mfa", uid)
            except Exception:
                pass
            return {"status": "ok", "imported": True}
        return run(go, uid=uid)

    def step_list(builder, items, kind):
        from garminconnect import workout as W

        order = [0]
        zone_target = HR_ZONE

        def nxt():
            order[0] += 1
            return order[0]

        def one(s):
            seconds = float(s.get("seconds") or 60)
            meters = s.get("meters")
            zone = int(s.get("zone") or 2)
            k = s.get("kind")
            if kind == "strength":
                text = str(s.get("name") or "").lower()
                category = next((c for key, c in STRENGTH_CATEGORIES if key in text), "TOTAL_BODY")
                if k in ("rest",):
                    return W.create_strength_rest_step(seconds, nxt())
                return W.create_strength_timed_step(category, nxt(), seconds, "", None, str(s.get("name") or "")[:60] or None)
            if k == "warmup":
                return W.create_warmup_step(seconds, nxt())
            if k == "cooldown":
                return W.create_cooldown_step(seconds, nxt())
            if k == "rest":
                return W.create_recovery_step(seconds, nxt())
            if meters:
                return W.create_distance_interval_step(float(meters), nxt(), zone_target, None, None, zone)
            return W.create_interval_step(seconds, nxt(), zone_target, None, None, zone)

        steps, total = [], 0
        for it in items:
            if "repeat" in it:
                group_order = nxt()
                children = [one(s) for s in it["steps"]]
                steps.append(W.create_repeat_group(int(it["repeat"]), children, group_order))
                total += int(it["repeat"]) * sum(int(s.get("seconds") or 60) for s in it["steps"])
            else:
                steps.append(one(it))
                total += int(it.get("seconds") or 60)
        return steps, total

    def build_workout(name, sport, day):
        from garminconnect import workout as W

        kind = KINDS.get(sport or "Running", "running")
        items = deps.workout_items(day)
        steps, total = step_list(None, items, kind)
        if not steps:
            raise Failure("La sesión no tiene bloques que convertir en un entrenamiento.", 400, "empty")
        model = {"running": W.RunningWorkout, "cycling": W.CyclingWorkout, "swimming": W.SwimmingWorkout, "strength": W.StrengthWorkout}[kind]
        segment = W.WorkoutSegment(segmentOrder=1, sportType=SPORT_IDS[kind], workoutSteps=steps)
        workout = model(workoutName=name[:80], estimatedDurationInSecs=max(60, total), workoutSegments=[segment], description=str(day.get("notes") or "")[:400] or None)
        return kind, workout

    def uploader(client, kind):
        return getattr(client, "upload_" + kind + "_workout")

    def fingerprint(day, sport, when):
        raw = json.dumps([day, sport, when], sort_keys=True, ensure_ascii=False)
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]

    def doc_id(uid, week, day):
        return uid + "_" + str(week) + "_" + str(day)

    def public(doc):
        if not doc:
            return None
        return {k: doc.get(k) for k in ("status", "workoutId", "date", "name", "error", "week", "day", "updated_at")}

    def is_pending(client, wid):
        dump = json.dumps(client.get_device_messages(), default=str)
        return bool(re.search(r"(workout/FIT/|metaDataId\"?: ?)" + re.escape(str(wid)) + r"\b", dump))

    @router.get("/api/workouts/status")
    def workouts_status(authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)

        def go():
            docs = store().where("garmin_workouts", "uid", uid)
            for k, d in docs.items():
                if d.get("status") == "enviando" and now() - d.get("updated_at", 0) > 300:
                    d.update(status="error", error="El envío no terminó (el servidor se reinició). Pulsa reintentar.", updated_at=now())
                    store().set("garmin_workouts", k, d)
            pend = {k: d for k, d in docs.items() if d.get("status") == "envio_solicitado_reloj" and d.get("workoutId")}
            if pend:
                try:
                    check_pause(uid)
                    client = connected_client(uid)
                    for k, d in pend.items():
                        if not is_pending(client, d["workoutId"]):
                            d.update(status="sincronizado_reloj", updated_at=now())
                            store().set("garmin_workouts", k, d)
                    persist(uid, client)
                except Failure as f:
                    set_pause(f, uid)
                except Exception as e:
                    set_pause(explain(e), uid)
            return {"items": {str(d["week"]) + "-" + str(d["day"]): public(d) for d in docs.values()}}
        return run(go, uid=uid)

    def retry(fn):
        for i in range(3):
            try:
                return fn()
            except Exception as e:
                f = e if isinstance(e, Failure) else explain(e)
                if i == 2 or f.kind in ("rate_limited", "blocked", "auth", "needs_login"):
                    raise
                time.sleep(1.5)

    def pipeline(*args):
        with global_garmin_lock():
            _pipeline(*args)

    def _pipeline(uid, key, base, sport, day, when, wid, scheduled):
        stage = ["subida"]
        def save(status, **kw):
            store().set("garmin_workouts", key, {**base, "status": status, "workoutId": wid, "scheduled": scheduled, "updated_at": now(), **kw})

        try:
            check_pause(uid)
            client = connected_client(uid)
            if wid is None:
                kind, workout = build_workout(base["name"], sport, day)
                created = uploader(client, kind)(workout)
                wid = (created or {}).get("workoutId")
                if not wid:
                    raise Failure("Garmin no devolvió el identificador del entrenamiento.", 502, "garmin")
                save("enviando")
            stage[0] = "entrega"
            if not scheduled:
                retry(lambda: client.schedule_workout(wid, when))
                scheduled = True
                save("enviando")
            device = client.get_device_last_used() or {}
            did = device.get("userDeviceId") or device.get("deviceId")
            if not did:
                raise Failure("Garmin no indica ningún reloj usado recientemente. Sincroniza el reloj con la app Garmin Connect y reintenta.", 404, "device")
            retry(lambda: client.push_workout_to_device(wid, did))
            save("envio_solicitado_reloj" if is_pending(client, wid) else "sincronizado_reloj", deviceId=did, error=None)
            persist(uid, client)
        except Exception as e:
            f = e if isinstance(e, Failure) else explain(e)
            set_pause(f, uid)
            extra = " El entrenamiento ya está creado" + (" y programado" if scheduled else "") + ": al reintentar no se duplicará." if wid else ""
            save("pendiente_reintento" if stage[0] == "entrega" and wid else "error", error=f.message + extra)

    @router.post("/api/workouts/sync")
    def workouts_sync(body: SyncIn, bg: BackgroundTasks, authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)
        deps.rate_limit(uid, "garmin_sync", 60, 3600)

        def go():
            with _sync_lock:
                return go_locked()

        def go_locked():
            plan, day = deps.planned_day(uid, body.week, body.day)
            if day.get("type") == "Descanso":
                raise Failure("Es un día de descanso: no hay entrenamiento que sincronizar.", 400, "rest")
            sport = body.sport or "Running"
            if sport in UNSUPPORTED:
                return {"status": "no_soportado", "warning": "Garmin no admite entrenamientos estructurados de caminata o senderismo. La sesión no se ha enviado; regístrala como actividad en el reloj."}
            if sport not in KINDS:
                raise Failure("Deporte no soportado para sincronizar: " + sport, 400, "sport")
            when = deps.session_date(plan, body.week, body.day, today=local_today(body.tz)).isoformat()
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", when):
                raise Failure("Fecha de sesión no válida.", 400, "date")
            name = str(day.get("session") or day.get("type") or "Entrenamiento")[:80]
            fp = fingerprint(day, sport, when)
            key = doc_id(uid, body.week, body.day)
            prev = store().get("garmin_workouts", key)
            same = bool(prev and prev.get("fingerprint") == fp)
            done = ("sincronizado", "sincronizado_reloj", "envio_solicitado_reloj")
            if same and prev.get("status") in done and not body.force:
                return {"status": prev["status"], "workoutId": prev.get("workoutId"), "date": when, "already": True}
            if same and prev.get("status") == "enviando" and now() - prev.get("updated_at", 0) < 120:
                return {"status": "enviando", "date": when, "already": True}
            auth = store().get("garmin_auth", uid)
            if not auth or not auth.get("tokens"):
                raise Failure("Sesión no iniciada, conecta en Ajustes", 401, "needs_login")
            check_pause(uid)
            wid = prev.get("workoutId") if same and prev.get("workoutId") else None
            scheduled = bool(wid and prev.get("date") == when and (prev.get("scheduled") or prev.get("status") in done))
            logged = bool(same and prev.get("logged")) or bool(deps.log_routine(uid, name, sport, when, day))
            base = {"uid": uid, "week": body.week, "day": body.day, "date": when, "name": name, "sport": sport, "fingerprint": fp, "logged": logged}
            store().set("garmin_workouts", key, {**base, "status": "enviando", "workoutId": wid, "scheduled": scheduled, "updated_at": now()})
            bg.add_task(pipeline, uid, key, base, sport, day, when, wid, scheduled)
            return {"status": "enviando", "date": when}
        return run(go, uid=uid)

    def metrics_of(a):
        def num(v, nd=0):
            return round(float(v), nd) if isinstance(v, (int, float)) and not isinstance(v, bool) else "N/D"

        a = flat_activity(a)
        typ = ((a.get("activityType") or {}).get("typeKey") or "").lower()
        sp = a.get("averageSpeed")
        speed = "N/D"
        if isinstance(sp, (int, float)) and sp > 0:
            if typ in ("running", "trail_running", "walking", "hiking", "treadmill_running"):
                sec = 1000 / sp
                speed = str(int(sec // 60)) + ":" + str(int(round(sec % 60)) % 60).zfill(2) + " /km"
            else:
                speed = str(round(sp * 3.6, 1)) + " km/h"
        dist, dur = a.get("distance"), a.get("duration")
        cad = pick(a, "cad")
        stride = pick(a, "stride")
        return {
            "distancia_km": num(dist / 1000, 2) if isinstance(dist, (int, float)) else "N/D",
            "duracion_min": num(dur / 60, 1) if isinstance(dur, (int, float)) else "N/D",
            "ritmo_velocidad": speed,
            "fc_media": num(a.get("averageHR")), "fc_max": num(a.get("maxHR")),
            "calorias": num(a.get("calories")), "desnivel_m": num(a.get("elevationGain")),
            "potencia_w": num(pick(a, "power")), "cadencia": num(cad),
            "carga_entrenamiento": num(a.get("activityTrainingLoad")),
            "efecto_aerobico": num(a.get("aerobicTrainingEffect"), 1), "efecto_anaerobico": num(a.get("anaerobicTrainingEffect"), 1),
            "zancada_m": num(stride / 100 if stride is not None and stride > 10 else stride, 2),
            "contacto_suelo_ms": num(pick(a, "gct")),
            "temperatura_c": num(a.get("averageTemperature") if a.get("averageTemperature") is not None else a.get("avgTemperature"), 1),
            "temperatura_max_c": num(a.get("maxTemperature"), 1),
            "cadencia_max": num(pick(a, "mcad")),
            "oscilacion_vertical_cm": num(pick(a, "vosc"), 1),
            "ratio_vertical": num(pick(a, "vratio"), 1),
            "potencia_max_w": num(pick(a, "mpower")),
            "stamina_inicio": num(pick(a, "stam_ini")),
            "stamina_fin": num(pick(a, "stam_fin")),
        }

    def recent_acts(uid):
        return sorted(store().where("garmin_activities", "uid", uid).values(), key=lambda d: d.get("start", ""), reverse=True)[:10]

    def pending_details(uid, acts):
        out = []
        for a in acts or []:
            aid = a.get("activityId") if isinstance(a, dict) else None
            if aid is None:
                continue
            doc = store().get("garmin_activities", uid + "_" + str(aid))
            if not doc or not doc.get("laps_checked"):
                out.append(a)
        return out

    def collect_details(uid, client, acts):
        try:
            pend = pending_details(uid, acts)
            return sync_details(client, pend) if pend else {}
        except Failure as f:
            set_pause(f, uid)
            return {}
        except Exception:
            return {}

    def apply_details(uid, details):
        for aid, laps in (details or {}).items():
            try:
                doc = store().get("garmin_activities", uid + "_" + aid)
                if doc:
                    doc["laps_checked"] = True
                    if laps:
                        doc["laps"] = laps
                    store().set("garmin_activities", uid + "_" + aid, doc)
                if laps:
                    deps.store_laps(uid, aid, laps)
            except Exception:
                pass

    def fetch_splits(uid, aid):
        if not str(aid).isdigit():
            return None
        check_pause(uid)
        with global_garmin_lock():
            client = connected_client(uid)
            splits = _guard(client.get_activity_splits, int(aid))
            persist(uid, client)
        if splits is None:
            return None
        return parse_laps(splits) or []

    router.fetch_splits = fetch_splits

    def save_acts(uid, acts):
        new = []
        for a in acts or []:
            aid = a.get("activityId") if isinstance(a, dict) else None
            if not aid:
                continue
            old = store().get("garmin_activities", uid + "_" + str(aid))
            if old:
                if "oscilacion_vertical_cm" not in (old.get("metrics") or {}):
                    old["metrics"] = metrics_of(a)
                    store().set("garmin_activities", uid + "_" + str(aid), old)
                continue
            start = str(a.get("startTimeLocal") or "")
            doc = {"uid": uid, "activityId": aid, "name": str(a.get("activityName") or "Actividad")[:80], "type": ((a.get("activityType") or {}).get("typeKey") or ""),
                   "start": start, "date": start[:10], "metrics": metrics_of(a), "saved_at": now()}
            store().set("garmin_activities", uid + "_" + str(aid), doc)
            new.append(doc)
        return new

    locks = {}
    locks_guard = threading.Lock()

    def user_lock(uid):
        with locks_guard:
            return locks.setdefault(uid, threading.Lock())

    @router.get("/api/metrics/sync")
    def metrics_sync(tz: Optional[str] = None, force: int = 0, authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)
        deps.rate_limit(uid, "garmin_metrics", 60, 3600)

        def stored_reply(data, meta, **extra):
            out = {"metrics": data, "live": meta.get("live"), "live_at": meta.get("at"), "last_synced_at": meta.get("at"), "interval": LIVE_INTERVAL}
            out.update(extra)
            return out

        def go():
            cached, ts = deps.latest_metrics(uid)
            meta = store().get("garmin_meta", "live_" + uid) or {}
            age = time.time() - float(meta.get("at") or 0)
            if cached and (age < FORCE_MIN_INTERVAL or (not force and age < LIVE_INTERVAL)):
                return stored_reply(cached, meta, fresh=True, cached=False)
            lock = user_lock(uid)
            if not lock.acquire(blocking=False):
                if cached:
                    return stored_reply(cached, meta, fresh=True, cached=False, busy=True)
                raise Failure("Sincronización en curso, espera unos segundos.", 409, "busy")
            try:
                try:
                    check_pause(uid)
                    with global_garmin_lock():
                        client = connected_client(uid)
                        today = local_today(tz)
                        t = today.isoformat()
                        live, raw = sync_live(client, today)
                        has_today = bool(cached) and cached.get("fecha") == t and cached.get("sleep_hours") is not None and cached.get("hrv") is not None
                        need_full = bool(force) or (not has_today and meta.get("full_day") != t)
                        full = sync_full(client, today, live) if need_full else {}
                        details = collect_details(uid, client, raw)
                        persist(uid, client)
                except Exception as e:
                    f = e if isinstance(e, Failure) else explain(e)
                    if f.kind == "auth":
                        mark_expired(uid, f.message, store().get("garmin_auth", uid))
                    try:
                        if f.kind not in ("rate_limited", "blocked", "needs_login"):
                            store().set("garmin_meta", "live_" + uid, {**meta, "at": time.time() - LIVE_INTERVAL + 120})
                    except Exception:
                        pass
                    if not cached:
                        raise f
                    set_pause(f, uid)
                    out = stored_reply(cached, meta, cached=True, warning=f.message)
                    until = safe_pause(uid)
                    if until:
                        out["retry_at"] = until
                    return out
                summary = summarize_acts(raw)
                seen, merged = set(), []
                for a in summary + list((cached or {}).get("activities") or []):
                    k = a.get("id") or (a.get("date"), a.get("name"))
                    if k not in seen:
                        seen.add(k)
                        merged.append(a)
                new = []
                try:
                    new = save_acts(uid, raw)
                except Exception:
                    pass
                metrics = {"fecha": t, "sleep_hours": None, "sleep_score": None, "resting_hr": live.get("resting_hr"), "hrv": None, "hrv_status": None,
                           "body_battery": live.get("body_battery"), "activities": merged[:10]}
                metrics.update({k: v for k, v in full.items() if v is not None})
                try:
                    deps.store_activity_summaries(uid, summary)
                except Exception:
                    pass
                apply_details(uid, details)
                try:
                    saved = deps.store_metrics(uid, metrics)
                except Exception:
                    saved = metrics
                at = time.time()
                liveinfo = {"body_battery": live.get("body_battery"), "resting_hr": live.get("resting_hr"), "steps": live.get("steps"), "stress": live.get("stress"), "date": t}
                newmeta = {"at": at, "live": liveinfo, "full_day": t if need_full else meta.get("full_day")}
                try:
                    store().set("garmin_meta", "live_" + uid, newmeta)
                    store().set("garmin_live", uid, {"uid": uid, **liveinfo, "updated_at": now()})
                except Exception:
                    pass
                out = stored_reply(saved, newmeta, fresh=False, cached=False, full=need_full, new_activities=len(new))
                if new:
                    out["recent"] = recent_acts(uid)
                return out
            finally:
                lock.release()
        return run(go, uid=uid)

    @router.get("/api/activities/sync")
    def activities_sync(tz: Optional[str] = None, force: int = 0, authorization: Optional[str] = Header(None), x_api_key: Optional[str] = Header(None)):
        uid = who(authorization, x_api_key)
        deps.rate_limit(uid, "garmin_acts", 30, 3600)
        if not force:
            try:
                meta = store().get("garmin_meta", "acts_" + uid) or {}
                if time.time() - float(meta.get("at") or 0) < CACHE_TTL:
                    return {"new": 0, "recent": recent_acts(uid), "checked_at": meta.get("checked_at"), "fresh": True}
            except Exception:
                pass

        def go():
            lock = user_lock(uid)
            if not lock.acquire(blocking=False):
                return {"new": 0, "recent": recent_acts(uid), "busy": True}
            try:
                return body()
            except Failure as f:
                if f.kind == "auth":
                    mark_expired(uid, f.message, safe_get("garmin_auth", uid))
                raise
            finally:
                lock.release()

        def body():
            client = connected_client(uid)
            today = local_today(tz)
            acts = client.get_activities_by_date((today - datetime.timedelta(days=2)).isoformat(), today.isoformat())
            new = save_acts(uid, acts)
            ordered = sorted([x for x in (acts or []) if isinstance(x, dict)], key=lambda x: str(x.get("startTimeLocal") or ""), reverse=True)
            apply_details(uid, collect_details(uid, client, ordered))
            persist(uid, client)
            try:
                store().set("garmin_meta", "acts_" + uid, {"at": time.time(), "checked_at": now()})
            except Exception:
                pass
            return {"new": len(new), "recent": recent_acts(uid), "checked_at": now()}
        return run(go, True, uid)

    return router
