import base64
import datetime
import hashlib
import json
import os
import time
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Header
from pydantic import BaseModel, Field

MFA_TTL = 600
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
        snap = self.db.collection(collection).document(doc_id).get()
        return snap.to_dict() if snap.exists else None

    def set(self, collection, doc_id, data):
        self.db.collection(collection).document(doc_id).set(data)

    def delete(self, collection, doc_id):
        self.db.collection(collection).document(doc_id).delete()

    def where(self, collection, field, value):
        return {s.id: s.to_dict() for s in self.db.collection(collection).where(field, "==", value).stream()}


class Failure(Exception):
    def __init__(self, message, status=400, kind="error"):
        super().__init__(message)
        self.message = message
        self.status = status
        self.kind = kind


class MfaIn(BaseModel):
    code: str = Field(..., min_length=4, max_length=12)


class TokenIn(BaseModel):
    tokens: str = Field(..., min_length=20, max_length=60000)


class SyncIn(BaseModel):
    week: int = Field(..., ge=0, le=11)
    day: int = Field(..., ge=0, le=6)
    sport: Optional[str] = Field("Running", max_length=30)
    force: bool = False


def explain(exc):
    text = str(exc)
    low = text.lower()
    name = type(exc).__name__
    if "429" in low or "too many" in low or name == "GarminConnectTooManyRequestsError":
        return Failure("Garmin ha limitado temporalmente los intentos (429). Espera 15-30 minutos y vuelve a intentarlo; el resto de la app sigue funcionando.", 429, "rate_limited")
    if "403" in low or "cloudflare" in low or "forbidden" in low or "blocked" in low:
        return Failure("Garmin/Cloudflare ha bloqueado la IP del servidor (403). Reintenta en unos minutos; el resto de la app sigue funcionando.", 403, "blocked")
    if "mfa" in low or "verification" in low or "code" in low and "invalid" in low:
        return Failure("Código de verificación incorrecto o caducado. Inicia la conexión de nuevo.", 400, "mfa_invalid")
    if name == "GarminConnectAuthenticationError" or "401" in low or "credential" in low or "password" in low or "unauthorized" in low:
        return Failure("Garmin rechazó las credenciales o la sesión caducó. Revisa GARMIN_EMAIL y GARMIN_PASSWORD en Render y reconecta.", 401, "auth")
    if name == "GarminConnectConnectionError" or "timeout" in low or "connection" in low:
        return Failure("No se pudo contactar con Garmin. Inténtalo de nuevo en un momento.", 502, "network")
    return Failure("Garmin respondió con un error: " + text[:200], 502, "garmin")


def now():
    return time.time()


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

    def creds():
        email, password = os.environ.get("GARMIN_EMAIL", "").strip(), os.environ.get("GARMIN_PASSWORD", "")
        if not email or not password:
            raise Failure("Faltan GARMIN_EMAIL y GARMIN_PASSWORD en las variables de entorno de Render.", 503, "config")
        return email, password

    def save_tokens(uid, client):
        dumped = client.client.dumps()
        store().set("garmin_auth", uid, {"tokens": deps.enc(dumped), "updated_at": now()})
        return dumped

    def connected_client(uid):
        doc = store().get("garmin_auth", uid)
        if not doc or not doc.get("tokens"):
            raise Failure("Garmin no está conectado todavía. Pulsa conectar e introduce el código de verificación si te lo piden.", 401, "needs_login")
        tokens = deps.dec(doc["tokens"])
        client = new_garmin()
        try:
            client.login(tokenstore=tokens)
        except Exception as e:
            err = explain(e)
            if err.kind == "auth":
                err = Failure("La sesión de Garmin caducó. Vuelve a conectar la cuenta.", 401, "needs_login")
            raise err
        try:
            fresh = client.client.dumps()
            if fresh != tokens:
                save_tokens(uid, client)
        except Exception:
            pass
        return client

    def run(fn):
        try:
            return fn()
        except Failure as f:
            return deps.json({"error": f.message, "kind": f.kind}, f.status)
        except deps.ApiError:
            raise
        except Exception as e:
            f = explain(e)
            return deps.json({"error": f.message, "kind": f.kind}, f.status)

    @router.get("/api/health")
    def health(deep: int = 0):
        info = {
            "ok": True,
            "garmin_env": bool(os.environ.get("GARMIN_EMAIL") and os.environ.get("GARMIN_PASSWORD")),
            "firebase_env": bool(os.environ.get("FIREBASE_CREDENTIALS")),
        }
        if deep:
            try:
                store().get("garmin_auth", "__health__")
                info["firestore"] = True
            except Exception as e:
                info["firestore"] = False
                info["firestore_error"] = str(e)[:160]
        return info

    @router.get("/api/auth/status")
    def auth_status(authorization: Optional[str] = Header(None)):
        uid = deps.current_user(authorization)

        def go():
            doc = store().get("garmin_auth", uid)
            pending = store().get("garmin_mfa", uid)
            return {
                "connected": bool(doc and doc.get("tokens")),
                "awaiting_mfa": bool(pending and now() - pending.get("created_at", 0) < MFA_TTL),
                "configured": bool(os.environ.get("GARMIN_EMAIL") and os.environ.get("GARMIN_PASSWORD")),
            }
        return run(go)

    @router.post("/api/auth/login")
    def auth_login(authorization: Optional[str] = Header(None)):
        uid = deps.current_user(authorization)
        deps.rate_limit(uid, "garmin_login", 6, 3600)

        def go():
            email, password = creds()
            client = new_garmin(email=email, password=password, return_on_mfa=True)
            try:
                status, state = client.login()
            except Exception as e:
                raise explain(e)
            if status == "needs_mfa":
                store().set("garmin_mfa", uid, {"state": deps.enc(json.dumps(state)), "created_at": now()})
                return {"status": "needs_mfa"}
            save_tokens(uid, client)
            try:
                store().delete("garmin_mfa", uid)
            except Exception:
                pass
            return {"status": "ok"}
        return run(go)

    @router.post("/api/auth/mfa")
    def auth_mfa(body: MfaIn, authorization: Optional[str] = Header(None)):
        uid = deps.current_user(authorization)
        deps.rate_limit(uid, "garmin_mfa", 10, 3600)

        def go():
            email, password = creds()
            pending = store().get("garmin_mfa", uid)
            if not pending or now() - pending.get("created_at", 0) > MFA_TTL:
                raise Failure("No hay ninguna verificación pendiente o ha caducado (10 min). Vuelve a pulsar conectar.", 400, "mfa_expired")
            state = json.loads(deps.dec(pending["state"]))
            client = new_garmin(email=email, password=password, return_on_mfa=True)
            try:
                client.resume_login(state, body.code.strip())
            except Exception as e:
                low = str(e).lower()
                if "429" in low or "403" in low or "too many" in low or "cloudflare" in low:
                    raise explain(e)
                raise Failure("Código incorrecto o caducado. Comprueba el código e inténtalo de nuevo.", 400, "mfa_invalid")
            save_tokens(uid, client)
            store().delete("garmin_mfa", uid)
            return {"status": "ok"}
        return run(go)

    @router.post("/api/auth/import-token")
    def auth_import_token(body: TokenIn, authorization: Optional[str] = Header(None)):
        uid = deps.current_user(authorization)
        deps.rate_limit(uid, "garmin_import", 10, 3600)

        def go():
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
        return run(go)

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
        return {
            "running": client.upload_running_workout,
            "cycling": client.upload_cycling_workout,
            "swimming": client.upload_swimming_workout,
            "strength": client.upload_strength_workout,
        }[kind]

    def fingerprint(day, sport, when):
        raw = json.dumps([day, sport, when], sort_keys=True, ensure_ascii=False)
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]

    def doc_id(uid, week, day):
        return uid + "_" + str(week) + "_" + str(day)

    def public(doc):
        if not doc:
            return None
        return {k: doc.get(k) for k in ("status", "workoutId", "date", "name", "error", "week", "day", "updated_at")}

    @router.get("/api/workouts/status")
    def workouts_status(authorization: Optional[str] = Header(None)):
        uid = deps.current_user(authorization)

        def go():
            docs = store().where("garmin_workouts", "uid", uid)
            return {"items": {str(d["week"]) + "-" + str(d["day"]): public(d) for d in docs.values()}}
        return run(go)

    @router.post("/api/workouts/sync")
    def workouts_sync(body: SyncIn, authorization: Optional[str] = Header(None)):
        uid = deps.current_user(authorization)
        deps.rate_limit(uid, "garmin_sync", 60, 3600)

        def go():
            plan, day = deps.planned_day(uid, body.week, body.day)
            if day.get("type") == "Descanso":
                raise Failure("Es un día de descanso: no hay entrenamiento que sincronizar.", 400, "rest")
            sport = body.sport or "Running"
            if sport in UNSUPPORTED:
                return {"status": "no_soportado", "warning": "Garmin no admite entrenamientos estructurados de caminata o senderismo. La sesión no se ha enviado; regístrala como actividad en el reloj."}
            if sport not in KINDS:
                raise Failure("Deporte no soportado para sincronizar: " + sport, 400, "sport")
            when = deps.session_date(plan, body.week, body.day).isoformat()
            name = str(day.get("session") or day.get("type") or "Entrenamiento")[:80]
            fp = fingerprint(day, sport, when)
            key = doc_id(uid, body.week, body.day)
            prev = store().get("garmin_workouts", key)
            base = {"uid": uid, "week": body.week, "day": body.day, "date": when, "name": name, "sport": sport, "fingerprint": fp}
            if prev and prev.get("status") == "sincronizado" and prev.get("fingerprint") == fp and not body.force:
                return {"status": "sincronizado", "workoutId": prev.get("workoutId"), "date": when, "already": True}
            reuse = prev.get("workoutId") if prev and prev.get("fingerprint") == fp and prev.get("workoutId") else None
            client = connected_client(uid)
            workout_id = reuse
            if workout_id is None:
                store().set("garmin_workouts", key, {**base, "status": "pendiente", "workoutId": None, "updated_at": now()})
                kind, workout = build_workout(name, sport, day)
                try:
                    created = uploader(client, kind)(workout)
                except Exception as e:
                    err = explain(e)
                    store().set("garmin_workouts", key, {**base, "status": "error", "workoutId": None, "error": err.message, "updated_at": now()})
                    raise err
                workout_id = (created or {}).get("workoutId")
                if not workout_id:
                    store().set("garmin_workouts", key, {**base, "status": "error", "workoutId": None, "error": "Garmin no devolvió el identificador del entrenamiento.", "updated_at": now()})
                    raise Failure("Garmin no devolvió el identificador del entrenamiento.", 502, "garmin")
                store().set("garmin_workouts", key, {**base, "status": "pendiente", "workoutId": workout_id, "updated_at": now()})
            try:
                client.schedule_workout(workout_id, when)
            except Exception as e:
                err = explain(e)
                store().set("garmin_workouts", key, {**base, "status": "error", "workoutId": workout_id, "error": err.message, "updated_at": now()})
                raise Failure(err.message + " El entrenamiento ya está creado: al reintentar solo se programará en el calendario.", err.status, err.kind)
            store().set("garmin_workouts", key, {**base, "status": "sincronizado", "workoutId": workout_id, "updated_at": now()})
            return {"status": "sincronizado", "workoutId": workout_id, "date": when, "retried_schedule": reuse is not None}
        return run(go)

    return router
