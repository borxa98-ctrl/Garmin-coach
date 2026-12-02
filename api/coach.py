import datetime
import json
import os
from http.server import BaseHTTPRequestHandler

MODEL = "gemini-2.5-flash"
MAX_BODY_BYTES = 200_000

DEMO_METRICS = {
    "fecha": None,
    "sleep_hours": 7.6,
    "sleep_score": 85,
    "resting_hr": 49,
    "hrv": 64,
    "hrv_status": "BALANCED",
    "body_battery": 80,
    "activities": [
        {"name": "Rodaje suave matinal", "type": "running", "date": None, "distance_km": 8.4, "duration_min": 47.5, "avg_hr": 142},
        {"name": "Rodillo base aeróbica", "type": "cycling", "date": None, "distance_km": 32.1, "duration_min": 75.0, "avg_hr": 134},
        {"name": "Series 6x800 m", "type": "running", "date": None, "distance_km": 10.2, "duration_min": 52.3, "avg_hr": 158},
    ],
}

DEMO_WORKOUT = """## Análisis de recuperación hoy
- **Sueño:** 7,6 h con score 85, descanso de calidad.
- **Body Battery 80 y VFC 64 ms (equilibrada):** buena supercompensación.
- **Pulso en reposo 49 ppm:** sin señales de fatiga acumulada.
- **Veredicto:** puedes entrenar según plan, con calidad moderada-alta.

## Calentamiento (10 min)
- 5 min de trote muy suave (Z1, < 125 ppm)
- Movilidad de cadera y tobillo, 3 min
- 3 progresivos de 20 s hasta ritmo de rodaje

## Bloque principal
- **Rodaje progresivo, 30 min**
  - 15 min en Z2 (135-145 ppm, 5:50-6:10 /km)
  - 10 min en Z3 (150-158 ppm, 5:20-5:35 /km)
  - 5 min en Z2 de nuevo
- **Cadencia objetivo:** 170-176 pasos/min

## Vuelta a la calma (5 min)
- 5 min de trote suave y caminata
- Estiramiento de gemelo, cuádriceps y psoas

> Modo demo: rutina de ejemplo. Con tu API Key de Gemini se genera una a medida."""


def reply(handler, status, metrics=None, workout=None, error=None):
    body = json.dumps({"metrics": metrics, "workout": workout, "error": error}, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type")
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def safe(fn):
    try:
        return fn()
    except Exception:
        return None


def get_sleep(client, today):
    data = client.get_sleep_data(today)
    dto = (data or {}).get("dailySleepDTO") or {}
    seconds = dto.get("sleepTimeSeconds")
    score = ((dto.get("sleepScores") or {}).get("overall") or {}).get("value")
    return {"hours": round(seconds / 3600, 1) if seconds else None, "score": score}


def get_rhr(client, today):
    data = client.get_rhr_day(today)
    values = (((data or {}).get("allMetrics") or {}).get("metricsMap") or {}).get("WELLNESS_RESTING_HEART_RATE") or []
    if values and values[0].get("value") is not None:
        return int(values[0]["value"])
    return None


def get_hrv(client, today):
    summary = ((client.get_hrv_data(today) or {}).get("hrvSummary")) or {}
    if summary.get("lastNightAvg") is None:
        return None
    return {"avg": summary.get("lastNightAvg"), "status": summary.get("status")}


def get_body_battery(client, today):
    latest = None
    for day in client.get_body_battery(today) or []:
        for pair in day.get("bodyBatteryValuesArray") or []:
            if len(pair) >= 2 and pair[1] is not None:
                latest = pair[1]
    return latest


def get_activities(client):
    result = []
    for a in client.get_activities(0, 5) or []:
        distance, duration, hr = a.get("distance"), a.get("duration"), a.get("averageHR")
        result.append({
            "name": a.get("activityName"),
            "type": (a.get("activityType") or {}).get("typeKey"),
            "date": a.get("startTimeLocal"),
            "distance_km": round(distance / 1000, 2) if distance is not None else None,
            "duration_min": round(duration / 60, 1) if duration is not None else None,
            "avg_hr": round(hr) if hr is not None else None,
        })
    return result


def login_error_message(error):
    text = str(error).lower()
    if any(k in text for k in ("mfa", "verification", "2fa", "two-factor", "two factor")):
        return ("Tu cuenta de Garmin tiene la verificación en dos pasos (MFA) activada y esta app no puede completarla. "
                "Desactívala temporalmente en tu cuenta de Garmin e inténtalo de nuevo.")
    if any(k in text for k in ("429", "too many", "rate limit")):
        return "Garmin ha limitado temporalmente los inicios de sesión. Espera unos minutos e inténtalo de nuevo."
    if any(k in text for k in ("connection", "timeout", "timed out", "502", "503")):
        return "No se pudo conectar con Garmin Connect. Inténtalo de nuevo en unos minutos."
    return "Email o contraseña de Garmin Connect incorrectos. Revisa tus credenciales en Ajustes."


def fetch_garmin_metrics(email, password):
    os.environ.setdefault("HOME", "/tmp")
    from garminconnect import Garmin  # importación diferida: el modo demo no la necesita

    client = Garmin(email, password)
    client.login()
    today = datetime.date.today().isoformat()
    sleep = safe(lambda: get_sleep(client, today)) or {}
    hrv = safe(lambda: get_hrv(client, today)) or {}
    return {
        "fecha": today,
        "sleep_hours": sleep.get("hours"),
        "sleep_score": sleep.get("score"),
        "resting_hr": safe(lambda: get_rhr(client, today)),
        "hrv": hrv.get("avg"),
        "hrv_status": hrv.get("status"),
        "body_battery": safe(lambda: get_body_battery(client, today)),
        "activities": safe(lambda: get_activities(client)) or [],
    }


def build_prompt(metrics, goal):
    return (
        "Eres un entrenador deportivo de élite con formación en fisiología del ejercicio. "
        "Diseña la rutina de entrenamiento de HOY para este atleta, en español y en formato Markdown.\n\n"
        "MÉTRICAS REALES DE GARMIN (hoy):\n" + json.dumps(metrics, ensure_ascii=False) + "\n\n"
        "OBJETIVOS DEL ATLETA:\n"
        "- Deporte: " + str(goal["sport"]) + "\n"
        "- Objetivo: " + str(goal["objective"]) + "\n"
        "- Nivel: " + str(goal["level"]) + "\n"
        "- Tiempo disponible: " + str(goal["minutes"]) + " minutos\n\n"
        "Adapta la intensidad a su recuperación (sueño, VFC, Body Battery y pulso en reposo) y a la carga de sus últimas actividades. "
        "La sesión completa no puede superar el tiempo disponible. Si faltan métricas, dilo y asume una recuperación normal.\n\n"
        "Estructura OBLIGATORIA, con estos títulos de nivel 2 (##) y viñetas cortas:\n"
        "## Análisis de recuperación hoy (breve, con veredicto claro)\n"
        "## Calentamiento\n"
        "## Bloque principal (con zonas de ritmo y/o pulso concretas: Z1 a Z5, ppm y ritmo)\n"
        "## Vuelta a la calma\n"
        "Termina con una línea de consejo del coach. No uses emojis."
    )


def generate_workout(gemini_key, metrics, goal):
    from google import genai  # importación diferida

    client = genai.Client(api_key=gemini_key)
    response = client.models.generate_content(model=MODEL, contents=build_prompt(metrics, goal))
    text = (getattr(response, "text", None) or "").strip()
    if not text:
        raise ValueError("Respuesta vacía de Gemini")
    return text


def gemini_error_message(error):
    text = str(error).lower()
    if any(k in text for k in ("api key", "api_key", "permission", "403", "401", "invalid")):
        return "La API Key de Google AI Studio no es válida o no tiene permisos. Revísala en Ajustes."
    if any(k in text for k in ("429", "quota", "resource_exhausted", "rate")):
        return "Has superado la cuota gratuita de Gemini. Espera un momento e inténtalo de nuevo."
    return "No se pudo generar la rutina con Gemini. Inténtalo de nuevo."


def parse_goal(raw):
    raw = raw if isinstance(raw, dict) else {}
    try:
        minutes = int(raw.get("minutes") or raw.get("minutos") or 60)
    except (TypeError, ValueError):
        minutes = 60
    return {
        "sport": str(raw.get("sport") or raw.get("deporte") or "Running")[:60],
        "objective": str(raw.get("objective") or raw.get("objetivo") or "Mejorar resistencia")[:120],
        "level": str(raw.get("level") or raw.get("nivel") or "Intermedio")[:40],
        "minutes": max(15, min(120, minutes)),
    }


class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY_BYTES:
                return reply(self, 400, error="Petición vacía o demasiado grande.")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, UnicodeDecodeError):
            return reply(self, 400, error="El cuerpo de la petición no es un JSON válido.")

        action = data.get("action")
        gemini_key = (data.get("gemini_key") or "").strip()
        goal = parse_goal(data.get("goal"))
        today = datetime.date.today().isoformat()

        if action == "demo":
            metrics = json.loads(json.dumps(DEMO_METRICS))
            metrics["fecha"] = today
            now = datetime.datetime.now()
            for i, offset in enumerate((1, 3, 5)):
                metrics["activities"][i]["date"] = (now - datetime.timedelta(days=offset)).strftime("%Y-%m-%d %H:%M:%S")
            workout = DEMO_WORKOUT
            error = None
            if gemini_key:
                try:
                    workout = generate_workout(gemini_key, metrics, goal)
                except Exception as e:
                    error = gemini_error_message(e)
            return reply(self, 200, metrics=metrics, workout=workout, error=error)

        if action != "sync_and_plan":
            return reply(self, 400, error="Acción no válida.")

        email = (data.get("garmin_email") or "").strip()
        password = data.get("garmin_password") or ""
        if not email or not password:
            return reply(self, 400, error="Faltan el email o la contraseña de Garmin Connect. Guárdalos en Ajustes.")
        if not gemini_key:
            return reply(self, 400, error="Falta la API Key de Google AI Studio. Consíguela gratis en aistudio.google.com y guárdala en Ajustes.")

        try:
            metrics = fetch_garmin_metrics(email, password)
        except Exception as e:
            return reply(self, 400, error=login_error_message(e))

        try:
            workout = generate_workout(gemini_key, metrics, goal)
        except Exception as e:
            # Las métricas ya se han obtenido: se devuelven aunque falle la IA.
            return reply(self, 200, metrics=metrics, workout=None, error=gemini_error_message(e))
        return reply(self, 200, metrics=metrics, workout=workout)
