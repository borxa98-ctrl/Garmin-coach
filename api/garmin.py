import datetime
import json
from http.server import BaseHTTPRequestHandler

from garminconnect import Garmin


def seguro(fn):
    """Ejecuta fn y devuelve None si falla, sin romper el resto de campos."""
    try:
        return fn()
    except Exception:
        return None


def extraer_sueno(client, hoy):
    data = client.get_sleep_data(hoy)
    dto = (data or {}).get("dailySleepDTO") or {}
    segundos = dto.get("sleepTimeSeconds")
    if not segundos:
        return None
    horas, minutos = divmod(int(segundos // 60), 60)
    scores = dto.get("sleepScores") or {}
    return {
        "horas": horas,
        "minutos": minutos,
        "duracion_texto": f"{horas}h {minutos:02d}m",
        "puntuacion": (scores.get("overall") or {}).get("value"),
    }


def extraer_rhr(client, hoy):
    data = client.get_rhr_day(hoy)
    metricas = ((data or {}).get("allMetrics") or {}).get("metricsMap") or {}
    valores = metricas.get("WELLNESS_RESTING_HEART_RATE") or []
    if valores and valores[0].get("value") is not None:
        return int(valores[0]["value"])
    return None


def extraer_vfc(client, hoy):
    data = client.get_hrv_data(hoy)
    resumen = (data or {}).get("hrvSummary") or {}
    if resumen.get("lastNightAvg") is None:
        return None
    return {"promedio": resumen.get("lastNightAvg"), "estado": resumen.get("status")}


def extraer_body_battery(client, hoy):
    ultimo = None
    for dia in client.get_body_battery(hoy) or []:
        for par in dia.get("bodyBatteryValuesArray") or []:
            if len(par) >= 2 and par[1] is not None:
                ultimo = par[1]
    return ultimo


def extraer_actividades(client):
    resultado = []
    for a in client.get_activities(0, 5) or []:
        distancia = a.get("distance")
        duracion = a.get("duration")
        pulso = a.get("averageHR")
        resultado.append(
            {
                "nombre": a.get("activityName"),
                "tipo": (a.get("activityType") or {}).get("typeKey"),
                "fecha": a.get("startTimeLocal"),
                "distancia_km": round(distancia / 1000, 2) if distancia is not None else None,
                "duracion_min": round(duracion / 60, 1) if duracion is not None else None,
                "pulso_medio": round(pulso) if pulso is not None else None,
            }
        )
    return resultado


def mensaje_login(error):
    texto = str(error).lower()
    if any(k in texto for k in ("mfa", "verification", "2fa", "two-factor", "two factor")):
        return ("Tu cuenta de Garmin tiene la verificación en dos pasos (MFA) activada y esta app "
                "no puede completarla. Desactívala temporalmente en tu cuenta de Garmin e inténtalo de nuevo.")
    if any(k in texto for k in ("429", "too many", "rate")):
        return "Garmin ha limitado temporalmente los inicios de sesión. Espera unos minutos e inténtalo de nuevo."
    if any(k in texto for k in ("connection", "timeout", "timed out", "502", "503")):
        return "No se pudo conectar con Garmin Connect para iniciar sesión. Inténtalo de nuevo en unos minutos."
    return "Email o contraseña de Garmin incorrectos. Revisa tus credenciales en Ajustes."


class handler(BaseHTTPRequestHandler):
    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _json(self, status, payload):
        cuerpo = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        try:
            longitud = int(self.headers.get("Content-Length") or 0)
            datos = json.loads(self.rfile.read(longitud) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self._json(400, {"error": "El cuerpo de la petición no es un JSON válido."})

        email = (datos.get("email") or "").strip()
        password = datos.get("password") or ""
        if not email or not password:
            return self._json(400, {"error": "Faltan el email o la contraseña de Garmin."})

        try:
            client = Garmin(email, password)
            client.login()
        except Exception as e:
            return self._json(401, {"error": mensaje_login(e)})

        hoy = datetime.date.today().isoformat()
        return self._json(
            200,
            {
                "fecha": hoy,
                "sueno": seguro(lambda: extraer_sueno(client, hoy)),
                "fc_reposo": seguro(lambda: extraer_rhr(client, hoy)),
                "vfc": seguro(lambda: extraer_vfc(client, hoy)),
                "body_battery": seguro(lambda: extraer_body_battery(client, hoy)),
                "actividades": seguro(lambda: extraer_actividades(client)),
            },
        )
