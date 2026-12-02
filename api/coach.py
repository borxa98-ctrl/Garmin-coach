import json
import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler

MODEL = "gemini-3.8-flash"
ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/" + MODEL + ":generateContent?key={key}"
ALLOWED_FIELDS = ("contents", "systemInstruction", "generationConfig")
MAX_BODY_BYTES = 1_500_000
UPSTREAM_TIMEOUT = 27


def forward(payload, api_key):
    """Envía el payload a Gemini. Devuelve (status, cuerpo_bytes)."""
    request = urllib.request.Request(
        ENDPOINT.format(key=api_key),
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=UPSTREAM_TIMEOUT) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def error_body(message):
    return json.dumps({"error": {"message": message}}, ensure_ascii=False).encode("utf-8")


class handler(BaseHTTPRequestHandler):
    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _send(self, status, body):
        self.send_response(status)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        api_key = os.environ.get("GEMINI_API_KEY")
        if not api_key:
            return self._send(500, error_body(
                "El servidor no tiene configurada la variable de entorno GEMINI_API_KEY. "
                "Añádela en los ajustes del proyecto de Vercel y vuelve a desplegar."))

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return self._send(400, error_body("La petición está vacía."))
        if length > MAX_BODY_BYTES:
            return self._send(413, error_body("La petición es demasiado grande."))

        try:
            data = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeDecodeError):
            return self._send(400, error_body("El cuerpo de la petición no es un JSON válido."))
        if not isinstance(data, dict) or not isinstance(data.get("contents"), list) or not data["contents"]:
            return self._send(400, error_body("Falta el campo «contents» en la petición."))

        payload = {key: data[key] for key in ALLOWED_FIELDS if key in data}

        try:
            status, body = forward(payload, api_key)
            config = payload.get("generationConfig")
            if status == 400 and isinstance(config, dict) and "thinkingConfig" in config:
                # El modelo puede no admitir esta opción de razonamiento: reintenta sin ella.
                payload["generationConfig"] = {k: v for k, v in config.items() if k != "thinkingConfig"}
                status, body = forward(payload, api_key)
        except TimeoutError:
            return self._send(504, error_body("Gemini ha tardado demasiado en responder. Inténtalo de nuevo."))
        except urllib.error.URLError:
            return self._send(502, error_body("No se pudo conectar con Gemini. Inténtalo de nuevo en unos minutos."))
        except Exception:
            return self._send(500, error_body("Error inesperado al contactar con Gemini."))

        try:
            json.loads(body)
        except (ValueError, UnicodeDecodeError):
            return self._send(502, error_body("Respuesta no válida de Gemini (código " + str(status) + ")."))
        return self._send(status, body)
