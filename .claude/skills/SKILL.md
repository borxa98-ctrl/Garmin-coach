---
name: garmin-coach
description: Reglas obligatorias para modificar Garmin AI Coach.
---
- Stack: FastAPI (`server.py`, `backend/main.py`), PWA en `public/index.html`, Supabase, Firestore, Gemini por REST, Render (Docker).
- Sin placeholders, sin funciones simuladas, sin comentarios en el código, errores gestionados de verdad.
- Nunca llamar ni iniciar sesión contra el Garmin real. Las pruebas simulan Gemini y la base de datos.
- Sin referencias a Groq. El coach da nutrición deportiva basada en ACSM, ISSN y COI, sin dietas extremas ni suplementos sin evidencia A, deriva a dietista-nutricionista colegiado o médico deportivo ante condiciones médicas y añade nota indicativa.
- Render corta las peticiones a los 100 s: ningún endpoint puede esperar más de 85 s.
- `/api/chat` es idempotente por `request_id`; responde 202 `pending` si el trabajo sigue en curso.
- La clave Gemini propia del usuario se prueba siempre antes que las de entorno.
- Verificación mínima: `python -m py_compile server.py`, `pyflakes`, sintaxis JS de `public/index.html` y prueba del flujo tocado.

## IA y sesión
- Fallback de IA: Gemini en Google AI Studio (propia, GEMINI_API_KEY, DEFAULT_GEMINI_KEY) y después OpenRouter con OPENROUTER_API_KEY, modelos gratuitos descubiertos en /api/v1/models (caché de 6 h), presupuesto total < 85 s, sin bloques think y sin cachear mensajes que empiecen por "Error:".
- Login, MFA e import-token: bloqueo de 15 min tras 5 fallos consecutivos por cuenta, correo y uid; MFA caduca a los 5 min, es de un solo uso y se invalida tras 3 códigos erróneos.
- Contraseña mínima de 8 caracteres al registrar; el cierre de sesión limpia localStorage y sessionStorage.

## Chat en streaming, RPE y tendencias
- POST /api/chat/stream emite SSE (start, delta, reset, done, error) y comparte el trabajo por request_id con POST /api/chat; si el stream falla el cliente reintenta por JSON con el mismo request_id.
- Gemini usa streamGenerateContent?alt=sse&key= en Google AI Studio para todas las claves y OpenRouter stream:true; los bloques think nunca se emiten.
- RPE por actividad (1-10 y sensación) en la colección session_rpe con activity_id; se incluye en el contexto del chat y del análisis técnico.
- GET /api/metrics/trends devuelve 28 días de VFC, sueño y ACWR con una etiqueta informativa, sin alertas.

## Historial de rutinas
- Se alimenta de workout_history (Supabase) vía GET /api/history (DESC por created_at, sin caché); la fecha se guarda con el día de Europe/Madrid.
- Cada envío al reloj (POST /api/workouts/sync) registra una fila con metrics.origen = "reloj"; las filas del reloj se excluyen de last_record, recent_history y de la comprobación del cron diario.
- El frontend recarga el historial al abrir Métricas, al abrir el desplegable y tras generar o enviar una rutina.
