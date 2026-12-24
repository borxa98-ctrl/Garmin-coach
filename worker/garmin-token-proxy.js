const TOKEN_URL = "https://personal.connectapi.garmin.com/personalapitoken-service/personal-api/personal-api-key/token";
const KEY_RE = /^ApiKey \S{16,512}$/;
const PASS = new Set([200, 400, 401, 403, 429]);
const TIMEOUT_MS = 20000;
const MAX_BODY = 4096;

async function digest(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

async function safeEqual(a, b) {
  const [x, y] = await Promise.all([digest(a), digest(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

function reply(status, text, extra, cors) {
  return new Response(text, {
    status,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...cors,
      ...extra,
    },
  });
}

export default {
  async fetch(request, env) {
    const cors = {};
    const origin = request.headers.get("Origin");
    if (env.ALLOWED_ORIGIN && origin && origin === env.ALLOWED_ORIGIN) {
      cors["Access-Control-Allow-Origin"] = origin;
      cors["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-Proxy-Secret";
      cors["Access-Control-Allow-Methods"] = "POST, OPTIONS";
      cors["Vary"] = "Origin";
    }
    const own = { "X-Proxy-Error": "1" };
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (request.method !== "POST") return reply(405, "Method not allowed", { ...own, Allow: "POST, OPTIONS" }, cors);
    if (!env.PROXY_SECRET) return reply(503, "Proxy not configured", own, cors);
    const given = request.headers.get("X-Proxy-Secret") || "";
    if (!(await safeEqual(given, env.PROXY_SECRET))) return reply(401, "Unauthorized", own, cors);
    const length = parseInt(request.headers.get("Content-Length") || "0", 10);
    if (length > 1024) return reply(413, "Payload too large", own, cors);
    const auth = request.headers.get("Authorization") || "";
    if (!KEY_RE.test(auth)) return reply(400, "Missing or malformed ApiKey", own, cors);
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
    let upstream;
    try {
      upstream = await fetch(TOKEN_URL, {
        method: "POST",
        headers: { Authorization: auth, Accept: "*/*" },
        redirect: "manual",
        signal: ctl.signal,
      });
    } catch (e) {
      clearTimeout(timer);
      return reply(e && e.name === "AbortError" ? 504 : 502, "Upstream unavailable", own, cors);
    }
    let text = "";
    try {
      text = (await upstream.text()).slice(0, MAX_BODY);
    } catch (e) {
      clearTimeout(timer);
      return reply(502, "Upstream unavailable", own, cors);
    }
    clearTimeout(timer);
    if (!PASS.has(upstream.status)) return reply(502, "Upstream error " + upstream.status, {}, cors);
    const extra = {};
    const retry = upstream.headers.get("Retry-After");
    if (retry && /^\d{1,7}$/.test(retry)) extra["Retry-After"] = retry;
    return reply(upstream.status, text, extra, cors);
  },
};
