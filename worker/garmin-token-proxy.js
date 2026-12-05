const TOKEN_URL = "https://personal.connectapi.garmin.com/personalapitoken-service/personal-api/personal-api-key/token";

export default {
  async fetch(request, env) {
    const cors = {
      "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "*",
      "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Proxy-Secret",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
    };
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (request.method !== "POST") return new Response("Method not allowed", { status: 405, headers: cors });
    if (env.PROXY_SECRET && request.headers.get("X-Proxy-Secret") !== env.PROXY_SECRET && !env.ALLOW_BROWSER) {
      return new Response("Unauthorized", { status: 401, headers: cors });
    }
    const auth = request.headers.get("Authorization") || "";
    if (!auth.startsWith("ApiKey ")) return new Response("Missing ApiKey", { status: 400, headers: cors });
    const upstream = await fetch(TOKEN_URL, { method: "POST", headers: { Authorization: auth, Accept: "*/*" } });
    return new Response(await upstream.text(), {
      status: upstream.status,
      headers: { ...cors, "Content-Type": "text/plain; charset=utf-8" },
    });
  },
};
