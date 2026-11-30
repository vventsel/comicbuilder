// Прокси для Wiro на Cloudflare Workers.
// Нужен, только если Wiro не принимает запросы прямо из браузера.
// Ключи хранятся в настройках воркера, а не в приложении:
//   WIRO_KEY     — API key проекта Wiro
//   WIRO_SECRET  — API secret (только для проекта с подписью)
//   ALLOW_ORIGIN — адрес приложения, например https://vventsel.github.io
// В приложении в настройках Wiro укажите адрес воркера в поле «Адрес прокси».

export default {
  async fetch(req, env) {
    const origin = env.ALLOW_ORIGIN || "*";
    const cors = {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Max-Age": "86400",
    };
    if (req.method === "OPTIONS") return new Response(null, { headers: cors });
    const url = new URL(req.url);

    // Скачивание готовой картинки: /file?u=https://cdn.wiro.ai/...
    if (url.pathname === "/file") {
      const u = url.searchParams.get("u") || "";
      if (!/^https:\/\/([a-z0-9-]+\.)*wiro\.ai\//.test(u)) return new Response("bad url", { status: 400, headers: cors });
      const r = await fetch(u);
      return new Response(r.body, { status: r.status, headers: { ...cors, "Content-Type": r.headers.get("Content-Type") || "image/jpeg" } });
    }

    if (req.method !== "POST" || !/^\/(Run\/[\w.-]+\/[\w.-]+|Task\/Detail)$/.test(url.pathname)) {
      return new Response("not found", { status: 404, headers: cors });
    }
    const headers = { "x-api-key": env.WIRO_KEY };
    const ct = req.headers.get("Content-Type");
    if (ct) headers["Content-Type"] = ct;
    if (env.WIRO_SECRET) {
      const nonce = String(Date.now());
      const enc = new TextEncoder();
      const key = await crypto.subtle.importKey("raw", enc.encode(env.WIRO_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const sig = await crypto.subtle.sign("HMAC", key, enc.encode(env.WIRO_SECRET + nonce));
      headers["x-nonce"] = nonce;
      headers["x-signature"] = [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    const r = await fetch("https://api.wiro.ai/v1" + url.pathname, { method: "POST", headers, body: await req.arrayBuffer() });
    return new Response(r.body, { status: r.status, headers: { ...cors, "Content-Type": "application/json" } });
  },
};
