// Серверная прослойка между приложением и Wiro (Netlify Functions).
// Переменные окружения сайта в Netlify:
//   WIRO_KEY      API key проекта Wiro
//   WIRO_SECRET   API secret (если проект с подписью)
//   APP_PASSWORD  пароль приложения, чтобы чужие не тратили ваш баланс
import crypto from "node:crypto";

const env = (k) => (globalThis.Netlify?.env?.get(k) ?? process.env[k] ?? "").trim();

export default async (req) => {
  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/api\/wiro/, "");
  const pass = env("APP_PASSWORD");
  if (pass && req.headers.get("x-app-pass") !== pass) {
    return Response.json({ result: false, errors: [{ message: "Неверный пароль приложения" }] }, { status: 401 });
  }

  if (path === "/file") {
    const u = url.searchParams.get("u") || "";
    if (!/^https:\/\/([a-z0-9-]+\.)*wiro\.ai\//.test(u)) return new Response("bad url", { status: 400 });
    const r = await fetch(u);
    return new Response(r.body, { status: r.status, headers: { "Content-Type": r.headers.get("Content-Type") || "image/jpeg", "Cache-Control": "private, max-age=3600" } });
  }

  if (req.method !== "POST" || !/^\/(Run\/[\w.-]+\/[\w.-]+|Task\/Detail)$/.test(path)) {
    return new Response("not found", { status: 404 });
  }
  const key = env("WIRO_KEY");
  if (!key) return Response.json({ result: false, errors: [{ message: "На сервере не задан WIRO_KEY. Добавьте переменную в Netlify и перезапустите деплой" }] }, { status: 500 });
  const headers = { "x-api-key": key };
  const ct = req.headers.get("Content-Type");
  if (ct) headers["Content-Type"] = ct;
  const secret = env("WIRO_SECRET");
  if (secret) {
    const nonce = String(Date.now());
    headers["x-nonce"] = nonce;
    headers["x-signature"] = crypto.createHmac("sha256", key).update(secret + nonce).digest("hex");
  }
  let r;
  try {
    r = await fetch("https://api.wiro.ai/v1" + path, { method: "POST", headers, body: await req.arrayBuffer() });
  } catch (e) {
    console.log("wiro fetch failed", path, String(e));
    return Response.json({ result: false, errors: [{ message: "Сервер не достучался до Wiro: " + String(e).slice(0, 200) }] }, { status: 502 });
  }
  const text = await r.text();
  if (!r.ok) console.log("wiro error", path, r.status, text.slice(0, 500));
  let body = text;
  try { JSON.parse(text); } catch { body = JSON.stringify({ result: false, errors: [{ message: `Wiro HTTP ${r.status}: ${text.slice(0, 300)}` }] }); }
  return new Response(body, { status: r.status, headers: { "Content-Type": "application/json" } });
};

export const config = { path: "/api/wiro/*" };
