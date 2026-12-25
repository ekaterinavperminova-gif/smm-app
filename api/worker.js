const encoder = new TextEncoder();
const hex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");

function cors(origin) {
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Telegram-Init-Data",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}

function json(data, status, origin) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { "Content-Type": "application/json; charset=utf-8", ...cors(origin) },
  });
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function validateInitData(raw, env) {
  if (typeof raw !== "string" || !raw || raw.length > 8192) return false;
  const params = new URLSearchParams(raw);
  const receivedHash = params.get("hash");
  const userRaw = params.get("user");
  const authDate = Number(params.get("auth_date"));
  if (!receivedHash || !userRaw || !Number.isInteger(authDate)) return false;
  const now = Math.floor(Date.now() / 1000);
  if (authDate > now + 60 || now - authDate > 86400) return false;

  const entries = [];
  for (const [key, value] of params.entries()) {
    if (key !== "hash") entries.push(`${key}=${value}`);
  }
  entries.sort();
  const checkString = entries.join("\n");
  const sourceKey = await crypto.subtle.importKey(
    "raw", encoder.encode("WebAppData"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const secret = await crypto.subtle.sign("HMAC", sourceKey, encoder.encode(env.BOT_TOKEN));
  const dataKey = await crypto.subtle.importKey(
    "raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const expectedHash = hex(await crypto.subtle.sign("HMAC", dataKey, encoder.encode(checkString)));
  if (!safeEqual(expectedHash, receivedHash.toLowerCase())) return false;
  try {
    const user = JSON.parse(userRaw);
    return String(user.id) === String(env.OWNER_ID);
  } catch {
    return false;
  }
}

async function validatePoller(request, env) {
  const supplied = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  const expected = hex(await crypto.subtle.digest("SHA-256", encoder.encode(`${env.BOT_TOKEN}|smm-actions-poll-v1`)));
  return safeEqual(supplied, expected);
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    if (request.method === "OPTIONS") {
      if (origin !== env.APP_ORIGIN) return new Response("Forbidden", { status: 403 });
      return new Response(null, { status: 204, headers: cors(origin) });
    }
    const url = new URL(request.url);
    if (url.pathname === "/health" && request.method === "GET") return json({ ok: true }, 200, "*");

    if (url.pathname === "/actions" && request.method === "POST") {
      if (origin !== env.APP_ORIGIN) return json({ error: "origin_denied" }, 403, origin || env.APP_ORIGIN);
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad_json" }, 400, origin); }
      if (!(await validateInitData(body.initData, env))) return json({ error: "unauthorized" }, 401, origin);
      if (!(["mark_shot", "mark_published"].includes(body.action)) || typeof body.code !== "string" || !/^[A-Za-z0-9_-]{8,40}$/.test(body.code)) {
        return json({ error: "bad_action" }, 400, origin);
      }

      const existing = await env.DB.prepare(
        "SELECT id, status FROM content_actions WHERE code=? AND action=? AND status IN ('pending','done') ORDER BY created_at DESC LIMIT 1"
      ).bind(body.code, body.action).first();
      if (existing) return json({ ok: true, id: existing.id, status: existing.status }, 200, origin);

      const id = crypto.randomUUID();
      await env.DB.prepare(
        "INSERT INTO content_actions(id,code,action,status,created_at) VALUES (?,?,?,'pending',?)"
      ).bind(id, body.code, body.action, Math.floor(Date.now() / 1000)).run();
      return json({ ok: true, id, status: "pending" }, 202, origin);
    }

    if (url.pathname === "/actions/status" && request.method === "POST") {
      if (origin !== env.APP_ORIGIN) return json({ error: "origin_denied" }, 403, origin || env.APP_ORIGIN);
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad_json" }, 400, origin); }
      if (!(await validateInitData(body.initData, env))) return json({ error: "unauthorized" }, 401, origin);
      if (typeof body.id !== "string" || !/^[0-9a-f-]{36}$/i.test(body.id)) return json({ error: "bad_id" }, 400, origin);
      const row = await env.DB.prepare("SELECT status,error FROM content_actions WHERE id=?").bind(body.id).first();
      return row ? json({ status: row.status, error: row.error || null }, 200, origin) : json({ error: "not_found" }, 404, origin);
    }

    if (url.pathname === "/actions/pending" && request.method === "GET") {
      if (!(await validatePoller(request, env))) return json({ error: "unauthorized" }, 401, "*");
      const rows = await env.DB.prepare(
        "SELECT id,code,action FROM content_actions WHERE status='pending' ORDER BY created_at LIMIT 10"
      ).all();
      return json({ actions: rows.results || [] }, 200, "*");
    }

    if (url.pathname === "/actions/ack" && request.method === "POST") {
      if (!(await validatePoller(request, env))) return json({ error: "unauthorized" }, 401, "*");
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad_json" }, 400, "*"); }
      if (typeof body.id !== "string" || !/^[0-9a-f-]{36}$/i.test(body.id) || !["done", "failed"].includes(body.status)) {
        return json({ error: "bad_ack" }, 400, "*");
      }
      await env.DB.prepare(
        "UPDATE content_actions SET status=?, processed_at=?, error=? WHERE id=? AND status='pending'"
      ).bind(body.status, Math.floor(Date.now() / 1000), body.status === "failed" ? String(body.error || "failed").slice(0, 240) : null, body.id).run();
      return json({ ok: true }, 200, "*");
    }

    return json({ error: "not_found" }, 404, origin || "*");
  },
};
