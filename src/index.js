
const LEASE_SECONDS = 120;
const MAX_BATCH = 25;
const MAX_BODY_SIZE = 32 * 1024;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function safeString(value, max = 300) {
  return String(value ?? "")
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .slice(0, max);
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  const encoder = new TextEncoder();
  const aa = encoder.encode(a);
  const bb = encoder.encode(b);

  if (aa.length !== bb.length) return false;

  let diff = 0;

  for (let i = 0; i < aa.length; i++) {
    diff |= aa[i] ^ bb[i];
  }

  return diff === 0;
}

async function hmacSHA256(message, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(message)
  );

  return Array.from(new Uint8Array(signature))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function verifySaweria(request, data, secret) {
  const received = request.headers.get(
    "Saweria-Callback-Signature"
  );

  if (!received || !secret) return false;

  const message =
    String(data.version ?? "") +
    String(data.id ?? "") +
    String(data.amount_raw ?? "") +
    String(data.donator_name ?? "") +
    String(data.donator_email ?? "");

  const expected = await hmacSHA256(message, secret);

  return constantTimeEqual(
    received.trim().toLowerCase(),
    expected
  );
}

// ==========================================
// SAWERIA WEBHOOK
// POST /webhook/saweria
// ==========================================

async function handleSaweria(request, env) {
  const contentLength = Number(
    request.headers.get("Content-Length") || 0
  );

  if (contentLength > MAX_BODY_SIZE) {
    return json({ ok: false, error: "Payload too large" }, 413);
  }

  const rawBody = await request.text();

  if (rawBody.length > MAX_BODY_SIZE) {
    return json({ ok: false, error: "Payload too large" }, 413);
  }

  let data;

  try {
    data = JSON.parse(rawBody);
  } catch {
    return json({ ok: false, error: "Invalid JSON" }, 400);
  }

  if (!await verifySaweria(
    request,
    data,
    env.SAWERIA_STREAM_KEY
  )) {
    return json({ ok: false, error: "Invalid signature" }, 401);
  }

  const id = safeString(data.id, 180);
  const amount = Number(data.amount_raw);

  if (
    !id ||
    !Number.isSafeInteger(amount) ||
    amount <= 0 ||
    (data.type && data.type !== "donation")
  ) {
    return json({ ok: false, error: "Invalid donation" }, 400);
  }

  const payload = {
    id,
    amount_raw: amount,
    donator_name: safeString(
      data.donator_name || "Anonymous", 80
    ),
    message: safeString(data.message || "", 300),
    created_at: safeString(data.created_at || "", 100)
  };

  const now = Math.floor(Date.now() / 1000);

  try {
    const result = await env.DB.prepare(`
      INSERT INTO donations (
        id, payload, status, lease_token,
        lease_until, attempts, created_at, updated_at
      )
      VALUES (?, ?, 'pending', NULL, 0, 0, ?, ?)
      ON CONFLICT(id) DO NOTHING
    `).bind(
      id,
      JSON.stringify(payload),
      now,
      now
    ).run();

    return json({
      ok: true,
      accepted: true,
      duplicate: result.meta.changes === 0
    });

  } catch (error) {
    console.error("Saweria database error:", error);
    return json({
      ok: false,
      error: "Database unavailable"
    }, 503);
  }
}

// ==========================================
// ROBLOX AUTHENTICATION
// Secret Cloudflare: API_TOKEN
// ==========================================

function authorizeRoblox(request, env) {
  const configuredToken = env.API_TOKEN;

  if (
    typeof configuredToken !== "string" ||
    configuredToken.trim().length === 0
  ) {
    console.error(
      "[AUTH] API_TOKEN missing. Check Worker Secrets and environment."
    );
    return false;
  }

  const token = configuredToken.trim();

  const authorization = (
    request.headers.get("Authorization") || ""
  ).trim();

  const alternativeToken = (
    request.headers.get("X-API-Token") || ""
  ).trim();

  let suppliedToken = "";

  if (authorization) {
    const match = authorization.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      console.warn("[AUTH] Invalid Authorization format");
      return false;
    }

    suppliedToken = match[1].trim();

  } else if (alternativeToken) {
    suppliedToken = alternativeToken;

  } else {
    console.warn("[AUTH] No authentication header received");
    return false;
  }

  if (!constantTimeEqual(suppliedToken, token)) {
    console.warn("[AUTH] Token mismatch");
    return false;
  }

  return true;
}

// ==========================================
// ROBLOX PULL
// POST /api/pull
// ==========================================

async function handlePull(request, env) {
  if (!authorizeRoblox(request, env)) {
    return json({
      ok: false,
      error: "Unauthorized"
    }, 401);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: "Invalid JSON" }, 400);
  }

  const serverId = safeString(body.serverId, 100);

  if (!serverId) {
    return json({ ok: false, error: "Missing serverId" }, 400);
  }

  const limit = Math.max(
    1,
    Math.min(MAX_BATCH, Math.floor(Number(body.limit) || 10))
  );

  const now = Math.floor(Date.now() / 1000);
  const leaseUntil = now + LEASE_SECONDS;
  const leaseToken = crypto.randomUUID();

  try {
    const result = await env.DB.prepare(`
      UPDATE donations
      SET
        status = 'leased',
        lease_token = ?,
        lease_until = ?,
        updated_at = ?
      WHERE id IN (
        SELECT id
        FROM donations
        WHERE
          (status = 'pending' AND lease_until <= ?)
          OR
          (status = 'leased' AND lease_until <= ?)
        ORDER BY created_at ASC
        LIMIT ?
      )
      RETURNING id, payload
    `).bind(
      leaseToken,
      leaseUntil,
      now,
      now,
      now,
      limit
    ).all();

    const items = (result.results || []).map(row => ({
      ...JSON.parse(row.payload),
      id: row.id,
      leaseToken
    }));

    return json({
      ok: true,
      items
    });

  } catch (error) {
    console.error("Pull error:", error);
    return json({ ok: false, error: "Pull failed" }, 503);
  }
}

// ==========================================
// ROBLOX ACK
// POST /api/ack
// ==========================================

async function handleAck(request, env) {
  if (!authorizeRoblox(request, env)) {
    return json({
      ok: false,
      error: "Unauthorized"
    }, 401);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: "Invalid JSON" }, 400);
  }

  if (!Array.isArray(body.items)) {
    return json({ ok: false, error: "Invalid items" }, 400);
  }

  const items = body.items.slice(0, MAX_BATCH);
  const now = Math.floor(Date.now() / 1000);

  try {
    const statements = [];

    for (const item of items) {
      const id = safeString(item.id, 180);
      const token = safeString(item.leaseToken, 180);

      if (!id || !token) continue;

      if (item.status === "done") {
        statements.push(
          env.DB.prepare(`
            UPDATE donations
            SET
              status = 'done',
              lease_token = NULL,
              lease_until = NULL,
              updated_at = ?
            WHERE id = ?
              AND status = 'leased'
              AND lease_token = ?
          `).bind(now, id, token)
        );

      } else if (item.status === "failed") {
        statements.push(
          env.DB.prepare(`
            UPDATE donations
            SET
              status = 'pending',
              lease_token = NULL,
              lease_until = ?,
              attempts = attempts + 1,
              updated_at = ?
            WHERE id = ?
              AND status = 'leased'
              AND lease_token = ?
          `).bind(now + 15, now, id, token)
        );
      }
    }

    if (statements.length > 0) {
      await env.DB.batch(statements);
    }

    return json({
      ok: true,
      acknowledged: statements.length
    });

  } catch (error) {
    console.error("ACK error:", error);
    return json({ ok: false, error: "ACK failed" }, 503);
  }
}

// ==========================================
// MAIN ROUTER
// ==========================================

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/") {
      return json({
        ok: true,
        service: "Cenz Donate Saweria Backend",
        status: "online"
      });
    }

    if (
      request.method === "POST" &&
      path === "/webhook/saweria"
    ) {
      return handleSaweria(request, env);
    }

    if (
      request.method === "POST" &&
      path === "/api/pull"
    ) {
      return handlePull(request, env);
    }

    if (
      request.method === "POST" &&
      path === "/api/ack"
    ) {
      return handleAck(request, env);
    }

    return json({
      ok: false,
      error: "Not found"
    }, 404);
  }
};
