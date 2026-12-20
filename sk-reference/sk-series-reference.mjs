// SK series reference adapter (Cloudflare Worker + D1)
// Implements the Artichoke series adapter contract (docs/SK_SERIES_SPEC.md) and the
// Firebase -> shadow account exchange. Nothing here touches SK's production Firebase alone:
// the Worker verifies Firebase ID tokens with Google's public JWK endpoint and creates
// shadow accounts with a server-generated random password (hash stored, plaintext never kept).

const enc = new TextEncoder();
const dec = new TextDecoder();
const SERIES_ID = "sk";
const TOKEN_TTL_DEFAULT = 3 * 24 * 60 * 60 * 1000;

class HttpError extends Error {
  constructor(status, code, message, details = undefined) {
    super(message || code);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", ...extra },
  });
}

const b64url = (bytes) => {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
const fromB64url = (value) => {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value)) throw new Error("Invalid base64url.");
  const bin = atob((value + "=".repeat((4 - (value.length % 4)) % 4)).replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const randomBytes = (n) => { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; };
const sha256 = async (v) => new Uint8Array(await crypto.subtle.digest("SHA-256", typeof v === "string" ? enc.encode(v) : v));
const sha256Hex = async (v) => hex(await sha256(v));
const timingSafeEqual = (a, b) => {
  const aa = typeof a === "string" ? enc.encode(a) : a;
  const bb = typeof b === "string" ? enc.encode(b) : b;
  if (!aa || !bb || aa.length !== bb.length) return false;
  let d = 0;
  for (let i = 0; i < aa.length; i++) d |= aa[i] ^ bb[i];
  return d === 0;
};
async function hmac(secret, value) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(value)));
}
async function derivePbkdf2(password, salt, iterations, hash) {
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash }, baseKey, 256));
}

function normalizeId(value) {
  if (typeof value !== "string") throw new HttpError(400, "invalid_id", "ID is required.");
  const id = value.trim().toLowerCase();
  if (id.length < 1 || id.length > 64 || !/^[a-z0-9._~!$&'()*+,;=:@%-]+$/.test(id)) throw new HttpError(400, "invalid_id", "ID is invalid.");
  return id;
}

// ---------------------------------------------------------------------------
// Firebase ID token verification (RS256 via Google JWK endpoint)
// ---------------------------------------------------------------------------

const jwkCache = { keys: new Map(), expiresAt: 0 };

async function getFirebaseKeys(env) {
  const now = Date.now();
  if (jwkCache.keys.size > 0 && now < jwkCache.expiresAt) return jwkCache.keys;
  const url = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
  const res = await fetch(url);
  if (!res.ok) throw new HttpError(503, "firebase_jwk_unavailable", "Could not fetch Firebase public keys.");
  const data = await res.json();
  const maxAge = /max-age=(\d+)/.exec(res.headers.get("cache-control") || "");
  jwkCache.expiresAt = now + Math.min(Number(maxAge?.[1] || 3600), 24 * 3600) * 1000;
  jwkCache.keys = new Map();
  for (const jwk of data.keys || []) {
    try {
      const key = await crypto.subtle.importKey("jwk", { ...jwk, alg: "RS256", use: "sig" }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      jwkCache.keys.set(jwk.kid, key);
    } catch { /* skip unusable key */ }
  }
  return jwkCache.keys;
}

export async function verifyFirebaseIdToken(idToken, projectId) {
  if (typeof idToken !== "string") throw new HttpError(401, "firebase_token_invalid", "idToken is required.");
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new HttpError(401, "firebase_token_invalid", "Malformed ID token.");
  let header, payload;
  try {
    header = JSON.parse(dec.decode(fromB64url(parts[0])));
    payload = JSON.parse(dec.decode(fromB64url(parts[1])));
  } catch { throw new HttpError(401, "firebase_token_invalid", "Malformed ID token."); }
  if (header.alg !== "RS256") throw new HttpError(401, "firebase_token_invalid", "Unsupported token algorithm.");
  const keys = await getFirebaseKeys({ FIREBASE_PROJECT_ID: projectId });
  const key = keys.get(header.kid);
  if (!key) throw new HttpError(401, "firebase_token_invalid", "Unknown signing key.");
  const signed = enc.encode(`${parts[0]}.${parts[1]}`);
  const ok = await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, fromB64url(parts[2]), signed);
  if (!ok) throw new HttpError(401, "firebase_token_invalid", "Invalid token signature.");
  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.aud !== projectId) throw new HttpError(401, "firebase_token_invalid", "Wrong audience.");
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) throw new HttpError(401, "firebase_token_invalid", "Wrong issuer.");
  if (!(typeof payload.exp === "number" && payload.exp > nowSec)) throw new HttpError(401, "firebase_token_expired", "Token expired.");
  if (!(typeof payload.iat === "number" && payload.iat <= nowSec + 60)) throw new HttpError(401, "firebase_token_invalid", "Bad issued-at.");
  if (typeof payload.sub !== "string" || !payload.sub.trim()) throw new HttpError(401, "firebase_token_invalid", "Missing subject.");
  return { uid: payload.sub, email: payload.email || null, name: payload.name || null };
}

// ---------------------------------------------------------------------------
// Shadow accounts
// ---------------------------------------------------------------------------

async function createShadowPasswordHash() {
  const randomPassword = b64url(randomBytes(48)); // never stored in plaintext, never returned
  const salt = randomBytes(16);
  const iterations = 100000;
  const digest = await derivePbkdf2(randomPassword, salt, iterations, "SHA-256");
  return `pbkdf2_sha256$${iterations}$${b64url(salt)}$${b64url(digest)}`;
}

async function handleShadowFromFirebase(request, env) {
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (origin && !allowed.includes(origin.toLowerCase())) throw new HttpError(403, "origin_not_allowed", "Origin is not allowed.");
  let body;
  try { body = await request.json(); } catch { throw new HttpError(400, "invalid_json", "Invalid JSON."); }
  if (!env.FIREBASE_PROJECT_ID) throw new HttpError(503, "firebase_not_configured", "FIREBASE_PROJECT_ID is missing.");
  const user = await verifyFirebaseIdToken(body.idToken, env.FIREBASE_PROJECT_ID);
  const shadowId = normalizeId(user.uid);
  const now = Date.now();
  const existing = await env.DB.prepare("SELECT id FROM shadow_accounts WHERE id = ? LIMIT 1").bind(shadowId).first();
  let created = false;
  if (!existing) {
    const pwHash = await createShadowPasswordHash();
    try {
      await env.DB.prepare("INSERT INTO shadow_accounts (id, firebase_uid, pw_hash, created_at, last_login_at) VALUES (?,?,?,?,?)")
        .bind(shadowId, user.uid, pwHash, now, now).run();
      created = true;
    } catch (e) {
      // concurrent creation: row now exists
      const again = await env.DB.prepare("SELECT id FROM shadow_accounts WHERE id = ? LIMIT 1").bind(shadowId).first();
      if (!again) throw e;
    }
  } else {
    await env.DB.prepare("UPDATE shadow_accounts SET last_login_at = ? WHERE id = ?").bind(now, shadowId).run();
  }
  return json({
    ok: true, shadow_id: shadowId, created, login_option: "firebase",
    next: "sign_out_firebase_and_use_shadow_id",
  }, created ? 201 : 200, origin ? { "Access-Control-Allow-Origin": origin, Vary: "Origin" } : {});
}

// ---------------------------------------------------------------------------
// Artichoke series adapter endpoints
// ---------------------------------------------------------------------------

function seriesSecret(env) {
  const per = env[`SERIES_SECRET_${SERIES_ID.toUpperCase()}`];
  if (typeof per === "string" && per.length >= 32) return per;
  if (typeof env.SERIES_AUTH_SECRET === "string" && env.SERIES_AUTH_SECRET.length >= 32) return env.SERIES_AUTH_SECRET;
  return null;
}

async function verifyArtichokeRequest(request, env, url, bodyText) {
  const secret = seriesSecret(env);
  if (!secret) throw new HttpError(503, "series_auth_unavailable", "SERIES_AUTH_SECRET is not configured.");
  const ts = request.headers.get("X-Artichoke-Timestamp") || "";
  const sig = request.headers.get("X-Artichoke-Signature") || "";
  if (!/^\d{10,16}$/.test(ts) || !/^[0-9a-f]{64}$/.test(sig)) throw new HttpError(401, "series_auth_required", "Artichoke signature headers are required.");
  const tolerance = Number(env.SERIES_TIMESTAMP_TOLERANCE_MS) || 300000;
  if (Math.abs(Date.now() - Number(ts)) > tolerance) throw new HttpError(401, "series_auth_expired", "Timestamp outside the allowed window.");
  const expected = hex(await hmac(secret, `${ts}\n${request.method.toUpperCase()}\n${url.pathname}${url.search}\n${bodyText}`));
  if (!timingSafeEqual(expected, sig)) throw new HttpError(401, "series_auth_invalid", "Signature is invalid.");
}

async function storageKeyBytes(env) {
  if (typeof env.STORAGE_MASTER_KEY !== "string" || env.STORAGE_MASTER_KEY.length < 32) throw new HttpError(500, "storage_key_missing", "STORAGE_MASTER_KEY is not configured.");
  try { const b = fromB64url(env.STORAGE_MASTER_KEY); if (b.length === 32) return b; } catch { /* fallthrough */ }
  return sha256(env.STORAGE_MASTER_KEY);
}

async function putStorage(env, userId, path, value) {
  const key = await crypto.subtle.importKey("raw", await storageKeyBytes(env), { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = randomBytes(12);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(`artichoke-storage\0${userId}\0${path}`), tagLength: 128 }, key, enc.encode(value)));
  const packed = new Uint8Array(12 + ct.length);
  packed.set(iv, 0); packed.set(ct, 12);
  const ciphertext = "v1." + b64url(packed);
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO artichoke_storage (user_id, path, value_ciphertext, value_chars, created_at, updated_at) VALUES (?,?,?,?,?,?) " +
    "ON CONFLICT(user_id, path) DO UPDATE SET value_ciphertext=excluded.value_ciphertext, value_chars=excluded.value_chars, updated_at=excluded.updated_at"
  ).bind(userId, path, ciphertext, value.length, now, now).run();
  return now;
}

async function getStorage(env, userId, path) {
  const row = await env.DB.prepare("SELECT * FROM artichoke_storage WHERE user_id = ? AND path = ? LIMIT 1").bind(userId, path).first();
  if (!row) return null;
  const packed = fromB64url(row.value_ciphertext.replace(/^v1\./, ""));
  const key = await crypto.subtle.importKey("raw", await storageKeyBytes(env), { name: "AES-GCM" }, false, ["decrypt"]);
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: packed.subarray(0, 12), additionalData: enc.encode(`artichoke-storage\0${userId}\0${path}`), tagLength: 128 }, key, packed.subarray(12));
    return { ...row, value: dec.decode(pt) };
  } catch {
    throw new HttpError(500, "stored_value_decrypt_failed", "Stored value could not be decrypted.");
  }
}

function validatePath(p) {
  if (typeof p !== "string" || p.length < 1 || p.length > 500 || !/^[A-Za-z0-9._~\-/:]+$/.test(p) || p.includes("..")) throw new HttpError(400, "invalid_path", "Invalid path.");
  return p;
}

async function handleVerify(env, body) {
  const id = normalizeId(body.id);
  const mode = String(body.mode || "passkey");
  const tokenId = String(body.token_id || "");
  const tokenHash = String(body.token_hash || "");
  if (!tokenId || !/^[0-9a-f]{64}$/.test(tokenHash)) throw new HttpError(400, "invalid_token_payload", "token_id and token_hash are required.");
  const now = Date.now();
  const existing = await env.DB.prepare("SELECT token_id, user_id, token_hash, status FROM artichoke_tokens WHERE token_id = ? LIMIT 1").bind(tokenId).first();
  if (existing) {
    if (existing.user_id !== id || existing.token_hash !== tokenHash) throw new HttpError(409, "token_conflict", "token_id conflict.");
    if (existing.status === "revoked") throw new HttpError(409, "token_revoked", "Token has been revoked.");
  } else {
    await env.DB.prepare("INSERT INTO artichoke_tokens (token_id, user_id, series_id, token_hash, issued_at, expires_at, status, created_at) VALUES (?,?,?,?,?,?,'pending',?)")
      .bind(tokenId, id, SERIES_ID, tokenHash, Number(body.issued_at) || now, Number(body.expires_at) || now + TOKEN_TTL_DEFAULT, now).run();
  }
  const account = await env.DB.prepare("SELECT id FROM shadow_accounts WHERE id = ? LIMIT 1").bind(id).first();
  // Shadow accounts use a server-random password that nobody knows, so password login is not offered here.
  // Login verification relies on Artichoke's verified passkey assertion (mode 'passkey'), or Firebase exchange.
  const passkeyOk = mode === "passkey" ? !!(body.passkey && body.passkey.verified === true) : false;
  if (!account || !passkeyOk) {
    await env.DB.prepare("DELETE FROM artichoke_tokens WHERE token_id = ? AND status = 'pending'").bind(tokenId).run();
    throw new HttpError(401, "invalid_credentials", "ID or credentials are incorrect.");
  }
  await env.DB.prepare("UPDATE artichoke_tokens SET status = 'active' WHERE token_id = ? AND status = 'pending'").bind(tokenId).run();
  return json({ ok: true, verified: true, user: { id }, token_id: tokenId });
}

async function handleStoreTokenHash(env, body) {
  const id = normalizeId(body.id);
  const tokenId = String(body.token_id || "");
  const tokenHash = String(body.token_hash || "");
  if (!tokenId || !/^[0-9a-f]{64}$/.test(tokenHash)) throw new HttpError(400, "invalid_token_payload", "token_id and token_hash are required.");
  const now = Date.now();
  const existing = await env.DB.prepare("SELECT token_id, status FROM artichoke_tokens WHERE token_id = ? LIMIT 1").bind(tokenId).first();
  if (existing && existing.status === "revoked") throw new HttpError(409, "token_revoked", "Token has been revoked.");
  if (!existing) {
    await env.DB.prepare("INSERT INTO artichoke_tokens (token_id, user_id, series_id, token_hash, issued_at, expires_at, status, created_at) VALUES (?,?,?,?,?,?,'pending',?)")
      .bind(tokenId, id, SERIES_ID, tokenHash, Number(body.issued_at) || now, Number(body.expires_at) || now + TOKEN_TTL_DEFAULT, now).run();
  } else {
    await env.DB.prepare("UPDATE artichoke_tokens SET user_id=?, token_hash=?, issued_at=?, expires_at=? WHERE token_id=? AND status != 'revoked'")
      .bind(id, tokenHash, Number(body.issued_at) || now, Number(body.expires_at) || now + TOKEN_TTL_DEFAULT, tokenId).run();
  }
  await env.DB.prepare("UPDATE artichoke_tokens SET status='active' WHERE token_id = ? AND status = 'pending'").bind(tokenId).run();
  return json({ ok: true, stored: true, token_id: tokenId, status: "active" });
}

async function handleRevoke(env, body) {
  const id = normalizeId(body.id);
  const tokenId = typeof body.token_id === "string" ? body.token_id : "";
  const tokenHash = typeof body.token_hash === "string" ? body.token_hash : "";
  if (!tokenId && !tokenHash) throw new HttpError(400, "invalid_token_payload", "token_id or token_hash is required.");
  const now = Date.now();
  let res;
  if (tokenId && tokenHash) res = await env.DB.prepare("UPDATE artichoke_tokens SET status='revoked', revoked_at=? WHERE user_id=? AND status != 'revoked' AND token_id=? AND token_hash=?").bind(now, id, tokenId, tokenHash).run();
  else if (tokenId) res = await env.DB.prepare("UPDATE artichoke_tokens SET status='revoked', revoked_at=? WHERE user_id=? AND status != 'revoked' AND token_id=?").bind(now, id, tokenId).run();
  else res = await env.DB.prepare("UPDATE artichoke_tokens SET status='revoked', revoked_at=? WHERE user_id=? AND status != 'revoked' AND token_hash=?").bind(now, id, tokenHash).run();
  return json({ ok: true, revoked: Number(res?.meta?.changes || 0), id, token_id: tokenId || undefined, token_hash: tokenHash || undefined });
}

async function executeRequest(env, userId, request) {
  const method = String(request?.method || "GET").toUpperCase();
  const path = String(request?.path || "");
  const body = request?.body && typeof request.body === "object" ? request.body : {};
  const query = request?.query && typeof request.query === "object" ? request.query : {};
  if (path === "/v1/storage/list") {
    const prefix = typeof body.prefix === "string" ? body.prefix : (typeof query.prefix === "string" ? query.prefix : "");
    const rows = await env.DB.prepare("SELECT path, value_chars, created_at, updated_at FROM artichoke_storage WHERE user_id = ? AND path LIKE ? ESCAPE '\\' ORDER BY path LIMIT 1000")
      .bind(userId, prefix.replace(/[\\%_]/g, (m) => "\\" + m) + "%").all();
    return { status: 200, body: { ok: true, prefix, items: rows.results || [] } };
  }
  if (path === "/v1/storage/get") {
    const p = validatePath(typeof body.path === "string" ? body.path : query.path);
    const row = await getStorage(env, userId, p);
    if (!row) return { status: 404, body: { ok: false, error: { code: "not_found", message: "Path not found." } } };
    return { status: 200, body: { ok: true, path: row.path, value: row.value, value_chars: row.value_chars, created_at: row.created_at, updated_at: row.updated_at } };
  }
  if (path === "/v1/storage/put") {
    if (method !== "PUT" && method !== "POST") return { status: 405, body: { ok: false, error: { code: "method_not_allowed", message: "Use PUT." } } };
    const p = validatePath(body.path);
    if (body.value === undefined) return { status: 400, body: { ok: false, error: { code: "value_required", message: "value is required." } } };
    const value = typeof body.value === "string" ? body.value : JSON.stringify(body.value);
    if (value.length > 100000) return { status: 413, body: { ok: false, error: { code: "value_too_large", message: "value too large." } } };
    const updatedAt = await putStorage(env, userId, p, value);
    return { status: 200, body: { ok: true, path: p, stored: true, updated_at: updatedAt } };
  }
  if (path === "/v1/storage/delete") {
    const p = validatePath(typeof body.path === "string" ? body.path : query.path);
    const res = await env.DB.prepare("DELETE FROM artichoke_storage WHERE user_id = ? AND path = ?").bind(userId, p).run();
    return { status: 200, body: { ok: true, path: p, deleted: Number(res?.meta?.changes || 0) > 0 } };
  }
  // SK series has no legacy 0F8 encrypted domains; data lives in its own Firebase. /v1/migrate is a no-op here.
  if (path === "/v1/migrate") return { status: 200, body: { ok: true, migrated: true, migrated_at: Date.now(), domains_count: 0, domains: {}, skipped_legacy_keys: [], failed_keys: [], new_storage: { copied_paths: [] } } };
  return { status: 404, body: { ok: false, error: { code: "unsupported_request", message: "Unsupported request path." } } };
}

async function handleData(env, body) {
  const id = normalizeId(body.id);
  const tokenId = String(body.token_id || "");
  const rawToken = typeof body.token === "string" ? body.token : "";
  const requestId = String(body.request_id || "");
  if (!/^[A-Za-z0-9_-]{8,80}$/.test(requestId)) throw new HttpError(400, "invalid_request_id", "Invalid request_id.");
  if (!tokenId || !rawToken) throw new HttpError(400, "invalid_token_payload", "token_id and token are required.");
  const rec = await env.DB.prepare("SELECT * FROM artichoke_tokens WHERE token_id = ? AND user_id = ? LIMIT 1").bind(tokenId, id).first();
  if (!rec) throw new HttpError(401, "token_invalid", "Token is unknown.");
  if (rec.status === "revoked") throw new HttpError(401, "token_revoked", "Token has been revoked.");
  if (rec.status !== "active") throw new HttpError(401, "token_invalid", "Token is not active.");
  const now = Date.now();
  if (Number(rec.expires_at) <= now) {
    await env.DB.prepare("UPDATE artichoke_tokens SET status='expired' WHERE token_id=? AND status='active'").bind(tokenId).run();
    throw new HttpError(401, "token_expired", "Token has expired.");
  }
  if (!timingSafeEqual(await sha256Hex(rawToken), rec.token_hash)) throw new HttpError(401, "token_invalid", "Token hash mismatch.");

  // request_id dedup keeps only a tiny summary ({ dedup, status, ok }) and response_status —
  // never the response body or decrypted data. Rows older than 24h are swept on the next request.
  try { await env.DB.prepare("DELETE FROM artichoke_request_dedup WHERE created_at < ?").bind(now - 24 * 60 * 60 * 1000).run(); } catch { /* ignore */ }
  const existing = await env.DB.prepare("SELECT user_id, status, response_json, response_status FROM artichoke_request_dedup WHERE request_id = ? LIMIT 1").bind(requestId).first();
  if (existing) {
    if (existing.user_id !== id) throw new HttpError(409, "request_id_conflict", "request_id conflict.");
    if (existing.status === "done") {
      let meta = null;
      try { meta = existing.response_json ? JSON.parse(existing.response_json) : null; } catch { meta = null; }
      return json({ ok: !!(meta && meta.ok === true), request_id: requestId, dedup: true, replayed: true, status: Number(existing.response_status ?? (meta && meta.status)) || 200 }, 200);
    }
    throw new HttpError(409, "request_in_progress", "Retry later.");
  }
  await env.DB.prepare("INSERT INTO artichoke_request_dedup (request_id, user_id, token_id, status, created_at) VALUES (?,?,?,'processing',?)").bind(requestId, id, tokenId, now).run();
  try {
    const result = await executeRequest(env, id, body.request);
    const outcome = { ok: true, request_id: requestId, status: result.status, data: result.body };
    const meta = JSON.stringify({ dedup: true, status: result.status, ok: true });
    await env.DB.prepare("UPDATE artichoke_request_dedup SET status='done', response_json=?, response_status=? WHERE request_id=?").bind(meta, result.status, requestId).run();
    return json(outcome, 200);
  } catch (error) {
    await env.DB.prepare("DELETE FROM artichoke_request_dedup WHERE request_id = ?").bind(requestId).run();
    throw error;
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = request.method.toUpperCase();
    try {
      if (method === "OPTIONS") {
        const origin = request.headers.get("Origin");
        return new Response(null, { status: 204, headers: origin ? { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "POST, OPTIONS", "Access-Control-Allow-Headers": "Content-Type" } : {} });
      }
      if (method === "GET" && path === "/health") {
        return json({ ok: !!env.DB, service: "sk-series-adapter", series_id: SERIES_ID, bindings: { db: !!env.DB }, secretsConfigured: { seriesAuthSecret: !!seriesSecret(env), storageMasterKey: typeof env.STORAGE_MASTER_KEY === "string" && env.STORAGE_MASTER_KEY.length >= 32 }, firebaseProjectConfigured: !!env.FIREBASE_PROJECT_ID });
      }
      if (method === "POST" && path === "/v1/shadow/from-firebase") return await handleShadowFromFirebase(request, env);
      if (method === "POST" && path === "/v1/shadow/login") return await handleShadowFromFirebase(request, env);
      if (method === "GET" && path === "/v1/artichoke/health") {
        return json({ ok: !!(env.DB && seriesSecret(env) && env.STORAGE_MASTER_KEY), service: "sk-series-adapter", bindings: { db: !!env.DB }, secretsConfigured: { seriesAuthSecret: !!seriesSecret(env), storageMasterKey: typeof env.STORAGE_MASTER_KEY === "string" && env.STORAGE_MASTER_KEY.length >= 32 } });
      }
      if (path.startsWith("/v1/artichoke/")) {
        if (method !== "POST") throw new HttpError(405, "method_not_allowed", "POST is required.");
        if (!env.DB) throw new HttpError(500, "db_missing", "D1 binding DB is missing.");
        const bodyText = await request.text();
        if (bodyText.length > 400000) throw new HttpError(413, "request_too_large", "Request body is too large.");
        await verifyArtichokeRequest(request, env, url, bodyText);
        let body;
        try { body = bodyText ? JSON.parse(bodyText) : {}; } catch { throw new HttpError(400, "invalid_json", "Invalid JSON."); }
        if (path === "/v1/artichoke/verify") return await handleVerify(env, body);
        if (path === "/v1/artichoke/store-token-hash") return await handleStoreTokenHash(env, body);
        if (path === "/v1/artichoke/data") return await handleData(env, body);
        if (path === "/v1/artichoke/revoke") return await handleRevoke(env, body);
        throw new HttpError(404, "not_found", "Endpoint not found.");
      }
      throw new HttpError(404, "not_found", "Endpoint not found.");
    } catch (error) {
      if (error instanceof HttpError) {
        return json({ ok: false, error: { code: error.code, message: error.message, ...(error.details || {}) } }, error.status);
      }
      console.error("[sk-series-adapter] request_failed", error instanceof Error ? error.stack || error.message : String(error));
      return json({ ok: false, error: { code: "internal_error", message: "Internal server error." } }, 500);
    }
  },
};
