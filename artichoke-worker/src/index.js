// Artichoke Account — central system Cloudflare Worker
// Account: Artichoke-DG / D1 database: artichoke-account
//
// Design doc: 「Artichoke Account 設計及び思想」
//  - login 6 steps (token pending until series verification, notify all other series before reply,
//    AES-256-GCM encrypted token, client-held decrypt key never stored)
//  - token lifetime max 3 days (72h), renewal every 24h on client request,
//    old token invalid immediately, 30s retry grace only for retry of the same renewal request,
//    retry issues another new token and invalidates the previous new token immediately
//  - data access 4 steps with request_id deduplication
//  - logout steps 0-4 (expired token => client-only completion)
//  - cross-series sync: max 3 retries, degraded "own-series-only" notice,
//    admin manual recovery flag => next client request returns token_reissue_required
//  - passkey WebAuthn (register / authenticate), login modes password | passkey | both

import {
  ApiError, jsonResponse, randomBytes, bytesToBase64Url, base64UrlToBytes, bytesToHex,
  sha256Hex, hmacSha256, timingSafeEqual, encoder, decoder,
  aesGcmEncryptB64, aesGcmDecryptB64, safeJsonParse, genId, delay,
  normalizeUserId, validateRequestId, isOriginAllowed, getAllowedOrigins, requireSecretValue,
} from "./util.js";
import { verifyRegistration, verifyAssertion, buildRegistrationOptions, buildAuthenticationOptions } from "./webauthn.js";
import { LOGIN_HTML, LOGIN_JS, LOGOUT_HTML, LOGOUT_JS, PRIVACY_HTML } from "./pages.js";

export const TOKEN_TTL_MS = 3 * 24 * 60 * 60 * 1000; // 72h max
export const RENEW_AFTER_MS = 24 * 60 * 60 * 1000;   // reissue at 24h after issuance
export const RETRY_WINDOW_MS = 30 * 1000;            // 30s grace for renewal-request retry
export const MAX_SYNC_RETRIES = 3;                   // up to 3 retries (4 attempts)
export const CHALLENGE_TTL_MS = 5 * 60 * 1000;
// request_id dedup rows only keep a tiny summary ({ dedup, status, ok }) and are swept after 24h.
export const DEDUP_TTL_MS = 24 * 60 * 60 * 1000;
const SERIES_FETCH_TIMEOUT_MS = 10 * 1000;

// Central single sign-on: an HttpOnly cookie on the Worker origin points at an `sso_sessions` row.
// The cookie value is a random secret (never a token, decrypt key or password); the DB stores only
// its SHA-256. With a valid cookie any Artichoke/Sentaro/(future SK) page can obtain a fresh
// token_id + decrypt_key for the same account without asking for anything again — the decrypt key
// is returned once and kept on that device only, exactly like a normal login.
export const SSO_COOKIE_NAME = "artichoke_sso";
const SSO_VALUE_RE = /^sso1\.[A-Za-z0-9_-]{43}$/;

// Safari / ITP and other third-party-cookie blockers do not send the artichoke_sso cookie to a
// background fetch() from another origin, so the fast /v1/sso/issue path fails there. The page
// then performs ONE top-level navigation to the Worker origin (/v1/sso/check), where the cookie is
// first-party and does arrive. The Worker never puts a token or decrypt key in that URL: it hands
// back a random, single-use, 30-second handoff code in the URL fragment (#...). The page exchanges
// that code at POST /v1/sso/exchange for a fresh token_id + decrypt_key. Only the SHA-256 of the
// code is stored, and the code is bound to one target origin so another origin cannot redeem it.
export const SSO_HANDOFF_TTL_MS = 30 * 1000;
const SSO_HANDOFF_CODE_RE = /^[A-Za-z0-9_-]{43}$/;
const SSO_STATE_RE = /^[A-Za-z0-9_-]{1,128}$/;

// Series-grant SSO bootstrap: POST /v1/sso/bootstrap { series_id, id, grant }.
// A series that has already authenticated its own user (SK: Firebase ID token -> shadow account)
// signs a short-lived, single-use grant with its series secret. The central Worker verifies it and
// issues a normal Artichoke login (token_id + decrypt_key) plus the HttpOnly artichoke_sso cookie.
//
// Grant format (shared with the series adapter):
//   grant   = base64url(payloadJson) + "." + base64url(HMAC-SHA256(seriesSecret, base64url(payloadJson)))
//   payload = { series_id, id, sub, iat, exp, nonce }
//     series_id : owning series id ("sk")
//     id        : central account id (e.g. "sk_" + lowercase Firebase uid) — must equal the request id
//     sub       : series-side subject (Firebase uid); informational
//     iat, exp  : Unix time in SECONDS; exp - iat must be 1..300 s (recommended: exp = iat + 60)
//     nonce     : 16-64 chars of [A-Za-z0-9_-] (18-24 random bytes base64url), consumed once
//   The HMAC key is the series secret as UTF-8 (seriesSecret(env, series), e.g. SERIES_SECRET_SK) and
//   the signed message is the base64url payload string exactly as sent (no padding).
// Allowed clock skew for iat/exp: +/-120 seconds.
export const SSO_BOOTSTRAP_MAX_GRANT_TTL_SEC = 300;
export const SSO_BOOTSTRAP_CLOCK_SKEW_SEC = 120;
export const SSO_BOOTSTRAP_NONCE_TTL_MS = 10 * 60 * 1000;
const SSO_GRANT_PAYLOAD_RE = /^[A-Za-z0-9_-]{2,4096}$/;
const SSO_GRANT_SIGNATURE_RE = /^[A-Za-z0-9_-]{43}$/;
const SSO_GRANT_NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/;

export const nowMs = () => Date.now();

// Terms of service (each series) + privacy policy (Artichoke) consent.
// A consent row stores the policy revision the account agreed to. It counts as agreed only while
// both timestamps are present and policy_version equals the current POLICY_VERSION; otherwise the
// account is treated as NOT consented (no single sign-on / automatic sync until it is recorded).
// The privacy policy is served by this Worker at /privacy (single canonical URL).
export const POLICY_VERSION = "2026-12-21";
export const PRIVACY_POLICY_PATH = "/privacy";

export function consentStatusOf(row) {
  const agreed = !!(row && row.policy_version === POLICY_VERSION && row.terms_agreed_at && row.privacy_agreed_at);
  const out = {
    agreed,
    policy_version: agreed ? row.policy_version : (row && row.policy_version ? row.policy_version : null),
    current_policy_version: POLICY_VERSION,
    terms_agreed_at: agreed ? Number(row.terms_agreed_at) || null : null,
    privacy_agreed_at: agreed ? Number(row.privacy_agreed_at) || null : null,
    agreed_at: agreed ? Math.max(Number(row.terms_agreed_at) || 0, Number(row.privacy_agreed_at) || 0) || null : null,
    source: agreed && typeof row.source === "string" ? row.source : null,
  };
  return out;
}

async function getConsent(env, userId) {
  if (typeof userId !== "string" || !userId) return null;
  try {
    return await env.DB.prepare("SELECT * FROM consents WHERE user_id = ? LIMIT 1").bind(userId).first();
  } catch {
    // Older deployments without the consents table: treat as not consented.
    return null;
  }
}

// Record agreement to the terms of service and the Artichoke privacy policy (current policy version).
// One current row per account; a newer agreement replaces the previous row.
async function recordConsent(env, { userId, seriesId = null, source = "login", now = nowMs() }) {
  if (typeof userId !== "string" || !userId) return false;
  try {
    await env.DB.prepare(
      "INSERT INTO consents (user_id, series_id, policy_version, terms_agreed_at, privacy_agreed_at, source, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) " +
      "ON CONFLICT(user_id) DO UPDATE SET series_id = COALESCE(excluded.series_id, consents.series_id), policy_version = excluded.policy_version, " +
      "terms_agreed_at = excluded.terms_agreed_at, privacy_agreed_at = excluded.privacy_agreed_at, source = excluded.source, updated_at = excluded.updated_at"
    ).bind(userId, seriesId, POLICY_VERSION, now, now, source, now, now).run();
    return true;
  } catch (e) {
    console.error("[artichoke-account] consent_record_failed", e instanceof Error ? e.message : String(e));
    return false;
  }
}

// ---------------------------------------------------------------------------
// DB helpers
// ---------------------------------------------------------------------------

async function getToken(env, tokenId) {
  if (typeof tokenId !== "string" || !tokenId) return null;
  return env.DB.prepare("SELECT * FROM tokens WHERE token_id = ? LIMIT 1").bind(tokenId).first();
}

async function getSeries(env, seriesId) {
  return env.DB.prepare("SELECT * FROM series WHERE series_id = ? LIMIT 1").bind(seriesId).first();
}

async function listSeries(env, { enabledOnly = true } = {}) {
  const sql = enabledOnly ? "SELECT * FROM series WHERE enabled = 1 ORDER BY series_id" : "SELECT * FROM series ORDER BY series_id";
  const res = await env.DB.prepare(sql).all();
  return res.results || [];
}

async function audit(env, event, fields = {}) {
  try {
    await env.DB.prepare("INSERT INTO audit_log (event, user_id, token_id, detail, created_at) VALUES (?,?,?,?,?)")
      .bind(event, fields.user_id || null, fields.token_id || null, fields.detail ? JSON.stringify(fields.detail) : null, nowMs())
      .run();
  } catch (e) {
    console.error("[artichoke-account] audit_failed", e instanceof Error ? e.message : String(e));
  }
}

function failedSeriesList(rec) {
  return safeJsonParse(rec?.failed_series || "[]", []) || [];
}

// ---------------------------------------------------------------------------
// Central SSO session cookie helpers
// ---------------------------------------------------------------------------

function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  if (!header) return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() !== name) continue;
    const raw = part.slice(eq + 1).trim();
    try { return decodeURIComponent(raw); } catch { return raw; }
  }
  return null;
}

function redirectResponse(location) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: location,
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      Vary: "Cookie",
    },
  });
}

function ssoCookieHeader(rawValue, maxAgeSeconds) {
  const maxAge = Math.max(0, Math.floor(Number(maxAgeSeconds) || 0));
  return `${SSO_COOKIE_NAME}=${rawValue}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${maxAge}`;
}

function clearSsoCookieHeader() {
  return `${SSO_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0`;
}

async function createSsoSession(env, { userId, seriesId, tokenId, expiresAt }) {
  const now = nowMs();
  const sessionId = genId("sso");
  const rawValue = "sso1." + bytesToBase64Url(randomBytes(32));
  const secretHash = await sha256Hex(rawValue);
  await env.DB.prepare(
    "INSERT INTO sso_sessions (session_id, user_id, series_id, token_id, secret_hash, created_at, expires_at) VALUES (?,?,?,?,?,?,?)"
  ).bind(sessionId, userId, seriesId, tokenId, secretHash, now, expiresAt).run();
  return { sessionId, rawValue, expiresAt };
}

async function loadSsoSession(env, request) {
  const rawValue = readCookie(request, SSO_COOKIE_NAME);
  if (!rawValue || !SSO_VALUE_RE.test(rawValue)) return null;
  const secretHash = await sha256Hex(rawValue);
  const session = await env.DB.prepare("SELECT * FROM sso_sessions WHERE secret_hash = ? LIMIT 1").bind(secretHash).first();
  if (!session) return null;
  return { session, rawValue };
}

// A cookie session is usable only while it is not revoked/expired AND the login token it points at
// (the anchor token; renewals keep the pointer up to date) is still an active, unexpired token.
async function resolveSsoSession(env, request) {
  const loaded = await loadSsoSession(env, request);
  if (!loaded) return null;
  const { session, rawValue } = loaded;
  const now = nowMs();
  if (session.revoked_at || now >= session.expires_at) return null;
  const token = await getToken(env, session.token_id);
  if (!token || token.user_id !== session.user_id || token.series_id !== session.series_id) return null;
  if (token.status !== "active" || now >= token.expires_at) return null;
  return { session, token, rawValue };
}

// Sessions connected to a logout: the cookie's session, the session anchored at this token, or the
// session that originally issued this token through SSO.
async function collectSsoSessionsForLogout(env, { tokenId = null, cookieSession = null }) {
  const found = new Map();
  const add = (row) => { if (row && !found.has(row.session_id)) found.set(row.session_id, row); };
  add(cookieSession);
  if (tokenId) {
    const anchored = await env.DB.prepare("SELECT * FROM sso_sessions WHERE token_id = ?").bind(tokenId).all();
    for (const r of anchored.results || []) add(r);
    const issued = await env.DB.prepare("SELECT session_id FROM sso_issued_tokens WHERE token_id = ? LIMIT 1").bind(tokenId).first();
    if (issued) add(await env.DB.prepare("SELECT * FROM sso_sessions WHERE session_id = ? LIMIT 1").bind(issued.session_id).first());
  }
  return [...found.values()];
}

// Every token minted through SSO for these sessions, plus the anchor tokens (excluding the token
// that is already being revoked as the presented logout token).
async function collectSsoLinkedTokenIds(env, sessions, excludeTokenId) {
  const ids = new Set();
  for (const session of sessions) {
    if (session.token_id && session.token_id !== excludeTokenId) ids.add(session.token_id);
    const issued = await env.DB.prepare("SELECT token_id FROM sso_issued_tokens WHERE session_id = ?").bind(session.session_id).all();
    for (const r of issued.results || []) if (r.token_id && r.token_id !== excludeTokenId) ids.add(r.token_id);
  }
  return [...ids];
}

// Revoke the SSO sessions themselves and return how many were active.
async function revokeSsoSessions(env, sessions, reason) {
  const now = nowMs();
  let count = 0;
  for (const session of sessions) {
    if (session.revoked_at) continue;
    await env.DB.prepare("UPDATE sso_sessions SET revoked_at = ?, revoked_reason = ? WHERE session_id = ? AND revoked_at IS NULL").bind(now, reason, session.session_id).run();
    // Any handoff code still in flight for this session becomes unusable right away.
    try {
      await env.DB.prepare("UPDATE sso_handoff_codes SET used_at = ? WHERE sso_session_id = ? AND used_at IS NULL").bind(now, session.session_id).run();
    } catch { /* table missing on older deployments: exchange re-checks the session anyway */ }
    count++;
  }
  return count;
}

// Keep the browser's SSO cookie lifetime aligned with a renewed/reissued anchor token.
async function refreshSsoCookie(env, request, response, { userId, tokenId }) {
  const loaded = await loadSsoSession(env, request);
  if (!loaded) return;
  const s = loaded.session;
  const now = nowMs();
  if (s.revoked_at || s.user_id !== userId || s.token_id !== tokenId || s.expires_at <= now) return;
  response.headers.append("Set-Cookie", ssoCookieHeader(loaded.rawValue, Math.floor((s.expires_at - now) / 1000)));
}

// ---------------------------------------------------------------------------
// Series server-to-server calls (HMAC authenticated, retry-aware)
// ---------------------------------------------------------------------------

function seriesSecret(env, series) {
  if (series?.secret_env && typeof env[series.secret_env] === "string" && env[series.secret_env].length >= 32) {
    return env[series.secret_env];
  }
  return requireSecretValue(env, "SERIES_AUTH_SECRET");
}

export async function signSeriesRequest(secret, timestamp, method, pathWithQuery, body) {
  return bytesToHex(await hmacSha256(secret, `${timestamp}\n${method.toUpperCase()}\n${pathWithQuery}\n${body}`));
}

async function callSeriesOnce(env, series, method, path, payload) {
  const secret = seriesSecret(env, series);
  const body = payload === undefined ? "" : JSON.stringify(payload);
  const timestamp = String(nowMs());
  const signature = await signSeriesRequest(secret, timestamp, method, path, body);
  const url = series.base_url.replace(/\/+$/, "") + path;
  const fetchImpl = env.__fetch || fetch;
  let timer;
  try {
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("series_timeout")), Number(env.SERIES_FETCH_TIMEOUT_MS) || SERIES_FETCH_TIMEOUT_MS);
    });
    const res = await Promise.race([
      fetchImpl(url, {
        method,
        headers: {
          "Content-Type": "application/json",
          "X-Artichoke-Timestamp": timestamp,
          "X-Artichoke-Signature": signature,
          "X-Artichoke-Series": "artichoke-account",
        },
        body: method === "GET" ? undefined : body,
      }),
      timeout,
    ]);
    const text = await res.text();
    const json = safeJsonParse(text, null);
    return { status: res.status, json, text };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function syncToSeries(env, series, path, payload, { tokenId, action, retries = MAX_SYNC_RETRIES }) {
  const delayMs = Number(env.ARTICHOKE_RETRY_DELAY_MS ?? 150);
  let attempts = 0;
  let lastError = "";
  let lastStatus = 0;
  for (let attempt = 0; attempt <= retries; attempt++) {
    attempts++;
    try {
      const res = await callSeriesOnce(env, series, "POST", path, payload);
      lastStatus = res.status;
      const ok = res.status >= 200 && res.status < 300 && res.json && res.json.ok !== false;
      if (ok) {
        await logSync(env, { tokenId, seriesId: series.series_id, action, attempts, ok: true, lastError: "" });
        return { series_id: series.series_id, ok: true, attempts, status: res.status, body: res.json };
      }
      lastError = res.json?.error?.code ? `${res.json.error.code}:${res.status}` : `http_${res.status}`;
    } catch (e) {
      lastStatus = 0;
      lastError = e instanceof Error ? e.message : String(e);
    }
    if (attempt < retries && delayMs > 0) await delay(delayMs);
  }
  await logSync(env, { tokenId, seriesId: series.series_id, action, attempts, ok: false, lastError });
  return { series_id: series.series_id, ok: false, attempts, status: lastStatus, error: lastError };
}

async function logSync(env, { tokenId, seriesId, action, attempts, ok, lastError }) {
  try {
    await env.DB.prepare("INSERT INTO series_sync_log (token_id, series_id, action, attempts, ok, last_error, created_at) VALUES (?,?,?,?,?,?,?)")
      .bind(tokenId || "", seriesId, action, attempts, ok ? 1 : 0, lastError || null, nowMs()).run();
  } catch (e) {
    console.error("[artichoke-account] sync_log_failed", e instanceof Error ? e.message : String(e));
  }
}

async function syncToAllSeries(env, path, payload, { tokenId, action, retries = MAX_SYNC_RETRIES, seriesList = null } = {}) {
  const list = seriesList || await listSeries(env, { enabledOnly: true });
  const results = await Promise.all(list.map((series) => syncToSeries(env, series, path, payload, { tokenId, action, retries })));
  return results;
}

// ---------------------------------------------------------------------------
// Token encryption / decryption (client-held decrypt key is never stored)
// ---------------------------------------------------------------------------

async function keyCheckOf(decryptKeyB64) {
  return sha256Hex("artichoke-key-check\0" + decryptKeyB64);
}

function tokenAad(tokenId) {
  return "artichoke-token\0" + tokenId;
}

async function verifyDecryptKey(rec, decryptKeyB64) {
  if (typeof decryptKeyB64 !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(decryptKeyB64)) {
    throw new ApiError(401, "invalid_decrypt_key", "A valid decrypt_key is required.");
  }
  const check = await keyCheckOf(decryptKeyB64);
  if (!rec.key_check || !timingSafeEqual(check, rec.key_check)) {
    throw new ApiError(401, "invalid_decrypt_key", "decrypt_key does not match this token.");
  }
  const keyBytes = base64UrlToBytes(decryptKeyB64);
  if (keyBytes.length !== 32) throw new ApiError(401, "invalid_decrypt_key", "decrypt_key must be 32 bytes.");
  return keyBytes;
}

async function decryptTokenRecord(rec, decryptKeyB64) {
  const keyBytes = await verifyDecryptKey(rec, decryptKeyB64);
  if (!rec.token_ciphertext) throw new ApiError(401, "token_revoked", "Token material has been erased.");
  let rawToken;
  try {
    rawToken = await aesGcmDecryptB64(keyBytes, rec.token_ciphertext, tokenAad(rec.token_id));
  } catch {
    throw new ApiError(401, "invalid_decrypt_key", "Stored token could not be decrypted with decrypt_key.");
  }
  if (!timingSafeEqual(await sha256Hex(rawToken), rec.token_hash)) {
    throw new ApiError(500, "token_integrity_error", "Stored token integrity check failed.");
  }
  return rawToken;
}

function buildIssuedResponse(minted, extra = {}) {
  const failed = minted.failed || [];
  return {
    ok: true,
    token_id: minted.tokenId,
    decrypt_key: minted.decryptKey,
    series_id: minted.seriesId,
    id: minted.userId,
    login_mode: minted.loginMode || undefined,
    issued_at: minted.issuedAt,
    expires_at: minted.expiresAt,
    renew_after: minted.renewAfter,
    sync: {
      status: minted.syncStatus,
      failed_series: failed,
      results: (minted.results || []).map((r) => ({ series_id: r.series_id, ok: r.ok, attempts: r.attempts })),
    },
    degraded: failed.length > 0,
    limited_to_series: failed.length > 0 ? minted.seriesId : null,
    ...extra,
  };
}

// Create a brand-new token (key generated now, decrypt key returned by caller only),
// sync its hash to ALL enabled series with retries, then activate it.
async function mintAndSync(env, { id, seriesId, createdBy, loginMode }) {
  const now = nowMs();
  const tokenId = genId("tok");
  const rawToken = "art1." + bytesToBase64Url(randomBytes(32));
  const tokenHash = await sha256Hex(rawToken);
  const keyBytes = randomBytes(32);
  const decryptKey = bytesToBase64Url(keyBytes);
  const keyCheck = await keyCheckOf(decryptKey);

  await env.DB.prepare(
    "INSERT INTO tokens (token_id,user_id,series_id,token_hash,token_ciphertext,key_check,issued_at,expires_at,renew_after,status,sync_status,failed_series,login_mode,created_by,created_at) VALUES (?,?,?,?,NULL,?,?,?,?,'pending','pending','[]',?,?,?)"
  ).bind(tokenId, id, seriesId, tokenHash, keyCheck, now, now + TOKEN_TTL_MS, now + RENEW_AFTER_MS, loginMode || null, createdBy, now).run();

  const results = await syncToAllSeries(env, "/v1/artichoke/store-token-hash", {
    id, token_id: tokenId, token_hash: tokenHash, issued_at: now, expires_at: now + TOKEN_TTL_MS,
  }, { tokenId, action: "store-token-hash" });
  const failed = results.filter((r) => !r.ok).map((r) => r.series_id);
  const syncStatus = failed.length ? "partial" : "full";
  const ciphertext = await aesGcmEncryptB64(keyBytes, rawToken, tokenAad(tokenId));
  await env.DB.prepare(
    "UPDATE tokens SET token_ciphertext=?, status='active', sync_status=?, failed_series=?, last_synced_at=? WHERE token_id=?"
  ).bind(ciphertext, syncStatus, JSON.stringify(failed), nowMs(), tokenId).run();

  return {
    tokenId, rawToken, tokenHash, decryptKey, userId: id, seriesId, loginMode: loginMode || null,
    issuedAt: now, expiresAt: now + TOKEN_TTL_MS, renewAfter: now + RENEW_AFTER_MS, syncStatus, failed, results,
  };
}

async function revokeTokenRow(env, tokenId, reason, when) {
  await env.DB.prepare("UPDATE tokens SET status='revoked', revoked_at=?, revoke_reason=?, retry_until=NULL WHERE token_id=?")
    .bind(when, reason, tokenId).run();
}

async function revokeHashOnSeries(env, rec, { action = "revoke" } = {}) {
  const results = await syncToAllSeries(env, "/v1/artichoke/revoke", {
    id: rec.user_id, token_id: rec.token_id, token_hash: rec.token_hash,
  }, { tokenId: rec.token_id, action });
  return results;
}

// ---------------------------------------------------------------------------
// Credential / recovery checks
// ---------------------------------------------------------------------------

async function authTokenCredentials(env, { id, token_id, decrypt_key }, { decrypt = true } = {}) {
  if (typeof token_id !== "string" || !token_id) throw new ApiError(400, "token_id_required", "token_id is required.");
  const userId = normalizeUserId(id);
  const rec = await getToken(env, token_id);
  if (!rec || rec.user_id !== userId) throw new ApiError(401, "invalid_token", "Token is unknown.");
  const now = nowMs();
  if (rec.status === "revoked") throw new ApiError(401, "token_revoked", "Token has been revoked.");
  if (rec.status === "rejected") throw new ApiError(401, "token_rejected", "Token was rejected.");
  if (rec.status === "pending") throw new ApiError(409, "token_pending", "Token is pending verification.");
  if (rec.status === "expired" || now >= rec.expires_at) {
    if (rec.status !== "expired") {
      await env.DB.prepare("UPDATE tokens SET status='expired' WHERE token_id=?").bind(rec.token_id).run();
    }
    throw new ApiError(401, "token_expired", "Token has expired.");
  }
  if (rec.status !== "active") throw new ApiError(401, "token_invalid", "Token is not active.");
  const keyBytes = await verifyDecryptKey(rec, decrypt_key);
  let rawToken = null;
  if (decrypt) rawToken = await decryptTokenRecord(rec, decrypt_key);
  return { rec, rawToken, keyBytes };
}

async function findRelevantRecoveryFlags(env, rec) {
  const res = await env.DB.prepare("SELECT scope, target, reason FROM recovery_flags WHERE enabled = 1").all();
  const flags = res.results || [];
  const failed = failedSeriesList(rec);
  return flags.filter((f) => f.scope === "global" || (f.scope === "token" && f.target === rec.token_id) || (f.scope === "series" && failed.includes(f.target)));
}

async function checkRecoveryAndExpiry(env, rec) {
  if (rec.sync_status === "partial") {
    const relevant = await findRelevantRecoveryFlags(env, rec);
    if (relevant.length > 0) {
      throw new ApiError(409, "token_reissue_required", "Administrator requested recovery: reissue the token to restore all series.", {
        reissue: true, failed_series: failedSeriesList(rec),
      });
    }
  }
}

// ---------------------------------------------------------------------------
// Login (6 steps) — modes: password | passkey | both
// ---------------------------------------------------------------------------

async function verifyPasskeyForLogin(env, { id, seriesId, passkey }) {
  if (!passkey || typeof passkey !== "object") throw new ApiError(400, "passkey_required", "Passkey assertion is required.");
  const { challenge_id, credentialId, authenticatorData, clientDataJSON, signature } = passkey;
  if (typeof challenge_id !== "string" || typeof credentialId !== "string") throw new ApiError(400, "passkey_required", "Incomplete passkey assertion.");
  const ch = await env.DB.prepare("SELECT * FROM webauthn_challenges WHERE challenge_id = ? LIMIT 1").bind(challenge_id).first();
  if (!ch || ch.kind !== "authenticate" || ch.user_id !== id || ch.used) throw new ApiError(400, "challenge_invalid", "Passkey challenge is invalid or already used.");
  if (ch.expires_at <= nowMs()) throw new ApiError(400, "challenge_expired", "Passkey challenge has expired.");
  const pk = await env.DB.prepare("SELECT * FROM passkeys WHERE credential_id = ? LIMIT 1").bind(credentialId).first();
  if (!pk || pk.user_id !== id) throw new ApiError(401, "passkey_unknown", "Passkey is not registered for this ID.");
  if (seriesId && pk.series_id && pk.series_id !== seriesId) throw new ApiError(401, "passkey_unknown", "Passkey is registered to a different series.");
  const result = await verifyAssertion({
    env, expectedChallenge: ch.challenge, authenticatorData, clientDataJSON, signature,
    publicKeyCose: pk.public_key_cose, algorithm: pk.algorithm, storedSignCount: pk.sign_count,
  });
  await env.DB.prepare("UPDATE webauthn_challenges SET used = 1 WHERE challenge_id = ?").bind(challenge_id).run();
  await env.DB.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE credential_id = ?").bind(result.signCount, nowMs(), credentialId).run();
  return { credentialId, userVerified: result.userVerified, seriesId: pk.series_id || seriesId || "" };
}

// ---------------------------------------------------------------------------
// Automatic 0F8 data migration at login (password logins only)
// ---------------------------------------------------------------------------

// The series answers the HMAC-signed POST /v1/artichoke/migrate with counts only (never the
// decrypted payloads). Build the small metadata block that is safe to return to the client.
function migrationMetaFromSeries(body) {
  if (!body || typeof body !== "object") return null;
  if (body.migrated === true) {
    return {
      attempted: true, status: "migrated", migrated: true,
      domains_count: Number(body.domains_count) || 0, items_count: Number(body.items_count) || 0,
      skipped: Number(body.skipped_count) || 0, failed: Number(body.failed_count) || 0,
    };
  }
  if (body.already === true) {
    return { attempted: true, status: "already", migrated: false, already: true, domains_count: Number(body.domains_count) || 0, items_count: Number(body.items_count) || 0 };
  }
  if (body.empty === true) return { attempted: true, status: "empty", migrated: false, empty: true };
  return null;
}

// Runs the series' own migration with the password that was just verified for this login. Any
// failure is recorded but never stops the login; a series without the extension (404) is ignored.
async function attemptAutoMigration(env, series, { id, password, tokenId }) {
  let res;
  try {
    res = await callSeriesOnce(env, series, "POST", "/v1/artichoke/migrate", { id, password });
  } catch (e) {
    await audit(env, "migration.auto_failed", { user_id: id, token_id: tokenId, detail: { series_id: series.series_id, reason: "series_unreachable" } });
    return { attempted: true, status: "failed" };
  }
  if (res.status === 404 || res.status === 405) return null; // this series has no 0F8-style migration
  const meta = res.status >= 200 && res.status < 300 && res.json && res.json.ok === true ? migrationMetaFromSeries(res.json) : null;
  if (meta) {
    if (meta.status === "migrated") {
      await audit(env, "migration.auto", { user_id: id, token_id: tokenId, detail: { series_id: series.series_id, domains_count: meta.domains_count, items_count: meta.items_count, skipped: meta.skipped, failed: meta.failed } });
    }
    return meta;
  }
  await audit(env, "migration.auto_failed", { user_id: id, token_id: tokenId, detail: { series_id: series.series_id, status: res.status, code: res.json?.error?.code || null } });
  return { attempted: true, status: "failed" };
}

// The account-management screen is common to every series: when the caller does not name a
// series (series_id omitted / empty), the central Worker finds the owning series itself.
async function handleLogin(request, env, opts = {}) {
  const body = await readJsonBody(request);
  const requestedSeriesId = typeof body.series_id === "string" ? body.series_id.trim() : "";
  const explicitSeries = requestedSeriesId ? await getSeries(env, requestedSeriesId) : null;
  if (requestedSeriesId && (!explicitSeries || !explicitSeries.enabled)) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const id = normalizeUserId(body.id);
  const mode = String(body.mode || "password");
  if (!["password", "passkey", "both"].includes(mode)) throw new ApiError(400, "invalid_mode", "mode must be password, passkey or both.");

  const password = typeof body.password === "string" ? body.password : null;
  if ((mode === "password" || mode === "both") && (!password || password.length < 1)) {
    throw new ApiError(400, "password_required", "password is required for this login mode.");
  }
  // Step 1 (continued): passkey assertion verification completes here, before any token is issued.
  let passkeyProof = null;
  if (mode === "passkey" || mode === "both") {
    passkeyProof = await verifyPasskeyForLogin(env, { id, seriesId: requestedSeriesId, passkey: body.passkey });
  }

  // Owning series: explicit when series_id is given; otherwise detected automatically.
  //  - passkey login: the passkey record knows its series.
  //  - password login: every enabled series is asked in turn until one verifies the account.
  let series = explicitSeries;
  if (!series && passkeyProof) {
    const pkSeries = passkeyProof.seriesId ? await getSeries(env, passkeyProof.seriesId) : null;
    if (pkSeries && pkSeries.enabled) series = pkSeries;
    else throw new ApiError(401, "invalid_credentials", "ID or credentials are incorrect.");
  }
  const autoDetect = !series;
  let candidates = [];
  if (autoDetect) {
    candidates = await listSeries(env, { enabledOnly: true });
    if (candidates.length === 0) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  }

  const now = nowMs();
  const tokenId = genId("tok");
  const rawToken = "art1." + bytesToBase64Url(randomBytes(32));
  const tokenHash = await sha256Hex(rawToken);
  const keyBytes = randomBytes(32);
  const decryptKey = bytesToBase64Url(keyBytes);
  const keyCheck = await keyCheckOf(decryptKey);

  // Step 2: issue token + token_id as pending; token hash + login info go to the series server (pending until verified).
  // For auto-detection the owning series is written once verification tells us which series it is.
  await env.DB.prepare(
    "INSERT INTO tokens (token_id,user_id,series_id,token_hash,token_ciphertext,key_check,issued_at,expires_at,renew_after,status,sync_status,failed_series,login_mode,created_by,created_at) VALUES (?,?,?,?,NULL,?,?,?,?,'pending','pending','[]',?,?,?)"
  ).bind(tokenId, id, series ? series.series_id : "", tokenHash, keyCheck, now, now + TOKEN_TTL_MS, now + RENEW_AFTER_MS, mode, "login", now).run();

  const verifyPayload = {
    id, mode, token_id: tokenId, token_hash: tokenHash, issued_at: now, expires_at: now + TOKEN_TTL_MS,
  };
  if (mode === "password" || mode === "both") verifyPayload.password = password;
  if (passkeyProof) verifyPayload.passkey = { credential_id: passkeyProof.credentialId, verified: true };

  const isVerifiedResponse = (res) => res.status >= 200 && res.status < 300 && res.json && res.json.ok !== false && res.json.verified === true;

  // Step 3: owning series verifies login information.
  let verified = false;
  if (autoDetect) {
    const attempts = [];
    let sawInvalidCredentials = false;
    let unreachable = 0;
    for (const candidate of candidates) {
      let res;
      try {
        res = await callSeriesOnce(env, candidate, "POST", "/v1/artichoke/verify", verifyPayload);
      } catch (e) {
        // During auto-detection a series that cannot be reached does not stop the search.
        attempts.push({ series_id: candidate.series_id, status: 0 });
        unreachable++;
        continue;
      }
      attempts.push({ series_id: candidate.series_id, status: res.status });
      if (isVerifiedResponse(res)) { series = candidate; verified = true; break; }
      if (res.status === 400 || res.status === 401 || res.status === 403) sawInvalidCredentials = true;
    }
    if (!verified) {
      await env.DB.prepare("UPDATE tokens SET status='rejected', revoke_reason=? WHERE token_id=?")
        .bind(sawInvalidCredentials ? "verification_failed" : "series_unavailable", tokenId).run();
      await audit(env, "login.rejected", { user_id: id, token_id: tokenId, detail: { series_id: null, auto: true, attempts } });
      if (sawInvalidCredentials) {
        throw new ApiError(401, "invalid_credentials", "ID or credentials are incorrect.");
      }
      if (unreachable > 0 || candidates.length === 0) throw new ApiError(502, "series_unavailable", "The series server could not be reached for verification.");
      throw new ApiError(502, "series_verification_error", "Series verification failed.");
    }
    await env.DB.prepare("UPDATE tokens SET series_id = ? WHERE token_id = ?").bind(series.series_id, tokenId).run();
  } else {
    let verifyRes;
    try {
      verifyRes = await callSeriesOnce(env, series, "POST", "/v1/artichoke/verify", verifyPayload);
    } catch (e) {
      await env.DB.prepare("UPDATE tokens SET status='rejected', revoke_reason=? WHERE token_id=?").bind("series_unavailable", tokenId).run();
      throw new ApiError(502, "series_unavailable", "The series server could not be reached for verification.");
    }
    verified = isVerifiedResponse(verifyRes);
    if (!verified) {
      await env.DB.prepare("UPDATE tokens SET status='rejected', revoke_reason=? WHERE token_id=?").bind("verification_failed", tokenId).run();
      await audit(env, "login.rejected", { user_id: id, token_id: tokenId, detail: { series_id: series.series_id, status: verifyRes.status } });
      if (verifyRes.status === 401 || verifyRes.status === 403 || verifyRes.status === 400) {
        throw new ApiError(401, "invalid_credentials", "ID or credentials are incorrect.");
      }
      throw new ApiError(502, "series_verification_error", "Series verification failed.");
    }
  }
  const seriesId = series.series_id;

  // Terms of service + privacy policy consent: a successful login (password or passkey) records
  // agreement to the current policy version together with its timestamp for this account.
  await recordConsent(env, { userId: id, seriesId, source: "login" });

  // Step 4: notify ALL other series with the same token hash. The client gets nothing until this completes.
  const others = (await listSeries(env, { enabledOnly: true })).filter((s) => s.series_id !== seriesId);
  const results = await syncToAllSeries(env, "/v1/artichoke/store-token-hash", {
    id, token_id: tokenId, token_hash: tokenHash, issued_at: now, expires_at: now + TOKEN_TTL_MS,
  }, { tokenId, action: "store-token-hash", seriesList: others });
  const failed = results.filter((r) => !r.ok).map((r) => r.series_id);
  const syncStatus = failed.length ? "partial" : "full";

  // Step 5: AES-256-GCM encrypt the token under the client-held key; response carries decrypt_key + token_id only.
  const ciphertext = await aesGcmEncryptB64(keyBytes, rawToken, tokenAad(tokenId));
  await env.DB.prepare(
    "UPDATE tokens SET token_ciphertext=?, status='active', sync_status=?, failed_series=?, last_synced_at=? WHERE token_id=?"
  ).bind(ciphertext, syncStatus, JSON.stringify(failed), nowMs(), tokenId).run();

  // Step 6: encrypted token, token hash, token_id, expiry, status are stored. decrypt key is NOT stored anywhere.
  await audit(env, "login.success", { user_id: id, token_id: tokenId, detail: { series_id: seriesId, mode, sync: syncStatus, failed } });

  const minted = {
    tokenId, decryptKey, userId: id, seriesId, loginMode: mode, issuedAt: now,
    expiresAt: now + TOKEN_TTL_MS, renewAfter: now + RENEW_AFTER_MS, syncStatus, failed, results,
  };

  // Automatic migration: the password was verified by the owning series for this very login, so
  // the series can decrypt the account's existing 0F8 data and mirror it into artichoke_storage
  // without asking the user to type anything again. Failure never blocks the login.
  let migration = null;
  if (opts.autoMigrate !== false && (mode === "password" || mode === "both") && typeof password === "string" && password.length > 0) {
    migration = await attemptAutoMigration(env, series, { id, password, tokenId });
  }

  // Central SSO session: an HttpOnly cookie on the Worker origin lets other Artichoke pages
  // (Sentaro, future SK) sign in without asking for anything again. Only the cookie secret's
  // SHA-256 is stored; the cookie itself never holds a decrypt key or raw token.
  let sso = null;
  if (opts.createSso !== false) {
    sso = await createSsoSession(env, { userId: id, seriesId, tokenId: minted.tokenId, expiresAt: minted.expiresAt });
  }

  const response = jsonResponse(buildIssuedResponse(minted, { login_mode: mode, ...(migration ? { migration } : {}) }));
  if (sso) response.headers.append("Set-Cookie", ssoCookieHeader(sso.rawValue, Math.floor((sso.expiresAt - nowMs()) / 1000)));
  return response;
}

// ---------------------------------------------------------------------------
// Registration: create the account on the owning series, then run the normal
// 6-step login flow for it (same response shape as /v1/auth/login + registered).
// When the series creates the account but rejects that immediate password
// verification (external-identity series such as SK), the response is still
// 201 with registered:true and login_completed:false (no token, no SSO cookie).
// ---------------------------------------------------------------------------

function validateRegisterId(value) {
  if (typeof value !== "string") throw new ApiError(400, "invalid_id", "ID is required.");
  const id = value.trim().toLowerCase();
  // Same 1-64 character rule as normalizeUserId (login / verify / data / revoke).
  // Series shadow IDs such as SK's `sk_` + Firebase UID are wider than 20 characters.
  if (id.length < 1 || id.length > 64) throw new ApiError(400, "invalid_id", "ID must be 1-64 characters.");
  if (!/^[a-z0-9._~!$&'()*+,;=:@%-]+$/.test(id)) throw new ApiError(400, "invalid_id", "ID contains unsupported characters.");
  return id;
}

function validateRegisterPassword(value) {
  if (typeof value !== "string") throw new ApiError(400, "invalid_password", "Password is required.");
  const length = [...value].length;
  if (length < 8 || length > 128) throw new ApiError(400, "invalid_password", "Password must be 8-128 characters.");
  return value;
}

async function handleRegister(request, env) {
  const body = await readJsonBody(request);
  const requestedSeriesId = typeof body.series_id === "string" ? body.series_id.trim() : "";
  // No series named: create on the primary series (DEFAULT_SERIES_ID, falling back to "sentaro").
  const configured = typeof env.DEFAULT_SERIES_ID === "string" ? env.DEFAULT_SERIES_ID.trim() : "";
  const seriesId = requestedSeriesId || (/^[a-z0-9][a-z0-9_-]{1,31}$/.test(configured) ? configured : "sentaro");
  const series = await getSeries(env, seriesId);
  if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const id = validateRegisterId(body.id);
  const password = validateRegisterPassword(body.password);
  const name = typeof body.name === "string" && body.name.trim() ? body.name.trim().slice(0, 80) : undefined;

  // Step 1: create the account on the owning series (HMAC-signed server-to-server call).
  // The series enforces duplicate-ID checks and stores only the 0F8-compatible password hashes.
  let regRes;
  try {
    regRes = await callSeriesOnce(env, series, "POST", "/v1/artichoke/register", { id, password, ...(name ? { name } : {}) });
  } catch (e) {
    throw new ApiError(502, "series_unavailable", "The series server could not be reached for registration.");
  }
  const registered = regRes.status >= 200 && regRes.status < 300 && regRes.json && regRes.json.ok !== false && regRes.json.registered === true;
  if (!registered) {
    const code = regRes.json?.error?.code || "series_registration_failed";
    const message = regRes.json?.error?.message || "Registration failed.";
    await audit(env, "register.rejected", { user_id: id, detail: { series_id: seriesId, status: regRes.status, code } });
    if (code === "id_exists") throw new ApiError(409, "id_exists", "This ID is already registered.");
    if (regRes.status === 400 && (code === "invalid_id" || code === "invalid_password")) throw new ApiError(400, code, message);
    if (regRes.status >= 400 && regRes.status < 500) throw new ApiError(regRes.status, code, message);
    throw new ApiError(502, "series_registration_failed", "Series registration failed.");
  }
  await audit(env, "register.success", { user_id: id, detail: { series_id: seriesId } });

  // Step 2: complete the normal 6-step login flow for the new account
  // (pending token -> series verify -> other-series hash sync -> AES-256-GCM encrypted token -> token_id + decrypt_key).
  // A series whose sign-in lives in an external identity provider (SK / Firebase) accepts the registration
  // but cannot verify this password right away, so its verify answers 401 invalid_credentials (the internal
  // login marks the pending token rejected and throws). The account exists on the series, so report the
  // registration as successful without a session: 201 { registered:true, login_completed:false } with no
  // token_id / decrypt_key and no SSO cookie. Callers then log in through the series' own method and get a
  // token from there. Other failures (series unreachable, verification error) still fail as before, and a
  // series that can verify passwords (Sentaro) never takes this branch.
  const loginRequest = new Request("https://artichoke.internal/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ series_id: seriesId, id, password, mode: "password" }),
  });
  let issued;
  try {
    const loginResponse = await handleLogin(loginRequest, env, { createSso: false, autoMigrate: false });
    issued = await loginResponse.json();
  } catch (error) {
    if (error instanceof ApiError && error.status === 401 && error.code === "invalid_credentials") {
      await audit(env, "register.login_pending", { user_id: id, detail: { series_id: seriesId, reason: "series_verification_failed" } });
      // Registration requires agreement to the terms of service and the privacy policy.
      await recordConsent(env, { userId: id, seriesId, source: "register" });
      return jsonResponse({ ok: true, registered: true, id, series_id: seriesId, login_completed: false }, 201);
    }
    throw error;
  }
  // Registration requires agreement to the terms of service and the privacy policy. Recorded after
  // the internal login so the source stays "register" (the login step records source "login").
  await recordConsent(env, { userId: id, seriesId, source: "register" });
  // A brand-new account gets its central SSO session right away (same HttpOnly cookie as a login).
  const sso = await createSsoSession(env, { userId: issued.id, seriesId: issued.series_id, tokenId: issued.token_id, expiresAt: issued.expires_at });
  const response = jsonResponse({ ...issued, registered: true }, 201);
  response.headers.append("Set-Cookie", ssoCookieHeader(sso.rawValue, Math.floor((sso.expiresAt - nowMs()) / 1000)));
  return response;
}

// ---------------------------------------------------------------------------
// Token renewal (24h) with 30s retry window
// ---------------------------------------------------------------------------

async function handleRenew(request, env) {
  const body = await readJsonBody(request);
  const id = normalizeUserId(body.id);
  const renewalRequestId = validateRequestId(body.renewal_request_id);
  const rec = await getToken(env, body.token_id);
  if (!rec || rec.user_id !== id) throw new ApiError(401, "invalid_token", "Token is unknown.");
  const now = nowMs();

  if (rec.status === "revoked") {
    // Only a retry of the *same* renewal request, within 30 seconds, may still use the old token.
    if (rec.revoke_reason === "renewed" && rec.renewal_request_id === renewalRequestId) {
      if (!rec.retry_until || now > rec.retry_until) {
        throw new ApiError(401, "renewal_retry_window_expired", "The 30-second renewal retry window has expired.");
      }
      await decryptTokenRecord(rec, body.decrypt_key);
      const prevNewId = rec.superseded_by;
      const minted = await mintAndSync(env, { id, seriesId: rec.series_id, createdBy: "renewal-retry", loginMode: rec.login_mode });
      // The retry issues another new token and immediately invalidates the previously issued new token.
      if (prevNewId) {
        const prevRec = await getToken(env, prevNewId);
        await revokeTokenRow(env, prevNewId, "superseded_by_retry", now);
        if (prevRec) await revokeHashOnSeries(env, prevRec, { action: "revoke" });
      }
      await env.DB.prepare("UPDATE tokens SET superseded_by = ? WHERE token_id = ?").bind(minted.tokenId, rec.token_id).run();
      await env.DB.prepare("UPDATE token_retries SET issued_token_id = ?, issued_count = issued_count + 1 WHERE old_token_id = ? AND renewal_request_id = ?")
        .bind(minted.tokenId, rec.token_id, renewalRequestId).run();
      // A cookie SSO session anchored at the old token (or at the token this retry just replaced) follows the new token.
      await env.DB.prepare("UPDATE sso_sessions SET token_id = ?, expires_at = ? WHERE token_id IN (?, ?) AND revoked_at IS NULL")
        .bind(minted.tokenId, minted.expiresAt, rec.token_id, prevNewId || "").run();
      await audit(env, "token.renew.retry", { user_id: id, token_id: minted.tokenId, detail: { old_token_id: rec.token_id, replaced_pending_token_id: prevNewId } });
      const retryResponse = jsonResponse(buildIssuedResponse(minted, {
        renewed: true, retried: true, previous_token_id: rec.token_id, replaced_pending_token_id: prevNewId,
        retry_window_ms: Math.max(0, rec.retry_until - now),
      }));
      await refreshSsoCookie(env, request, retryResponse, { userId: id, tokenId: minted.tokenId });
      return retryResponse;
    }
    throw new ApiError(401, "token_revoked", "Token has been revoked.");
  }
  if (rec.status === "pending") throw new ApiError(409, "token_pending", "Token is pending verification.");
  if (rec.status === "rejected") throw new ApiError(401, "token_rejected", "Token was rejected.");
  if (rec.status === "expired" || now >= rec.expires_at) {
    await env.DB.prepare("UPDATE tokens SET status='expired' WHERE token_id=?").bind(rec.token_id).run();
    throw new ApiError(401, "token_expired", "Token has expired.");
  }
  if (rec.status !== "active") throw new ApiError(401, "token_invalid", "Token is not active.");
  await verifyDecryptKey(rec, body.decrypt_key);
  if (now < rec.renew_after) {
    throw new ApiError(409, "renewal_not_due", "Token can be renewed only after 24 hours from issuance.", { renew_after: rec.renew_after });
  }
  await decryptTokenRecord(rec, body.decrypt_key);

  const minted = await mintAndSync(env, { id, seriesId: rec.series_id, createdBy: "renewal", loginMode: rec.login_mode });
  // Old token is invalidated immediately; it stays usable only for a retry of this same renewal request for 30 seconds.
  await env.DB.prepare(
    "UPDATE tokens SET status='revoked', revoked_at=?, revoke_reason='renewed', retry_until=?, superseded_by=?, renewal_request_id=? WHERE token_id=?"
  ).bind(now, now + RETRY_WINDOW_MS, minted.tokenId, renewalRequestId, rec.token_id).run();
  await env.DB.prepare(
    "INSERT OR REPLACE INTO token_retries (old_token_id, renewal_request_id, issued_token_id, issued_count, created_at, expires_at) VALUES (?,?,?,?,?,?)"
  ).bind(rec.token_id, renewalRequestId, minted.tokenId, 1, now, now + RETRY_WINDOW_MS).run();

  // Ask every series to drop the old hash as well (best-effort; Artichoke itself refuses the old token regardless).
  const oldHashResults = await revokeHashOnSeries(env, rec, { action: "revoke" });
  // The SSO cookie session anchored at this token follows the renewal and keeps the new lifetime.
  await env.DB.prepare("UPDATE sso_sessions SET token_id = ?, expires_at = ? WHERE token_id = ? AND revoked_at IS NULL")
    .bind(minted.tokenId, minted.expiresAt, rec.token_id).run();
  await audit(env, "token.renew", { user_id: id, token_id: minted.tokenId, detail: { old_token_id: rec.token_id } });
  const renewResponse = jsonResponse(buildIssuedResponse(minted, {
    renewed: true, previous_token_id: rec.token_id, retry_window_ms: RETRY_WINDOW_MS,
    old_token_revocation: oldHashResults.map((r) => ({ series_id: r.series_id, ok: r.ok })),
  }));
  await refreshSsoCookie(env, request, renewResponse, { userId: id, tokenId: minted.tokenId });
  return renewResponse;
}

// ---------------------------------------------------------------------------
// Token reissue (recovery after admin manual flag / degraded sync)
// ---------------------------------------------------------------------------

async function handleReissue(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const previousFailed = failedSeriesList(rec);
  const minted = await mintAndSync(env, { id: rec.user_id, seriesId: rec.series_id, createdBy: "reissue", loginMode: rec.login_mode });
  await env.DB.prepare("UPDATE tokens SET status='revoked', revoked_at=?, revoke_reason='reissued', superseded_by=?, retry_until=NULL WHERE token_id=?")
    .bind(nowMs(), minted.tokenId, rec.token_id).run();
  await revokeHashOnSeries(env, rec, { action: "revoke" });
  // A cookie SSO session anchored at the old token follows the reissued token.
  await env.DB.prepare("UPDATE sso_sessions SET token_id = ?, expires_at = ? WHERE token_id = ? AND revoked_at IS NULL")
    .bind(minted.tokenId, minted.expiresAt, rec.token_id).run();

  let recoveryCompleted = false;
  if (minted.failed.length === 0) {
    recoveryCompleted = true;
    const targets = Array.from(new Set([...previousFailed, rec.series_id, ...minted.results.map((r) => r.series_id)]));
    const now = nowMs();
    await env.DB.prepare("UPDATE recovery_flags SET enabled = 0, cleared_at = ? WHERE enabled = 1 AND scope = 'token' AND target = ?")
      .bind(now, rec.token_id).run();
    for (const target of targets) {
      await env.DB.prepare("UPDATE recovery_flags SET enabled = 0, cleared_at = ? WHERE enabled = 1 AND scope = 'series' AND target = ?")
        .bind(now, target).run();
    }
  }
  await audit(env, "token.reissue", { user_id: rec.user_id, token_id: minted.tokenId, detail: { old_token_id: rec.token_id, recovery_completed: recoveryCompleted } });
  const reissueResponse = jsonResponse(buildIssuedResponse(minted, {
    reissued: true, previous_token_id: rec.token_id, recovery_completed: recoveryCompleted,
  }));
  await refreshSsoCookie(env, request, reissueResponse, { userId: rec.user_id, tokenId: minted.tokenId });
  return reissueResponse;
}

// ---------------------------------------------------------------------------
// Data access (4 steps) with request_id deduplication
// ---------------------------------------------------------------------------

function normalizeDataRequest(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new ApiError(400, "invalid_request", "request object is required.");
  const method = String(raw.method || "GET").toUpperCase();
  if (!["GET", "POST", "PUT", "DELETE"].includes(method)) throw new ApiError(400, "invalid_request", "Unsupported request method.");
  const path = String(raw.path || "");
  if (!/^\/[A-Za-z0-9._~\-/]*$/.test(path) || path.includes("..") || path.length > 200) throw new ApiError(400, "invalid_request", "Invalid request path.");
  let query = null;
  if (raw.query && typeof raw.query === "object" && !Array.isArray(raw.query)) {
    query = {};
    for (const [k, v] of Object.entries(raw.query)) query[String(k).slice(0, 80)] = String(v).slice(0, 500);
  }
  let reqBody = raw.body === undefined ? undefined : raw.body;
  if (reqBody !== undefined && JSON.stringify(reqBody).length > 200_000) throw new ApiError(413, "request_too_large", "request body is too large.");
  return { method, path, query, body: reqBody };
}

// The dedup table never stores the request/response body or any decrypted data — only this
// tiny summary ({ dedup: true, status, ok }) so a retried request_id is not executed twice.
function dedupMetaJson(status, ok) {
  return JSON.stringify({ dedup: true, status: Number(status) || 0, ok: ok === true });
}

// Rows older than DEDUP_TTL_MS are removed automatically on the next data request.
async function sweepExpiredDedup(env, now) {
  try {
    await env.DB.prepare("DELETE FROM request_dedup WHERE created_at < ?").bind(now - DEDUP_TTL_MS).run();
  } catch (e) {
    console.error("[artichoke-account] dedup_sweep_failed", e instanceof Error ? e.message : String(e));
  }
}

async function handleData(request, env) {
  const body = await readJsonBody(request);
  const requestId = validateRequestId(body.request_id);
  const { rec, rawToken } = await authTokenCredentials(env, body);
  await checkRecoveryAndExpiry(env, rec);

  const failed = failedSeriesList(rec);
  const partial = rec.sync_status === "partial";
  const targetSeriesId = body.series_id ? String(body.series_id) : rec.series_id;
  if (partial && failed.includes(targetSeriesId)) {
    throw new ApiError(409, "series_sync_incomplete", "This series did not receive the token hash.", { failed_series: failed });
  }
  const series = await getSeries(env, targetSeriesId);
  if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const dataRequest = normalizeDataRequest(body.request);

  await sweepExpiredDedup(env, nowMs());

  // request_id deduplication: a repeated request_id is not sent to the series again. Only the
  // minimal summary is kept, so the replay answer carries no response body or decrypted data.
  const dup = await env.DB.prepare("SELECT result_json FROM request_dedup WHERE token_id = ? AND request_id = ? LIMIT 1")
    .bind(rec.token_id, requestId).first();
  if (dup && dup.result_json) {
    const meta = safeJsonParse(dup.result_json, null);
    const headers = { "X-Artichoke-Replayed": "1" };
    return jsonResponse({
      ok: !!(meta && meta.ok === true), request_id: requestId, series_id: targetSeriesId,
      dedup: true, replayed: true, status: meta && Number.isFinite(Number(meta.status)) ? Number(meta.status) : 200,
      degraded: partial, limited_to_series: partial ? rec.series_id : null,
    }, 200, headers);
  }

  // Step 2: decrypt token, pass ID, token, request_id and request to the series server.
  const payload = { id: rec.user_id, token_id: rec.token_id, token: rawToken, request_id: requestId, request: dataRequest };
  const delays = [0, Number(env.ARTICHOKE_RETRY_DELAY_MS ?? 150)];
  let lastErr = null;
  let res = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      res = await callSeriesOnce(env, series, "POST", "/v1/artichoke/data", payload);
      if (res.status < 500) break; // deterministic 4xx => do not retry (dedup in series makes retries safe either way)
      lastErr = new ApiError(502, "series_unavailable", `Series returned ${res.status}.`);
    } catch (e) {
      res = null;
      lastErr = new ApiError(502, "series_unavailable", "Series server could not be reached.");
    }
    if (attempt < 2) await delay(delays[attempt + 1] ?? 0);
  }
  if (!res) {
    await audit(env, "data.series_unavailable", { user_id: rec.user_id, token_id: rec.token_id, detail: { series_id: targetSeriesId } });
    throw lastErr;
  }

  // Step 4: return the result to the client.
  const ok = res.status >= 200 && res.status < 300 && res.json && res.json.ok !== false;
  let clientBody;
  let status = res.status;
  if (ok) {
    clientBody = {
      ok: true, request_id: requestId, series_id: targetSeriesId, response: res.json,
      degraded: partial, limited_to_series: partial ? rec.series_id : null,
    };
  } else {
    const errCode = res.json?.error?.code || (res.status >= 500 ? "series_error" : "series_rejected");
    status = res.status >= 400 && res.status < 600 ? res.status : 502;
    clientBody = {
      ok: false, request_id: requestId, series_id: targetSeriesId, error: { code: errCode, message: res.json?.error?.message || "Series request failed." },
      response: res.json || null, degraded: partial, limited_to_series: partial ? rec.series_id : null,
    };
  }
  if (res.status < 500) {
    try {
      await env.DB.prepare("INSERT OR REPLACE INTO request_dedup (token_id, request_id, result_json, created_at) VALUES (?,?,?,?)")
        .bind(rec.token_id, requestId, dedupMetaJson(status, ok), nowMs()).run();
    } catch (e) {
      console.error("[artichoke-account] dedup_store_failed", e instanceof Error ? e.message : String(e));
    }
  }
  await audit(env, "data.request", { user_id: rec.user_id, token_id: rec.token_id, detail: { series_id: targetSeriesId, request_id: requestId, path: dataRequest.path, status } });
  return jsonResponse(clientBody, status);
}

// ---------------------------------------------------------------------------
// Logout (steps 0-4)
// ---------------------------------------------------------------------------

async function handleLogout(request, env) {
  const body = await readJsonBody(request);
  const id = normalizeUserId(body.id);
  const rec = typeof body.token_id === "string" && body.token_id ? await getToken(env, body.token_id) : null;
  const cookieLoaded = await loadSsoSession(env, request);
  const cookieSession = cookieLoaded && cookieLoaded.session && cookieLoaded.session.user_id === id ? cookieLoaded.session : null;
  const withClearedCookie = (response) => {
    response.headers.append("Set-Cookie", clearSsoCookieHeader());
    return response;
  };

  if (!rec || rec.user_id !== id) {
    // Unknown / already-purged token: nothing left on the server, client-only completion.
    // Any central SSO session this browser still points at is revoked as well.
    const sessions = await collectSsoSessionsForLogout(env, { tokenId: rec && rec.user_id === id ? rec.token_id : null, cookieSession });
    const revokedSessions = await revokeSsoSessions(env, sessions, "logout");
    return withClearedCookie(jsonResponse({ ok: true, logged_out: true, already_invalid: true, client_only: true, ...(revokedSessions ? { sso_sessions_revoked: revokedSessions } : {}) }));
  }
  const now = nowMs();
  if (rec.status === "revoked" || rec.status === "rejected" || rec.status === "expired" || now >= rec.expires_at) {
    if (rec.status === "active" && now >= rec.expires_at) {
      await env.DB.prepare("UPDATE tokens SET status='expired' WHERE token_id=?").bind(rec.token_id).run();
    }
    const sessions = await collectSsoSessionsForLogout(env, { tokenId: rec.token_id, cookieSession });
    const revokedSessions = await revokeSsoSessions(env, sessions, "logout");
    return withClearedCookie(jsonResponse({ ok: true, logged_out: true, already_invalid: true, client_only: true, reason: rec.status === "revoked" ? rec.revoke_reason : rec.status, ...(revokedSessions ? { sso_sessions_revoked: revokedSessions } : {}) }));
  }
  // Step 1: authenticate with ID, token_id and decrypt_key.
  const rawToken = await decryptTokenRecord(rec, body.decrypt_key);
  if (!timingSafeEqual(await sha256Hex(rawToken), rec.token_hash)) throw new ApiError(500, "token_integrity_error", "Stored token integrity check failed.");

  // Step 2: send ID + token hash to ALL series to revoke.
  const results = await revokeHashOnSeries(env, rec, { action: "revoke" });

  // Step 3: after confirming results, delete/invalidate on the Artichoke side as well (ciphertext erased).
  await env.DB.prepare("UPDATE tokens SET status='revoked', revoked_at=?, revoke_reason='logout', token_ciphertext=NULL, retry_until=NULL WHERE token_id=?")
    .bind(now, rec.token_id).run();

  // Central SSO: revoke the cookie session(s) behind this login and the tokens minted through
  // them on other origins (plus the anchor token), so no other origin keeps a silent SSO login.
  const sessions = await collectSsoSessionsForLogout(env, { tokenId: rec.token_id, cookieSession });
  const linkedTokenIds = await collectSsoLinkedTokenIds(env, sessions, rec.token_id);
  const linkedResults = [];
  for (const linkedId of linkedTokenIds) {
    const linkedRec = await getToken(env, linkedId);
    if (!linkedRec) continue;
    if (linkedRec.status === "active" || linkedRec.status === "pending") {
      const linkedRevokes = await revokeHashOnSeries(env, linkedRec, { action: "revoke" });
      linkedResults.push(...linkedRevokes);
      await revokeTokenRow(env, linkedId, "logout", now);
      await env.DB.prepare("UPDATE tokens SET token_ciphertext=NULL WHERE token_id=?").bind(linkedId).run();
    }
  }
  const revokedSessions = await revokeSsoSessions(env, sessions, "logout");
  await audit(env, "logout", { user_id: id, token_id: rec.token_id, detail: { series: results.map((r) => ({ series_id: r.series_id, ok: r.ok })), sso_sessions_revoked: revokedSessions, sso_linked_tokens_revoked: linkedTokenIds.length } });

  // Step 4: notify the client of completion.
  const allResults = [...results, ...linkedResults];
  const allOk = allResults.every((r) => r.ok);
  const response = jsonResponse({
    ok: true, logged_out: true, already_invalid: false, client_only: false,
    all_series_revoked: allOk,
    series_results: results.map((r) => ({ series_id: r.series_id, ok: r.ok, attempts: r.attempts })),
    ...(revokedSessions ? { sso_sessions_revoked: revokedSessions } : {}),
    ...(linkedTokenIds.length ? { sso_linked_tokens_revoked: linkedTokenIds.length } : {}),
  });
  return withClearedCookie(response);
}

// ---------------------------------------------------------------------------
// Passkey endpoints
// ---------------------------------------------------------------------------

async function handlePasskeyAuthOptions(request, env) {
  const body = await readJsonBody(request);
  // series_id is optional: without it the passkey is looked up across every series.
  const requestedSeriesId = typeof body.series_id === "string" ? body.series_id.trim() : "";
  if (requestedSeriesId) {
    const series = await getSeries(env, requestedSeriesId);
    if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  }
  const seriesId = requestedSeriesId;
  const id = normalizeUserId(body.id);
  const pks = await env.DB.prepare("SELECT credential_id FROM passkeys WHERE user_id = ? ORDER BY created_at").bind(id).all();
  const challengeId = genId("chl");
  const challenge = bytesToBase64Url(randomBytes(32));
  const now = nowMs();
  await env.DB.prepare("INSERT INTO webauthn_challenges (challenge_id, challenge, kind, user_id, series_id, expires_at, used, created_at) VALUES (?,?,?,?,?,?,0,?)")
    .bind(challengeId, challenge, "authenticate", id, seriesId, now + CHALLENGE_TTL_MS, now).run();
  const credentialIds = (pks.results || []).map((r) => r.credential_id);
  return jsonResponse({ ok: true, challenge_id: challengeId, options: buildAuthenticationOptions({ env, challenge, credentialIds }) });
}

async function handlePasskeyRegisterOptions(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const pks = await env.DB.prepare("SELECT credential_id FROM passkeys WHERE user_id = ? ORDER BY created_at").bind(rec.user_id).all();
  const challengeId = genId("chl");
  const challenge = bytesToBase64Url(randomBytes(32));
  const now = nowMs();
  await env.DB.prepare("INSERT INTO webauthn_challenges (challenge_id, challenge, kind, user_id, series_id, expires_at, used, created_at) VALUES (?,?,?,?,?,?,0,?)")
    .bind(challengeId, challenge, "register", rec.user_id, rec.series_id, now + CHALLENGE_TTL_MS, now).run();
  const existing = (pks.results || []).map((r) => r.credential_id);
  return jsonResponse({ ok: true, challenge_id: challengeId, options: buildRegistrationOptions({ env, challenge, userId: rec.user_id, existingCredentialIds: existing }) });
}

async function handlePasskeyRegister(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const { challenge_id, credential } = body;
  if (typeof challenge_id !== "string" || !credential || !credential.response) throw new ApiError(400, "invalid_credential", "Passkey credential is required.");
  const ch = await env.DB.prepare("SELECT * FROM webauthn_challenges WHERE challenge_id = ? LIMIT 1").bind(challenge_id).first();
  if (!ch || ch.kind !== "register" || ch.user_id !== rec.user_id || ch.used) throw new ApiError(400, "challenge_invalid", "Registration challenge is invalid or already used.");
  if (ch.expires_at <= nowMs()) throw new ApiError(400, "challenge_expired", "Registration challenge has expired.");
  const verified = await verifyRegistration({
    env, expectedChallenge: ch.challenge,
    attestationObject: credential.response.attestationObject,
    clientDataJSON: credential.response.clientDataJSON,
  });
  const exists = await env.DB.prepare("SELECT credential_id FROM passkeys WHERE credential_id = ? LIMIT 1").bind(verified.credentialId).first();
  if (exists) throw new ApiError(409, "credential_exists", "Passkey is already registered.");
  const transports = Array.isArray(credential.response.transports) ? JSON.stringify(credential.response.transports.slice(0, 4)) : null;
  const label = typeof body.label === "string" ? body.label.slice(0, 80) : null;
  await env.DB.prepare(
    "INSERT INTO passkeys (credential_id, user_id, series_id, public_key_cose, algorithm, sign_count, fmt, aaguid, transports, label, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)"
  ).bind(verified.credentialId, rec.user_id, rec.series_id, verified.publicKeyCose, verified.algorithm, verified.signCount, verified.fmt, verified.aaguid, transports, label, nowMs()).run();
  await env.DB.prepare("UPDATE webauthn_challenges SET used = 1 WHERE challenge_id = ?").bind(challenge_id).run();
  await audit(env, "passkey.registered", { user_id: rec.user_id, token_id: rec.token_id, detail: { credential_id: verified.credentialId, algorithm: verified.algorithm } });
  return jsonResponse({ ok: true, credential_id: verified.credentialId, algorithm: verified.algorithm }, 201);
}

async function handlePasskeyList(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const res = await env.DB.prepare("SELECT credential_id, algorithm, label, created_at, last_used_at, sign_count FROM passkeys WHERE user_id = ? ORDER BY created_at").bind(rec.user_id).all();
  return jsonResponse({ ok: true, passkeys: res.results || [], consent: consentStatusOf(await getConsent(env, rec.user_id)) });
}

// ---------------------------------------------------------------------------
// Admin API (manual recovery flags, series registry)
// ---------------------------------------------------------------------------

function requireAdmin(request, env) {
  const secret = env.ADMIN_API_KEY;
  if (typeof secret !== "string" || secret.length < 16) throw new ApiError(503, "admin_unavailable", "ADMIN_API_KEY is not configured.");
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ") || !timingSafeEqual(header.slice(7).trim(), secret)) {
    throw new ApiError(401, "admin_unauthorized", "Admin authorization required.");
  }
}

async function handleAdminSeriesUpsert(request, env) {
  requireAdmin(request, env);
  const body = await readJsonBody(request);
  const seriesId = String(body.series_id || "");
  if (!/^[a-z0-9][a-z0-9_-]{1,31}$/.test(seriesId)) throw new ApiError(400, "invalid_series_id", "series_id must be 2-32 chars [a-z0-9_-].");
  const name = String(body.name || seriesId).slice(0, 80);
  let baseUrl;
  try { baseUrl = new URL(String(body.base_url || "")).origin + new URL(String(body.base_url)).pathname.replace(/\/+$/, ""); } catch { throw new ApiError(400, "invalid_base_url", "base_url must be a valid URL."); }
  if (!/^https:\/\//.test(baseUrl) && !/^http:\/\/(localhost|127\.0\.0\.1)/.test(baseUrl)) throw new ApiError(400, "invalid_base_url", "base_url must use HTTPS.");
  const secretEnv = typeof body.secret_env === "string" && /^[A-Z0-9_]{2,64}$/.test(body.secret_env) ? body.secret_env : null;
  const enabled = body.enabled === false || body.enabled === 0 ? 0 : 1;
  const now = nowMs();
  await env.DB.prepare(
    "INSERT INTO series (series_id, name, base_url, secret_env, enabled, created_at, updated_at) VALUES (?,?,?,?,?,?,?) " +
    "ON CONFLICT(series_id) DO UPDATE SET name=excluded.name, base_url=excluded.base_url, secret_env=excluded.secret_env, enabled=excluded.enabled, updated_at=excluded.updated_at"
  ).bind(seriesId, name, baseUrl, secretEnv, enabled, now, now).run();
  return jsonResponse({ ok: true, series: { series_id: seriesId, name, base_url: baseUrl, secret_env: secretEnv, enabled: !!enabled } }, 201);
}

async function handleAdminSeriesList(request, env) {
  requireAdmin(request, env);
  const rows = await listSeries(env, { enabledOnly: false });
  return jsonResponse({ ok: true, series: rows });
}

async function handleAdminRecovery(request, env) {
  requireAdmin(request, env);
  const body = await readJsonBody(request);
  const scope = String(body.scope || "");
  if (!["global", "series", "token"].includes(scope)) throw new ApiError(400, "invalid_scope", "scope must be global, series or token.");
  const target = scope === "global" ? "*" : String(body.target || "");
  if (!target) throw new ApiError(400, "invalid_target", "target is required.");
  const enabled = body.enabled === false ? 0 : 1;
  const now = nowMs();
  await env.DB.prepare(
    "INSERT INTO recovery_flags (scope, target, enabled, reason, set_by, created_at, cleared_at) VALUES (?,?,?,?,?,?,?) " +
    "ON CONFLICT(scope, target) DO UPDATE SET enabled=excluded.enabled, reason=excluded.reason, set_by=excluded.set_by, created_at=excluded.created_at, cleared_at=excluded.cleared_at"
  ).bind(scope, target, enabled, typeof body.reason === "string" ? body.reason.slice(0, 200) : null, "admin-api", now, enabled ? null : now).run();
  await audit(env, "admin.recovery_flag", { detail: { scope, target, enabled: !!enabled } });
  return jsonResponse({ ok: true, flag: { scope, target, enabled: !!enabled } });
}

async function handleAdminRecoveryList(request, env) {
  requireAdmin(request, env);
  const res = await env.DB.prepare("SELECT scope, target, enabled, reason, set_by, created_at, cleared_at FROM recovery_flags ORDER BY created_at DESC").all();
  return jsonResponse({ ok: true, flags: res.results || [] });
}

async function handleAdminTokenInfo(request, env, tokenId) {
  requireAdmin(request, env);
  const rec = await getToken(env, decodeURIComponent(tokenId));
  if (!rec) throw new ApiError(404, "token_not_found", "Token not found.");
  const { token_ciphertext, key_check, ...info } = rec;
  return jsonResponse({ ok: true, token: { ...info, failed_series: failedSeriesList(rec), has_ciphertext: !!token_ciphertext } });
}

// ---------------------------------------------------------------------------
// Routing / entry
// ---------------------------------------------------------------------------

async function readJsonBody(request) {
  const contentType = request.headers.get("Content-Type") || "";
  if (request.method === "GET" || request.method === "HEAD") return {};
  const text = await request.text();
  if (text.length > 400_000) throw new ApiError(413, "request_too_large", "Request body is too large.");
  if (!text) return {};
  if (!contentType.toLowerCase().includes("application/json")) throw new ApiError(415, "json_required", "application/json is required.");
  let body;
  try { body = JSON.parse(text); } catch { throw new ApiError(400, "invalid_json", "Invalid JSON."); }
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new ApiError(400, "invalid_body", "A JSON object is required.");
  return body;
}

function escapeHtmlAttr(value) {
  return String(value).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// The Worker-hosted login page only talks to its own origin (/v1/auth/*), so its CSP allows
// connect-src 'self' while everything else stays locked down like the logout page. The only frame
// it may embed is the canonical-origin passkey relay page (https://artichoke-d-g.github.io).
const PASSKEY_RELAY_ORIGIN = "https://artichoke-d-g.github.io";

function renderLoginHtml(env) {
  return LOGIN_HTML.replace("__ALLOWED_ORIGINS__", escapeHtmlAttr(getAllowedOrigins(env).join(" ")));
}

function cspFor(env, { connect = false, relay = false } = {}) {
  const origins = getAllowedOrigins(env).join(" ");
  const frameSrc = relay ? PASSKEY_RELAY_ORIGIN : "'none'";
  return `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'none'; connect-src ${connect ? "'self'" : "'none'"}; frame-src ${frameSrc}; base-uri 'none'; form-action 'none'; frame-ancestors 'self' ${origins}`;
}

function htmlResponse(html, env, { connect = false, relay = false, extraHeaders = {} } = {}) {
  const headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": cspFor(env, { connect, relay }),
    ...extraHeaders,
  });
  return new Response(html, { status: 200, headers });
}

function jsResponse(js) {
  return new Response(js, {
    status: 200,
    headers: {
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}

function withCors(response, request, env) {
  const origin = request.headers.get("Origin");
  if (origin && isOriginAllowed(env, origin)) {
    response.headers.set("Access-Control-Allow-Origin", origin);
    response.headers.append("Vary", "Origin");
    // Credentialed requests (cookies) are allowed only for the explicitly listed origins.
    // The central SSO cookie needs this so SDK pages on those origins can call /v1/sso/issue.
    response.headers.set("Access-Control-Allow-Credentials", "true");
    response.headers.set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
    response.headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Artichoke-Requested-With");
    response.headers.set("Access-Control-Max-Age", "600");
  }
  return response;
}

// ---------------------------------------------------------------------------
// Central SSO endpoints (cookie: artichoke_sso)
// ---------------------------------------------------------------------------

// GET /v1/sso/session — is this browser's central SSO cookie usable right now?
// `form_bootstrap` tells a series page that POST /v1/sso/bootstrap-form exists (the top-level
// form fallback for browsers that drop the cookie set by a cross-site fetch, e.g. Safari/ITP).
async function handleSsoSession(request, env) {
  const resolved = await resolveSsoSession(env, request);
  if (!resolved) return jsonResponse({ ok: true, authenticated: false, form_bootstrap: true, consent: consentStatusOf(null) });
  return jsonResponse({
    ok: true, authenticated: true, id: resolved.session.user_id, series_id: resolved.session.series_id,
    expires_at: resolved.session.expires_at, form_bootstrap: true,
    // The account's terms/privacy consent record. A series page checks consent.agreed before it
    // performs silent SSO / automatic linking; an account without the record is never treated as synced.
    consent: consentStatusOf(await getConsent(env, resolved.session.user_id)),
  });
}

// Mint a fresh token for an already-validated SSO session (shared by /v1/sso/issue and
// /v1/sso/exchange). The decrypt key is returned to the caller once and never stored.
async function issueSsoTokenForSession(env, { session, token, event, detail = {} }) {
  const minted = await mintAndSync(env, {
    id: session.user_id, seriesId: session.series_id, createdBy: "sso", loginMode: token.login_mode || "password",
  });
  const now = nowMs();
  await env.DB.prepare("INSERT OR REPLACE INTO sso_issued_tokens (token_id, session_id, created_at) VALUES (?,?,?)")
    .bind(minted.tokenId, session.session_id, now).run();
  await env.DB.prepare("UPDATE sso_sessions SET last_used_at = ? WHERE session_id = ?").bind(now, session.session_id).run();
  await audit(env, event, { user_id: session.user_id, token_id: minted.tokenId, detail: { session_id: session.session_id, anchor_token_id: session.token_id, ...detail } });
  return { minted, now };
}

// POST /v1/sso/issue — no extra input: verifies the HttpOnly SSO cookie, confirms the anchor token
// is still active and that the account has an agreed terms/privacy consent record, then mints a new
// token for the same account/series. The decrypt key is returned once to this device and stored
// only encrypted (same rule as a normal login). An account without the consent record is refused
// (403 consent_required): SSO is only for accounts that agreed to the terms and privacy policy.
async function handleSsoIssue(request, env) {
  const resolved = await resolveSsoSession(env, request);
  if (!resolved) throw new ApiError(401, "sso_session_invalid", "No active single sign-on session was found.");
  const { session, token, rawValue } = resolved;
  const consent = consentStatusOf(await getConsent(env, session.user_id));
  if (!consent.agreed) {
    throw new ApiError(403, "consent_required", "Agreement to the terms of service and the privacy policy is required for single sign-on.", { consent });
  }
  const { minted, now } = await issueSsoTokenForSession(env, { session, token, event: "sso.issue" });
  const res = jsonResponse(buildIssuedResponse(minted, { sso: true, sso_session_expires_at: session.expires_at }));
  res.headers.append("Set-Cookie", ssoCookieHeader(rawValue, Math.floor((session.expires_at - now) / 1000)));
  return res;
}

// The return_to of /v1/sso/check must be an HTTPS URL whose origin is EXACTLY one of
// ALLOWED_ORIGINS — this is what prevents the endpoint from being used as an open redirect.
function parseSsoReturnTo(env, raw) {
  if (typeof raw !== "string" || !raw.trim()) throw new ApiError(400, "return_to_required", "return_to is required.");
  let parsed;
  try { parsed = new URL(raw.trim()); } catch { throw new ApiError(400, "invalid_return_to", "return_to must be an absolute URL."); }
  if (parsed.protocol !== "https:") throw new ApiError(400, "invalid_return_to", "return_to must use HTTPS.");
  if (parsed.username || parsed.password) throw new ApiError(400, "invalid_return_to", "return_to must not contain credentials.");
  if (!isOriginAllowed(env, parsed.origin)) {
    throw new ApiError(403, "return_to_origin_not_allowed", "return_to origin is not allowed.");
  }
  parsed.hash = ""; // the Worker always writes its own result fragment
  return parsed;
}

function withResultFragment(baseUrl, fragment) {
  const url = new URL(baseUrl.toString());
  url.hash = fragment;
  return url.toString();
}

// GET /v1/sso/check?return_to=<URL>&state=<state> — reached by a TOP-LEVEL navigation from the
// page origin to the Worker origin. In Safari/ITP the third-party artichoke_sso cookie is not sent
// to a background fetch(), but it IS sent to this first-party navigation. Result:
//   cookie valid   -> 302 <return_to>#artichoke_sso_code=<single-use 30s code>&state=<state>
//   no/expired SSO -> 302 <return_to>#artichoke_sso_none=1&state=<state>
// The fragment never reaches a server log, and it carries only a random handoff code — never a
// raw token, decrypt key or cookie value.
async function handleSsoCheck(request, env, url) {
  const returnTo = parseSsoReturnTo(env, url.searchParams.get("return_to"));
  const state = url.searchParams.get("state") || "";
  if (!SSO_STATE_RE.test(state)) {
    throw new ApiError(400, "invalid_state", "state is required and must be 1-128 characters of [A-Za-z0-9_-].");
  }
  const now = nowMs();
  const resolved = await resolveSsoSession(env, request);
  if (!resolved) {
    return redirectResponse(withResultFragment(returnTo, `artichoke_sso_none=1&state=${encodeURIComponent(state)}`));
  }
  const { session } = resolved;
  // An account with no agreed consent record gets no handoff code: the page comes back exactly as
  // if there were no SSO session (never treated as "linked and consented").
  const consent = consentStatusOf(await getConsent(env, session.user_id));
  if (!consent.agreed) {
    return redirectResponse(withResultFragment(returnTo, `artichoke_sso_none=1&artichoke_sso_consent_required=1&state=${encodeURIComponent(state)}`));
  }
  const code = bytesToBase64Url(randomBytes(32));
  const codeHash = await sha256Hex(code);
  await env.DB.prepare(
    "INSERT INTO sso_handoff_codes (code_hash, sso_session_id, target_origin, state, created_at, expires_at, used_at) VALUES (?,?,?,?,?,?,NULL)"
  ).bind(codeHash, session.session_id, returnTo.origin.toLowerCase(), state, now, now + SSO_HANDOFF_TTL_MS).run();
  // Opportunistic cleanup of codes that expired a while ago (recent ones are kept so a late retry
  // still gets the precise "expired" answer).
  try {
    await env.DB.prepare("DELETE FROM sso_handoff_codes WHERE expires_at < ?").bind(now - 10 * 60 * 1000).run();
  } catch { /* best effort */ }
  return redirectResponse(withResultFragment(returnTo, `artichoke_sso_code=${code}&state=${encodeURIComponent(state)}`));
}

// POST /v1/sso/exchange { code } — called by the page that received the fragment. Only the exact
// origin the code was issued for (target_origin === request Origin) may redeem it; the code is
// single-use, must be < 30s old, and the SSO session behind it must still be valid (a logout
// elsewhere revokes the session and therefore this exchange). Returns a fresh token_id + decrypt
// key once, exactly like /v1/sso/issue.
async function handleSsoExchange(request, env) {
  const origin = request.headers.get("Origin") || "";
  const requestOrigin = origin.toLowerCase().replace(/\/+$/, "");
  if (!requestOrigin || !isOriginAllowed(env, requestOrigin)) {
    throw new ApiError(403, "origin_not_allowed", "Origin is not allowed.");
  }
  const body = await readJsonBody(request);
  const code = typeof body.code === "string" ? body.code : "";
  if (!SSO_HANDOFF_CODE_RE.test(code)) throw new ApiError(400, "invalid_code", "A valid handoff code is required.");
  const codeHash = await sha256Hex(code);
  const now = nowMs();
  const row = await env.DB.prepare("SELECT * FROM sso_handoff_codes WHERE code_hash = ? LIMIT 1").bind(codeHash).first();
  if (!row) throw new ApiError(401, "sso_code_invalid", "The sign-in code is invalid.");
  if ((row.target_origin || "").toLowerCase() !== requestOrigin) {
    throw new ApiError(403, "sso_code_origin_mismatch", "This sign-in code was issued for another origin.");
  }
  if (row.used_at) throw new ApiError(401, "sso_code_used", "The sign-in code has already been used.");
  if (now >= row.expires_at) throw new ApiError(401, "sso_code_expired", "The sign-in code has expired.");
  // The SSO session (and its anchor token) must still be active — e.g. logout elsewhere revokes it.
  const session = await env.DB.prepare("SELECT * FROM sso_sessions WHERE session_id = ? LIMIT 1").bind(row.sso_session_id).first();
  let token = null;
  let sessionValid = false;
  if (session && !session.revoked_at && now < session.expires_at) {
    token = await getToken(env, session.token_id);
    sessionValid = !!(token && token.user_id === session.user_id && token.series_id === session.series_id && token.status === "active" && now < token.expires_at);
  }
  if (!sessionValid) {
    await env.DB.prepare("UPDATE sso_handoff_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL").bind(now, codeHash).run();
    throw new ApiError(401, "sso_session_invalid", "No active single sign-on session was found.");
  }
  // Single use: consume atomically before minting anything.
  const consumed = await env.DB.prepare("UPDATE sso_handoff_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL").bind(now, codeHash).run();
  if (!consumed || !consumed.meta || consumed.meta.changes !== 1) {
    throw new ApiError(401, "sso_code_used", "The sign-in code has already been used.");
  }
  const exchangeConsent = consentStatusOf(await getConsent(env, session.user_id));
  if (!exchangeConsent.agreed) {
    throw new ApiError(403, "consent_required", "Agreement to the terms of service and the privacy policy is required for single sign-on.", { consent: exchangeConsent });
  }
  const { minted } = await issueSsoTokenForSession(env, {
    session, token, event: "sso.exchange", detail: { target_origin: requestOrigin },
  });
  return jsonResponse(buildIssuedResponse(minted, { sso: true, via: "handoff", sso_session_expires_at: session.expires_at }));
}

// Verify a series grant: two base64url parts, HMAC-SHA256 under the series secret (constant-time),
// payload bound to the requested series_id and id, short lifetime and a +/-120s clock window.
async function verifySeriesGrant(env, series, { seriesId, id, grant }) {
  if (typeof grant !== "string" || grant.length === 0 || grant.length > 5000) {
    throw new ApiError(401, "invalid_grant", "A valid series grant is required.");
  }
  const dot = grant.indexOf(".");
  if (dot <= 0 || dot !== grant.lastIndexOf(".")) {
    throw new ApiError(401, "invalid_grant", "The series grant is malformed.");
  }
  const payloadB64 = grant.slice(0, dot);
  const signatureB64 = grant.slice(dot + 1);
  if (!SSO_GRANT_PAYLOAD_RE.test(payloadB64) || !SSO_GRANT_SIGNATURE_RE.test(signatureB64)) {
    throw new ApiError(401, "invalid_grant", "The series grant is malformed.");
  }
  const secret = seriesSecret(env, series);
  const expected = bytesToBase64Url(await hmacSha256(secret, payloadB64));
  if (!timingSafeEqual(expected, signatureB64)) {
    throw new ApiError(401, "invalid_grant", "The series grant signature is invalid.");
  }
  let payload;
  try {
    payload = JSON.parse(decoder.decode(base64UrlToBytes(payloadB64)));
  } catch {
    throw new ApiError(401, "invalid_grant", "The series grant payload is invalid.");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new ApiError(401, "invalid_grant", "The series grant payload is invalid.");
  }
  if (payload.series_id !== seriesId) {
    throw new ApiError(401, "invalid_grant", "The series grant is for another series.");
  }
  if (typeof payload.id !== "string" || payload.id !== id) {
    throw new ApiError(401, "invalid_grant", "The series grant is for another account.");
  }
  if (typeof payload.sub !== "string" || !payload.sub || payload.sub.length > 128) {
    throw new ApiError(401, "invalid_grant", "The series grant subject is invalid.");
  }
  if (typeof payload.nonce !== "string" || !SSO_GRANT_NONCE_RE.test(payload.nonce)) {
    throw new ApiError(401, "invalid_grant", "The series grant nonce is invalid.");
  }
  if (!Number.isInteger(payload.iat) || !Number.isInteger(payload.exp)) {
    throw new ApiError(401, "invalid_grant", "The series grant timestamps are invalid.");
  }
  const ttl = payload.exp - payload.iat;
  if (ttl <= 0 || ttl > SSO_BOOTSTRAP_MAX_GRANT_TTL_SEC) {
    throw new ApiError(401, "invalid_grant", "The series grant lifetime is invalid.");
  }
  const nowSec = Math.floor(nowMs() / 1000);
  if (payload.iat > nowSec + SSO_BOOTSTRAP_CLOCK_SKEW_SEC) {
    throw new ApiError(401, "grant_not_yet_valid", "The series grant is not valid yet.");
  }
  if (payload.exp < nowSec - SSO_BOOTSTRAP_CLOCK_SKEW_SEC) {
    throw new ApiError(401, "grant_expired", "The series grant has expired.");
  }
  return payload;
}

// Consume the grant nonce exactly once. INSERT OR IGNORE on the PRIMARY KEY makes the check
// atomic under concurrent requests; a duplicate nonce (replay) is rejected.
async function consumeBootstrapNonce(env, { nonce, seriesId, userId }) {
  const now = nowMs();
  const res = await env.DB.prepare(
    "INSERT OR IGNORE INTO sso_bootstrap_nonces (nonce, series_id, user_id, expires_at, used_at) VALUES (?,?,?,?,?)"
  ).bind(nonce, seriesId, userId, now + SSO_BOOTSTRAP_NONCE_TTL_MS, now).run();
  if (!res || !res.meta || Number(res.meta.changes) !== 1) {
    throw new ApiError(401, "grant_reused", "This sign-in grant has already been used.");
  }
  try {
    await env.DB.prepare("DELETE FROM sso_bootstrap_nonces WHERE expires_at < ?").bind(now - SSO_BOOTSTRAP_NONCE_TTL_MS).run();
  } catch { /* best effort */ }
  return now;
}

// Shared by POST /v1/sso/bootstrap (fetch) and POST /v1/sso/bootstrap-form (top-level form).
// Verifies the signed series grant, consumes its nonce once, mints a normal login token and
// creates the central SSO session behind the HttpOnly artichoke_sso cookie.
async function completeSeriesBootstrap(env, { series, id, grant, via }) {
  const verified = await verifySeriesGrant(env, series, { seriesId: series.series_id, id, grant });
  await consumeBootstrapNonce(env, { nonce: verified.nonce, seriesId: series.series_id, userId: id });
  const minted = await mintAndSync(env, { id, seriesId: series.series_id, createdBy: "series-sso", loginMode: null });
  // The series grant is an explicit connection action by the user in the series app; record the
  // terms/privacy consent of the current policy version together with the login.
  await recordConsent(env, { userId: id, seriesId: series.series_id, source: "series-connect" });
  const now = nowMs();
  const sso = await createSsoSession(env, { userId: id, seriesId: series.series_id, tokenId: minted.tokenId, expiresAt: minted.expiresAt });
  await audit(env, "sso.bootstrap", { user_id: id, token_id: minted.tokenId, detail: { series_id: series.series_id, via } });
  return { minted, sso, now };
}

// POST /v1/sso/bootstrap { series_id, id, grant } — SK (or any series with its own sign-in) turns a
// signed grant into a central login + SSO cookie. Credentialed CORS: only ALLOWED_ORIGINS (exact)
// and the request must carry one of those Origins.
async function handleSsoBootstrap(request, env) {
  const origin = (request.headers.get("Origin") || "").toLowerCase().replace(/\/+$/, "");
  if (!origin || !isOriginAllowed(env, origin)) {
    throw new ApiError(403, "origin_not_allowed", "Origin is not allowed.");
  }
  const body = await readJsonBody(request);
  const seriesId = typeof body.series_id === "string" ? body.series_id.trim() : "";
  if (!/^[a-z0-9][a-z0-9_-]{1,31}$/.test(seriesId)) {
    throw new ApiError(400, "invalid_series_id", "A valid series_id is required.");
  }
  const series = await getSeries(env, seriesId);
  if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const id = normalizeUserId(body.id);
  const { minted, sso, now } = await completeSeriesBootstrap(env, {
    series, id, grant: body.grant, via: "series-grant",
  });
  const response = jsonResponse(buildIssuedResponse(minted, { sso: true, via: "series-grant", sso_session_expires_at: sso.expiresAt }));
  response.headers.append("Set-Cookie", ssoCookieHeader(sso.rawValue, Math.floor((sso.expiresAt - now) / 1000)));
  return response;
}

// Top-level form fallback: a series page submits { series_id, id, grant, return_to } as an HTML
// form POST so the browser itself navigates to the Worker origin (first-party). Safari/ITP does not
// store a cookie set by a cross-site fetch, but it does store one set by the page it navigated to.
// The grant stays in the POST body (never the URL); Origin must be one of ALLOWED_ORIGINS, the
// grant is single-use/60s like the fetch path, and return_to must be an HTTPS URL on an allowed
// origin. The response is a 302 to return_to (Referrer-Policy: no-referrer) carrying only the
// HttpOnly SSO cookie — the landing page then signs in through the existing /v1/sso/check handoff
// or trySilentSSO; no token_id or decrypt_key ever appears in a URL.
async function readUrlEncodedForm(request) {
  const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
  if (!contentType.includes("application/x-www-form-urlencoded")) {
    throw new ApiError(415, "form_required", "application/x-www-form-urlencoded is required.");
  }
  const text = await request.text();
  if (text.length > 16_000) throw new ApiError(413, "request_too_large", "Request body is too large.");
  const out = {};
  for (const [key, value] of new URLSearchParams(text)) {
    if (!(key in out)) out[key] = value;
  }
  return out;
}

async function handleSsoBootstrapForm(request, env) {
  const origin = (request.headers.get("Origin") || "").toLowerCase().replace(/\/+$/, "");
  if (!origin || !isOriginAllowed(env, origin)) {
    throw new ApiError(403, "origin_not_allowed", "Origin is not allowed.");
  }
  const body = await readUrlEncodedForm(request);
  const returnTo = parseSsoReturnTo(env, body.return_to);
  const seriesId = typeof body.series_id === "string" ? body.series_id.trim() : "";
  if (!/^[a-z0-9][a-z0-9_-]{1,31}$/.test(seriesId)) {
    throw new ApiError(400, "invalid_series_id", "A valid series_id is required.");
  }
  const series = await getSeries(env, seriesId);
  if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const id = normalizeUserId(body.id);
  const { sso, now } = await completeSeriesBootstrap(env, {
    series, id, grant: body.grant, via: "series-grant-form",
  });
  const response = redirectResponse(returnTo.toString());
  response.headers.append("Set-Cookie", ssoCookieHeader(sso.rawValue, Math.floor((sso.expiresAt - now) / 1000)));
  return response;
}

// POST /v1/artichoke/migrate — authenticated client trigger for the series' 0F8 data migration
// (password or data_access_key supplied by the caller). The login flow already runs the same
// migration automatically for password logins; this endpoint covers explicit requests.
async function handleClientMigrate(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const series = await getSeries(env, rec.series_id);
  if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const payload = { id: rec.user_id };
  if (typeof body.password === "string" && body.password.length > 0) payload.password = body.password;
  else if (typeof body.data_access_key === "string" && body.data_access_key.length > 0) payload.data_access_key = body.data_access_key;
  else throw new ApiError(400, "credentials_required", "password or data_access_key is required to migrate.");
  if (body.force === true) payload.force = true;
  let res;
  try {
    res = await callSeriesOnce(env, series, "POST", "/v1/artichoke/migrate", payload);
  } catch (e) {
    throw new ApiError(502, "series_unavailable", "The series server could not be reached for migration.");
  }
  if (!(res.status >= 200 && res.status < 300 && res.json && res.json.ok === true)) {
    const code = res.json?.error?.code || (res.status === 404 ? "migration_not_supported" : "migration_failed");
    const message = res.json?.error?.message || "Migration failed.";
    const status = res.status === 401 || res.status === 403 || res.status === 400 ? res.status : 502;
    throw new ApiError(status, code, message);
  }
  const meta = migrationMetaFromSeries(res.json) || { attempted: true, status: "unchanged" };
  await audit(env, "migration.requested", { user_id: rec.user_id, token_id: rec.token_id, detail: { series_id: series.series_id, status: meta.status, domains_count: meta.domains_count ?? null } });
  return jsonResponse({ ok: true, ...meta, migration: meta });
}

// ---------------------------------------------------------------------------
// Account management (password change, display name, logout-all, delete, info/usage)
// All endpoints require a valid token_id + decrypt_key (authTokenCredentials).
// The series (Sentaro) holds the password hashes and account_info, so password verification and
// mutation happen there over the HMAC channel; the central Worker then revokes/cleans its own rows.
// None of these endpoints write to request_dedup, and no password is ever stored or audited.
// ---------------------------------------------------------------------------

async function callAccountSeries(env, series, path, payload) {
  try {
    return await callSeriesOnce(env, series, "POST", path, payload);
  } catch {
    throw new ApiError(502, "series_unavailable", "The series server could not be reached.");
  }
}

// Series responses that mean "this series does not provide storage usage" (not a failure).
const USAGE_UNSUPPORTED_CODES = new Set([
  "not_found", "endpoint_not_found", "route_not_found", "unknown_endpoint",
  "not_implemented", "unsupported", "usage_not_supported",
]);

function isUsageUnsupportedResponse(res) {
  if (!res) return false;
  if (res.status === 404 || res.status === 405 || res.status === 501) return true;
  const code = res.json && res.json.error && res.json.error.code;
  return typeof code === "string" && USAGE_UNSUPPORTED_CODES.has(code);
}

function seriesAccountError(res, fallbackMessage = "The request could not be completed.") {
  const code = res.json?.error?.code || (res.status >= 500 ? "series_error" : "series_rejected");
  const message = res.json?.error?.message || fallbackMessage;
  if (code === "invalid_current_password") return new ApiError(401, "invalid_current_password", "Current password is incorrect.");
  if (res.status >= 400 && res.status < 500) return new ApiError(res.status, code, message);
  return new ApiError(502, code, message);
}

// Revoke every token of the account on the central side (active/pending → revoked, hash revoked on
// every series, ciphertext erased). Returns how many tokens were still active/pending.
async function revokeAllTokensForUser(env, userId, reason, now) {
  const rows = (await env.DB.prepare("SELECT token_id, user_id, series_id, token_hash, status FROM tokens WHERE user_id = ?").bind(userId).all()).results || [];
  const active = rows.filter((t) => t.status === "active" || t.status === "pending");
  for (const t of active) {
    await revokeHashOnSeries(env, t, { action: "revoke" });
    await revokeTokenRow(env, t.token_id, reason, now);
  }
  await env.DB.prepare("UPDATE tokens SET token_ciphertext = NULL WHERE user_id = ?").bind(userId).run();
  return active.length;
}

// Revoke every central SSO session of the account and invalidate every still-unused handoff code
// that belongs to those sessions (no SSO login keeps working afterwards).
async function revokeAllSsoSessionsForUser(env, userId, reason, now) {
  const sessions = (await env.DB.prepare("SELECT * FROM sso_sessions WHERE user_id = ?").bind(userId).all()).results || [];
  const count = await revokeSsoSessions(env, sessions, reason);
  for (const s of sessions) {
    await env.DB.prepare("UPDATE sso_handoff_codes SET used_at = ? WHERE sso_session_id = ? AND used_at IS NULL").bind(now, s.session_id).run();
  }
  return count;
}

// POST /v1/account/info — display name + Sentaro usage/limits for the logged-in account.
async function handleAccountInfo(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const series = await getSeries(env, rec.series_id);
  if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const [profileRes, usageRes] = await Promise.all([
    callAccountSeries(env, series, "/v1/artichoke/account/profile", { id: rec.user_id, action: "get" }),
    callAccountSeries(env, series, "/v1/artichoke/account/usage", { id: rec.user_id }),
  ]);
  if (!(profileRes.status >= 200 && profileRes.status < 300 && profileRes.json && profileRes.json.ok === true)) {
    if (profileRes.status === 404) throw new ApiError(404, "account_not_found", "Account not found.");
    throw seriesAccountError(profileRes, "Could not load the account profile.");
  }
  // A series may not implement /v1/artichoke/account/usage yet (404 / unsupported). The account
  // screen must still load: usage is returned as null and the UI hides the progress bar.
  let usage = null;
  if (usageRes.status >= 200 && usageRes.status < 300 && usageRes.json && usageRes.json.ok === true) {
    usage = usageRes.json.usage || null;
  } else if (!isUsageUnsupportedResponse(usageRes)) {
    throw seriesAccountError(usageRes, "Could not load the account usage.");
  }
  const account = profileRes.json.account || {};
  return jsonResponse({
    ok: true,
    account: {
      id: rec.user_id,
      name: typeof account.name === "string" && account.name ? account.name : rec.user_id,
      iconMimeType: account.iconMimeType ?? null,
    },
    usage,
    series_id: rec.series_id,
    login_mode: rec.login_mode || null,
    consent: consentStatusOf(await getConsent(env, rec.user_id)),
  });
}

// POST /v1/account/name { name } — update the display name (stored in the series account_info).
async function handleAccountName(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const name = typeof body.name === "string" ? body.name.trim() : "";
  if (!name) throw new ApiError(400, "invalid_name", "Name cannot be empty.");
  if ([...name].length > 80) throw new ApiError(400, "invalid_name", "Name must be 80 characters or fewer.");
  const series = await getSeries(env, rec.series_id);
  if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const res = await callAccountSeries(env, series, "/v1/artichoke/account/profile", { id: rec.user_id, action: "update", name });
  if (!(res.status >= 200 && res.status < 300 && res.json && res.json.ok === true)) {
    throw seriesAccountError(res, "Could not update the account name.");
  }
  const account = res.json.account || {};
  await audit(env, "account.name_changed", { user_id: rec.user_id, token_id: rec.token_id, detail: { series_id: rec.series_id } });
  return jsonResponse({
    ok: true,
    account: { id: rec.user_id, name: typeof account.name === "string" && account.name ? account.name : name, iconMimeType: account.iconMimeType ?? null },
  });
}

// POST /v1/account/password { current_password, new_password }
// The series verifies the current password, stores new hashes and revokes its own tokens; the
// central Worker then revokes every token and every SSO session of the account.
async function handleAccountPassword(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const currentPassword = typeof body.current_password === "string" ? body.current_password : "";
  const newPassword = typeof body.new_password === "string" ? body.new_password : "";
  if (!currentPassword) throw new ApiError(400, "current_password_required", "Current password is required.");
  const length = [...newPassword].length;
  if (length < 8 || length > 128) throw new ApiError(400, "invalid_password", "Password must be 8-128 characters.");
  if (currentPassword === newPassword) throw new ApiError(400, "same_password", "New password must be different.");
  const series = await getSeries(env, rec.series_id);
  if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const res = await callAccountSeries(env, series, "/v1/artichoke/account/password", {
    id: rec.user_id, current_password: currentPassword, new_password: newPassword,
  });
  if (!(res.status >= 200 && res.status < 300 && res.json && res.json.ok === true && res.json.password_changed === true)) {
    throw seriesAccountError(res, "Password could not be changed.");
  }
  const now = nowMs();
  const tokensRevoked = await revokeAllTokensForUser(env, rec.user_id, "password_changed", now);
  const sessionsRevoked = await revokeAllSsoSessionsForUser(env, rec.user_id, "password_changed", now);
  await audit(env, "account.password_changed", {
    user_id: rec.user_id, token_id: rec.token_id,
    detail: { series_id: rec.series_id, tokens_revoked: tokensRevoked, sso_sessions_revoked: sessionsRevoked },
  });
  const response = jsonResponse({ ok: true, password_changed: true, tokens_revoked: tokensRevoked, sso_sessions_revoked: sessionsRevoked });
  response.headers.append("Set-Cookie", clearSsoCookieHeader());
  return response;
}

// POST /v1/account/logout-all — revoke every token of every series, every SSO session, every
// handoff code, and ask each series to clear its 0F8 sessions (`token='[]'`). Clears this cookie.
async function handleAccountLogoutAll(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const now = nowMs();
  const tokensRevoked = await revokeAllTokensForUser(env, rec.user_id, "logout_all", now);
  const seriesList = await listSeries(env, { enabledOnly: true });
  const seriesResults = [];
  for (const s of seriesList) {
    try {
      const res = await callSeriesOnce(env, s, "POST", "/v1/artichoke/account/logout-all", { id: rec.user_id });
      seriesResults.push({ series_id: s.series_id, ok: res.status >= 200 && res.status < 300 && !!(res.json && res.json.ok === true), status: res.status });
    } catch {
      seriesResults.push({ series_id: s.series_id, ok: false, status: 0 });
    }
  }
  const sessionsRevoked = await revokeAllSsoSessionsForUser(env, rec.user_id, "logout_all", now);
  await audit(env, "account.logout_all", {
    user_id: rec.user_id, token_id: rec.token_id,
    detail: { series_id: rec.series_id, tokens_revoked: tokensRevoked, sso_sessions_revoked: sessionsRevoked },
  });
  const response = jsonResponse({ ok: true, logged_out_all: true, tokens_revoked: tokensRevoked, sso_sessions_revoked: sessionsRevoked, series_results: seriesResults });
  response.headers.append("Set-Cookie", clearSsoCookieHeader());
  return response;
}

// POST /v1/account/delete { password } — the series verifies the password and deletes the account
// and its storage; the central Worker then removes every row that belongs to this account
// (passkeys, challenges, tokens, SSO sessions, handoff codes, issued links, dedup, sync logs,
// retry rows, token recovery flags and audit rows). Clears this cookie.
async function handleAccountDelete(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  const password = typeof body.password === "string" ? body.password : "";
  if (!password) throw new ApiError(400, "password_required", "Password is required.");
  const series = await getSeries(env, rec.series_id);
  if (!series || !series.enabled) throw new ApiError(400, "unknown_series", "Unknown or disabled series.");
  const res = await callAccountSeries(env, series, "/v1/artichoke/account/delete", { id: rec.user_id, password });
  if (!(res.status >= 200 && res.status < 300 && res.json && res.json.ok === true && res.json.deleted === true)) {
    throw seriesAccountError(res, "Account could not be deleted.");
  }
  const userId = rec.user_id;
  // Best-effort: tell every series to drop this account's token hashes (other than the owning one).
  const tokenRows = (await env.DB.prepare("SELECT token_id, user_id, series_id, token_hash FROM tokens WHERE user_id = ?").bind(userId).all()).results || [];
  for (const t of tokenRows) {
    try { await revokeHashOnSeries(env, t, { action: "revoke" }); } catch { /* the account itself is already deleted */ }
  }
  const deletes = [
    "DELETE FROM sso_handoff_codes WHERE sso_session_id IN (SELECT session_id FROM sso_sessions WHERE user_id = ?)",
    "DELETE FROM sso_issued_tokens WHERE session_id IN (SELECT session_id FROM sso_sessions WHERE user_id = ?) OR token_id IN (SELECT token_id FROM tokens WHERE user_id = ?)",
    "DELETE FROM request_dedup WHERE token_id IN (SELECT token_id FROM tokens WHERE user_id = ?)",
    "DELETE FROM series_sync_log WHERE token_id IN (SELECT token_id FROM tokens WHERE user_id = ?)",
    "DELETE FROM token_retries WHERE old_token_id IN (SELECT token_id FROM tokens WHERE user_id = ?) OR issued_token_id IN (SELECT token_id FROM tokens WHERE user_id = ?)",
    "DELETE FROM recovery_flags WHERE scope = 'token' AND target IN (SELECT token_id FROM tokens WHERE user_id = ?)",
    "DELETE FROM webauthn_challenges WHERE user_id = ?",
    "DELETE FROM passkeys WHERE user_id = ?",
    "DELETE FROM consents WHERE user_id = ?",
    "DELETE FROM sso_sessions WHERE user_id = ?",
    "DELETE FROM tokens WHERE user_id = ?",
    "DELETE FROM audit_log WHERE user_id = ?",
  ];
  let deletedRows = 0;
  for (const sql of deletes) {
    const paramCount = (sql.match(/\?/g) || []).length;
    const params = Array.from({ length: paramCount }, () => userId);
    const r = await env.DB.prepare(sql).bind(...params).run();
    deletedRows += Number(r?.meta?.changes || 0);
  }
  // Audit the deletion without the account id so no row for this account remains anywhere.
  await audit(env, "account.deleted", { detail: { series_id: rec.series_id, series_deleted: true } });
  const response = jsonResponse({ ok: true, deleted: true, deleted_rows: deletedRows });
  response.headers.append("Set-Cookie", clearSsoCookieHeader());
  return response;
}

// POST /v1/account/consent { agree?: true } — read (without agree) or record (agree: true) the
// account's agreement to the terms of service and the Artichoke privacy policy. Recording stores
// the current policy version with the timestamp; the account screen shows the result and the
// date, and single sign-on / automatic sync is allowed only while this record is current.
async function handleAccountConsent(request, env) {
  const body = await readJsonBody(request);
  const { rec } = await authTokenCredentials(env, body);
  if (body.agree === true) {
    const now = nowMs();
    await recordConsent(env, { userId: rec.user_id, seriesId: rec.series_id, source: "admin", now });
    await audit(env, "account.consent_recorded", { user_id: rec.user_id, token_id: rec.token_id, detail: { series_id: rec.series_id, policy_version: POLICY_VERSION } });
  }
  return jsonResponse({
    ok: true,
    consent: consentStatusOf(await getConsent(env, rec.user_id)),
    privacy_policy_url: new URL(request.url).origin + PRIVACY_POLICY_PATH,
  });
}

async function route(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  if (method === "GET" && (path === "/login" || path === "/ui/login")) return htmlResponse(renderLoginHtml(env), env, { connect: true, relay: true });
  if (method === "GET" && path === "/login.js") return jsResponse(LOGIN_JS);
  if (method === "GET" && (path === "/logout.html" || path === "/logout")) return htmlResponse(LOGOUT_HTML, env);
  if (method === "GET" && path === "/logout.js") return jsResponse(LOGOUT_JS);
  if (method === "GET" && path === PRIVACY_POLICY_PATH) return htmlResponse(PRIVACY_HTML, env);
  if (method === "GET" && path === "/health") {
    return jsonResponse({
      ok: !!(env.DB && env.ADMIN_API_KEY && env.SERIES_AUTH_SECRET),
      service: "artichoke-account",
      version: env.APP_VERSION || "1.0.0",
      bindings: { db: !!env.DB },
      secretsConfigured: {
        adminApiKey: typeof env.ADMIN_API_KEY === "string" && env.ADMIN_API_KEY.length >= 16,
        seriesAuthSecret: typeof env.SERIES_AUTH_SECRET === "string" && env.SERIES_AUTH_SECRET.length >= 32,
      },
    });
  }
  if (!env.DB) throw new Error("D1 binding DB is missing.");

  if (method === "POST" && path === "/v1/auth/login") return handleLogin(request, env);
  if (method === "POST" && path === "/v1/auth/register") return handleRegister(request, env);
  if (method === "POST" && path === "/v1/auth/logout") return handleLogout(request, env);
  if (method === "POST" && path === "/v1/sso/issue") return handleSsoIssue(request, env);
  if (method === "GET" && path === "/v1/sso/check") return handleSsoCheck(request, env, url);
  if (method === "POST" && path === "/v1/sso/exchange") return handleSsoExchange(request, env);
  if (method === "POST" && path === "/v1/sso/bootstrap") return handleSsoBootstrap(request, env);
  if (method === "POST" && path === "/v1/sso/bootstrap-form") return handleSsoBootstrapForm(request, env);
  if (method === "GET" && path === "/v1/sso/session") return handleSsoSession(request, env);
  if (method === "POST" && path === "/v1/artichoke/migrate") return handleClientMigrate(request, env);
  if (method === "POST" && path === "/v1/account/info") return handleAccountInfo(request, env);
  if (method === "POST" && path === "/v1/account/name") return handleAccountName(request, env);
  if (method === "POST" && path === "/v1/account/password") return handleAccountPassword(request, env);
  if (method === "POST" && path === "/v1/account/consent") return handleAccountConsent(request, env);
  if (method === "POST" && path === "/v1/account/logout-all") return handleAccountLogoutAll(request, env);
  if (method === "POST" && path === "/v1/account/delete") return handleAccountDelete(request, env);
  if (method === "POST" && path === "/v1/token/renew") return handleRenew(request, env);
  if (method === "POST" && path === "/v1/token/reissue") return handleReissue(request, env);
  if (method === "POST" && path === "/v1/data") return handleData(request, env, ctx);

  if (method === "POST" && path === "/v1/auth/passkey/options") return handlePasskeyAuthOptions(request, env);
  if (method === "POST" && path === "/v1/passkeys/register/options") return handlePasskeyRegisterOptions(request, env);
  if (method === "POST" && path === "/v1/passkeys/register") return handlePasskeyRegister(request, env);
  if (method === "POST" && path === "/v1/passkeys/list") return handlePasskeyList(request, env);

  if (method === "POST" && path === "/v1/admin/series") return handleAdminSeriesUpsert(request, env);
  if (method === "GET" && path === "/v1/admin/series") return handleAdminSeriesList(request, env);
  if (method === "POST" && path === "/v1/admin/recovery") return handleAdminRecovery(request, env);
  if (method === "GET" && path === "/v1/admin/recovery") return handleAdminRecoveryList(request, env);
  if (method === "GET" && path.startsWith("/v1/admin/tokens/")) return handleAdminTokenInfo(request, env, path.slice("/v1/admin/tokens/".length));

  throw new ApiError(404, "not_found", "Endpoint not found.");
}

export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get("Origin");
    try {
      if (request.method === "OPTIONS") {
        const res = new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
        return withCors(res, request, env);
      }
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, "") || "/";
      const isStatic = path === "/login" || path === "/ui/login" || path === "/login.js" || path === "/logout" || path === "/logout.html" || path === "/logout.js" || path === "/privacy" || path === "/health";
      // The Worker-hosted login screen (/login) posts to its own origin's API (/v1/auth/login,
      // /v1/auth/passkey/options). Browsers attach an Origin header to those POSTs, so the
      // Worker's own origin is accepted in addition to the ALLOWED_ORIGINS host pages.
      const sameOrigin = !!origin && origin.toLowerCase() === url.origin.toLowerCase();
      if (!isStatic && origin && !sameOrigin && !isOriginAllowed(env, origin)) {
        return jsonResponse({ ok: false, error: { code: "origin_not_allowed", message: "Origin is not allowed." } }, 403);
      }
      const response = await route(request, env, ctx);
      return isStatic ? response : withCors(response, request, env);
    } catch (error) {
      if (error instanceof ApiError) {
        const res = jsonResponse({ ok: false, error: { code: error.code, message: error.message, ...(error.details || {}) } }, error.status);
        return withCors(res, request, env);
      }
      console.error("[artichoke-account] request_failed", error instanceof Error ? error.stack || error.message : String(error));
      const res = jsonResponse({ ok: false, error: { code: "internal_error", message: "Internal server error." } }, 500);
      return withCors(res, request, env);
    }
  },
};
