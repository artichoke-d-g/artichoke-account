// Self-contained tests for the /v1/auth/register adjustments:
//   1. validateRegisterId accepts the same 1-64 character IDs as normalizeUserId
//      (SK series shadow IDs are `sk_` + Firebase UID: 28+ characters).
//   2. A series whose sign-in lives in an external identity provider (SK / Firebase) accepts
//      /v1/artichoke/register but rejects the immediate internal password verify with 401
//      invalid_credentials. The registration itself must still succeed (201 registered:true,
//      login_completed:false, no token / decrypt_key / SSO cookie), while a password-capable
//      series (Sentaro) keeps completing the 6-step login exactly as before.
//
// Unlike the other test files this one needs no local-only Sentaro fixtures
// (sentaro-existing/, sentaro-0f8-extension/dist/): it runs the real central Worker code
// against the real D1 schema shim (tests/helpers/d1.mjs) and two in-process mock series
// servers that verify the HMAC signatures the same way a real series does.
import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createArtichokeDb } from "./helpers/d1.mjs";
import { hmacHex, sha256Hex, safeJsonParse } from "../artichoke-worker/src/util.js";

const SHARED_SECRET = "S".repeat(48);
const ADMIN_KEY = "A".repeat(40);
const ALLOWED_ORIGINS = "https://artichoke-d-g.github.io,https://search3958.github.io";
const SENTARO_ORIGIN = "https://search3958.github.io";
const BASE_TIME = Date.UTC(2026, 11, 20, 0, 0, 0);

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });
}

// Mock series server. `passwordLogin: true` behaves like Sentaro (register + password verify);
// `passwordLogin: false` behaves like SK (register 201, but password verify 401 invalid_credentials).
function makeMockSeries(host, { passwordLogin = true, requireIdPrefix = "", verifyHttp = 200 } = {}) {
  const calls = [];
  const state = {
    accounts: new Map(),      // id -> password (password-capable series only)
    tokens: new Map(),        // token_id -> token_hash
    verifyHttp,               // override: non-200 makes /v1/artichoke/verify answer this status
    downOnVerify: false,      // true: verify throws (series unreachable from central)
    passwordLogin,
    requireIdPrefix,
  };
  async function handler(req) {
    const url = new URL(req.url);
    const path = url.pathname;
    const bodyText = await req.text();
    const ts = req.headers.get("X-Artichoke-Timestamp") || "";
    const sig = req.headers.get("X-Artichoke-Signature") || "";
    const expected = await hmacHex(SHARED_SECRET, `${ts}\n${req.method}\n${path}${url.search}\n${bodyText}`);
    const body = safeJsonParse(bodyText, {}) || {};
    calls.push({ path, body, sigValid: expected === sig });
    if (expected !== sig) return json({ ok: false, error: { code: "series_auth_invalid", message: "Signature is invalid." } }, 401);
    if (path === "/v1/artichoke/register") {
      if (state.requireIdPrefix && !String(body.id).startsWith(state.requireIdPrefix)) {
        return json({ ok: false, error: { code: "invalid_id", message: `ID must start with ${state.requireIdPrefix}.` } }, 400);
      }
      if (state.accounts.has(body.id)) {
        return json({ ok: false, error: { code: "id_exists", message: "This ID is already registered." } }, 409);
      }
      state.accounts.set(body.id, body.password);
      return json({ ok: true, registered: true, user: { id: body.id, name: body.name ?? null } }, 201);
    }
    if (path === "/v1/artichoke/verify") {
      if (state.downOnVerify) throw new TypeError(`fetch failed (${host})`);
      if (state.verifyHttp !== 200) return json({ ok: false, error: { code: "temporarily_unavailable" } }, state.verifyHttp);
      const expectedPassword = state.accounts.get(body.id);
      const ok = state.passwordLogin && body.mode === "password" && expectedPassword !== undefined && body.password === expectedPassword;
      if (!ok) return json({ ok: false, error: { code: "invalid_credentials", message: "ID or credentials are incorrect." } }, 401);
      state.tokens.set(body.token_id, body.token_hash);
      return json({ ok: true, verified: true, user: { id: body.id }, token_id: body.token_id });
    }
    if (path === "/v1/artichoke/store-token-hash") {
      state.tokens.set(body.token_id, body.token_hash);
      return json({ ok: true, stored: true, token_id: body.token_id, status: "active" });
    }
    if (path === "/v1/artichoke/revoke") {
      const had = state.tokens.delete(body.token_id);
      return json({ ok: true, revoked: had ? 1 : 0 });
    }
    if (path === "/v1/artichoke/data") {
      if (state.tokens.get(body.token_id) !== (await sha256Hex(body.token))) return json({ ok: false, error: { code: "token_invalid" } }, 401);
      return json({ ok: true, request_id: body.request_id, status: 200, data: { ok: true, echo: body.request } });
    }
    return json({ ok: false, error: { code: "not_found" } }, 404);
  }
  return { host, handler, calls, state };
}

let w;

before(async () => {
  const artichokeDb = await createArtichokeDb();
  const artichokeWorker = (await import("../artichoke-worker/src/index.js")).default;

  const clock = { now: BASE_TIME };
  const realDateNow = Date.now;
  Date.now = () => clock.now;

  const env = {
    DB: artichokeDb,
    ADMIN_API_KEY: ADMIN_KEY,
    SERIES_AUTH_SECRET: SHARED_SECRET,
    RP_ID: "artichoke-d-g.github.io",
    ALLOWED_ORIGINS,
    ARTICHOKE_RETRY_DELAY_MS: "0",
    SERIES_FETCH_TIMEOUT_MS: "5000",
    APP_VERSION: "1.0.0-test",
  };

  // sentaro-like: password verify works (existing behavior must not change).
  const sentaro = makeMockSeries("sentaro.example", { passwordLogin: true });
  // sk-like: register works for sk_ ids, but password verify is unavailable (external auth).
  const sk = makeMockSeries("sk.example", { passwordLogin: false, requireIdPrefix: "sk_" });
  // broken: register succeeds, verify answers 503 (not the 401 invalid_credentials case).
  const broken = makeMockSeries("broken.example", { passwordLogin: true, verifyHttp: 503 });
  const routes = new Map([sentaro, sk, broken].map((s) => [s.host, s.handler]));

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input.url;
    const u = new URL(url);
    const handler = routes.get(u.host);
    if (!handler) throw new TypeError(`fetch failed (no route for host ${u.host})`);
    return handler(new Request(url, init));
  };

  async function call({ method = "POST", path = "/", body, headers = {}, origin = null } = {}) {
    const h = new Headers(headers);
    if (body !== undefined) h.set("Content-Type", "application/json");
    if (origin) h.set("Origin", origin);
    const req = new Request(`https://artichoke.example${path}`, {
      method, headers: h, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const waits = [];
    const ctx = { waitUntil(p) { waits.push(p); }, passThroughOnException() {} };
    const res = await artichokeWorker.fetch(req, env, ctx);
    const text = await res.text();
    await Promise.allSettled(waits);
    let parsed = null;
    try { parsed = text ? JSON.parse(text) : null; } catch { /* not json */ }
    return { status: res.status, headers: res.headers, text, json: parsed };
  }

  const admin = (opts) => call({ ...opts, headers: { Authorization: `Bearer ${ADMIN_KEY}`, ...(opts.headers || {}) } });

  for (const [seriesId, baseUrl] of [["sentaro", "https://sentaro.example"], ["sk", "https://sk.example"], ["broken", "https://broken.example"]]) {
    const res = await admin({ path: "/v1/admin/series", body: { series_id: seriesId, name: seriesId, base_url: baseUrl } });
    if (res.status !== 201) throw new Error(`registerSeries ${seriesId} failed: ${res.status} ${res.text}`);
  }

  w = {
    artichokeDb, clock, realDateNow,
    sentaro, sk, broken,
    call, admin,
    async stop() { Date.now = realDateNow; globalThis.fetch = originalFetch; },
  };
});

after(async () => { await w.stop(); });
beforeEach(() => {
  w.clock.now = BASE_TIME;
  for (const s of [w.sentaro, w.sk, w.broken]) {
    s.calls.length = 0;
    s.state.verifyHttp = s === w.broken ? 503 : 200;
    s.state.downOnVerify = false;
  }
});

const register = (body, opts = {}) => w.call({ path: "/v1/auth/register", body, origin: SENTARO_ORIGIN, ...opts });

function cookieFrom(res) {
  const list = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  return list.find((c) => c.startsWith("artichoke_sso=")) || "";
}

function callsTo(series, path) {
  return series.calls.filter((c) => c.path === path);
}

// ---------------------------------------------------------------------------
// ① validateRegisterId: 1-64 characters, same rule as normalizeUserId
// ---------------------------------------------------------------------------

test("register: 21-64 character sk_ IDs pass validation; 65 characters is still invalid_id", async () => {
  const skUid = "abcdefghijklmnopqrstuvwxy"; // 25 chars → shadow id is 28 chars (was rejected at >20)
  const shadowId = `sk_${skUid}`;
  assert.equal(shadowId.length, 28);

  const res = await register({ series_id: "sk", id: shadowId, password: "brandnewpass1", name: "  咲榮  " });
  assert.equal(res.status, 201, res.text);
  assert.equal(res.json.ok, true);
  assert.equal(res.json.registered, true);
  assert.equal(res.json.id, shadowId, "id is lowercased and kept at full length");
  assert.equal(res.json.series_id, "sk");

  // The series received the full 28-character id and the trimmed name.
  const regCalls = callsTo(w.sk, "/v1/artichoke/register");
  assert.equal(regCalls.length, 1);
  assert.deepEqual(regCalls[0].body, { id: shadowId, password: "brandnewpass1", name: "咲榮" });
  assert.ok(regCalls[0].sigValid, "register call is HMAC-signed");

  // 64 characters (the upper bound) is accepted too.
  const id64 = "sk_" + "a".repeat(61);
  assert.equal(id64.length, 64);
  const res64 = await register({ series_id: "sk", id: id64, password: "brandnewpass1" });
  assert.equal(res64.status, 201, res64.text);
  assert.equal(res64.json.id, id64);
  assert.equal(res64.json.registered, true);

  // 65 characters is rejected by the central validation, before any series call.
  const id65 = "sk_" + "a".repeat(62);
  assert.equal(id65.length, 65);
  const skRegBefore = callsTo(w.sk, "/v1/artichoke/register").length;
  const tooLong = await register({ series_id: "sk", id: id65, password: "brandnewpass1" });
  assert.equal(tooLong.status, 400);
  assert.equal(tooLong.json.error.code, "invalid_id");
  assert.equal(tooLong.json.error.message, "ID must be 1-64 characters.");
  assert.equal(callsTo(w.sk, "/v1/artichoke/register").length, skRegBefore, "no series call for an invalid id");

  // Allowed characters and lowercasing are unchanged.
  const upper = await register({ series_id: "sk", id: "SK_ABC123", password: "brandnewpass1" });
  assert.equal(upper.status, 201, upper.text);
  assert.equal(upper.json.id, "sk_abc123");
  const badChar = await register({ series_id: "sk", id: "sk_bad id!", password: "brandnewpass1" });
  assert.equal(badChar.status, 400);
  assert.equal(badChar.json.error.code, "invalid_id");
  assert.equal(badChar.json.error.message, "ID contains unsupported characters.");
  const empty = await register({ series_id: "sk", id: "   ", password: "brandnewpass1" });
  assert.equal(empty.status, 400);
  assert.equal(empty.json.error.code, "invalid_id");
});

// ---------------------------------------------------------------------------
// ② external-auth series: registered, but no session is issued
// ---------------------------------------------------------------------------

test("register: SK-like series → 201 registered:true, login_completed:false, no token / decrypt_key / SSO cookie", async () => {
  const id = "sk_externalauthseriesuser1";

  const res = await register({ series_id: "sk", id, password: "brandnewpass1" });
  assert.equal(res.status, 201, res.text);
  assert.equal(res.json.ok, true);
  assert.equal(res.json.registered, true);
  assert.equal(res.json.login_completed, false);
  assert.equal(res.json.id, id);
  assert.equal(res.json.series_id, "sk");
  assert.equal(Object.prototype.hasOwnProperty.call(res.json, "token_id"), false, "no token may be issued");
  assert.equal(Object.prototype.hasOwnProperty.call(res.json, "decrypt_key"), false, "no decrypt key may be issued");
  assert.equal(Object.prototype.hasOwnProperty.call(res.json, "expires_at"), false);
  assert.equal(cookieFrom(res), "", "no SSO cookie without a session");

  // The internal 6-step login did try password verification (and the SK-like series said no).
  const verifyCalls = callsTo(w.sk, "/v1/artichoke/verify");
  assert.equal(verifyCalls.length, 1, "internal verification attempted");
  assert.equal(verifyCalls[0].body.mode, "password");
  assert.equal(verifyCalls[0].body.password, "brandnewpass1");
  assert.equal(verifyCalls[0].body.id, id);
  assert.ok(verifyCalls[0].sigValid);
  assert.equal(callsTo(w.sk, "/v1/artichoke/store-token-hash").length, 0, "failed login never reaches the hash sync step");
  assert.equal(callsTo(w.sentaro, "/v1/artichoke/store-token-hash").length, 0);

  // Central DB: no active token and no SSO session for the account; the rejected attempt stays inert.
  const active = await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens WHERE user_id = ? AND status = 'active'").bind(id).first();
  assert.equal(active.n, 0);
  const rejected = await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens WHERE user_id = ? AND status = 'rejected' AND revoke_reason = 'verification_failed'").bind(id).first();
  assert.equal(rejected.n, 1);
  const ciphertext = await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens WHERE user_id = ? AND token_ciphertext IS NOT NULL").bind(id).first();
  assert.equal(ciphertext.n, 0, "no encrypted token was ever stored");
  const sessions = await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM sso_sessions WHERE user_id = ?").bind(id).first();
  assert.equal(sessions.n, 0);

  // Audit trail records the registration and the pending login.
  const events = (await w.artichokeDb.prepare("SELECT event FROM audit_log WHERE user_id = ? ORDER BY id").bind(id).all()).results.map((r) => r.event);
  assert.ok(events.includes("register.success"));
  assert.ok(events.includes("register.login_pending"));

  // Registering the same id again is still a duplicate (409 id_exists), never a second account.
  const dup = await register({ series_id: "sk", id, password: "brandnewpass1" });
  assert.equal(dup.status, 409);
  assert.equal(dup.json.error.code, "id_exists");

  // Password login on the SK-like series is unchanged: 401 invalid_credentials, no token.
  const login = await w.call({ path: "/v1/auth/login", origin: SENTARO_ORIGIN, body: { series_id: "sk", id, mode: "password", password: "brandnewpass1" } });
  assert.equal(login.status, 401);
  assert.equal(login.json.error.code, "invalid_credentials");
});

// ---------------------------------------------------------------------------
// ② password-capable series (Sentaro): existing behavior is untouched
// ---------------------------------------------------------------------------

test("register: Sentaro-like series still completes the 6-step login (201 + token + SSO cookie + sync)", async () => {
  const res = await register({ series_id: "sentaro", id: "NewBie", password: "brandnewpass1" });
  assert.equal(res.status, 201, res.text);
  const b = res.json;
  assert.equal(b.ok, true);
  assert.equal(b.registered, true);
  assert.equal(b.id, "newbie");
  assert.equal(b.series_id, "sentaro");
  assert.equal(Object.prototype.hasOwnProperty.call(b, "login_completed"), false, "the normal issued response shape is unchanged");
  assert.match(b.token_id, /^tok/);
  assert.match(b.decrypt_key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(b.login_mode, "password");
  assert.equal(b.expires_at - b.issued_at, 72 * 60 * 60 * 1000);
  assert.equal(b.renew_after - b.issued_at, 24 * 60 * 60 * 1000);
  assert.equal(b.degraded, false);
  assert.equal(b.sync.status, "full");
  assert.deepEqual(b.sync.failed_series, []);
  assert.equal(b.sync.results.length, 2, "the other enabled series (sk, broken) got the token hash");
  assert.equal(b.token, undefined, "raw token is never returned");

  assert.match(cookieFrom(res), /^artichoke_sso=sso1\./);

  // Token is active in the central DB, encrypted, and the account is registered on the series.
  const row = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(b.token_id).first();
  assert.equal(row.status, "active");
  assert.equal(row.user_id, "newbie");
  assert.equal(row.login_mode, "password");
  assert.ok(row.token_ciphertext && row.token_ciphertext.length > 20);
  assert.equal((await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM sso_sessions WHERE user_id = ?").bind("newbie").first()).n, 1);
  assert.equal(w.sentaro.state.accounts.get("newbie"), "brandnewpass1");

  // The issued credentials work for a data request against the owning series.
  const data = await w.call({
    path: "/v1/data", origin: SENTARO_ORIGIN,
    body: { id: "newbie", token_id: b.token_id, decrypt_key: b.decrypt_key, request_id: "req-register-1", request: { method: "GET", path: "/v1/storage/list" } },
  });
  assert.equal(data.status, 200, data.text);
  assert.equal(data.json.series_id, "sentaro");
  assert.equal(data.json.response.data.ok, true);

  // A 21-64 character id on a password-capable series also works end-to-end (validation is shared).
  const longId = "long-sentaro-account-id-1234567890";
  assert.ok(longId.length > 20 && longId.length <= 64);
  const longRes = await register({ series_id: "sentaro", id: longId, password: "brandnewpass1" });
  assert.equal(longRes.status, 201, longRes.text);
  assert.equal(longRes.json.id, longId);
  assert.match(longRes.json.token_id, /^tok/);
  assert.match(longRes.json.decrypt_key, /^[A-Za-z0-9_-]{43}$/);

  // Wrong-shape registrations are rejected exactly as before, without touching the series.
  const dup = await register({ series_id: "sentaro", id: "newbie", password: "brandnewpass1" });
  assert.equal(dup.status, 409);
  assert.equal(dup.json.error.code, "id_exists");
  const shortPw = await register({ series_id: "sentaro", id: "zz-new-id", password: "short" });
  assert.equal(shortPw.status, 400);
  assert.equal(shortPw.json.error.code, "invalid_password");
  const noSeries = await register({ series_id: "nope", id: "zz-new-id", password: "brandnewpass1" });
  assert.equal(noSeries.status, 400);
  assert.equal(noSeries.json.error.code, "unknown_series");
  const evil = await register({ series_id: "sentaro", id: "zz-new-id", password: "brandnewpass1" }, { origin: "https://evil.example" });
  assert.equal(evil.status, 403);
  assert.equal(evil.json.error.code, "origin_not_allowed");

  // Login for the new account works with the series' password check.
  const login = await w.call({ path: "/v1/auth/login", origin: SENTARO_ORIGIN, body: { series_id: "sentaro", id: "newbie", mode: "password", password: "brandnewpass1" } });
  assert.equal(login.status, 200, login.text);
  assert.match(login.json.token_id, /^tok/);
  const wrong = await w.call({ path: "/v1/auth/login", origin: SENTARO_ORIGIN, body: { series_id: "sentaro", id: "newbie", mode: "password", password: "wrong-password-x" } });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.json.error.code, "invalid_credentials");
});

// ---------------------------------------------------------------------------
// ② only 401 invalid_credentials takes the new branch; other failures stay errors
// ---------------------------------------------------------------------------

test("register: verification failures other than 401 invalid_credentials still fail the request as before", async () => {
  // Series verify answers 503 → the internal login reports series_verification_error (502), unchanged.
  const brokenRes = await register({ series_id: "broken", id: "broken-user-1", password: "brandnewpass1" });
  assert.equal(brokenRes.status, 502, brokenRes.text);
  assert.equal(brokenRes.json.ok, false);
  assert.equal(brokenRes.json.error.code, "series_verification_error");
  assert.equal(Object.prototype.hasOwnProperty.call(brokenRes.json, "registered"), false);

  // Series verify is unreachable (fetch throws) → series_unavailable (502), unchanged.
  w.sentaro.state.downOnVerify = true;
  const downRes = await register({ series_id: "sentaro", id: "down-user-1", password: "brandnewpass1" });
  assert.equal(downRes.status, 502, downRes.text);
  assert.equal(downRes.json.error.code, "series_unavailable");
  w.sentaro.state.downOnVerify = false;

  // In both cases the registration itself did reach the series exactly once, no active token exists.
  assert.equal(w.broken.state.accounts.get("broken-user-1"), "brandnewpass1");
  assert.equal(w.sentaro.state.accounts.get("down-user-1"), "brandnewpass1");
  const activeBroken = await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens WHERE user_id = ? AND status = 'active'").bind("broken-user-1").first();
  assert.equal(activeBroken.n, 0);
  const activeDown = await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens WHERE user_id = ? AND status = 'active'").bind("down-user-1").first();
  assert.equal(activeDown.n, 0);
});
