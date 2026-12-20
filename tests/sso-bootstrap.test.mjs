// Self-contained tests for the central-side Cookie SSO work:
//   - POST /v1/sso/bootstrap (series grant -> Artichoke login + HttpOnly artichoke_sso cookie)
//   - ALLOWED_ORIGINS with the two SK page origins (https://sk-hub.jp, https://account.sk-hub.jp)
//   - handleAccountInfo tolerating a series whose /v1/artichoke/account/usage is 404/unsupported
//     (usage: null) while keeping profile required, and passing SK's limitChars: null through.
//
// Like register-compat.test.mjs this needs no local-only Sentaro fixtures: it runs the real
// central Worker code against the real D1 schema shim (tests/helpers/d1.mjs) and two in-process
// mock series servers that verify the HMAC signatures the same way a real series does.
//
// Grant format under test (must match the SK adapter):
//   grant = base64url(JSON payload) + "." + base64url(HMAC-SHA256(SERIES_SECRET_SK, payloadB64))
//   payload = { series_id, id, sub, iat, exp, nonce }   (iat/exp in Unix seconds)
import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createArtichokeDb } from "./helpers/d1.mjs";
import { hmacSha256, bytesToBase64Url, sha256Hex, hmacHex, safeJsonParse } from "../artichoke-worker/src/util.js";

const SHARED_SECRET = "S".repeat(48);
const SK_SECRET = "K".repeat(48);
const ADMIN_KEY = "A".repeat(40);
const ALLOWED_ORIGINS = [
  "https://artichoke-d-g.github.io",
  "https://search3958.github.io",
  "https://artichoke.sk-hub.jp",
  "https://sk-hub.jp",
  "https://account.sk-hub.jp",
].join(",");
const SK_ORIGIN = "https://sk-hub.jp";
const SK_ACCOUNT_ORIGIN = "https://account.sk-hub.jp";
const SENTARO_ORIGIN = "https://search3958.github.io";
const BASE_TIME = Date.UTC(2026, 11, 20, 0, 0, 0);
const BASE_SEC = Math.floor(BASE_TIME / 1000);

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });
}

// Mock series server: HMAC verified, in-memory token hash store, and configurable account
// profile / usage responses for /v1/artichoke/account/*.
function makeMockSeries(host, { secret, seriesId }) {
  const calls = [];
  const state = {
    tokens: new Map(),
    passwordUser: null, // { id, password, name }
    profile: { status: 200, body: null },
    usage: { status: 200, body: null },
  };
  async function handler(req) {
    const url = new URL(req.url);
    const path = url.pathname;
    const bodyText = await req.text();
    const ts = req.headers.get("X-Artichoke-Timestamp") || "";
    const sig = req.headers.get("X-Artichoke-Signature") || "";
    const expected = await hmacHex(secret, `${ts}\n${req.method}\n${path}${url.search}\n${bodyText}`);
    const body = safeJsonParse(bodyText, {}) || {};
    calls.push({ path, body, sigValid: expected === sig, ts });
    if (expected !== sig) return json({ ok: false, error: { code: "series_auth_invalid", message: "Signature is invalid." } }, 401);

    if (path === "/v1/artichoke/verify") {
      if (state.passwordUser && body.mode === "password"
        && body.id === state.passwordUser.id && body.password === state.passwordUser.password) {
        state.tokens.set(body.token_id, body.token_hash);
        return json({ ok: true, verified: true, user: { id: body.id, name: state.passwordUser.name }, token_id: body.token_id });
      }
      return json({ ok: false, error: { code: "invalid_credentials", message: "ID or credentials are incorrect." } }, 401);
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
      if (state.tokens.get(body.token_id) !== (await sha256Hex(body.token))) {
        return json({ ok: false, error: { code: "token_invalid" } }, 401);
      }
      return json({ ok: true, request_id: body.request_id, status: 200, data: { ok: true, echo: body.request } });
    }
    if (path === "/v1/artichoke/account/profile") {
      const base = {
        ok: true,
        account: {
          id: body.id,
          name: body.action === "update" ? body.name : (state.profile.body?.account?.name ?? body.id),
          iconMimeType: null,
        },
      };
      const status = state.profile.status;
      const payload = status === 200 ? base : (state.profile.body || { ok: false, error: { code: "not_found", message: "Account not found." } });
      return json(payload, status);
    }
    if (path === "/v1/artichoke/account/usage") {
      return json(state.usage.body || { ok: false, error: { code: "not_found", message: "Not found." } }, state.usage.status);
    }
    return json({ ok: false, error: { code: "not_found" } }, 404);
  }
  return { host, handler, calls, state, seriesId };
}

function base64UrlJson(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

async function signGrant(payload, secret) {
  const payloadB64 = base64UrlJson(payload);
  const signature = bytesToBase64Url(await hmacSha256(secret, payloadB64));
  return `${payloadB64}.${signature}`;
}

function makePayload(overrides = {}) {
  const iat = overrides.iat ?? BASE_SEC;
  return {
    series_id: "sk",
    id: "sk_tester01",
    sub: "firebase_uid_tester01",
    iat,
    exp: overrides.exp ?? iat + 60,
    nonce: randomBytes(18).toString("base64url"),
    ...overrides,
  };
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
    SERIES_SECRET_SK: SK_SECRET,
    RP_ID: "artichoke-d-g.github.io",
    ALLOWED_ORIGINS,
    ARTICHOKE_RETRY_DELAY_MS: "0",
    SERIES_FETCH_TIMEOUT_MS: "5000",
    APP_VERSION: "1.0.0-test",
  };

  const sentaro = makeMockSeries("sentaro.example", { secret: SHARED_SECRET, seriesId: "sentaro" });
  const sk = makeMockSeries("sk.example", { secret: SK_SECRET, seriesId: "sk" });
  const routes = new Map([[sentaro.host, sentaro.handler], [sk.host, sk.handler]]);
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
  const okS = await admin({ path: "/v1/admin/series", body: { series_id: "sentaro", name: "Sentaro", base_url: "https://sentaro.example" } });
  if (okS.status !== 201) throw new Error(`registerSeries sentaro failed: ${okS.status} ${okS.text}`);
  const okK = await admin({ path: "/v1/admin/series", body: { series_id: "sk", name: "SK", base_url: "https://sk.example", secret_env: "SERIES_SECRET_SK" } });
  if (okK.status !== 201) throw new Error(`registerSeries sk failed: ${okK.status} ${okK.text}`);

  w = {
    artichokeDb, clock, realDateNow, env, sentaro, sk, call, worker: artichokeWorker,
    async stop() { Date.now = realDateNow; globalThis.fetch = originalFetch; },
  };
});

after(async () => { await w.stop(); });

beforeEach(async () => {
  w.clock.now = BASE_TIME;
  for (const s of [w.sentaro, w.sk]) {
    s.calls.length = 0;
    s.state.tokens.clear();
    s.state.passwordUser = null;
    s.state.profile = { status: 200, body: null };
    s.state.usage = { status: 200, body: null };
  }
  for (const table of ["sso_bootstrap_nonces", "sso_issued_tokens", "sso_sessions", "tokens",
    "series_sync_log", "audit_log", "request_dedup", "token_retries", "passkeys", "webauthn_challenges"]) {
    await w.artichokeDb.prepare(`DELETE FROM ${table}`).run();
  }
});

function cookieFrom(res) {
  const list = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  return list.find((c) => c.startsWith("artichoke_sso=")) || "";
}

const bootstrap = (body, origin = SK_ORIGIN) => w.call({ path: "/v1/sso/bootstrap", body, origin });

async function nonceRows() {
  return (await w.artichokeDb.prepare("SELECT * FROM sso_bootstrap_nonces").all()).results || [];
}
async function tokenRows() {
  return (await w.artichokeDb.prepare("SELECT * FROM tokens").all()).results || [];
}

// ---------------------------------------------------------------------------
// 1. Success path: signed SK grant -> token + SSO cookie + series sync
// ---------------------------------------------------------------------------

test("bootstrap: signed SK grant issues a normal login, SSO cookie, syncs the token hash to both series and records the single-use nonce", async () => {
  const payload = makePayload({ id: "sk_tester01" });
  const grant = await signGrant(payload, SK_SECRET);
  const res = await bootstrap({ series_id: "sk", id: payload.id, grant });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.ok, true);
  assert.equal(res.json.sso, true);
  assert.equal(res.json.via, "series-grant");
  assert.equal(res.json.series_id, "sk");
  assert.equal(res.json.id, "sk_tester01");
  assert.match(res.json.token_id, /^tok/);
  assert.match(res.json.decrypt_key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(res.json.login_mode, undefined, "series bootstrap does not claim password/passkey login_mode");
  assert.equal(typeof res.json.sso_session_expires_at, "number");
  assert.equal(res.json.sync.status, "full");
  assert.deepEqual(res.json.sync.failed_series, []);

  const cookie = cookieFrom(res);
  assert.match(cookie, /^artichoke_sso=sso1\.[A-Za-z0-9_-]{43};/);
  assert.match(cookie, /Path=\//);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
  assert.match(cookie, /SameSite=None/);
  assert.match(cookie, /Max-Age=259200/);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), SK_ORIGIN);
  assert.equal(res.headers.get("Access-Control-Allow-Credentials"), "true");

  // Token row: active, created_by series-sso, owned by sk; the raw token/decrypt key is not stored.
  const rows = await tokenRows();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].user_id, "sk_tester01");
  assert.equal(rows[0].series_id, "sk");
  assert.equal(rows[0].status, "active");
  assert.equal(rows[0].created_by, "series-sso");
  assert.equal(rows[0].token_ciphertext !== null, true);
  assert.ok(!res.text.includes(rows[0].token_hash));
  const dump = JSON.stringify(w.artichokeDb.dumpAll());
  assert.ok(!dump.includes(res.json.decrypt_key), "decrypt_key must never be stored");

  // Both series received the same token hash from the central Worker with valid HMAC signatures.
  for (const series of [w.sentaro, w.sk]) {
    const stored = series.calls.filter((c) => c.path === "/v1/artichoke/store-token-hash");
    assert.equal(stored.length, 1, `${series.seriesId} store-token-hash calls`);
    assert.equal(stored[0].sigValid, true);
    assert.equal(stored[0].body.id, "sk_tester01");
    assert.equal(stored[0].body.token_id, res.json.token_id);
    assert.equal(stored[0].body.token_hash, rows[0].token_hash);
    assert.equal(series.state.tokens.get(res.json.token_id), rows[0].token_hash);
  }

  // Single-use nonce row consumed once.
  const nonces = await nonceRows();
  assert.equal(nonces.length, 1);
  assert.equal(nonces[0].nonce, payload.nonce);
  assert.equal(nonces[0].series_id, "sk");
  assert.equal(nonces[0].user_id, "sk_tester01");
  assert.equal(nonces[0].used_at, BASE_TIME);
  assert.ok(nonces[0].expires_at > BASE_TIME);

  // The cookie is a usable central SSO session from the new SK origin, and /v1/sso/issue works there.
  const session = await w.call({
    method: "GET", path: "/v1/sso/session", origin: SK_ACCOUNT_ORIGIN, headers: { Cookie: cookie.split(";")[0] },
  });
  assert.equal(session.status, 200);
  assert.equal(session.headers.get("Access-Control-Allow-Origin"), SK_ACCOUNT_ORIGIN);
  assert.equal(session.headers.get("Access-Control-Allow-Credentials"), "true");
  assert.equal(session.json.authenticated, true);
  assert.equal(session.json.id, "sk_tester01");
  assert.equal(session.json.series_id, "sk");

  const issued = await w.call({
    path: "/v1/sso/issue", body: {}, origin: SK_ACCOUNT_ORIGIN, headers: { Cookie: cookie.split(";")[0] },
  });
  assert.equal(issued.status, 200, issued.text);
  assert.equal(issued.json.ok, true);
  assert.equal(issued.json.sso, true);
  assert.equal(issued.json.id, "sk_tester01");
  assert.equal(issued.json.series_id, "sk");
  assert.notEqual(issued.json.token_id, res.json.token_id, "SSO issue mints a fresh token");
  assert.equal(issued.headers.get("Access-Control-Allow-Origin"), SK_ACCOUNT_ORIGIN);
  assert.equal(issued.headers.get("Access-Control-Allow-Credentials"), "true");
});

// ---------------------------------------------------------------------------
// 2. Replay, tampered signatures and payload binding
// ---------------------------------------------------------------------------

test("bootstrap: rejects replayed nonces and invalid signatures/payload mismatches, and only a verified grant consumes a nonce", async () => {
  const payload = makePayload({ id: "sk_replay01" });
  const grant = await signGrant(payload, SK_SECRET);

  // Tampered signature (one character changed) -> 401, no nonce row.
  const tampered = grant.slice(0, -1) + (grant.endsWith("A") ? "B" : "A");
  let res = await bootstrap({ series_id: "sk", id: payload.id, grant: tampered });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "invalid_grant");
  assert.equal((await nonceRows()).length, 0);

  // Valid structure signed with the wrong secret (SERIES_AUTH_SECRET instead of SERIES_SECRET_SK).
  res = await bootstrap({ series_id: "sk", id: payload.id, grant: await signGrant(payload, SHARED_SECRET) });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "invalid_grant");
  assert.equal((await nonceRows()).length, 0);

  // Payload bound to another series_id.
  res = await bootstrap({ series_id: "sk", id: payload.id, grant: await signGrant(makePayload({ series_id: "sentaro", nonce: randomBytes(18).toString("base64url") }), SK_SECRET) });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "invalid_grant");

  // Payload bound to another id (request id differs from the signed id).
  res = await bootstrap({ series_id: "sk", id: "sk_other", grant });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "invalid_grant");
  assert.equal((await nonceRows()).length, 0);

  // Missing sub / short nonce -> 401.
  res = await bootstrap({ series_id: "sk", id: payload.id, grant: await signGrant(makePayload({ id: "sk_replay01", sub: "", nonce: randomBytes(18).toString("base64url") }), SK_SECRET) });
  assert.equal(res.status, 401);
  res = await bootstrap({ series_id: "sk", id: payload.id, grant: await signGrant(makePayload({ id: "sk_replay01", nonce: "short" }), SK_SECRET) });
  assert.equal(res.status, 401);
  assert.equal((await nonceRows()).length, 0);
  assert.equal((await tokenRows()).length, 0);

  // Malformed grant strings -> 401 invalid_grant.
  for (const bad of ["", "abc", "a.b.c", "....", null, 42]) {
    res = await bootstrap({ series_id: "sk", id: payload.id, grant: bad });
    assert.equal(res.status, 401, `grant=${JSON.stringify(bad)}`);
    assert.equal(res.json.error.code, "invalid_grant");
  }

  // A valid grant succeeds once.
  res = await bootstrap({ series_id: "sk", id: payload.id, grant });
  assert.equal(res.status, 200, res.text);
  assert.equal((await tokenRows()).length, 1);
  assert.equal((await nonceRows()).length, 1);

  // Replaying the exact same grant -> 401 grant_reused, no second token.
  res = await bootstrap({ series_id: "sk", id: payload.id, grant });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "grant_reused");
  assert.equal((await tokenRows()).length, 1);
  assert.equal((await nonceRows()).length, 1);

  // Same nonce in a freshly signed, otherwise valid grant is still rejected.
  const sameNonce = makePayload({ id: payload.id, nonce: payload.nonce });
  res = await bootstrap({ series_id: "sk", id: payload.id, grant: await signGrant(sameNonce, SK_SECRET) });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "grant_reused");
  assert.equal((await tokenRows()).length, 1);
});

// ---------------------------------------------------------------------------
// 3. Grant lifetime and +/-120s clock window
// ---------------------------------------------------------------------------

test("bootstrap: enforces exp - iat <= 300 seconds and a +/-120 s clock skew window", async () => {
  // Too long a lifetime (301s) -> 401 invalid_grant.
  let res = await bootstrap({ series_id: "sk", id: "sk_time01", grant: await signGrant(makePayload({ id: "sk_time01", iat: BASE_SEC, exp: BASE_SEC + 301 }), SK_SECRET) });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "invalid_grant");

  // Non-positive lifetime -> 401 invalid_grant.
  res = await bootstrap({ series_id: "sk", id: "sk_time01", grant: await signGrant(makePayload({ id: "sk_time01", iat: BASE_SEC, exp: BASE_SEC }), SK_SECRET) });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "invalid_grant");

  // Expired 240s ago -> 401 grant_expired.
  res = await bootstrap({ series_id: "sk", id: "sk_time01", grant: await signGrant(makePayload({ id: "sk_time01", iat: BASE_SEC - 300, exp: BASE_SEC - 240 }), SK_SECRET) });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "grant_expired");

  // Issued 250s in the future -> 401 grant_not_yet_valid.
  res = await bootstrap({ series_id: "sk", id: "sk_time01", grant: await signGrant(makePayload({ id: "sk_time01", iat: BASE_SEC + 250, exp: BASE_SEC + 310 }), SK_SECRET) });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "grant_not_yet_valid");
  assert.equal((await nonceRows()).length, 0);

  // Within skew: iat 110s ago (exp = iat + 60 = 50s ago -> inside the 120s grace) is accepted.
  res = await bootstrap({ series_id: "sk", id: "sk_time_ok1", grant: await signGrant(makePayload({ id: "sk_time_ok1", iat: BASE_SEC - 110, exp: BASE_SEC - 50 }), SK_SECRET) });
  assert.equal(res.status, 200, res.text);

  // Within skew: iat 100s in the future is accepted.
  res = await bootstrap({ series_id: "sk", id: "sk_time_ok2", grant: await signGrant(makePayload({ id: "sk_time_ok2", iat: BASE_SEC + 100, exp: BASE_SEC + 160 }), SK_SECRET) });
  assert.equal(res.status, 200, res.text);
});

// ---------------------------------------------------------------------------
// 4. Origin gate and CORS for SK origins
// ---------------------------------------------------------------------------

test("bootstrap: rejects disallowed or missing Origin and unknown series; OPTIONS allows the two SK page origins with credentials only", async () => {
  const payload = makePayload({ id: "sk_origin01" });
  const grant = await signGrant(payload, SK_SECRET);

  // Disallowed Origin (global gate) and no Origin (handler) -> 403, nonce untouched.
  let res = await bootstrap({ series_id: "sk", id: payload.id, grant }, "https://evil.example");
  assert.equal(res.status, 403);
  assert.equal(res.json.error.code, "origin_not_allowed");
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), null);
  res = await w.call({ path: "/v1/sso/bootstrap", body: { series_id: "sk", id: payload.id, grant } });
  assert.equal(res.status, 403);
  assert.equal(res.json.error.code, "origin_not_allowed");
  assert.equal((await nonceRows()).length, 0);

  // Validation of series_id runs before the grant.
  res = await bootstrap({ series_id: "nope", id: payload.id, grant });
  assert.equal(res.status, 400);
  assert.equal(res.json.error.code, "unknown_series");
  res = await bootstrap({ id: payload.id, grant });
  assert.equal(res.status, 400);
  assert.equal(res.json.error.code, "invalid_series_id");

  // Preflight for both new SK page origins plus the pre-existing origins.
  for (const origin of ["https://sk-hub.jp", "https://account.sk-hub.jp", "https://artichoke.sk-hub.jp",
    "https://artichoke-d-g.github.io", "https://search3958.github.io"]) {
    for (const path of ["/v1/sso/bootstrap", "/v1/sso/issue"]) {
      const pre = await w.call({ method: "OPTIONS", path, origin });
      assert.equal(pre.status, 204);
      assert.equal(pre.headers.get("Access-Control-Allow-Origin"), origin, `${path} ${origin}`);
      assert.equal(pre.headers.get("Access-Control-Allow-Credentials"), "true");
      assert.match(pre.headers.get("Access-Control-Allow-Methods") || "", /POST/);
      assert.match(pre.headers.get("Access-Control-Allow-Headers") || "", /Content-Type/);
    }
  }

  // Preflight from an unlisted origin gets no CORS headers.
  for (const origin of ["https://evil.example", "https://sub.sk-hub.jp", "http://sk-hub.jp"]) {
    const pre = await w.call({ method: "OPTIONS", path: "/v1/sso/bootstrap", origin });
    assert.equal(pre.status, 204);
    assert.equal(pre.headers.get("Access-Control-Allow-Origin"), null, `${origin} must not be reflected`);
    assert.equal(pre.headers.get("Access-Control-Allow-Credentials"), null);
  }

  // The valid grant still works from the account origin too.
  res = await bootstrap({ series_id: "sk", id: payload.id, grant }, SK_ACCOUNT_ORIGIN);
  assert.equal(res.status, 200, res.text);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), SK_ACCOUNT_ORIGIN);
  assert.equal(res.headers.get("Access-Control-Allow-Credentials"), "true");
});

// ---------------------------------------------------------------------------
// 4b. POST /v1/sso/bootstrap-form — top-level form fallback (first-party cookie set, 302 back)
// ---------------------------------------------------------------------------

async function callBootstrapForm(fields, { origin = SK_ACCOUNT_ORIGIN, contentType = "application/x-www-form-urlencoded" } = {}) {
  const headers = new Headers();
  if (contentType) headers.set("Content-Type", contentType);
  if (origin) headers.set("Origin", origin);
  const req = new Request("https://artichoke.example/v1/sso/bootstrap-form", {
    method: "POST", headers, body: new URLSearchParams(fields).toString(),
  });
  const waits = [];
  const ctx = { waitUntil(p) { waits.push(p); }, passThroughOnException() {} };
  const res = await w.worker.fetch(req, w.env, ctx);
  const text = await res.text();
  await Promise.allSettled(waits);
  let parsed = null;
  try { parsed = text ? JSON.parse(text) : null; } catch { /* not json */ }
  return { status: res.status, headers: res.headers, text, json: parsed };
}

test("bootstrap-form: allowed-origin form POST sets the SSO cookie first-party and redirects to return_to; nonce is single-use", async () => {
  const payload = makePayload({ id: "sk_form01" });
  const grant = await signGrant(payload, SK_SECRET);
  const returnTo = "https://artichoke-d-g.github.io/artichoke-account/";
  const res = await callBootstrapForm({ series_id: "sk", id: payload.id, grant, return_to: returnTo });
  assert.equal(res.status, 302, res.text);
  assert.equal(res.headers.get("Location"), returnTo);
  assert.equal(res.headers.get("Cache-Control"), "no-store");
  assert.equal(res.headers.get("Referrer-Policy"), "no-referrer");
  const cookie = cookieFrom(res);
  assert.match(cookie, /^artichoke_sso=sso1\.[A-Za-z0-9_-]{43};/);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
  assert.match(cookie, /SameSite=None/);
  // No token_id / decrypt_key anywhere in the response or redirect URL.
  assert.ok(!res.text.includes("decrypt_key"));
  assert.ok(!res.headers.get("Location").includes("grant"));

  // The cookie is a valid central SSO session and the account screen can issue a token with it.
  const session = await w.call({ method: "GET", path: "/v1/sso/session", origin: "https://artichoke-d-g.github.io", headers: { Cookie: cookie.split(";")[0] } });
  assert.equal(session.status, 200);
  assert.equal(session.json.authenticated, true);
  assert.equal(session.json.id, payload.id);
  assert.equal(session.json.series_id, "sk");
  assert.equal(session.json.form_bootstrap, true);

  // Token row from the form bootstrap + both series received the token hash.
  const rows = await tokenRows();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].created_by, "series-sso");
  for (const series of [w.sentaro, w.sk]) {
    const stored = series.calls.filter((c) => c.path === "/v1/artichoke/store-token-hash");
    assert.equal(stored.length, 1, `${series.seriesId} store-token-hash calls`);
    assert.equal(stored[0].sigValid, true);
    assert.equal(stored[0].body.id, payload.id);
  }
  const issued = await w.call({ path: "/v1/sso/issue", body: {}, origin: "https://artichoke-d-g.github.io", headers: { Cookie: cookie.split(";")[0] } });
  assert.equal(issued.status, 200, issued.text);
  assert.equal(issued.json.id, payload.id);
  assert.equal(issued.json.series_id, "sk");
  assert.ok(!JSON.stringify(w.artichokeDb.dumpAll()).includes(issued.json.decrypt_key), "decrypt_key is never stored");

  // Unauthenticated /v1/sso/session (no cookie) advertises the capability as well.
  const anon = await w.call({ method: "GET", path: "/v1/sso/session", origin: SK_ACCOUNT_ORIGIN });
  assert.equal(anon.status, 200);
  assert.equal(anon.json.authenticated, false);
  assert.equal(anon.json.form_bootstrap, true);

  // Replaying the same grant through the form -> 401 grant_reused.
  const replay = await callBootstrapForm({ series_id: "sk", id: payload.id, grant, return_to: returnTo });
  assert.equal(replay.status, 401);
  assert.equal(replay.json.error.code, "grant_reused");
  assert.equal(cookieFrom(replay), "");
});

test("bootstrap-form: rejects disallowed Origin, invalid return_to, wrong content type and bad grants without consuming the nonce", async () => {
  const payload = makePayload({ id: "sk_form02" });
  const grant = await signGrant(payload, SK_SECRET);
  const returnTo = "https://artichoke-d-g.github.io/artichoke-account/";

  // Unlisted / missing Origin -> 403 (same Origin gate as the fetch bootstrap).
  let res = await callBootstrapForm({ series_id: "sk", id: payload.id, grant, return_to: returnTo }, { origin: "https://evil.example" });
  assert.equal(res.status, 403);
  assert.equal(res.json.error.code, "origin_not_allowed");
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), null);
  res = await callBootstrapForm({ series_id: "sk", id: payload.id, grant, return_to: returnTo }, { origin: null });
  assert.equal(res.status, 403);
  assert.equal(res.json.error.code, "origin_not_allowed");

  // return_to must be HTTPS on an allowed origin (no open redirect, no credentials, fragment dropped).
  for (const bad of ["https://evil.example/steal", "http://artichoke-d-g.github.io/artichoke-account/", "javascript:alert(1)", ""]) {
    res = await callBootstrapForm({ series_id: "sk", id: payload.id, grant, return_to: bad });
    assert.ok(res.status === 400 || res.status === 403, `return_to=${bad} -> ${res.status}`);
    assert.equal(cookieFrom(res), "");
  }
  res = await callBootstrapForm({ series_id: "sk", id: payload.id, grant, return_to: returnTo + "#frag" });
  assert.equal(res.status, 302, res.text);
  assert.equal(res.headers.get("Location"), returnTo);
  // That success consumed the nonce; use a fresh grant for the remaining negative checks.
  const payload2 = makePayload({ id: "sk_form03" });
  const grant2 = await signGrant(payload2, SK_SECRET);

  // Non-form content type -> 415.
  res = await callBootstrapForm({ series_id: "sk", id: payload2.id, grant: grant2, return_to: returnTo }, { contentType: "application/json" });
  assert.equal(res.status, 415);
  assert.equal(res.json.error.code, "form_required");

  // Invalid signature -> 401, nonce untouched, no cookie.
  const tampered = grant2.slice(0, -1) + (grant2.endsWith("A") ? "B" : "A");
  res = await callBootstrapForm({ series_id: "sk", id: payload2.id, grant: tampered, return_to: returnTo });
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "invalid_grant");
  assert.equal(cookieFrom(res), "");
  assert.equal((await nonceRows()).length, 1);

  // Unknown series -> 400.
  res = await callBootstrapForm({ series_id: "nope", id: payload2.id, grant: grant2, return_to: returnTo });
  assert.equal(res.status, 400);
  assert.equal(res.json.error.code, "unknown_series");

  // The untouched grant still works once.
  res = await callBootstrapForm({ series_id: "sk", id: payload2.id, grant: grant2, return_to: returnTo });
  assert.equal(res.status, 302, res.text);
});

// ---------------------------------------------------------------------------
// 5. handleAccountInfo: usage 404/unsupported tolerated (usage: null); limitChars null passed
//    through; real usage errors still fail; Sentaro password login still works.
// ---------------------------------------------------------------------------

test("account info: SK profile loads with usage null when usage is 404/unsupported, passes limitChars: null through, and still fails on real usage errors", async () => {
  const payload = makePayload({ id: "sk_info01" });
  const boot = await bootstrap({ series_id: "sk", id: payload.id, grant: await signGrant(payload, SK_SECRET) });
  assert.equal(boot.status, 200, boot.text);
  const creds = { id: payload.id, token_id: boot.json.token_id, decrypt_key: boot.json.decrypt_key };

  w.sk.state.profile = { status: 200, body: { ok: true, account: { id: payload.id, name: "さく", iconMimeType: null } } };
  w.sk.state.usage = { status: 404, body: { ok: false, error: { code: "not_found", message: "Not found." } } };

  let res = await w.call({ path: "/v1/account/info", body: creds, origin: SK_ACCOUNT_ORIGIN });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.ok, true);
  assert.equal(res.json.series_id, "sk");
  assert.equal(res.json.account.name, "さく");
  assert.equal(res.json.usage, null, "404 usage is tolerated as null");
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), SK_ACCOUNT_ORIGIN);

  // 501 and an explicit unsupported error code are also treated as "no usage".
  w.sk.state.usage = { status: 501, body: { ok: false, error: { code: "not_implemented" } } };
  res = await w.call({ path: "/v1/account/info", body: creds, origin: SK_ACCOUNT_ORIGIN });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.usage, null);

  w.sk.state.usage = { status: 400, body: { ok: false, error: { code: "usage_not_supported", message: "Usage is not supported." } } };
  res = await w.call({ path: "/v1/account/info", body: creds, origin: SK_ACCOUNT_ORIGIN });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.usage, null);

  // SK usage shape: limitChars null + per-item limit in limits is passed through unchanged.
  const skUsage = {
    usedChars: 42, usedBytes: 220, limitChars: null, limitBytes: null, items: 3,
    limits: { maxStorageValueChars: 100000, maxStoragePaths: 1000, maxBodyChars: 400000 },
  };
  w.sk.state.usage = { status: 200, body: { ok: true, usage: skUsage } };
  res = await w.call({ path: "/v1/account/info", body: creds, origin: SK_ACCOUNT_ORIGIN });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.usage.limitChars, null);
  assert.equal(res.json.usage.usedChars, 42);
  assert.equal(res.json.usage.limits.maxStorageValueChars, 100000);

  // Sentaro-shaped usage (limitChars 200000) is passed through unchanged as before.
  const sentaroUsage = {
    usedChars: 1000, usedBytes: 4096, limitChars: 200000, limitBytes: 200000, percent: 0.5,
    domains: 2, items: 5, limits: { maxDataChars: 200000, maxStorageValueChars: 100000 },
  };
  w.sk.state.usage = { status: 200, body: { ok: true, usage: sentaroUsage } };
  res = await w.call({ path: "/v1/account/info", body: creds, origin: SK_ACCOUNT_ORIGIN });
  assert.equal(res.status, 200, res.text);
  assert.deepEqual(res.json.usage, sentaroUsage);

  // A real usage failure (500) still fails the request, and a missing profile is still 404.
  w.sk.state.usage = { status: 500, body: { ok: false, error: { code: "temporary_error", message: "Upstream failed." } } };
  res = await w.call({ path: "/v1/account/info", body: creds, origin: SK_ACCOUNT_ORIGIN });
  assert.equal(res.status, 502);
  assert.equal(res.json.error.code, "temporary_error");

  w.sk.state.usage = { status: 200, body: { ok: true, usage: skUsage } };
  w.sk.state.profile = { status: 404, body: { ok: false, error: { code: "not_found" } } };
  res = await w.call({ path: "/v1/account/info", body: creds, origin: SK_ACCOUNT_ORIGIN });
  assert.equal(res.status, 404);
  assert.equal(res.json.error.code, "account_not_found");
});

test("regression: the existing Sentaro password login still completes and sets the SSO cookie", async () => {
  w.sentaro.state.passwordUser = { id: "sentaro_user", password: "correct horse battery", name: "Sentaro User" };
  const res = await w.call({
    path: "/v1/auth/login", origin: SENTARO_ORIGIN,
    body: { series_id: "sentaro", id: "sentaro_user", mode: "password", password: "correct horse battery" },
  });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.ok, true);
  assert.equal(res.json.series_id, "sentaro");
  assert.match(cookieFrom(res), /^artichoke_sso=sso1\./);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), SENTARO_ORIGIN);

  const bad = await w.call({
    path: "/v1/auth/login", origin: SENTARO_ORIGIN,
    body: { series_id: "sentaro", id: "sentaro_user", mode: "password", password: "wrong password" },
  });
  assert.equal(bad.status, 401);
  assert.equal(bad.json.error.code, "invalid_credentials");
});
