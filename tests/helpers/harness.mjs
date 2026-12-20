// Shared test harness: in-process Cloudflare Worker invocation over a fake global fetch router,
// SQLite-backed D1 shims, controllable clock and HMAC-verified mock series servers.
import { createSentaroDb, createArtichokeDb } from "./d1.mjs";
import { sha256Hex, hmacHex, safeJsonParse } from "../../artichoke-worker/src/util.js";

export const SHARED_SECRET = "S".repeat(48);
export const ADMIN_KEY = "A".repeat(40);
export const RP_ID = "artichoke-d-g.github.io";
export const ALLOWED_ORIGINS = "https://artichoke-d-g.github.io,https://search3958.github.io";
export const SENTARO_ORIGIN = "https://search3958.github.io";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });
}

function makeCtx() {
  const waits = [];
  return { waitUntil(p) { waits.push(p); }, passThroughOnException() {}, waits };
}

export async function setupWorld() {
  const artichokeDb = await createArtichokeDb();
  const sentaroDb = await createSentaroDb();
  const artichokeWorker = (await import("../../artichoke-worker/src/index.js")).default;
  const sentaroWorker = (await import("../../sentaro-0f8-extension/dist/worker.patched.mjs")).default;

  const clock = { now: Date.UTC(2026, 11, 20, 0, 0, 0) };
  const realDateNow = Date.now;
  Date.now = () => clock.now;

  const artichokeEnv = {
    DB: artichokeDb,
    ADMIN_API_KEY: ADMIN_KEY,
    SERIES_AUTH_SECRET: SHARED_SECRET,
    RP_ID,
    ALLOWED_ORIGINS,
    ARTICHOKE_RETRY_DELAY_MS: "0",
    SERIES_FETCH_TIMEOUT_MS: "5000",
    APP_VERSION: "1.0.0-test",
  };
  const sentaroEnv = {
    DB: sentaroDb,
    ACCOUNT_MASTER_SECRET: "m".repeat(48),
    DOMAIN_INDEX_SECRET: "d".repeat(48),
    TOKEN_PBKDF2_PEPPER: "p".repeat(48),
    TOKEN_SIGNING_SECRET: "s".repeat(48),
    SERIES_AUTH_SECRET: SHARED_SECRET,
    STORAGE_MASTER_KEY: "T".repeat(48),
  };

  const routes = new Map();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input.url;
    const u = new URL(url);
    const handler = routes.get(u.host);
    if (!handler) throw new TypeError(`fetch failed (no route for host ${u.host})`);
    return handler(new Request(url, init));
  };

  // --- Sentaro series (patched production worker + Artichoke extension) ---
  const sentaroObs = { calls: [], verifyPayloads: [], verifyTokenStates: [], verifyResponses: [], verifyAt: 0, responsesWithTokenHash: [] };
  routes.set("sentaro.example", async (req) => {
    const url = new URL(req.url);
    sentaroObs.calls.push({ method: req.method, path: url.pathname });
    if (url.pathname === "/v1/artichoke/verify") {
      const body = JSON.parse(await req.clone().text());
      sentaroObs.verifyPayloads.push(body);
      sentaroObs.verifyAt = realDateNow();
      const row = await artichokeDb.prepare("SELECT status, token_ciphertext FROM tokens WHERE token_id = ?").bind(body.token_id).first();
      sentaroObs.verifyTokenStates.push(row ? { status: row.status, ciphertext: row.token_ciphertext } : null);
    }
    if (url.pathname === "/v1/artichoke/store-token-hash") {
      const body = JSON.parse(await req.clone().text());
      sentaroObs.responsesWithTokenHash.push({ at: realDateNow(), body });
    }
    const res = await sentaroWorker.fetch(req, sentaroEnv, makeCtx());
    if (url.pathname === "/v1/artichoke/verify") sentaroObs.verifyResponses.push({ status: res.status });
    return res;
  });
  const sentaroCalls = (path) => sentaroObs.calls.filter((c) => c.path === path).length;

  // --- Mock series (HMAC verified, in-memory token hash store + request_id dedup) ---
  function makeMockSeries(host, { secret = SHARED_SECRET } = {}) {
    const calls = [];
    const tokens = new Map();
    const dedup = new Map();
    const state = { failing: false, delayMs: 0, attempts: 0, revokeCalls: 0, storeCalls: 0, dataCalls: 0, notifiedAt: 0, accounts: new Map(), verifyCalls: 0 };
    async function handler(req) {
      const url = new URL(req.url);
      const path = url.pathname;
      const bodyText = await req.text();
      const ts = req.headers.get("X-Artichoke-Timestamp") || "";
      const sig = req.headers.get("X-Artichoke-Signature") || "";
      const expected = await hmacHex(secret, `${ts}\n${req.method}\n${path}${url.search}\n${bodyText}`);
      state.attempts++;
      const body = safeJsonParse(bodyText, {}) || {};
      calls.push({ path, body, ts, sigValid: expected === sig });
      if (state.delayMs) await sleep(state.delayMs);
      if (expected !== sig) return json({ ok: false, error: { code: "series_auth_invalid" } }, 401);
      if (state.failing) return json({ ok: false, error: { code: "temporarily_unavailable" } }, 503);
      if (path === "/v1/artichoke/store-token-hash") {
        state.storeCalls++;
        tokens.set(body.token_id, body.token_hash);
        state.notifiedAt = realDateNow();
        return json({ ok: true, stored: true });
      }
      if (path === "/v1/artichoke/revoke") {
        state.revokeCalls++;
        const had = tokens.delete(body.token_id);
        return json({ ok: true, revoked: had ? 1 : 0 });
      }
      if (path === "/v1/artichoke/data") {
        state.dataCalls++;
        if (tokens.get(body.token_id) !== (await sha256Hex(body.token))) return json({ ok: false, error: { code: "token_invalid" } }, 401);
        if (dedup.has(body.request_id)) return json(dedup.get(body.request_id), 200);
        const out = { ok: true, request_id: body.request_id, status: 200, data: { ok: true, echo: body.request } };
        dedup.set(body.request_id, out);
        return json(out, 200);
      }
      if (path === "/v1/artichoke/verify") {
        // Behaves like a real series: only accounts in state.accounts verify, with their password.
        state.verifyCalls++;
        const expectedPassword = state.accounts.get(body.id);
        const passwordOk = body.mode === "passkey" ? !!(body.passkey && body.passkey.verified === true) : body.password === expectedPassword;
        if (expectedPassword === undefined || !passwordOk) {
          return json({ ok: false, error: { code: "invalid_credentials", message: "ID or credentials are incorrect." } }, 401);
        }
        tokens.set(body.token_id, body.token_hash);
        return json({ ok: true, verified: true, user: { id: body.id }, token_id: body.token_id });
      }
      return json({ ok: false, error: { code: "not_found" } }, 404);
    }
    return { host, handler, calls, tokens, dedup, state };
  }
  const seriesB = makeMockSeries("series-b.example");
  const seriesC = makeMockSeries("series-c.example");
  routes.set(seriesB.host, seriesB.handler);
  routes.set(seriesC.host, seriesC.handler);

  async function call(worker, env, { method = "POST", path = "/", body, headers = {}, origin = null, base = "https://artichoke.example" }) {
    const h = new Headers(headers);
    if (body !== undefined) h.set("Content-Type", "application/json");
    if (origin) h.set("Origin", origin);
    const req = new Request(base + path, { method, headers: h, body: body === undefined ? undefined : (typeof body === "string" ? body : JSON.stringify(body)) });
    const ctx = makeCtx();
    const res = await worker.fetch(req, env, ctx);
    const text = await res.text();
    await Promise.allSettled(ctx.waits);
    let parsed = null;
    try { parsed = text ? JSON.parse(text) : null; } catch { /* not json */ }
    return { status: res.status, headers: res.headers, text, json: parsed };
  }

  const artichoke = (opts) => call(artichokeWorker, artichokeEnv, opts);
  const sentaro = (opts) => call(sentaroWorker, sentaroEnv, { base: "https://sentaro.example", ...opts });
  const admin = (opts) => artichoke({ ...opts, headers: { Authorization: `Bearer ${ADMIN_KEY}`, ...(opts.headers || {}) } });

  async function registerSeries(seriesId, baseUrl, extra = {}) {
    const res = await admin({ path: "/v1/admin/series", body: { series_id: seriesId, name: seriesId, base_url: baseUrl, ...extra } });
    if (res.status !== 201) throw new Error(`registerSeries ${seriesId} failed: ${res.status} ${res.text}`);
    return res;
  }

  async function registerAccount(id, password, name = id) {
    const res = await sentaro({ path: "/v1/accounts/register", body: { id, password, name }, origin: SENTARO_ORIGIN });
    if (res.status !== 201) throw new Error(`registerAccount ${id} failed: ${res.status} ${res.text}`);
    return res.json;
  }

  async function login(id, password = "password123", extra = {}) {
    return artichoke({ path: "/v1/auth/login", body: { series_id: "sentaro", id, mode: "password", password, ...extra } });
  }

  const advance = (ms) => { clock.now += ms; };
  const setNow = (ms) => { clock.now = ms; };

  async function bootstrap({ accounts = ["alice", "bob"] } = {}) {
    await registerSeries("sentaro", "https://sentaro.example");
    await registerSeries("series-b", "https://series-b.example");
    await registerSeries("series-c", "https://series-c.example");
    for (const id of accounts) await registerAccount(id, "password123", id);
  }

  async function stop() {
    Date.now = realDateNow;
    globalThis.fetch = originalFetch;
  }

  return {
    artichokeWorker, sentaroWorker, artichokeEnv, sentaroEnv, artichokeDb, sentaroDb, clock, realDateNow,
    seriesB, seriesC, sentaroObs, sentaroCalls, routes, artichoke, sentaro, admin, registerSeries, registerAccount, login,
    bootstrap, advance, setNow, stop,
  };
}
