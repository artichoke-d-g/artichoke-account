// Safari/ITP-safe central SSO: top-level GET /v1/sso/check (single-use handoff code in the URL
// fragment) + POST /v1/sso/exchange + SDK completeSSORedirect / checkSSOViaRedirect / ensureSilentSSO.
import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { setupWorld, SENTARO_ORIGIN } from "./helpers/harness.mjs";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256Hex } from "../artichoke-worker/src/util.js";
import { ArtichokeClient, memoryStorage } from "../artichoke-sdk/artichoke-client.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(here, "..");

let w;
const BASE_TIME = Date.UTC(2026, 11, 20, 0, 0, 0);
const HOUR = 60 * 60 * 1000;
const ART_ORIGIN = "https://artichoke-d-g.github.io";
const ART_PATH = `${ART_ORIGIN}/artichoke-account/`;
let seq = 0;
const rid = (p) => `${p}-${String(++seq).padStart(6, "0")}`;

function newCtx() { return { waitUntil() {}, passThroughOnException() {} }; }

function ssoCookieFrom(res) {
  const cookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  return cookies.find((c) => c.startsWith("artichoke_sso=")) || null;
}
function cookieValue(setCookie) {
  return /^artichoke_sso=([^;]*)/.exec(setCookie || "")?.[1] || "";
}

async function loginWithCookie(id, password = "password123") {
  const res = await w.artichoke({
    path: "/v1/auth/login", origin: SENTARO_ORIGIN,
    body: { series_id: "sentaro", id, mode: "password", password },
  });
  assert.equal(res.status, 200, res.text);
  const setCookie = ssoCookieFrom(res);
  assert.ok(setCookie, "login must set the SSO cookie");
  return { res, cookie: cookieValue(setCookie), creds: res.json };
}

async function ssoCheck({ returnTo, state, cookie = null }) {
  const qs = new URLSearchParams();
  if (returnTo !== undefined) qs.set("return_to", returnTo);
  if (state !== undefined) qs.set("state", state);
  return w.artichoke({
    method: "GET", path: `/v1/sso/check?${qs.toString()}`,
    headers: cookie ? { Cookie: `artichoke_sso=${cookie}` } : {},
  });
}

function fragmentOf(location) {
  const u = new URL(location);
  return { hash: u.hash, params: new URLSearchParams(u.hash.replace(/^#/, "")), url: u };
}

async function handoffCount() {
  return (await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM sso_handoff_codes").first()).n;
}

before(async () => {
  w = await setupWorld();
  await w.bootstrap({ accounts: ["alice", "bob", "handoff-c"] });
});
after(async () => { await w.stop(); });
beforeEach(() => { w.setNow(BASE_TIME); });

// ---------------------------------------------------------------------------
// GET /v1/sso/check
// ---------------------------------------------------------------------------

test("GET /v1/sso/check: return_to must exactly match ALLOWED_ORIGINS (open redirect refused) and state is required", async () => {
  const { cookie } = await loginWithCookie("alice");
  const before = await handoffCount();

  const badUrls = [
    "https://evil.example/steal",
    "https://evil.example/?next=https://artichoke-d-g.github.io/artichoke-account/",
    "https://artichoke-d-g.github.io.evil.example/artichoke-account/",
    "https://search3958.github.io.evil.example/",
    "https://sub.artichoke-d-g.github.io/artichoke-account/",
    "https://artichoke-d-g.github.io:8443/artichoke-account/",
    "ftp://artichoke-d-g.github.io/",
  ];
  for (const returnTo of badUrls) {
    const res = await ssoCheck({ returnTo, state: "state-open-redirect", cookie });
    if (returnTo.startsWith("https://")) {
      assert.equal(res.status, 403, `${returnTo} → ${res.status} ${res.text}`);
      assert.equal(res.json?.error?.code, "return_to_origin_not_allowed");
    } else {
      assert.ok([400, 403].includes(res.status), `${returnTo} → ${res.status}`);
    }
    assert.equal(res.headers.get("location"), null, "no redirect for a rejected return_to");
  }

  // Non-https / malformed / credential-bearing URLs are rejected with 400.
  for (const returnTo of ["http://artichoke-d-g.github.io/artichoke-account/", "javascript:alert(1)", "not a url", "https://user:pw@artichoke-d-g.github.io/", "https://artichoke-d-g.github.io@evil.example/"]) {
    const res = await ssoCheck({ returnTo, state: "state-1", cookie });
    assert.equal(res.status, 400, `${returnTo} → ${res.status} ${res.text}`);
  }
  // Missing return_to.
  const missing = await ssoCheck({ state: "state-1", cookie });
  assert.equal(missing.status, 400);
  assert.equal(missing.json.error.code, "return_to_required");

  // state is required and restricted to [A-Za-z0-9_-]{1,128}.
  for (const state of [undefined, "", "has space", "a&b", "x".repeat(129), "日本語"]) {
    const res = await ssoCheck({ returnTo: ART_PATH, state, cookie });
    assert.equal(res.status, 400, `state=${String(state)} → ${res.status} ${res.text}`);
    assert.equal(res.json.error.code, "invalid_state");
  }
  assert.equal(await handoffCount(), before, "rejected checks must not create handoff codes");
});

test("GET /v1/sso/check: valid cookie → 302 with a single-use code in the fragment; code never stored or logged in clear", async () => {
  const { cookie, creds } = await loginWithCookie("alice");
  const session = await w.artichokeDb.prepare("SELECT * FROM sso_sessions WHERE secret_hash = ?").bind(await sha256Hex(cookie)).first();
  assert.ok(session);
  const before = await handoffCount();

  const state = "st-handoff_OK-1";
  const res = await ssoCheck({
    returnTo: `${ART_PATH}?from=girog#old-fragment`,
    state,
    cookie,
  });
  assert.equal(res.status, 302, res.text);
  const location = res.headers.get("location");
  assert.ok(location, "Location header is required");
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  const frag = fragmentOf(location);
  assert.equal(frag.url.origin, ART_ORIGIN);
  assert.equal(frag.url.pathname, "/artichoke-account/");
  assert.equal(frag.url.search, "?from=girog", "query string of return_to is preserved");
  assert.equal(frag.params.get("state"), state);
  assert.equal(frag.params.get("artichoke_sso_none"), null);
  const code = frag.params.get("artichoke_sso_code");
  assert.match(code, /^[A-Za-z0-9_-]{43}$/, "code is 32 random bytes base64url");
  const hexHash = new URLSearchParams(frag.url.hash.replace(/^#/, "")).get("artichoke_sso_code");
  assert.equal(hexHash, code);

  // The URL carries nothing secret: no token, no decrypt key, no SSO cookie value.
  assert.ok(!location.includes(creds.decrypt_key), "decrypt key must never appear in the redirect URL");
  assert.ok(!location.includes(creds.token_id), "token_id must not appear in the redirect URL");
  assert.ok(!location.includes(cookie), "SSO cookie value must never appear in the redirect URL");
  assert.ok(!location.includes("art1."), "raw token must never appear in the redirect URL");

  // D1 stores only the SHA-256 of the code, bound to the session + target origin + state.
  const row = await w.artichokeDb.prepare("SELECT * FROM sso_handoff_codes WHERE code_hash = ?").bind(await sha256Hex(code)).first();
  assert.ok(row, "handoff row must exist under sha256(code)");
  assert.equal(row.sso_session_id, session.session_id);
  assert.equal(row.target_origin, ART_ORIGIN);
  assert.equal(row.state, state);
  assert.equal(row.expires_at - row.created_at, 30 * 1000, "codes live 30 seconds");
  assert.equal(row.created_at, w.clock.now);
  assert.equal(row.used_at, null);
  assert.equal(await handoffCount(), before + 1);
  const dumpText = JSON.stringify(w.artichokeDb.dumpAll());
  assert.ok(!dumpText.includes(code), "the handoff code itself must never be stored");
  assert.ok(!dumpText.includes(creds.decrypt_key), "decrypt key must never be stored server-side");

  // A code can also be issued for the Sentaro origin (same allowlist).
  const res2 = await ssoCheck({ returnTo: `${SENTARO_ORIGIN}/accounts/`, state: "st-sentaro", cookie });
  assert.equal(res2.status, 302);
  const frag2 = fragmentOf(res2.headers.get("location"));
  assert.equal(frag2.url.origin, SENTARO_ORIGIN);
  assert.match(frag2.params.get("artichoke_sso_code"), /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(frag2.params.get("artichoke_sso_code"), code, "every check issues a fresh random code");
});

test("GET /v1/sso/check: without a valid cookie (none / malformed / expired / logged out) → 302 with #artichoke_sso_none=1", async () => {
  const before = await handoffCount();

  const none = await ssoCheck({ returnTo: ART_PATH, state: "st-none" });
  assert.equal(none.status, 302);
  const loc = none.headers.get("location");
  assert.equal(loc, `${ART_PATH}#artichoke_sso_none=1&state=st-none`);
  assert.equal(fragmentOf(loc).params.get("artichoke_sso_code"), null);

  const malformed = await ssoCheck({ returnTo: ART_PATH, state: "st-bad", cookie: "not-a-valid-cookie" });
  assert.equal(malformed.status, 302);
  assert.equal(fragmentOf(malformed.headers.get("location")).params.get("artichoke_sso_none"), "1");

  // Expired anchor token (72h): the cookie no longer yields a code.
  const { cookie } = await loginWithCookie("alice");
  w.advance(72 * HOUR + 1000);
  const expired = await ssoCheck({ returnTo: ART_PATH, state: "st-exp", cookie });
  assert.equal(expired.status, 302);
  assert.equal(fragmentOf(expired.headers.get("location")).params.get("artichoke_sso_none"), "1");
  assert.equal(fragmentOf(expired.headers.get("location")).params.get("state"), "st-exp");

  // After logout (SSO session revoked) the same cookie yields "none".
  w.setNow(BASE_TIME);
  const bob = await loginWithCookie("bob");
  const okCheck = await ssoCheck({ returnTo: ART_PATH, state: "st-before-logout", cookie: bob.cookie });
  assert.equal(fragmentOf(okCheck.headers.get("location")).params.get("artichoke_sso_code")?.length, 43);
  const out = await w.artichoke({
    path: "/v1/auth/logout", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${bob.cookie}` },
    body: { id: "bob", token_id: bob.creds.token_id, decrypt_key: bob.creds.decrypt_key },
  });
  assert.equal(out.status, 200, out.text);
  const afterLogout = await ssoCheck({ returnTo: ART_PATH, state: "st-after-logout", cookie: bob.cookie });
  assert.equal(afterLogout.status, 302);
  assert.equal(fragmentOf(afterLogout.headers.get("location")).params.get("artichoke_sso_none"), "1");

  // Only the valid "okCheck" issued one code (now consumed by logout).
  assert.equal(await handoffCount(), before + 1);
});

// ---------------------------------------------------------------------------
// POST /v1/sso/exchange
// ---------------------------------------------------------------------------

test("POST /v1/sso/exchange: origin-bound, single-use, 30s expiry, returns a fresh device credential once", async () => {
  const { cookie } = await loginWithCookie("alice");
  const check = await ssoCheck({ returnTo: ART_PATH, state: "st-ex-1", cookie });
  const code = fragmentOf(check.headers.get("location")).params.get("artichoke_sso_code");
  assert.ok(code);

  // Origin checks.
  const noOrigin = await w.artichoke({ path: "/v1/sso/exchange", body: { code } });
  assert.equal(noOrigin.status, 403);
  assert.equal(noOrigin.json.error.code, "origin_not_allowed");
  const evil = await w.artichoke({ path: "/v1/sso/exchange", origin: "https://evil.example", body: { code } });
  assert.equal(evil.status, 403);
  const workerOwnOrigin = await w.artichoke({ path: "/v1/sso/exchange", origin: "https://artichoke.example", body: { code } });
  assert.equal(workerOwnOrigin.status, 403, "the Worker's own origin is not an ALLOWED_ORIGINS page origin");

  // A different (allowed) origin cannot redeem a code issued for another origin; the code stays usable.
  const wrongOrigin = await w.artichoke({ path: "/v1/sso/exchange", origin: SENTARO_ORIGIN, body: { code } });
  assert.equal(wrongOrigin.status, 403);
  assert.equal(wrongOrigin.json.error.code, "sso_code_origin_mismatch");
  const stillUnused = await w.artichokeDb.prepare("SELECT used_at FROM sso_handoff_codes WHERE code_hash = ?").bind(await sha256Hex(code)).first();
  assert.equal(stillUnused.used_at, null);

  // Malformed / unknown codes.
  const malformed = await w.artichoke({ path: "/v1/sso/exchange", origin: ART_ORIGIN, body: { code: "short" } });
  assert.equal(malformed.status, 400);
  assert.equal(malformed.json.error.code, "invalid_code");
  const unknown = await w.artichoke({ path: "/v1/sso/exchange", origin: ART_ORIGIN, body: { code: "A".repeat(43) } });
  assert.equal(unknown.status, 401);
  assert.equal(unknown.json.error.code, "sso_code_invalid");

  // Correct origin: 200 + fresh token_id + decrypt_key (returned once, never stored).
  const tokensBefore = (await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n;
  const ex = await w.artichoke({ path: "/v1/sso/exchange", origin: ART_ORIGIN, body: { code } });
  assert.equal(ex.status, 200, ex.text);
  const b = ex.json;
  assert.equal(b.ok, true);
  assert.equal(b.sso, true);
  assert.equal(b.via, "handoff");
  assert.equal(b.id, "alice");
  assert.equal(b.series_id, "sentaro");
  assert.match(b.decrypt_key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(b.expires_at - b.issued_at, 72 * HOUR);
  assert.equal(b.token, undefined, "raw token is never returned");
  assert.equal(ex.headers.get("access-control-allow-origin"), ART_ORIGIN);
  assert.equal(ex.headers.get("access-control-allow-credentials"), "true");
  assert.equal((await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n, tokensBefore + 1);

  const row = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(b.token_id).first();
  assert.equal(row.status, "active");
  assert.equal(row.created_by, "sso");
  assert.equal(row.user_id, "alice");
  const link = await w.artichokeDb.prepare("SELECT * FROM sso_issued_tokens WHERE token_id = ?").bind(b.token_id).first();
  assert.ok(link, "the exchanged token is linked to the SSO session");
  const used = await w.artichokeDb.prepare("SELECT * FROM sso_handoff_codes WHERE code_hash = ?").bind(await sha256Hex(code)).first();
  assert.equal(used.used_at, w.clock.now, "the code is marked used immediately");
  const dumpText = JSON.stringify(w.artichokeDb.dumpAll());
  assert.ok(!dumpText.includes(b.decrypt_key), "exchanged decrypt key must not exist in the DB");
  assert.ok(!dumpText.includes(code), "handoff code must not exist in clear in the DB");
  const audit = await w.artichokeDb.prepare("SELECT * FROM audit_log WHERE event = 'sso.exchange' AND token_id = ?").bind(b.token_id).first();
  assert.ok(audit);
  assert.ok(!JSON.stringify(audit).includes(code));
  assert.equal(JSON.parse(audit.detail).target_origin, ART_ORIGIN);

  // The credentials work for data access immediately.
  const put = await w.artichoke({
    path: "/v1/data", origin: ART_ORIGIN,
    body: { id: "alice", token_id: b.token_id, decrypt_key: b.decrypt_key, request_id: rid("handoff-put"), request: { method: "PUT", path: "/v1/storage/put", body: { path: "handoff/hello.txt", value: "from-handoff" } } },
  });
  assert.equal(put.status, 200, put.text);
  assert.equal(put.json.response.data.stored, true);

  // Replay refused.
  const replay = await w.artichoke({ path: "/v1/sso/exchange", origin: ART_ORIGIN, body: { code } });
  assert.equal(replay.status, 401);
  assert.equal(replay.json.error.code, "sso_code_used");
  assert.equal((await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n, tokensBefore + 1, "no token minted by a replayed code");

  // A code issued for the Sentaro origin is redeemed from the Sentaro origin.
  const checkS = await ssoCheck({ returnTo: `${SENTARO_ORIGIN}/accounts/`, state: "st-ex-s", cookie });
  const codeS = fragmentOf(checkS.headers.get("location")).params.get("artichoke_sso_code");
  const exS = await w.artichoke({ path: "/v1/sso/exchange", origin: SENTARO_ORIGIN, body: { code: codeS } });
  assert.equal(exS.status, 200, exS.text);
  assert.equal(exS.json.id, "alice");
  assert.equal(exS.headers.get("access-control-allow-origin"), SENTARO_ORIGIN);
});

test("POST /v1/sso/exchange: expired code and revoked-session codes are refused without minting a token", async () => {
  const { cookie } = await loginWithCookie("alice");
  const check = await ssoCheck({ returnTo: ART_PATH, state: "st-expire", cookie });
  const code = fragmentOf(check.headers.get("location")).params.get("artichoke_sso_code");
  const tokensBefore = (await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n;

  w.advance(30 * 1000 + 1);
  const expired = await w.artichoke({ path: "/v1/sso/exchange", origin: ART_ORIGIN, body: { code } });
  assert.equal(expired.status, 401);
  assert.equal(expired.json.error.code, "sso_code_expired");
  assert.equal((await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n, tokensBefore);

  // Just inside the window still works (boundary check).
  w.setNow(BASE_TIME);
  const checkIn = await ssoCheck({ returnTo: ART_PATH, state: "st-inside", cookie });
  const codeIn = fragmentOf(checkIn.headers.get("location")).params.get("artichoke_sso_code");
  w.advance(29 * 1000);
  const inside = await w.artichoke({ path: "/v1/sso/exchange", origin: ART_ORIGIN, body: { code: codeIn } });
  assert.equal(inside.status, 200, inside.text);

  // A logout elsewhere between /v1/sso/check and /v1/sso/exchange invalidates the code.
  w.setNow(BASE_TIME);
  const bob = await loginWithCookie("bob");
  const bobCheck = await ssoCheck({ returnTo: ART_PATH, state: "st-logout-race", cookie: bob.cookie });
  const bobCode = fragmentOf(bobCheck.headers.get("location")).params.get("artichoke_sso_code");
  const out = await w.artichoke({
    path: "/v1/auth/logout", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${bob.cookie}` },
    body: { id: "bob", token_id: bob.creds.token_id, decrypt_key: bob.creds.decrypt_key },
  });
  assert.equal(out.status, 200, out.text);
  const tokensMid = (await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n;
  const afterLogout = await w.artichoke({ path: "/v1/sso/exchange", origin: ART_ORIGIN, body: { code: bobCode } });
  assert.ok([401].includes(afterLogout.status), `${afterLogout.status} ${afterLogout.text}`);
  assert.ok(["sso_session_invalid", "sso_code_used"].includes(afterLogout.json.error.code), afterLogout.json.error.code);
  assert.equal((await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n, tokensMid, "no token minted after logout");
});

// ---------------------------------------------------------------------------
// SDK: completeSSORedirect / checkSSOViaRedirect / ensureSilentSSO
// ---------------------------------------------------------------------------

function makeFakeWindow({ href, sessionStore }) {
  const u = new URL(href);
  const win = {
    location: {
      oid: null,
      origin: u.origin, href: u.toString(), pathname: u.pathname, search: u.search, hash: u.hash,
      assigned: [],
      assign(next) { win.location.assigned.push(String(next)); },
    },
    history: {
      calls: [],
      replaceState(_state, _title, nextUrl) {
        win.history.calls.push(String(nextUrl));
        const n = new URL(String(nextUrl), win.location.origin);
        win.location.pathname = n.pathname;
        win.location.search = n.search;
        win.location.hash = n.hash;
        win.location.href = n.origin + n.pathname + n.search + n.hash;
      },
    },
    sessionStorage: sessionStore,
    document: {},
    listeners: {},
    addEventListener(type, fn) { (win.listeners[type] ||= []).push(fn); },
    removeEventListener(type, fn) { win.listeners[type] = (win.listeners[type] || []).filter((f) => f !== fn); },
    navigateTo(nextHref) {
      const n = new URL(nextHref, win.location.origin);
      win.location.origin = n.origin;
      win.location.href = n.toString();
      win.location.pathname = n.pathname;
      win.location.search = n.search;
      win.location.hash = n.hash;
    },
  };
  return win;
}

// fetch that talks to the in-process Worker. With blockThirdPartyCookie=true it deliberately
// omits the artichoke_sso cookie on every fetch() — exactly what Safari/ITP does to a background
// fetch from another origin. The browser still attaches Origin on POSTs.
function makeBrowserFetch({ jar, pageOrigin, blockThirdPartyCookie = true }) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const headers = new Headers(init.headers || {});
    if (!blockThirdPartyCookie && jar.value) headers.set("Cookie", `artichoke_sso=${jar.value}`);
    const method = String(init.method || "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD") headers.set("Origin", pageOrigin);
    calls.push({ url: String(url), path: new URL(url).pathname, method, body: init.body ? JSON.parse(init.body) : null });
    return w.artichokeWorker.fetch(new Request(url, { ...init, headers }), w.artichokeEnv, newCtx());
  };
  return { fetchImpl, calls };
}

test("SDK: Safari/ITP flow — background fetch has no cookie → top-level check redirect → hash stripped → exchange → logged in", async () => {
  const jar = { value: null };
  const login = await w.artichoke({
    path: "/v1/auth/login", origin: SENTARO_ORIGIN,
    body: { series_id: "sentaro", id: "alice", mode: "password", password: "password123" },
  });
  assert.equal(login.status, 200, login.text);
  jar.value = cookieValue(ssoCookieFrom(login));

  const sessionStore = memoryStorage();
  const localStore = memoryStorage();
  const win = makeFakeWindow({ href: ART_PATH, sessionStore });
  const { fetchImpl, calls } = makeBrowserFetch({ jar, pageOrigin: ART_ORIGIN, blockThirdPartyCookie: true });

  const client = new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: localStore,
    windowRef: win, fetchImpl, now: () => w.clock.now, sessionStorage: sessionStore,
  });

  // Fresh page, no fragment, no local credentials.
  const noRedirect = await client.completeSSORedirect();
  assert.equal(noRedirect.ok, false);
  assert.equal(noRedirect.handled, false);

  // The fast background fetch is refused (cookie blocked), so ensureSilentSSO starts ONE top-level
  // navigation to /v1/sso/check with return_to = this page.
  const ensured = await client.ensureSilentSSO();
  assert.equal(ensured.redirecting, true);
  assert.equal(calls.some((c) => c.path === "/v1/sso/issue"), true, "fast path tried first");
  assert.equal(win.location.assigned.length, 1);
  const assigned = new URL(win.location.assigned[0]);
  assert.equal(assigned.origin + assigned.pathname, "https://artichoke.example/v1/sso/check");
  assert.equal(assigned.searchParams.get("return_to"), ART_PATH);
  const state = assigned.searchParams.get("state");
  assert.match(state, /^[A-Za-z0-9_-]{10,64}$/);

  // First-party top-level navigation to the Worker origin DOES carry the cookie.
  const checkRes = await w.artichoke({
    method: "GET", path: assigned.pathname + assigned.search,
    headers: { Cookie: `artichoke_sso=${jar.value}` },
  });
  assert.equal(checkRes.status, 302);
  const location = checkRes.headers.get("location");
  const frag = fragmentOf(location);
  assert.equal(frag.url.origin + frag.url.pathname + frag.url.search, ART_PATH);
  assert.equal(frag.params.get("state"), state);
  const code = frag.params.get("artichoke_sso_code");
  assert.match(code, /^[A-Za-z0-9_-]{43}$/);

  // The browser lands on return_to#artichoke_sso_code=...; a fresh page instance (same tab →
  // same sessionStorage, same localStorage) consumes the fragment.
  win.navigateTo(location);
  assert.equal(win.location.hash.includes(code), true);
  const callsBefore = calls.length;
  const client2 = new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: localStore,
    windowRef: win, fetchImpl, now: () => w.clock.now, sessionStorage: sessionStore,
  });
  const done = await client2.completeSSORedirect();
  assert.equal(done.ok, true, JSON.stringify(done));
  assert.equal(done.handled, true);
  assert.equal(done.id, "alice");
  assert.equal(done.series_id, "sentaro");
  assert.match(done.decrypt_key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(client2.isLoggedIn(), true);

  // The fragment is gone from the URL/history immediately.
  assert.equal(win.location.hash, "");
  assert.equal(win.history.calls.at(-1), "/artichoke-account/");
  assert.equal(win.location.href.includes("artichoke_sso_code"), false);
  assert.equal(win.location.href.includes(code), false);

  // The exchange went out as a POST from the page origin (not the Worker origin) — the browser
  // attaches Origin: https://artichoke-d-g.github.io; the cookie itself is not needed.
  const exCall = calls.slice(callsBefore).find((c) => c.path === "/v1/sso/exchange");
  assert.ok(exCall, "completeSSORedirect must call POST /v1/sso/exchange");
  assert.equal(exCall.method, "POST");
  assert.equal(exCall.body.code, code);
  const stored = client2.loadCredentials();
  assert.equal(stored.id, "alice");
  assert.equal(stored.token_id, done.token_id);
  assert.equal(localStore.getItem("artichoke.v1.common.credentials") !== null, true);

  // The exchanged credentials work for data access.
  const put = await client2.request({ method: "PUT", path: "/v1/storage/put", body: { path: "handoff/sdk.txt", value: "sdk-ok" } });
  assert.equal(put.ok, true, JSON.stringify(put));

  // sessionStorage keeps only a cooldown record now — no state, no code, no key.
  const rec = JSON.parse(sessionStore.getItem("artichoke.sso.redirect.v1"));
  assert.equal(rec.result, "ok");
  assert.equal(rec.state, undefined);
  const sessionDump = sessionStore.getItem("artichoke.sso.redirect.v1");
  assert.ok(!sessionDump.includes(code));
  assert.ok(!sessionDump.includes(done.decrypt_key));
});

test("SDK: no SSO session → one redirect, sso_none consumed, cooldown stops a redirect loop, logged-out flag suppresses redirect", async () => {
  const jar = { value: null }; // no cookie at all
  const sessionStore = memoryStorage();
  const localStore = memoryStorage();
  const win = makeFakeWindow({ href: ART_PATH, sessionStore });
  const { fetchImpl } = makeBrowserFetch({ jar, pageOrigin: ART_ORIGIN, blockThirdPartyCookie: true });

  const make = () => new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: localStore,
    windowRef: win, fetchImpl, now: () => w.clock.now, sessionStorage: sessionStore,
  });

  const first = await make().ensureSilentSSO();
  assert.equal(first.redirecting, true);
  assert.equal(win.location.assigned.length, 1);
  const assigned = new URL(win.location.assigned[0]);

  const checkRes = await w.artichoke({ method: "GET", path: assigned.pathname + assigned.search });
  assert.equal(checkRes.status, 302);
  const location = checkRes.headers.get("location");
  assert.equal(fragmentOf(location).params.get("artichoke_sso_none"), "1");
  assert.equal(fragmentOf(location).params.get("state"), assigned.searchParams.get("state"));
  win.navigateTo(location);

  const none = await make().completeSSORedirect();
  assert.equal(none.ok, false);
  assert.equal(none.handled, true);
  assert.equal(none.reason, "none");
  assert.equal(win.location.hash, "", "the #artichoke_sso_none fragment is stripped too");
  assert.equal(make().isLoggedIn(), false);

  // Immediately afterwards the loop guard (cooldown) prevents another top-level redirect.
  const again = await make().ensureSilentSSO();
  assert.equal(again.redirecting, undefined);
  assert.equal(again.redirect.skipped, true);
  assert.equal(again.reason, "cooldown");
  assert.equal(win.location.assigned.length, 1, "no second navigation within the cooldown");

  // After the cooldown passes another check would be allowed (still single-shot, never a loop).
  w.advance(61 * 1000);
  const later = await make().ensureSilentSSO();
  assert.equal(later.redirecting, true);
  assert.equal(win.location.assigned.length, 2);

  // Right after a logout (loggedOut flag, per tab) automatic redirect SSO is suppressed.
  const loggedOutWin = makeFakeWindow({ href: ART_PATH, sessionStore: memoryStorage() });
  const loggedOutSession = memoryStorage();
  loggedOutSession.setItem("artichoke.v1.loggedOut", JSON.stringify({ v: 1, at: w.clock.now }));
  const { fetchImpl: f2 } = makeBrowserFetch({ jar, pageOrigin: ART_ORIGIN, blockThirdPartyCookie: true });
  const suppressedClient = new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: memoryStorage(),
    windowRef: loggedOutWin, fetchImpl: f2, now: () => w.clock.now, sessionStorage: loggedOutSession,
  });
  assert.equal(suppressedClient.isLoggedOutSuppressed(), true);
  const suppressed = await suppressedClient.ensureSilentSSO();
  assert.equal(suppressed.ok, false);
  assert.equal(suppressed.reason, "logged_out");
  assert.equal(loggedOutWin.location.assigned.length, 0, "no redirect right after logout");

  // A NEW tab (fresh sessionStorage) is not suppressed: it may pick up a fresh login done on
  // another origin with a single /v1/sso/check roundtrip.
  const newTabWin = makeFakeWindow({ href: ART_PATH, sessionStore: memoryStorage() });
  const newTabClient = new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: memoryStorage(),
    windowRef: newTabWin, fetchImpl: f2, now: () => w.clock.now, sessionStorage: memoryStorage(),
  });
  assert.equal(newTabClient.isLoggedOutSuppressed(), false);
  const newTabRes = await newTabClient.ensureSilentSSO();
  assert.equal(newTabRes.redirecting, true, "a new tab is allowed one redirect check after a logout elsewhere");
  assert.equal(newTabWin.location.assigned.length, 1);

  // A successful password login clears the flag.
  await suppressedClient.login({ id: "alice", mode: "password", password: "password123" });
  assert.equal(suppressedClient.isLoggedOutSuppressed(), false);

  // The suppression also expires after a while ("right after logout": not forever).
  loggedOutSession.setItem("artichoke.v1.loggedOut", JSON.stringify({ v: 1, at: w.clock.now }));
  assert.equal(suppressedClient.isLoggedOutSuppressed(), true);
  w.advance(11 * 60 * 1000);
  assert.equal(suppressedClient.isLoggedOutSuppressed(), false);
});

test("SDK: state mismatch is refused without exchanging; working third-party cookies skip the redirect entirely", async () => {
  // 1) Working cookies (e.g. Chromium): trySilentSSO succeeds → no top-level redirect.
  const jar = { value: null };
  const login = await w.artichoke({
    path: "/v1/auth/login", origin: SENTARO_ORIGIN,
    body: { series_id: "sentaro", id: "alice", mode: "password", password: "password123" },
  });
  jar.value = cookieValue(ssoCookieFrom(login));
  const win = makeFakeWindow({ href: ART_PATH, sessionStore: memoryStorage() });
  const { fetchImpl, calls } = makeBrowserFetch({ jar, pageOrigin: ART_ORIGIN, blockThirdPartyCookie: false });
  const client = new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: memoryStorage(),
    windowRef: win, fetchImpl, now: () => w.clock.now, sessionStorage: memoryStorage(),
  });
  const silent = await client.ensureSilentSSO();
  assert.equal(silent.ok, true, JSON.stringify(silent));
  assert.equal(silent.id, "alice");
  assert.equal(win.location.assigned.length, 0, "no redirect when the background fetch works");
  assert.equal(calls.some((c) => c.path === "/v1/sso/issue"), true);

  // 2) A fragment whose state does not match the saved state is dropped without calling exchange.
  const sessionStore = memoryStorage();
  sessionStore.setItem("artichoke.sso.redirect.v1", JSON.stringify({ v: 1, state: "expected-state-1", at: w.clock.now, returnTo: ART_PATH }));
  const badWin = makeFakeWindow({ href: `${ART_PATH}#artichoke_sso_code=${"B".repeat(43)}&state=attacker-state`, sessionStore });
  const { fetchImpl: f2, calls: c2 } = makeBrowserFetch({ jar: { value: null }, pageOrigin: ART_ORIGIN, blockThirdPartyCookie: true });
  const badClient = new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: memoryStorage(),
    windowRef: badWin, fetchImpl: f2, now: () => w.clock.now, sessionStorage: sessionStore,
  });
  const mismatch = await badClient.completeSSORedirect();
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.reason, "state_mismatch");
  assert.equal(badWin.location.hash, "", "the foreign fragment is stripped right away");
  assert.equal(c2.some((c) => c.path === "/v1/sso/exchange"), false, "state mismatch must not exchange the code");
  assert.equal(badClient.isLoggedIn(), false);

  // 3) Missing saved state (no redirect was started by this tab) is refused the same way.
  const noStateWin = makeFakeWindow({ href: `${ART_PATH}#artichoke_sso_code=${"C".repeat(43)}&state=whatever`, sessionStore: memoryStorage() });
  const noStateClient = new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: memoryStorage(),
    windowRef: noStateWin, fetchImpl: f2, now: () => w.clock.now, sessionStorage: memoryStorage(),
  });
  const noSaved = await noStateClient.completeSSORedirect();
  assert.equal(noSaved.ok, false);
  assert.equal(noSaved.reason, "state_mismatch");
  assert.equal(noStateWin.location.hash, "");

  // 4) return_to keeps the current path + query and drops any existing fragment.
  const qWin = makeFakeWindow({ href: `https://artichoke-d-g.github.io/artichoke-account/?tab=security#section`, sessionStore: memoryStorage() });
  const { fetchImpl: f3 } = makeBrowserFetch({ jar: { value: null }, pageOrigin: ART_ORIGIN, blockThirdPartyCookie: true });
  const qClient = new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: memoryStorage(),
    windowRef: qWin, fetchImpl: f3, now: () => w.clock.now, sessionStorage: memoryStorage(),
  });
  await qClient.checkSSOViaRedirect();
  const assigned = new URL(qWin.location.assigned[0]);
  assert.equal(assigned.searchParams.get("return_to"), "https://artichoke-d-g.github.io/artichoke-account/?tab=security");
});

test("dashboard wiring: boot consumes the redirect result, falls back to ensureSilentSSO, and re-verifies the session on tab resume", async () => {
  const host = await readFile(resolve(ROOT, "host.js"), "utf8");
  const dev = await readFile(resolve(ROOT, "developer.js"), "utf8");
  const wren = await readFile(resolve(ROOT, "app/logic.wren"), "utf8");

  for (const [name, src] of [["host.js", host], ["developer.js", dev]]) {
    assert.match(src, /client\.completeSSORedirect\(\)/, `${name}: must consume #artichoke_sso_code at page start`);
    assert.match(src, /client\.ensureSilentSSO\(/, `${name}: must fall back from trySilentSSO to the redirect check`);
    assert.match(src, /visibilitychange/, `${name}: must re-check on tab resume`);
    assert.match(src, /verifyLocalSession/, `${name}: must verify the stored session`);
    assert.match(src, /listPasskeys\(\)/, `${name}: verification uses the read-only passkey list API`);
    // A network failure must not log the user out: only auth errors clear credentials.
    assert.match(src, /needRelogin|token_revoked/, `${name}: only auth errors clear the session`);
  }
  // host.js: a revoked session on tab resume goes straight back to the gate via applySession.
  assert.match(host, /if \(!ok\) apply\(SESSION_EXPIRED_MESSAGE\)/);
  assert.match(host, /line\("message", message\)/);
  // Wren applySession now also handles logged=0 (switches a logged-in screen back to the gate).
  assert.match(wren, /applySession\(body\)[\s\S]*?if \(_logged\) \{\s*\n\s*sessionExpired\(message\)/);
  assert.match(wren, /if \(m\["message"\] != null\) message = m\["message"\]/);
});
