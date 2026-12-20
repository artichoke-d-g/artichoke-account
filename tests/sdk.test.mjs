import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { setupWorld, ADMIN_KEY } from "./helpers/harness.mjs";
import { ArtichokeClient, ArtichokeError, memoryStorage } from "../artichoke-sdk/artichoke-client.js";
import { SoftwareAuthenticator } from "./helpers/authenticator.mjs";

let w;
let seq = 0;
const BASE_TIME = Date.UTC(2026, 11, 20, 0, 0, 0);
const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;

function ctx() { return { waitUntil() {}, passThroughOnException() {} }; }

function makeFetch(instrumentation) {
  return async (url, init) => {
    const u = new URL(url);
    if (u.host !== "artichoke.example") throw new TypeError("fetch failed: unknown host");
    if (instrumentation) instrumentation.push({ path: u.pathname, body: init?.body ? JSON.parse(init.body) : null });
    return w.artichokeWorker.fetch(new Request(url, init), w.artichokeEnv, ctx());
  };
}

function makeClient(extra = {}) {
  return new ArtichokeClient({
    baseUrl: "https://artichoke.example",
    seriesId: "sentaro",
    storage: memoryStorage(),
    now: () => w.clock.now,
    fetchImpl: makeFetch(),
    ...extra,
  });
}

before(async () => {
  w = await setupWorld();
  await w.bootstrap({ accounts: ["alice", "bob"] });
});
after(async () => { await w.stop(); });
beforeEach(() => {
  w.setNow(BASE_TIME);
  w.seriesB.state.failing = false; w.seriesB.state.delayMs = 0;
  w.seriesC.state.failing = false; w.seriesC.state.delayMs = 0;
});

test("SDK: password login stores device credentials, data request round-trip, auto renewal after 24h", async () => {
  const client = makeClient();
  assert.equal(client.isLoggedIn(), false);
  const login = await client.login({ id: "alice", mode: "password", password: "password123" });
  assert.equal(login.ok, true);
  assert.equal(client.isLoggedIn(), true);
  const stored = client.loadCredentials();
  assert.equal(stored.token_id, login.token_id);
  assert.equal(stored.decrypt_key, login.decrypt_key);
  assert.equal(stored.token, undefined);
  assert.equal(stored.expires_at - stored.issued_at, 3 * DAY);
  assert.equal(stored.renew_after - stored.issued_at, DAY);

  const put = await client.request({ method: "PUT", path: "/v1/storage/put", body: { path: "sdk/hello.txt", value: "hello-sdk" } });
  assert.equal(put.ok, true);
  assert.equal(put.response.data.stored, true);
  const get = await client.request({ method: "GET", path: "/v1/storage/get", body: { path: "sdk/hello.txt" } });
  assert.equal(get.response.data.value, "hello-sdk");

  // 23h: still the same token (no renewal).
  w.advance(23 * HOUR);
  const beforeRenew = client.loadCredentials().token_id;
  const early = await client.request({ method: "GET", path: "/v1/storage/get", body: { path: "sdk/hello.txt" } });
  assert.equal(early.ok, true);
  assert.equal(client.loadCredentials().token_id, beforeRenew);

  // 24h+: the next request automatically renews (24h renewal) and succeeds with the new token.
  w.advance(1 * HOUR + 1000);
  const after = await client.request({ method: "GET", path: "/v1/storage/get", body: { path: "sdk/hello.txt" } });
  assert.equal(after.ok, true);
  assert.equal(after.response.data.value, "hello-sdk");
  const renewed = client.loadCredentials();
  assert.notEqual(renewed.token_id, beforeRenew);
  assert.equal(renewed.pending_renewal_request_id, undefined);
  const oldRow = await w.artichokeDb.prepare("SELECT status FROM tokens WHERE token_id = ?").bind(beforeRenew).first();
  assert.equal(oldRow.status, "revoked");
});

test("SDK: renewal network failure retries with the SAME renewal_request_id (30s grace server-side)", async () => {
  const calls = [];
  let failOnce = true;
  const baseFetch = makeFetch(calls);
  const flaky = async (url, init) => {
    if (new URL(url).pathname === "/v1/token/renew" && failOnce) {
      failOnce = false;
      calls.push({ path: "/v1/token/renew", body: init?.body ? JSON.parse(init.body) : null });
      throw new TypeError("network down");
    }
    return baseFetch(url, init);
  };
  const client = makeClient({ fetchImpl: flaky });
  await client.login({ id: "alice", mode: "password", password: "password123" });
  const firstToken = client.loadCredentials().token_id;
  w.advance(DAY + 1000);
  const res = await client.renewWithRetry({ attempts: 2, retryDelayMs: 10 });
  assert.equal(res.renewed, true);
  const renewCalls = calls.filter((c) => c.path === "/v1/token/renew");
  assert.equal(renewCalls.length, 2);
  assert.equal(renewCalls[0].body.renewal_request_id, renewCalls[1].body.renewal_request_id, "retry reuses the same renewal_request_id");
  const firstRow = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(firstToken).first();
  assert.equal(firstRow.status, "revoked");
  assert.equal(firstRow.renewal_request_id, renewCalls[0].body.renewal_request_id);
  assert.equal((await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM token_retries WHERE old_token_id = ?").bind(firstToken).first()).n, 1, "only one retry record / one issued token");
  assert.equal(client.loadCredentials().pending_renewal_request_id, undefined);
});

test("SDK: passkey registration + passkey login through WebAuthn adapter", async () => {
  const buf = (b64) => { const b = Buffer.from(b64, "base64url"); return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength); };
  const authenticator = new SoftwareAuthenticator({ rpId: "artichoke-d-g.github.io", origin: "https://artichoke-d-g.github.io" });
  let lastOptions = null;
  const instrumented = makeFetch(null);
  const fetchImpl = async (url, init) => {
    const res = await instrumented(url, init);
    if (new URL(url).pathname === "/v1/auth/passkey/options") lastOptions = JSON.parse(init.body);
    return res;
  };
  const webAuthn = {
    create: async ({ publicKey }) => {
      const isBuf = (v) => v instanceof ArrayBuffer || ArrayBuffer.isView(v);
      assert.ok(isBuf(publicKey.challenge), "SDK must convert challenge to BufferSource");
      assert.ok(isBuf(publicKey.user.id), "SDK must convert user.id to BufferSource");
      const challenge = Buffer.from(publicKey.challenge).toString("base64url");
      const cred = await authenticator.makeCredential({ challenge });
      return {
        id: cred.id,
        rawId: buf(cred.rawId),
        type: "public-key",
        response: {
          clientDataJSON: buf(cred.response.clientDataJSON),
          attestationObject: buf(cred.response.attestationObject),
          getTransports: () => ["internal"],
        },
      };
    },
    get: async ({ publicKey }) => {
      const isBuf = (v) => v instanceof ArrayBuffer || ArrayBuffer.isView(v);
      assert.ok(isBuf(publicKey.challenge), "SDK must convert challenge to BufferSource");
      const challenge = Buffer.from(publicKey.challenge).toString("base64url");
      const assertion = await authenticator.makeAssertion({ challenge, challenge_id: lastOptions.challenge_id });
      return {
        rawId: buf(assertion.credentialId),
        response: {
          authenticatorData: buf(assertion.authenticatorData),
          clientDataJSON: buf(assertion.clientDataJSON),
          signature: buf(assertion.signature),
        },
      };
    },
  };
  const client = makeClient({ fetchImpl, webAuthn });
  await client.login({ id: "alice", mode: "password", password: "password123" });
  const reg = await client.registerPasskey({ label: "phone" });
  assert.equal(reg.ok, true);
  assert.equal(reg.algorithm, -7);
  const list = await client.listPasskeys();
  assert.equal(list.length, 1);

  // Passkey-only login with a fresh client (new device storage) using navigator.credentials.get stub.
  const client2 = makeClient({ fetchImpl, webAuthn });
  const pk = await client2.login({ id: "alice", mode: "passkey" });
  assert.equal(pk.ok, true);
  assert.equal(pk.login_mode, "passkey");
  assert.equal(client2.isLoggedIn(), true);

  // "both": password + passkey assertion.
  const client3 = makeClient({ fetchImpl, webAuthn });
  const both = await client3.login({ id: "alice", mode: "both", password: "password123" });
  assert.equal(both.ok, true);
  assert.equal(both.login_mode, "both");
});

test("SDK: token_reissue_required triggers automatic reissue and retry after admin recovery", async () => {
  w.seriesC.state.failing = true;
  const client = makeClient();
  const login = await client.login({ id: "bob", mode: "password", password: "password123" });
  assert.equal(login.degraded, true);
  const c1 = client.loadCredentials();
  assert.equal(c1.degraded, true);
  assert.equal(c1.limited_to_series, "sentaro");
  assert.deepEqual(c1.failed_series, ["series-c"]);

  await w.admin({ path: "/v1/admin/recovery", body: { scope: "series", target: "series-c", enabled: true } });
  w.seriesC.state.failing = false;
  const res = await client.request({ method: "PUT", path: "/v1/storage/put", body: { path: "recover/note.txt", value: "after-recovery" } });
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(res.degraded, false);
  const c2 = client.loadCredentials();
  assert.notEqual(c2.token_id, c1.token_id, "credentials replaced by reissue");
  assert.equal(c2.degraded, false);
  assert.equal(w.seriesC.tokens.has(c2.token_id), true);
  const oldRow = await w.artichokeDb.prepare("SELECT status, revoke_reason FROM tokens WHERE token_id = ?").bind(c1.token_id).first();
  assert.equal(oldRow.status, "revoked");
  assert.equal(oldRow.revoke_reason, "reissued");
});

test("SDK: logout via iframe UI (step 0), ignores wrong origin/nonce, cancels cleanly, client-only completion on expired token", async () => {
  const sharedStorage = memoryStorage();
  const client = makeClient({ storage: sharedStorage });
  await client.login({ id: "alice", mode: "password", password: "password123" });
  const tokenId = client.loadCredentials().token_id;

  function makeFakeWindow() {
    const win = {
      listeners: {},
      addEventListener(type, fn) { (win.listeners[type] ||= []).push(fn); },
      removeEventListener(type, fn) { win.listeners[type] = (win.listeners[type] || []).filter((f) => f !== fn); },
      iframes: [],
      popups: [],
      document: {
        body: {
          appendChild(el) { el.parentNode = this; win.iframes.push(el); },
          removeChild(el) { win.iframes = win.iframes.filter((x) => x !== el); el.parentNode = null; },
        },
        createElement(tag) {
          const el = { tagName: tag, style: {}, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, parentNode: null };
          el.contentWindow = { __iframe: el };
          return el;
        },
      },
      open(url) { const p = { url, closed: false, close() { this.closed = true; } }; win.popups.push(p); return p; },
      dispatch(event) { for (const fn of [...(win.listeners.message || [])]) fn(event); },
    };
    return win;
  }
  const fakeWin = makeFakeWindow();
  const logoutCalls = [];
  const fetchImpl = async (url, init) => {
    if (new URL(url).pathname === "/v1/auth/logout") logoutCalls.push(JSON.parse(init.body));
    return makeFetch()(url, init);
  };
  const c2 = makeClient({ windowRef: fakeWin, fetchImpl, storage: sharedStorage });

  // --- cancel path ---
  const cancelPromise = c2.logout({ mode: "iframe" });
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(fakeWin.iframes.length, 1);
  const iframe = fakeWin.iframes[0];
  const src = new URL(iframe.src);
  assert.equal(src.origin, "https://artichoke.example");
  assert.equal(src.pathname, "/logout.html");
  assert.equal(src.searchParams.get("origin"), "https://artichoke.example");
  const nonce = src.searchParams.get("nonce");
  assert.match(nonce, /^[A-Za-z0-9_-]{16,64}$/);
  fakeWin.dispatch({ origin: "https://artichoke.example", source: iframe.contentWindow, data: { source: "artichoke-logout", type: "artichoke-logout-cancelled", nonce } });
  const cancelled = await cancelPromise;
  assert.equal(cancelled.cancelled, true);
  assert.equal(cancelled.ok, false);
  assert.equal(logoutCalls.length, 0);
  assert.equal(c2.isLoggedIn(), true, "credentials kept on cancel");

  // --- confirmed path, with forged messages ignored ---
  const logoutPromise = c2.logout({ mode: "iframe" });
  await new Promise((r) => setTimeout(r, 5));
  const iframe2 = fakeWin.iframes[0];
  const nonce2 = new URL(iframe2.src).searchParams.get("nonce");
  // wrong origin
  fakeWin.dispatch({ origin: "https://evil.example", source: iframe2.contentWindow, data: { source: "artichoke-logout", type: "artichoke-logout-confirmed", nonce: nonce2 } });
  // wrong nonce
  fakeWin.dispatch({ origin: "https://artichoke.example", source: iframe2.contentWindow, data: { source: "artichoke-logout", type: "artichoke-logout-confirmed", nonce: "x".repeat(24) } });
  // wrong source window
  fakeWin.dispatch({ origin: "https://artichoke.example", source: {}, data: { source: "artichoke-logout", type: "artichoke-logout-confirmed", nonce: nonce2 } });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(logoutCalls.length, 0, "forged messages must be ignored");
  fakeWin.dispatch({ origin: "https://artichoke.example", source: iframe2.contentWindow, data: { source: "artichoke-logout", type: "artichoke-logout-confirmed", nonce: nonce2 } });
  const out = await logoutPromise;
  assert.equal(out.logged_out, true);
  assert.equal(out.already_invalid, false);
  assert.equal(out.all_series_revoked, true);
  assert.equal(logoutCalls.length, 1);
  assert.equal(c2.loadCredentials(), null);
  const row = await w.artichokeDb.prepare("SELECT status, revoke_reason FROM tokens WHERE token_id = ?").bind(tokenId).first();
  assert.equal(row.status, "revoked");
  assert.equal(row.revoke_reason, "logout");

  // --- popup mode ---
  const c3 = makeClient({ windowRef: fakeWin });
  await c3.login({ id: "alice", mode: "password", password: "password123" });
  const popupPromise = c3.logout({ mode: "popup" });
  await new Promise((r) => setTimeout(r, 5));
  const popup = fakeWin.popups.at(-1);
  const pNonce = new URL(popup.url).searchParams.get("nonce");
  // popup posts from window.opener semantics: event.source is the popup window object
  fakeWin.dispatch({ origin: "https://artichoke.example", source: popup, data: { source: "artichoke-logout", type: "artichoke-logout-confirmed", nonce: pNonce } });
  const popupOut = await popupPromise;
  assert.equal(popupOut.logged_out, true);
  assert.equal(popup.closed, true);

  // --- expired token: server answers already_invalid → client-only completion ---
  const c4 = makeClient({ windowRef: fakeWin });
  await c4.login({ id: "alice", mode: "password", password: "password123" });
  w.advance(3 * DAY + 1000);
  assert.equal(c4.isLoggedIn(), false);
  const expPromise = c4.logout({ mode: "iframe" });
  await new Promise((r) => setTimeout(r, 5));
  const iframe3 = fakeWin.iframes[0];
  const n3 = new URL(iframe3.src).searchParams.get("nonce");
  fakeWin.dispatch({ origin: "https://artichoke.example", source: iframe3.contentWindow, data: { source: "artichoke-logout", type: "artichoke-logout-confirmed", nonce: n3 } });
  const expOut = await expPromise;
  assert.equal(expOut.ok, true);
  assert.equal(expOut.already_invalid, true);
  assert.equal(expOut.client_only, true);
  assert.equal(c4.loadCredentials(), null);

  const noCreds = await c4.logout();
  assert.equal(noCreds.client_only, true);
});

test("SDK: login via Worker-hosted login UI (/login) — iframe/popup, strict origin+source+nonce, credentials saved", async () => {
  function makeFakeWindow() {
    const win = {
      listeners: {},
      addEventListener(type, fn) { (win.listeners[type] ||= []).push(fn); },
      removeEventListener(type, fn) { win.listeners[type] = (win.listeners[type] || []).filter((f) => f !== fn); },
      iframes: [],
      popups: [],
      document: {
        body: {
          appendChild(el) { el.parentNode = this; win.iframes.push(el); },
          removeChild(el) { win.iframes = win.iframes.filter((x) => x !== el); el.parentNode = null; },
        },
        createElement(tag) {
          const el = { tagName: tag, style: {}, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, parentNode: null };
          el.contentWindow = { __iframe: el };
          return el;
        },
      },
      open(url) { const p = { url, closed: false, close() { this.closed = true; } }; win.popups.push(p); return p; },
      dispatch(event) { for (const fn of [...(win.listeners.message || [])]) fn(event); },
    };
    return win;
  }

  const fakeWin = makeFakeWindow();
  const client = makeClient({ windowRef: fakeWin });
  assert.equal(client.loginUiUrl, "https://artichoke.example/login", "default login UI URL must be the Worker host");
  assert.equal(client.isLoggedIn(), false);

  const pending = client.loginWithUI({ mode: "iframe" });
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(fakeWin.iframes.length, 1);
  const iframe = fakeWin.iframes[0];
  const src = new URL(iframe.src);
  assert.equal(src.origin, "https://artichoke.example");
  assert.equal(src.pathname, "/login");
  assert.equal(src.searchParams.get("origin"), "https://artichoke.example");
  assert.equal(src.searchParams.get("series"), "sentaro");
  assert.equal(src.searchParams.get("mode"), "password");
  const nonce = src.searchParams.get("nonce");
  assert.match(nonce, /^[A-Za-z0-9_-]{16,64}$/);
  assert.match(iframe.attrs.sandbox, /allow-scripts/);
  assert.match(iframe.attrs.sandbox, /allow-same-origin/);
  assert.match(iframe.attrs.sandbox, /allow-forms/, "the login form inside the sandboxed iframe needs allow-forms");
  assert.match(iframe.attrs.allow, /publickey-credentials-get/);

  // Build the credentials payload the Worker-hosted page posts after a real 6-step login.
  const direct = (await w.login("alice")).json;
  const credentials = {
    id: direct.id, series_id: direct.series_id, token_id: direct.token_id, decrypt_key: direct.decrypt_key,
    issued_at: direct.issued_at, expires_at: direct.expires_at, renew_after: direct.renew_after,
    login_mode: direct.login_mode || null, degraded: !!direct.degraded,
    limited_to_series: direct.limited_to_series || null, failed_series: (direct.sync && direct.sync.failed_series) || [],
  };

  // Forged messages must be ignored: wrong origin, wrong nonce, wrong source window, wrong message source.
  fakeWin.dispatch({ origin: "https://evil.example", source: iframe.contentWindow, data: { source: "artichoke-login", type: "artichoke-login-success", nonce, credentials } });
  fakeWin.dispatch({ origin: "https://artichoke.example", source: iframe.contentWindow, data: { source: "artichoke-login", type: "artichoke-login-success", nonce: "x".repeat(24), credentials } });
  fakeWin.dispatch({ origin: "https://artichoke.example", source: {}, data: { source: "artichoke-login", type: "artichoke-login-success", nonce, credentials } });
  fakeWin.dispatch({ origin: "https://artichoke.example", source: iframe.contentWindow, data: { source: "artichoke-logout", type: "artichoke-login-success", nonce, credentials } });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(client.isLoggedIn(), false, "forged login messages must be ignored");
  assert.equal(fakeWin.iframes.length, 1, "the login iframe stays open while waiting");

  // Valid message from the login iframe saves the credentials and closes the iframe.
  fakeWin.dispatch({ origin: "https://artichoke.example", source: iframe.contentWindow, data: { source: "artichoke-login", type: "artichoke-login-success", nonce, credentials } });
  const res = await pending;
  assert.equal(res.ok, true);
  assert.equal(res.token_id, direct.token_id);
  assert.equal(res.decrypt_key, direct.decrypt_key);
  assert.equal(fakeWin.iframes.length, 0);
  assert.equal(client.isLoggedIn(), true);
  const stored = client.loadCredentials();
  assert.equal(stored.token_id, direct.token_id);
  assert.equal(stored.decrypt_key, direct.decrypt_key);
  assert.equal(stored.token, undefined);
  const put = await client.request({ method: "PUT", path: "/v1/storage/put", body: { path: "ui/login.txt", value: "hello-ui" } });
  assert.equal(put.ok, true);

  // Cancel path: returns cancelled, removes the iframe, stores nothing.
  const c2 = makeClient({ windowRef: fakeWin });
  const cancelPending = c2.loginWithUI({ mode: "iframe" });
  await new Promise((r) => setTimeout(r, 5));
  const iframe2 = fakeWin.iframes[0];
  const n2 = new URL(iframe2.src).searchParams.get("nonce");
  fakeWin.dispatch({ origin: "https://artichoke.example", source: iframe2.contentWindow, data: { source: "artichoke-login", type: "artichoke-login-cancelled", nonce: n2 } });
  const cancelled = await cancelPending;
  assert.equal(cancelled.ok, false);
  assert.equal(cancelled.cancelled, true);
  assert.equal(c2.isLoggedIn(), false);
  assert.equal(fakeWin.iframes.length, 0);

  // Popup presentation + loginMode query parameter (passkey) and a custom login UI URL.
  const popupPending = c2.loginWithUI({ mode: "popup", loginMode: "passkey" });
  await new Promise((r) => setTimeout(r, 5));
  const popup = fakeWin.popups.at(-1);
  const pUrl = new URL(popup.url);
  assert.equal(pUrl.pathname, "/login");
  assert.equal(pUrl.searchParams.get("mode"), "passkey");
  assert.equal(pUrl.searchParams.get("series"), "sentaro");
  const pNonce = pUrl.searchParams.get("nonce");
  fakeWin.dispatch({ origin: "https://artichoke.example", source: popup, data: { source: "artichoke-login", type: "artichoke-login-success", nonce: pNonce, credentials } });
  const popupOut = await popupPending;
  assert.equal(popupOut.ok, true);
  assert.equal(popup.closed, true);
  assert.equal(c2.isLoggedIn(), true);

  const c3 = makeClient({ loginUiUrl: "https://artichoke.example/ui/login" });
  assert.equal(c3.loginUiUrl, "https://artichoke.example/ui/login");
  await assert.rejects(() => c2.loginWithUI({ loginMode: "nope" }), (err) => err.code === "invalid_mode");
  // The UI offers only password / passkey — the legacy 'both' mode is no longer accepted there.
  await assert.rejects(() => c2.loginWithUI({ loginMode: "both" }), (err) => err.code === "invalid_mode" && /password or passkey/.test(err.message));
});

test("SDK: cross-origin host page sends its own origin (not the API origin) to login/logout UI", async () => {
  const win = {
    location: { origin: "https://app.example" },
    document: {},
    listeners: {},
    addEventListener(type, fn) { (win.listeners[type] ||= []).push(fn); },
    removeEventListener(type, fn) { win.listeners[type] = (win.listeners[type] || []).filter((f) => f !== fn); },
    popups: [],
    open(url) { const p = { url, closed: false, close() { this.closed = true; } }; win.popups.push(p); return p; },
    dispatch(event) { for (const fn of [...(win.listeners.message || [])]) fn(event); },
  };
  const client = makeClient({ windowRef: win });
  assert.equal(client.origin, "https://artichoke.example");
  assert.equal(client.requesterOrigin, "https://app.example");

  const loginPending = client.loginWithUI({ mode: "popup", loginMode: "password" });
  await new Promise((r) => setTimeout(r, 5));
  const loginPopup = win.popups.at(-1);
  const loginUrl = new URL(loginPopup.url);
  assert.equal(loginUrl.origin, "https://artichoke.example");
  assert.equal(loginUrl.pathname, "/login");
  assert.equal(loginUrl.searchParams.get("origin"), "https://app.example");
  win.dispatch({ origin: "https://artichoke.example", source: loginPopup, data: { source: "artichoke-login", type: "artichoke-login-cancelled", nonce: loginUrl.searchParams.get("nonce") } });
  const loginOut = await loginPending;
  assert.equal(loginOut.cancelled, true);

  const storage = memoryStorage();
  storage.setItem("artichoke.v1.sentaro.credentials", JSON.stringify({ id: "alice", series_id: "sentaro", token_id: "tok_x", decrypt_key: "k".repeat(43), expires_at: w.clock.now + DAY }));
  const loggedIn = makeClient({ windowRef: win, storage });
  const logoutPending = loggedIn.logout({ mode: "popup" });
  await new Promise((r) => setTimeout(r, 5));
  const logoutPopup = win.popups.at(-1);
  const logoutUrl = new URL(logoutPopup.url);
  assert.equal(logoutUrl.origin, "https://artichoke.example");
  assert.equal(logoutUrl.pathname, "/logout.html");
  assert.equal(logoutUrl.searchParams.get("origin"), "https://app.example");
  win.dispatch({ origin: "https://artichoke.example", source: logoutPopup, data: { source: "artichoke-logout", type: "artichoke-logout-cancelled", nonce: logoutUrl.searchParams.get("nonce") } });
  const logoutOut = await logoutPending;
  assert.equal(logoutOut.cancelled, true);
  assert.equal(loggedIn.isLoggedIn(), true, "cancel must keep credentials");
});

test("SDK: register() creates an account via /v1/auth/register, saves credentials, stores data; loginWithUI tab=register", async () => {
  const client = makeClient();
  assert.equal(client.isLoggedIn(), false);
  const res = await client.register({ id: "sdknew", password: "sdkpassword1" });
  assert.equal(res.ok, true);
  assert.equal(res.registered, true);
  assert.equal(res.series_id, "sentaro");
  assert.equal(client.isLoggedIn(), true);
  const creds = client.loadCredentials();
  assert.equal(creds.id, "sdknew");
  assert.match(creds.decrypt_key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(creds.token_id, res.token_id);

  const put = await client.request({ method: "PUT", path: "/v1/storage/put", body: { path: "sdk/registered.txt", value: "hello-register" } });
  assert.equal(put.ok, true, JSON.stringify(put));
  const got = await client.request({ method: "GET", path: "/v1/storage/get", body: { path: "sdk/registered.txt" } });
  assert.equal(got.response.data.value, "hello-register");

  await assert.rejects(() => makeClient().register({ id: "x", password: "short" }), (err) => err.code === "invalid_password");
  await assert.rejects(() => makeClient().register({ id: "", password: "sdkpassword1" }), (err) => err.code === "invalid_id");
  await assert.rejects(() => makeClient().register({ id: "sdknew", password: "sdkpassword1" }), (err) => err.code === "id_exists");

  // loginWithUI({ tab: "register" }) opens the login screen on the 新規作成 tab.
  const win = {
    listeners: {},
    document: {},
    addEventListener(type, fn) { (win.listeners[type] ||= []).push(fn); },
    removeEventListener(type, fn) { win.listeners[type] = (win.listeners[type] || []).filter((f) => f !== fn); },
    popups: [],
    open(url) { const p = { url, closed: false, close() { this.closed = true; } }; win.popups.push(p); return p; },
    dispatch(event) { for (const fn of [...(win.listeners.message || [])]) fn(event); },
  };
  const c2 = makeClient({ windowRef: win });
  const pending = c2.loginWithUI({ mode: "popup", loginMode: "password", tab: "register" });
  await new Promise((r) => setTimeout(r, 5));
  const popup = win.popups.at(-1);
  const url = new URL(popup.url);
  assert.equal(url.pathname, "/login");
  assert.equal(url.searchParams.get("tab"), "register");
  assert.equal(url.searchParams.get("mode"), "password");
  win.dispatch({ origin: "https://artichoke.example", source: popup, data: { source: "artichoke-login", type: "artichoke-login-cancelled", nonce: url.searchParams.get("nonce") } });
  const cancelled = await pending;
  assert.equal(cancelled.cancelled, true);
  await assert.rejects(() => c2.loginWithUI({ tab: "nope" }), (err) => err.code === "invalid_tab");
  // Default tab stays "login" (no tab query parameter) for backward compatibility.
  const pending2 = c2.loginWithUI({ mode: "popup" });
  await new Promise((r) => setTimeout(r, 5));
  const popup2 = win.popups.at(-1);
  assert.equal(new URL(popup2.url).searchParams.get("tab"), null);
  win.dispatch({ origin: "https://artichoke.example", source: popup2, data: { source: "artichoke-login", type: "artichoke-login-cancelled", nonce: new URL(popup2.url).searchParams.get("nonce") } });
  await pending2;
});

test("SDK: common client (seriesId null) omits the series everywhere and uses its own storage key", async () => {
  const requests = [];
  const client = new ArtichokeClient({
    baseUrl: "https://artichoke.example",
    seriesId: null,
    storage: memoryStorage(),
    now: () => w.clock.now,
    fetchImpl: makeFetch(requests),
  });
  assert.equal(client.seriesId, null);
  assert.equal(client.storageKey, "artichoke.v1.common.credentials");

  // password login without series_id → Worker auto-detects the owning series
  const login = await client.login({ id: "alice", mode: "password", password: "password123" });
  assert.equal(login.series_id, "sentaro");
  assert.equal(requests.at(-1).path, "/v1/auth/login");
  assert.equal(Object.prototype.hasOwnProperty.call(requests.at(-1).body, "series_id"), false, "series_id must be omitted");
  assert.equal(client.isLoggedIn(), true);
  assert.equal(client.loadCredentials().series_id, "sentaro");
  assert.ok(client.loadCredentials().token_id);

  // data request goes through the detected series
  const list = await client.request({ method: "GET", path: "/v1/storage/list" });
  assert.equal(list.ok, true, JSON.stringify(list));

  // register without series_id → primary series
  const c2 = new ArtichokeClient({ baseUrl: "https://artichoke.example", seriesId: "", storage: memoryStorage(), now: () => w.clock.now, fetchImpl: makeFetch(requests) });
  assert.equal(c2.storageKey, "artichoke.v1.common.credentials");
  const reg = await c2.register({ id: "sdkcommon", password: "commonpass1" });
  assert.equal(reg.series_id, "sentaro");
  assert.equal(Object.prototype.hasOwnProperty.call(requests.at(-1).body, "series_id"), false, "register must omit series_id");

  // loginWithUI: no series parameter in the login screen URL; credentials saved with the detected series
  const win = {
    listeners: {},
    document: {},
    addEventListener(type, fn) { (win.listeners[type] ||= []).push(fn); },
    removeEventListener(type, fn) { win.listeners[type] = (win.listeners[type] || []).filter((f) => f !== fn); },
    popups: [],
    open(url) { const p = { url, closed: false, close() { this.closed = true; } }; win.popups.push(p); return p; },
    dispatch(event) { for (const fn of [...(win.listeners.message || [])]) fn(event); },
  };
  const c3 = new ArtichokeClient({ baseUrl: "https://artichoke.example", seriesId: null, storage: memoryStorage(), now: () => w.clock.now, fetchImpl: makeFetch(requests), windowRef: win });
  const pending = c3.loginWithUI({ mode: "popup", loginMode: "password" });
  await new Promise((r) => setTimeout(r, 5));
  const url = new URL(win.popups.at(-1).url);
  assert.equal(url.searchParams.get("series"), null, "the common login screen URL carries no series");
  assert.equal(url.searchParams.get("mode"), "password");
  win.dispatch({
    origin: "https://artichoke.example",
    source: win.popups.at(-1),
    data: {
      source: "artichoke-login", type: "artichoke-login-success", nonce: url.searchParams.get("nonce"),
      credentials: { id: "alice", series_id: "sentaro", token_id: "tok_common_ui", decrypt_key: "k".repeat(43), issued_at: w.clock.now, expires_at: w.clock.now + DAY, renew_after: w.clock.now + HOUR, login_mode: "password" },
    },
  });
  const out = await pending;
  assert.equal(out.ok, true);
  assert.equal(c3.loadCredentials().series_id, "sentaro");
});
