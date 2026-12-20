import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setupWorld, SHARED_SECRET, SENTARO_ORIGIN } from "./helpers/harness.mjs";
import { hmacHex, sha256Hex } from "../artichoke-worker/src/util.js";
import { ArtichokeClient, memoryStorage } from "../artichoke-sdk/artichoke-client.js";
import { SoftwareAuthenticator } from "./helpers/authenticator.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(here, "..");

let w;
let bobAuthenticator = null;
let seq = 0;
const rid = (p) => `${p}-${String(++seq).padStart(6, "0")}`;
const BASE_TIME = Date.UTC(2026, 11, 20, 0, 0, 0);
const HOUR = 60 * 60 * 1000;

function newCtx() { return { waitUntil() {}, passThroughOnException() {} }; }

function ssoCookieFrom(res) {
  const cookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  const raw = cookies.find((c) => c.startsWith("artichoke_sso="));
  return raw || null;
}

function cookieValue(setCookie) {
  return /^artichoke_sso=([^;]*)/.exec(setCookie || "")?.[1] || "";
}

async function loginWithCookie(id, password = "password123", extra = {}) {
  const res = await w.artichoke({
    path: "/v1/auth/login", origin: SENTARO_ORIGIN,
    body: { series_id: "sentaro", id, mode: "password", password, ...extra },
  });
  return { res, setCookie: ssoCookieFrom(res), cookie: cookieValue(ssoCookieFrom(res)) };
}

async function signedSentaro(path, payload, { secret = SHARED_SECRET, ts = w.clock.now, sigOverride } = {}) {
  const body = JSON.stringify(payload);
  const tsStr = String(ts);
  const sig = sigOverride ?? await hmacHex(secret, `${tsStr}\nPOST\n${path}\n${body}`);
  return w.sentaro({ path, body, headers: { "X-Artichoke-Timestamp": tsStr, "X-Artichoke-Signature": sig } });
}

before(async () => {
  w = await setupWorld();
  await w.bootstrap({ accounts: ["alice", "bob", "migrator"] });
});
after(async () => { await w.stop(); });
beforeEach(() => { w.setNow(BASE_TIME); w.sentaroObs.calls.length = 0; });

test("login sets the central SSO cookie (HttpOnly; Secure; SameSite=None; Path=/) and /v1/sso/session reports it", async () => {
  const { res, setCookie, cookie } = await loginWithCookie("alice");
  assert.equal(res.status, 200, res.text);
  assert.ok(setCookie, "login must set the artichoke_sso cookie");
  assert.match(setCookie, /^artichoke_sso=sso1\.[A-Za-z0-9_-]{43};/);
  assert.match(setCookie, /;\s*Path=\//);
  assert.match(setCookie, /;\s*HttpOnly/);
  assert.match(setCookie, /;\s*Secure/);
  assert.match(setCookie, /;\s*SameSite=None/);
  assert.match(setCookie, /;\s*Max-Age=259200\b/); // 72h, aligned with the token lifetime
  assert.equal(cookieValue(setCookie), cookie);

  // Only the SHA-256 of the cookie secret is stored — never the cookie value, decrypt key or raw token.
  const session = await w.artichokeDb.prepare("SELECT * FROM sso_sessions WHERE secret_hash = ?").bind(await sha256Hex(cookie)).first();
  assert.ok(session);
  assert.equal(session.token_id, res.json.token_id);
  assert.equal(session.series_id, "sentaro");
  assert.equal(session.secret_hash, await sha256Hex(cookie));
  assert.equal(session.revoked_at, null);
  const dumpText = JSON.stringify(w.artichokeDb.dumpAll());
  assert.ok(!dumpText.includes(cookie), "cookie secret must not exist in the DB");
  assert.ok(!dumpText.includes(res.json.decrypt_key), "decrypt key must not exist anywhere in the DB");
  assert.ok(!dumpText.includes("sso1."), "no raw SSO secret prefix in the DB");

  // GET /v1/sso/session with the cookie.
  const withCookie = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${cookie}` }, origin: SENTARO_ORIGIN });
  assert.equal(withCookie.status, 200, withCookie.text);
  assert.equal(withCookie.json.authenticated, true);
  assert.equal(withCookie.json.id, "alice");
  assert.equal(withCookie.json.series_id, "sentaro");
  assert.equal(withCookie.json.token_id, undefined);
  assert.equal(withCookie.headers.get("access-control-allow-origin"), SENTARO_ORIGIN);
  assert.equal(withCookie.headers.get("access-control-allow-credentials"), "true");

  const without = await w.artichoke({ method: "GET", path: "/v1/sso/session" });
  assert.equal(without.status, 200);
  assert.equal(without.json.authenticated, false);
  const junk = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: "artichoke_sso=sso1." + "A".repeat(43) } });
  assert.equal(junk.json.authenticated, false);

  // A passkey login sets the SSO cookie too.
  const creds = (await w.login("bob")).json;
  const optRes = await w.artichoke({ path: "/v1/passkeys/register/options", body: { id: "bob", token_id: creds.token_id, decrypt_key: creds.decrypt_key } });
  assert.equal(optRes.status, 200, optRes.text);
  const { SoftwareAuthenticator } = await import("./helpers/authenticator.mjs");
  const authenticator = new SoftwareAuthenticator({ rpId: "artichoke-d-g.github.io", origin: "https://artichoke-d-g.github.io" });
  bobAuthenticator = authenticator;
  const credential = await authenticator.makeCredential({ challenge: optRes.json.options.challenge });
  const reg = await w.artichoke({ path: "/v1/passkeys/register", body: { id: "bob", token_id: creds.token_id, decrypt_key: creds.decrypt_key, challenge_id: optRes.json.challenge_id, credential, label: "sso key" } });
  assert.equal(reg.status, 201, reg.text);
  const authOpt = await w.artichoke({ path: "/v1/auth/passkey/options", body: { id: "bob" } });
  const assertion = await authenticator.makeAssertion({ challenge: authOpt.json.options.challenge, challenge_id: authOpt.json.challenge_id });
  const pkLogin = await w.artichoke({ path: "/v1/auth/login", body: { id: "bob", mode: "passkey", passkey: assertion }, origin: SENTARO_ORIGIN });
  assert.equal(pkLogin.status, 200, pkLogin.text);
  assert.ok(ssoCookieFrom(pkLogin), "passkey login must set the SSO cookie");

  // Registration sets the SSO cookie as well.
  const regRes = await w.artichoke({ path: "/v1/auth/register", body: { id: "sso-reg-user", password: "brandnewpass1" }, origin: SENTARO_ORIGIN });
  assert.equal(regRes.status, 201, regRes.text);
  const regCookie = cookieValue(ssoCookieFrom(regRes));
  assert.match(regCookie, /^sso1\.[A-Za-z0-9_-]{43}$/);
  const regSess = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${regCookie}` } });
  assert.equal(regSess.json.authenticated, true);
  assert.equal(regSess.json.id, "sso-reg-user");
  assert.equal(regSess.json.series_id, "sentaro");
});

test("POST /v1/sso/issue issues a fresh token without any input; invalid/expired sessions are refused", async () => {
  const { res: loginRes, cookie } = await loginWithCookie("alice");
  const login = loginRes.json;
  assert.equal(loginRes.status, 200, loginRes.text);

  const issue = await w.artichoke({
    path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${cookie}` }, origin: SENTARO_ORIGIN, body: {},
  });
  assert.equal(issue.status, 200, issue.text);
  const b = issue.json;
  assert.equal(b.ok, true);
  assert.equal(b.sso, true);
  assert.equal(b.id, "alice");
  assert.equal(b.series_id, "sentaro");
  assert.notEqual(b.token_id, login.token_id, "SSO issues a new token");
  assert.match(b.decrypt_key, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(b.decrypt_key, login.decrypt_key);
  assert.equal(b.expires_at - b.issued_at, 72 * HOUR);
  assert.equal(b.token, undefined, "raw token must never be returned");
  assert.equal(issue.headers.get("access-control-allow-origin"), SENTARO_ORIGIN);
  assert.equal(issue.headers.get("access-control-allow-credentials"), "true");

  // The new token is a normal active token on the series, created through SSO, linked to the session.
  const row = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(b.token_id).first();
  assert.equal(row.status, "active");
  assert.equal(row.created_by, "sso");
  assert.equal(row.user_id, "alice");
  const session = await w.artichokeDb.prepare("SELECT * FROM sso_sessions WHERE secret_hash = ?").bind(await sha256Hex(cookie)).first();
  assert.ok(session);
  const link = await w.artichokeDb.prepare("SELECT * FROM sso_issued_tokens WHERE token_id = ?").bind(b.token_id).first();
  assert.equal(link.session_id, session.session_id);
  const dumpText = JSON.stringify(w.artichokeDb.dumpAll());
  assert.ok(!dumpText.includes(b.decrypt_key), "SB-issued decrypt key must not be stored server-side");
  assert.equal((await w.sentaroDb.prepare("SELECT status FROM artichoke_tokens WHERE token_id = ?").bind(b.token_id).first()).status, "active");

  // The issued credentials work for data access.
  const put = await w.artichoke({
    path: "/v1/data", origin: SENTARO_ORIGIN,
    body: { id: "alice", token_id: b.token_id, decrypt_key: b.decrypt_key, request_id: rid("sso-put"), request: { method: "PUT", path: "/v1/storage/put", body: { path: "sso/hello.txt", value: "from-sso-token" } } },
  });
  assert.equal(put.status, 200, put.text);
  assert.equal(put.json.response.data.stored, true);

  // The login token is still active (multiple sessions per account are allowed).
  const oldRow = await w.artichokeDb.prepare("SELECT status FROM tokens WHERE token_id = ?").bind(login.token_id).first();
  assert.equal(oldRow.status, "active");

  // A second issue works too (sliding SSO while the anchor token is valid).
  const issue2 = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${cookie}` }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(issue2.status, 200, issue2.text);
  assert.notEqual(issue2.json.token_id, b.token_id);

  // Missing / wrong / malformed cookies are refused without creating anything.
  const noCookie = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, body: {} });
  assert.equal(noCookie.status, 401);
  assert.equal(noCookie.json.error.code, "sso_session_invalid");
  const wrong = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: "artichoke_sso=sso1." + "B".repeat(43) }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(wrong.status, 401);
  const malformed = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: "artichoke_sso=not-a-cookie" }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(malformed.status, 401);
  // A foreign origin cannot use the cookie (Origin allowlist).
  const evil = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${cookie}` }, origin: "https://evil.example", body: {} });
  assert.equal(evil.status, 403);
  assert.equal(evil.json.error.code, "origin_not_allowed");

  // Once the anchor token expires (72h), the cookie session stops working.
  w.advance(72 * HOUR + 1000);
  const expired = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${cookie}` }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(expired.status, 401);
  assert.equal(expired.json.error.code, "sso_session_invalid");
  const sessExpired = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${cookie}` } });
  assert.equal(sessExpired.json.authenticated, false);
});

test("renewal/reissue keep the cookie SSO session anchored to the newest token and refresh the cookie lifetime", async () => {
  const { res: loginRes, cookie } = await loginWithCookie("alice");
  const login = loginRes.json;
  assert.equal(loginRes.status, 200);
  const sessionBefore = await w.artichokeDb.prepare("SELECT * FROM sso_sessions WHERE secret_hash = ?").bind(await sha256Hex(cookie)).first();
  assert.ok(sessionBefore);
  assert.equal(sessionBefore.token_id, login.token_id);

  w.advance(24 * HOUR + 1000);
  const renew = await w.artichoke({
    path: "/v1/token/renew", origin: SENTARO_ORIGIN,
    headers: { Cookie: `artichoke_sso=${cookie}` },
    body: { id: "alice", token_id: login.token_id, decrypt_key: login.decrypt_key, renewal_request_id: rid("sso-ren") },
  });
  assert.equal(renew.status, 200, renew.text);
  assert.equal(renew.json.renewed, true);
  const sessionAfter = await w.artichokeDb.prepare("SELECT * FROM sso_sessions WHERE session_id = ?").bind(sessionBefore.session_id).first();
  assert.equal(sessionAfter.token_id, renew.json.token_id, "SSO anchor follows the renewed token");
  assert.equal(sessionAfter.expires_at, renew.json.expires_at);
  const refreshed = ssoCookieFrom(renew);
  assert.ok(refreshed, "renewal refreshes the SSO cookie lifetime");
  // The renewed token lives 72h from the renewal, so the cookie follows the new anchor expiry.
  assert.equal(refreshed, `artichoke_sso=${cookie}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=259200`);
  assert.equal(sessionAfter.expires_at, renew.json.expires_at);

  // The same cookie now signs in silently with the renewed anchor.
  const issue = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${cookie}` }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(issue.status, 200, issue.text);
  assert.equal(issue.json.id, "alice");

  // Reissue (admin recovery path) of the anchor token also moves the anchor.
  const reissue = await w.artichoke({
    path: "/v1/token/reissue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${cookie}` },
    body: { id: "alice", token_id: renew.json.token_id, decrypt_key: renew.json.decrypt_key },
  });
  assert.equal(reissue.status, 200, reissue.text);
  const sessionReissued = await w.artichokeDb.prepare("SELECT * FROM sso_sessions WHERE session_id = ?").bind(sessionBefore.session_id).first();
  assert.equal(sessionReissued.token_id, reissue.json.token_id);
});

test("logout clears the SSO cookie, revokes the SSO session and the tokens minted through it", async () => {
  // --- logout with the login token (anchor) ---
  const { res: loginRes, cookie } = await loginWithCookie("bob");
  const login = loginRes.json;
  assert.equal(loginRes.status, 200);
  const issue = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${cookie}` }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(issue.status, 200, issue.text);
  const ssoToken = issue.json;
  const session = await w.artichokeDb.prepare("SELECT * FROM sso_sessions WHERE secret_hash = ?").bind(await sha256Hex(cookie)).first();
  assert.ok(session);

  const out = await w.artichoke({
    path: "/v1/auth/logout", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${cookie}` },
    body: { id: "bob", token_id: login.token_id, decrypt_key: login.decrypt_key },
  });
  assert.equal(out.status, 200, out.text);
  assert.equal(out.json.logged_out, true);
  assert.equal(out.json.all_series_revoked, true);
  assert.equal(out.json.sso_sessions_revoked, 1);
  assert.equal(out.json.sso_linked_tokens_revoked, 1);
  const cleared = ssoCookieFrom(out);
  assert.ok(cleared, "logout must clear the SSO cookie");
  assert.match(cleared, /^artichoke_sso=;/);
  assert.match(cleared, /Max-Age=0/);
  assert.match(cleared, /HttpOnly/);
  assert.match(cleared, /SameSite=None/);

  const sessionAfter = await w.artichokeDb.prepare("SELECT * FROM sso_sessions WHERE session_id = ?").bind(session.session_id).first();
  assert.ok(sessionAfter.revoked_at, "SSO session must be revoked");
  assert.equal(sessionAfter.revoked_reason, "logout");
  const anchorRow = await w.artichokeDb.prepare("SELECT status, token_ciphertext FROM tokens WHERE token_id = ?").bind(login.token_id).first();
  assert.equal(anchorRow.status, "revoked");
  assert.equal(anchorRow.token_ciphertext, null);
  const issuedRow = await w.artichokeDb.prepare("SELECT status, token_ciphertext FROM tokens WHERE token_id = ?").bind(ssoToken.token_id).first();
  assert.equal(issuedRow.status, "revoked", "SSO-issued token is revoked too");
  assert.equal(issuedRow.token_ciphertext, null);
  assert.equal((await w.sentaroDb.prepare("SELECT status FROM artichoke_tokens WHERE token_id = ?").bind(ssoToken.token_id).first()).status, "revoked");

  // After logout the same cookie cannot sign in silently and the issued token no longer works.
  const afterIssue = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${cookie}` }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(afterIssue.status, 401);
  assert.equal(afterIssue.json.error.code, "sso_session_invalid");
  const afterSession = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${cookie}` } });
  assert.equal(afterSession.json.authenticated, false);
  const afterData = await w.artichoke({
    path: "/v1/data", origin: SENTARO_ORIGIN,
    body: { id: "bob", token_id: ssoToken.token_id, decrypt_key: ssoToken.decrypt_key, request_id: rid("sso-after-logout"), request: { method: "GET", path: "/v1/storage/list" } },
  });
  assert.equal(afterData.status, 401);
  assert.equal(afterData.json.error.code, "token_revoked");

  // --- logout from an SSO-issued token revokes the anchor and the session as well ---
  const second = await loginWithCookie("bob");
  assert.equal(second.res.status, 200);
  const issue2 = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${second.cookie}` }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(issue2.status, 200, issue2.text);
  const out2 = await w.artichoke({
    path: "/v1/auth/logout", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${second.cookie}` },
    body: { id: "bob", token_id: issue2.json.token_id, decrypt_key: issue2.json.decrypt_key },
  });
  assert.equal(out2.status, 200, out2.text);
  assert.equal(out2.json.logged_out, true);
  assert.equal((await w.artichokeDb.prepare("SELECT status FROM tokens WHERE token_id = ?").bind(second.res.json.token_id).first()).status, "revoked");
  const sess2 = await w.artichokeDb.prepare("SELECT revoked_at FROM sso_sessions WHERE secret_hash = ?").bind(await sha256Hex(second.cookie)).first();
  assert.ok(sess2.revoked_at);
  const afterIssue2 = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${second.cookie}` }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(afterIssue2.status, 401);

  // --- repeated logout (already invalid) and unknown token still clear the cookie and revoke the session ---
  const third = await loginWithCookie("bob");
  assert.equal(third.res.status, 200);
  const firstOut = await w.artichoke({ path: "/v1/auth/logout", origin: SENTARO_ORIGIN, body: { id: "bob", token_id: third.res.json.token_id, decrypt_key: third.res.json.decrypt_key } });
  assert.equal(firstOut.status, 200);
  const again = await w.artichoke({ path: "/v1/auth/logout", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${third.cookie}` }, body: { id: "bob", token_id: third.res.json.token_id, decrypt_key: third.res.json.decrypt_key } });
  assert.equal(again.status, 200);
  assert.equal(again.json.already_invalid, true);
  assert.ok(ssoCookieFrom(again), "already-invalid logout still clears the SSO cookie");

  const fourth = await loginWithCookie("bob");
  assert.equal(fourth.res.status, 200);
  const unknown = await w.artichoke({ path: "/v1/auth/logout", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${fourth.cookie}` }, body: { id: "bob", token_id: "tok-unknown", decrypt_key: "x".repeat(43) } });
  assert.equal(unknown.status, 200);
  assert.equal(unknown.json.already_invalid, true);
  assert.match(ssoCookieFrom(unknown) || "", /^artichoke_sso=;/);
  const fourthSess = await w.artichokeDb.prepare("SELECT revoked_at FROM sso_sessions WHERE secret_hash = ?").bind(await sha256Hex(fourth.cookie)).first();
  assert.ok(fourthSess.revoked_at, "cookie-only logout revokes the SSO session");
  const fourthIssue = await w.artichoke({ path: "/v1/sso/issue", headers: { Cookie: `artichoke_sso=${fourth.cookie}` }, origin: SENTARO_ORIGIN, body: {} });
  assert.equal(fourthIssue.status, 401);
});

test("automatic 0F8 migration on password login (no re-entry): storage mirrored, accounts.data cleared after complete migration, counts only", async () => {
  // 1) Existing 0F8 data for migrator, written through the untouched 0F8 API.
  const o8login = await w.sentaro({ path: "/v1/auth/login", body: { id: "migrator", password: "password123" }, origin: SENTARO_ORIGIN });
  assert.equal(o8login.status, 200, o8login.text);
  const o8 = o8login.json;
  const legacyItems = { "k1": "legacy-value-1", "k2": "legacy-value-2" };
  const legacyPut = await w.sentaro({
    path: "/v1/data", method: "PUT", origin: SENTARO_ORIGIN,
    headers: { Authorization: `Bearer ${o8.token}`, "X-OF8-Signature": o8.signature, "X-OF8-Data-Access-Key": o8.dataAccessKey },
    body: { data: { v: 1, items: legacyItems } },
  });
  assert.equal(legacyPut.status, 200, legacyPut.text);
  const accountsBefore = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("migrator").first();
  assert.ok(accountsBefore.data.includes(SENTARO_ORIGIN));
  assert.ok(!accountsBefore.data.includes("legacy-value-1"), "0F8 data is encrypted at rest");

  // 2) One password login at the central Worker — no extra input, no /v1/data call by the client.
  const { res } = await loginWithCookie("migrator");
  assert.equal(res.status, 200, res.text);
  assert.deepEqual(res.json.migration, {
    attempted: true, status: "migrated", migrated: true, domains_count: 1, items_count: 2, skipped: 0, failed: 0,
  });
  assert.ok(!JSON.stringify(res.json).includes("legacy-value-1"), "login response carries counts only, never the data");
  assert.equal(w.sentaroCalls("/v1/artichoke/migrate"), 1, "the series' HMAC auto-migration endpoint was called once");
  assert.equal(w.sentaroCalls("/v1/artichoke/data"), 0, "no client data request was needed");

  // 3) Mirrored into the new storage (path plaintext, value encrypted) and readable with the login token.
  const row = await w.sentaroDb.prepare("SELECT * FROM artichoke_storage WHERE user_id = ? AND path = ?").bind("migrator", `domains/${SENTARO_ORIGIN}`).first();
  assert.ok(row, "domains/<origin> must exist in artichoke_storage");
  assert.ok(row.value_ciphertext.startsWith("v1."));
  assert.ok(!row.value_ciphertext.includes("legacy-value-1"));
  const readBack = await w.artichoke({
    path: "/v1/data", origin: SENTARO_ORIGIN,
    body: { id: "migrator", token_id: res.json.token_id, decrypt_key: res.json.decrypt_key, request_id: rid("mig-read"), request: { method: "GET", path: "/v1/storage/get", body: { path: `domains/${SENTARO_ORIGIN}` } } },
  });
  assert.equal(readBack.status, 200, readBack.text);
  assert.deepEqual(JSON.parse(readBack.json.response.data.value), { v: 1, items: legacyItems });

  // 4) The migration is recorded (with item count); a complete migration clears only the legacy
  //    accounts.data copy — password hashes and other columns stay byte-for-byte unchanged.
  const migRow = await w.sentaroDb.prepare("SELECT * FROM artichoke_migrations WHERE user_id = ?").bind("migrator").first();
  assert.equal(migRow.domains_count, 1);
  assert.equal(JSON.parse(migRow.details_json).items_count, 2);
  assert.equal(JSON.parse(migRow.details_json).legacy_data_cleared, true);
  const accountsAfter = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("migrator").first();
  assert.equal(accountsAfter.data, JSON.stringify({ v: 2, domains: {} }));
  assert.equal(accountsAfter.pw_hash1, accountsBefore.pw_hash1);
  assert.equal(accountsAfter.pw_hash2, accountsBefore.pw_hash2);
  assert.equal(accountsAfter.token, accountsBefore.token);
  assert.equal(accountsAfter.account_info, accountsBefore.account_info);

  // Audit log recorded the automatic migration (no plaintext data in it).
  const audit = await w.artichokeDb.prepare("SELECT * FROM audit_log WHERE event = 'migration.auto' AND user_id = ? ORDER BY id DESC LIMIT 1").bind("migrator").first();
  assert.ok(audit);
  assert.ok(!JSON.stringify(audit).includes("legacy-value-1"));

  // 5) The cleared legacy data no longer decrypts through the existing 0F8 endpoint (empty);
  //    the migrated copy remains in the new storage.
  const o8get = await w.sentaro({
    path: "/v1/data", method: "GET", origin: SENTARO_ORIGIN,
    headers: { Authorization: `Bearer ${o8.token}`, "X-OF8-Signature": o8.signature, "X-OF8-Data-Access-Key": o8.dataAccessKey },
  });
  assert.equal(o8get.status, 200, o8get.text);
  assert.equal(o8get.json.empty, true);
  assert.deepEqual(o8get.json.data, { v: 1, items: {} });
  assert.ok(!o8get.text.includes("legacy-value-1"));

  // 6) A second login does not redo the work: it reports "already" with the recorded counts.
  const second = await loginWithCookie("migrator");
  assert.equal(second.res.status, 200, second.res.text);
  assert.equal(second.res.json.migration.status, "already");
  assert.equal(second.res.json.migration.migrated, false);
  assert.equal(second.res.json.migration.domains_count, 1);
  assert.equal(second.res.json.migration.items_count, 2);
  assert.equal(w.sentaroCalls("/v1/artichoke/migrate"), 2, "the idempotent series check is called once per login");
});

test("auto migration: empty accounts are skipped, series without migration support are ignored, failures never block login", async () => {
  // alice has no 0F8 domain data → "empty", no migration record left behind.
  const { res: emptyLogin } = await loginWithCookie("alice");
  assert.equal(emptyLogin.status, 200, emptyLogin.text);
  assert.equal(emptyLogin.json.migration.status, "empty");
  assert.equal(emptyLogin.json.migration.migrated, false);
  assert.equal(await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM artichoke_migrations WHERE user_id = ?").bind("alice").first().then((r) => r.n), 0);
  assert.equal(await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM artichoke_storage WHERE user_id = ? AND path LIKE 'domains/%'").bind("alice").first().then((r) => r.n), 0);

  // A series that does not implement /v1/artichoke/migrate (series-b answers 404): login still works, no migration block.
  w.seriesB.state.accounts.set("carol", "carolpass99");
  const carol = await w.artichoke({ path: "/v1/auth/login", body: { id: "carol", mode: "password", password: "carolpass99" }, origin: SENTARO_ORIGIN });
  assert.equal(carol.status, 200, carol.text);
  assert.equal(carol.json.series_id, "series-b");
  assert.equal(carol.json.migration, undefined);
  assert.ok(ssoCookieFrom(carol), "login on another series still gets the central SSO cookie");
  w.seriesB.state.accounts.delete("carol");

  // Series failure during migration: the login still succeeds, only the metadata says failed.
  w.setNow(BASE_TIME + 10 * HOUR);
  const original = w.routes.get("sentaro.example");
  w.routes.set("sentaro.example", async (req) => {
    if (new URL(req.url).pathname === "/v1/artichoke/migrate") {
      return new Response(JSON.stringify({ ok: false, error: { code: "boom" } }), { status: 500, headers: { "Content-Type": "application/json" } });
    }
    return original(req);
  });
  try {
    const failed = await loginWithCookie("alice");
    assert.equal(failed.res.status, 200, "a migration failure must not block the login");
    assert.equal(failed.res.json.migration.status, "failed");
    assert.equal(failed.res.json.id, "alice");
    assert.ok(ssoCookieFrom(failed.res));
  } finally {
    w.routes.set("sentaro.example", original);
  }
  const audit = await w.artichokeDb.prepare("SELECT * FROM audit_log WHERE event = 'migration.auto_failed' AND user_id = 'alice' ORDER BY id DESC LIMIT 1").first();
  assert.ok(audit);

  // Registration never triggers the migration path.
  const reg = await w.artichoke({ path: "/v1/auth/register", body: { id: "no-mig-reg", password: "brandnewpass1" }, origin: SENTARO_ORIGIN });
  assert.equal(reg.status, 201, reg.text);
  assert.equal(reg.json.migration, undefined);
  assert.equal(await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM artichoke_migrations WHERE user_id = ?").bind("no-mig-reg").first().then((r) => r.n), 0);
});

test("series HMAC endpoint /v1/artichoke/migrate: HMAC required, counts only, idempotent, force stays idempotent after clearing", async () => {
  await w.registerAccount("seriesmig", "password123");
  const o8login = await w.sentaro({ path: "/v1/auth/login", body: { id: "seriesmig", password: "password123" }, origin: SENTARO_ORIGIN });
  assert.equal(o8login.status, 200, o8login.text);
  const o8 = o8login.json;
  const put = await w.sentaro({
    path: "/v1/data", method: "PUT", origin: SENTARO_ORIGIN,
    headers: { Authorization: `Bearer ${o8.token}`, "X-OF8-Signature": o8.signature, "X-OF8-Data-Access-Key": o8.dataAccessKey },
    body: { data: { v: 1, items: { a: "alpha-secret", b: "beta-secret", c: "gamma-secret" } } },
  });
  assert.equal(put.status, 200, put.text);

  const unsigned = await w.sentaro({ path: "/v1/artichoke/migrate", body: { id: "seriesmig", password: "password123" } });
  assert.equal(unsigned.status, 401);
  assert.equal(unsigned.json.error.code, "series_auth_required");
  const badSig = await signedSentaro("/v1/artichoke/migrate", { id: "seriesmig", password: "password123" }, { secret: "W".repeat(48) });
  assert.equal(badSig.status, 401);
  assert.equal(badSig.json.error.code, "series_auth_invalid");

  const noCreds = await signedSentaro("/v1/artichoke/migrate", { id: "seriesmig" });
  assert.equal(noCreds.status, 400);
  assert.equal(noCreds.json.error.code, "credentials_required");
  const noAccount = await signedSentaro("/v1/artichoke/migrate", { id: "zz-nobody", password: "password123" });
  assert.equal(noAccount.status, 404);

  // Wrong password: refused, nothing copied.
  const wrong = await signedSentaro("/v1/artichoke/migrate", { id: "seriesmig", password: "wrong-password-x" });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.json.error.code, "invalid_password");
  assert.equal(await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM artichoke_storage WHERE user_id = ?").bind("seriesmig").first().then((r) => r.n), 0);

  // Correct password: migrated with counts only (no plaintext payload in the HMAC response).
  const migrated = await signedSentaro("/v1/artichoke/migrate", { id: "seriesmig", password: "password123" });
  assert.equal(migrated.status, 200, migrated.text);
  assert.equal(migrated.json.ok, true);
  assert.equal(migrated.json.migrated, true);
  assert.equal(migrated.json.domains_count, 1);
  assert.equal(migrated.json.items_count, 3);
  assert.equal(migrated.json.copied_count, 1);
  assert.equal(migrated.json.domains, undefined, "plaintext payloads are never returned over the HMAC channel");
  assert.ok(!migrated.text.includes("alpha-secret") && !migrated.text.includes("beta-secret"));
  const row = await w.sentaroDb.prepare("SELECT * FROM artichoke_storage WHERE user_id = ? AND path = ?").bind("seriesmig", `domains/${SENTARO_ORIGIN}`).first();
  assert.ok(row && row.value_ciphertext.startsWith("v1."));
  assert.ok(!row.value_ciphertext.includes("alpha-secret"));

  // The complete migration cleared the legacy 0F8 copy.
  const acctAfter = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("seriesmig").first();
  assert.equal(acctAfter.data, JSON.stringify({ v: 2, domains: {} }));

  // Already migrated → "already" (no new migration work).
  const again = await signedSentaro("/v1/artichoke/migrate", { id: "seriesmig", password: "password123" });
  assert.equal(again.status, 200);
  assert.equal(again.json.migrated, false);
  assert.equal(again.json.already, true);
  assert.equal(again.json.domains_count, 1);
  assert.equal(again.json.items_count, 3);
  // Forced re-run after the legacy copy was cleared: nothing left to copy, recorded counts kept.
  const forced = await signedSentaro("/v1/artichoke/migrate", { id: "seriesmig", password: "password123", force: true });
  assert.equal(forced.status, 200, forced.text);
  assert.equal(forced.json.migrated, false);
  assert.equal(forced.json.already, true);
  assert.equal(forced.json.domains_count, 1);
  assert.equal(forced.json.items_count, 3);
  const migKept = await w.sentaroDb.prepare("SELECT * FROM artichoke_migrations WHERE user_id = ?").bind("seriesmig").first();
  assert.equal(migKept.domains_count, 1);
  assert.equal(JSON.parse(migKept.details_json).items_count, 3);
  const storedKept = await w.sentaroDb.prepare("SELECT * FROM artichoke_storage WHERE user_id = ? AND path = ?").bind("seriesmig", `domains/${SENTARO_ORIGIN}`).first();
  assert.ok(storedKept, "the migrated copy stays in the new storage");

  // data_access_key works as the credential as well (no password needed).
  const byKey = await signedSentaro("/v1/artichoke/migrate", { id: "seriesmig", data_access_key: o8.dataAccessKey, force: true });
  assert.equal(byKey.status, 200, byKey.text);
  assert.equal(byKey.json.already, true);
  assert.equal(byKey.json.migrated, false);
});

test("central POST /v1/artichoke/migrate: authenticated client trigger (password or data_access_key)", async () => {
  await w.registerAccount("clientmig", "password123");
  const o8login = await w.sentaro({ path: "/v1/auth/login", body: { id: "clientmig", password: "password123" }, origin: SENTARO_ORIGIN });
  assert.equal(o8login.status, 200, o8login.text);
  const o8 = o8login.json;
  const put = await w.sentaro({
    path: "/v1/data", method: "PUT", origin: SENTARO_ORIGIN,
    headers: { Authorization: `Bearer ${o8.token}`, "X-OF8-Signature": o8.signature, "X-OF8-Data-Access-Key": o8.dataAccessKey },
    body: { data: { v: 1, items: { note: "client-mig-value" } } },
  });
  assert.equal(put.status, 200, put.text);

  // The login already migrated automatically; remove the migration markers to exercise the explicit endpoint.
  await w.sentaroDb.prepare("DELETE FROM artichoke_migrations WHERE user_id = ?").bind("clientmig").run();
  await w.sentaroDb.prepare("DELETE FROM artichoke_storage WHERE user_id = ?").bind("clientmig").run();
  const { res: login } = await loginWithCookie("clientmig");
  assert.equal(login.status, 200, login.text);
  // (that login ran the migration again; reset once more)
  await w.sentaroDb.prepare("DELETE FROM artichoke_migrations WHERE user_id = ?").bind("clientmig").run();
  await w.sentaroDb.prepare("DELETE FROM artichoke_storage WHERE user_id = ?").bind("clientmig").run();
  // The first login already cleared accounts.data, so write a fresh legacy domain again to
  // exercise the explicit endpoint (including its credential checks).
  const putAgainO8 = await w.sentaro({
    path: "/v1/data", method: "PUT", origin: SENTARO_ORIGIN,
    headers: { Authorization: `Bearer ${o8.token}`, "X-OF8-Signature": o8.signature, "X-OF8-Data-Access-Key": o8.dataAccessKey },
    body: { data: { v: 1, items: { note: "client-mig-value" } } },
  });
  assert.equal(putAgainO8.status, 200, putAgainO8.text);

  const auth = { id: "clientmig", token_id: login.json.token_id, decrypt_key: login.json.decrypt_key, origin: SENTARO_ORIGIN };
  const missing = await w.artichoke({ path: "/v1/artichoke/migrate", body: { id: auth.id, token_id: auth.token_id, decrypt_key: auth.decrypt_key } });
  assert.equal(missing.status, 400);
  assert.equal(missing.json.error.code, "credentials_required");
  const badKey = await w.artichoke({ path: "/v1/artichoke/migrate", body: { ...auth, id: "clientmig", token_id: login.json.token_id, decrypt_key: "Z".repeat(43), password: "password123" } });
  assert.equal(badKey.status, 401);
  const wrongPw = await w.artichoke({ path: "/v1/artichoke/migrate", body: { id: auth.id, token_id: auth.token_id, decrypt_key: auth.decrypt_key, password: "not-the-password" } });
  assert.equal(wrongPw.status, 401);
  assert.equal(wrongPw.json.error.code, "invalid_password");

  const ok = await w.artichoke({ path: "/v1/artichoke/migrate", body: { id: auth.id, token_id: auth.token_id, decrypt_key: auth.decrypt_key, data_access_key: o8.dataAccessKey } });
  assert.equal(ok.status, 200, ok.text);
  assert.equal(ok.json.ok, true);
  assert.equal(ok.json.migration.status, "migrated");
  assert.equal(ok.json.migration.items_count, 1);
  assert.ok(!ok.text.includes("client-mig-value"));
  const row = await w.sentaroDb.prepare("SELECT * FROM artichoke_storage WHERE user_id = ? AND path = ?").bind("clientmig", `domains/${SENTARO_ORIGIN}`).first();
  assert.ok(row);

  // Second explicit call reports "already"; a forced re-run after clearing stays "already".
  const already = await w.artichoke({ path: "/v1/artichoke/migrate", body: { id: auth.id, token_id: auth.token_id, decrypt_key: auth.decrypt_key, password: "password123" } });
  assert.equal(already.status, 200, already.text);
  assert.equal(already.json.migration.status, "already");
  const cleared = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("clientmig").first();
  assert.equal(cleared.data, JSON.stringify({ v: 2, domains: {} }));
  const forced = await w.artichoke({ path: "/v1/artichoke/migrate", body: { id: auth.id, token_id: auth.token_id, decrypt_key: auth.decrypt_key, password: "password123", force: true } });
  assert.equal(forced.status, 200, forced.text);
  assert.equal(forced.json.migration.status, "already");
  assert.equal(forced.json.migration.domains_count, 1);
  assert.equal(forced.json.migration.items_count, 1);
});

test("SDK: trySilentSSO()/ensureSession() sign in from the SSO cookie with no input; no cookie → ok:false", async () => {
  // A tiny cookie jar so the cookie set by login travels to the next requests like a browser would.
  let jar = null;
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const headers = new Headers(init.headers || {});
    if (jar) headers.set("Cookie", `artichoke_sso=${jar}`);
    calls.push({ path: new URL(url).pathname, credentials: init.credentials, cookie: headers.get("Cookie") });
    const res = await w.artichokeWorker.fetch(new Request(url, { ...init, headers }), w.artichokeEnv, newCtx());
    const cookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
    for (const c of cookies) {
      const m = /^artichoke_sso=([^;]*)/.exec(c);
      if (m) jar = m[1] || null;
    }
    return res;
  };
  const makeClient = () => new ArtichokeClient({
    baseUrl: "https://artichoke.example", seriesId: null, storage: memoryStorage(),
    now: () => w.clock.now, fetchImpl,
  });

  // Client A signs in with the password → SSO cookie is stored by the browser.
  const a = makeClient();
  await a.login({ id: "alice", mode: "password", password: "password123" });
  assert.ok(jar, "login must store the SSO cookie");
  assert.equal(calls.at(-1).credentials, "include", "SDK requests include credentials");
  assert.equal(a.isLoggedIn(), true);

  // Client B is a fresh storage on another origin/page: no local credentials at all.
  const b = makeClient();
  assert.equal(b.isLoggedIn(), false);
  const before = calls.length;
  const silent = await b.ensureSession();
  assert.equal(silent.ok, true);
  assert.equal(silent.id, "alice");
  assert.equal(b.isLoggedIn(), true);
  const stored = b.loadCredentials();
  assert.equal(stored.id, "alice");
  assert.equal(stored.series_id, "sentaro");
  assert.equal(stored.token_id, silent.token_id);
  assert.notEqual(stored.token_id, a.loadCredentials().token_id, "silent SSO uses its own fresh token");
  assert.equal(calls.slice(before).some((c) => c.path === "/v1/sso/issue" && c.credentials === "include" && c.cookie === `artichoke_sso=${jar}`), true);
  // The silently obtained credentials work for data access immediately.
  const put = await b.request({ method: "PUT", path: "/v1/storage/put", body: { path: "sdk-sso/value.txt", value: "silent-ok" } });
  assert.equal(put.ok, true);

  // trySilentSSO on an already logged-in client just returns the stored session (no new request).
  const countBefore = calls.length;
  const cached = await a.trySilentSSO();
  assert.equal(cached.ok, true);
  assert.equal(cached.cached, true);
  assert.equal(calls.length, countBefore);

  // No SSO cookie (fresh jar) → { ok: false, reason } and nothing saved.
  jar = null;
  const c = makeClient();
  const none = await c.ensureSession();
  assert.equal(none.ok, false);
  assert.equal(c.isLoggedIn(), false);
  assert.equal(typeof none.reason, "string");
});

test("login page script: auto SSO via /v1/sso/issue, ?force=1 shows the form, register tab is not bypassed", async () => {
  const js = await w.artichoke({ method: "GET", path: "/login.js" });
  assert.equal(js.status, 200);
  const text = js.text;
  assert.match(text, /\/v1\/sso\/issue/);
  assert.match(text, /function tryAutoSso\(\)/);
  assert.match(text, /credentials: "same-origin"/);
  assert.match(text, /params\.get\("force"\) === "1"/);
  assert.match(text, /params\.get\("silent"\) === "1"/);
  assert.match(text, /type: "artichoke-login-success", credentials: creds, sso: true/);
  assert.match(text, /sso_unavailable/);
  // Passkey relay fallback for the RP ID mismatch on the Worker origin.
  assert.match(text, /https:\/\/artichoke-d-g\.github\.io\/artichoke-account\/passkey\.html/);
  assert.match(text, /function getAssertionViaRelay\(opt\)/);
  assert.match(text, /err\.name === "SecurityError"/);
  assert.match(text, /"allow", "publickey-credentials-get"/);
  assert.match(text, /data\.source !== "artichoke-passkey-relay"/);
  assert.match(text, /type: "artichoke-passkey-request"/);
  assert.match(text, /artichoke-passkey-ready/);
  // Still no unsafe DOM sinks / no password posted to the host window.
  assert.ok(!/\b(innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval|Function\()/.test(text));
  assert.ok(!/postMessage\([^)]*password/i.test(text));
  // The page HTML itself is unchanged in its structure (no form fields removed/added for SSO).
  const html = await w.artichoke({ method: "GET", path: "/login" });
  assert.match(html.text, /id="login-form"/);
  assert.match(html.text, /id="register-form"/);
  assert.match(html.text, /<script src="\/login\.js"><\/script>/);
  // The login page may embed only the canonical-origin passkey relay frame (CSP frame-src).
  assert.match(html.headers.get("content-security-policy"), /frame-src https:\/\/artichoke-d-g\.github\.io;/);
  const logoutCsp = (await w.artichoke({ method: "GET", path: "/logout.html" })).headers.get("content-security-policy");
  assert.match(logoutCsp, /frame-src 'none'/);
  // Relay page is part of the published repository (https://artichoke-d-g.github.io/artichoke-account/passkey.html).
  const relay = await readFile(resolve(ROOT, "passkey.html"), "utf8");
  assert.match(relay, /artichoke-passkey-request/);
  assert.match(relay, /artichoke-passkey-result/);
  assert.match(relay, /navigator\.credentials\.get\(/);
  assert.ok(!/innerHTML/.test(relay));
  // The SDK copy in artichoke-sdk/ is kept in sync with the Worker-hosted page.
  const sdkJs = await readFile(resolve(ROOT, "artichoke-sdk/login.js"), "utf8");
  assert.equal(sdkJs, text, "artichoke-sdk/login.js must match the Worker-hosted /login.js");
});

test("general dashboard: no manual 0F8 password input; the integrated developer screen owns migration details", async () => {
  const ui = await readFile(resolve(ROOT, "app/main.ui"), "utf8");
  const devUi = await readFile(resolve(ROOT, "app/developer.ui"), "utf8");
  const wren = await readFile(resolve(ROOT, "app/logic.wren"), "utf8");
  const host = await readFile(resolve(ROOT, "host.js"), "utf8");
  const manifest = JSON.parse(await readFile(resolve(ROOT, "app/manifest.json"), "utf8"));

  // No manual password entry / migrate button / status on the general screen.
  for (const gone of ["migratePassword", "migratePasswordTitle", "migrateBtn", "migrateHint", "migrateStatus"]) {
    assert.ok(!ui.includes(gone), `main.ui must no longer contain ${gone}`);
  }
  assert.ok(!/on-click="migrate"/.test(ui));

  // Gentle guidance + the link button to the Sentaro handover page.
  assert.match(ui, /id="migrateCardTitle"[^>]*>0F8 データの引き継ぎ</);
  assert.ok(ui.includes("Sentaro で Artichoke を通してログインすると"), "guidance text explaining automatic handover");
  assert.ok(ui.includes("自動で引き継がれます"));
  assert.match(ui, /<button id="migrateOpen"[^>]*on-click="openMigratePage"[^>]*>Sentaro の引き継ぎページを開く<\/button>/);
  assert.match(wren, /openMigratePage\(\) \{\s*\n\s*Location\.open\("https:\/\/search3958\.github\.io\/accounts\/migrate\.html", true\)/);

  // The detailed developer view is a mosaicboard screen inside the same app (fullscreen transition),
  // opened from the Data & privacy tab; the manual migration form lives only there.
  assert.deepEqual(manifest.screens, { developer: "developer.ui" });
  assert.equal(manifest.transition, "fullscreen");
  assert.match(ui, /id="openDeveloper"[^>]*transition="fullscreen"[^>]*on-click="openDeveloper"/);
  assert.match(wren, /openDeveloper\(\) \{[\s\S]*?UI\.navigate\("developer"\)/);
  assert.match(devUi, /<window title="詳細・開発者向け" back="auto" transition="fullscreen">/);
  assert.match(devUi, /id="devMigratePassword"[^>]*bind="devMigratePassword"/);
  assert.match(devUi, /id="devStoragePath"[^>]*bind="devStoragePath"/);
  assert.match(devUi, /id="devKey"[^>]*bind="devKey"/);
  assert.ok(!ui.includes("devMigratePassword"), "main.ui must not embed the developer migration form");
  assert.ok(!ui.includes("footer-dev") && !ui.includes("developer.html"), "main.ui must not link to the old developer page");

  // host.js: the password migration is served only by the developer bridge op.
  assert.match(host, /async function opDevMigrate\(\)[\s\S]*?stateValue\("devMigratePassword"\)[\s\S]*?path: "\/v1\/migrate"/);
  assert.ok(!host.includes("opMigrate"), "the general dashboard bridge must not expose the password migration");
  assert.ok(!wren.includes("onMigrateResult"));

  // Silent SSO is wired into the general dashboard host (and the legacy developer.js page).
  const dev = await readFile(resolve(ROOT, "developer.js"), "utf8");
  assert.match(host, /client\.trySilentSSO\(\)/);
  assert.match(dev, /client\.trySilentSSO\(\)/);
});

test("passkey relay assertion: cross-origin assertion from the canonical RP origin is accepted for login, other origins stay refused", async () => {
  // bob's passkey was registered in the first test on rpId artichoke-d-g.github.io (same key material).
  assert.ok(bobAuthenticator, "bob authenticator from the first test");
  const opt = await w.artichoke({ path: "/v1/auth/passkey/options", body: { id: "bob" } });
  assert.equal(opt.status, 200, opt.text);
  // The Worker login popup relays the request through passkey.html on the canonical origin:
  // clientData.origin = https://artichoke-d-g.github.io, crossOrigin = true.
  const relayAssertion = await bobAuthenticator.makeAssertion({ challenge: opt.json.options.challenge, challenge_id: opt.json.challenge_id, crossOrigin: true });
  const ok = await w.artichoke({ path: "/v1/auth/login", body: { id: "bob", mode: "passkey", passkey: relayAssertion }, origin: SENTARO_ORIGIN });
  assert.equal(ok.status, 200, ok.text);
  assert.equal(ok.json.login_mode, "passkey");
  assert.ok(ssoCookieFrom(ok), "a passkey login through the relay sets the SSO cookie");

  // crossOrigin=true from another (allowed) origin is still refused.
  const opt2 = await w.artichoke({ path: "/v1/auth/passkey/options", body: { id: "bob" } });
  const other = await bobAuthenticator.makeAssertion({ challenge: opt2.json.options.challenge, challenge_id: opt2.json.challenge_id, crossOrigin: true, origin: SENTARO_ORIGIN });
  const rejected = await w.artichoke({ path: "/v1/auth/login", body: { id: "bob", mode: "passkey", passkey: other } });
  assert.equal(rejected.status, 403);
  assert.equal(rejected.json.error.code, "cross_origin_not_allowed");

  // A same-origin (crossOrigin=false) assertion still works as before.
  const opt3 = await w.artichoke({ path: "/v1/auth/passkey/options", body: { id: "bob" } });
  const direct = await bobAuthenticator.makeAssertion({ challenge: opt3.json.options.challenge, challenge_id: opt3.json.challenge_id });
  const directLogin = await w.artichoke({ path: "/v1/auth/login", body: { id: "bob", mode: "passkey", passkey: direct } });
  assert.equal(directLogin.status, 200, directLogin.text);
});

test("login/logout screens: white text on the brand #00BBBB surfaces; logout matches the new login design", async () => {
  const login = await w.artichoke({ method: "GET", path: "/login" });
  const logout = await w.artichoke({ method: "GET", path: "/logout.html" });
  assert.equal(login.status, 200);
  assert.equal(logout.status, 200, logout.text.slice(0, 200));

  for (const [name, html] of [["login", login.text], ["logout", logout.text]]) {
    // Brand surfaces (#00BBBB) use white text/icons — no dark ink on the brand color.
    assert.match(html, /--on-brand:\s*#fff/i, `${name}: --on-brand must be #fff`);
    assert.match(html, /\.btn\.primary\s*\{[^}]*background:\s*var\(--brand\)[^}]*color:\s*var\(--on-brand\)/, `${name}: primary button text must be white`);
    assert.ok(!html.includes("#04262a"), `${name}: dark teal ink on brand surfaces must be gone`);
    // Shared Artichoke Account look: light gray page, centered logo + white superellipse card.
    assert.match(html, /--page:\s*#f8f8f9/i);
    assert.match(html, /class="account-logo"/);
    assert.match(html, /\.account-card\s*\{[^}]*background:\s*var\(--surface\)/);
    assert.match(html, /border-radius:\s*52px/);
    assert.match(html, /corner-shape:\s*superellipse\(1\.6\)/);
  }
  // Selected mode tab on the login screen (brand background) is white as well.
  assert.match(login.text, /\.mode\[aria-selected="true"\]\s*\{[^}]*background:\s*var\(--brand\)[^}]*color:\s*var\(--on-brand\)/);
  // Logout: brand-colored icon circle with white stroke + the same controls / script hooks.
  assert.match(logout.text, /\.account-icon\s*\{[^}]*background:\s*var\(--brand\)[^}]*color:\s*var\(--on-brand\)/);
  assert.match(logout.text, /id="requester"/);
  assert.match(logout.text, /id="confirm"/);
  assert.match(logout.text, /id="cancel"/);
  assert.match(logout.text, /id="status"/);
  assert.match(logout.text, /<script src="\/logout\.js"><\/script>/);
  // The artichoke-sdk/ copies stay in sync with the Worker-hosted pages.
  assert.equal(await readFile(resolve(ROOT, "artichoke-sdk/logout.html"), "utf8"), logout.text);
  assert.equal(await readFile(resolve(ROOT, "artichoke-sdk/logout.js"), "utf8"), (await w.artichoke({ method: "GET", path: "/logout.js" })).text);
  assert.equal(await readFile(resolve(ROOT, "artichoke-sdk/login.html"), "utf8").then((h) => h === login.text), true, "artichoke-sdk/login.html matches /login (origins placeholder resolved)");
});
