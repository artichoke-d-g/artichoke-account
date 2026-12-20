import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setupWorld, SHARED_SECRET, SENTARO_ORIGIN } from "./helpers/harness.mjs";
import { hmacHex, sha256Hex } from "../artichoke-worker/src/util.js";
import { ArtichokeClient, ArtichokeError, memoryStorage } from "../artichoke-sdk/artichoke-client.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(here, "..");

let w;
let seq = 0;
const rid = (p) => `${p}-${String(++seq).padStart(6, "0")}`;
const BASE_TIME = Date.UTC(2026, 11, 20, 0, 0, 0);

function ctx() { return { waitUntil() {}, passThroughOnException() {} }; }

function makeFetch() {
  return async (url, init) => {
    const u = new URL(url);
    if (u.host !== "artichoke.example") throw new TypeError("fetch failed: unknown host");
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

async function signedSentaro(path, payload, { secret = SHARED_SECRET, ts = w.clock.now } = {}) {
  const body = JSON.stringify(payload);
  const tsStr = String(ts);
  const sig = await hmacHex(secret, `${tsStr}\nPOST\n${path}\n${body}`);
  return w.sentaro({ path, body, headers: { "X-Artichoke-Timestamp": tsStr, "X-Artichoke-Signature": sig } });
}

function cookieFrom(res) {
  const list = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  const raw = list.find((c) => c.startsWith("artichoke_sso="));
  if (!raw) return "";
  return /^artichoke_sso=([^;]*)/.exec(raw)?.[1] || "";
}

function clearCookieFrom(res) {
  const list = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  return list.find((c) => c.startsWith("artichoke_sso=")) || "";
}

async function login(id, password = "password123") {
  const res = await w.login(id, password);
  assert.equal(res.status, 200, res.text);
  return { issued: res.json, cookie: cookieFrom(res) };
}

function creds(issued) {
  return { id: issued.id, token_id: issued.token_id, decrypt_key: issued.decrypt_key };
}

async function putStorage(issued, path, value) {
  const res = await w.artichoke({
    path: "/v1/data", origin: SENTARO_ORIGIN,
    body: { ...creds(issued), request_id: rid("put"), request: { method: "PUT", path: "/v1/storage/put", body: { path, value } } },
  });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.response.data.stored, true);
  return res;
}

async function o8Login(id, password = "password123") {
  const res = await w.sentaro({ path: "/v1/auth/login", body: { id, password }, origin: SENTARO_ORIGIN });
  assert.equal(res.status, 200, res.text);
  return res.json;
}

async function o8PutLegacy(o8, items) {
  const res = await w.sentaro({
    path: "/v1/data", method: "PUT", origin: SENTARO_ORIGIN,
    headers: { Authorization: `Bearer ${o8.token}`, "X-OF8-Signature": o8.signature, "X-OF8-Data-Access-Key": o8.dataAccessKey },
    body: { data: { v: 1, items } },
  });
  assert.equal(res.status, 200, res.text);
}

before(async () => {
  w = await setupWorld();
  await w.bootstrap({ accounts: ["alice", "bob", "carol", "dave", "erin", "frank", "grace"] });
});
after(async () => { await w.stop(); });
beforeEach(() => { w.setNow(BASE_TIME); });

// ---------------------------------------------------------------------------
// 1. Series extension: HMAC requirement + usage from the real code limits
// ---------------------------------------------------------------------------

test("series account endpoints require HMAC; usage reports real limits, chars, bytes, domains and items", async () => {
  const unsigned = await w.sentaro({ path: "/v1/artichoke/account/usage", body: { id: "alice" } });
  assert.equal(unsigned.status, 401);
  assert.equal(unsigned.json.error.code, "series_auth_required");
  const badSig = await signedSentaro("/v1/artichoke/account/usage", { id: "alice" }, { secret: "W".repeat(48) });
  assert.equal(badSig.status, 401);
  assert.equal(badSig.json.error.code, "series_auth_invalid");

  const fresh = await signedSentaro("/v1/artichoke/account/usage", { id: "alice" });
  assert.equal(fresh.status, 200, fresh.text);
  const u0 = fresh.json.usage;
  // Limits come from sentaro-existing/worker.js CONFIG (maxDataChars / maxIconBytes / maxNameLength)
  // and artichoke-extension.js (storage value limit 100,000 chars, list limit 1000 paths).
  assert.equal(u0.limitChars, 200_000);
  assert.equal(u0.limitBytes, 200_000);
  assert.deepEqual(u0.limits, {
    maxDataChars: 200_000, maxStorageValueChars: 100_000, maxStoragePaths: 1000, maxIconBytes: 13 * 1024, maxNameLength: 80,
  });
  const emptyData = JSON.stringify({ v: 2, domains: {} });
  assert.equal(u0.legacyDataChars, emptyData.length);
  assert.equal(u0.legacyDomains, 0);
  assert.equal(u0.storagePaths, 0);
  assert.equal(u0.storageChars, 0);
  assert.equal(u0.storageBytes, 0);
  assert.equal(u0.usedChars, emptyData.length);
  assert.equal(u0.domains, 0);
  assert.equal(u0.items, 0);

  const { issued } = await login("alice");
  const domainValue = JSON.stringify({ v: 1, items: { a: "x".repeat(100), b: "日本語テキスト" } });
  const noteValue = "hello";
  await putStorage(issued, "domains/https://search3958.github.io", domainValue);
  await putStorage(issued, "notes/a.txt", noteValue);

  const after = await signedSentaro("/v1/artichoke/account/usage", { id: "alice" });
  assert.equal(after.status, 200, after.text);
  const u = after.json.usage;
  assert.equal(u.storagePaths, 2);
  assert.equal(u.storageDomains, 1);
  assert.equal(u.domains, 1);
  assert.equal(u.items, 2);
  assert.equal(u.storageChars, domainValue.length + noteValue.length);
  const expectedBytes = Buffer.byteLength(domainValue, "utf8") + Buffer.byteLength(noteValue, "utf8");
  assert.equal(u.storageBytes, expectedBytes);
  assert.equal(u.usedChars, emptyData.length + domainValue.length + noteValue.length);
  assert.equal(u.usedBytes, Buffer.byteLength(emptyData, "utf8") + expectedBytes + u.iconBytes + u.accountInfoBytes);
  assert.ok(u.percent > 0 && u.percent < 100);
  assert.equal(u.percent, Math.round((u.usedChars / 200_000) * 1000) / 10);

  const missing = await signedSentaro("/v1/artichoke/account/usage", { id: "no-such-user" });
  assert.equal(missing.status, 404);
  assert.equal(missing.json.error.code, "account_not_found");
});

// ---------------------------------------------------------------------------
// 2. Display name (profile)
// ---------------------------------------------------------------------------

test("display name: central /v1/account/info and /v1/account/name update the series account_info", async () => {
  const { issued } = await login("bob");
  const badKey = await w.artichoke({ path: "/v1/account/info", origin: SENTARO_ORIGIN, body: { ...creds(issued), decrypt_key: "A".repeat(43) } });
  assert.equal(badKey.status, 401);
  assert.equal(badKey.json.error.code, "invalid_decrypt_key");

  const info0 = await w.artichoke({ path: "/v1/account/info", origin: SENTARO_ORIGIN, body: creds(issued) });
  assert.equal(info0.status, 200, info0.text);
  assert.equal(info0.json.account.id, "bob");
  assert.equal(info0.json.account.name, "bob");
  assert.equal(info0.json.usage.limitChars, 200_000);
  assert.equal(info0.json.series_id, "sentaro");
  const infoText = JSON.stringify(info0.json);
  assert.ok(!infoText.includes(issued.decrypt_key) && !infoText.includes(issued.token_id), "no credentials in account info");

  assert.equal((await signedSentaro("/v1/artichoke/account/profile", { id: "bob" })).json.account.name, "bob");
  assert.equal((await signedSentaro("/v1/artichoke/account/profile", { id: "bob", action: "update", name: "  " })).status, 400);
  assert.equal((await signedSentaro("/v1/artichoke/account/profile", { id: "bob", action: "update", name: "x".repeat(81) })).status, 400);

  // Keep an existing iconMimeType when only the name changes.
  await w.sentaroDb.prepare("UPDATE accounts SET account_info = ? WHERE id = ?")
    .bind(JSON.stringify({ v: 1, name: "bob", iconMimeType: "image/png" }), "bob").run();

  const renamed = await w.artichoke({ path: "/v1/account/name", origin: SENTARO_ORIGIN, body: { ...creds(issued), name: "  Boba Fett  " } });
  assert.equal(renamed.status, 200, renamed.text);
  assert.equal(renamed.json.account.name, "Boba Fett");

  const row = await w.sentaroDb.prepare("SELECT account_info FROM accounts WHERE id = ?").bind("bob").first();
  const parsed = JSON.parse(row.account_info);
  assert.equal(parsed.name, "Boba Fett");
  assert.equal(parsed.iconMimeType, "image/png");
  assert.equal(parsed.v, 1);

  const info1 = await w.artichoke({ path: "/v1/account/info", origin: SENTARO_ORIGIN, body: creds(issued) });
  assert.equal(info1.json.account.name, "Boba Fett");
  // Existing public 0F8 endpoint sees the same display name (full 0F8 compatibility).
  const pub = await w.sentaro({ method: "GET", path: "/v1/public/accounts/bob", origin: SENTARO_ORIGIN });
  assert.equal(pub.json.account.name, "Boba Fett");

  const empty = await w.artichoke({ path: "/v1/account/name", origin: SENTARO_ORIGIN, body: { ...creds(issued), name: "   " } });
  assert.equal(empty.status, 400);
  assert.equal(empty.json.error.code, "invalid_name");
  const tooLong = await w.artichoke({ path: "/v1/account/name", origin: SENTARO_ORIGIN, body: { ...creds(issued), name: "あ".repeat(81) } });
  assert.equal(tooLong.status, 400);
  assert.equal(tooLong.json.error.code, "invalid_name");
});

// ---------------------------------------------------------------------------
// 3. Password change
// ---------------------------------------------------------------------------

test("password change: verifies current password, rehashes in 0F8 format, re-encrypts legacy data, revokes all tokens and SSO", async () => {
  const d1 = await login("carol");
  const d2 = await login("carol");
  assert.notEqual(d1.issued.token_id, d2.issued.token_id);
  assert.ok(d1.cookie && d2.cookie);

  // Legacy 0F8 data written AFTER the logins so it is still present at password-change time.
  const o8 = await o8Login("carol");
  await o8PutLegacy(o8, { k1: "legacy-value-1", k2: "legacy-value-2" });
  const before = await w.sentaroDb.prepare("SELECT pw_hash1, pw_hash2, data, token FROM accounts WHERE id = ?").bind("carol").first();
  assert.ok(before.data.includes(SENTARO_ORIGIN));
  const oldCipher = JSON.parse(before.data).domains[SENTARO_ORIGIN];
  assert.ok(oldCipher && oldCipher.length > 10);

  const wrong = await w.artichoke({ path: "/v1/account/password", origin: SENTARO_ORIGIN, body: { ...creds(d1.issued), current_password: "wrong-password", new_password: "newpassword456" } });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.json.error.code, "invalid_current_password");
  const same = await w.artichoke({ path: "/v1/account/password", origin: SENTARO_ORIGIN, body: { ...creds(d1.issued), current_password: "password123", new_password: "password123" } });
  assert.equal(same.status, 400);
  assert.equal(same.json.error.code, "same_password");
  const short = await w.artichoke({ path: "/v1/account/password", origin: SENTARO_ORIGIN, body: { ...creds(d1.issued), current_password: "password123", new_password: "short" } });
  assert.equal(short.status, 400);
  assert.equal(short.json.error.code, "invalid_password");
  assert.equal((await w.artichokeDb.prepare("SELECT status FROM tokens WHERE token_id = ?").bind(d1.issued.token_id).first()).status, "active");

  const changed = await w.artichoke({
    path: "/v1/account/password", origin: SENTARO_ORIGIN,
    body: { ...creds(d1.issued), current_password: "password123", new_password: "newpassword456" },
  });
  assert.equal(changed.status, 200, changed.text);
  assert.equal(changed.json.password_changed, true);
  assert.ok(changed.json.tokens_revoked >= 2, JSON.stringify(changed.json));
  assert.ok(changed.json.sso_sessions_revoked >= 2, JSON.stringify(changed.json));
  assert.match(clearCookieFrom(changed), /^artichoke_sso=;.*Max-Age=0/);

  // Series side: hashes in the existing 0F8 format with new salts, sessions cleared, data re-encrypted.
  const after = await w.sentaroDb.prepare("SELECT pw_hash1, pw_hash2, data, token FROM accounts WHERE id = ?").bind("carol").first();
  assert.match(after.pw_hash1, /^v1\$pbkdf2-sha256\$12000\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$/);
  assert.match(after.pw_hash2, /^v1\$pbkdf2-sha256\$8000\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$/);
  assert.notEqual(after.pw_hash1, before.pw_hash1);
  assert.notEqual(after.pw_hash2, before.pw_hash2);
  assert.equal(after.token, "[]");
  const newCipher = JSON.parse(after.data).domains[SENTARO_ORIGIN];
  assert.ok(newCipher && newCipher !== oldCipher, "legacy domain payload must be re-encrypted with the new password key");
  assert.ok(!after.data.includes("legacy-value"));

  // Central + series rows: every token revoked, ciphertext erased, every SSO session revoked.
  const tokens = (await w.artichokeDb.prepare("SELECT token_id, status, token_ciphertext FROM tokens WHERE user_id = ?").bind("carol").all()).results;
  assert.ok(tokens.length >= 2);
  for (const t of tokens) {
    assert.equal(t.status, "revoked");
    assert.equal(t.token_ciphertext, null);
  }
  const sessions = (await w.artichokeDb.prepare("SELECT revoked_at FROM sso_sessions WHERE user_id = ?").bind("carol").all()).results;
  assert.ok(sessions.length >= 2);
  for (const s of sessions) assert.ok(s.revoked_at, "every SSO session must be revoked");
  const seriesTokens = (await w.sentaroDb.prepare("SELECT status FROM artichoke_tokens WHERE user_id = ?").bind("carol").all()).results;
  assert.ok(seriesTokens.length >= 2);
  for (const t of seriesTokens) assert.equal(t.status, "revoked");

  // Everything old is unusable; the old password is rejected and the new password works.
  const oldToken = await w.artichoke({ path: "/v1/account/info", origin: SENTARO_ORIGIN, body: creds(d1.issued) });
  assert.equal(oldToken.status, 401);
  assert.equal(oldToken.json.error.code, "token_revoked");
  const sso = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${d1.cookie}` } });
  assert.equal(sso.json.authenticated, false);
  const ssoIssue = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${d2.cookie}` }, body: {} });
  assert.equal(ssoIssue.status, 401);
  const oldLogin = await w.login("carol", "password123");
  assert.equal(oldLogin.status, 401);
  assert.equal(oldLogin.json.error.code, "invalid_credentials");
  const newLogin = await login("carol", "newpassword456");
  assert.equal(newLogin.issued.id, "carol");
  // The login's automatic 0F8 migration decrypts the legacy data with the NEW password-derived
  // key — proving the data was re-encrypted correctly at password-change time.
  assert.ok(newLogin.issued.migration, JSON.stringify(newLogin.issued));
  assert.equal(newLogin.issued.migration.status, "migrated");
  assert.equal(newLogin.issued.migration.domains_count, 1);
  assert.equal(newLogin.issued.migration.skipped, 0);
  assert.equal(newLogin.issued.migration.failed, 0);
  assert.equal((await w.sentaroDb.prepare("SELECT data FROM accounts WHERE id = ?").bind("carol").first()).data, JSON.stringify({ v: 2, domains: {} }));
  const stored = (await w.sentaroDb.prepare("SELECT path FROM artichoke_storage WHERE user_id = ?").bind("carol").all()).results;
  assert.ok(stored.some((r) => r.path === `domains/${SENTARO_ORIGIN}`));

  // Passwords are never written to dedup tables or stored rows.
  const sentaroDump = JSON.stringify(w.sentaroDb.dumpAll());
  const centralDump = JSON.stringify(w.artichokeDb.dumpAll());
  assert.ok(!sentaroDump.includes("newpassword456"));
  assert.ok(!centralDump.includes("newpassword456"));
});

// ---------------------------------------------------------------------------
// 4. Logout all devices
// ---------------------------------------------------------------------------

test("logout-all revokes every token of every series, 0F8 sessions and every SSO session/handoff code", async () => {
  const d1 = await login("dave");
  const d2 = await login("dave");
  const issued3 = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${d1.cookie}` }, body: {} });
  assert.equal(issued3.status, 200, issued3.text);
  const d3 = issued3.json;
  // A pending handoff code for one of the SSO sessions must be invalidated as well.
  const sessRows = (await w.artichokeDb.prepare("SELECT session_id FROM sso_sessions WHERE user_id = ?").bind("dave").all()).results;
  assert.equal(sessRows.length, 2);
  await w.artichokeDb.prepare("INSERT INTO sso_handoff_codes (code_hash, sso_session_id, target_origin, state, created_at, expires_at, used_at) VALUES (?,?,?,?,?,?,NULL)")
    .bind(await sha256Hex("handoff-code-for-dave"), sessRows[0].session_id, "https://artichoke-d-g.github.io", "st", w.clock.now, w.clock.now + 30000).run();
  // 0F8 sessions exist too.
  const o8 = await o8Login("dave");
  assert.ok((await w.sentaroDb.prepare("SELECT token FROM accounts WHERE id = ?").bind("dave").first()).token !== "[]");

  const res = await w.artichoke({ path: "/v1/account/logout-all", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${d1.cookie}` }, body: creds(d1.issued) });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.logged_out_all, true);
  assert.ok(res.json.tokens_revoked >= 3, JSON.stringify(res.json));
  assert.equal(res.json.sso_sessions_revoked, 2);
  const sentaroResult = res.json.series_results.find((r) => r.series_id === "sentaro");
  assert.ok(sentaroResult && sentaroResult.ok === true, JSON.stringify(res.json.series_results));
  assert.match(clearCookieFrom(res), /^artichoke_sso=;.*Max-Age=0/);

  const tokens = (await w.artichokeDb.prepare("SELECT token_id, status, token_ciphertext FROM tokens WHERE user_id = ?").bind("dave").all()).results;
  assert.equal(tokens.length, 3);
  for (const t of tokens) {
    assert.equal(t.status, "revoked");
    assert.equal(t.token_ciphertext, null);
  }
  const sessions = (await w.artichokeDb.prepare("SELECT revoked_at, revoked_reason FROM sso_sessions WHERE user_id = ?").bind("dave").all()).results;
  for (const s of sessions) {
    assert.ok(s.revoked_at);
    assert.equal(s.revoked_reason, "logout_all");
  }
  const codeRow = await w.artichokeDb.prepare("SELECT used_at FROM sso_handoff_codes WHERE code_hash = ?").bind(await sha256Hex("handoff-code-for-dave")).first();
  assert.ok(codeRow.used_at, "pending handoff codes must be invalidated");
  const seriesTokens = (await w.sentaroDb.prepare("SELECT status FROM artichoke_tokens WHERE user_id = ?").bind("dave").all()).results;
  for (const t of seriesTokens) assert.equal(t.status, "revoked");
  assert.equal((await w.sentaroDb.prepare("SELECT token FROM accounts WHERE id = ?").bind("dave").first()).token, "[]");

  // None of the three device credentials or the SSO cookie can log in anymore.
  for (const c of [d1.issued, d2.issued, d3]) {
    const check = await w.artichoke({ path: "/v1/account/info", origin: SENTARO_ORIGIN, body: creds(c) });
    assert.equal(check.status, 401);
    assert.equal(check.json.error.code, "token_revoked");
  }
  for (const cookie of [d1.cookie, d2.cookie]) {
    const ss = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${cookie}` } });
    assert.equal(ss.json.authenticated, false);
    const issue = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${cookie}` }, body: {} });
    assert.equal(issue.status, 401);
  }
  // The old 0F8 token/session no longer works either.
  const o8info = await w.sentaro({ method: "GET", path: "/v1/account/info", origin: SENTARO_ORIGIN, headers: { Authorization: `Bearer ${o8.token}`, "X-OF8-Signature": o8.signature } });
  assert.equal(o8info.status, 401);

  // Other accounts are untouched.
  const erin = await login("erin");
  const erinInfo = await w.artichoke({ path: "/v1/account/info", origin: SENTARO_ORIGIN, body: creds(erin.issued) });
  assert.equal(erinInfo.status, 200);
});

// ---------------------------------------------------------------------------
// 5. Account deletion
// ---------------------------------------------------------------------------

test("account deletion: requires the current password, then removes every series and central row", async () => {
  // Legacy 0F8 data → auto-migrated at login (creates artichoke_migrations + artichoke_storage).
  const o8f = await o8Login("frank");
  await o8PutLegacy(o8f, { note: "frank legacy" });
  const d1 = await login("frank");
  const d1b = await login("frank");
  assert.ok(d1.cookie && d1b.cookie);
  await putStorage(d1.issued, "notes/frank.txt", "frank note");
  // Another token issued through SSO, plus a pending handoff code for one of frank's sessions.
  const ssoIssued = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${d1.cookie}` }, body: {} });
  assert.equal(ssoIssued.status, 200, ssoIssued.text);
  const frankTokenIds = (await w.artichokeDb.prepare("SELECT token_id FROM tokens WHERE user_id = ?").bind("frank").all()).results.map((r) => r.token_id);
  const frankSessionIds = (await w.artichokeDb.prepare("SELECT session_id FROM sso_sessions WHERE user_id = ?").bind("frank").all()).results.map((r) => r.session_id);
  assert.ok(frankTokenIds.length >= 3 && frankSessionIds.length >= 2);
  await w.artichokeDb.prepare("INSERT INTO sso_handoff_codes (code_hash, sso_session_id, target_origin, state, created_at, expires_at, used_at) VALUES (?,?,?,?,?,?,NULL)")
    .bind(await sha256Hex("handoff-code-for-frank"), frankSessionIds[0], "https://artichoke-d-g.github.io", "st", w.clock.now, w.clock.now + 30000).run();
  // Extra central rows owned by this account: a passkey, a challenge and a dedup row.
  await w.artichokeDb.prepare("INSERT INTO passkeys (credential_id, user_id, series_id, public_key_cose, algorithm, sign_count, created_at) VALUES (?,?,?,?,?,?,?)")
    .bind("cred-frank", "frank", "sentaro", "cose", -7, 0, w.clock.now).run();
  await w.artichokeDb.prepare("INSERT INTO webauthn_challenges (challenge_id, challenge, kind, user_id, series_id, expires_at, used, created_at) VALUES (?,?,?,?,?,?,?,?)")
    .bind("chl-frank", "c", "register", "frank", "sentaro", w.clock.now + 100000, 0, w.clock.now).run();
  assert.ok((await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM request_dedup WHERE token_id IN (SELECT token_id FROM tokens WHERE user_id = ?)").bind("frank").first()).n >= 1, "the storage put created a dedup row");
  const beforeData = await w.sentaroDb.prepare("SELECT data FROM accounts WHERE id = ?").bind("frank").first();
  assert.ok(beforeData);

  const wrong = await w.artichoke({ path: "/v1/account/delete", origin: SENTARO_ORIGIN, body: { ...creds(d1.issued), password: "wrong-password" } });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.json.error.code, "invalid_current_password");
  assert.ok(await w.sentaroDb.prepare("SELECT id FROM accounts WHERE id = ?").bind("frank").first(), "account must remain after a wrong password");
  assert.equal((await w.artichokeDb.prepare("SELECT status FROM tokens WHERE token_id = ?").bind(d1.issued.token_id).first()).status, "active");

  const empty = await w.artichoke({ path: "/v1/account/delete", origin: SENTARO_ORIGIN, body: { ...creds(d1.issued) } });
  assert.equal(empty.status, 400);
  assert.equal(empty.json.error.code, "password_required");

  const del = await w.artichoke({ path: "/v1/account/delete", origin: SENTARO_ORIGIN, body: { ...creds(d1.issued), password: "password123" } });
  assert.equal(del.status, 200, del.text);
  assert.equal(del.json.deleted, true);
  assert.match(clearCookieFrom(del), /^artichoke_sso=;.*Max-Age=0/);

  // Series side: no rows for frank anywhere.
  for (const table of ["accounts", "artichoke_tokens", "artichoke_storage", "artichoke_migrations", "artichoke_request_dedup"]) {
    const col = table === "accounts" ? "id" : "user_id";
    const row = await w.sentaroDb.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE ${col} = ?`).bind("frank").first();
    assert.equal(row.n, 0, `sentaro.${table} must have no rows for the deleted account`);
  }
  // Central side: every table has zero rows tied to frank (audit rows included).
  const count = async (db, sql, ...params) => (await db.prepare(sql).bind(...params).first()).n;
  assert.equal(await count(w.artichokeDb, "SELECT COUNT(*) AS n FROM tokens WHERE user_id = ?", "frank"), 0);
  assert.equal(await count(w.artichokeDb, "SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", "frank"), 0);
  assert.equal(await count(w.artichokeDb, "SELECT COUNT(*) AS n FROM webauthn_challenges WHERE user_id = ?", "frank"), 0);
  assert.equal(await count(w.artichokeDb, "SELECT COUNT(*) AS n FROM sso_sessions WHERE user_id = ?", "frank"), 0);
  assert.equal(await count(w.artichokeDb, "SELECT COUNT(*) AS n FROM audit_log WHERE user_id = ?", "frank"), 0);
  // Rows linked by frank's token / session ids are gone as well (no dangling references).
  const lit = (arr) => arr.map((v) => `'${String(v).replace(/'/g, "''")}'`).join(",");
  const tLit = lit(frankTokenIds);
  const sLit = lit(frankSessionIds);
  assert.equal(await count(w.artichokeDb, `SELECT COUNT(*) AS n FROM request_dedup WHERE token_id IN (${tLit})`), 0);
  assert.equal(await count(w.artichokeDb, `SELECT COUNT(*) AS n FROM series_sync_log WHERE token_id IN (${tLit})`), 0);
  assert.equal(await count(w.artichokeDb, `SELECT COUNT(*) AS n FROM sso_issued_tokens WHERE token_id IN (${tLit}) OR session_id IN (${sLit})`), 0);
  assert.equal(await count(w.artichokeDb, `SELECT COUNT(*) AS n FROM sso_handoff_codes WHERE sso_session_id IN (${sLit})`), 0);
  assert.equal(await count(w.artichokeDb, `SELECT COUNT(*) AS n FROM token_retries WHERE old_token_id IN (${tLit}) OR issued_token_id IN (${tLit})`), 0);
  // The deletion is audited without keeping the account id on any row.
  assert.ok(await count(w.artichokeDb, "SELECT COUNT(*) AS n FROM audit_log WHERE event = 'account.deleted' AND user_id IS NULL") >= 1);

  // Login is impossible afterwards; the old device token is unknown; SSO is dead.
  const relogin = await w.login("frank", "password123");
  assert.equal(relogin.status, 401);
  assert.equal(relogin.json.error.code, "invalid_credentials");
  const oldInfo = await w.artichoke({ path: "/v1/account/info", origin: SENTARO_ORIGIN, body: creds(d1.issued) });
  assert.equal(oldInfo.status, 401);
  const ss = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${d1.cookie}` } });
  assert.equal(ss.json.authenticated, false);

  // Other accounts still work.
  const erin = await login("erin");
  assert.equal((await w.artichoke({ path: "/v1/account/info", origin: SENTARO_ORIGIN, body: creds(erin.issued) })).status, 200);
});

// ---------------------------------------------------------------------------
// 6. SDK methods
// ---------------------------------------------------------------------------

test("SDK: getAccountInfo, updateDisplayName, changePassword, logoutAllDevices, deleteAccount", async () => {
  const client = makeClient();
  await client.login({ id: "grace", mode: "password", password: "password123" });
  assert.equal(client.isLoggedIn(), true);

  const info = await client.getAccountInfo();
  assert.equal(info.account.name, "grace");
  assert.equal(info.usage.limitChars, 200_000);
  assert.equal(info.usage.limits.maxDataChars, 200_000);

  const renamed = await client.updateDisplayName("Grace Hopper");
  assert.equal(renamed.account.name, "Grace Hopper");
  assert.equal((await client.getAccountInfo()).account.name, "Grace Hopper");

  // Wrong current password keeps the device session intact.
  await assert.rejects(
    () => client.changePassword("not-the-password", "newpassword456"),
    (err) => err instanceof ArtichokeError && err.code === "invalid_current_password",
  );
  assert.equal(client.isLoggedIn(), true);

  const changed = await client.changePassword("password123", "newpassword456");
  assert.equal(changed.password_changed, true);
  assert.equal(client.isLoggedIn(), false, "changePassword ends the device session");
  assert.equal(client.isLoggedOutSuppressed(), true);
  assert.equal((await w.login("grace", "password123")).status, 401);

  await client.login({ id: "grace", mode: "password", password: "newpassword456" });
  assert.equal(client.isLoggedIn(), true);
  const beforeLogoutAll = client.loadCredentials();
  const all = await client.logoutAllDevices();
  assert.equal(all.logged_out_all, true);
  assert.equal(client.isLoggedIn(), false);
  const oldAfterAll = await w.artichoke({ path: "/v1/account/info", origin: SENTARO_ORIGIN, body: { id: "grace", token_id: beforeLogoutAll.token_id, decrypt_key: beforeLogoutAll.decrypt_key } });
  assert.equal(oldAfterAll.status, 401);
  assert.equal(oldAfterAll.json.error.code, "token_revoked");

  await client.login({ id: "grace", mode: "password", password: "newpassword456" });
  const deleted = await client.deleteAccount("newpassword456");
  assert.equal(deleted.deleted, true);
  assert.equal(client.isLoggedIn(), false);
  assert.equal((await w.login("grace", "newpassword456")).status, 401);
});

// ---------------------------------------------------------------------------
// 7. Frontend markup / wiring (static checks)
// ---------------------------------------------------------------------------

test("UI: profile, password, logout-all, delete and Sentaro usage card are wired in main.ui / logic.wren / host.js / page.css", async () => {
  const ui = await readFile(resolve(ROOT, "app/main.ui"), "utf8");
  const wren = await readFile(resolve(ROOT, "app/logic.wren"), "utf8");
  const host = await readFile(resolve(ROOT, "host.js"), "utf8");
  const css = await readFile(resolve(ROOT, "page.css"), "utf8");
  const sdk = await readFile(resolve(ROOT, "artichoke-sdk/artichoke-client.js"), "utf8");

  // Home: display name card.
  assert.match(ui, /<card id="profileCard"/);
  assert.match(ui, /<text id="profileName" bind="profileName"/);
  assert.match(ui, /<input id="displayNameInput" bind="displayNameInput"/);
  assert.match(ui, /<button id="displayNameSave"[^>]*on-click="saveDisplayName"/);
  assert.match(ui, /<text id="profileStatus" bind="profileStatus"/);

  // Security: password change card with three inputs.
  assert.match(ui, /<card id="passwordCard"/);
  assert.match(ui, /<input id="currentPassword" bind="currentPassword"/);
  assert.match(ui, /<input id="newPassword" bind="newPassword"/);
  assert.match(ui, /<input id="confirmPassword" bind="confirmPassword"/);
  assert.match(ui, /<button id="changePasswordBtn"[^>]*on-click="changePassword"/);
  assert.match(ui, /<text id="passwordStatus" bind="passwordStatus"/);

  // Security: logout-all with confirmation step.
  assert.match(ui, /<card id="logoutAllCard"/);
  assert.match(ui, /<button id="logoutAllBtn"[^>]*on-click="askLogoutAll"/);
  assert.match(ui, /<column id="logoutAllConfirm"/);
  assert.match(ui, /<button id="logoutAllConfirmBtn"[^>]*on-click="confirmLogoutAll"/);
  assert.match(ui, /<button id="logoutAllCancel"[^>]*on-click="cancelLogoutAll"/);

  // Security: delete account with current password + confirmation step.
  assert.match(ui, /<card id="deleteCard"/);
  assert.match(ui, /<input id="deletePassword" bind="deletePassword"/);
  assert.match(ui, /<button id="deleteAccountBtn"[^>]*on-click="askDeleteAccount"/);
  assert.match(ui, /<column id="deleteConfirm"/);
  assert.match(ui, /<button id="deleteConfirmBtn"[^>]*on-click="confirmDeleteAccount"/);
  assert.match(ui, /<button id="deleteCancel"[^>]*on-click="cancelDeleteAccount"/);

  // Data & privacy: series-aware storage usage card (Sentaro: 200,000-char cap + progress bar;
  // SK: no total cap, 1 item <= 100,000 chars -> progress bar hidden by logic.wren).
  assert.match(ui, /<card id="usageCard"/);
  assert.match(ui, /<text id="usageCardTitle" size="18">保存容量<\/text>/);
  assert.ok(!ui.includes("Sentaro の保存容量"), "usage card title must be series-neutral");
  assert.match(ui, /<progress id="usageProgress" variant="linear" max="1" value="0" bind="usageValue"\/>/);
  assert.ok(!/<progress id="usageProgress"[^>]*max="200000"/.test(ui), "progress max must not be fixed to Sentaro's 200000");
  assert.match(ui, /<text id="usageSummary" bind="usageSummary"/);
  assert.match(ui, /<text id="usageLimitsNote"[^>]*>保存の上限は系列ごとに異なります。Sentaro: 200,000 文字 \/ SK: 合計上限なし（1項目 100,000 文字まで）/);
  // Policy links: Sentaro (existing) + SK; the typo "系列のの" is fixed; Artichoke follows each series' terms.
  assert.match(ui, /<button id="policyBtn"[^>]*on-click="openPolicies"/);
  assert.match(ui, /<button id="policySkBtn"[^>]*on-click="openPoliciesSk"/);
  assert.ok(!ui.includes("系列のの"), "policy text typo must be fixed");
  assert.match(ui, /Artichoke 名義の規約ページは準備中です/);
  // Gate: both policy links are reachable before login too.
  assert.match(ui, /<button id="gatePolicySentaro"[^>]*on-click="openPolicies"/);
  assert.match(ui, /<button id="gatePolicySk"[^>]*on-click="openPoliciesSk"/);
  // The developer entry and 0F8 migration guidance stay in place.
  assert.match(ui, /<button id="openDeveloper"[^>]*transition="fullscreen"/);
  assert.match(ui, /<card id="migrateCard"/);

  // Wren logic.
  for (const fn of ["loadAccountInfo", "saveDisplayName", "changePassword", "askLogoutAll", "cancelLogoutAll", "confirmLogoutAll", "askDeleteAccount", "cancelDeleteAccount", "confirmDeleteAccount"]) {
    assert.match(wren, new RegExp(`\\b${fn}\\(`), `logic.wren must define ${fn}`);
  }
  assert.match(wren, /bridgeCall\("accountinfo"/);
  assert.match(wren, /bridgeCall\("chgname"/);
  assert.match(wren, /bridgeCall\("changepw"/);
  assert.match(wren, /bridgeCall\("logoutall"/);
  assert.match(wren, /bridgeCall\("deleteacct"/);
  assert.match(wren, /UI\.set\("usageValue", n\)/);
  assert.match(wren, /DOM\.setAttr\("usageProgress", "max", mx\)/);
  assert.match(wren, /UI\.hide\("usageProgress"\)/);
  assert.match(wren, /openPoliciesSk\(\)/);
  assert.match(wren, /Location\.open\("https:\/\/sk-hub\.jp\/policies\/", true\)/);
  assert.match(wren, /UI\.hide\("logoutAllConfirm"\)/);
  assert.match(wren, /UI\.hide\("deleteConfirm"\)/);
  assert.match(wren, /UI\.set\("profileName", m\["name"\]\)/);

  // Host bridge + password masking (type=password).
  assert.match(host, /if \(op === "accountinfo"\) return await opAccountInfo\(\)/);
  assert.match(host, /if \(op === "chgname"\) return await opChangeDisplayName\(\)/);
  assert.match(host, /if \(op === "changepw"\) return await opChangePassword\(\)/);
  assert.match(host, /if \(op === "logoutall"\) return await opLogoutAll\(\)/);
  assert.match(host, /if \(op === "deleteacct"\) return await opDeleteAccount\(\)/);
  assert.match(host, /el\.type = "password"/);
  for (const id of ["currentPassword", "newPassword", "confirmPassword", "deletePassword"]) {
    assert.match(host, new RegExp(`${id}: "`), `host must mask ${id}`);
  }
  assert.match(host, /client\.getAccountInfo\(\)/);
  assert.match(host, /client\.updateDisplayName\(/);
  assert.match(host, /client\.changePassword\(/);
  assert.match(host, /client\.logoutAllDevices\(/);
  assert.match(host, /client\.deleteAccount\(/);
  assert.match(host, /使用量 \$\{formatNumber\(usedChars\)\} 文字 \/ 上限/);
  assert.match(host, /上限なし（1項目 \$\{formatNumber\(perItemChars\)\} 文字まで）/);
  assert.match(host, /https:\/\/sk-hub\.jp\/policies\//);
  assert.match(host, /function ensureFooterPolicyLinks\(footer\)/);

  // SDK methods.
  for (const method of ["getAccountInfo", "updateDisplayName", "changePassword", "logoutAllDevices", "deleteAccount"]) {
    assert.match(sdk, new RegExp(`async ${method}\\(`), `SDK must define ${method}`);
  }
  assert.match(sdk, /"\/v1\/account\/info"/);
  assert.match(sdk, /"\/v1\/account\/name"/);
  assert.match(sdk, /"\/v1\/account\/password"/);
  assert.match(sdk, /"\/v1\/account\/logout-all"/);
  assert.match(sdk, /"\/v1\/account\/delete"/);

  // CSS: danger confirmation is visually distinct, usage summary readable.
  assert.match(css, /\[data-mb-id="deleteConfirmBtn"\][^}]*background:\s*#C5221F/);
  assert.match(css, /\[data-mb-id="usageSummary"\]/);
});
