import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { setupWorld, ALLOWED_ORIGINS, ADMIN_KEY, SENTARO_ORIGIN } from "./helpers/harness.mjs";
import { SoftwareAuthenticator } from "./helpers/authenticator.mjs";
import { sha256Hex, aesGcmDecryptB64, base64UrlToBytes } from "../artichoke-worker/src/util.js";

let w;
const BASE_TIME = Date.UTC(2026, 11, 20, 0, 0, 0);

before(async () => {
  w = await setupWorld();
  await w.bootstrap();
});
after(async () => { await w.stop(); });
beforeEach(() => {
  w.setNow(BASE_TIME);
  w.seriesB.state.failing = false; w.seriesB.state.delayMs = 0; w.seriesB.state.attempts = 0;
  w.seriesC.state.failing = false; w.seriesC.state.delayMs = 0; w.seriesC.state.attempts = 0;
  w.seriesB.calls.length = 0; w.seriesC.calls.length = 0;
  w.sentaroObs.verifyPayloads.length = 0; w.sentaroObs.verifyTokenStates.length = 0;
});

test("health endpoints and backward-compatible existing 0F8 worker", async () => {
  const h = await w.artichoke({ method: "GET", path: "/health" });
  assert.equal(h.status, 200);
  assert.equal(h.json.ok, true);
  assert.equal(h.json.bindings.db, true);

  const sh = await w.sentaro({ method: "GET", path: "/health" });
  assert.equal(sh.status, 200);
  assert.equal(sh.json.ok, true);
  assert.equal(sh.json.service, "sentaro-0f8-accounts");

  const eh = await w.sentaro({ method: "GET", path: "/v1/artichoke/health" });
  assert.equal(eh.status, 200);
  assert.equal(eh.json.secretsConfigured.storageMasterKey, true);

  // Existing 0F8 login still works exactly as before (backward compatibility).
  const oldLogin = await w.sentaro({ path: "/v1/auth/login", body: { id: "alice", password: "password123" }, origin: SENTARO_ORIGIN });
  assert.equal(oldLogin.status, 200);
  assert.equal(oldLogin.json.ok, true);
  assert.equal(typeof oldLogin.json.token, "string");
  assert.equal(typeof oldLogin.json.dataAccessKey, "string");
  // Existing accounts table still holds the original untouched rows / columns.
  const acc = await w.sentaroDb.prepare("SELECT id, pw_hash1, pw_hash2, data FROM accounts WHERE id = ?").bind("alice").first();
  assert.equal(acc.id, "alice");
  assert.match(acc.pw_hash1, /^v1\$pbkdf2-sha256\$/);
  assert.equal(acc.data, JSON.stringify({ v: 2, domains: {} }));
  const tables = (await w.sentaroDb.prepare("SELECT name FROM sqlite_master WHERE type='table'").all()).results.map((r) => r.name);
  for (const t of ["accounts", "login_rate_limit", "artichoke_tokens", "artichoke_request_dedup", "artichoke_storage", "artichoke_migrations"]) {
    assert.ok(tables.includes(t), `table ${t} should exist`);
  }
});

test("login 6 steps: pending until series verify, waits for all other series, AES-256-GCM token, key never stored", async () => {
  w.seriesB.state.delayMs = 150; // delay in step 4 notification
  w.seriesB.state.notifiedAt = 0;
  const startedReal = w.realDateNow();
  const res = await w.login("alice");
  const finishedReal = w.realDateNow();
  const elapsed = finishedReal - startedReal;

  assert.equal(res.status, 200, res.text);
  const b = res.json;
  assert.equal(b.ok, true);
  assert.equal(typeof b.token_id, "string");
  assert.match(b.decrypt_key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(b.expires_at - b.issued_at, 72 * 60 * 60 * 1000, "token lifetime max 3 days");
  assert.equal(b.renew_after - b.issued_at, 24 * 60 * 60 * 1000, "renewal every 24h");
  assert.equal(b.degraded, false);
  assert.equal(b.sync.status, "full");
  assert.deepEqual(b.sync.failed_series, []);
  assert.equal(b.login_mode, "password");
  assert.equal(b.token, undefined, "raw token must not be returned to client");
  assert.equal(b.sync.results.length, 2, "other series notified: series-b, series-c");

  // Client got the answer only after the slow other-series notification finished.
  assert.ok(w.seriesB.state.notifiedAt > 0, "series-b was notified");
  assert.ok(elapsed >= 130, `login must wait for other-series notification (elapsed=${elapsed}ms)`);
  assert.ok(w.seriesB.state.notifiedAt <= finishedReal);

  // Step 2/3: token was pending (no ciphertext) while the owning series verified the login info.
  assert.deepEqual(w.sentaroObs.verifyTokenStates.at(-1), { status: "pending", ciphertext: null });
  assert.equal(w.sentaroObs.verifyPayloads.at(-1).password, "password123");
  assert.equal(w.sentaroObs.verifyPayloads.at(-1).token_hash.length, 64);

  // Step 6: DB holds encrypted token, hash, token_id, expiry, status — never the decrypt key nor raw token.
  const row = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(b.token_id).first();
  assert.equal(row.status, "active");
  assert.equal(row.sync_status, "full");
  assert.equal(row.expires_at - row.issued_at, 72 * 60 * 60 * 1000);
  assert.match(row.token_hash, /^[0-9a-f]{64}$/);
  assert.ok(row.token_ciphertext && row.token_ciphertext.length > 20);
  assert.equal(row.key_check, await sha256Hex("artichoke-key-check\0" + b.decrypt_key));
  assert.notEqual(row.key_check, b.decrypt_key);
  const rawToken = await aesGcmDecryptB64(base64UrlToBytes(b.decrypt_key), row.token_ciphertext, `artichoke-token\0${b.token_id}`);
  assert.equal(await sha256Hex(rawToken), row.token_hash);
  const dumpText = JSON.stringify(w.artichokeDb.dumpAll());
  assert.ok(!dumpText.includes(b.decrypt_key), "decrypt key must not exist anywhere in server DB");
  assert.ok(!dumpText.includes(rawToken), "raw token must not exist anywhere in server DB");

  // Step 4: other series stored the same token hash; owning series stored the hash via verify.
  const bHashCalls = w.seriesB.calls.filter((c) => c.path === "/v1/artichoke/store-token-hash");
  const cHashCalls = w.seriesC.calls.filter((c) => c.path === "/v1/artichoke/store-token-hash");
  assert.equal(bHashCalls.at(-1).body.token_hash, row.token_hash);
  assert.equal(cHashCalls.at(-1).body.token_hash, row.token_hash);
  assert.ok(bHashCalls.at(-1).sigValid && cHashCalls.at(-1).sigValid, "series calls must be HMAC signed");
  const own = await w.sentaroDb.prepare("SELECT * FROM artichoke_tokens WHERE token_id = ?").bind(b.token_id).first();
  assert.equal(own.status, "active");
  assert.equal(own.token_hash, row.token_hash);
});

test("login failure: wrong password is rejected, token marked rejected, other series not notified", async () => {
  const before = w.seriesB.calls.filter((c) => c.path === "/v1/artichoke/store-token-hash").length;
  const res = await w.login("alice", "wrong-password-x");
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, "invalid_credentials");
  const rejected = (await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens WHERE user_id = ? AND status = 'rejected'").bind("alice").first()).n;
  assert.ok(rejected >= 1);
  const after = w.seriesB.calls.filter((c) => c.path === "/v1/artichoke/store-token-hash").length;
  assert.equal(after, before, "no other-series notification on failed login");
  const own = await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM artichoke_tokens WHERE user_id = ? AND status = 'pending'").bind("alice").first();
  assert.equal(own.n, 0, "pending token removed when verification fails");
});

test("login modes: passkey registration/authentication and legacy 'both' (backend compatibility)", async () => {
  // Enroll passkey for alice using her active password-login credentials.
  const creds = (await w.login("alice")).json;
  const optRes = await w.artichoke({ path: "/v1/passkeys/register/options", body: { id: "alice", token_id: creds.token_id, decrypt_key: creds.decrypt_key } });
  assert.equal(optRes.status, 200, optRes.text);
  const authenticator = new SoftwareAuthenticator({ rpId: "artichoke-d-g.github.io", origin: "https://artichoke-d-g.github.io" });
  const credential = await authenticator.makeCredential({ challenge: optRes.json.options.challenge });
  const regRes = await w.artichoke({
    path: "/v1/passkeys/register",
    body: { id: "alice", token_id: creds.token_id, decrypt_key: creds.decrypt_key, challenge_id: optRes.json.challenge_id, credential, label: "test key" },
  });
  assert.equal(regRes.status, 201, regRes.text);
  assert.equal(regRes.json.algorithm, -7);

  // Mode 2: passkey only.
  const authOpt = await w.artichoke({ path: "/v1/auth/passkey/options", body: { series_id: "sentaro", id: "alice" } });
  assert.equal(authOpt.status, 200, authOpt.text);
  assert.ok(authOpt.json.options.allowCredentials.length >= 1);
  const assertion = await authenticator.makeAssertion({ challenge: authOpt.json.options.challenge, challenge_id: authOpt.json.challenge_id });
  const pkLogin = await w.artichoke({ path: "/v1/auth/login", body: { series_id: "sentaro", id: "alice", mode: "passkey", passkey: assertion } });
  assert.equal(pkLogin.status, 200, pkLogin.text);
  assert.equal(pkLogin.json.login_mode, "passkey");
  const verifyPayload = w.sentaroObs.verifyPayloads.at(-1);
  assert.equal(verifyPayload.mode, "passkey");
  assert.equal(verifyPayload.password, undefined, "passkey login must not send password to series");
  assert.deepEqual(verifyPayload.passkey, { credential_id: assertion.credentialId, verified: true });

  // Replay of the same assertion (used challenge) must fail.
  const replay = await w.artichoke({ path: "/v1/auth/login", body: { series_id: "sentaro", id: "alice", mode: "passkey", passkey: assertion } });
  assert.equal(replay.status, 400);
  assert.equal(replay.json.error.code, "challenge_invalid");

  // Mode 3: both (password + passkey) — a fresh assertion is required.
  const opt2 = await w.artichoke({ path: "/v1/auth/passkey/options", body: { series_id: "sentaro", id: "alice" } });
  const assertion2 = await authenticator.makeAssertion({ challenge: opt2.json.options.challenge, challenge_id: opt2.json.challenge_id });
  const both = await w.artichoke({ path: "/v1/auth/login", body: { series_id: "sentaro", id: "alice", mode: "both", password: "password123", passkey: assertion2 } });
  assert.equal(both.status, 200, both.text);
  assert.equal(both.json.login_mode, "both");

  // both with wrong password → rejected even though passkey is valid.
  const opt3 = await w.artichoke({ path: "/v1/auth/passkey/options", body: { series_id: "sentaro", id: "alice" } });
  const assertion3 = await authenticator.makeAssertion({ challenge: opt3.json.options.challenge, challenge_id: opt3.json.challenge_id });
  const bothBad = await w.artichoke({ path: "/v1/auth/login", body: { series_id: "sentaro", id: "alice", mode: "both", password: "wrong-password", passkey: assertion3 } });
  assert.equal(bothBad.status, 401);

  // both with corrupted passkey signature → rejected before contacting series.
  const opt4 = await w.artichoke({ path: "/v1/auth/passkey/options", body: { series_id: "sentaro", id: "alice" } });
  const assertion4 = await authenticator.makeAssertion({ challenge: opt4.json.options.challenge, challenge_id: opt4.json.challenge_id, corruptSignature: true });
  const bothBadSig = await w.artichoke({ path: "/v1/auth/login", body: { series_id: "sentaro", id: "alice", mode: "both", password: "password123", passkey: assertion4 } });
  assert.equal(bothBadSig.status, 401);
  assert.equal(bothBadSig.json.error.code, "passkey_signature_invalid");
});

test("data access 4 steps + request_id dedup + new storage (plaintext path, encrypted value)", async () => {
  const creds = (await w.login("alice")).json;
  const putReqId = "req-put-0001";
  const put = await w.artichoke({
    path: "/v1/data",
    body: {
      id: "alice", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: putReqId,
      request: { method: "PUT", path: "/v1/storage/put", body: { path: "notes/dir/file1.txt", value: "secret-value-123" } },
    },
  });
  assert.equal(put.status, 200, put.text);
  assert.equal(put.json.ok, true);
  assert.equal(put.json.series_id, "sentaro");
  assert.equal(put.json.response.status, 200);
  assert.equal(put.json.response.data.ok, true);
  assert.equal(put.json.response.data.stored, true);

  // DB: path plaintext, value ciphertext only.
  const row = await w.sentaroDb.prepare("SELECT * FROM artichoke_storage WHERE user_id = ? AND path = ?").bind("alice", "notes/dir/file1.txt").first();
  assert.equal(row.path, "notes/dir/file1.txt");
  assert.ok(row.value_ciphertext.startsWith("v1."));
  assert.ok(!row.value_ciphertext.includes("secret-value-123"));
  assert.ok(!JSON.stringify(row).includes("secret-value-123"));

  const get = await w.artichoke({
    path: "/v1/data",
    body: { id: "alice", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: "req-get-0001", request: { method: "GET", path: "/v1/storage/get", query: { path: "notes/dir/file1.txt" } } },
  });
  assert.equal(get.status, 200);
  assert.equal(get.json.response.data.value, "secret-value-123");

  // Dedup at Artichoke: resending the same request_id does not call the series again, and the
  // stored dedup row keeps only a minimal summary — never the response body or decrypted data.
  const dataCallsBefore = w.sentaroCalls("/v1/artichoke/data");
  const putAgain = await w.artichoke({
    path: "/v1/data",
    body: {
      id: "alice", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: putReqId,
      request: { method: "PUT", path: "/v1/storage/put", body: { path: "notes/dir/file1.txt", value: "secret-value-123" } },
    },
  });
  assert.equal(putAgain.status, 200);
  assert.equal(putAgain.headers.get("x-artichoke-replayed"), "1");
  assert.equal(putAgain.json.ok, true);
  assert.equal(putAgain.json.dedup, true);
  assert.equal(putAgain.json.replayed, true);
  assert.equal(putAgain.json.status, 200);
  assert.equal(putAgain.json.request_id, putReqId);
  assert.equal(putAgain.json.response, undefined, "replay carries no response body or decrypted data");
  assert.ok(!putAgain.text.includes("secret-value-123"));
  assert.equal(w.sentaroCalls("/v1/artichoke/data"), dataCallsBefore, "duplicate request_id must not reach the series again");
  const dedupRow = await w.artichokeDb.prepare("SELECT * FROM request_dedup WHERE token_id = ? AND request_id = ?").bind(creds.token_id, putReqId).first();
  assert.ok(dedupRow);
  assert.deepEqual(JSON.parse(dedupRow.result_json), { dedup: true, status: 200, ok: true });
  assert.ok(dedupRow.result_json.length < 120, "dedup row is only a short summary");
  assert.ok(!JSON.stringify(dedupRow).includes("secret-value-123"));
  const seriesDedupRow = await w.sentaroDb.prepare("SELECT * FROM artichoke_request_dedup WHERE request_id = ?").bind(putReqId).first();
  assert.equal(seriesDedupRow.status, "done");
  assert.equal(seriesDedupRow.response_status, 200);
  assert.deepEqual(JSON.parse(seriesDedupRow.response_json), { dedup: true, status: 200, ok: true });
  assert.ok(!JSON.stringify(seriesDedupRow).includes("secret-value-123"));
  assert.ok(!JSON.stringify((await w.artichokeDb.prepare("SELECT * FROM request_dedup").all()).results).includes("secret-value-123"));
  assert.ok(!JSON.stringify((await w.sentaroDb.prepare("SELECT * FROM artichoke_request_dedup").all()).results).includes("secret-value-123"));

  // List works and shows only metadata.
  const list = await w.artichoke({
    path: "/v1/data",
    body: { id: "alice", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: "req-list-0001", request: { method: "GET", path: "/v1/storage/list", body: { prefix: "notes/" } } },
  });
  assert.equal(list.json.response.data.items.length, 1);
  assert.equal(list.json.response.data.items[0].path, "notes/dir/file1.txt");

  // Wrong decrypt key rejected.
  const wrongKey = await w.artichoke({
    path: "/v1/data",
    body: { id: "alice", token_id: creds.token_id, decrypt_key: "A".repeat(43), request_id: "req-badkey-0001", request: { method: "GET", path: "/v1/storage/get", body: { path: "notes/dir/file1.txt" } } },
  });
  assert.equal(wrongKey.status, 401);
  assert.equal(wrongKey.json.error.code, "invalid_decrypt_key");

  // Unknown data path is surfaced as a series-level 404 envelope.
  const unknown = await w.artichoke({
    path: "/v1/data",
    body: { id: "alice", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: "req-unknown-0001", request: { method: "GET", path: "/v1/nope" } },
  });
  assert.equal(unknown.status, 200);
  assert.equal(unknown.json.response.status, 404);
  assert.equal(unknown.json.response.data.ok, false);

  // Dedup rows older than the 24h TTL are swept automatically on the next data request.
  w.advance(24 * 60 * 60 * 1000 + 1);
  const afterSweep = await w.artichoke({
    path: "/v1/data",
    body: { id: "alice", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: "req-sweep-0001", request: { method: "GET", path: "/v1/storage/list" } },
  });
  assert.equal(afterSweep.status, 200, afterSweep.text);
  const staleRow = await w.artichokeDb.prepare("SELECT * FROM request_dedup WHERE token_id = ? AND request_id = ?").bind(creds.token_id, putReqId).first();
  assert.equal(staleRow, null, "expired dedup row is swept automatically");
  const freshRow = await w.artichokeDb.prepare("SELECT * FROM request_dedup WHERE token_id = ? AND request_id = ?").bind(creds.token_id, "req-sweep-0001").first();
  assert.ok(freshRow);
});

test("logout steps 0-4, repeated logout, expired-token client-only completion, wrong key", async () => {
  const creds = (await w.login("bob")).json;
  const revokeBeforeB = w.seriesB.state.revokeCalls;
  const out = await w.artichoke({ path: "/v1/auth/logout", body: { id: "bob", token_id: creds.token_id, decrypt_key: creds.decrypt_key } });
  assert.equal(out.status, 200, out.text);
  assert.equal(out.json.logged_out, true);
  assert.equal(out.json.already_invalid, false);
  assert.equal(out.json.all_series_revoked, true);
  assert.equal(w.seriesB.state.revokeCalls, revokeBeforeB + 1);
  const row = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(creds.token_id).first();
  assert.equal(row.status, "revoked");
  assert.equal(row.revoke_reason, "logout");
  assert.equal(row.token_ciphertext, null);

  const afterLogout = await w.artichoke({
    path: "/v1/data",
    body: { id: "bob", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: "req-afterlogout-1", request: { method: "GET", path: "/v1/storage/list" } },
  });
  assert.equal(afterLogout.status, 401);
  assert.equal(afterLogout.json.error.code, "token_revoked");

  const again = await w.artichoke({ path: "/v1/auth/logout", body: { id: "bob", token_id: creds.token_id, decrypt_key: creds.decrypt_key } });
  assert.equal(again.status, 200);
  assert.equal(again.json.already_invalid, true);
  assert.equal(again.json.client_only, true);

  // Expired token: server already invalid → client-only completion (no series revoke call).
  const creds2 = (await w.login("bob")).json;
  w.advance(72 * 60 * 60 * 1000 + 1000);
  const revokeBefore2 = w.seriesB.state.revokeCalls;
  const expiredLogout = await w.artichoke({ path: "/v1/auth/logout", body: { id: "bob", token_id: creds2.token_id, decrypt_key: creds2.decrypt_key } });
  assert.equal(expiredLogout.status, 200);
  assert.equal(expiredLogout.json.already_invalid, true);
  assert.equal(expiredLogout.json.client_only, true);
  assert.equal(w.seriesB.state.revokeCalls, revokeBefore2);

  // Wrong decrypt key: refused, token remains active.
  w.setNow(BASE_TIME);
  const creds3 = (await w.login("bob")).json;
  const bad = await w.artichoke({ path: "/v1/auth/logout", body: { id: "bob", token_id: creds3.token_id, decrypt_key: "B".repeat(43) } });
  assert.equal(bad.status, 401);
  assert.equal(bad.json.error.code, "invalid_decrypt_key");
  const still = await w.artichokeDb.prepare("SELECT status FROM tokens WHERE token_id = ?").bind(creds3.token_id).first();
  assert.equal(still.status, "active");
});

test("logout UI page, CSP, origin allowlist and CORS headers", async () => {
  const html = await w.artichoke({ method: "GET", path: "/logout.html" });
  assert.equal(html.status, 200);
  const csp = html.headers.get("content-security-policy");
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /frame-ancestors 'self' https:\/\/artichoke-d-g\.github\.io/);
  assert.match(html.text, /\/logout\.js/);
  const js = await w.artichoke({ method: "GET", path: "/logout.js" });
  assert.equal(js.status, 200);
  assert.match(js.text, /postMessage/);
  assert.match(js.text, /artichoke-logout-confirmed/);

  const blocked = await w.artichoke({ path: "/v1/auth/login", body: {}, origin: "https://evil.example" });
  assert.equal(blocked.status, 403);
  assert.equal(blocked.json.error.code, "origin_not_allowed");

  const allowed = await w.artichoke({ path: "/v1/auth/login", body: {}, origin: "https://artichoke-d-g.github.io" });
  assert.equal(allowed.headers.get("access-control-allow-origin"), "https://artichoke-d-g.github.io");

  // The Worker's own origin (where /login is hosted) is accepted for its same-origin API calls:
  // browsers send Origin: <worker origin> on the login screen's POSTs to /v1/auth/login.
  const selfOrigin = await w.artichoke({ path: "/v1/auth/login", body: {}, origin: "https://artichoke.example" });
  assert.notEqual(selfOrigin.json?.error?.code, "origin_not_allowed", "same-origin request from /login must not be rejected");
  assert.equal(selfOrigin.status, 400);
  assert.equal(selfOrigin.json.error.code, "invalid_id", "no series_id is required any more (auto-detected); the empty body fails on the missing ID");
  const selfPasskeyOpts = await w.artichoke({ path: "/v1/auth/passkey/options", body: {}, origin: "https://artichoke.example" });
  assert.notEqual(selfPasskeyOpts.json?.error?.code, "origin_not_allowed");
  assert.equal(selfPasskeyOpts.json.error.code, "invalid_id");
  // A production-shaped host: same origin passes, a different host is still rejected.
  const prodBase = "https://artichoke-account.artichoke-dg.workers.dev";
  const prodSelf = await w.artichoke({ path: "/v1/auth/login", body: {}, origin: prodBase, base: prodBase });
  assert.equal(prodSelf.status, 400);
  assert.equal(prodSelf.json.error.code, "invalid_id");
  const prodOther = await w.artichoke({ path: "/v1/auth/login", body: {}, origin: "https://artichoke.example", base: prodBase });
  assert.equal(prodOther.status, 403);
  assert.equal(prodOther.json.error.code, "origin_not_allowed");

  const adminNoAuth = await w.artichoke({ path: "/v1/admin/series", body: {} });
  assert.equal(adminNoAuth.status, 401);
  assert.equal(adminNoAuth.json.error.code, "admin_unauthorized");
  const adminWrong = await w.artichoke({ path: "/v1/admin/series", body: {}, headers: { Authorization: "Bearer wrong" } });
  assert.equal(adminWrong.status, 401);
});

test("login HTML host page: /login, /ui/login, CSP, brand, 2 mode switch (password/passkey) and no series picker", async () => {
  for (const path of ["/login", "/ui/login"]) {
    const page = await w.artichoke({ method: "GET", path });
    assert.equal(page.status, 200, `${path} must be 200`);
    assert.match(page.headers.get("content-type"), /text\/html; charset=utf-8/);
    assert.equal(page.headers.get("cache-control"), "no-store");
    assert.equal(page.headers.get("x-content-type-options"), "nosniff");
    assert.equal(page.headers.get("referrer-policy"), "no-referrer");
    const csp = page.headers.get("content-security-policy");
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /connect-src 'self'/);
    assert.match(csp, /base-uri 'none'/);
    assert.match(csp, /form-action 'none'/);
    assert.match(csp, /frame-ancestors 'self' https:\/\/artichoke-d-g\.github\.io https:\/\/search3958\.github\.io/);
    // Brand colors and clean account-page outline (Artichoke #00BBBB / #141C24, light gray page, white card)
    assert.match(page.text, /#00BBBB/i);
    assert.match(page.text, /#141C24/i);
    assert.match(page.text, /--page:\s*#f8f8f9/i);
    assert.match(page.text, /\.account-card\s*\{[^}]*background:\s*var\(--surface\)/);
    assert.match(page.text, /\.account-tab\[aria-selected="true"\]::after/);
    // Two tabs: ログイン / 新規作成 (underline tabs like 0F8 Account)
    assert.match(page.text, /data-mode="login"[^>]*>ログイン<\/button>/);
    assert.match(page.text, /data-mode="register"[^>]*>新規作成<\/button>/);
    // Mode switch: password / passkey only (2 choices). The series is never chosen here:
    // no <select>, no series label, no Sentaro option in either tab.
    for (const id of [
      "login-form", "mode-password", "mode-passkey", "id", "password", "password-field", "submit", "cancel", "status",
      "register-form", "register-id", "register-password", "register-password-confirm", "register-submit", "register-cancel", "register-status",
    ]) {
      assert.match(page.text, new RegExp(`id="${id}"`), `missing element #${id}`);
    }
    assert.ok(!/<select\b/i.test(page.text), "the login page must not contain a <select> series picker");
    assert.ok(!/id="series"/.test(page.text) && !/id="register-series"/.test(page.text), "no series select element may remain");
    assert.ok(!page.text.includes("系列"), "the series label must not appear on the login page");
    assert.ok(!page.text.includes("Sentaro"), "no series name may be offered on the login page");
    assert.match(page.text, /data-mode="password"/);
    assert.match(page.text, /data-mode="passkey"/);
    assert.ok(!/data-mode="both"/.test(page.text), "the 'both' login tab must be removed");
    assert.ok(!/mode-both/.test(page.text), "no 'mode-both' button may remain");
    assert.ok(!page.text.includes("両方"), "the login page must not mention '両方' anymore");
    assert.match(page.text, /grid-template-columns:\s*repeat\(2,\s*1fr\)/);
    assert.match(page.text, /ログインまたは新しいアカウントを作成します/);
    // Registration tab: ID, password, password confirmation, validation that does not flag fields before input
    assert.match(page.text, /id="register-password"[^>]*minlength="8"[^>]*maxlength="128"[^>]*autocomplete="new-password"[^>]*required/);
    assert.match(page.text, /id="register-password-confirm"[^>]*minlength="8"[^>]*maxlength="128"[^>]*autocomplete="new-password"[^>]*required/);
    // ID inputs share the API's 1-64 character rule (sk_ shadow IDs are wider than 20 characters).
    assert.match(page.text, /<input id="id"[^>]*maxlength="64"[^>]*required>/);
    assert.match(page.text, /<input id="register-id"[^>]*maxlength="64"[^>]*required>/);
    assert.ok(!/maxlength="20"/.test(page.text), "ID inputs must not keep maxlength=20");
    assert.match(page.text, /ID は 64 文字以内、パスワードは 8 文字以上で入力してください。/);
    assert.ok(!page.text.includes("20 文字"), "the login page must not mention a 20-character limit");
    assert.match(page.text, /input:user-invalid\s*\{[^}]*border-color/);
    assert.match(page.text, /<a href="https:\/\/search3958\.github\.io\/policies\/">/);
    // Only external script (strict CSP); no inline handlers or inline script blocks.
    assert.match(page.text, /<script src="\/login\.js"><\/script>/);
    assert.ok(!/<script(?![^>]*\bsrc=)/i.test(page.text), "login page must not contain inline scripts");
    assert.ok(!/\son[a-z]+\s*=/i.test(page.text), "login page must not contain inline event handlers");
    // Requester origins allowlist is embedded for the postMessage origin check.
    assert.match(page.text, /data-origins="https:\/\/artichoke-d-g\.github\.io https:\/\/search3958\.github\.io"/);
  }

  const js = await w.artichoke({ method: "GET", path: "/login.js" });
  assert.equal(js.status, 200);
  assert.match(js.headers.get("content-type"), /application\/javascript; charset=utf-8/);
  assert.equal(js.headers.get("cache-control"), "no-store");
  assert.equal(js.headers.get("x-content-type-options"), "nosniff");
  assert.match(js.text, /\/v1\/auth\/login/);
  assert.match(js.text, /\/v1\/auth\/register/);
  assert.match(js.text, /\/v1\/auth\/passkey\/options/);
  assert.match(js.text, /artichoke-login-success/);
  assert.match(js.text, /artichoke-login-cancelled/);
  assert.match(js.text, /postMessage\([^)]*requesterOrigin\)/);
  assert.match(js.text, /allowedOrigins\.indexOf\(parsed\.origin\) !== -1/);
  assert.match(js.text, /data-origins/);
  assert.match(js.text, /\/\^\[A-Za-z0-9_-\]\{16,64\}\$\/\.test\(nonce\)/);
  assert.match(js.text, /textContent/);
  assert.match(js.text, /initialize|setTab\(params\.get\("tab"\)/);
  assert.match(js.text, /register-password-confirm/);
  assert.match(js.text, /id\.length > 64/);
  assert.match(js.text, /ID は 64 文字以内で入力してください。/);
  assert.ok(!/id\.length > 20\b/.test(js.text), "login.js must not keep the 20-character ID check");
  assert.ok(!js.text.includes("20 文字"), "login.js must not mention a 20-character limit");
  // Hidden series: only a valid ?series=... from the opening app is passed through; otherwise
  // series_id is omitted so the Worker auto-detects the series.
  assert.match(js.text, /params\.get\("series"\)/);
  assert.match(js.text, /fixedSeries/);
  assert.match(js.text, /withSeries\(/);
  assert.ok(!/getElementById\("series"\)/.test(js.text), "login.js must not look up a series select");
  assert.ok(!/seriesSelect/.test(js.text), "no series select handling may remain in login.js");
  assert.ok(!/series_id:\s*seriesId/.test(js.text), "series_id must not be sent unconditionally");
  assert.ok(!/\bboth\b/.test(js.text), "login.js must not expose the legacy 'both' mode");
  assert.ok(!js.text.includes("両方"), "login.js must not mention '両方'");
  assert.ok(!/\b(innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval|Function\()/.test(js.text), "login JS must not use unsafe DOM sinks");
  // The password value is only sent to /v1/auth/login, never posted to the host window.
  assert.ok(!/postMessage\([^)]*password/i.test(js.text));

  // /logout alias serves the same logout page as /logout.html, with the stricter CSP (connect-src none).
  const logoutAlias = await w.artichoke({ method: "GET", path: "/logout" });
  const logoutHtml = await w.artichoke({ method: "GET", path: "/logout.html" });
  assert.equal(logoutAlias.status, 200);
  assert.equal(logoutAlias.text, logoutHtml.text);
  assert.match(logoutAlias.headers.get("content-security-policy"), /connect-src 'none'/);

  // Static pages are served without requiring an Origin header (loaded in an iframe/popup).
  const noOrigin = await w.artichoke({ method: "GET", path: "/login" });
  assert.equal(noOrigin.status, 200);
});

test("register: POST /v1/auth/register creates a 0F8-compatible account on the series and completes the 6-step login", async () => {
  const accountsBefore = (await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM accounts").first()).n;

  const res = await w.artichoke({
    path: "/v1/auth/register",
    body: { series_id: "sentaro", id: "NewBie", password: "brandnewpass1" },
    origin: SENTARO_ORIGIN,
  });
  assert.equal(res.status, 201, res.text);
  const b = res.json;
  assert.equal(b.ok, true);
  assert.equal(b.registered, true);
  assert.equal(b.id, "newbie", "ID is trimmed and lowercased like the 0F8 series");
  assert.equal(b.series_id, "sentaro");
  assert.match(b.token_id, /^tok/);
  assert.match(b.decrypt_key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(b.expires_at - b.issued_at, 72 * 60 * 60 * 1000, "token lifetime max 3 days");
  assert.equal(b.renew_after - b.issued_at, 24 * 60 * 60 * 1000, "renewal every 24h");
  assert.equal(b.degraded, false);
  assert.equal(b.sync.status, "full");
  assert.deepEqual(b.sync.failed_series, []);
  assert.equal(b.login_mode, "password");
  assert.equal(b.token, undefined, "raw token must not be returned to client");
  assert.equal(b.sync.results.length, 2, "other series notified: series-b, series-c");

  // Existing 0F8 accounts table, existing hash format (v1$pbkdf2-sha256$...), existing defaults.
  const acc = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("newbie").first();
  assert.ok(acc, "account row must exist");
  assert.match(acc.pw_hash1, /^v1\$pbkdf2-sha256\$12000\$[A-Za-z0-9_-]{43}\$[A-Za-z0-9_-]{43}$/);
  assert.match(acc.pw_hash2, /^v1\$pbkdf2-sha256\$8000\$[A-Za-z0-9_-]{43}\$[A-Za-z0-9_-]{43}$/);
  assert.equal(acc.token, "[]");
  assert.equal(acc.data, JSON.stringify({ v: 2, domains: {} }));
  assert.equal(JSON.parse(acc.account_info).name, "newbie");
  assert.equal(acc.icon, null);
  assert.equal((await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM accounts").first()).n, accountsBefore + 1);

  // Artichoke token: active, encrypted under a client-held key that is never stored server-side.
  const row = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(b.token_id).first();
  assert.equal(row.status, "active");
  assert.equal(row.user_id, "newbie");
  assert.equal(row.created_by, "login");
  assert.equal(row.sync_status, "full");
  assert.ok(row.token_ciphertext && row.token_ciphertext.length > 20);
  const dumpText = JSON.stringify(w.artichokeDb.dumpAll());
  assert.ok(!dumpText.includes(b.decrypt_key), "decrypt key must not exist anywhere in server DB");
  const bHash = w.seriesB.calls.filter((c) => c.path === "/v1/artichoke/store-token-hash").at(-1);
  assert.equal(bHash.body.token_hash, row.token_hash);
  assert.ok(bHash.sigValid);
  const seriesRow = await w.sentaroDb.prepare("SELECT * FROM artichoke_tokens WHERE token_id = ?").bind(b.token_id).first();
  assert.equal(seriesRow.status, "active");

  // The new account can log in through Artichoke…
  const login = await w.login("newbie", "brandnewpass1");
  assert.equal(login.status, 200, login.text);
  assert.equal(login.json.ok, true);
  assert.equal(login.json.id, "newbie");

  // …and through the existing 0F8 login endpoint (full password-hash compatibility).
  const o8 = await w.sentaro({ path: "/v1/auth/login", body: { id: "newbie", password: "brandnewpass1" }, origin: SENTARO_ORIGIN });
  assert.equal(o8.status, 200, o8.text);
  assert.equal(o8.json.ok, true);
  assert.equal(typeof o8.json.token, "string");
  assert.equal(typeof o8.json.dataAccessKey, "string");

  // Wrong password is still rejected.
  const bad = await w.login("newbie", "wrong-password-x");
  assert.equal(bad.status, 401);
  assert.equal(bad.json.error.code, "invalid_credentials");
});

test("register: duplicate ID, invalid input and unknown series are rejected without touching accounts", async () => {
  const countBefore = (await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM accounts").first()).n;
  const tokenCountBefore = (await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n;

  const dup = await w.artichoke({ path: "/v1/auth/register", body: { series_id: "sentaro", id: "alice", password: "anotherpass1" } });
  assert.equal(dup.status, 409);
  assert.equal(dup.json.error.code, "id_exists");

  // Registration accepts the same 1-64 character IDs as normalizeUserId (sk_ shadow IDs are >20 chars).
  const longId = await w.artichoke({ path: "/v1/auth/register", body: { series_id: "sentaro", id: "a".repeat(65), password: "anotherpass1" } });
  assert.equal(longId.status, 400);
  assert.equal(longId.json.error.code, "invalid_id");

  const badId = await w.artichoke({ path: "/v1/auth/register", body: { series_id: "sentaro", id: "bad id!", password: "anotherpass1" } });
  assert.equal(badId.status, 400);
  assert.equal(badId.json.error.code, "invalid_id");

  const shortPw = await w.artichoke({ path: "/v1/auth/register", body: { series_id: "sentaro", id: "zz-new-id", password: "short" } });
  assert.equal(shortPw.status, 400);
  assert.equal(shortPw.json.error.code, "invalid_password");

  const noSeries = await w.artichoke({ path: "/v1/auth/register", body: { series_id: "nope", id: "zz-new-id", password: "anotherpass1" } });
  assert.equal(noSeries.status, 400);
  assert.equal(noSeries.json.error.code, "unknown_series");

  const evil = await w.artichoke({ path: "/v1/auth/register", body: { series_id: "sentaro", id: "zz-new-id", password: "anotherpass1" }, origin: "https://evil.example" });
  assert.equal(evil.status, 403);
  assert.equal(evil.json.error.code, "origin_not_allowed");

  assert.equal((await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM accounts").first()).n, countBefore);
  assert.equal((await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens").first()).n, tokenCountBefore);
});

test("login/register/passkey without series_id: the owning series is detected automatically across enabled series", async () => {
  // --- password: alice lives on sentaro (the first enabled series) ---
  const before = { b: w.seriesB.state.verifyCalls, c: w.seriesC.state.verifyCalls };
  const res = await w.artichoke({ path: "/v1/auth/login", body: { id: "alice", mode: "password", password: "password123" } });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.ok, true);
  assert.equal(res.json.id, "alice");
  assert.equal(res.json.series_id, "sentaro", "the owning series is returned to the client");
  assert.equal(res.json.sync.status, "full");
  assert.match(res.json.token_id, /^tok/);
  assert.match(res.json.decrypt_key, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(res.json.sync.results.length, 2, "every other series still receives the token hash");
  // While sentaro verified the login the central token was still pending (owning series not yet written).
  const pendingState = w.sentaroObs.verifyTokenStates.at(-1);
  assert.equal(pendingState.status, "pending");
  assert.equal(w.sentaroObs.verifyPayloads.at(-1).password, "password123");
  assert.equal(w.sentaroObs.verifyPayloads.at(-1).series_id, undefined);
  const row = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(res.json.token_id).first();
  assert.equal(row.status, "active");
  assert.equal(row.series_id, "sentaro");
  assert.equal(row.login_mode, "password");
  assert.equal(w.seriesB.state.verifyCalls, before.b, "series-b is not asked once sentaro verified the account");
  assert.equal(w.seriesC.state.verifyCalls, before.c);
  // The issued token works for data requests against the detected series.
  const data = await w.artichoke({ path: "/v1/data", body: { id: "alice", token_id: res.json.token_id, decrypt_key: res.json.decrypt_key, request_id: "auto-series-1", request: { method: "GET", path: "/v1/storage/list" } } });
  assert.equal(data.status, 200, data.text);
  assert.equal(data.json.series_id, "sentaro");

  // --- wrong password / unknown ID: every enabled series is asked, then invalid_credentials ---
  const bBefore = w.seriesB.state.verifyCalls;
  const bad = await w.artichoke({ path: "/v1/auth/login", body: { id: "alice", mode: "password", password: "wrong-password-x" } });
  assert.equal(bad.status, 401);
  assert.equal(bad.json.error.code, "invalid_credentials");
  assert.ok(w.seriesB.state.verifyCalls > bBefore, "the search continued to the other enabled series");
  const rejected = await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM tokens WHERE user_id = ? AND status = 'rejected'").bind("alice").first();
  assert.ok(rejected.n >= 1, "the pending token is marked rejected");
  const nobody = await w.artichoke({ path: "/v1/auth/login", body: { id: "zz-nobody", mode: "password", password: "password123" } });
  assert.equal(nobody.status, 401);
  assert.equal(nobody.json.error.code, "invalid_credentials");

  // --- a second series: an account living on series-b is found there ---
  w.seriesB.state.accounts.set("carol", "carolpass99");
  const cBefore = w.seriesC.state.verifyCalls;
  const carol = await w.artichoke({ path: "/v1/auth/login", body: { id: "carol", mode: "password", password: "carolpass99" } });
  assert.equal(carol.status, 200, carol.text);
  assert.equal(carol.json.id, "carol");
  assert.equal(carol.json.series_id, "series-b");
  assert.equal(carol.json.sync.status, "full");
  assert.equal(carol.json.sync.results.length, 2, "sentaro and series-c receive the token hash");
  const carolRow = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(carol.json.token_id).first();
  assert.equal(carolRow.status, "active");
  assert.equal(carolRow.series_id, "series-b");
  assert.equal(w.seriesC.state.verifyCalls, cBefore, "series-c was not asked because series-b already verified carol");
  assert.equal(w.seriesC.calls.filter((c) => c.path === "/v1/artichoke/store-token-hash").at(-1).body.id, "carol");
  const carolWrong = await w.artichoke({ path: "/v1/auth/login", body: { id: "carol", mode: "password", password: "nope-nope" } });
  assert.equal(carolWrong.status, 401);
  assert.equal(carolWrong.json.error.code, "invalid_credentials");
  w.seriesB.state.accounts.delete("carol");

  // --- passkey: options and login without series_id use the passkey's own series ---
  const creds = (await w.login("bob")).json;
  const optRes = await w.artichoke({ path: "/v1/passkeys/register/options", body: { id: "bob", token_id: creds.token_id, decrypt_key: creds.decrypt_key } });
  assert.equal(optRes.status, 200, optRes.text);
  const authenticator = new SoftwareAuthenticator({ rpId: "artichoke-d-g.github.io", origin: "https://artichoke-d-g.github.io" });
  const credential = await authenticator.makeCredential({ challenge: optRes.json.options.challenge });
  const reg = await w.artichoke({ path: "/v1/passkeys/register", body: { id: "bob", token_id: creds.token_id, decrypt_key: creds.decrypt_key, challenge_id: optRes.json.challenge_id, credential, label: "auto key" } });
  assert.equal(reg.status, 201, reg.text);
  const pkOpt = await w.artichoke({ path: "/v1/auth/passkey/options", body: { id: "bob" } });
  assert.equal(pkOpt.status, 200, pkOpt.text);
  assert.ok(pkOpt.json.options.allowCredentials.length >= 1);
  const assertion = await authenticator.makeAssertion({ challenge: pkOpt.json.options.challenge, challenge_id: pkOpt.json.challenge_id });
  const pkLogin = await w.artichoke({ path: "/v1/auth/login", body: { id: "bob", mode: "passkey", passkey: assertion } });
  assert.equal(pkLogin.status, 200, pkLogin.text);
  assert.equal(pkLogin.json.id, "bob");
  assert.equal(pkLogin.json.series_id, "sentaro");
  assert.equal(pkLogin.json.login_mode, "passkey");
  const pkRow = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(pkLogin.json.token_id).first();
  assert.equal(pkRow.series_id, "sentaro");
  assert.equal(pkRow.status, "active");

  // --- register without series_id lands on the primary (default) series: sentaro ---
  const reg2 = await w.artichoke({ path: "/v1/auth/register", body: { id: "AutoReg", password: "autoregpass1" } });
  assert.equal(reg2.status, 201, reg2.text);
  assert.equal(reg2.json.registered, true);
  assert.equal(reg2.json.series_id, "sentaro");
  assert.equal(reg2.json.id, "autoreg");
  const acc = await w.sentaroDb.prepare("SELECT id FROM accounts WHERE id = ?").bind("autoreg").first();
  assert.ok(acc, "the account exists on the default series sentaro");
  const regLogin = await w.artichoke({ path: "/v1/auth/login", body: { id: "autoreg", mode: "password", password: "autoregpass1" } });
  assert.equal(regLogin.status, 200, regLogin.text);
  assert.equal(regLogin.json.series_id, "sentaro");

  // --- an explicit series_id still picks that series (and an unknown one is refused) ---
  const explicitBad = await w.artichoke({ path: "/v1/auth/login", body: { series_id: "nope", id: "alice", mode: "password", password: "password123" } });
  assert.equal(explicitBad.status, 400);
  assert.equal(explicitBad.json.error.code, "unknown_series");
});
