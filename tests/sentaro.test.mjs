import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { setupWorld, SHARED_SECRET, SENTARO_ORIGIN } from "./helpers/harness.mjs";
import { hmacHex, sha256Hex, randomBytes, bytesToBase64Url } from "../artichoke-worker/src/util.js";

let w;
let seq = 0;
const rid = (p) => `${p}-${String(++seq).padStart(6, "0")}`;
const BASE_TIME = Date.UTC(2026, 11, 20, 0, 0, 0);

before(async () => {
  w = await setupWorld();
  await w.bootstrap({ accounts: ["alice", "bob", "migrator", "legacyuser"] });
});
after(async () => { await w.stop(); });
beforeEach(() => { w.setNow(BASE_TIME); });

async function signedSentaro(path, payload, { secret = SHARED_SECRET, ts = w.clock.now, sigOverride } = {}) {
  const body = JSON.stringify(payload);
  const tsStr = String(ts);
  const sig = sigOverride ?? await hmacHex(secret, `${tsStr}\nPOST\n${path}\n${body}`);
  return w.sentaro({ path, body, headers: { "X-Artichoke-Timestamp": tsStr, "X-Artichoke-Signature": sig } });
}

function newTokenPair() {
  const rawToken = "art1." + bytesToBase64Url(randomBytes(32));
  const tokenId = "tok" + bytesToBase64Url(randomBytes(9)).replace(/[-_]/g, "x");
  return { rawToken, tokenId };
}

async function storeToken(id, { rawToken, tokenId }, expiresIn = 3 * 24 * 60 * 60 * 1000) {
  const tokenHash = await sha256Hex(rawToken);
  const res = await signedSentaro("/v1/artichoke/store-token-hash", { id, token_id: tokenId, token_hash: tokenHash, issued_at: w.clock.now, expires_at: w.clock.now + expiresIn });
  assert.equal(res.status, 200, res.text);
  return { tokenHash };
}

async function seriesData(id, pair, requestId, request, { tokenOverride } = {}) {
  return signedSentaro("/v1/artichoke/data", { id, token_id: pair.tokenId, token: tokenOverride ?? pair.rawToken, request_id: requestId, request });
}

test("Artichoke extension endpoints require a valid HMAC signature and fresh timestamp", async () => {
  const noHeaders = await w.sentaro({ path: "/v1/artichoke/store-token-hash", body: { id: "alice" } });
  assert.equal(noHeaders.status, 401);
  assert.equal(noHeaders.json.error.code, "series_auth_required");

  const badSig = await signedSentaro("/v1/artichoke/store-token-hash", { id: "alice" }, { secret: "W".repeat(48) });
  assert.equal(badSig.status, 401);
  assert.equal(badSig.json.error.code, "series_auth_invalid");

  const stale = await signedSentaro("/v1/artichoke/store-token-hash", { id: "alice" }, { ts: w.clock.now - 10 * 60 * 1000 });
  assert.equal(stale.status, 401);
  assert.equal(stale.json.error.code, "series_auth_expired");

  // Tampered body invalidates the signature.
  const body = JSON.stringify({ id: "alice", token_id: "x", token_hash: "a".repeat(64) });
  const ts = String(w.clock.now);
  const sigForOther = await hmacHex(SHARED_SECRET, `${ts}\nPOST\n/v1/artichoke/store-token-hash\n${body}`);
  const tampered = await w.sentaro({ path: "/v1/artichoke/store-token-hash", body: body.replace("alice", "bobby"), headers: { "X-Artichoke-Timestamp": ts, "X-Artichoke-Signature": sigForOther } });
  assert.equal(tampered.status, 401);
  assert.equal(tampered.json.error.code, "series_auth_invalid");

  // Existing 0F8 routes are not intercepted by the extension hook.
  const health = await w.sentaro({ method: "GET", path: "/health" });
  assert.equal(health.json.service, "sentaro-0f8-accounts");
});

test("token store / pending->active / revoke / expiry / hash validation in the series", async () => {
  const pair = newTokenPair();
  const { tokenHash } = await storeToken("alice", pair);
  const row = await w.sentaroDb.prepare("SELECT * FROM artichoke_tokens WHERE token_id = ?").bind(pair.tokenId).first();
  assert.equal(row.status, "active");
  assert.equal(row.token_hash, tokenHash);
  assert.equal(row.user_id, "alice");
  assert.equal(row.series_id, "sentaro");

  // Wrong raw token rejected.
  const wrongToken = await seriesData("alice", pair, rid("wrongtok"), { method: "GET", path: "/v1/storage/list" }, { tokenOverride: pair.rawToken + "x" });
  assert.equal(wrongToken.status, 401);
  assert.equal(wrongToken.json.error.code, "token_invalid");

  // Pending token is unusable.
  const pendingPair = newTokenPair();
  await w.sentaroDb.prepare("INSERT INTO artichoke_tokens (token_id, user_id, series_id, token_hash, issued_at, expires_at, status, created_at) VALUES (?,?,?,?,?,?,'pending',?)")
    .bind(pendingPair.tokenId, "alice", "sentaro", await sha256Hex(pendingPair.rawToken), w.clock.now, w.clock.now + 100000, w.clock.now).run();
  const pendingData = await seriesData("alice", pendingPair, rid("pending"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(pendingData.status, 401);
  assert.equal(pendingData.json.error.code, "token_invalid");

  // Revoke makes the token unusable.
  const revoke = await signedSentaro("/v1/artichoke/revoke", { id: "alice", token_id: pair.tokenId, token_hash: tokenHash });
  assert.equal(revoke.status, 200);
  assert.equal(revoke.json.revoked, 1);
  const afterRevoke = await seriesData("alice", pair, rid("revoked"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(afterRevoke.status, 401);
  assert.equal(afterRevoke.json.error.code, "token_revoked");
  // A revoked token cannot be revived by storing its hash again.
  const revive = await signedSentaro("/v1/artichoke/store-token-hash", { id: "alice", token_id: pair.tokenId, token_hash: tokenHash, issued_at: w.clock.now, expires_at: w.clock.now + 100000 });
  assert.equal(revive.status, 409);
  assert.equal(revive.json.error.code, "token_revoked");

  // Expiry enforced.
  const expPair = newTokenPair();
  await storeToken("alice", expPair, 1000);
  w.advance(2000);
  const expired = await seriesData("alice", expPair, rid("expired"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(expired.status, 401);
  assert.equal(expired.json.error.code, "token_expired");
});

test("new storage: path plaintext in DB, value AES-256-GCM ciphertext, decrypt on use, path bound via AAD, request_id dedup", async () => {
  const pair = newTokenPair();
  await storeToken("alice", pair);

  const put = await seriesData("alice", pair, rid("put"), { method: "PUT", path: "/v1/storage/put", body: { path: "dir/sub/key.txt", value: "top-secret-value-xyz" } });
  assert.equal(put.status, 200, put.text);
  assert.equal(put.json.data.ok, true);
  assert.equal(put.json.data.stored, true);

  const row = await w.sentaroDb.prepare("SELECT * FROM artichoke_storage WHERE user_id = ? AND path = ?").bind("alice", "dir/sub/key.txt").first();
  assert.equal(row.path, "dir/sub/key.txt", "path stored as plaintext");
  assert.ok(row.value_ciphertext.startsWith("v1."));
  assert.ok(!JSON.stringify(row).includes("top-secret-value-xyz"), "plaintext value must not be in DB");
  assert.ok(!row.value_ciphertext.includes(Buffer.from("top-secret-value-xyz").toString("base64")));

  const get = await seriesData("alice", pair, rid("get"), { method: "GET", path: "/v1/storage/get", query: { path: "dir/sub/key.txt" } });
  assert.equal(get.json.data.ok, true);
  assert.equal(get.json.data.value, "top-secret-value-xyz");

  // Ciphertext is authenticated against user_id + path (AAD): moving it to another path breaks decryption.
  await w.sentaroDb.prepare("UPDATE artichoke_storage SET path = 'dir/sub/moved.txt' WHERE user_id = ? AND path = ?").bind("alice", "dir/sub/key.txt").run();
  const moved = await seriesData("alice", pair, rid("moved"), { method: "GET", path: "/v1/storage/get", body: { path: "dir/sub/moved.txt" } });
  assert.equal(moved.status, 500);
  assert.equal(moved.json.error.code, "stored_value_decrypt_failed");
  // Other user's storage is isolated (same path, different AAD and user filter).
  const otherUser = await seriesData("bob", pair, rid("other"), { method: "GET", path: "/v1/storage/get", body: { path: "dir/sub/moved.txt" } });
  assert.equal(otherUser.status, 401); // token belongs to alice, not bob

  // request_id dedup at the series: replaying the same request_id does not re-execute, and the
  // dedup row keeps only a minimal summary — never the response body or decrypted data.
  const dedupRequestId = rid("dedup");
  const p1 = await seriesData("alice", pair, dedupRequestId, { method: "PUT", path: "/v1/storage/put", body: { path: "dedup/f.txt", value: "first" } });
  assert.equal(p1.status, 200);
  assert.equal(p1.json.data.stored, true);
  const p2 = await seriesData("alice", pair, dedupRequestId, { method: "PUT", path: "/v1/storage/put", body: { path: "dedup/f.txt", value: "second" } });
  assert.equal(p2.status, 200);
  assert.deepEqual(p2.json, { ok: true, request_id: dedupRequestId, dedup: true, replayed: true, status: 200 });
  assert.ok(!p2.text.includes("first") && !p2.text.includes("second"), "replay carries no stored response data");
  const actual = await seriesData("alice", pair, rid("dedup-read"), { method: "GET", path: "/v1/storage/get", body: { path: "dedup/f.txt" } });
  assert.equal(actual.json.data.value, "first", "second request did not overwrite the value");
  const dedupRow = await w.sentaroDb.prepare("SELECT * FROM artichoke_request_dedup WHERE request_id = ?").bind(p1.json.request_id).first();
  assert.equal(dedupRow.status, "done");
  assert.equal(dedupRow.response_status, 200);
  assert.deepEqual(JSON.parse(dedupRow.response_json), { dedup: true, status: 200, ok: true });
  assert.ok(dedupRow.response_json.length < 120, "dedup row is only a short summary");
  assert.ok(!JSON.stringify(dedupRow).includes("first"));
  assert.ok(!JSON.stringify((await w.sentaroDb.prepare("SELECT * FROM artichoke_request_dedup").all()).results).includes("first"));

  // Rows older than the 24h TTL are swept on the next data request, and the same request_id is
  // then treated as a new request again.
  w.advance(24 * 60 * 60 * 1000 + 1);
  const swept = await seriesData("alice", pair, dedupRequestId, { method: "PUT", path: "/v1/storage/put", body: { path: "dedup/f.txt", value: "third" } });
  assert.equal(swept.status, 200);
  assert.equal(swept.json.data.stored, true, "expired dedup entry no longer replays");
  assert.equal(swept.json.replayed, undefined);
  const afterSweepRead = await seriesData("alice", pair, rid("dedup-read2"), { method: "GET", path: "/v1/storage/get", body: { path: "dedup/f.txt" } });
  assert.equal(afterSweepRead.json.data.value, "third");

  // Delete + list.
  const list = await seriesData("alice", pair, rid("list"), { method: "GET", path: "/v1/storage/list", body: { prefix: "dedup/" } });
  assert.deepEqual(list.json.data.items.map((i) => i.path), ["dedup/f.txt"]);
  const del = await seriesData("alice", pair, rid("del"), { method: "DELETE", path: "/v1/storage/delete", body: { path: "dedup/f.txt" } });
  assert.equal(del.json.data.deleted, true);
});

test("migration: decrypts all existing 0F8 encrypted domains and returns them, mirrors into new storage, clears accounts.data only on a complete migration", async () => {
  // 1) Write legacy-style encrypted domain data using the EXISTING 0F8 API (untouched code path).
  const oldLogin = await w.sentaro({ path: "/v1/auth/login", body: { id: "migrator", password: "password123" }, origin: SENTARO_ORIGIN });
  assert.equal(oldLogin.status, 200, oldLogin.text);
  const oldCreds = oldLogin.json;
  const existingPut = await w.sentaro({
    path: "/v1/data", method: "PUT", origin: SENTARO_ORIGIN,
    headers: { Authorization: `Bearer ${oldCreds.token}`, "X-OF8-Signature": oldCreds.signature, "X-OF8-Data-Access-Key": oldCreds.dataAccessKey },
    body: { data: { v: 1, items: { "k1": "legacy-value-1", "k2": "legacy-value-2" } } },
  });
  assert.equal(existingPut.status, 200, existingPut.text);
  const accountsBefore = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("migrator").first();
  assert.ok(accountsBefore.data.includes(SENTARO_ORIGIN));
  assert.ok(!accountsBefore.data.includes("legacy-value-1"), "legacy data is encrypted at rest");

  // 2) Migration is invoked through Artichoke data access with the user's password. The login
  //    itself already migrated automatically (and cleared the legacy copy), so restore the
  //    pre-login legacy row and clear the migration markers to exercise the explicit path.
  const creds = { ...(await w.login("migrator")).json, id: "migrator" };
  await w.sentaroDb.prepare("UPDATE accounts SET data = ? WHERE id = ?").bind(accountsBefore.data, "migrator").run();
  await w.sentaroDb.prepare("DELETE FROM artichoke_migrations WHERE user_id = ?").bind("migrator").run();
  await w.sentaroDb.prepare("DELETE FROM artichoke_storage WHERE user_id = ?").bind("migrator").run();
  const mig = await w.artichoke({
    path: "/v1/data",
    body: {
      id: "migrator", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: rid("migrate"),
      request: { method: "POST", path: "/v1/migrate", body: { password: "password123" } },
    },
  });
  assert.equal(mig.status, 200, mig.text);
  const envelope = mig.json.response;
  assert.equal(envelope.status, 200);
  const result = envelope.data;
  assert.equal(result.ok, true);
  assert.equal(result.migrated, true);
  assert.equal(result.domains_count, 1);
  assert.deepEqual(result.domains[SENTARO_ORIGIN], { v: 1, items: { k1: "legacy-value-1", k2: "legacy-value-2" } });
  assert.deepEqual(result.skipped_legacy_keys, []);
  assert.deepEqual(result.new_storage.copied_paths, [`domains/${SENTARO_ORIGIN}`]);
  assert.equal(result.legacy_data_cleared, true);

  // 3) Mirrored into the new storage (path plaintext, value encrypted) and retrievable decrypted.
  const storedRow = await w.sentaroDb.prepare("SELECT * FROM artichoke_storage WHERE user_id = ? AND path = ?").bind("migrator", `domains/${SENTARO_ORIGIN}`).first();
  assert.ok(storedRow);
  assert.ok(storedRow.value_ciphertext.startsWith("v1."));
  assert.ok(!storedRow.value_ciphertext.includes("legacy-value-1"));
  const readBack = await w.artichoke({
    path: "/v1/data",
    body: { id: "migrator", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: rid("migread"), request: { method: "GET", path: "/v1/storage/get", body: { path: `domains/${SENTARO_ORIGIN}` } } },
  });
  assert.equal(JSON.parse(readBack.json.response.data.value).items.k2, "legacy-value-2");

  // 4) Migration state recorded; a complete migration clears only the legacy 0F8 data copy —
  //    password hashes and the other columns stay untouched.
  const migRow = await w.sentaroDb.prepare("SELECT * FROM artichoke_migrations WHERE user_id = ?").bind("migrator").first();
  assert.equal(migRow.domains_count, 1);
  assert.equal(JSON.parse(migRow.details_json).legacy_data_cleared, true);
  const accountsAfter = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("migrator").first();
  assert.equal(accountsAfter.data, JSON.stringify({ v: 2, domains: {} }));
  assert.equal(accountsAfter.pw_hash1, accountsBefore.pw_hash1);
  assert.equal(accountsAfter.pw_hash2, accountsBefore.pw_hash2);
  assert.equal(accountsAfter.token, accountsBefore.token);
  assert.equal(accountsAfter.account_info, accountsBefore.account_info);
  assert.equal(accountsAfter.icon, accountsBefore.icon);

  // 5) The cleared legacy data is gone from the 0F8 endpoint too (it now reports empty);
  //    the migrated copy stays readable in the new storage.
  const existingGet = await w.sentaro({
    path: "/v1/data", method: "GET", origin: SENTARO_ORIGIN,
    headers: { Authorization: `Bearer ${oldCreds.token}`, "X-OF8-Signature": oldCreds.signature, "X-OF8-Data-Access-Key": oldCreds.dataAccessKey },
  });
  assert.equal(existingGet.status, 200, existingGet.text);
  assert.equal(existingGet.json.empty, true);
  assert.deepEqual(existingGet.json.data, { v: 1, items: {} });
  assert.ok(!existingGet.text.includes("legacy-value-1"));

  // 6) Wrong password is refused; legacy hash-keyed entries are reported as skipped (not silently dropped).
  const wrongPw = await w.artichoke({
    path: "/v1/data",
    body: { id: "migrator", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: rid("migwrong"), request: { method: "POST", path: "/v1/migrate", body: { password: "not-the-password" } } },
  });
  assert.equal(wrongPw.json.response.status, 401);
  assert.equal(wrongPw.json.response.data.error.code, "invalid_password");

  const legacyKey = "legacy:" + "a".repeat(64);
  await w.sentaroDb.prepare("UPDATE accounts SET data = ? WHERE id = ?").bind(JSON.stringify({ v: 2, domains: { [legacyKey]: "\u0100\u0101\u0102" } }), "legacyuser").run();
  const legacyBefore = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("legacyuser").first();
  const legacyCreds = { ...(await w.login("legacyuser")).json, id: "legacyuser" };
  const legacyMig = await w.artichoke({
    path: "/v1/data",
    body: { id: "legacyuser", token_id: legacyCreds.token_id, decrypt_key: legacyCreds.decrypt_key, request_id: rid("miglegacy"), request: { method: "POST", path: "/v1/migrate", body: { password: "password123" } } },
  });
  assert.equal(legacyMig.json.response.status, 200);
  assert.deepEqual(legacyMig.json.response.data.skipped_legacy_keys, [legacyKey]);
  assert.equal(legacyMig.json.response.data.domains_count, 0);
  assert.equal(legacyMig.json.response.data.legacy_data_cleared, false);
  const legacyAfter = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("legacyuser").first();
  assert.equal(legacyAfter.data, legacyBefore.data, "a skipped legacy key must never clear accounts.data");
  assert.ok(legacyAfter.data.includes(legacyKey));

  // A legacy entry that cannot be decrypted (failed_keys) also leaves accounts.data untouched.
  await w.registerAccount("failuser", "password123");
  await w.sentaroDb.prepare("UPDATE accounts SET data = ? WHERE id = ?").bind(JSON.stringify({ v: 2, domains: { [SENTARO_ORIGIN]: "\u0100\u0101\u0102" } }), "failuser").run();
  const failBefore = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("failuser").first();
  const failCreds = { ...(await w.login("failuser")).json, id: "failuser" };
  const failMig = await w.artichoke({
    path: "/v1/data",
    body: { id: "failuser", token_id: failCreds.token_id, decrypt_key: failCreds.decrypt_key, request_id: rid("migfail"), request: { method: "POST", path: "/v1/migrate", body: { password: "password123" } } },
  });
  assert.equal(failMig.json.response.status, 200);
  assert.equal(failMig.json.response.data.failed_keys.length, 1);
  assert.equal(failMig.json.response.data.legacy_data_cleared, false);
  const failAfter = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("failuser").first();
  assert.equal(failAfter.data, failBefore.data, "a failed legacy entry must never clear accounts.data");
});

test("register extension: /v1/artichoke/register requires HMAC, creates a 0F8-compatible account and rejects duplicates", async () => {
  const unsigned = await w.sentaro({ path: "/v1/artichoke/register", body: { id: "charlie", password: "charliepass1" } });
  assert.equal(unsigned.status, 401);
  assert.equal(unsigned.json.error.code, "series_auth_required");

  const before = (await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM accounts").first()).n;
  const created = await signedSentaro("/v1/artichoke/register", { id: "Charlie", password: "charliepass1" });
  assert.equal(created.status, 201, created.text);
  assert.equal(created.json.ok, true);
  assert.equal(created.json.registered, true);
  assert.equal(created.json.user.id, "charlie");

  const row = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("charlie").first();
  assert.ok(row);
  assert.match(row.pw_hash1, /^v1\$pbkdf2-sha256\$12000\$[A-Za-z0-9_-]{43}\$[A-Za-z0-9_-]{43}$/);
  assert.match(row.pw_hash2, /^v1\$pbkdf2-sha256\$8000\$[A-Za-z0-9_-]{43}\$[A-Za-z0-9_-]{43}$/);
  assert.equal(row.token, "[]");
  assert.equal(row.data, JSON.stringify({ v: 2, domains: {} }));
  assert.equal(JSON.parse(row.account_info).name, "charlie");
  assert.equal((await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM accounts").first()).n, before + 1);

  // Existing 0F8 login works for the account created through the extension.
  const o8 = await w.sentaro({ path: "/v1/auth/login", body: { id: "charlie", password: "charliepass1" }, origin: SENTARO_ORIGIN });
  assert.equal(o8.status, 200, o8.text);
  assert.equal(o8.json.ok, true);

  // Duplicate ID rejected; accounts unchanged.
  const dup = await signedSentaro("/v1/artichoke/register", { id: "charlie", password: "otherpass123" });
  assert.equal(dup.status, 409);
  assert.equal(dup.json.error.code, "id_exists");

  // Same validation rules as 0F8.
  const shortPw = await signedSentaro("/v1/artichoke/register", { id: "delta", password: "short" });
  assert.equal(shortPw.status, 400);
  assert.equal(shortPw.json.error.code, "invalid_password");
  const longId = await signedSentaro("/v1/artichoke/register", { id: "a".repeat(21), password: "password123" });
  assert.equal(longId.status, 400);
  assert.equal(longId.json.error.code, "invalid_id");
  assert.equal((await w.sentaroDb.prepare("SELECT COUNT(*) AS n FROM accounts").first()).n, before + 1);

  // Existing pre-registered account untouched.
  const alice = await w.sentaroDb.prepare("SELECT * FROM accounts WHERE id = ?").bind("alice").first();
  assert.ok(alice);
  assert.match(alice.pw_hash1, /^v1\$pbkdf2-sha256\$/);
});
