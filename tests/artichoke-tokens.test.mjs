import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { setupWorld } from "./helpers/harness.mjs";

let w;
let seq = 0;
const rid = (p) => `${p}-${String(++seq).padStart(6, "0")}`;
const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const BASE_TIME = Date.UTC(2026, 11, 20, 0, 0, 0);

before(async () => {
  w = await setupWorld();
  await w.bootstrap();
});
after(async () => { await w.stop(); });
beforeEach(() => {
  w.setNow(BASE_TIME);
  w.seriesB.state.failing = false; w.seriesB.state.delayMs = 0;
  w.seriesC.state.failing = false; w.seriesC.state.delayMs = 0;
  w.seriesC.state.attempts = 0; w.seriesC.state.attempts = 0;
  w.seriesB.calls.length = 0; w.seriesC.calls.length = 0;
});

async function dataCall(creds, requestId, request, seriesId) {
  return w.artichoke({
    path: "/v1/data",
    body: { id: creds.id || "alice", token_id: creds.token_id, decrypt_key: creds.decrypt_key, request_id: requestId, request, ...(seriesId ? { series_id: seriesId } : {}) },
  });
}

test("token renewal: 24h schedule, immediate old-token invalidation, 30s retry reissues & invalidates previous new token, rejection after 30s", async () => {
  const t0 = w.clock.now;
  const c1 = (await w.login("alice")).json;
  assert.equal(c1.ok, true);

  // Not due before 24h.
  w.advance(23 * HOUR);
  const early = await w.artichoke({ path: "/v1/token/renew", body: { id: "alice", token_id: c1.token_id, decrypt_key: c1.decrypt_key, renewal_request_id: "renew-request-0001" } });
  assert.equal(early.status, 409);
  assert.equal(early.json.error.code, "renewal_not_due");
  assert.equal(early.json.error.renew_after, c1.renew_after);

  // At 24h+1s: renewal succeeds.
  w.advance(1 * HOUR + 1000);
  const firstRenewAt = w.clock.now;
  const r1 = await w.artichoke({ path: "/v1/token/renew", body: { id: "alice", token_id: c1.token_id, decrypt_key: c1.decrypt_key, renewal_request_id: "renew-request-0001" } });
  assert.equal(r1.status, 200, r1.text);
  const c2 = { ...r1.json, id: "alice" };
  assert.equal(c2.renewed, true);
  assert.equal(c2.previous_token_id, c1.token_id);
  assert.notEqual(c2.token_id, c1.token_id);
  assert.notEqual(c2.decrypt_key, c1.decrypt_key);
  assert.equal(c2.expires_at - c2.issued_at, 3 * DAY, "new token has a fresh 72h lifetime");
  assert.equal(c2.retry_window_ms, 30000);

  const oldRow = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(c1.token_id).first();
  assert.equal(oldRow.status, "revoked");
  assert.equal(oldRow.revoke_reason, "renewed");
  assert.equal(oldRow.retry_until, firstRenewAt + 30000);
  assert.equal(oldRow.superseded_by, c2.token_id);
  assert.equal(oldRow.renewal_request_id, "renew-request-0001");

  // Old token is invalid immediately for data access.
  const oldData = await dataCall(c1, rid("old"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(oldData.status, 401);
  assert.equal(oldData.json.error.code, "token_revoked");

  // All series know the new hash and were asked to drop the old one.
  assert.equal(w.seriesB.tokens.get(c2.token_id), (await w.artichokeDb.prepare("SELECT token_hash FROM tokens WHERE token_id=?").bind(c2.token_id).first()).token_hash);
  assert.equal(w.seriesC.tokens.has(c2.token_id), true);
  assert.equal(w.seriesB.tokens.has(c1.token_id), false);

  // Retry of the SAME renewal request within 30s: issues another new token and kills the previous new token immediately.
  w.advance(10 * 1000);
  const retry = await w.artichoke({ path: "/v1/token/renew", body: { id: "alice", token_id: c1.token_id, decrypt_key: c1.decrypt_key, renewal_request_id: "renew-request-0001" } });
  assert.equal(retry.status, 200, retry.text);
  const c3 = { ...retry.json, id: "alice" };
  assert.equal(c3.retried, true);
  assert.equal(c3.replaced_pending_token_id, c2.token_id);
  assert.notEqual(c3.token_id, c2.token_id);
  const c2Row = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(c2.token_id).first();
  assert.equal(c2Row.status, "revoked");
  assert.equal(c2Row.revoke_reason, "superseded_by_retry");
  assert.equal(c2Row.revoked_at, w.clock.now);
  assert.equal(w.seriesB.tokens.has(c2.token_id), false, "series dropped the superseded new token");
  assert.equal(w.seriesB.tokens.has(c3.token_id), true);
  const retryRow = await w.artichokeDb.prepare("SELECT * FROM token_retries WHERE old_token_id = ? AND renewal_request_id = ?").bind(c1.token_id, "renew-request-0001").first();
  assert.equal(retryRow.issued_token_id, c3.token_id);
  assert.equal(retryRow.issued_count, 2);

  // Previous new token and old token are both rejected for data access; newest token works.
  assert.equal((await dataCall(c2, rid("c2"), { method: "GET", path: "/v1/storage/list" })).status, 401);
  assert.equal((await dataCall(c1, rid("c1"), { method: "GET", path: "/v1/storage/list" })).status, 401);
  const c3Data = await dataCall(c3, rid("c3"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(c3Data.status, 200, c3Data.text);

  // After the 30s window (counted from the first renewal) the old token can no longer be used even for a retry of the same request.
  w.setNow(firstRenewAt + 30001);
  const late = await w.artichoke({ path: "/v1/token/renew", body: { id: "alice", token_id: c1.token_id, decrypt_key: c1.decrypt_key, renewal_request_id: "renew-request-0001" } });
  assert.equal(late.status, 401);
  assert.equal(late.json.error.code, "renewal_retry_window_expired");

  // A different renewal_request_id cannot use the revoked old token even inside the window.
  w.setNow(t0);
  const c4 = (await w.login("alice")).json;
  w.advance(24 * HOUR + 1);
  const r4 = await w.artichoke({ path: "/v1/token/renew", body: { id: "alice", token_id: c4.token_id, decrypt_key: c4.decrypt_key, renewal_request_id: "renew-request-0004" } });
  assert.equal(r4.status, 200);
  w.advance(5 * 1000);
  const wrongReq = await w.artichoke({ path: "/v1/token/renew", body: { id: "alice", token_id: c4.token_id, decrypt_key: c4.decrypt_key, renewal_request_id: "renew-request-9999" } });
  assert.equal(wrongReq.status, 401);
  assert.equal(wrongReq.json.error.code, "token_revoked");

  // Token expires after 3 days (72h): data access and renewal both fail.
  const c5 = (await w.login("alice")).json;
  w.advance(3 * DAY + 1000);
  const expiredData = await dataCall({ ...c5, id: "alice" }, rid("exp"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(expiredData.status, 401);
  assert.equal(expiredData.json.error.code, "token_expired");
  const expiredRenew = await w.artichoke({ path: "/v1/token/renew", body: { id: "alice", token_id: c5.token_id, decrypt_key: c5.decrypt_key, renewal_request_id: "renew-request-0005" } });
  assert.equal(expiredRenew.status, 401);
  assert.equal(expiredRenew.json.error.code, "token_expired");
});

test("cross-series sync: up to 3 retries (4 attempts), degraded own-series-only notice, admin recovery flag, reissue restores all series", async () => {
  w.seriesC.state.failing = true;
  const attemptsBefore = w.seriesC.state.attempts;
  const creds = { ...(await w.login("bob")).json, id: "bob" };
  assert.equal(creds.ok, true);
  assert.equal(creds.degraded, true);
  assert.equal(creds.sync.status, "partial");
  assert.deepEqual(creds.sync.failed_series, ["series-c"]);
  assert.equal(creds.limited_to_series, "sentaro");
  assert.equal(w.seriesC.state.attempts - attemptsBefore, 4, "1 initial attempt + max 3 retries");

  const row = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(creds.token_id).first();
  assert.equal(row.sync_status, "partial");
  assert.equal(row.failed_series, JSON.stringify(["series-c"]));
  const logRow = await w.artichokeDb.prepare("SELECT * FROM series_sync_log WHERE token_id = ? AND series_id = 'series-c' ORDER BY id DESC LIMIT 1").bind(creds.token_id).first();
  assert.equal(logRow.ok, 0);
  assert.equal(logRow.attempts, 4);
  assert.equal(logRow.action, "store-token-hash");

  // Usable only on the series that received the hash.
  const own = await dataCall(creds, rid("own"), { method: "PUT", path: "/v1/storage/put", body: { path: "bob/note.txt", value: "only-on-own-series" } });
  assert.equal(own.status, 200, own.text);
  assert.equal(own.json.degraded, true);
  const onB = await dataCall(creds, rid("onb"), { method: "GET", path: "/v1/storage/list" }, "series-b");
  assert.equal(onB.status, 200, onB.text);
  assert.equal(onB.json.response.ok, true);
  const onC = await dataCall(creds, rid("onc"), { method: "GET", path: "/v1/storage/list" }, "series-c");
  assert.equal(onC.status, 409);
  assert.equal(onC.json.error.code, "series_sync_incomplete");

  // Admin raises the manual recovery flag.
  const flag = await w.admin({ path: "/v1/admin/recovery", body: { scope: "series", target: "series-c", enabled: true, reason: "series-c restored" } });
  assert.equal(flag.status, 200);
  const nextReq = await dataCall(creds, rid("reissue-req"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(nextReq.status, 409);
  assert.equal(nextReq.json.error.code, "token_reissue_required");
  assert.equal(nextReq.json.error.reissue, true);
  assert.deepEqual(nextReq.json.error.failed_series, ["series-c"]);

  // Recovery still in progress (series-c down): reissue stays degraded and the flag remains.
  const reissueFail = await w.artichoke({ path: "/v1/token/reissue", body: { id: "bob", token_id: creds.token_id, decrypt_key: creds.decrypt_key } });
  assert.equal(reissueFail.status, 200);
  assert.equal(reissueFail.json.reissued, true);
  assert.equal(reissueFail.json.recovery_completed, false);
  assert.equal(reissueFail.json.degraded, true);
  // old token revoked by reissue
  assert.equal((await dataCall(creds, rid("old-after-reissue"), { method: "GET", path: "/v1/storage/list" })).status, 401);
  const flagStill = await w.artichokeDb.prepare("SELECT enabled FROM recovery_flags WHERE scope='series' AND target='series-c'").first();
  assert.equal(flagStill.enabled, 1);

  // Series-c is back: another reissue brings every series in sync and clears the flag.
  w.seriesC.state.failing = false;
  const creds2 = { ...reissueFail.json, id: "bob" };
  const reissueOk = await w.artichoke({ path: "/v1/token/reissue", body: { id: "bob", token_id: creds2.token_id, decrypt_key: creds2.decrypt_key } });
  assert.equal(reissueOk.status, 200, reissueOk.text);
  assert.equal(reissueOk.json.reissued, true);
  assert.equal(reissueOk.json.recovery_completed, true);
  assert.equal(reissueOk.json.degraded, false);
  assert.equal(reissueOk.json.sync.status, "full");
  assert.deepEqual(reissueOk.json.sync.failed_series, []);
  const creds3 = { ...reissueOk.json, id: "bob" };
  const newRow = await w.artichokeDb.prepare("SELECT * FROM tokens WHERE token_id = ?").bind(creds3.token_id).first();
  assert.equal(newRow.sync_status, "full");
  assert.equal(w.seriesC.tokens.get(creds3.token_id), newRow.token_hash, "recovered series received the new hash");
  const flagCleared = await w.artichokeDb.prepare("SELECT enabled, cleared_at FROM recovery_flags WHERE scope='series' AND target='series-c'").first();
  assert.equal(flagCleared.enabled, 0);
  assert.ok(flagCleared.cleared_at > 0);

  // Next client request works across all series again.
  const afterRecovery = await dataCall(creds3, rid("after"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(afterRecovery.status, 200, afterRecovery.text);
  assert.equal(afterRecovery.json.degraded, false);
  const onCAfter = await dataCall(creds3, rid("onc-after"), { method: "GET", path: "/v1/storage/list" }, "series-c");
  assert.equal(onCAfter.status, 200, onCAfter.text);
});

test("recovery flag scopes: token-scoped flag and manual clear via admin API", async () => {
  w.seriesC.state.failing = true;
  const creds = { ...(await w.login("alice")).json, id: "alice" };
  assert.equal(creds.sync.status, "partial");
  const tokenFlag = await w.admin({ path: "/v1/admin/recovery", body: { scope: "token", target: creds.token_id, enabled: true } });
  assert.equal(tokenFlag.status, 200);
  const blocked = await dataCall(creds, rid("tokflag"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(blocked.status, 409);
  assert.equal(blocked.json.error.code, "token_reissue_required");

  // Manual clear through admin API (enabled:false) unblocks the degraded token (own series only).
  const cleared = await w.admin({ path: "/v1/admin/recovery", body: { scope: "token", target: creds.token_id, enabled: false } });
  assert.equal(cleared.status, 200);
  const allowed = await dataCall(creds, rid("tokflag2"), { method: "GET", path: "/v1/storage/list" });
  assert.equal(allowed.status, 200);
  assert.equal(allowed.json.degraded, true);

  const list = await w.admin({ method: "GET", path: "/v1/admin/recovery" });
  assert.equal(list.status, 200);
  assert.ok(list.json.flags.some((f) => f.scope === "token" && f.target === creds.token_id && f.enabled === 0));

  const info = await w.admin({ method: "GET", path: `/v1/admin/tokens/${creds.token_id}` });
  assert.equal(info.status, 200);
  assert.equal(info.json.token.has_ciphertext, true);
  assert.equal(info.json.token.token_ciphertext, undefined);
  assert.equal(info.json.token.key_check, undefined);
});
