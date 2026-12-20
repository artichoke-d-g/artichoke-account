#!/usr/bin/env node
// Production end-to-end check for the Artichoke Account central Worker + patched Sentaro series Worker.
//
// What it does (all against the live production URLs):
//   1. Creates a throw-away 0F8 test account on Sentaro via the existing /v1/accounts/register endpoint.
//   2. Logs in through the Artichoke central Worker (Sentaro /v1/artichoke/verify over HMAC) → token active.
//   3. Reads/writes the new Artichoke storage (/v1/storage/put|get|list) through Artichoke → plaintext path, encrypted value.
//   4. Writes a legacy 0F8 domain payload through the existing /v1/data endpoint, then runs POST /v1/migrate
//      through Artichoke → the series decrypts the existing 0F8 payload, returns it and mirrors it into artichoke_storage.
//   5. Confirms the legacy 0F8 GET /v1/data still decrypts the original payload (accounts.data untouched).
//   6. Logs out through Artichoke → token revoked on Artichoke and on the series.
//
// It never prints passwords, decrypt keys, tokens or admin secrets. The non-secret identifiers needed to
// clean up the throw-away account are written to scripts/.last-e2e-state.json (cleaned up separately).

import { randomBytes } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ART = process.env.ARTICHOKE_BASE_URL || "https://artichoke-account.artichoke-dg.workers.dev";
// Set SENTARO_BASE_URL to the Sentaro series Worker URL (not published in this repository).
const SENTARO = process.env.SENTARO_BASE_URL || "https://sentaro-series.example.workers.dev";
const ORIGIN = "https://search3958.github.io";

const steps = [];
function check(name, ok, detail) {
  steps.push({ name, ok: !!ok, ...(detail !== undefined ? { detail } : {}) });
  if (!ok) throw new Error(`check failed: ${name}`);
}

async function jfetch(url, { method = "GET", headers = {}, body } = {}) {
  const res = await fetch(url, {
    method,
    headers: { ...headers, ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { /* non-JSON */ }
  return { status: res.status, json, text };
}

const b64url = (bytes) => Buffer.from(bytes).toString("base64url");
const randHex = (n) => randomBytes(n).toString("hex");
const reqId = (prefix) => `${prefix}-${randHex(8)}`.slice(0, 60);

const id = (`zz-selftest-${randHex(3)}`).slice(0, 20);
const password = b64url(randomBytes(18)); // 24 chars, throw-away test account only
const state = { id, notePath: `selftest/${id}/note.txt`, migratedPath: `domains/${ORIGIN}`, tokenIds: [] };

try {
  // 1) Existing 0F8 register endpoint (unchanged worker logic)
  const reg = await jfetch(`${SENTARO}/v1/accounts/register`, {
    method: "POST", headers: { Origin: ORIGIN }, body: { id, password, name: "Artichoke selftest" },
  });
  check("existing 0F8 /v1/accounts/register works", reg.status === 201 && reg.json?.ok === true, { status: reg.status, code: reg.json?.error?.code });
  const o8Token = reg.json.token;
  const o8Sig = reg.json.signature;
  const dataAccessKey = reg.json.dataAccessKey;
  check("register issued token + dataAccessKey", typeof o8Token === "string" && typeof o8Sig === "string" && typeof dataAccessKey === "string");

  // 2) Artichoke login (6-step): Sentaro verifies via HMAC-signed /v1/artichoke/verify
  const login = await jfetch(`${ART}/v1/auth/login`, {
    method: "POST", headers: { Origin: ORIGIN }, body: { series_id: "sentaro", id, mode: "password", password },
  });
  check("Artichoke login via Sentaro HMAC verify (workers.dev subrequest)", login.status === 200 && login.json?.ok === true && !!login.json.token_id && !!login.json.decrypt_key,
    { status: login.status, code: login.json?.error?.code, sync: login.json?.sync?.status });
  check("login response: token not exposed, 72h lifetime, sync full", login.json.token === undefined && login.json.expires_at - login.json.issued_at === 72 * 3600 * 1000 && login.json.sync?.status === "full",
    { sync_status: login.json.sync?.status, failed_series: login.json.sync?.failed_series });
  const tokenId = login.json.token_id;
  state.tokenIds.push(tokenId);
  const decryptKey = login.json.decrypt_key;

  const authed = (request) => jfetch(`${ART}/v1/data`, {
    method: "POST", headers: { Origin: ORIGIN },
    body: { id, token_id: tokenId, decrypt_key: decryptKey, request_id: reqId("req"), request },
  });

  // 3) New Artichoke storage through Artichoke → Sentaro
  const noteValue = `selftest-value-${randHex(6)}`;
  const put = await authed({ method: "PUT", path: "/v1/storage/put", body: { path: state.notePath, value: noteValue } });
  check("new storage PUT via Artichoke", put.status === 200 && put.json?.ok === true && put.json?.response?.data?.stored === true,
    { status: put.status, series_status: put.json?.response?.status, code: put.json?.error?.code });
  const got = await authed({ method: "GET", path: "/v1/storage/get", query: { path: state.notePath } });
  check("new storage GET via Artichoke returns the value", got.status === 200 && got.json?.response?.data?.value === noteValue, { status: got.status });
  const listed = await authed({ method: "GET", path: "/v1/storage/list", body: { prefix: `selftest/${id}/` } });
  check("new storage LIST via Artichoke shows plaintext path metadata", listed.status === 200 && (listed.json?.response?.data?.items || []).some((x) => x.path === state.notePath),
    { status: listed.status, items: (listed.json?.response?.data?.items || []).length });

  // 4) Legacy 0F8 data (encrypted domain payload under accounts.data)
  const legacyItems = { "selftest-note": `legacy-value-${randHex(6)}`, hello: "world" };
  const legacyPut = await jfetch(`${SENTARO}/v1/data`, {
    method: "PUT",
    headers: { Origin: ORIGIN, Authorization: `Bearer ${o8Token}`, "X-OF8-Signature": o8Sig, "X-OF8-Data-Access-Key": dataAccessKey },
    body: { data: { v: 1, items: legacyItems } },
  });
  check("existing 0F8 PUT /v1/data still works", legacyPut.status === 200 && legacyPut.json?.ok === true, { status: legacyPut.status, code: legacyPut.json?.error?.code });

  const migrate = await authed({ method: "POST", path: "/v1/migrate", body: { password } });
  const mdata = migrate.json?.response?.data;
  check("POST /v1/migrate via Artichoke succeeds", migrate.status === 200 && migrate.json?.ok === true && mdata?.ok === true && mdata?.migrated === true,
    { status: migrate.status, series_status: migrate.json?.response?.status, code: mdata?.error?.code ?? migrate.json?.error?.code });
  check("migrate decrypted the legacy domain payload", mdata?.domains_count === 1 && JSON.stringify(mdata?.domains?.[ORIGIN]) === JSON.stringify({ v: 1, items: legacyItems }),
    { domains_count: mdata?.domains_count, skipped: (mdata?.skipped_legacy_keys || []).length, failed: (mdata?.failed_keys || []).length });
  check("migrate mirrored the payload into artichoke_storage", (mdata?.new_storage?.copied_paths || []).includes(state.migratedPath), { copied: mdata?.new_storage?.copied_paths });

  const migratedGet = await authed({ method: "GET", path: "/v1/storage/get", query: { path: state.migratedPath } });
  let migratedValue = null;
  try { migratedValue = JSON.parse(migratedGet.json?.response?.data?.value || "null"); } catch { migratedValue = null; }
  check("new storage serves the migrated copy", JSON.stringify(migratedValue) === JSON.stringify({ v: 1, items: legacyItems }), { status: migratedGet.status });

  const legacyGet = await jfetch(`${SENTARO}/v1/data`, {
    method: "GET",
    headers: { Origin: ORIGIN, Authorization: `Bearer ${o8Token}`, "X-OF8-Signature": o8Sig, "X-OF8-Data-Access-Key": dataAccessKey },
  });
  check("legacy accounts.data still decrypts unchanged via existing 0F8 GET /v1/data",
    legacyGet.status === 200 && legacyGet.json?.ok === true && JSON.stringify(legacyGet.json?.data) === JSON.stringify({ v: 1, items: legacyItems }),
    { status: legacyGet.status, code: legacyGet.json?.error?.code });

  // 5) Logout through Artichoke: revoke on Artichoke + series
  const logout = await jfetch(`${ART}/v1/auth/logout`, {
    method: "POST", headers: { Origin: ORIGIN }, body: { id, token_id: tokenId, decrypt_key: decryptKey },
  });
  check("Artichoke logout revokes the token on all series", logout.status === 200 && logout.json?.logged_out === true && logout.json?.already_invalid === false && logout.json?.all_series_revoked === true,
    { status: logout.status, series_results: logout.json?.series_results });

  const after = await authed({ method: "GET", path: "/v1/storage/list" });
  check("token rejected after logout", after.status === 401 && after.json?.error?.code === "token_revoked", { status: after.status, code: after.json?.error?.code });

  // Also revoke the temporary 0F8 token (issued by register) via the existing logout endpoint.
  const o8Logout = await jfetch(`${SENTARO}/v1/auth/logout`, { method: "POST", headers: { Origin: ORIGIN, Authorization: `Bearer ${o8Token}` } });
  check("existing 0F8 logout works", o8Logout.status === 200, { status: o8Logout.status });

  const outPath = resolve(dirname(fileURLToPath(import.meta.url)), ".last-e2e-state.json");
  await writeFile(outPath, JSON.stringify(state, null, 2), "utf8");
  console.log(JSON.stringify({ ok: true, testId: id, steps: steps.map((s) => ({ name: s.name, ok: s.ok })), stateFile: outPath }, null, 2));
} catch (err) {
  const outPath = resolve(dirname(fileURLToPath(import.meta.url)), ".last-e2e-state.json");
  await writeFile(outPath, JSON.stringify(state, null, 2), "utf8");
  console.log(JSON.stringify({ ok: false, testId: id, error: err instanceof Error ? err.message : String(err), steps, stateFile: outPath }, null, 2));
  process.exitCode = 1;
}
