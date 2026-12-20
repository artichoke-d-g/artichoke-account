// Artichoke privacy policy (/privacy) + terms/privacy consent records:
//   - GET /privacy: minimal Artichoke policy page (operator, data, storage, purpose, no third-party,
//     retention/deletion, revision date, contact, links to the series policies), strict CSP, no script.
//   - consent is recorded at login / registration / series bootstrap; /v1/sso/session reports it.
//   - an account without the current consent record is never treated as consented for SSO:
//     /v1/sso/issue and /v1/sso/exchange answer 403 consent_required, /v1/sso/check produces no
//     handoff code (redirect back with artichoke_sso_none=1&artichoke_sso_consent_required=1).
//   - /v1/account/consent reads (no agree) or records (agree:true) the consent of the logged-in
//     account; /v1/account/info reports it; account deletion removes the row.
//   - UI / client wiring: login page consent checks, account screen privacy link + consent button,
//     footer link, search3958 client-service consent gating.
import test, { before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { setupWorld, SENTARO_ORIGIN } from "./helpers/harness.mjs";
import { sha256Hex } from "../artichoke-worker/src/util.js";
import { POLICY_VERSION, PRIVACY_POLICY_PATH } from "../artichoke-worker/src/index.js";
import { ArtichokeClient, memoryStorage } from "../artichoke-sdk/artichoke-client.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(here, "..");
const read = (rel) => readFile(resolve(ROOT, rel), "utf8");

let w;
const BASE_TIME = Date.UTC(2026, 11, 21, 0, 0, 0);
const ART_ORIGIN = "https://artichoke-d-g.github.io";
const ART_PATH = `${ART_ORIGIN}/artichoke-account/`;

function ssoCookieFrom(res) {
  const cookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  const raw = cookies.find((c) => c.startsWith("artichoke_sso="));
  return raw ? (/^artichoke_sso=([^;]*)/.exec(raw)?.[1] || "") : "";
}

async function loginWithCookie(id, password = "password123") {
  const res = await w.artichoke({
    path: "/v1/auth/login", origin: SENTARO_ORIGIN,
    body: { series_id: "sentaro", id, mode: "password", password },
  });
  assert.equal(res.status, 200, res.text);
  return { res, cookie: ssoCookieFrom(res), creds: res.json };
}

function creds(issued) {
  return { id: issued.id, token_id: issued.token_id, decrypt_key: issued.decrypt_key };
}

async function consentRow(id) {
  return w.artichokeDb.prepare("SELECT * FROM consents WHERE user_id = ? LIMIT 1").bind(id).first();
}

async function dropConsent(id) {
  await w.artichokeDb.prepare("DELETE FROM consents WHERE user_id = ?").bind(id).run();
}

before(async () => {
  w = await setupWorld();
  await w.bootstrap({ accounts: ["alice", "bob", "carol", "dave"] });
});
after(async () => { await w.stop(); });
beforeEach(() => { w.setNow(BASE_TIME); });

// ---------------------------------------------------------------------------
// GET /privacy — Artichoke privacy policy page
// ---------------------------------------------------------------------------

test("GET /privacy: minimal Artichoke privacy policy with strict CSP and no scripts", async () => {
  const res = await w.artichoke({ method: "GET", path: PRIVACY_POLICY_PATH, origin: null });
  assert.equal(res.status, 200, res.text);
  assert.match(res.headers.get("content-type"), /text\/html; charset=utf-8/);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const csp = res.headers.get("content-security-policy");
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /connect-src 'none'/);
  assert.match(csp, /frame-ancestors 'self' https:\/\/artichoke-d-g\.github\.io https:\/\/search3958\.github\.io/);
  const html = res.text;
  // No script at all (no inline script, no external script, no event handler attributes).
  assert.ok(!/<script\b/i.test(html), "the privacy page must not contain scripts");
  assert.ok(!/\son[a-z]+\s*=/i.test(html), "the privacy page must not contain inline event handlers");
  // Content required by the brief.
  for (const needle of [
    "Artichoke プライバシーポリシー",
    "Artichoke Development Group",
    "アカウント ID（表示名）",
    "パスワードのハッシュ",
    "パスキー",
    "shadow ID",
    "ログイン状態のトークン",
    "Cloudflare Workers",
    "Cloudflare D1",
    "シングルサインオン（SSO）",
    "第三者に提供することはありません",
    "アカウントを削除すると",
    "各サービスの規約・プライバシーポリシー",
    "最終改定日: 2026年12月21日",
    `版: ${POLICY_VERSION}`,
  ]) {
    assert.ok(html.includes(needle), `privacy page must contain: ${needle}`);
  }
  // Links: series policies + contact form + account screen + back to login.
  assert.match(html, /href="https:\/\/search3958\.github\.io\/policies\/"/);
  assert.match(html, /href="https:\/\/sk-hub\.jp\/policies\/"/);
  assert.match(html, /href="https:\/\/docs\.google\.com\/forms\/d\/e\/[A-Za-z0-9_-]+\/viewform"/);
  assert.match(html, /href="https:\/\/artichoke-d-g\.github\.io\/artichoke-account\/"/);
  assert.match(html, /href="\/login"/);
  assert.match(html, /<link rel="canonical" href="https:\/\/artichoke-account\.artichoke-dg\.workers\.dev\/privacy">/);
  // The policy page is served like the other static pages (no Origin header required).
  const noOrigin = await w.artichoke({ method: "GET", path: "/privacy" });
  assert.equal(noOrigin.status, 200);
});

test("login page: explicit consent checkbox on both forms, privacy policy link, recorded notice", async () => {
  const page = await w.artichoke({ method: "GET", path: "/login" });
  assert.equal(page.status, 200);
  const html = page.text;
  assert.match(html, /<input id="login-consent" name="consent" type="checkbox">/);
  assert.match(html, /<input id="register-consent" name="consent" type="checkbox">/);
  assert.ok(!/id="(?:login|register)-consent"[^>]*\bchecked\b/.test(html), "consent boxes start unchecked");
  assert.match(html, /<a href="\/privacy" target="_blank" rel="noopener noreferrer">Artichoke プライバシーポリシー<\/a>/);
  assert.ok(!html.includes("同意したものと認識します"), "the implicit-agreement notice must be gone");
  assert.ok(html.includes("同意した日時は記録されます"));
  // Existing constraints still hold: no series wording/name on the login page.
  assert.ok(!html.includes("系列"));
  assert.ok(!html.includes("Sentaro"));
  assert.ok(!/\son[a-z]+\s*=/i.test(html));

  const js = await w.artichoke({ method: "GET", path: "/login.js" });
  assert.equal(js.status, 200);
  assert.match(js.text, /getElementById\("login-consent"\)/);
  assert.match(js.text, /getElementById\("register-consent"\)/);
  assert.match(js.text, /loginConsentInput\.checked/);
  assert.match(js.text, /registerConsentInput\.checked/);
  assert.match(js.text, /Artichoke プライバシーポリシーと利用規約への同意が必要です。/);
  assert.match(js.text, /withSeries\(\{ id: id, mode: mode, consent: true \}\)/);
  assert.match(js.text, /withSeries\(\{ id: id, password: password, consent: true \}\)/);
  // SDK copies stay in sync with the Worker-hosted pages.
  assert.equal(await read("artichoke-sdk/login.js"), js.text);
});

// ---------------------------------------------------------------------------
// Consent recording at login / registration / series bootstrap
// ---------------------------------------------------------------------------

test("login records consent (policy version, terms/privacy timestamps, series, source) and /v1/sso/session + /v1/passkeys/list report it", async () => {
  const { res, cookie } = await loginWithCookie("alice");
  assert.equal(res.status, 200);

  const row = await consentRow("alice");
  assert.ok(row, "login must create the consents row");
  assert.equal(row.policy_version, POLICY_VERSION);
  assert.equal(row.series_id, "sentaro");
  assert.equal(row.terms_agreed_at, BASE_TIME);
  assert.equal(row.privacy_agreed_at, BASE_TIME);
  assert.equal(row.source, "login");
  assert.equal(row.created_at, BASE_TIME);
  assert.equal(row.updated_at, BASE_TIME);

  const session = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${cookie}` } });
  assert.equal(session.json.authenticated, true);
  assert.equal(session.json.consent.agreed, true);
  assert.equal(session.json.consent.policy_version, POLICY_VERSION);
  assert.equal(session.json.consent.agreed_at, BASE_TIME);
  assert.equal(session.json.consent.terms_agreed_at, BASE_TIME);
  assert.equal(session.json.consent.privacy_agreed_at, BASE_TIME);
  // Existing fields are unchanged.
  assert.equal(session.json.form_bootstrap, true);
  assert.equal(session.json.id, "alice");

  // Anonymous /v1/sso/session reports consent.agreed=false.
  const anon = await w.artichoke({ method: "GET", path: "/v1/sso/session" });
  assert.equal(anon.json.authenticated, false);
  assert.equal(anon.json.consent.agreed, false);
  assert.equal(anon.json.consent.current_policy_version, POLICY_VERSION);

  // /v1/passkeys/list carries the consent status for device-credential checks.
  const pk = await w.artichoke({ path: "/v1/passkeys/list", origin: SENTARO_ORIGIN, body: creds(res.json) });
  assert.equal(pk.status, 200, pk.text);
  assert.equal(pk.json.consent.agreed, true);
  assert.equal(pk.json.consent.policy_version, POLICY_VERSION);
});

test("registration records consent (source register) and the new account can use SSO right away", async () => {
  const reg = await w.artichoke({
    path: "/v1/auth/register", origin: SENTARO_ORIGIN,
    body: { series_id: "sentaro", id: "consentnew", password: "password123" },
  });
  assert.equal(reg.status, 201, reg.text);
  const row = await consentRow("consentnew");
  assert.ok(row);
  assert.equal(row.policy_version, POLICY_VERSION);
  assert.equal(row.series_id, "sentaro");
  assert.equal(row.source, "register");
  assert.equal(row.terms_agreed_at, BASE_TIME);
  assert.equal(row.privacy_agreed_at, BASE_TIME);

  const cookie = ssoCookieFrom(reg);
  const issue = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${cookie}` }, body: {} });
  assert.equal(issue.status, 200, issue.text);
});

// ---------------------------------------------------------------------------
// An account without a current consent record is NOT treated as consented
// ---------------------------------------------------------------------------

test("unconsented account: /v1/sso/session says agreed:false, /v1/sso/issue refuses 403 consent_required, /v1/sso/check issues no handoff code", async () => {
  const { cookie } = await loginWithCookie("bob");
  await dropConsent("bob"); // e.g. an account that logged in before the consent record existed

  const session = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${cookie}` } });
  assert.equal(session.json.authenticated, true, "the SSO session itself still describes the account");
  assert.equal(session.json.consent.agreed, false);
  assert.equal(session.json.consent.policy_version, null);
  assert.equal(session.json.consent.current_policy_version, POLICY_VERSION);

  const issue = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${cookie}` }, body: {} });
  assert.equal(issue.status, 403, issue.text);
  assert.equal(issue.json.error.code, "consent_required");
  assert.equal(issue.json.error.consent.agreed, false);

  const countBefore = (await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM sso_handoff_codes").first()).n;
  const qs = new URLSearchParams({ return_to: ART_PATH, state: "state-consent-1" });
  const check = await w.artichoke({ method: "GET", path: `/v1/sso/check?${qs.toString()}`, headers: { Cookie: `artichoke_sso=${cookie}` } });
  assert.equal(check.status, 302);
  const loc = new URL(check.headers.get("location"));
  const frag = new URLSearchParams(loc.hash.replace(/^#/, ""));
  assert.equal(frag.get("artichoke_sso_none"), "1");
  assert.equal(frag.get("artichoke_sso_consent_required"), "1");
  assert.equal(frag.get("state"), "state-consent-1");
  assert.equal(frag.get("artichoke_sso_code"), null, "no handoff code may be issued for an unconsented account");
  assert.equal((await w.artichokeDb.prepare("SELECT COUNT(*) AS n FROM sso_handoff_codes").first()).n, countBefore);

  // Even if a handoff code row existed, /v1/sso/exchange refuses it and consumes it.
  const code = "C".repeat(43);
  const sessionRow = await w.artichokeDb.prepare("SELECT * FROM sso_sessions WHERE user_id = ? LIMIT 1").bind("bob").first();
  await w.artichokeDb.prepare(
    "INSERT INTO sso_handoff_codes (code_hash, sso_session_id, target_origin, state, created_at, expires_at, used_at) VALUES (?,?,?,?,?,?,NULL)"
  ).bind(await sha256Hex(code), sessionRow.session_id, ART_ORIGIN, "state-x", w.clock.now, w.clock.now + 30_000).run();
  const ex = await w.artichoke({ path: "/v1/sso/exchange", origin: ART_ORIGIN, body: { code } });
  assert.equal(ex.status, 403, ex.text);
  assert.equal(ex.json.error.code, "consent_required");
  const used = await w.artichokeDb.prepare("SELECT used_at FROM sso_handoff_codes WHERE code_hash = ?").bind(await sha256Hex(code)).first();
  assert.ok(used && used.used_at, "the refused handoff code is consumed");

  // Logging in again (new login) records the consent and SSO works again.
  const relog = await loginWithCookie("bob");
  const issue2 = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${relog.cookie}` }, body: {} });
  assert.equal(issue2.status, 200, issue2.text);
});

test("consent with an older policy version counts as not agreed until it is recorded again", async () => {
  const { cookie } = await loginWithCookie("carol");
  await w.artichokeDb.prepare("UPDATE consents SET policy_version = ?, terms_agreed_at = ?, privacy_agreed_at = ? WHERE user_id = ?")
    .bind("2000-01-01", BASE_TIME - 1000, BASE_TIME - 1000, "carol").run();

  const session = await w.artichoke({ method: "GET", path: "/v1/sso/session", headers: { Cookie: `artichoke_sso=${cookie}` } });
  assert.equal(session.json.consent.agreed, false);
  assert.equal(session.json.consent.policy_version, "2000-01-01");
  assert.equal(session.json.consent.terms_agreed_at, null);
  const issue = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${cookie}` }, body: {} });
  assert.equal(issue.status, 403);
  assert.equal(issue.json.error.code, "consent_required");

  // Next login refreshes the consent row to the current version.
  await loginWithCookie("carol");
  const row = await consentRow("carol");
  assert.equal(row.policy_version, POLICY_VERSION);
  assert.equal(row.terms_agreed_at, BASE_TIME);
  assert.equal(row.privacy_agreed_at, BASE_TIME);
});

// ---------------------------------------------------------------------------
// Explicit consent from the account screen (/v1/account/consent)
// ---------------------------------------------------------------------------

test("POST /v1/account/consent: read (no agree) then record (agree:true) from the account screen; /v1/account/info reports it", async () => {
  const { res, cookie } = await loginWithCookie("dave");
  const auth = { origin: SENTARO_ORIGIN, ...creds(res.json) };
  await dropConsent("dave");

  // Requires valid token credentials.
  const bad = await w.artichoke({ path: "/v1/account/consent", origin: SENTARO_ORIGIN, body: { ...auth, agree: true, decrypt_key: "Z".repeat(43) } });
  assert.equal(bad.status, 401);

  const read = await w.artichoke({ path: "/v1/account/consent", ...auth, body: creds(res.json) });
  assert.equal(read.status, 200, read.text);
  assert.equal(read.json.consent.agreed, false);
  assert.match(read.json.privacy_policy_url, /\/privacy$/);
  assert.equal(await consentRow("dave"), null, "reading must not record consent");

  w.setNow(BASE_TIME + 60_000);
  const agree = await w.artichoke({ path: "/v1/account/consent", ...auth, body: { ...creds(res.json), agree: true } });
  assert.equal(agree.status, 200, agree.text);
  assert.equal(agree.json.consent.agreed, true);
  assert.equal(agree.json.consent.policy_version, POLICY_VERSION);
  assert.equal(agree.json.consent.agreed_at, BASE_TIME + 60_000);
  assert.equal(agree.json.consent.source, "admin");

  const row = await consentRow("dave");
  assert.ok(row);
  assert.equal(row.policy_version, POLICY_VERSION);
  assert.equal(row.terms_agreed_at, BASE_TIME + 60_000);
  assert.equal(row.privacy_agreed_at, BASE_TIME + 60_000);
  assert.equal(row.series_id, "sentaro");
  assert.equal(row.source, "admin");

  // /v1/account/info reports the consent status.
  const info = await w.artichoke({ path: "/v1/account/info", ...auth, body: creds(res.json) });
  assert.equal(info.status, 200, info.text);
  assert.equal(info.json.consent.agreed, true);
  assert.equal(info.json.consent.agreed_at, BASE_TIME + 60_000);

  // SSO is allowed again right after the record.
  const issue = await w.artichoke({ path: "/v1/sso/issue", origin: SENTARO_ORIGIN, headers: { Cookie: `artichoke_sso=${cookie}` }, body: {} });
  assert.equal(issue.status, 200, issue.text);

  // The audit row records the event without any credential material.
  const audit = await w.artichokeDb.prepare("SELECT detail FROM audit_log WHERE event = 'account.consent_recorded' AND user_id = ? ORDER BY id DESC LIMIT 1").bind("dave").first();
  assert.ok(audit);
  assert.ok(!audit.detail.includes("password"));
  assert.ok(!audit.detail.includes(res.json.decrypt_key));
});

test("account deletion removes the consent record together with the other rows", async () => {
  const reg = await w.artichoke({
    path: "/v1/auth/register", origin: SENTARO_ORIGIN,
    body: { series_id: "sentaro", id: "consentdel", password: "password123" },
  });
  assert.equal(reg.status, 201, reg.text);
  assert.ok(await consentRow("consentdel"));

  const del = await w.artichoke({
    path: "/v1/account/delete", origin: SENTARO_ORIGIN,
    body: { ...creds(reg.json), password: "password123" },
  });
  assert.equal(del.status, 200, del.text);
  assert.equal(del.json.deleted, true);
  assert.equal(await consentRow("consentdel"), null);
});

test("series bootstrap (SK connect) records consent, so the central SSO session is usable there too", async () => {
  const { randomBytes } = await import("node:crypto");
  const { hmacHex } = await import("../artichoke-worker/src/util.js");
  const SK_ORIGIN = "https://artichoke.sk-hub.jp";
  const SK_SECRET = "K".repeat(48);
  const prevOrigins = w.artichokeEnv.ALLOWED_ORIGINS;
  w.artichokeEnv.ALLOWED_ORIGINS = `${prevOrigins},https://artichoke.sk-hub.jp,https://sk-hub.jp,https://account.sk-hub.jp`;
  w.artichokeEnv.SERIES_SECRET_SK = SK_SECRET;
  try {
    const seriesRes = await w.admin({ path: "/v1/admin/series", body: { series_id: "sk", name: "SK", base_url: "https://sk.example", secret_env: "SERIES_SECRET_SK" } });
    assert.equal(seriesRes.status, 201, seriesRes.text);
    const id = "sk_consent01";
    const nowSec = Math.floor(w.clock.now / 1000);
    const payload = { series_id: "sk", id, sub: "fb-consent01", iat: nowSec, exp: nowSec + 60, nonce: randomBytes(18).toString("base64url") };
    const p64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
    const grant = `${p64}.${Buffer.from(await hmacHex(SK_SECRET, p64), "hex").toString("base64url")}`;
    const res = await w.artichoke({ path: "/v1/sso/bootstrap", origin: SK_ORIGIN, body: { series_id: "sk", id, grant } });
    assert.equal(res.status, 200, res.text);
    const row = await consentRow(id);
    assert.ok(row, "series bootstrap records the consent row");
    assert.equal(row.policy_version, POLICY_VERSION);
    assert.equal(row.series_id, "sk");
    assert.equal(row.source, "series-connect");
    assert.equal(row.terms_agreed_at, BASE_TIME);
    assert.equal(row.privacy_agreed_at, BASE_TIME);
    const cookie = ssoCookieFrom(res);
    assert.ok(cookie);
    const issue = await w.artichoke({ path: "/v1/sso/issue", origin: SK_ORIGIN, headers: { Cookie: `artichoke_sso=${cookie}` }, body: {} });
    assert.equal(issue.status, 200, issue.text);
  } finally {
    await w.artichokeDb.prepare("UPDATE series SET enabled = 0 WHERE series_id = 'sk'").run();
    w.artichokeEnv.ALLOWED_ORIGINS = prevOrigins;
    delete w.artichokeEnv.SERIES_SECRET_SK;
  }
});

// ---------------------------------------------------------------------------
// SDK + UI wiring
// ---------------------------------------------------------------------------

test("SDK: getConsent / recordConsent call /v1/account/consent; ensureSilentSSO does not redirect on consent_required; completeSSORedirect reports consent_required", async () => {
  const ctx = () => ({ waitUntil() {}, passThroughOnException() {} });
  const fetchImpl = async (url, init) => {
    const u = new URL(url);
    if (u.host !== "artichoke.example") throw new TypeError("fetch failed: unknown host");
    return w.artichokeWorker.fetch(new Request(url, init), w.artichokeEnv, ctx());
  };
  const client = new ArtichokeClient({ baseUrl: "https://artichoke.example", seriesId: "sentaro", storage: memoryStorage(), now: () => w.clock.now, fetchImpl });
  const login = await w.artichoke({ path: "/v1/auth/login", origin: SENTARO_ORIGIN, body: { series_id: "sentaro", id: "alice", mode: "password", password: "password123" } });
  assert.equal(login.status, 200);
  client.saveCredentials({ id: login.json.id, series_id: login.json.series_id, token_id: login.json.token_id, decrypt_key: login.json.decrypt_key, issued_at: login.json.issued_at, expires_at: login.json.expires_at, renew_after: login.json.renew_after });

  const got = await client.getConsent();
  assert.equal(got.ok, true);
  assert.equal(got.consent.agreed, true);
  await dropConsent("alice");
  const got2 = await client.getConsent();
  assert.equal(got2.consent.agreed, false);
  const rec = await client.recordConsent();
  assert.equal(rec.consent.agreed, true);
  assert.equal(rec.consent.source, "admin");

  // ensureSilentSSO: trySilentSSO fails with consent_required → no redirect.
  const sdkSrc = await read("artichoke-sdk/artichoke-client.js");
  assert.match(sdkSrc, /async getConsent\(\)/);
  assert.match(sdkSrc, /async recordConsent\(\)/);
  assert.match(sdkSrc, /\/v1\/account\/consent/);
  assert.match(sdkSrc, /silent\.reason === "consent_required"/);
  assert.match(sdkSrc, /artichoke_sso_consent_required/);
  // completeSSORedirect with ?#artichoke_sso_none=1&artichoke_sso_consent_required=1 returns consent_required.
  let assigned = null;
  const loc = { hash: "#artichoke_sso_none=1&artichoke_sso_consent_required=1&state=st1", pathname: "/x", search: "" };
  const fakeWin = {
    location: loc,
    history: { replaceState() {} },
    sessionStorage: memoryStorage(),
    addEventListener() {}, removeEventListener() {},
  };
  const c2 = new ArtichokeClient({ baseUrl: "https://artichoke.example", seriesId: "sentaro", storage: memoryStorage(), fetchImpl, windowRef: fakeWin, now: () => w.clock.now });
  c2._writeSsoRedirectRecord({ v: 1, state: "st1", at: w.clock.now });
  const done = await c2.completeSSORedirect();
  assert.equal(done.handled, true);
  assert.equal(done.ok, false);
  assert.equal(done.reason, "consent_required");
  void assigned;
});

test("account screen UI: Artichoke privacy link, consent status/button, footer link and Wren/host wiring", async () => {
  const ui = await read("app/main.ui");
  const wren = await read("app/logic.wren");
  const host = await read("host.js");

  // Privacy card + gate link point at the single Artichoke policy URL through Wren openPrivacy.
  assert.match(ui, /<button id="policyArtichokeBtn"[^>]*on-click="openPrivacy">Artichoke のプライバシーポリシーを見る<\/button>/);
  assert.match(ui, /<button id="gatePolicyArtichoke"[^>]*on-click="openPrivacy">Artichoke のプライバシーポリシー<\/button>/);
  assert.match(ui, /<text id="consentStatus" bind="consentStatus" size="13"><\/text>/);
  assert.match(ui, /<button id="consentAgreeBtn" variant="filled" size="m" on-click="agreeConsent">利用規約とプライバシーポリシーに同意する<\/button>/);
  assert.ok(!ui.includes("系列"), "visible account-screen text must not use 系列");
  assert.match(wren, /openPrivacy\(\) \{\s*Location\.open\("https:\/\/artichoke-account\.artichoke-dg\.workers\.dev\/privacy", true\)\s*\}/);
  assert.match(wren, /agreeConsent\(\) \{/);
  assert.match(wren, /bridgeCall\("consentagree", "", "onConsentResult", "onConsentError"\)/);
  assert.match(wren, /if \(m\["consentAgreed"\] == "1"\) \{[\s\S]*?UI\.hide\("consentAgreeBtn"\)/);
  assert.match(wren, /UI\.show\("consentAgreeBtn"\)/);

  assert.match(host, /const PRIVACY_POLICY_URL = `\$\{WORKER_BASE_URL\}\/privacy`;/);
  assert.match(host, /\{ label: "Artichoke プライバシーポリシー", href: PRIVACY_POLICY_URL \}/);
  assert.match(host, /function consentLines\(consent\)/);
  assert.match(host, /line\("consentAgreed", agreed \? "1" : "0"\)/);
  assert.match(host, /同意済み（\$\{when\}）/);
  assert.match(host, /利用規約とプライバシーポリシーへの同意が必要です。/);
  assert.match(host, /async function opAgreeConsent\(\)/);
  assert.match(host, /client\.recordConsent\(\)/);
  assert.match(host, /if \(op === "consentagree"\) return await opAgreeConsent\(\);/);
  assert.match(host, /return okLines\(\[\.\.\.base, \.\.\.consentLines\(res && res\.consent\)\]\);/);
});

test("search3958 client-service.js: consent gating stops silent SSO / redirect / auto-link for unconsented accounts", async () => {
  const src = await readFile(resolve(ROOT, "../repos/search3958.github.io/frameworks/client-service.js"), "utf8").catch(() => null);
  if (!src) return; // client-service lives in the other repository when checked out separately
  assert.match(src, /consent: consentInfoOf\(data && data\.consent\)/);
  assert.match(src, /function consentAgreedOf\(sso\)/);
  assert.match(src, /async function fetchArtichokeConsent\(creds\)/);
  assert.match(src, /\/v1\/account\/consent/);
  assert.match(src, /if \(sso\.authenticated === true && !consentAgreedOf\(sso\)\) \{[\s\S]*?silent = \{ ok: false, reason: "consent_required" \}/);
  assert.match(src, /clientLog\("sso_skipped_consent_required"/);
  assert.match(src, /clientLog\("silent_sso_skipped_consent_required"/);
  assert.match(src, /if \(!syncConsentOk\) \{[\s\S]*?clientLog\("auto_link_skipped_consent_required"/);
  assert.match(src, /clientLog\("artichoke_recover_skipped_consent_required"/);
  // No redirect for consent_required (not part of canRedirect).
  const canRedirectLine = src.split("\n").find((l) => l.includes("const canRedirect"));
  assert.ok(canRedirectLine && !canRedirectLine.includes("consent_required"));
});
