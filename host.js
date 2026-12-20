// Artichoke Account — アカウント管理画面のホスト側（薄い接着コード）
//
// 画面は mosaicboard v5（共有エンジン: https://search3958.github.io/frameworks/mosaicboard/v5/）が描き、
// 表示状態と操作の流れは Wren（./app/logic.wren）が持つ。このファイルは Wren から
// HTTP.get("__bridge__/<op>") で呼ばれる同じページ内のブリッジとして、Artichoke SDK で
// 実際の認証・パスキー・データの引き継ぎ・ログアウトを行う。
//
// この画面（一般向け）には token_id や復号キー、同期状態、エラーコードなどの内部情報を
// 渡さない・表示しない。詳しい情報は ./developer.html にある。

import { ArtichokeClient } from "./artichoke-sdk/artichoke-client.js";

const WORKER_BASE_URL = "https://artichoke-account.artichoke-dg.workers.dev";
const ENGINE_URL = "https://search3958.github.io/frameworks/mosaicboard/v5/web/app.js";
const APP_MANIFEST = "./app/manifest.json";

// 以前のアカウント管理画面が使っていた保存先（series 固定のクライアント）。ログイン状態を引き継ぐ。
const LEGACY_STORAGE_KEY = "artichoke.v1.sentaro.credentials";

// 系列を指定しない共通クライアント。ログイン画面にも系列は表示されず、Worker が
// 有効な全系列から該当アカウントの系列を自動で判定する。
const client = new ArtichokeClient({ baseUrl: WORKER_BASE_URL, seriesId: null });

function adoptLegacySession() {
  try {
    if (client.loadCredentials()) return;
    const raw = localStorage.getItem(LEGACY_STORAGE_KEY);
    if (!raw) return;
    const creds = JSON.parse(raw);
    if (creds && typeof creds.id === "string" && typeof creds.token_id === "string" && typeof creds.decrypt_key === "string") {
      client.saveCredentials(creds);
    }
  } catch { /* localStorage unavailable: stay logged out */ }
}

// ---------- bridge protocol (line based; Wren has no JSON parser) ----------

const clean = (value) => String(value ?? "").replace(/[\t\r\n]+/g, " ").trim();
const line = (key, value) => `${key}\t${clean(value)}`;
const okLines = (lines) => ["ok", ...lines].join("\n");
const failLines = (message, extra = []) => ["error", clean(message), ...extra].join("\n");

function initialOf(id) {
  const chars = Array.from(String(id || "").trim());
  return chars.length ? chars[0].toUpperCase() : "A";
}

function sessionLines(extra = []) {
  const creds = client.loadCredentials();
  if (!creds || !client.isLoggedIn()) return okLines([line("logged", "0"), ...extra]);
  return okLines([
    line("logged", "1"),
    line("id", creds.id),
    line("initial", initialOf(creds.id)),
    line("loginMode", creds.login_mode || "password"),
    ...extra,
  ]);
}

const AUTH_CODES = new Set(["token_revoked", "token_expired", "invalid_token", "token_rejected", "invalid_decrypt_key", "not_logged_in"]);
function isAuthFailure(err) {
  return !!(err && (err.needRelogin || AUTH_CODES.has(err.code)));
}
function authFailure() {
  client.clearCredentials();
  return failLines("ログインの有効期限が切れました。もう一度ログインしてください。", [line("auth", "1")]);
}

const GENERIC = "処理を完了できませんでした。時間をおいてもう一度お試しください。";

function friendlyError(err, { passwordMessage = null } = {}) {
  const code = err && err.code;
  if (code === "invalid_credentials") return "ID またはパスワードが正しくありません。";
  if (code === "id_exists") return "この ID はすでに登録されています。";
  if (code === "invalid_id") return "ID の形式が正しくありません。";
  if (code === "invalid_password") return passwordMessage || "パスワードは 8 文字以上で入力してください。";
  if (code === "popup_blocked") return "ポップアップがブロックされました。ブラウザの設定で、このサイトのポップアップを許可してください。";
  if (code === "login_ui_timeout") return "ログインの画面が閉じられました。もう一度お試しください。";
  if (code === "logout_ui_timeout") return "ログアウトの確認がタイムアウトしました。もう一度お試しください。";
  if (code === "series_unavailable" || code === "series_verification_error" || code === "series_registration_failed" || code === "series_sync_incomplete") {
    return "ただいまサービスに接続できません。時間をおいてもう一度お試しください。";
  }
  if (code === "request_timeout" || (err && err.name === "TypeError")) return "通信に失敗しました。時間をおいてもう一度お試しください。";
  return GENERIC;
}

function formatDate(ms) {
  const value = Number(ms);
  if (!Number.isFinite(value) || value <= 0) return "";
  try {
    return new Intl.DateTimeFormat("ja-JP", { year: "numeric", month: "numeric", day: "numeric" }).format(new Date(value));
  } catch {
    return new Date(value).toLocaleDateString();
  }
}

/** Current value of a mosaicboard state key (typed into an input and synced by the runtime). */
function stateValue(key) {
  try {
    const runtime = window.mosaicboard && window.mosaicboard.runtime;
    if (!runtime || !runtime.state) return "";
    const value = runtime.state.get(key);
    return value === undefined || value === null ? "" : String(value);
  } catch { return ""; }
}

// ---------- bridge operations ----------

async function opLogin(params) {
  if (client.isLoggedIn()) return sessionLines();
  const tab = params.get("tab") === "register" ? "register" : "login";
  try {
    // A valid central SSO session signs in without any input (no popup at all).
    if (tab === "login") {
      const sso = await client.trySilentSSO();
      if (sso && sso.ok) return sessionLines([line("cancelled", "0")]);
    }
    // The Worker-hosted /login screen (login / register tabs, password / passkey — 2 choices).
    // No series is shown or sent; the Worker auto-detects the account's series.
    const res = await client.loginWithUI({ mode: "popup", loginMode: "password", tab });
    if (!res || res.cancelled) return okLines([line("logged", "0"), line("cancelled", "1")]);
    return sessionLines([line("cancelled", "0")]);
  } catch (err) {
    return failLines(friendlyError(err));
  }
}

async function opPasskeys() {
  if (!client.isLoggedIn()) return authFailure();
  try {
    const list = await client.listPasskeys();
    const lines = [line("count", list.length)];
    for (const pk of list) {
      const label = typeof pk.label === "string" && pk.label.trim() ? pk.label.trim() : "パスキー";
      const created = formatDate(pk.created_at);
      // 一般向けの一覧では名前と登録日だけを見せる（最終使用日時などは詳細・開発者向けページで確認）。
      const caption = created ? `登録 ${created}` : "登録済み";
      // item <label> <created> <caption>
      lines.push(`item\t${clean(label)}\t${clean(created)}\t${clean(caption)}`);
    }
    return okLines(lines);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    return failLines(GENERIC);
  }
}

async function opAddPasskey() {
  if (!client.isLoggedIn()) return authFailure();
  const label = stateValue("passkeyLabel").trim().slice(0, 80);
  try {
    await client.registerPasskey(label ? { label } : {});
    return okLines([line("message", "パスキーを登録しました。")]);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    if (err && err.name === "NotAllowedError") return failLines("パスキーの作成がキャンセルされたか、この端末ではパスキーを使えません。");
    if (err && err.name === "InvalidStateError") return failLines("この端末のパスキーはすでに登録されています。");
    if (err && err.name === "SecurityError") return failLines("このブラウザまたはこのページではパスキーを使えません。");
    return failLines(GENERIC);
  }
}

async function opLogout() {
  if (!client.isLoggedIn()) {
    client.clearCredentials();
    return okLines([line("logged", "0"), line("cancelled", "0")]);
  }
  try {
    const res = await client.logout({ mode: "popup" });
    if (res && res.cancelled) return okLines([line("logged", "1"), line("cancelled", "1")]);
    client.clearCredentials();
    return okLines([line("logged", "0"), line("cancelled", "0")]);
  } catch (err) {
    if (err && ["token_revoked", "token_expired", "invalid_token", "invalid_decrypt_key"].includes(err.code)) {
      client.clearCredentials();
      return okLines([line("logged", "0"), line("cancelled", "0")]);
    }
    return failLines(friendlyError(err));
  }
}

// ---------- bridge entry ----------

const BRIDGE_MARK = "/__bridge__/";
async function bridgeGet(url) {
  let op = "";
  let params = new URLSearchParams();
  try {
    const parsed = new URL(url, window.location.href);
    const at = parsed.pathname.indexOf(BRIDGE_MARK);
    if (at < 0) return failLines(GENERIC);
    op = parsed.pathname.slice(at + BRIDGE_MARK.length);
    params = parsed.searchParams;
  } catch {
    return failLines(GENERIC);
  }
  try {
    if (op === "status") return sessionLines();
    if (op === "login") return await opLogin(params);
    if (op === "passkeys") return await opPasskeys();
    if (op === "addPasskey") return await opAddPasskey();
    if (op === "logout") return await opLogout();
    return failLines(GENERIC);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    return failLines(GENERIC);
  }
}

// ---------- mosaicboard boot ----------

// 端末に残っている資格情報は、別のオリジン（例: Sentaro 側のログアウト）で失効している
// ことがある。読み取り専用 API で 1 回だけ確認し、認証エラーなら消してログアウト表示に戻す。
// 通信できないだけのときは端末のログインを保つ。
async function verifyLocalSession() {
  try {
    await client.listPasskeys();
    return true;
  } catch (err) {
    if (isAuthFailure(err)) {
      client.clearCredentials();
      return false;
    }
    return true;
  }
}

// ---------- Safari/ITP-safe SSO: consume the redirect result at page start ----------

// When the background fetch cannot see the artichoke_sso cookie (Safari / ITP), ensureSilentSSO()
// sends this page through the Worker's top-level /v1/sso/check and back with the result in the URL
// fragment (#artichoke_sso_code=... / #artichoke_sso_none=1). completeSSORedirect() strips that
// fragment synchronously and exchanges the single-use code for this device's credentials.
// Start it immediately so the fragment never lingers in the address bar.
const ssoRedirectDone = client.completeSSORedirect().catch(() => ({ ok: false, handled: false, reason: "unavailable" }));

const SESSION_EXPIRED_MESSAGE = "ログインの有効期限が切れました。もう一度ログインしてください。";

function whenVisible(fn) {
  if (typeof document === "undefined" || typeof document.addEventListener !== "function") return;
  document.addEventListener("visibilitychange", () => {
    if (typeof document.visibilityState === "string" && document.visibilityState !== "visible") return;
    fn();
  });
}

let started = false;

function onReady(event) {
  if (started) return;
  const mb = (event && event.detail) || window.mosaicboard;
  if (!mb || !mb.runtime || !mb.engine) return;
  started = true;
  const runtime = mb.runtime;

  // Wren の HTTP.get("__bridge__/...") はこのページの中で bridgeGet が答える。
  const original = runtime.httpClient;
  runtime.httpClient = {
    get(url) {
      if (typeof url === "string" && url.includes(BRIDGE_MARK)) return bridgeGet(url);
      return original.get(url);
    },
  };

  const apply = (message = "") => {
    try {
      const extra = message ? [line("message", message)] : [];
      runtime.engine.callAppWithString("applySession", sessionLines(extra), runtime.wrenFile || "logic.wren");
    } catch { /* the app still starts in its logged-out state */ }
  };
  const reveal = () => requestAnimationFrame(() => document.documentElement.setAttribute("data-mb-ready", "1"));
  let revealed = false;
  const revealOnce = () => { if (!revealed) { revealed = true; reveal(); } };

  const boot = async () => {
    // Wait for the redirect fragment (if any) to be consumed and credentials saved.
    await ssoRedirectDone;

    if (client.isLoggedIn()) {
      const timer = setTimeout(() => { apply(); revealOnce(); }, 1500);
      try {
        const ok = await verifyLocalSession();
        clearTimeout(timer);
        if (ok) {
          apply();
          revealOnce();
          return;
        }
        // The stored device session was revoked (e.g. a logout on another origin). Try the central
        // SSO session once more — background fetch first, then the top-level redirect where needed.
        const sso = await client.ensureSilentSSO();
        if (sso && sso.ok) { apply(); revealOnce(); return; }
        if (sso && sso.redirecting) { setTimeout(revealOnce, 2500); return; }
        apply(SESSION_EXPIRED_MESSAGE);
        revealOnce();
        return;
      } catch {
        clearTimeout(timer);
        apply();
        revealOnce();
        return;
      }
    }

    // No local credentials yet: a valid central SSO session signs in without any input.
    // Fast background fetch first (trySilentSSO); in Safari/ITP, where the cookie is blocked for
    // fetch(), ensureSilentSSO() falls back to ONE top-level /v1/sso/check roundtrip.
    apply();
    const timer = setTimeout(revealOnce, 2500);
    try {
      const res = await client.ensureSilentSSO();
      clearTimeout(timer);
      if (res && res.ok) { apply(); revealOnce(); return; }
      if (res && res.redirecting) {
        // Navigating to the Worker origin now; reveal the gate only if that navigation does not happen.
        setTimeout(revealOnce, 2500);
        return;
      }
      revealOnce();
    } catch {
      clearTimeout(timer);
      apply();
      revealOnce();
    }
  };
  boot();

  // Tab resume: reflect a logout done on another origin, or pick up a login done elsewhere.
  let visibilityBusy = false;
  whenVisible(() => {
    if (visibilityBusy || !started) return;
    visibilityBusy = true;
    (async () => {
      try {
        if (client.isLoggedIn()) {
          const ok = await verifyLocalSession();
          if (!ok) apply(SESSION_EXPIRED_MESSAGE);
          return;
        }
        const sso = await client.trySilentSSO().catch(() => null);
        if (sso && sso.ok) apply();
      } finally {
        visibilityBusy = false;
      }
    })();
  });
}

adoptLegacySession();

window.addEventListener("mosaicboard:ready", onReady);

import(`${ENGINE_URL}?app=${encodeURIComponent(APP_MANIFEST)}`).then(() => {
  // app.js reports a fatal boot error on window.mosaicboard instead of the ready event.
  if (window.mosaicboard && window.mosaicboard.fatalError) {
    document.documentElement.setAttribute("data-mb-ready", "1");
  }
}).catch(() => {
  document.documentElement.setAttribute("data-mb-ready", "1");
});
