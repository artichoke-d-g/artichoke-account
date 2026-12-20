// Artichoke Account — アカウント管理画面のホスト側（薄い接着コード）
//
// 画面は mosaicboard v5（共有エンジン: https://search3958.github.io/frameworks/mosaicboard/v5/）が描き、
// 表示状態と操作の流れは Wren（./app/logic.wren）が持つ。このファイルは Wren から
// HTTP.get("__bridge__/<op>") で呼ばれる同じページ内のブリッジとして、Artichoke SDK で
// 実際の認証・パスキー・データの引き継ぎ・ログアウトを行う。
//
// この画面（一般向け）には token_id や復号キー、同期状態、エラーコードなどの内部情報を
// 渡さない・表示しない。詳しい情報は同じアプリの「詳細・開発者向け」画面
// （app/developer.ui・fullscreen 遷移）にだけ渡す。
//
// ヘッダーは Artichoke 共通ヘッダー（v2: https://artichoke-d-g.github.io/frameworks/headerv2.js）が
// 生成し、そのフッターをこのファイルがアプリのスクロール領域の末尾へ移す。
// 読み込み中のファビコンスプラッシュは index.html の favicon-splash.js が担当する。

import { ArtichokeClient } from "./artichoke-sdk/artichoke-client.js";

const WORKER_BASE_URL = "https://artichoke-account.artichoke-dg.workers.dev";
// Artichoke 名義のプライバシーポリシー（Worker が配信する唯一の URL）。管理画面・フッター・ログイン画面で共通。
const PRIVACY_POLICY_URL = `${WORKER_BASE_URL}/privacy`;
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
    line("seriesId", creds.series_id || ""),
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

function formatDateTime(ms) {
  const value = Number(ms);
  if (!Number.isFinite(value) || value <= 0) return "—";
  try {
    return new Intl.DateTimeFormat("ja-JP", {
      year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
    }).format(new Date(value));
  } catch {
    return new Date(value).toLocaleString();
  }
}

function formatRemaining(ms) {
  const diff = Number(ms) - Date.now();
  if (!Number.isFinite(diff)) return "";
  if (diff <= 0) return "期限切れ";
  const totalMinutes = Math.floor(diff / 60000);
  const days = Math.floor(totalMinutes / 1440);
  const hours = Math.floor((totalMinutes % 1440) / 60);
  const minutes = totalMinutes % 60;
  if (days > 0) return `${days}日 ${hours}時間`;
  if (hours > 0) return `${hours}時間 ${minutes}分`;
  return `${Math.max(1, minutes)}分`;
}

function maskKey(key) {
  if (typeof key !== "string" || !key) return "—";
  return `${key.slice(0, 4)}…${"•".repeat(8)}（端末にのみ保存）`;
}

function loginModeLabel(mode) {
  if (mode === "password") return "パスワード";
  if (mode === "passkey") return "パスキー";
  if (mode === "both") return "パスワード + パスキー";
  return "—";
}

// ---------- アカウント管理（表示名・パスワード・全ログアウト・削除・保存容量） ----------

let numberFormat = null;
try { numberFormat = new Intl.NumberFormat("ja-JP"); } catch { numberFormat = null; }
function formatNumber(value) {
  const n = Number(value) || 0;
  return numberFormat ? numberFormat.format(n) : String(n);
}
function formatBytes(value) {
  const bytes = Math.max(0, Number(value) || 0);
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let v = bytes / 1024;
  for (const unit of units) {
    if (v < 1024 || unit === units[units.length - 1]) return `${v.toFixed(v >= 10 ? 1 : 2)} ${unit}`;
    v /= 1024;
  }
  return `${bytes} B`;
}

// One line per field for Wren: display name + storage usage. The limit depends on the series:
//  - Sentaro caps accounts.data at 200,000 characters (limitChars 200000 -> progress bar + %).
//  - SK has no total cap (limitChars null -> "上限なし（1項目 100,000 文字まで）", no progress bar).
//  - When the series does not implement /v1/artichoke/account/usage, usage is null and the card
//    shows a short notice instead of failing.
function accountInfoLines(account, usage, seriesIdRaw) {
  const seriesId = typeof seriesIdRaw === "string" ? seriesIdRaw.trim() : "";
  const seriesName = seriesId === "sentaro" ? "Sentaro" : seriesId === "sk" ? "SK Hub" : (seriesId || "このサービス");
  const name = account && typeof account.name === "string" && account.name ? account.name : "";
  const hasUsage = !!usage && typeof usage === "object" && !Array.isArray(usage);
  if (!hasUsage) {
    return [
      line("name", name),
      line("series", seriesId),
      line("usageAvailable", "0"),
      line("usageHasLimit", "0"),
      line("usageChars", 0),
      line("usageMax", ""),
      line("usageLead", `${seriesName} に保存しているデータの使用量を取得できませんでした。`),
      line("usageSummary", "使用量の情報を取得できませんでした。"),
      line("usageDetail", ""),
    ];
  }
  const u = usage;
  const usedChars = Number(u.usedChars) || 0;
  const rawLimit = u.limitChars !== undefined && u.limitChars !== null ? u.limitChars : (u.limits && u.limits.maxDataChars);
  const limitNum = Number(rawLimit);
  const limitChars = rawLimit !== undefined && rawLimit !== null && Number.isFinite(limitNum) && limitNum > 0 ? limitNum : null;
  const rawLimitBytes = u.limitBytes !== undefined && u.limitBytes !== null ? u.limitBytes : u.limitChars;
  const limitBytesNum = Number(rawLimitBytes);
  const limitBytes = rawLimitBytes !== undefined && rawLimitBytes !== null && Number.isFinite(limitBytesNum) && limitBytesNum > 0 ? limitBytesNum : null;
  const usedBytes = Number(u.usedBytes) || 0;
  const domains = Number(u.domains) || 0;
  const items = Number(u.items) || 0;
  const perItemNum = Number(u.limits && u.limits.maxStorageValueChars);
  const perItemChars = Number.isFinite(perItemNum) && perItemNum > 0 ? perItemNum : 100000;
  let percentText = "";
  let summary;
  let lead;
  if (limitChars !== null) {
    let percent = Number(u.percent);
    if (!Number.isFinite(percent)) percent = Math.min(100, (usedChars / limitChars) * 100);
    percent = Math.max(0, Math.min(100, percent));
    percentText = String(Math.round(percent * 10) / 10);
    summary = `使用量 ${formatNumber(usedChars)} 文字 / 上限 ${formatNumber(limitChars)} 文字（${percentText}%）`;
    lead = `${seriesName} に保存しているデータの使用量と上限です。`;
  } else {
    summary = `使用量 ${formatNumber(usedChars)} 文字 / 上限なし（1項目 ${formatNumber(perItemChars)} 文字まで）`;
    lead = `${seriesName} に保存しているデータの使用量です。合計の上限はありません。`;
  }
  const detailParts = [`約 ${formatBytes(usedBytes)}`];
  //「ドメイン」は Sentaro の 0F8 データ構造の区切り。上限なしの系列（SK のフラットな保存領域）では出さない。
  if (limitChars !== null && u.domains !== undefined && u.domains !== null) detailParts.push(`ドメイン ${formatNumber(domains)} 件`);
  if (u.items !== undefined && u.items !== null) detailParts.push(`項目 ${formatNumber(items)} 件`);
  const detail = detailParts.join(" ・ ");
  return [
    line("name", name),
    line("series", seriesId),
    line("usageAvailable", "1"),
    line("usageHasLimit", limitChars !== null ? "1" : "0"),
    line("usageChars", usedChars),
    line("usageLimitChars", limitChars !== null ? limitChars : ""),
    line("usageMax", limitChars !== null ? limitChars : ""),
    line("usageBytes", usedBytes),
    line("usageLimitBytes", limitBytes !== null ? limitBytes : ""),
    line("usageDomains", domains),
    line("usageItems", items),
    line("usagePercent", percentText),
    line("usageLead", lead),
    line("usageSummary", summary),
    line("usageDetail", detail),
  ];
}

const SERVICE_UNAVAILABLE_MESSAGE = "ただいまサービスに接続できません。時間をおいてもう一度お試しください。";

// 利用規約・プライバシーポリシーへの同意状況（/v1/account/info の consent）。
// 同意済みなら日時、未同意なら同意を求める文言を 1 行で返す（Wren が表示とボタンの出し分けに使う）。
function consentLines(consent) {
  const agreed = !!(consent && consent.agreed === true);
  const at = agreed ? Number(consent.agreed_at || consent.privacy_agreed_at || consent.terms_agreed_at) : NaN;
  const when = Number.isFinite(at) && at > 0 ? formatDateTime(at) : "—";
  return [
    line("consentAgreed", agreed ? "1" : "0"),
    line("consentPolicyVersion", (consent && (agreed ? consent.policy_version : consent.current_policy_version)) || ""),
    line("consentText", agreed ? `同意済み（${when}）` : "利用規約とプライバシーポリシーへの同意が必要です。"),
  ];
}

async function opAgreeConsent() {
  if (!client.isLoggedIn()) return authFailure();
  try {
    const res = await client.recordConsent();
    return okLines(consentLines(res && res.consent));
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    if (err && (err.code === "series_unavailable" || err.code === "series_error" || err.code === "request_timeout" || err.name === "TypeError")) {
      return failLines(SERVICE_UNAVAILABLE_MESSAGE);
    }
    return failLines(GENERIC);
  }
}

async function opAccountInfo() {
  if (!client.isLoggedIn()) return authFailure();
  try {
    const res = await client.getAccountInfo();
    const seriesId = res && typeof res.series_id === "string" ? res.series_id : "";
    const base = accountInfoLines((res && res.account) || {}, res ? res.usage : null, seriesId);
    return okLines([...base, ...consentLines(res && res.consent)]);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    if (err && (err.code === "series_unavailable" || err.code === "series_error" || err.code === "request_timeout" || err.name === "TypeError")) {
      return failLines(SERVICE_UNAVAILABLE_MESSAGE);
    }
    return failLines(GENERIC);
  }
}

async function opChangeDisplayName() {
  if (!client.isLoggedIn()) return authFailure();
  const name = stateValue("displayNameInput").trim();
  if (!name) return failLines("新しいアカウント名を入力してください。");
  if ([...name].length > 80) return failLines("アカウント名は 80 文字以内で入力してください。");
  try {
    const res = await client.updateDisplayName(name);
    const updated = (res && res.account && res.account.name) || name;
    return okLines([line("name", updated), line("message", "アカウント名を変更しました。")]);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    if (err && err.code === "invalid_name") return failLines("アカウント名は 1〜80 文字で入力してください。");
    if (err && (err.code === "series_unavailable" || err.code === "series_error" || err.code === "request_timeout" || err.name === "TypeError")) {
      return failLines(SERVICE_UNAVAILABLE_MESSAGE);
    }
    return failLines(GENERIC);
  }
}

// Passwords are read synchronously before the first await (Wren clears the fields right after the call).
async function opChangePassword() {
  if (!client.isLoggedIn()) return authFailure();
  const currentPassword = stateValue("currentPassword");
  const newPassword = stateValue("newPassword");
  const confirmPassword = stateValue("confirmPassword");
  if (!currentPassword) return failLines("現在のパスワードを入力してください。");
  if ([...newPassword].length < 8) return failLines("新しいパスワードは 8 文字以上で入力してください。");
  if (newPassword.length > 128) return failLines("新しいパスワードは 128 文字以内で入力してください。");
  if (newPassword !== confirmPassword) return failLines("新しいパスワードが一致しません。");
  if (newPassword === currentPassword) return failLines("新しいパスワードは現在のパスワードと違うものにしてください。");
  try {
    await client.changePassword(currentPassword, newPassword);
    client.clearCredentials();
    return okLines([
      line("logged", "0"),
      line("password_changed", "1"),
      line("message", "パスワードを変更しました。新しいパスワードでもう一度ログインしてください。"),
    ]);
  } catch (err) {
    if (err && err.code === "invalid_current_password") return failLines("現在のパスワードが正しくありません。");
    if (err && err.code === "same_password") return failLines("新しいパスワードは現在のパスワードと違うものにしてください。");
    if (err && err.code === "invalid_password") return failLines("新しいパスワードは 8 文字以上 128 文字以内で入力してください。");
    if (err && err.code === "legacy_data_requires_migration") {
      return failLines("古い形式のデータが残っているため、いまは変更できません。先に Sentaro の引き継ぎを完了してください。");
    }
    if (isAuthFailure(err)) return authFailure();
    if (err && (err.code === "series_unavailable" || err.code === "series_error" || err.code === "request_timeout" || err.name === "TypeError")) {
      return failLines(SERVICE_UNAVAILABLE_MESSAGE);
    }
    return failLines(GENERIC);
  }
}

async function opLogoutAll() {
  if (!client.isLoggedIn()) return authFailure();
  try {
    await client.logoutAllDevices();
    client.clearCredentials();
    return okLines([line("logged", "0"), line("message", "すべてのデバイスからログアウトしました。")]);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    if (err && (err.code === "series_unavailable" || err.code === "series_error" || err.code === "request_timeout" || err.name === "TypeError")) {
      return failLines(SERVICE_UNAVAILABLE_MESSAGE);
    }
    return failLines(GENERIC);
  }
}

async function opDeleteAccount() {
  if (!client.isLoggedIn()) return authFailure();
  const password = stateValue("deletePassword");
  if (!password) return failLines("現在のパスワードを入力してください。");
  try {
    await client.deleteAccount(password);
    client.clearCredentials();
    return okLines([line("logged", "0"), line("message", "アカウントを削除しました。")]);
  } catch (err) {
    if (err && err.code === "invalid_current_password") return failLines("現在のパスワードが正しくありません。");
    if (isAuthFailure(err)) return authFailure();
    if (err && (err.code === "series_unavailable" || err.code === "series_error" || err.code === "request_timeout" || err.name === "TypeError")) {
      return failLines(SERVICE_UNAVAILABLE_MESSAGE);
    }
    return failLines(GENERIC);
  }
}

// 改行・タブ・% だけをエスケープして 1 行で運ぶ（Wren 側 App.pctDecode が戻す）。
// 日本語などはそのまま通す（clean() はタブ・改行・前後空白だけを扱う）。
function encodeValue(value) {
  return String(value ?? "")
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0d")
    .replace(/\n/g, "%0a")
    .replace(/\t/g, "%09");
}
// 前後の空白も保つ値用の行（encodeValue 後はタブ・改行を含まない）。
const rawLine = (key, value) => `${key}\t${value}`;

function errorText(err, fallback = GENERIC) {
  if (err && typeof err.message === "string" && err.message.trim()) return err.message.trim();
  if (err && typeof err.code === "string" && err.code) return err.code;
  return fallback;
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

// ---------- 詳細・開発者向け（developer）ブリッジ ----------

// 詳しい情報の行。Wren 側は key<TAB>value を読む。
function devSessionLines(extra = []) {
  const creds = client.loadCredentials();
  if (!creds) return okLines([line("logged", "0"), ...extra]);
  const failed = Array.isArray(creds.failed_series) ? creds.failed_series : [];
  const sync = creds.degraded
    ? `一部のサービスと未同期（${failed.join(", ") || "不明"}）`
    : "同期済み（すべて）";
  return okLines([
    line("logged", "1"),
    line("id", creds.id || "—"),
    line("series", creds.series_id || "—"),
    line("tokenId", creds.token_id || "—"),
    line("sync", sync),
    line("expires", `${formatDateTime(creds.expires_at)}（残り ${formatRemaining(creds.expires_at)}）`),
    line("renew", `${formatDateTime(creds.renew_after)}（次のデータ要求時に自動更新）`),
    line("mode", loginModeLabel(creds.login_mode)),
    line("key", maskKey(creds.decrypt_key)),
    ...extra,
  ]);
}

async function opDevInfo() {
  if (!client.isLoggedIn()) return authFailure();
  return devSessionLines();
}

async function opDevPasskeys() {
  if (!client.isLoggedIn()) return authFailure();
  try {
    const list = await client.listPasskeys();
    const lines = [line("count", list.length)];
    for (const pk of list) {
      const label = typeof pk.label === "string" && pk.label.trim() ? pk.label.trim() : "（ラベルなし）";
      const alg = pk.algorithm === -7 ? "ES256" : pk.algorithm === -257 ? "RS256" : `alg ${pk.algorithm}`;
      const parts = [alg, `登録 ${formatDateTime(pk.created_at)}`];
      if (pk.last_used_at) parts.push(`最終使用 ${formatDateTime(pk.last_used_at)}`);
      parts.push(`ID ${String(pk.credential_id || "").slice(0, 10)}…`);
      lines.push(`item\t${clean(label)}\t${clean(parts.join(" · "))}`);
    }
    return okLines(lines);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    return failLines(GENERIC);
  }
}

async function opDevRenew() {
  if (!client.isLoggedIn()) return authFailure();
  try {
    await client.renew();
    return devSessionLines([line("message", "トークンを更新しました。")]);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    if (err && (err.code === "renewal_not_due" || err.status === 409)) {
      return failLines("更新は発行から 24 時間後に可能です。まだ更新時期ではありません。");
    }
    return failLines(errorText(err));
  }
}

async function opDevReissue() {
  if (!client.isLoggedIn()) return authFailure();
  try {
    await client.reissue();
    return devSessionLines([line("message", "トークンを再発行しました。")]);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    return failLines(errorText(err));
  }
}

async function opDevMigrate() {
  if (!client.isLoggedIn()) return authFailure();
  // 入力値は Wren が UI.set で空にする前（この関数の同期的な先頭）で読む。
  const password = stateValue("devMigratePassword");
  if (!password) return failLines("パスワードを入力してください。");
  try {
    const res = await client.request({ method: "POST", path: "/v1/migrate", body: { password } });
    const data = res && res.response && res.response.data;
    if (!data || data.ok !== true) {
      return failLines((data && data.error && data.error.message) || "移行に失敗しました。");
    }
    const copied = (data.new_storage && data.new_storage.copied_paths) || [];
    const skipped = data.skipped_legacy_keys || [];
    const failed = data.failed_keys || [];
    const lines = [
      line("message", `移行しました（${data.domains_count} 件のドメインを複製）。`),
      line("detail", `ドメイン数: ${data.domains_count}`),
      line("detail", `新ストレージへ複製: ${copied.length} 件`),
      ...copied.map((p) => line("detail", `・${p}`)),
      line("detail", `旧形式のためスキップ: ${skipped.length} 件`),
      ...skipped.map((k) => line("detail", `・${typeof k === "string" ? k : JSON.stringify(k)}`)),
      line("detail", `失敗: ${failed.length} 件`),
      ...failed.map((f) => line("detail", `・${(f && f.key) || JSON.stringify(f)}`)),
    ];
    return okLines(lines);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    if (err && err.code === "invalid_credentials") return failLines("パスワードが正しくありません。");
    return failLines(errorText(err));
  }
}

async function opDevStoragePut() {
  if (!client.isLoggedIn()) return authFailure();
  const path = stateValue("devStoragePath").trim();
  if (!path) return failLines("パスを入力してください。");
  const value = stateValue("devStorageValue");
  try {
    const res = await client.request({ method: "PUT", path: "/v1/storage/put", body: { path, value } });
    const data = res && res.response && res.response.data;
    if (!data || data.ok === false) {
      return failLines((data && data.error && data.error.message) || "保存できませんでした。");
    }
    return okLines([line("message", `保存しました: ${path}`)]);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    return failLines(errorText(err));
  }
}

async function opDevStorageGet() {
  if (!client.isLoggedIn()) return authFailure();
  const path = stateValue("devStoragePath").trim();
  if (!path) return failLines("パスを入力してください。");
  try {
    const res = await client.request({ method: "GET", path: "/v1/storage/get", body: { path } });
    const data = res && res.response && res.response.data;
    if (!data || data.ok === false) {
      return failLines((data && data.error && data.error.message) || "取得できませんでした。");
    }
    const value = typeof data.value === "string" ? data.value : "";
    return okLines([line("message", `取得しました: ${path}`), rawLine("value", encodeValue(value))]);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    return failLines(errorText(err));
  }
}

async function opDevStorageList() {
  if (!client.isLoggedIn()) return authFailure();
  const prefix = stateValue("devStoragePrefix").trim();
  try {
    const res = await client.request({ method: "GET", path: "/v1/storage/list", body: prefix ? { prefix } : {} });
    const data = res && res.response && res.response.data;
    if (!data || data.ok === false) {
      return failLines((data && data.error && data.error.message) || "一覧を取得できませんでした。");
    }
    const items = Array.isArray(data.items) ? data.items : [];
    const lines = [line("message", items.length ? `${items.length} 件のパスが見つかりました。` : "該当するパスはありません。")];
    for (const item of items) {
      lines.push(`item\t${clean(item.path)}\t${clean(`${item.value_chars} 文字 · 更新 ${formatDateTime(item.updated_at)}`)}`);
    }
    return okLines(lines);
  } catch (err) {
    if (isAuthFailure(err)) return authFailure();
    return failLines(errorText(err));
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
    if (op === "accountinfo") return await opAccountInfo();
    if (op === "chgname") return await opChangeDisplayName();
    if (op === "changepw") return await opChangePassword();
    if (op === "logoutall") return await opLogoutAll();
    if (op === "deleteacct") return await opDeleteAccount();
    if (op === "consentagree") return await opAgreeConsent();
    if (op === "devinfo") return await opDevInfo();
    if (op === "devpasskeys") return await opDevPasskeys();
    if (op === "devrenew") return await opDevRenew();
    if (op === "devreissue") return await opDevReissue();
    if (op === "devmigrate") return await opDevMigrate();
    if (op === "devstorageput") return await opDevStoragePut();
    if (op === "devstorageget") return await opDevStorageGet();
    if (op === "devstoragelist") return await opDevStorageList();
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

// ---------- Artichoke 共通フッター（v2）をアプリのスクロール領域の末尾へ移す ----------

// headerv2.js が body の末尾に置いた <footer> を、いま表示中の mosaicboard ウィンドウの
// 内容の最後に移してページの締めにする（NaeCSS と同じ組み合わせ方）。画面遷移で
// ウィンドウが作り直されたら、新しいほうの末尾へ移し直す。
let commonFooterEl = null;
// 画面遷移中は古いウィンドウと新しいウィンドウが両方 DOM にある（戻るときは新しいほうが前）。
// いまの画面（runtime.currentScreen）の印となる要素を持つウィンドウの内容を選ぶ。
function activeWindowContent() {
  const runtime = window.mosaicboard && window.mosaicboard.runtime;
  const screen = runtime && runtime.currentScreen;
  const marker = screen === "developer" ? "devPage" : "page";
  const inActive = document.querySelector(`#app-root .mb-window-content [data-mb-id="${marker}"]`);
  if (inActive) {
    const content = inActive.closest(".mb-window-content");
    if (content) return content;
  }
  const list = document.querySelectorAll("#app-root .mb-window-content");
  return list.length ? list[list.length - 1] : null;
}

function placeCommonFooter() {
  if (!commonFooterEl) {
    commonFooterEl = document.querySelector("body > footer") || document.querySelector("#app-root .mb-window-content > footer") || document.querySelector("footer");
  }
  if (!commonFooterEl) return;
  const content = activeWindowContent();
  if (content && commonFooterEl.parentElement !== content) content.appendChild(commonFooterEl);
  ensureFooterPolicyLinks(commonFooterEl);
}

// フッターに Artichoke のプライバシーポリシーと各サービスの規約リンクを添える。
const POLICY_LINKS = [
  { label: "Artichoke プライバシーポリシー", href: PRIVACY_POLICY_URL },
  { label: "Sentaro 利用規約・個人情報処理政策", href: "https://search3958.github.io/policies/" },
  { label: "SK 利用規約・プライバシーポリシー", href: "https://sk-hub.jp/policies/" },
];
function ensureFooterPolicyLinks(footer) {
  if (!footer || footer.querySelector(".acct-footer-policies")) return;
  const note = document.createElement("div");
  note.className = "acct-footer-policies";
  const intro = document.createElement("span");
  intro.textContent = "Artichoke Account は各サービスの規約に従います: ";
  note.appendChild(intro);
  POLICY_LINKS.forEach((item, index) => {
    if (index > 0) note.appendChild(document.createTextNode(" / "));
    const a = document.createElement("a");
    a.href = item.href;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = item.label;
    note.appendChild(a);
  });
  footer.appendChild(note);
}

// 共通 headerv2.js の「Account」リンクは Artichoke トップ（root）を指しているままなので、
// このページではアカウント管理画面自身へ向ける（見た目は共通ヘッダーのまま）。
function normalizeCommonHeader() {
  const header = document.querySelector("body > header");
  if (!header) return;
  for (const a of header.querySelectorAll(":scope > a")) {
    const label = (a.textContent || "").trim();
    if (label === "Account" && a.getAttribute("href") === "https://artichoke-d-g.github.io/") {
      a.setAttribute("href", "https://artichoke-d-g.github.io/artichoke-account/");
    }
  }
}

// 「詳細・開発者向け」画面がマウントされたら Wren に知らせ、詳細データを読み込ませる。
let announcedDeveloperScreen = null;
function announceDeveloperScreen() {
  const runtime = window.mosaicboard && window.mosaicboard.runtime;
  if (!runtime || !runtime.engine) return;
  const page = document.querySelector('#app-root [data-mb-id="devPage"]');
  if (!page || page === announcedDeveloperScreen) return;
  announcedDeveloperScreen = page;
  try {
    runtime.engine.callAppWithString("onDeveloperOpened", "", runtime.wrenFile || "logic.wren");
  } catch { /* the developer screen still opens with its default values */ }
}

// メイン画面がマウントし直されたとき（詳細画面から戻ったときなど）にも Wren へ知らせる。
// 要素の表示/非表示はノードごとの状態なので、戻った先でログイン状態に合わせて付け直す。
let announcedMainScreen = null;
function announceMainScreen() {
  const runtime = window.mosaicboard && window.mosaicboard.runtime;
  if (!runtime || !runtime.engine) return;
  const page = document.querySelector('#app-root [data-mb-id="page"]');
  if (!page || page === announcedMainScreen) return;
  announcedMainScreen = page;
  try {
    runtime.engine.callAppWithString("onMainScreenMounted", "", runtime.wrenFile || "logic.wren");
  } catch { /* keep the default nodes */ }
}

// パスワード欄は type="password" にする（mosaicboard の input には type 属性がないため、
// ホスト側で描画後に当てる。画面を作り直したときも MutationObserver で付け直す）。
const PASSWORD_FIELDS = {
  currentPassword: "current-password",
  newPassword: "new-password",
  confirmPassword: "new-password",
  deletePassword: "current-password",
  devMigratePassword: "current-password",
};
function applyPasswordFields() {
  for (const [id, autocomplete] of Object.entries(PASSWORD_FIELDS)) {
    const el = document.querySelector(`#app-root [data-mb-id="${id}"]`);
    if (!el || el.tagName !== "INPUT") continue;
    if (el.type !== "password") el.type = "password";
    if (el.getAttribute("autocomplete") !== autocomplete) el.setAttribute("autocomplete", autocomplete);
  }
}

function watchCommonChrome() {
  let queued = false;
  const run = () => {
    queued = false;
    normalizeCommonHeader();
    placeCommonFooter();
    applyPasswordFields();
    announceDeveloperScreen();
    announceMainScreen();
  };
  const queue = () => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(run);
  };
  try {
    new MutationObserver(queue).observe(document.body, { childList: true, subtree: true });
  } catch { /* ignore */ }
  queue();
}

// developer.html の互換リダイレクト（./#developer）や直接の #developer を開いたときに、
// ログイン済みなら「詳細・開発者向け」画面を開く。未ログインならログイン後に開くよう Wren に印を付ける。
function honorDeveloperHash() {
  if (typeof location === "undefined" || location.hash !== "#developer") return;
  try { history.replaceState(null, "", location.pathname + location.search); } catch { /* ignore */ }
  const runtime = window.mosaicboard && window.mosaicboard.runtime;
  if (!runtime) return;
  if (client.isLoggedIn()) {
    Promise.resolve(runtime.navigate("developer")).catch(() => { /* stay on the main screen */ });
  } else {
    try { runtime.engine.callAppWithString("armDeveloperHash", "", runtime.wrenFile || "logic.wren"); } catch { /* ignore */ }
  }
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

  // ホストから Wren を呼んだ直後にも、UI.navigate / UI.back が立てた保留アクションを実行する
  // （イベントや HTTP コールバック経由のときはランタイム自身が実行する）。
  const runPendingUiAction = () => {
    const action = runtime._pendingAction;
    if (!action) return;
    runtime._pendingAction = null;
    try {
      if (typeof runtime._runAction === "function") {
        Promise.resolve(runtime._runAction(action)).catch(() => { /* keep the current screen */ });
      } else if (action.type === "back") {
        Promise.resolve(runtime.back()).catch(() => { /* keep the current screen */ });
      }
    } catch { /* ignore */ }
  };
  const apply = (message = "") => {
    try {
      const extra = message ? [line("message", message)] : [];
      runtime.engine.callAppWithString("applySession", sessionLines(extra), runtime.wrenFile || "logic.wren");
    } catch { /* the app still starts in its logged-out state */ }
    runPendingUiAction();
  };
  const reveal = () => requestAnimationFrame(() => {
    document.documentElement.setAttribute("data-mb-ready", "1");
    honorDeveloperHash();
  });
  let revealed = false;
  const revealOnce = () => { if (!revealed) { revealed = true; reveal(); } };

  watchCommonChrome();
  if (location.hash === "#developer") {
    // 遷移が始まる前に Wren が「ログイン後に開く」印を付けられるよう、起動直後に一度だけ伝える
    // （ログイン済みの場合は reveal 後の honorDeveloperHash が runtime.navigate で開く）。
    if (!client.isLoggedIn()) {
      try { runtime.engine.callAppWithString("armDeveloperHash", "", runtime.wrenFile || "logic.wren"); } catch { /* ignore */ }
    }
  }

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

import(`${ENGINE_URL}?app=${encodeURIComponent(APP_MANIFEST)}&top=52`).then(() => {
  // app.js reports a fatal boot error on window.mosaicboard instead of the ready event.
  if (window.mosaicboard && window.mosaicboard.fatalError) {
    document.documentElement.setAttribute("data-mb-ready", "1");
  }
}).catch(() => {
  document.documentElement.setAttribute("data-mb-ready", "1");
});
