// Artichoke Account — 詳細・開発者向けコンソール (https://artichoke-d-g.github.io/artichoke-account/developer.html)
// 一般向けのアカウント管理画面から分離した、詳しい情報（token_id・同期状態・有効期限・復号キー・
// 新ストレージ・移行結果）を扱うページ。SDK (./artichoke-sdk/artichoke-client.js) を直接使う。
// DOM is updated with textContent / createElement only (no innerHTML).

import { ArtichokeClient, ArtichokeError } from "./artichoke-sdk/artichoke-client.js";

const WORKER_BASE_URL = "https://artichoke-account.artichoke-dg.workers.dev";
const LEGACY_STORAGE_KEY = "artichoke.v1.sentaro.credentials";

// 共通クライアント（系列を指定しない）。ログイン画面にも系列は表示されず、Worker が自動で判定する。
const client = new ArtichokeClient({ baseUrl: WORKER_BASE_URL, seriesId: null });

// 以前の管理画面（series 固定）のログイン状態を引き継ぐ。
try {
  if (!client.loadCredentials()) {
    const raw = localStorage.getItem(LEGACY_STORAGE_KEY);
    if (raw) {
      const creds = JSON.parse(raw);
      if (creds && typeof creds.id === "string" && typeof creds.token_id === "string" && typeof creds.decrypt_key === "string") {
        client.saveCredentials(creds);
      }
    }
  }
} catch { /* ignore */ }

const $ = (id) => document.getElementById(id);
const el = {
  refreshBtn: $("refresh-dashboard"),
  loginCard: $("login-card"),
  loginBtn: $("dashboard-login"),
  registerBtn: $("dashboard-register"),
  loginStatus: $("dashboard-login-status"),
  dashboard: $("dashboard-card"),
  dashboardStatus: $("dashboard-status"),
  avatar: $("account-avatar"),
  title: $("dashboard-title"),
  accountId: $("account-id"),
  metaId: $("meta-id"),
  metaSeries: $("meta-series"),
  metaToken: $("meta-token"),
  metaSync: $("meta-sync"),
  metaExpires: $("meta-expires"),
  metaRenew: $("meta-renew"),
  metaMode: $("meta-mode"),
  metaKey: $("meta-key"),
  renewBtn: $("btn-renew"),
  sessionStatus: $("session-status"),
  passkeyList: $("passkey-list"),
  passkeyEmpty: $("passkey-empty"),
  passkeyLabel: $("passkey-label"),
  passkeyRegisterBtn: $("btn-passkey-register"),
  passkeyStatus: $("passkey-status"),
  migrateForm: $("migrate-form"),
  migratePassword: $("migrate-password"),
  migrateBtn: $("migrate-submit"),
  migrateStatus: $("migrate-status"),
  migrateResult: $("migrate-result"),
  storagePath: $("storage-path"),
  storagePrefix: $("storage-prefix"),
  storageValue: $("storage-value"),
  storagePutBtn: $("btn-storage-put"),
  storageGetBtn: $("btn-storage-get"),
  storageListBtn: $("btn-storage-list"),
  storageStatus: $("storage-status"),
  storageList: $("storage-list"),
  logoutBtn: $("btn-logout"),
  logoutStatus: $("logout-status"),
};

function setStatus(target, message, kind = "") {
  if (!target) return;
  target.textContent = message || "";
  target.className = "status" + (kind ? " " + kind : "");
}

function errorMessage(err) {
  if (err instanceof ArtichokeError) return err.message || err.code;
  if (err && typeof err.message === "string" && err.message) return err.message;
  return "処理に失敗しました。";
}

function formatDate(ms) {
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

function handleAuthError(err) {
  const authCodes = ["token_revoked", "token_expired", "invalid_token", "token_rejected", "invalid_decrypt_key", "not_logged_in"];
  if (err && (err.needRelogin || authCodes.includes(err.code))) {
    client.clearCredentials();
    showLoginView();
    setStatus(el.loginStatus, "セッションの有効期限が切れたため、もう一度ログインしてください。", "error");
    return true;
  }
  return false;
}

// ---------- views ----------

function showLoginView() {
  el.loginCard.classList.remove("account-hidden");
  el.dashboard.classList.add("account-hidden");
  el.refreshBtn.hidden = true;
  document.title = "詳細・開発者向け — Artichoke Account";
}

function renderSession(creds) {
  const id = creds.id || "—";
  el.avatar.textContent = String(id).slice(0, 1).toUpperCase() || "A";
  el.title.textContent = creds.id ? `こんにちは、${creds.id} さん` : "こんにちは";
  el.accountId.textContent = id;
  el.metaId.textContent = id;
  el.metaSeries.textContent = creds.series_id || "—";
  el.metaToken.textContent = creds.token_id || "—";
  el.metaSync.textContent = creds.degraded
    ? `一部のサービスと未同期（${(creds.failed_series || []).join(", ") || "不明"}）`
    : "同期済み（すべて）";
  el.metaExpires.textContent = `${formatDate(creds.expires_at)}（残り ${formatRemaining(creds.expires_at)}）`;
  el.metaRenew.textContent = `${formatDate(creds.renew_after)}（次のデータ要求時に自動更新）`;
  el.metaMode.textContent = loginModeLabel(creds.login_mode);
  el.metaKey.textContent = maskKey(creds.decrypt_key);
}

async function showDashboardView() {
  const creds = client.loadCredentials();
  if (!creds) { showLoginView(); return; }
  el.loginCard.classList.add("account-hidden");
  el.dashboard.classList.remove("account-hidden");
  el.refreshBtn.hidden = false;
  document.title = `${creds.id} — 詳細・開発者向け — Artichoke Account`;
  renderSession(creds);
  await loadPasskeys();
}

// ---------- login / register popup (Worker-hosted /login) ----------

async function openLoginUI(tab) {
  setStatus(el.loginStatus, "");
  el.loginBtn.disabled = true;
  el.registerBtn.disabled = true;
  try {
    const res = await client.loginWithUI({ mode: "popup", loginMode: "password", tab });
    if (res && res.cancelled) {
      setStatus(el.loginStatus, "ログインをキャンセルしました。");
      return;
    }
    setStatus(el.loginStatus, "");
    await showDashboardView();
  } catch (err) {
    setStatus(el.loginStatus, errorMessage(err), "error");
  } finally {
    el.loginBtn.disabled = false;
    el.registerBtn.disabled = false;
  }
}

// ---------- session ----------

async function onRenew() {
  setStatus(el.sessionStatus, "更新しています…");
  el.renewBtn.disabled = true;
  try {
    await client.renew();
    renderSession(client.loadCredentials());
    setStatus(el.sessionStatus, "トークンを更新しました。", "success");
  } catch (err) {
    if (err instanceof ArtichokeError && (err.code === "renewal_not_due" || err.status === 409)) {
      setStatus(el.sessionStatus, "更新は発行から 24 時間後に可能です。まだ更新時期ではありません。");
    } else if (!handleAuthError(err)) {
      setStatus(el.sessionStatus, errorMessage(err), "error");
    }
  } finally {
    el.renewBtn.disabled = false;
  }
}

// ---------- passkeys ----------

function renderPasskeyList(list) {
  el.passkeyList.replaceChildren();
  const items = Array.isArray(list) ? list : [];
  el.passkeyList.hidden = items.length === 0;
  el.passkeyEmpty.hidden = items.length > 0;
  for (const pk of items) {
    const li = document.createElement("li");
    li.className = "passkey-item";
    const main = document.createElement("div");
    main.className = "passkey-main";
    const label = document.createElement("p");
    label.className = "passkey-label";
    label.textContent = pk.label || "（ラベルなし）";
    const meta = document.createElement("p");
    meta.className = "passkey-meta";
    const alg = pk.algorithm === -7 ? "ES256" : pk.algorithm === -257 ? "RS256" : `alg ${pk.algorithm}`;
    const parts = [alg, `登録 ${formatDate(pk.created_at)}`];
    if (pk.last_used_at) parts.push(`最終使用 ${formatDate(pk.last_used_at)}`);
    parts.push(`ID ${String(pk.credential_id || "").slice(0, 10)}…`);
    meta.textContent = parts.join(" · ");
    main.append(label, meta);
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = "登録済み";
    li.append(main, badge);
    el.passkeyList.append(li);
  }
}

async function loadPasskeys() {
  try {
    const list = await client.listPasskeys();
    renderPasskeyList(list);
    setStatus(el.passkeyStatus, "");
  } catch (err) {
    if (!handleAuthError(err)) setStatus(el.passkeyStatus, errorMessage(err), "error");
  }
}

async function onPasskeyRegister() {
  const label = el.passkeyLabel.value.trim();
  setStatus(el.passkeyStatus, "パスキーの作成を求めています…");
  el.passkeyRegisterBtn.disabled = true;
  try {
    await client.registerPasskey(label ? { label } : {});
    el.passkeyLabel.value = "";
    setStatus(el.passkeyStatus, "パスキーを登録しました。", "success");
    await loadPasskeys();
  } catch (err) {
    if (err && err.name === "NotAllowedError") {
      setStatus(el.passkeyStatus, "パスキーの作成がキャンセルされたか、この端末では許可されませんでした。", "error");
    } else if (!handleAuthError(err)) {
      setStatus(el.passkeyStatus, errorMessage(err), "error");
    }
  } finally {
    el.passkeyRegisterBtn.disabled = false;
  }
}

// ---------- 0F8 data migration ----------

function renderMigrateResult(data) {
  const copied = (data.new_storage && data.new_storage.copied_paths) || [];
  const skipped = data.skipped_legacy_keys || [];
  const failed = data.failed_keys || [];
  const lines = [
    `ドメイン数: ${data.domains_count}`,
    `新ストレージへ複製: ${copied.length} 件`,
    ...copied.map((p) => `・${p}`),
    `旧形式のためスキップ: ${skipped.length} 件`,
    ...skipped.map((k) => `・${k}`),
    `失敗: ${failed.length} 件`,
    ...failed.map((f) => `・${f.key || JSON.stringify(f)}`),
  ];
  el.migrateResult.textContent = lines.join("\n");
  el.migrateResult.hidden = false;
}

async function onMigrateSubmit(ev) {
  ev.preventDefault();
  const password = el.migratePassword.value;
  if (!password) {
    setStatus(el.migrateStatus, "パスワードを入力してください。", "error");
    return;
  }
  el.migratePassword.value = "";
  setStatus(el.migrateStatus, "移行しています…");
  el.migrateBtn.disabled = true;
  el.migrateResult.hidden = true;
  try {
    const res = await client.request({ method: "POST", path: "/v1/migrate", body: { password } });
    const data = res && res.response && res.response.data;
    if (!data || data.ok !== true) {
      throw new ArtichokeError("migrate_failed", (data && data.error && data.error.message) || "移行に失敗しました。");
    }
    renderMigrateResult(data);
    setStatus(el.migrateStatus, `移行しました（${data.domains_count} 件のドメインを複製）。`, "success");
  } catch (err) {
    if (!handleAuthError(err)) setStatus(el.migrateStatus, errorMessage(err), "error");
  } finally {
    el.migrateBtn.disabled = false;
  }
}

// ---------- new storage (artichoke_storage) ----------

function renderStorageList(items) {
  el.storageList.replaceChildren();
  if (!items.length) {
    el.storageList.hidden = true;
    return;
  }
  for (const item of items) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "storage-item mono";
    btn.textContent = item.path;
    const meta = document.createElement("span");
    meta.className = "storage-item-meta";
    meta.textContent = `${item.value_chars} 文字 · 更新 ${formatDate(item.updated_at)}`;
    btn.append(meta);
    btn.addEventListener("click", () => { el.storagePath.value = item.path; });
    el.storageList.append(btn);
  }
  el.storageList.hidden = false;
}

async function runStorage(task) {
  try {
    await task();
  } catch (err) {
    if (!handleAuthError(err)) setStatus(el.storageStatus, errorMessage(err), "error");
  }
}

async function onStoragePut() {
  const path = el.storagePath.value.trim();
  if (!path) { setStatus(el.storageStatus, "パスを入力してください。", "error"); return; }
  setStatus(el.storageStatus, "保存しています…");
  el.storagePutBtn.disabled = true;
  await runStorage(async () => {
    const res = await client.request({ method: "PUT", path: "/v1/storage/put", body: { path, value: el.storageValue.value } });
    const data = res && res.response && res.response.data;
    if (!data || data.ok === false) {
      throw new ArtichokeError((data && data.error && data.error.code) || "put_failed", (data && data.error && data.error.message) || "保存できませんでした。");
    }
    setStatus(el.storageStatus, `保存しました: ${path}`, "success");
  });
  el.storagePutBtn.disabled = false;
}

async function onStorageGet() {
  const path = el.storagePath.value.trim();
  if (!path) { setStatus(el.storageStatus, "パスを入力してください。", "error"); return; }
  setStatus(el.storageStatus, "取得しています…");
  el.storageGetBtn.disabled = true;
  await runStorage(async () => {
    const res = await client.request({ method: "GET", path: "/v1/storage/get", body: { path } });
    const data = res && res.response && res.response.data;
    if (!data || data.ok === false) {
      throw new ArtichokeError((data && data.error && data.error.code) || "not_found", (data && data.error && data.error.message) || "取得できませんでした。");
    }
    el.storageValue.value = typeof data.value === "string" ? data.value : "";
    setStatus(el.storageStatus, `取得しました: ${path}`, "success");
  });
  el.storageGetBtn.disabled = false;
}

async function onStorageList() {
  const prefix = el.storagePrefix.value.trim();
  setStatus(el.storageStatus, "一覧を取得しています…");
  el.storageListBtn.disabled = true;
  await runStorage(async () => {
    const res = await client.request({ method: "GET", path: "/v1/storage/list", body: prefix ? { prefix } : {} });
    const data = res && res.response && res.response.data;
    if (!data || data.ok === false) {
      throw new ArtichokeError((data && data.error && data.error.code) || "list_failed", (data && data.error && data.error.message) || "一覧を取得できませんでした。");
    }
    const items = Array.isArray(data.items) ? data.items : [];
    renderStorageList(items);
    setStatus(el.storageStatus, items.length ? `${items.length} 件のパスが見つかりました。` : "該当するパスはありません。", items.length ? "success" : "");
  });
  el.storageListBtn.disabled = false;
}

// ---------- logout ----------

async function onLogout() {
  setStatus(el.logoutStatus, "");
  el.logoutBtn.disabled = true;
  try {
    const res = await client.logout({ mode: "popup" });
    if (res && res.cancelled) {
      setStatus(el.logoutStatus, "ログアウトをキャンセルしました。");
      return;
    }
    client.clearCredentials();
    el.migrateResult.hidden = true;
    el.storageList.hidden = true;
    el.storageValue.value = "";
    showLoginView();
    setStatus(el.loginStatus, "ログアウトしました。", "success");
  } catch (err) {
    if (!handleAuthError(err)) setStatus(el.logoutStatus, errorMessage(err), "error");
  } finally {
    el.logoutBtn.disabled = false;
  }
}

// ---------- wiring ----------

el.loginBtn.addEventListener("click", () => openLoginUI("login"));
el.registerBtn.addEventListener("click", () => openLoginUI("register"));
el.refreshBtn.addEventListener("click", async () => {
  if (!client.isLoggedIn()) { showLoginView(); return; }
  const creds = client.loadCredentials();
  renderSession(creds);
  await loadPasskeys();
  setStatus(el.dashboardStatus, "最新の状態に更新しました。", "success");
});
el.renewBtn.addEventListener("click", onRenew);
el.passkeyRegisterBtn.addEventListener("click", onPasskeyRegister);
el.migrateForm.addEventListener("submit", onMigrateSubmit);
el.storagePutBtn.addEventListener("click", onStoragePut);
el.storageGetBtn.addEventListener("click", onStorageGet);
el.storageListBtn.addEventListener("click", onStorageList);
el.logoutBtn.addEventListener("click", onLogout);

// Read-only check that the stored device session is still valid (e.g. not revoked by a logout on
// another origin). Network errors return true so they never log the user out by mistake.
async function verifyLocalSession() {
  try {
    await client.listPasskeys();
    return true;
  } catch (err) {
    if (err && (err.needRelogin || ["token_revoked", "token_expired", "invalid_token", "token_rejected", "invalid_decrypt_key", "not_logged_in"].includes(err.code))) {
      client.clearCredentials();
      return false;
    }
    return true;
  }
}

function resetViewsForLoggedOut(message) {
  client.clearCredentials();
  el.migrateResult.hidden = true;
  el.storageList.hidden = true;
  el.storageValue.value = "";
  showLoginView();
  setStatus(el.loginStatus, message, "error");
}

async function init() {
  setStatus(el.dashboardStatus, "");
  // Safari/ITP-safe SSO: consume #artichoke_sso_code=... / #artichoke_sso_none=1 at page start
  // (the fragment is stripped synchronously inside completeSSORedirect).
  try { await client.completeSSORedirect(); } catch { /* ignore */ }
  if (client.isLoggedIn()) {
    await showDashboardView();
    return;
  }
  const stale = client.loadCredentials();
  if (stale) client.clearCredentials();
  showLoginView();
  // No local credentials: a valid central SSO session signs in without any input. Background fetch
  // first; in Safari/ITP ensureSilentSSO falls back to ONE top-level /v1/sso/check roundtrip.
  try {
    const res = await client.ensureSilentSSO();
    if (res && res.ok) await showDashboardView();
  } catch { /* stay on the login view */ }
}

// Tab resume: reflect a logout done on another origin, or pick up a login done elsewhere.
let resumeBusy = false;
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState !== "visible" || resumeBusy) return;
  resumeBusy = true;
  (async () => {
    try {
      if (client.isLoggedIn()) {
        const ok = await verifyLocalSession();
        if (!ok) resetViewsForLoggedOut("別のページでログアウトしたか、ログインの有効期限が切れました。もう一度ログインしてください。");
        return;
      }
      const sso = await client.trySilentSSO().catch(() => null);
      if (sso && sso.ok) await showDashboardView();
    } finally {
      resumeBusy = false;
    }
  })();
});

init();
