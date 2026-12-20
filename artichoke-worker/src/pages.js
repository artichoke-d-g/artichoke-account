// Static UI hosted directly by the Artichoke worker:
//   /login         (also /ui/login)  — login screen HTML host (ID+password / passkey / both)
//   /login.js                        — login screen script (strict CSP: external script only)
//   /logout, /logout.html            — logout confirmation UI
//   /logout.js                       — logout UI script
// Copies of the static pages live in artichoke-sdk/ (keep in sync).
// All DOM updates use textContent; messages to the host window use an explicit
// targetOrigin (the verified requester origin) plus the SDK-generated nonce.

export const LOGIN_HTML = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Artichoke Account — ログイン</title>
<style>
  :root { color-scheme: light dark; --brand: #00BBBB; --brand-ink: #04262a; --ink: #141C24; --muted: #5b6875; --card: rgba(255,255,255,.72); --border: rgba(20,28,36,.10); --field: rgba(255,255,255,.80); --track: rgba(20,28,36,.06); }
  * { box-sizing: border-box; }
  html, body { min-height: 100%; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; font-family: system-ui, -apple-system, "Segoe UI", "Hiragino Sans", "Noto Sans JP", sans-serif; color: var(--ink); background: radial-gradient(120% 90% at 12% 8%, rgba(0,187,187,.20), transparent 55%), radial-gradient(90% 80% at 90% 95%, rgba(0,187,187,.12), transparent 60%), #eef4f5; }
  @media (prefers-color-scheme: dark) {
    :root { --ink: #f2f7f8; --muted: #9fb0bb; --card: rgba(28,39,51,.66); --border: rgba(255,255,255,.10); --field: rgba(20,28,36,.55); --track: rgba(255,255,255,.06); }
    body { background: radial-gradient(120% 90% at 12% 8%, rgba(0,187,187,.16), transparent 55%), radial-gradient(90% 80% at 90% 95%, rgba(0,187,187,.10), transparent 60%), #141C24; }
  }
  main.card { width: min(94vw, 380px); padding: 24px; border-radius: 20px; background: var(--card); border: 1px solid var(--border); box-shadow: 0 18px 50px rgba(11,25,34,.16); backdrop-filter: blur(24px) saturate(140%); -webkit-backdrop-filter: blur(24px) saturate(140%); }
  .brand { display: flex; align-items: center; gap: 10px; font-size: 12px; font-weight: 700; letter-spacing: .04em; color: var(--muted); text-transform: uppercase; }
  .mark { width: 22px; height: 22px; border-radius: 6px; background: var(--brand); box-shadow: inset -6px -6px 0 0 rgba(20,28,36,.28); }
  h1 { font-size: 19px; margin: 12px 0 4px; }
  p.lead { margin: 0 0 18px; font-size: 13px; color: var(--muted); }
  .field { display: block; margin-bottom: 12px; font-size: 12px; color: var(--muted); }
  .field span { display: block; margin-bottom: 6px; font-weight: 600; }
  input, select { width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border); background: var(--field); color: var(--ink); font-size: 15px; font-family: inherit; }
  input:focus-visible, select:focus-visible, button:focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; }
  .modes { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; margin: 4px 0 14px; padding: 4px; border-radius: 12px; background: var(--track); }
  .mode { padding: 8px 4px; border: 0; border-radius: 9px; background: transparent; color: var(--muted); font-family: inherit; font-size: 12px; font-weight: 600; cursor: pointer; }
  .mode[aria-selected="true"] { background: var(--brand); color: var(--brand-ink); }
  .hint { font-size: 12px; line-height: 1.5; color: var(--muted); margin: 2px 0 0; min-height: 1.5em; }
  .row { display: flex; gap: 8px; margin-top: 18px; }
  button.ghost, button.primary { flex: 1; padding: 11px 12px; border-radius: 11px; font-family: inherit; font-size: 14px; cursor: pointer; }
  button.ghost { border: 1px solid var(--border); background: transparent; color: inherit; }
  button.primary { border: 1px solid var(--brand); background: var(--brand); color: var(--brand-ink); font-weight: 700; }
  button:disabled { opacity: .5; cursor: default; }
  #status { font-size: 12px; line-height: 1.5; margin-top: 12px; min-height: 1.5em; color: var(--muted); }
  #status.error { color: #b3261e; }
  @media (prefers-color-scheme: dark) { #status.error { color: #ff8a7a; } }
  [hidden] { display: none !important; }
</style>
</head>
<body data-origins="__ALLOWED_ORIGINS__">
<main class="card">
  <div class="brand"><span class="mark" aria-hidden="true"></span>Artichoke Account</div>
  <h1>ログイン</h1>
  <p class="lead">系列を選んで、ID でログインします。</p>
  <form id="login-form" novalidate>
    <label class="field" for="series"><span>系列</span>
      <select id="series" name="series">
        <option value="sentaro" selected>Sentaro</option>
      </select>
    </label>
    <div class="modes" role="tablist" aria-label="ログイン方式">
      <button type="button" class="mode" id="mode-password" data-mode="password" role="tab" aria-selected="true">パスワード</button>
      <button type="button" class="mode" id="mode-passkey" data-mode="passkey" role="tab" aria-selected="false">パスキー</button>
      <button type="button" class="mode" id="mode-both" data-mode="both" role="tab" aria-selected="false">両方</button>
    </div>
    <label class="field" for="id"><span>ID</span>
      <input id="id" name="id" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="64" required>
    </label>
    <label class="field" id="password-field" for="password"><span>パスワード</span>
      <input id="password" name="password" type="password" autocomplete="current-password" maxlength="128">
    </label>
    <p class="hint" id="mode-hint">ID とパスワードでログインします。</p>
    <div class="row">
      <button id="cancel" type="button" class="ghost">キャンセル</button>
      <button id="submit" type="submit" class="primary">ログイン</button>
    </div>
    <p id="status" role="status" aria-live="polite"></p>
  </form>
</main>
<script src="/login.js"></script>
</body>
</html>
`;

export const LOGIN_JS = `(function () {
  "use strict";
  var params = new URLSearchParams(window.location.search);
  var requesterOrigin = params.get("origin") || "";
  var nonce = params.get("nonce") || "";
  var originsAttr = (document.body && document.body.getAttribute("data-origins")) || "";
  var allowedOrigins = originsAttr.split(/\\s+/).filter(function (v) { return !!v; });
  var validOrigin = false;
  try {
    var parsed = new URL(requesterOrigin);
    var hostOk = parsed.protocol === "https:" || parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
    validOrigin = hostOk && parsed.origin === requesterOrigin && allowedOrigins.indexOf(parsed.origin) !== -1;
  } catch (e) { validOrigin = false; }
  var validNonce = /^[A-Za-z0-9_-]{16,64}$/.test(nonce);
  var hostMode = validOrigin && validNonce;

  var form = document.getElementById("login-form");
  var seriesSelect = document.getElementById("series");
  var idInput = document.getElementById("id");
  var passwordInput = document.getElementById("password");
  var passwordField = document.getElementById("password-field");
  var modeHint = document.getElementById("mode-hint");
  var statusEl = document.getElementById("status");
  var submitBtn = document.getElementById("submit");
  var cancelBtn = document.getElementById("cancel");
  var modeButtons = Array.prototype.slice.call(document.querySelectorAll(".mode"));
  var mode = "password";
  var busy = false;

  var requestedSeries = params.get("series") || "";
  if (/^[a-z0-9][a-z0-9_-]{1,31}$/.test(requestedSeries)) {
    var hasOption = false;
    for (var i = 0; i < seriesSelect.options.length; i++) {
      if (seriesSelect.options[i].value === requestedSeries) { hasOption = true; break; }
    }
    if (!hasOption) {
      var opt = document.createElement("option");
      opt.value = requestedSeries;
      opt.textContent = requestedSeries;
      seriesSelect.appendChild(opt);
    }
    seriesSelect.value = requestedSeries;
  }

  function setStatus(message, isError) {
    if (!statusEl) return;
    statusEl.textContent = message || "";
    if (isError) statusEl.className = "error"; else statusEl.className = "";
  }

  function setMode(next) {
    if (next !== "password" && next !== "passkey" && next !== "both") return;
    mode = next;
    for (var i = 0; i < modeButtons.length; i++) {
      var btn = modeButtons[i];
      btn.setAttribute("aria-selected", btn.getAttribute("data-mode") === mode ? "true" : "false");
    }
    var needsPassword = mode === "password" || mode === "both";
    passwordField.hidden = !needsPassword;
    passwordInput.required = needsPassword;
    if (mode === "password") {
      modeHint.textContent = "ID とパスワードでログインします。";
      submitBtn.textContent = "ログイン";
    } else if (mode === "passkey") {
      modeHint.textContent = "この端末に登録したパスキーでログインします。";
      submitBtn.textContent = "パスキーでログイン";
    } else {
      modeHint.textContent = "パスワードとパスキーの両方で確認します。";
      submitBtn.textContent = "両方でログイン";
    }
  }

  var requestedMode = params.get("mode") || "password";
  if (requestedMode === "password" || requestedMode === "passkey" || requestedMode === "both") setMode(requestedMode);
  else setMode("password");

  for (var m = 0; m < modeButtons.length; m++) {
    modeButtons[m].addEventListener("click", function (ev) {
      if (busy) return;
      setMode(ev.currentTarget.getAttribute("data-mode"));
      setStatus("", false);
    });
  }

  function targetWindow() {
    if (window.opener && !window.opener.closed) return window.opener;
    if (window.parent && window.parent !== window) return window.parent;
    return null;
  }

  function respond(payload) {
    if (!hostMode) return false;
    var target = targetWindow();
    if (!target) return false;
    payload.source = "artichoke-login";
    payload.nonce = nonce;
    target.postMessage(payload, requesterOrigin);
    return true;
  }

  function bytesToBase64Url(bytes) {
    var binary = "";
    for (var j = 0; j < bytes.length; j++) binary += String.fromCharCode(bytes[j]);
    return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
  }

  function base64UrlToBytes(value) {
    var padded = value + "=".repeat((4 - (value.length % 4)) % 4);
    var binary = atob(padded.replace(/-/g, "+").replace(/_/g, "/"));
    var bytes = new Uint8Array(binary.length);
    for (var j = 0; j < binary.length; j++) bytes[j] = binary.charCodeAt(j);
    return bytes;
  }

  function postJson(path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      credentials: "omit",
      cache: "no-store"
    }).then(function (res) {
      return res.text().then(function (text) {
        var json = null;
        try { json = text ? JSON.parse(text) : null; } catch (e) { json = null; }
        if (!res.ok || !json || json.ok === false) {
          var msg = json && json.error && json.error.message ? json.error.message : "ログインに失敗しました。";
          var err = new Error(msg);
          err.code = json && json.error && json.error.code ? json.error.code : "http_" + res.status;
          throw err;
        }
        return json;
      });
    });
  }

  function getAssertion(id, seriesId) {
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
      return Promise.reject(new Error("このブラウザではパスキーを使えません。"));
    }
    return postJson("/v1/auth/passkey/options", { series_id: seriesId, id: id }).then(function (opt) {
      var pk = opt.options;
      var publicKey = Object.assign({}, pk, {
        challenge: base64UrlToBytes(pk.challenge),
        allowCredentials: (pk.allowCredentials || []).map(function (c) {
          return Object.assign({}, c, { id: base64UrlToBytes(c.id) });
        })
      });
      return navigator.credentials.get({ publicKey: publicKey }).then(function (cred) {
        var r = cred.response;
        var out = {
          challenge_id: opt.challenge_id,
          credentialId: bytesToBase64Url(new Uint8Array(cred.rawId)),
          authenticatorData: bytesToBase64Url(new Uint8Array(r.authenticatorData)),
          clientDataJSON: bytesToBase64Url(new Uint8Array(r.clientDataJSON)),
          signature: bytesToBase64Url(new Uint8Array(r.signature))
        };
        if (r.userHandle) out.userHandle = bytesToBase64Url(new Uint8Array(r.userHandle));
        return out;
      });
    }, function (err) {
      return Promise.reject(new Error(err && err.message ? err.message : "パスキーを開始できませんでした。"));
    });
  }

  function credentialsFromResponse(res) {
    return {
      id: res.id,
      series_id: res.series_id,
      token_id: res.token_id,
      decrypt_key: res.decrypt_key,
      issued_at: res.issued_at,
      expires_at: res.expires_at,
      renew_after: res.renew_after,
      login_mode: res.login_mode || null,
      degraded: !!res.degraded,
      limited_to_series: res.limited_to_series || null,
      failed_series: (res.sync && res.sync.failed_series) || []
    };
  }

  function setBusy(next) {
    busy = next;
    submitBtn.disabled = next;
    cancelBtn.disabled = next;
    idInput.disabled = next;
    passwordInput.disabled = next;
    seriesSelect.disabled = next;
    for (var i = 0; i < modeButtons.length; i++) modeButtons[i].disabled = next;
  }

  function onSubmit(ev) {
    if (ev) ev.preventDefault();
    if (busy) return;
    var id = (idInput.value || "").trim();
    var seriesId = seriesSelect.value;
    var password = passwordInput.value || "";
    if (!id) { setStatus("ID を入力してください。", true); idInput.focus(); return; }
    if ((mode === "password" || mode === "both") && !password) {
      setStatus("パスワードを入力してください。", true);
      passwordInput.focus();
      return;
    }
    setStatus("確認しています…", false);
    setBusy(true);
    var assertionPromise = (mode === "passkey" || mode === "both")
      ? getAssertion(id, seriesId)
      : Promise.resolve(null);
    assertionPromise.then(function (assertion) {
      var body = { series_id: seriesId, id: id, mode: mode };
      if (mode === "password" || mode === "both") body.password = password;
      if (assertion) body.passkey = assertion;
      return postJson("/v1/auth/login", body);
    }).then(function (res) {
      passwordInput.value = "";
      var creds = credentialsFromResponse(res);
      if (hostMode) {
        var delivered = respond({ type: "artichoke-login-success", credentials: creds });
        if (delivered) {
          setStatus("ログインしました。元の画面に戻ります…", false);
        } else {
          setStatus("ログインしましたが、元の画面へ認証情報を渡せませんでした。Artichoke SDK から開き直してください。", true);
        }
      } else {
        setStatus("ログインしました。この画面単体では認証情報を引き渡せないため、Artichoke SDK から開いてください。", false);
      }
    }).catch(function (err) {
      setStatus(err && err.message ? String(err.message) : "ログインに失敗しました。", true);
    }).then(function () {
      setBusy(false);
    });
  }

  form.addEventListener("submit", onSubmit);

  cancelBtn.addEventListener("click", function () {
    if (busy) return;
    var delivered = respond({ type: "artichoke-login-cancelled" });
    setStatus(delivered ? "キャンセルしました。" : "キャンセルしました。", false);
  });

  if (!hostMode) {
    setStatus("この画面は Artichoke SDK から開くと、ログイン結果を元のアプリへ安全に返します。", false);
  }
})();
`;

// Static logout UI served by the Artichoke worker (/logout, /logout.html, /logout.js).
// Copies live in artichoke-sdk/logout.html and artichoke-sdk/logout.js (keep in sync).

export const LOGOUT_HTML = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Artichoke Account — ログアウト</title>
<style>
  :root { color-scheme: light dark; --brand: #00BBBB; --ink: #141C24; }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: #f5f7f9; color: var(--ink); }
  @media (prefers-color-scheme: dark) { body { background: #141C24; color: #f5f7f9; } main { background: #1c2733; } }
  main { width: min(92vw, 360px); background: #fff; border-radius: 16px; padding: 24px; box-shadow: 0 8px 30px rgba(0,0,0,.12); }
  h1 { font-size: 18px; margin: 0 0 8px; }
  p { font-size: 14px; line-height: 1.6; margin: 0 0 12px; }
  #requester { font-family: ui-monospace, monospace; font-size: 12px; color: var(--brand); word-break: break-all; }
  .row { display: flex; gap: 8px; margin-top: 20px; }
  button { flex: 1; padding: 10px 12px; border-radius: 10px; border: 1px solid #c9d2dc; background: transparent; color: inherit; font-size: 14px; cursor: pointer; }
  button.primary { background: var(--brand); border-color: var(--brand); color: #04262a; font-weight: 600; }
  #status { font-size: 12px; margin-top: 12px; min-height: 1em; }
</style>
</head>
<body>
<main>
  <h1>Artichoke Account</h1>
  <p>この端末をログアウトしますか？ すべての系列サービスからこのトークンが無効になります。</p>
  <p>要求元: <span id="requester">(確認中…)</span></p>
  <div class="row">
    <button id="cancel" type="button">キャンセル</button>
    <button id="confirm" class="primary" type="button">ログアウト</button>
  </div>
  <p id="status" role="status"></p>
</main>
<script src="/logout.js"></script>
</body>
</html>
`;

export const LOGOUT_JS = `(function () {
  "use strict";
  var params = new URLSearchParams(window.location.search);
  var requesterOrigin = params.get("origin") || "";
  var nonce = params.get("nonce") || "";
  var requesterEl = document.getElementById("requester");
  var statusEl = document.getElementById("status");
  var validOrigin = false;
  try {
    var parsed = new URL(requesterOrigin);
    validOrigin = (parsed.protocol === "https:" || parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1") && parsed.origin === requesterOrigin;
  } catch (e) { validOrigin = false; }
  if (requesterEl) requesterEl.textContent = validOrigin ? requesterOrigin : "不明な要求元";
  function targetWindow() {
    if (window.opener && !window.opener.closed) return window.opener;
    if (window.parent && window.parent !== window) return window.parent;
    return null;
  }
  function respond(type) {
    if (!validOrigin || !/^[A-Za-z0-9_-]{16,64}$/.test(nonce)) { if (statusEl) statusEl.textContent = "要求が不正なため応答できません。"; return; }
    var target = targetWindow();
    if (!target) { if (statusEl) statusEl.textContent = "元の画面が見つかりません。"; return; }
    target.postMessage({ source: "artichoke-logout", type: type, nonce: nonce }, requesterOrigin);
    if (statusEl) statusEl.textContent = type === "artichoke-logout-confirmed" ? "ログアウトを送信しました…" : "キャンセルしました。";
  }
  var confirmBtn = document.getElementById("confirm");
  var cancelBtn = document.getElementById("cancel");
  if (confirmBtn) confirmBtn.addEventListener("click", function () { respond("artichoke-logout-confirmed"); });
  if (cancelBtn) cancelBtn.addEventListener("click", function () { respond("artichoke-logout-cancelled"); });
  if (!validOrigin || !/^[A-Za-z0-9_-]{16,64}$/.test(nonce)) {
    if (confirmBtn) confirmBtn.disabled = true;
    if (cancelBtn) cancelBtn.disabled = true;
    if (statusEl) statusEl.textContent = "このページは Artichoke SDK から開く必要があります。";
  }
})();
`;
