(function () {
  "use strict";
  var params = new URLSearchParams(window.location.search);
  var requesterOrigin = params.get("origin") || "";
  var nonce = params.get("nonce") || "";
  var originsAttr = (document.body && document.body.getAttribute("data-origins")) || "";
  var allowedOrigins = originsAttr.split(/\s+/).filter(function (v) { return !!v; });
  var validOrigin = false;
  try {
    var parsed = new URL(requesterOrigin);
    var hostOk = parsed.protocol === "https:" || parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
    validOrigin = hostOk && parsed.origin === requesterOrigin && allowedOrigins.indexOf(parsed.origin) !== -1;
  } catch (e) { validOrigin = false; }
  var validNonce = /^[A-Za-z0-9_-]{16,64}$/.test(nonce);
  var hostMode = validOrigin && validNonce;

  var tabButtons = Array.prototype.slice.call(document.querySelectorAll(".account-tab"));
  var loginForm = document.getElementById("login-form");
  var registerForm = document.getElementById("register-form");
  var seriesSelect = document.getElementById("series");
  var registerSeriesSelect = document.getElementById("register-series");
  var idInput = document.getElementById("id");
  var passwordInput = document.getElementById("password");
  var passwordField = document.getElementById("password-field");
  var modeHint = document.getElementById("mode-hint");
  var statusEl = document.getElementById("status");
  var submitBtn = document.getElementById("submit");
  var cancelBtn = document.getElementById("cancel");
  var modeButtons = Array.prototype.slice.call(document.querySelectorAll(".mode"));
  var registerIdInput = document.getElementById("register-id");
  var registerPasswordInput = document.getElementById("register-password");
  var registerConfirmInput = document.getElementById("register-password-confirm");
  var registerStatusEl = document.getElementById("register-status");
  var registerSubmitBtn = document.getElementById("register-submit");
  var registerCancelBtn = document.getElementById("register-cancel");
  var mode = "password";
  var busy = false;

  var requestedSeries = params.get("series") || "";
  function applyRequestedSeries(select) {
    if (!select || !/^[a-z0-9][a-z0-9_-]{1,31}$/.test(requestedSeries)) return;
    var hasOption = false;
    for (var i = 0; i < select.options.length; i++) {
      if (select.options[i].value === requestedSeries) { hasOption = true; break; }
    }
    if (!hasOption) {
      var opt = document.createElement("option");
      opt.value = requestedSeries;
      opt.textContent = requestedSeries;
      select.appendChild(opt);
    }
    select.value = requestedSeries;
  }
  applyRequestedSeries(seriesSelect);
  applyRequestedSeries(registerSeriesSelect);

  function setStatus(el, message, kind) {
    if (!el) return;
    el.textContent = message || "";
    el.className = "account-status" + (kind ? " " + kind : "");
  }

  function setTab(next) {
    if (next !== "login" && next !== "register") return;
    for (var i = 0; i < tabButtons.length; i++) {
      tabButtons[i].setAttribute("aria-selected", tabButtons[i].getAttribute("data-mode") === next ? "true" : "false");
    }
    loginForm.classList.toggle("account-hidden", next !== "login");
    registerForm.classList.toggle("account-hidden", next !== "register");
    setStatus(statusEl, "", "");
    setStatus(registerStatusEl, "", "");
  }

  function setMode(next) {
    if (next !== "password" && next !== "passkey") return;
    mode = next;
    for (var i = 0; i < modeButtons.length; i++) {
      var btn = modeButtons[i];
      btn.setAttribute("aria-selected", btn.getAttribute("data-mode") === mode ? "true" : "false");
    }
    var needsPassword = mode === "password";
    passwordField.hidden = !needsPassword;
    passwordInput.required = needsPassword;
    if (mode === "password") {
      modeHint.textContent = "ID とパスワードでログインします。";
      submitBtn.textContent = "ログイン";
    } else {
      modeHint.textContent = "この端末に登録したパスキーでログインします。";
      submitBtn.textContent = "パスキーでログイン";
    }
  }

  setMode((params.get("mode") || "password") === "passkey" ? "passkey" : "password");
  setTab(params.get("tab") === "register" ? "register" : "login");

  for (var t = 0; t < tabButtons.length; t++) {
    tabButtons[t].addEventListener("click", function (ev) {
      if (busy) return;
      setTab(ev.currentTarget.getAttribute("data-mode"));
    });
  }
  for (var m = 0; m < modeButtons.length; m++) {
    modeButtons[m].addEventListener("click", function (ev) {
      if (busy) return;
      setMode(ev.currentTarget.getAttribute("data-mode"));
      setStatus(statusEl, "", "");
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
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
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
    registerSubmitBtn.disabled = next;
    registerCancelBtn.disabled = next;
    idInput.disabled = next;
    passwordInput.disabled = next;
    seriesSelect.disabled = next;
    registerSeriesSelect.disabled = next;
    registerIdInput.disabled = next;
    registerPasswordInput.disabled = next;
    registerConfirmInput.disabled = next;
    for (var i = 0; i < modeButtons.length; i++) modeButtons[i].disabled = next;
    for (var j = 0; j < tabButtons.length; j++) tabButtons[j].disabled = next;
  }

  function onLoginSubmit(ev) {
    if (ev) ev.preventDefault();
    if (busy) return;
    var id = (idInput.value || "").trim();
    var seriesId = seriesSelect.value;
    var password = passwordInput.value || "";
    if (!id) { setStatus(statusEl, "ID を入力してください。", "error"); idInput.focus(); return; }
    if (mode === "password" && !password) {
      setStatus(statusEl, "パスワードを入力してください。", "error");
      passwordInput.focus();
      return;
    }
    setStatus(statusEl, "確認しています…", "");
    setBusy(true);
    var assertionPromise = mode === "passkey"
      ? getAssertion(id, seriesId)
      : Promise.resolve(null);
    assertionPromise.then(function (assertion) {
      var body = { series_id: seriesId, id: id, mode: mode };
      if (mode === "password") body.password = password;
      if (assertion) body.passkey = assertion;
      return postJson("/v1/auth/login", body);
    }).then(function (res) {
      passwordInput.value = "";
      var creds = credentialsFromResponse(res);
      if (hostMode) {
        var delivered = respond({ type: "artichoke-login-success", credentials: creds });
        if (delivered) {
          setStatus(statusEl, "ログインしました。元の画面に戻ります…", "success");
        } else {
          setStatus(statusEl, "ログインしましたが、元の画面へ認証情報を渡せませんでした。Artichoke SDK から開き直してください。", "error");
        }
      } else {
        setStatus(statusEl, "ログインしました。この画面単体では認証情報を引き渡せないため、Artichoke SDK から開いてください。", "success");
      }
    }).catch(function (err) {
      setStatus(statusEl, err && err.message ? String(err.message) : "ログインに失敗しました。", "error");
    }).then(function () {
      setBusy(false);
    });
  }

  function onRegisterSubmit(ev) {
    if (ev) ev.preventDefault();
    if (busy) return;
    var id = (registerIdInput.value || "").trim();
    var seriesId = registerSeriesSelect.value;
    var password = registerPasswordInput.value || "";
    var confirm = registerConfirmInput.value || "";
    if (!id) { setStatus(registerStatusEl, "ID を入力してください。", "error"); registerIdInput.focus(); return; }
    if (id.length > 20) { setStatus(registerStatusEl, "ID は 20 文字以内で入力してください。", "error"); registerIdInput.focus(); return; }
    if (!/^[A-Za-z0-9._~!$&'()*+,;=:@%-]+$/.test(id)) { setStatus(registerStatusEl, "ID に使えない文字が含まれています。", "error"); registerIdInput.focus(); return; }
    if (Array.from(password).length < 8) { setStatus(registerStatusEl, "パスワードは 8 文字以上で入力してください。", "error"); registerPasswordInput.focus(); return; }
    if (Array.from(password).length > 128) { setStatus(registerStatusEl, "パスワードは 128 文字以内で入力してください。", "error"); registerPasswordInput.focus(); return; }
    if (password !== confirm) { setStatus(registerStatusEl, "パスワードが一致しません。", "error"); registerConfirmInput.focus(); return; }
    setStatus(registerStatusEl, "作成しています…", "");
    setBusy(true);
    postJson("/v1/auth/register", { series_id: seriesId, id: id, password: password }).then(function (res) {
      registerPasswordInput.value = "";
      registerConfirmInput.value = "";
      var creds = credentialsFromResponse(res);
      if (hostMode) {
        var delivered = respond({ type: "artichoke-login-success", credentials: creds });
        if (delivered) {
          setStatus(registerStatusEl, "アカウントを作成してログインしました。元の画面に戻ります…", "success");
        } else {
          setStatus(registerStatusEl, "アカウントを作成しましたが、元の画面へ認証情報を渡せませんでした。Artichoke SDK から開き直してください。", "error");
        }
      } else {
        setStatus(registerStatusEl, "アカウントを作成しました。この画面単体では認証情報を引き渡せないため、Artichoke SDK から開いてください。", "success");
      }
    }).catch(function (err) {
      setStatus(registerStatusEl, err && err.message ? String(err.message) : "アカウントを作成できませんでした。", "error");
    }).then(function () {
      setBusy(false);
    });
  }

  function cancelFlow() {
    if (busy) return;
    respond({ type: "artichoke-login-cancelled" });
    if (registerForm && !registerForm.classList.contains("account-hidden")) {
      setStatus(registerStatusEl, "キャンセルしました。", "");
    } else {
      setStatus(statusEl, "キャンセルしました。", "");
    }
  }

  loginForm.addEventListener("submit", onLoginSubmit);
  registerForm.addEventListener("submit", onRegisterSubmit);
  cancelBtn.addEventListener("click", cancelFlow);
  registerCancelBtn.addEventListener("click", cancelFlow);

  if (!hostMode) {
    setStatus(statusEl, "この画面は Artichoke SDK から開くと、ログイン結果を元のアプリへ安全に返します。", "");
  }
})();
