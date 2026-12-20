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
  var loginConsentInput = document.getElementById("login-consent");
  var registerConsentInput = document.getElementById("register-consent");
  var mode = "password";
  var busy = false;

  // The series is never chosen on this screen. An app opened with ?series=... (a series app
  // such as Sentaro) keeps using that series silently; without it (Artichoke itself) no series
  // is sent and the central Worker finds the account in every enabled series automatically.
  var requestedSeries = params.get("series") || "";
  var fixedSeries = /^[a-z0-9][a-z0-9_-]{1,31}$/.test(requestedSeries) ? requestedSeries : "";
  function withSeries(body) {
    if (fixedSeries) body.series_id = fixedSeries;
    return body;
  }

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

  var isSilent = params.get("silent") === "1";
  var forceForm = params.get("force") === "1";
  setMode((params.get("mode") || "password") === "passkey" ? "passkey" : "password");
  setTab(params.get("tab") === "register" && !isSilent ? "register" : "login");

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
      credentials: "same-origin",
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

  // Passkeys on the Worker-hosted login screen: the RP ID is artichoke-d-g.github.io while this
  // page runs on the Worker origin. Related Origin Requests (/.well-known/webauthn) may allow the
  // direct call; when the browser refuses it (SecurityError), the same request is handed to the
  // relay page on the canonical origin (https://artichoke-d-g.github.io/artichoke-account/passkey.html),
  // which calls navigator.credentials.get there and posts the assertion back.
  var PASSKEY_RELAY_URL = "https://artichoke-d-g.github.io/artichoke-account/passkey.html";
  var PASSKEY_RELAY_ORIGIN = "https://artichoke-d-g.github.io";

  function assertionFromCredential(cred, challengeId) {
    var r = cred.response;
    var out = {
      challenge_id: challengeId,
      credentialId: bytesToBase64Url(new Uint8Array(cred.rawId)),
      authenticatorData: bytesToBase64Url(new Uint8Array(r.authenticatorData)),
      clientDataJSON: bytesToBase64Url(new Uint8Array(r.clientDataJSON)),
      signature: bytesToBase64Url(new Uint8Array(r.signature))
    };
    if (r.userHandle) out.userHandle = bytesToBase64Url(new Uint8Array(r.userHandle));
    return out;
  }

  function getAssertionViaRelay(opt) {
    return new Promise(function (resolve, reject) {
      if (!document.body) { reject(new Error("パスキーを開始できませんでした。")); return; }
      var frame = document.createElement("iframe");
      frame.setAttribute("title", "Artichoke passkey");
      frame.setAttribute("allow", "publickey-credentials-get");
      frame.style.cssText = "position:fixed;width:1px;height:1px;left:-10px;top:-10px;border:0;opacity:0";
      var requestId = "pkr" + Date.now().toString(36) + Math.random().toString(36).slice(2);
      var done = false;
      var timer = null;
      function cleanup() {
        if (timer) clearTimeout(timer);
        window.removeEventListener("message", onMessage);
        if (frame.parentNode) frame.parentNode.removeChild(frame);
      }
      function finish(fn, value) { if (done) return; done = true; cleanup(); fn(value); }
      function onMessage(ev) {
        if (done) return;
        if (ev.origin !== PASSKEY_RELAY_ORIGIN) return;
        if (!frame.contentWindow || ev.source !== frame.contentWindow) return;
        var data = ev.data;
        if (!data || data.source !== "artichoke-passkey-relay") return;
        if (data.type === "artichoke-passkey-ready") {
          frame.contentWindow.postMessage({ source: "artichoke-login", type: "artichoke-passkey-request", requestId: requestId, options: opt.options }, PASSKEY_RELAY_ORIGIN);
        } else if (data.requestId === requestId && data.type === "artichoke-passkey-result") {
          var assertion = data.assertion || {};
          assertion.challenge_id = opt.challenge_id;
          finish(resolve, assertion);
        } else if (data.requestId === requestId && data.type === "artichoke-passkey-error") {
          var err = new Error(data.message || "パスキーでログインできませんでした。");
          err.name = data.name || "Error";
          finish(reject, err);
        }
      }
      window.addEventListener("message", onMessage);
      timer = setTimeout(function () {
        var err = new Error("パスキーの確認がタイムアウトしました。");
        err.name = "TimeoutError";
        finish(reject, err);
      }, 120000);
      frame.src = PASSKEY_RELAY_URL;
      document.body.appendChild(frame);
    });
  }

  function getAssertion(id) {
    if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.get) {
      return Promise.reject(new Error("このブラウザではパスキーを使えません。"));
    }
    return postJson("/v1/auth/passkey/options", withSeries({ id: id })).then(function (opt) {
      var pk = opt.options;
      var publicKey = Object.assign({}, pk, {
        challenge: base64UrlToBytes(pk.challenge),
        allowCredentials: (pk.allowCredentials || []).map(function (c) {
          return Object.assign({}, c, { id: base64UrlToBytes(c.id) });
        })
      });
      var direct;
      try {
        direct = navigator.credentials.get({ publicKey: publicKey });
      } catch (syncErr) {
        direct = Promise.reject(syncErr);
      }
      return Promise.resolve(direct).then(function (cred) {
        return assertionFromCredential(cred, opt.challenge_id);
      }, function (err) {
        // RP ID mismatch (Related Origin Requests unavailable or origin not allowed): canonical-origin relay.
        if (err && (err.name === "SecurityError" || /relying party ID/i.test(String(err.message || "")))) {
          return getAssertionViaRelay(opt);
        }
        throw err;
      });
    }).catch(function (err) {
      if (err && err.name === "NotAllowedError") throw new Error("パスキーでの認証がキャンセルされたか、この端末にパスキーが登録されていません。");
      if (err instanceof Error) throw err;
      throw new Error(err && err.message ? err.message : "パスキーを開始できませんでした。");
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
    registerIdInput.disabled = next;
    registerPasswordInput.disabled = next;
    registerConfirmInput.disabled = next;
    if (loginConsentInput) loginConsentInput.disabled = next;
    if (registerConsentInput) registerConsentInput.disabled = next;
    for (var i = 0; i < modeButtons.length; i++) modeButtons[i].disabled = next;
    for (var j = 0; j < tabButtons.length; j++) tabButtons[j].disabled = next;
  }

  // Central SSO: the HttpOnly single sign-on cookie on the Worker origin is still valid, so the
  // screen signs in immediately (no form) and hands the fresh credentials back to the opening
  // page. ?force=1 always shows the normal form; the register tab is never bypassed.
  function tryAutoSso() {
    if (busy) return;
    setBusy(true);
    setStatus(statusEl, "ログイン情報を確認しています…", "");
    fetch("/v1/sso/issue", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
      credentials: "same-origin",
      cache: "no-store"
    }).then(function (res) {
      return res.text().then(function (text) {
        var json = null;
        try { json = text ? JSON.parse(text) : null; } catch (e) { json = null; }
        if (!res.ok || !json || json.ok === false) throw new Error("sso_unavailable");
        return json;
      });
    }).then(function (res) {
      var creds = credentialsFromResponse(res);
      var delivered = respond({ type: "artichoke-login-success", credentials: creds, sso: true });
      if (delivered) {
        setStatus(statusEl, "ログインしました。元の画面に戻ります…", "success");
      } else {
        setBusy(false);
        setStatus(statusEl, "", "");
      }
    }).catch(function () {
      setBusy(false);
      setStatus(statusEl, "", "");
    });
  }

  function onLoginSubmit(ev) {
    if (ev) ev.preventDefault();
    if (busy) return;
    var id = (idInput.value || "").trim();
    var password = passwordInput.value || "";
    if (!id) { setStatus(statusEl, "ID を入力してください。", "error"); idInput.focus(); return; }
    if (mode === "password" && !password) {
      setStatus(statusEl, "パスワードを入力してください。", "error");
      passwordInput.focus();
      return;
    }
    // Explicit consent to the privacy policy and the terms of service (recorded in D1 by the API).
    if (!loginConsentInput || !loginConsentInput.checked) {
      setStatus(statusEl, "Artichoke プライバシーポリシーと利用規約への同意が必要です。", "error");
      if (loginConsentInput) loginConsentInput.focus();
      return;
    }
    setStatus(statusEl, "確認しています…", "");
    setBusy(true);
    var assertionPromise = mode === "passkey"
      ? getAssertion(id)
      : Promise.resolve(null);
    assertionPromise.then(function (assertion) {
      var body = withSeries({ id: id, mode: mode, consent: true });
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
    var password = registerPasswordInput.value || "";
    var confirm = registerConfirmInput.value || "";
    if (!id) { setStatus(registerStatusEl, "ID を入力してください。", "error"); registerIdInput.focus(); return; }
    if (id.length > 64) { setStatus(registerStatusEl, "ID は 64 文字以内で入力してください。", "error"); registerIdInput.focus(); return; }
    if (!/^[A-Za-z0-9._~!$&'()*+,;=:@%-]+$/.test(id)) { setStatus(registerStatusEl, "ID に使えない文字が含まれています。", "error"); registerIdInput.focus(); return; }
    if (Array.from(password).length < 8) { setStatus(registerStatusEl, "パスワードは 8 文字以上で入力してください。", "error"); registerPasswordInput.focus(); return; }
    if (Array.from(password).length > 128) { setStatus(registerStatusEl, "パスワードは 128 文字以内で入力してください。", "error"); registerPasswordInput.focus(); return; }
    if (password !== confirm) { setStatus(registerStatusEl, "パスワードが一致しません。", "error"); registerConfirmInput.focus(); return; }
    // Registration always requires the explicit consent check.
    if (!registerConsentInput || !registerConsentInput.checked) {
      setStatus(registerStatusEl, "Artichoke プライバシーポリシーと利用規約への同意が必要です。", "error");
      if (registerConsentInput) registerConsentInput.focus();
      return;
    }
    setStatus(registerStatusEl, "作成しています…", "");
    setBusy(true);
    postJson("/v1/auth/register", withSeries({ id: id, password: password, consent: true })).then(function (res) {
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

  if (hostMode && !forceForm && (isSilent || params.get("tab") !== "register")) {
    tryAutoSso();
  }
  if (!hostMode) {
    setStatus(statusEl, "この画面は Artichoke SDK から開くと、ログイン結果を元のアプリへ安全に返します。", "");
  }
})();
