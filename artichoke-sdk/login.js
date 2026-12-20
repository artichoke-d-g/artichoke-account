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
