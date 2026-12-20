(function () {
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
