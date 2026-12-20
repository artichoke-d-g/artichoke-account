// Artichoke Account — アカウント管理画面の Wren ロジック（mosaicboard v5）
//
// 画面（app/main.ui）の表示状態・ログイン / 新規作成・パスキー・0F8 データの引き継ぎ・
// ログアウトをここで扱う。実際の認証や通信はホスト側の host.js が Artichoke SDK で行い、
// この Wren からは同じページ内のブリッジ（HTTP.get("__bridge__/op")）で依頼する。
// ブリッジの応答はタブ区切りの行:
//   1 行目: "ok" または "error"（error の 2 行目は利用者向けのメッセージ）
//   以降:    key<TAB>value  （リストは item<TAB>...）
// 内部の値（token_id や復号キー、エラーコードなど）はこの画面には渡さない・表示しない。

class App {
  construct new() {
    _busy = false
    _logged = false
    _waiting = ""

    // 初期状態は未ログインの入口。ログイン済みの場合はホストが applySession で切り替える。
    UI.hide("shell")
    UI.hide("mobileNav")
    UI.hide("viewSecurity")
    UI.hide("viewPrivacy")
    UI.hide("passkeyList")
    UI.set("gateStatus", "")
    UI.set("passkeyStatus", "")
    UI.set("migrateStatus", "")
    UI.set("securityStatus", "")
  }

  // ------------------------------------------------------------------
  // ホストとのやりとり
  // ------------------------------------------------------------------

  bridgeCall(op, query) {
    var url = "__bridge__/" + op
    if (query != "") {
      url = url + "?" + query
    }
    HTTP.get(url, "onBridge", "onBridgeError")
  }

  static linesOf(body) {
    var out = []
    for (line in body.split("\n")) {
      if (line.count > 0) out.add(line)
    }
    return out
  }

  static kvOf(lines) {
    var m = {}
    var i = 1
    while (i < lines.count) {
      var parts = lines[i].split("\t")
      if (parts.count >= 2) {
        m[parts[0]] = parts[1]
      }
      i = i + 1
    }
    return m
  }

  static escXml(s) {
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
  }

  static modeLabel(mode) {
    if (mode == "passkey") return "パスキー"
    if (mode == "both") return "パスワードとパスキー"
    if (mode == "password") return "パスワード"
    return "—"
  }

  failMessage(lines) {
    if (lines.count >= 2 && lines[1].count > 0) return lines[1]
    return "処理を完了できませんでした。時間をおいてもう一度お試しください。"
  }

  // ホストが起動直後に呼ぶ（保存済みセッションの反映）
  applySession(body) {
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") return
    var m = App.kvOf(lines)
    if (m["logged"] == "1") {
      enterSession(m)
    }
  }

  onBridge(body) {
    var op = _waiting
    _waiting = ""
    _busy = false
    if (op == "login") {
      onLogin(body)
    } else if (op == "passkeys") {
      onPasskeys(body)
    } else if (op == "addPasskey") {
      onAddPasskey(body)
    } else if (op == "migrate") {
      onMigrate(body)
    } else if (op == "logout") {
      onLogout(body)
    }
  }

  onBridgeError(message) {
    _busy = false
    var text = "通信に失敗しました。時間をおいてもう一度お試しください。"
    if (_waiting == "login") {
      UI.set("gateStatus", text)
    } else if (_waiting == "passkeys" || _waiting == "addPasskey") {
      UI.set("passkeyStatus", text)
    } else if (_waiting == "migrate") {
      UI.set("migrateStatus", text)
    } else if (_waiting == "logout") {
      UI.set("securityStatus", text)
    }
    _waiting = ""
  }

  // ------------------------------------------------------------------
  // セッションの表示切り替え
  // ------------------------------------------------------------------

  enterSession(m) {
    _logged = true
    UI.set("greeting", "こんにちは、" + m["id"] + " さん")
    UI.set("avatarInitial", m["initial"])
    UI.set("loginMethodLabel", "ログイン方法: " + App.modeLabel(m["loginMode"]))
    UI.set("gateStatus", "")
    UI.hide("gate")
    UI.show("shell")
    UI.show("mobileNav")
    showView("home")
  }

  showGate(message) {
    _logged = false
    UI.hide("shell")
    UI.hide("mobileNav")
    UI.show("gate")
    if (message != "") {
      UI.set("gateStatus", message)
    }
  }

  sessionExpired(message) {
    UI.set("passkeyStatus", "")
    UI.set("migrateStatus", "")
    UI.set("securityStatus", "")
    showGate(message)
  }

  showView(name) {
    UI.set("mobileNav", name)
    UI.hide("viewHome")
    UI.hide("viewSecurity")
    UI.hide("viewPrivacy")
    if (name == "security") {
      UI.show("viewSecurity")
      UI.set("securityStatus", "")
      loadPasskeys()
    } else if (name == "privacy") {
      UI.show("viewPrivacy")
      UI.set("migrateStatus", "")
    } else {
      UI.show("viewHome")
    }
  }

  goHome() {
    if (!_logged || _busy) return
    showView("home")
  }

  goSecurity() {
    if (!_logged || _busy) return
    showView("security")
  }

  goPrivacy() {
    if (!_logged || _busy) return
    showView("privacy")
  }

  // ------------------------------------------------------------------
  // ログイン / 新規作成（Worker のログイン画面をポップアップで開く）
  // ------------------------------------------------------------------

  login() {
    if (_busy || _logged) return
    _busy = true
    _waiting = "login"
    UI.set("gateStatus", "")
    bridgeCall("login", "tab=login")
  }

  register() {
    if (_busy || _logged) return
    _busy = true
    _waiting = "login"
    UI.set("gateStatus", "")
    bridgeCall("login", "tab=register")
  }

  onLogin(body) {
    var lines = App.linesOf(body)
    if (lines[0] != "ok") {
      UI.set("gateStatus", failMessage(lines))
      return
    }
    var m = App.kvOf(lines)
    if (m["cancelled"] == "1") {
      UI.set("gateStatus", "")
      return
    }
    UI.set("passkeyStatus", "")
    UI.set("migrateStatus", "")
    UI.set("securityStatus", "")
    enterSession(m)
  }

  // ------------------------------------------------------------------
  // パスキー（一覧・登録）
  // ------------------------------------------------------------------

  loadPasskeys() {
    if (_busy) return
    _busy = true
    _waiting = "passkeys"
    bridgeCall("passkeys", "")
  }

  onPasskeys(body) {
    var lines = App.linesOf(body)
    if (lines[0] != "ok") {
      var m = App.kvOf(lines)
      if (m["auth"] == "1") {
        sessionExpired(failMessage(lines))
      } else {
        UI.set("passkeyStatus", failMessage(lines))
      }
      return
    }
    var xml = ""
    var count = 0
    var i = 1
    while (i < lines.count) {
      var parts = lines[i].split("\t")
      if (parts.count >= 4 && parts[0] == "item") {
        count = count + 1
        xml = xml + "<list-item id=\"pkRow" + count.toString + "\" icon=\"key\">" + App.escXml(parts[1]) + "<text size=\"13\">" + App.escXml(parts[3]) + "</text></list-item>"
      }
      i = i + 1
    }
    if (count == 0) {
      UI.hide("passkeyList")
      UI.show("passkeyEmpty")
    } else {
      DOM.setContent("passkeyList", xml)
      UI.hide("passkeyEmpty")
      UI.show("passkeyList")
    }
  }

  addPasskey() {
    if (_busy || !_logged) return
    _busy = true
    _waiting = "addPasskey"
    UI.set("passkeyStatus", "パスキーを作成しています…")
    bridgeCall("addPasskey", "")
  }

  onAddPasskey(body) {
    var lines = App.linesOf(body)
    if (lines[0] != "ok") {
      var m = App.kvOf(lines)
      if (m["auth"] == "1") {
        sessionExpired(failMessage(lines))
      } else {
        UI.set("passkeyStatus", failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    UI.set("passkeyLabel", "")
    UI.set("passkeyStatus", m["message"])
    loadPasskeys()
  }

  // ------------------------------------------------------------------
  // 0F8 データの引き継ぎ
  // ------------------------------------------------------------------

  migrate() {
    if (_busy || !_logged) return
    if (UI.get("migratePassword").count == 0) {
      UI.set("migrateStatus", "パスワードを入力してください。")
      return
    }
    _busy = true
    _waiting = "migrate"
    UI.set("migrateStatus", "引き継いでいます…")
    bridgeCall("migrate", "")
  }

  onMigrate(body) {
    var lines = App.linesOf(body)
    if (lines[0] != "ok") {
      var m0 = App.kvOf(lines)
      if (m0["auth"] == "1") {
        sessionExpired(failMessage(lines))
      } else {
        UI.set("migrateStatus", failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    UI.set("migratePassword", "")
    var copied = Num.fromString(m.containsKey("copied") ? m["copied"] : "0")
    var failed = Num.fromString(m.containsKey("failed") ? m["failed"] : "0")
    if (copied == null) copied = 0
    if (failed == null) failed = 0
    var message = "引き継ぎが完了しました。"
    if (copied > 0) {
      message = message + copied.toString + " 件のデータを新しい保存先に移しました。"
    } else {
      message = message + "新しく引き継ぐデータはありませんでした。"
    }
    if (failed > 0) {
      message = message + "（" + failed.toString + " 件は引き継げませんでした）"
    }
    UI.set("migrateStatus", message)
  }

  // ------------------------------------------------------------------
  // ログアウト
  // ------------------------------------------------------------------

  logout() {
    if (_busy || !_logged) return
    _busy = true
    _waiting = "logout"
    UI.set("securityStatus", "")
    bridgeCall("logout", "")
  }

  onLogout(body) {
    var lines = App.linesOf(body)
    if (lines[0] != "ok") {
      var m0 = App.kvOf(lines)
      if (m0["auth"] == "1") {
        sessionExpired(failMessage(lines))
      } else {
        UI.set("securityStatus", failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["cancelled"] == "1") return
    UI.set("passkeyStatus", "")
    UI.set("migrateStatus", "")
    UI.set("securityStatus", "")
    showGate("ログアウトしました。")
  }

  // ------------------------------------------------------------------
  // リンク（利用規約・個人情報処理政策）
  // ------------------------------------------------------------------

  openPolicies() {
    Location.open("https://search3958.github.io/policies/", true)
  }
}
