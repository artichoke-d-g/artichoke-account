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
    _view = "home"
    _gateMessage = ""
    _onDeveloper = false
    _autoOpenDeveloper = false
    _series = ""

    // 初期状態は未ログインの入口。ログイン済みの場合はホストが applySession で切り替える。
    UI.hide("shell")
    UI.hide("mobileNav")
    UI.hide("viewSecurity")
    UI.hide("viewPrivacy")
    UI.hide("passkeyList")
    UI.hide("usageProgress")
    UI.hide("seriesBadge")
    UI.set("seriesBadge", "")
    UI.set("gateStatus", "")
    UI.set("passkeyStatus", "")
    UI.set("securityStatus", "")
    UI.set("profileStatus", "")
    UI.set("passwordStatus", "")
    UI.set("logoutAllStatus", "")
    UI.set("deleteStatus", "")
    UI.set("usageSummary", "使用量を読み込んでいます…")
    UI.set("usageDetail", "")
    UI.set("usageStatus", "")
    UI.set("consentStatus", "同意状況を確認しています…")
    UI.hide("consentAgreeBtn")
    UI.hide("logoutAllConfirm")
    UI.hide("deleteConfirm")
  }

  static networkText() {
    return "通信に失敗しました。時間をおいてもう一度お試しください。"
  }

  // ------------------------------------------------------------------
  // ホストとのやりとり
  // ------------------------------------------------------------------

  bridgeCall(op, query, handler, errorHandler) {
    var url = "__bridge__/" + op
    if (query != "") {
      url = url + "?" + query
    }
    HTTP.get(url, handler, errorHandler)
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

  // host.js の encodeValue() が %0a / %09 / %0d / %25 にした文字を元へ戻す。
  static pctDecode(s) {
    if (s.indexOf("\%") == -1) return s
    var parts = s.split("\%")
    var out = parts[0]
    var i = 1
    while (i < parts.count) {
      var p = parts[i]
      if (p.count < 2) {
        out = out + "\%" + p
      } else {
        var code = p[0..1]
        var rest = p[2..-1]
        if (code == "0a") {
          out = out + "\n" + rest
        } else if (code == "09") {
          out = out + "\t" + rest
        } else if (code == "0d") {
          out = out + "\r" + rest
        } else if (code == "25") {
          out = out + "\%" + rest
        } else {
          out = out + "\%" + p
        }
      }
      i = i + 1
    }
    return out
  }

  static modeLabel(mode) {
    if (mode == "passkey") return "パスキー"
    if (mode == "both") return "パスワードとパスキー"
    if (mode == "password") return "パスワード"
    return "—"
  }

  static failMessage(lines) {
    if (lines.count >= 2 && lines[1].count > 0) return lines[1]
    return "処理を完了できませんでした。時間をおいてもう一度お試しください。"
  }

  // 画面に出す呼び名。An API の series_id（sk / sentaro）を、利用者向けの名前にそろえる。
  static seriesLabel(seriesId) {
    if (seriesId == null) return ""
    if (seriesId == "sk") return "SK Hub"
    if (seriesId == "sentaro") return "Sentaro"
    return seriesId
  }

  // どのサービスのアカウントで接続しているかを、ログイン後の画面にバッジで出す。
  setSeriesBadge(seriesId) {
    var label = App.seriesLabel(seriesId)
    _series = label
    if (label == "") {
      UI.set("seriesBadge", "")
      UI.hide("seriesBadge")
      return
    }
    UI.set("seriesBadge", label + " で接続中")
    UI.show("seriesBadge")
  }

  // ホストが起動直後に呼ぶ（保存済みセッションの反映）
  applySession(body) {
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") return
    var m = App.kvOf(lines)
    if (m["logged"] == "1") {
      enterSession(m)
      return
    }
    // 他オリジンでのログアウトや失効で、端末のセッションが無くなった（または別のアカウントに切り替わった）。
    // ログイン済みの画面からゲートへ戻す（タブ復帰時の同期で使う）。
    var message = ""
    if (m["message"] != null) message = m["message"]
    if (_logged) {
      sessionExpired(message)
    } else if (message != "") {
      UI.set("gateStatus", message)
    }
  }

  // ------------------------------------------------------------------
  // セッションの表示切り替え
  // ------------------------------------------------------------------

  enterSession(m) {
    _logged = true
    _gateMessage = ""
    UI.set("greeting", "こんにちは、" + m["id"] + " さん")
    UI.set("avatarInitial", m["initial"])
    UI.set("loginMethodLabel", "ログイン方法: " + App.modeLabel(m["loginMode"]))
    setSeriesBadge(m["seriesId"])
    UI.set("gateStatus", "")
    UI.hide("gate")
    UI.show("shell")
    UI.show("mobileNav")
    UI.set("profileStatus", "")
    UI.set("passwordStatus", "")
    UI.set("logoutAllStatus", "")
    UI.set("deleteStatus", "")
    showView("home")
    loadAccountInfo()
  }

  showGate(message) {
    _logged = false
    _gateMessage = message
    UI.hide("shell")
    UI.hide("mobileNav")
    UI.show("gate")
    if (message != "") {
      UI.set("gateStatus", message)
    }
  }

  sessionExpired(message) {
    UI.set("passkeyStatus", "")
    UI.set("securityStatus", "")
    if (_onDeveloper) {
      // 詳細画面の上ではゲートの要素が無いので、まずメイン画面へ戻ってからゲートを出す。
      _onDeveloper = false
      _logged = false
      _gateMessage = message
      if (UI.canBack()) UI.back()
      return
    }
    if (DOM.exists("gate")) {
      showGate(message)
    } else {
      _logged = false
      _gateMessage = message
    }
  }

  showView(name) {
    _view = name
    UI.set("mobileNav", name)
    UI.hide("viewHome")
    UI.hide("viewSecurity")
    UI.hide("viewPrivacy")
    if (name == "security") {
      UI.show("viewSecurity")
      UI.set("securityStatus", "")
      UI.set("passwordStatus", "")
      UI.set("logoutAllStatus", "")
      UI.set("deleteStatus", "")
      UI.set("currentPassword", "")
      UI.set("newPassword", "")
      UI.set("confirmPassword", "")
      UI.set("deletePassword", "")
      resetSecurityConfirms()
      loadPasskeys()
    } else if (name == "privacy") {
      UI.show("viewPrivacy")
      loadAccountInfo()
    } else {
      UI.show("viewHome")
    }
  }

  // 「すべてのデバイスからログアウト」「アカウントを削除」の確認行を閉じて元のボタンに戻す。
  resetSecurityConfirms() {
    UI.hide("logoutAllConfirm")
    UI.show("logoutAllBtn")
    UI.hide("deleteConfirm")
    UI.show("deleteAccountBtn")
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
    UI.set("gateStatus", "")
    bridgeCall("login", "tab=login", "onLoginResult", "onLoginError")
  }

  register() {
    if (_busy || _logged) return
    _busy = true
    UI.set("gateStatus", "")
    bridgeCall("login", "tab=register", "onLoginResult", "onLoginError")
  }

  onLoginError(message) {
    _busy = false
    UI.set("gateStatus", App.networkText())
  }

  onLoginResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines[0] != "ok") {
      UI.set("gateStatus", App.failMessage(lines))
      return
    }
    var m = App.kvOf(lines)
    if (m["cancelled"] == "1") {
      UI.set("gateStatus", "")
      return
    }
    UI.set("passkeyStatus", "")
    UI.set("securityStatus", "")
    enterSession(m)
    if (_autoOpenDeveloper) {
      _autoOpenDeveloper = false
      openDeveloper()
    }
  }

  // ------------------------------------------------------------------
  // パスキー（一覧・登録）
  // ------------------------------------------------------------------

  // 一覧の読み込みは他の操作を待たせない（応答が届いたらそのまま一覧を描き直す）。
  loadPasskeys() {
    bridgeCall("passkeys", "", "onPasskeysResult", "onPasskeysError")
  }

  onPasskeysError(message) {
    if (_logged) UI.set("passkeyStatus", App.networkText())
  }

  onPasskeysResult(body) {
    var lines = App.linesOf(body)
    if (lines[0] != "ok") {
      var m = App.kvOf(lines)
      if (m["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("passkeyStatus", App.failMessage(lines))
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
      // 0 件のときは一覧の中に空の案内を 1 行だけ出す（別要素の表示切り替えで一瞬重なるのを避ける）。
      DOM.setContent("passkeyList", "<list-item id=\"pkEmptyRow\" icon=\"info\">登録されているパスキーはありません。</list-item>")
    } else {
      DOM.setContent("passkeyList", xml)
    }
    UI.show("passkeyList")
  }

  addPasskey() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("passkeyStatus", "パスキーを作成しています…")
    bridgeCall("addPasskey", "", "onAddPasskeyResult", "onAddPasskeyError")
  }

  onAddPasskeyError(message) {
    _busy = false
    if (_logged) UI.set("passkeyStatus", App.networkText())
  }

  onAddPasskeyResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines[0] != "ok") {
      var m = App.kvOf(lines)
      if (m["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("passkeyStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    UI.set("passkeyLabel", "")
    UI.set("passkeyStatus", m["message"])
    loadPasskeys()
  }

  // ------------------------------------------------------------------
  // Sentaro の引き継ぎページ（0F8 データはログイン時に自動で引き継がれる）
  // ------------------------------------------------------------------

  openMigratePage() {
    Location.open("https://search3958.github.io/accounts/migrate.html", true)
  }

  // ------------------------------------------------------------------
  // アカウント管理（表示名・パスワード・全デバイスログアウト・削除・保存容量）
  // ------------------------------------------------------------------

  loadAccountInfo() {
    if (!_logged) return
    bridgeCall("accountinfo", "", "onAccountInfoResult", "onAccountInfoError")
  }

  onAccountInfoError(message) {
    if (!_logged) return
    UI.set("usageStatus", App.networkText())
    UI.set("profileStatus", App.networkText())
  }

  onAccountInfoResult(body) {
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("usageStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["name"] != null) UI.set("profileName", m["name"])
    if (m["series"] != null && m["series"] != "") setSeriesBadge(m["series"])
    if (m["usageLead"] != null) UI.set("usageCardText", m["usageLead"])
    if (m["usageSummary"] != null) UI.set("usageSummary", m["usageSummary"])
    if (m["usageDetail"] != null) UI.set("usageDetail", m["usageDetail"])
    // 上限がある系列（Sentaro）だけ進捗バーを出す。SK のような上限なし（limitChars null）や
    // 使用量を取得できない場合はバーを隠し、文言だけで使用量を伝える。
    if (m["usageHasLimit"] == "1") {
      var maxText = m["usageMax"]
      if (maxText != null) {
        var mx = Num.fromString(maxText)
        if (mx != null && mx > 0) DOM.setAttr("usageProgress", "max", mx)
      }
      if (m["usageChars"] != null) {
        var n = Num.fromString(m["usageChars"])
        if (n != null) UI.set("usageValue", n)
      }
      UI.show("usageProgress")
    } else {
      UI.hide("usageProgress")
    }
    UI.set("usageStatus", "")
    // 利用規約・プライバシーポリシーへの同意状況（同意済みなら日時、未同意ならボタンを出す）。
    if (m["consentAgreed"] == "1") {
      if (m["consentText"] != null) UI.set("consentStatus", m["consentText"])
      UI.hide("consentAgreeBtn")
    } else if (m["consentAgreed"] == "0") {
      if (m["consentText"] != null) UI.set("consentStatus", m["consentText"])
      UI.show("consentAgreeBtn")
    }
  }

  // 管理画面から、利用規約とプライバシーポリシーへの同意を記録する。
  agreeConsent() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("consentStatus", "同意を記録しています…")
    bridgeCall("consentagree", "", "onConsentResult", "onConsentError")
  }

  onConsentError(message) {
    _busy = false
    if (_logged) UI.set("consentStatus", App.networkText())
  }

  onConsentResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("consentStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["consentAgreed"] == "1") {
      if (m["consentText"] != null) UI.set("consentStatus", m["consentText"])
      UI.hide("consentAgreeBtn")
    } else {
      if (m["consentText"] != null) UI.set("consentStatus", m["consentText"])
      UI.show("consentAgreeBtn")
    }
  }

  saveDisplayName() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("profileStatus", "保存しています…")
    bridgeCall("chgname", "", "onDisplayNameResult", "onDisplayNameError")
  }

  onDisplayNameError(message) {
    _busy = false
    if (_logged) UI.set("profileStatus", App.networkText())
  }

  onDisplayNameResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("profileStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["name"] != null) UI.set("profileName", m["name"])
    UI.set("displayNameInput", "")
    if (m["message"] != null) UI.set("profileStatus", m["message"])
  }

  changePassword() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("passwordStatus", "変更しています…")
    // ホストが入力値を読み取った直後に画面と状態から消す（パスワードを残さない）。
    bridgeCall("changepw", "", "onChangePasswordResult", "onChangePasswordError")
    UI.set("currentPassword", "")
    UI.set("newPassword", "")
    UI.set("confirmPassword", "")
  }

  onChangePasswordError(message) {
    _busy = false
    if (_logged) UI.set("passwordStatus", App.networkText())
  }

  onChangePasswordResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("passwordStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["logged"] == "0") {
      // パスワード変更で全トークンが失効した：入口へ戻して再ログインを案内する。
      _view = "home"
      showGate(m["message"])
      return
    }
    if (m["message"] != null) UI.set("passwordStatus", m["message"])
  }

  askLogoutAll() {
    if (_busy || !_logged) return
    UI.set("logoutAllStatus", "")
    UI.hide("logoutAllBtn")
    UI.show("logoutAllConfirm")
  }

  cancelLogoutAll() {
    UI.hide("logoutAllConfirm")
    UI.show("logoutAllBtn")
  }

  confirmLogoutAll() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("logoutAllStatus", "ログアウトしています…")
    bridgeCall("logoutall", "", "onLogoutAllResult", "onLogoutAllError")
  }

  onLogoutAllError(message) {
    _busy = false
    if (!_logged) return
    resetSecurityConfirms()
    UI.set("logoutAllStatus", App.networkText())
  }

  onLogoutAllResult(body) {
    _busy = false
    resetSecurityConfirms()
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("logoutAllStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    _view = "home"
    showGate(m["message"])
  }

  askDeleteAccount() {
    if (_busy || !_logged) return
    UI.set("deleteStatus", "")
    UI.hide("deleteAccountBtn")
    UI.show("deleteConfirm")
  }

  cancelDeleteAccount() {
    UI.hide("deleteConfirm")
    UI.show("deleteAccountBtn")
  }

  confirmDeleteAccount() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("deleteStatus", "削除しています…")
    // ホストがパスワードを読み取った直後に画面と状態から消す。
    bridgeCall("deleteacct", "", "onDeleteAccountResult", "onDeleteAccountError")
    UI.set("deletePassword", "")
  }

  onDeleteAccountError(message) {
    _busy = false
    if (!_logged) return
    resetSecurityConfirms()
    UI.set("deleteStatus", App.networkText())
  }

  onDeleteAccountResult(body) {
    _busy = false
    resetSecurityConfirms()
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("deleteStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    _view = "home"
    showGate(m["message"])
  }

  // ------------------------------------------------------------------
  // ログアウト
  // ------------------------------------------------------------------

  logout() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("securityStatus", "")
    bridgeCall("logout", "", "onLogoutResult", "onLogoutError")
  }

  onLogoutError(message) {
    _busy = false
    if (_logged) UI.set("securityStatus", App.networkText())
  }

  onLogoutResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines[0] != "ok") {
      var m0 = App.kvOf(lines)
      if (m0["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("securityStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["cancelled"] == "1") return
    UI.set("passkeyStatus", "")
    UI.set("securityStatus", "")
    showGate("ログアウトしました。")
  }

  // ------------------------------------------------------------------
  // リンク（利用規約・個人情報処理政策）
  // ------------------------------------------------------------------

  openPolicies() {
    Location.open("https://search3958.github.io/policies/", true)
  }

  openPoliciesSk() {
    Location.open("https://sk-hub.jp/policies/", true)
  }

  // Artichoke 名義のプライバシーポリシー（Worker が配信する唯一の URL）。
  openPrivacy() {
    Location.open("https://artichoke-account.artichoke-dg.workers.dev/privacy", true)
  }

  // ------------------------------------------------------------------
  // 詳細・開発者向け画面（developer.ui / fullscreen 遷移）
  // ------------------------------------------------------------------

  // 画面がマウントされたらホスト（host.js）が呼ぶ。ここで詳細データを読み込む。
  onDeveloperOpened(unused) {
    _onDeveloper = true
    resetDeveloperStatus()
    loadDeveloperData()
  }

  // メイン画面が（戻る・再マウントで）新しくマウントされたらホストが呼ぶ。
  // 画面の表示/非表示はノードごとなので、ログイン状態に合わせて付け直す。
  onMainScreenMounted(unused) {
    if (_logged) {
      UI.hide("gate")
      UI.show("shell")
      UI.show("mobileNav")
      UI.hide("passkeyList")
      setSeriesBadge(_series)
      resetSecurityConfirms()
      showView(_view)
    } else {
      UI.hide("shell")
      UI.hide("mobileNav")
      UI.show("gate")
      if (_gateMessage != "") UI.set("gateStatus", _gateMessage)
    }
  }

  resetDeveloperStatus() {
    UI.set("devSessionStatus", "")
    UI.set("devPasskeyStatus", "")
    UI.set("devMigrateStatus", "")
    UI.set("devMigrateResult", "")
    UI.set("devStorageStatus", "")
    UI.set("devStorageItems", "")
  }

  loadDeveloperData() {
    bridgeCall("devinfo", "", "onDevInfoResult", "onDevInfoError")
    bridgeCall("devpasskeys", "", "onDevPasskeysResult", "onDevPasskeysError")
  }

  openDeveloper() {
    if (!_logged) return
    _onDeveloper = true
    UI.navigate("developer")
  }

  armDeveloperHash(unused) {
    _autoOpenDeveloper = true
  }

  backToAccount() {
    _onDeveloper = false
    if (UI.canBack()) UI.back()
  }

  applyDevInfo(lines) {
    var m = App.kvOf(lines)
    var id = m["id"]
    if (id == null) id = "—"
    var series = m["series"]
    if (series == null) series = "—"
    var tokenId = m["tokenId"]
    if (tokenId == null) tokenId = "—"
    var sync = m["sync"]
    if (sync == null) sync = "—"
    var expires = m["expires"]
    if (expires == null) expires = "—"
    var renew = m["renew"]
    if (renew == null) renew = "—"
    var mode = m["mode"]
    if (mode == null) mode = "—"
    var key = m["key"]
    if (key == null) key = "—"
    UI.set("devAccount", id)
    UI.set("devSeries", series)
    UI.set("devToken", tokenId)
    UI.set("devSync", sync)
    UI.set("devExpires", expires)
    UI.set("devRenewAt", renew)
    UI.set("devMode", mode)
    UI.set("devKey", key)
  }

  onDevInfoError(message) {
    if (_logged) UI.set("devSessionStatus", App.networkText())
  }

  onDevInfoResult(body) {
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var m = App.kvOf(lines)
      if (m["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("devSessionStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["logged"] != "1") {
      sessionExpired("ログインの有効期限が切れました。もう一度ログインしてください。")
      return
    }
    applyDevInfo(lines)
    if (m["message"] != null) UI.set("devSessionStatus", m["message"])
  }

  onDevPasskeysError(message) {
    if (_logged) UI.set("devPasskeyStatus", App.networkText())
  }

  onDevPasskeysResult(body) {
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var m = App.kvOf(lines)
      if (m["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("devPasskeyStatus", App.failMessage(lines))
      }
      return
    }
    var xml = ""
    var count = 0
    var i = 1
    while (i < lines.count) {
      var parts = lines[i].split("\t")
      if (parts.count >= 3 && parts[0] == "item") {
        count = count + 1
        xml = xml + "<list-item id=\"devPkRow" + count.toString + "\" icon=\"key\">" + App.escXml(parts[1]) + "<text size=\"12\">" + App.escXml(parts[2]) + "</text></list-item>"
      }
      i = i + 1
    }
    if (DOM.exists("devPasskeyList")) {
      if (count == 0) {
        DOM.setContent("devPasskeyList", "<list-item id=\"devPkEmptyRow\" icon=\"info\">登録されているパスキーはありません。</list-item>")
      } else {
        DOM.setContent("devPasskeyList", xml)
      }
    }
    if (count > 0) {
      UI.set("devPasskeyStatus", count.toString + " 件のパスキーが登録されています。")
    } else {
      UI.set("devPasskeyStatus", "")
    }
  }

  renewToken() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("devSessionStatus", "更新しています…")
    bridgeCall("devrenew", "", "onDevSessionActionResult", "onDevSessionActionError")
  }

  reissueToken() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("devSessionStatus", "再発行しています…")
    bridgeCall("devreissue", "", "onDevSessionActionResult", "onDevSessionActionError")
  }

  onDevSessionActionError(message) {
    _busy = false
    if (_logged) UI.set("devSessionStatus", App.networkText())
  }

  onDevSessionActionResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("devSessionStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["logged"] != "1") {
      sessionExpired("ログインの有効期限が切れました。もう一度ログインしてください。")
      return
    }
    applyDevInfo(lines)
    if (m["message"] != null) UI.set("devSessionStatus", m["message"])
  }

  runMigrate() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("devMigrateStatus", "移行しています…")
    UI.set("devMigrateResult", "")
    // パスワードはホストが読み取った直後に画面と状態から消す（保存しない）。
    bridgeCall("devmigrate", "", "onDevMigrateResult", "onDevMigrateError")
    UI.set("devMigratePassword", "")
  }

  onDevMigrateError(message) {
    _busy = false
    if (_logged) UI.set("devMigrateStatus", App.networkText())
  }

  onDevMigrateResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("devMigrateStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["message"] != null) UI.set("devMigrateStatus", m["message"])
    var detail = ""
    var i = 1
    while (i < lines.count) {
      var parts = lines[i].split("\t")
      if (parts.count >= 2 && parts[0] == "detail") {
        if (detail != "") detail = detail + "\n"
        detail = detail + parts[1]
      }
      i = i + 1
    }
    UI.set("devMigrateResult", detail)
  }

  storagePut() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("devStorageStatus", "保存しています…")
    bridgeCall("devstorageput", "", "onDevStorageActionResult", "onDevStorageError")
  }

  storageGet() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("devStorageStatus", "取得しています…")
    bridgeCall("devstorageget", "", "onDevStorageGetResult", "onDevStorageError")
  }

  storageList() {
    if (_busy || !_logged) return
    _busy = true
    UI.set("devStorageStatus", "一覧を取得しています…")
    UI.set("devStorageItems", "")
    bridgeCall("devstoragelist", "", "onDevStorageListResult", "onDevStorageError")
  }

  onDevStorageError(message) {
    _busy = false
    if (_logged) UI.set("devStorageStatus", App.networkText())
  }

  onDevStorageActionResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("devStorageStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["message"] != null) UI.set("devStorageStatus", m["message"])
  }

  onDevStorageGetResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("devStorageStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["message"] != null) UI.set("devStorageStatus", m["message"])
    var i = 1
    while (i < lines.count) {
      var parts = lines[i].split("\t")
      if (parts.count >= 2 && parts[0] == "value") {
        UI.set("devStorageValue", App.pctDecode(parts[1]))
      }
      i = i + 1
    }
  }

  onDevStorageListResult(body) {
    _busy = false
    var lines = App.linesOf(body)
    if (lines.count == 0 || lines[0] != "ok") {
      var bad = App.kvOf(lines)
      if (bad["auth"] == "1") {
        sessionExpired(App.failMessage(lines))
      } else {
        UI.set("devStorageStatus", App.failMessage(lines))
      }
      return
    }
    var m = App.kvOf(lines)
    if (m["message"] != null) UI.set("devStorageStatus", m["message"])
    var text = ""
    var i = 1
    while (i < lines.count) {
      var parts = lines[i].split("\t")
      if (parts.count >= 3 && parts[0] == "item") {
        if (text != "") text = text + "\n"
        text = text + "・" + parts[1] + "  （" + parts[2] + "）"
      }
      i = i + 1
    }
    UI.set("devStorageItems", text)
  }
}
