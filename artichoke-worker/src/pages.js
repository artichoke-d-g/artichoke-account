// Static UI hosted directly by the Artichoke worker:
//   /login         (also /ui/login)  — login screen HTML host (password / passkey — 2 choices)
//   /login.js                        — login screen script (strict CSP: external script only)
//   Password and passkey are the two login choices here; an account may have either or both set,
//   but the screen never asks for both at once (the API's legacy mode "both" is not exposed).
//   /logout, /logout.html            — logout confirmation UI
//   /logout.js                       — logout UI script
//   /privacy                         — Artichoke privacy policy (the single canonical policy URL)
// Copies of the static pages live in artichoke-sdk/ (keep in sync).
// All DOM updates use textContent; messages to the host window use an explicit
// targetOrigin (the verified requester origin) plus the SDK-generated nonce.

// Artichoke privacy policy (minimal). Served at /privacy with a strict CSP (no scripts).
// Linked from the account screen, its footer and the login screen. Keep POLICY_VERSION in index.js
// and the revision date below in sync when the wording changes.
export const PRIVACY_HTML = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Artichoke プライバシーポリシー — Artichoke Account</title>
<meta name="description" content="Artichoke Development Group の Artichoke Account における個人情報の取り扱い（プライバシーポリシー）です。">
<meta name="robots" content="index, follow">
<link rel="canonical" href="https://artichoke-account.artichoke-dg.workers.dev/privacy">
<meta name="theme-color" content="#f8f8f9">
<style>
  :root { color-scheme: light; --brand: #00BBBB; --ink: #202124; --heading: #141C24; --muted: #5f6368; --line: #dadce0; --surface: #ffffff; --page: #f8f8f9; }
  * { box-sizing: border-box; }
  html, body { margin: 0; min-height: 100%; }
  body { background: var(--page); color: var(--ink); font-family: "Google Sans Flex", system-ui, -apple-system, "Segoe UI", "Hiragino Sans", "Noto Sans JP", sans-serif; -webkit-font-smoothing: antialiased; }
  a { color: #008c8c; text-decoration: underline; text-underline-offset: 2px; overflow-wrap: anywhere; }
  a:hover { color: #006f6f; }
  a:focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; border-radius: 4px; }
  .policy-page { width: 100%; max-width: 760px; margin: 0 auto; padding: 48px 24px 40px; }
  .policy-header { margin-bottom: 20px; }
  .policy-logo { display: block; width: 40px; height: 40px; margin-bottom: 12px; }
  .policy-eyebrow { margin: 0 0 4px; color: #008c8c; font-size: 12px; font-weight: 600; letter-spacing: .04em; }
  .policy-title { margin: 0; color: var(--heading); font-size: 28px; font-weight: 600; line-height: 1.35; overflow-wrap: anywhere; }
  .policy-subtitle { margin: 10px 0 0; color: var(--muted); font-size: 14px; line-height: 1.8; }
  .policy-card { padding: 30px 34px; border-radius: 52px; corner-shape: superellipse(1.6); background: var(--surface); box-shadow: 0 4px 32px rgba(0, 0, 0, .02); }
  .policy-card section + section { margin-top: 22px; padding-top: 20px; border-top: 1px solid #f1f3f4; }
  .policy-card h2 { margin: 0 0 8px; color: var(--heading); font-size: 16px; font-weight: 600; line-height: 1.5; }
  .policy-card p { margin: 0 0 6px; color: #3c4043; font-size: 14px; line-height: 1.85; }
  .policy-card p:last-child { margin-bottom: 0; }
  .policy-card ul { margin: 4px 0 6px; padding-left: 1.35em; }
  .policy-card li { margin: 0 0 4px; color: #3c4043; font-size: 14px; line-height: 1.8; }
  .policy-card li:last-child { margin-bottom: 0; }
  .policy-meta { color: var(--muted) !important; font-size: 13px !important; }
  .policy-foot { margin: 22px 0 0; text-align: center; font-size: 13px; }
  @media (max-width: 520px) {
    .policy-page { padding: 28px 14px 24px; }
    .policy-title { font-size: 23px; }
    .policy-card { padding: 22px 18px; border-radius: 32px; }
    .policy-card section + section { margin-top: 18px; padding-top: 16px; }
    .policy-card p, .policy-card li { font-size: 13px; line-height: 1.85; }
  }
  @media (max-width: 400px) {
    .policy-page { padding: 24px 10px 20px; }
    .policy-card { padding: 20px 15px; }
  }
</style>
</head>
<body>
<main class="policy-page">
  <header class="policy-header">
    <svg class="policy-logo" viewBox="0 0 20 20" role="img" aria-label="Artichoke">
      <path d="M19.4142 9.41421C19.7032 9.70324 19.8478 9.84776 19.9239 10.0315C20 10.2153 20 10.4197 20 10.8284V18C20 18.9428 20 19.4142 19.7071 19.7071C19.4142 20 18.9428 20 18 20H10.8284C10.4197 20 10.2153 20 10.0315 19.9239C9.84776 19.8478 9.70324 19.7032 9.41421 19.4142L5 15H13C13.9428 15 14.4142 15 14.7071 14.7071C15 14.4142 15 13.9428 15 13V5L19.4142 9.41421ZM9.17157 0C9.58032 0 9.7847 0 9.96847 0.0761205C10.1522 0.152241 10.2968 0.296756 10.5858 0.585786L15 5H7C6.05719 5 5.58579 5 5.29289 5.29289C5 5.58579 5 6.05719 5 7V15L0.585786 10.5858C0.296756 10.2968 0.152241 10.1522 0.0761205 9.96847C0 9.7847 0 9.58032 0 9.17157V2C0 1.05719 0 0.585786 0.292893 0.292893C0.585786 0 1.05719 0 2 0H9.17157Z" fill="#141C24"/>
      <path d="M19.4142 9.41421C19.7032 9.70324 19.8478 9.84776 19.9239 10.0315C20 10.2153 20 10.4197 20 10.8284V18C20 18.9428 20 19.4142 19.7071 19.7071C19.4142 20 18.9428 20 18 20H10.8284C10.4197 20 10.2153 20 10.0315 19.9239C9.84776 19.8478 9.70324 19.7032 9.41421 19.4142L5 15H13C13.9428 15 14.4142 15 14.7071 14.7071C15 14.4142 15 13.9428 15 13V5L19.4142 9.41421Z" fill="#00BBBB"/>
    </svg>
    <p class="policy-eyebrow">Artichoke Account</p>
    <h1 class="policy-title">Artichoke プライバシーポリシー</h1>
    <p class="policy-subtitle">Artichoke Development Group（以下「当方」）は、Artichoke Account および Artichoke のアカウント連携機能における個人情報を、このポリシーに従って取り扱います。</p>
  </header>

  <article class="policy-card">
    <section id="operator">
      <h2>運営</h2>
      <p>Artichoke Development Group</p>
    </section>

    <section id="information">
      <h2>取得する情報</h2>
      <ul>
        <li>アカウント ID（表示名）</li>
        <li>パスワードのハッシュ（元のパスワードは保存しません）</li>
        <li>パスキー（WebAuthn の公開鍵・資格情報 ID など）</li>
        <li>サービスごとの識別子（各サービスで使う shadow ID など）</li>
        <li>ログイン状態のトークン（ハッシュとして保存し、端末専用の復号キーはサーバーに保存しません）</li>
        <li>各サービスが Artichoke 経由で保存するデータへの参照（保存領域のパス・文字数・更新日時など）</li>
      </ul>
    </section>

    <section id="storage">
      <h2>保存先</h2>
      <p>Cloudflare Workers および Cloudflare D1（各サービスごとに専用の D1 データベース）に保存します。</p>
    </section>

    <section id="purpose">
      <h2>利用目的</h2>
      <ul>
        <li>Artichoke Account へのログイン</li>
        <li>Artichoke の各サービス間でのシングルサインオン（SSO）</li>
        <li>ユーザーが明示的に同期したデータの保存</li>
      </ul>
    </section>

    <section id="third-party">
      <h2>第三者提供</h2>
      <p>取得した情報を第三者に提供することはありません。ただし、ユーザーが利用するサービスへログインに必要な情報を受け渡す場合を除きます。</p>
    </section>

    <section id="retention">
      <h2>保存期間と削除</h2>
      <p>アカウントを削除すると、ログイン情報・パスキー・トークン・同意の記録・保存しているデータが削除され、元に戻せません。アカウントは <a href="https://artichoke-d-g.github.io/artichoke-account/">Artichoke Account 管理画面</a> の「セキュリティ」から、いつでも削除できます。</p>
    </section>

    <section id="series-policies">
      <h2>各サービスの規約・プライバシーポリシー</h2>
      <p>Artichoke Account で利用する各サービスには、それぞれの利用規約・プライバシーポリシーも適用されます。</p>
      <ul>
        <li><a href="https://search3958.github.io/policies/" target="_blank" rel="noopener noreferrer">Sentaro 利用規約・個人情報処理政策</a></li>
        <li><a href="https://sk-hub.jp/policies/" target="_blank" rel="noopener noreferrer">SK 利用規約・プライバシーポリシー</a></li>
      </ul>
      <p>同意が記録されるまで、Artichoke から各サービスへの自動ログイン（同期）は行われません。同意の状況は Artichoke Account 管理画面の「データとプライバシー」で確認・記録できます。</p>
    </section>

    <section id="contact">
      <h2>改定日とお問い合わせ</h2>
      <p class="policy-meta">最終改定日: 2026年12月21日（版: 2026-12-21）</p>
      <p>このポリシーについてのご質問やご意見は、<a href="https://docs.google.com/forms/d/e/1FAIpQLSegCKF2UdLdEA7cQ6y3PS3vlZ8fT29KnEyo26RDl15ocIM1Ig/viewform" target="_blank" rel="noopener noreferrer">お問い合わせフォーム</a> よりご連絡ください。</p>
    </section>
  </article>

  <p class="policy-foot"><a href="/login">Artichoke Account のログイン画面へ</a></p>
</main>
</body>
</html>
`;

export const LOGIN_HTML = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Artichoke Account</title>
<meta name="robots" content="noindex, nofollow">
<style>
  :root { color-scheme: light; --brand: #00BBBB; --brand-hover: #00A6A6; --brand-ink: #fff; --on-brand: #fff; --ink: #202124; --muted: #5f6368; --line: #dadce0; --surface: #ffffff; --page: #f8f8f9; --danger: #d93025; --success: #188038; }
  * { box-sizing: border-box; }
  html, body { margin: 0; min-height: 100%; }
  body { background: var(--page); color: var(--ink); font-family: "Google Sans Flex", system-ui, -apple-system, "Segoe UI", "Hiragino Sans", "Noto Sans JP", sans-serif; -webkit-font-smoothing: antialiased; }
  a { color: #008c8c; }
  [hidden] { display: none !important; }
  .account-page { min-height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 48px 24px 32px; }
  .account-header { width: 100%; max-width: 450px; margin-bottom: 18px; display: flex; flex-direction: column; align-items: flex-start; gap: 6px; }
  .account-logo { display: block; width: 40px; height: 40px; margin-bottom: 6px; }
  .account-title { margin: 0; color: var(--ink); font-size: 24px; font-weight: 500; letter-spacing: -0.2px; line-height: 1.3; }
  .account-subtitle { margin: 8px 0 0; color: var(--muted); font-size: 14px; line-height: 1.6; }
  .account-card { width: 100%; max-width: 450px; padding: 24px; border-radius: 52px; corner-shape: superellipse(1.6); background: var(--surface); box-shadow: 0 4px 32px rgba(0, 0, 0, .02); }
  .account-tabs { display: flex; gap: 4px; margin: -8px 0 28px; padding: 0; border-bottom: 1px solid var(--line); }
  .account-tab { position: relative; flex: 1; min-height: 44px; padding: 10px 12px; border: 0; background: transparent; color: var(--muted); font: inherit; font-size: 14px; font-weight: 500; cursor: pointer; transition: color 120ms ease, background-color 120ms ease; }
  .account-tab:hover { background: var(--page); }
  .account-tab:focus-visible { outline: 2px solid var(--brand); outline-offset: -2px; border-radius: 4px; }
  .account-tab[aria-selected="true"] { color: var(--brand); }
  .account-tab[aria-selected="true"]::after { content: ""; position: absolute; right: 8px; bottom: -1px; left: 8px; height: 2px; border-radius: 2px 2px 0 0; background: var(--brand); }
  .account-form { display: flex; flex-direction: column; gap: 20px; }
  .account-hidden { display: none; }
  .account-field { display: flex; flex-direction: column; gap: 7px; }
  .account-field label, .account-label { color: #3c4043; font-size: 14px; font-weight: 500; line-height: 1.4; }
  .account-field input { width: 100%; min-height: 52px; padding: 13px 14px; border: 1px solid var(--line); border-radius: 4px; outline: none; background: var(--surface); color: var(--ink); font: inherit; font-size: 16px; line-height: 1.4; transition: border-color 120ms ease, box-shadow 120ms ease; }
  .account-field input:hover { border-color: #9aa0a6; }
  .account-field input:focus { border-color: var(--brand); box-shadow: 0 0 0 1px var(--brand); }
  .account-field input:disabled { background: var(--page); color: #80868b; cursor: not-allowed; }
  .account-field input:user-invalid { border-color: var(--danger); }
  .modes { display: grid; grid-template-columns: repeat(2, 1fr); gap: 6px; margin: 0; padding: 4px; border-radius: 12px; background: #f1f3f4; }
  .mode { min-height: 40px; padding: 8px 4px; border: 0; border-radius: 9px; background: transparent; color: var(--muted); font: inherit; font-size: 13px; font-weight: 500; cursor: pointer; }
  .mode[aria-selected="true"] { background: var(--brand); color: var(--on-brand); font-weight: 700; }
  .mode:focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; }
  .mode:disabled { cursor: default; }
  .hint { margin: -8px 0 0; min-height: 1.5em; color: var(--muted); font-size: 12px; line-height: 1.5; }
  .consent { display: flex; align-items: flex-start; gap: 10px; margin: -4px 0 0; color: #3c4043; font-size: 13px; line-height: 1.65; cursor: pointer; }
  .consent input { flex: none; width: 18px; height: 18px; margin: 2px 0 0; accent-color: var(--brand); cursor: pointer; }
  .consent input:focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; }
  .consent input:disabled { cursor: not-allowed; }
  .consent a { color: #008c8c; }
  .actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; margin-top: 2px; }
  .btn { min-height: 40px; padding: 10px 22px; border-radius: 4px; font: inherit; font-size: 14px; line-height: 1.4; cursor: pointer; transition: background-color 120ms ease, box-shadow 120ms ease; }
  .btn.primary { border: 0; background: var(--brand); color: var(--on-brand); font-weight: 700; }
  .btn.primary:hover { background: var(--brand-hover); box-shadow: 0 1px 2px rgba(60, 64, 67, .30); }
  .btn.primary:focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; }
  .btn.primary:active { background: #009494; }
  .btn.primary:disabled { background: #7fd9d9; color: var(--on-brand); box-shadow: none; cursor: wait; }
  .btn.ghost { border: 0; background: transparent; color: var(--muted); font-weight: 500; }
  .btn.ghost:hover { background: #f1f3f4; }
  .btn.ghost:focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; }
  .btn.ghost:disabled { opacity: .5; cursor: default; }
  .account-status { min-height: 20px; margin: -8px 0 0; color: var(--muted); font-size: 13px; line-height: 1.5; }
  .account-status.error { color: var(--danger); }
  .account-status.success { color: var(--success); }
  .account-note { margin: 26px 0 0; padding-top: 10px; border-top: 1px solid #f1f3f4; color: var(--muted); font-size: 12px; line-height: 1.7; }
  @media (max-width: 520px) {
    .account-page { padding: 32px 16px 24px; }
    .account-card { background: none; padding: 0; box-shadow: none; }
    .account-tabs { margin-top: 0; }
  }
  @media (max-width: 400px) {
    .account-page { padding: 28px 12px 20px; }
    .account-title { font-size: 22px; }
  }
  @media (prefers-reduced-motion: reduce) {
    .account-tab, .account-field input, .btn, .mode { transition: none; }
  }
</style>
</head>
<body data-origins="__ALLOWED_ORIGINS__">
<main class="account-page">
  <header class="account-header">
    <svg class="account-logo" viewBox="0 0 20 20" role="img" aria-label="Artichoke">
      <path d="M19.4142 9.41421C19.7032 9.70324 19.8478 9.84776 19.9239 10.0315C20 10.2153 20 10.4197 20 10.8284V18C20 18.9428 20 19.4142 19.7071 19.7071C19.4142 20 18.9428 20 18 20H10.8284C10.4197 20 10.2153 20 10.0315 19.9239C9.84776 19.8478 9.70324 19.7032 9.41421 19.4142L5 15H13C13.9428 15 14.4142 15 14.7071 14.7071C15 14.4142 15 13.9428 15 13V5L19.4142 9.41421ZM9.17157 0C9.58032 0 9.7847 0 9.96847 0.0761205C10.1522 0.152241 10.2968 0.296756 10.5858 0.585786L15 5H7C6.05719 5 5.58579 5 5.29289 5.29289C5 5.58579 5 6.05719 5 7V15L0.585786 10.5858C0.296756 10.2968 0.152241 10.1522 0.0761205 9.96847C0 9.7847 0 9.58032 0 9.17157V2C0 1.05719 0 0.585786 0.292893 0.292893C0.585786 0 1.05719 0 2 0H9.17157Z" fill="#141C24"/>
      <path d="M19.4142 9.41421C19.7032 9.70324 19.8478 9.84776 19.9239 10.0315C20 10.2153 20 10.4197 20 10.8284V18C20 18.9428 20 19.4142 19.7071 19.7071C19.4142 20 18.9428 20 18 20H10.8284C10.4197 20 10.2153 20 10.0315 19.9239C9.84776 19.8478 9.70324 19.7032 9.41421 19.4142L5 15H13C13.9428 15 14.4142 15 14.7071 14.7071C15 14.4142 15 13.9428 15 13V5L19.4142 9.41421Z" fill="#00BBBB"/>
    </svg>
    <h1 class="account-title">Artichoke Account</h1>
    <p class="account-subtitle">ログインまたは新しいアカウントを作成します。</p>
  </header>

  <section class="account-card">
    <div class="account-tabs" role="tablist" aria-label="アカウント操作">
      <button class="account-tab" type="button" role="tab" id="tab-login" aria-controls="login-form" aria-selected="true" data-mode="login">ログイン</button>
      <button class="account-tab" type="button" role="tab" id="tab-register" aria-controls="register-form" aria-selected="false" data-mode="register">新規作成</button>
    </div>

    <form id="login-form" class="account-form" novalidate>
      <div class="account-field">
        <span class="account-label" id="login-method-label">ログイン方法</span>
        <div class="modes" role="tablist" aria-labelledby="login-method-label">
          <button type="button" class="mode" id="mode-password" data-mode="password" role="tab" aria-selected="true">パスワード</button>
          <button type="button" class="mode" id="mode-passkey" data-mode="passkey" role="tab" aria-selected="false">パスキー</button>
        </div>
      </div>
      <div class="account-field">
        <label for="id">ID</label>
        <input id="id" name="id" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="64" required>
      </div>
      <div class="account-field" id="password-field">
        <label for="password">パスワード</label>
        <input id="password" name="password" type="password" autocomplete="current-password" maxlength="128">
      </div>
      <p class="hint" id="mode-hint">ID とパスワードでログインします。</p>
      <label class="consent" for="login-consent">
        <input id="login-consent" name="consent" type="checkbox">
        <span><a href="/privacy" target="_blank" rel="noopener noreferrer">Artichoke プライバシーポリシー</a> と利用規約・個人情報処理政策に同意します</span>
      </label>
      <div class="actions">
        <button id="cancel" type="button" class="btn ghost">キャンセル</button>
        <button id="submit" type="submit" class="btn primary">ログイン</button>
      </div>
      <p id="status" class="account-status" role="status" aria-live="polite"></p>
    </form>

    <form id="register-form" class="account-form account-hidden" novalidate>
      <div class="account-field">
        <label for="register-id">ID</label>
        <input id="register-id" name="id" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="64" required>
      </div>
      <div class="account-field">
        <label for="register-password">パスワード</label>
        <input id="register-password" name="password" type="password" minlength="8" maxlength="128" autocomplete="new-password" required>
      </div>
      <div class="account-field">
        <label for="register-password-confirm">パスワード（確認）</label>
        <input id="register-password-confirm" name="password-confirm" type="password" minlength="8" maxlength="128" autocomplete="new-password" required>
      </div>
      <p class="hint" id="register-hint">ID は 64 文字以内、パスワードは 8 文字以上で入力してください。</p>
      <label class="consent" for="register-consent">
        <input id="register-consent" name="consent" type="checkbox">
        <span><a href="/privacy" target="_blank" rel="noopener noreferrer">Artichoke プライバシーポリシー</a> と利用規約・個人情報処理政策に同意します</span>
      </label>
      <div class="actions">
        <button id="register-cancel" type="button" class="btn ghost">キャンセル</button>
        <button id="register-submit" type="submit" class="btn primary">アカウントを作成</button>
      </div>
      <p id="register-status" class="account-status" role="status" aria-live="polite"></p>
    </form>

    <p class="account-note">認証情報はアカウントサービスへ送信され、元のサービスへ認証結果を安全に返します。パスワードはハッシュ値のみ保存され、端末専用の復号キーはサーバーに保存されません。<br>
    <a href="https://search3958.github.io/policies/">利用規約 および 個人情報処理政策</a> と <a href="/privacy">Artichoke プライバシーポリシー</a> をご確認のうえ、チェックを入れて続行してください。同意した日時は記録されます。</p>
  </section>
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
`;

// Static logout UI served by the Artichoke worker (/logout, /logout.html, /logout.js).
// Copies live in artichoke-sdk/logout.html and artichoke-sdk/logout.js (keep in sync).

export const LOGOUT_HTML = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Artichoke Account — ログアウト</title>
<meta name="robots" content="noindex, nofollow">
<style>
  :root { color-scheme: light; --brand: #00BBBB; --brand-hover: #00A6A6; --on-brand: #fff; --ink: #202124; --muted: #5f6368; --line: #dadce0; --surface: #ffffff; --page: #f8f8f9; }
  * { box-sizing: border-box; }
  html, body { margin: 0; min-height: 100%; }
  body { background: var(--page); color: var(--ink); font-family: "Google Sans Flex", system-ui, -apple-system, "Segoe UI", "Hiragino Sans", "Noto Sans JP", sans-serif; -webkit-font-smoothing: antialiased; }
  [hidden] { display: none !important; }
  .account-page { min-height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 48px 24px 32px; }
  .account-header { width: 100%; max-width: 450px; margin-bottom: 18px; display: flex; flex-direction: column; align-items: flex-start; gap: 6px; }
  .account-logo { display: block; width: 40px; height: 40px; margin-bottom: 6px; }
  .account-title { margin: 0; color: var(--ink); font-size: 24px; font-weight: 500; letter-spacing: -0.2px; line-height: 1.3; }
  .account-subtitle { margin: 8px 0 0; color: var(--muted); font-size: 14px; line-height: 1.6; }
  .account-card { width: 100%; max-width: 450px; padding: 24px; border-radius: 52px; corner-shape: superellipse(1.6); background: var(--surface); box-shadow: 0 4px 32px rgba(0, 0, 0, .02); }
  .account-icon { width: 44px; height: 44px; margin-bottom: 14px; border-radius: 50%; display: grid; place-items: center; background: var(--brand); color: var(--on-brand); }
  .account-icon svg { display: block; width: 22px; height: 22px; }
  .logout-title { margin: 0 0 8px; color: var(--ink); font-size: 20px; font-weight: 500; line-height: 1.4; }
  .account-text { margin: 0 0 10px; color: var(--muted); font-size: 14px; line-height: 1.7; }
  .requester { margin: 0; color: var(--muted); font-size: 13px; line-height: 1.6; }
  .requester span { font-family: ui-monospace, monospace; font-size: 12px; color: var(--ink); word-break: break-all; }
  .actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; margin-top: 20px; }
  .btn { min-height: 40px; padding: 10px 22px; border-radius: 4px; font: inherit; font-size: 14px; line-height: 1.4; cursor: pointer; transition: background-color 120ms ease, box-shadow 120ms ease; }
  .btn.primary { border: 0; background: var(--brand); color: var(--on-brand); font-weight: 700; }
  .btn.primary:hover { background: var(--brand-hover); box-shadow: 0 1px 2px rgba(60, 64, 67, .30); }
  .btn.primary:focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; }
  .btn.primary:active { background: #009494; }
  .btn.primary:disabled { background: #7fd9d9; color: var(--on-brand); box-shadow: none; cursor: not-allowed; }
  .btn.ghost { border: 0; background: transparent; color: var(--muted); font-weight: 500; }
  .btn.ghost:hover { background: #f1f3f4; }
  .btn.ghost:focus-visible { outline: 2px solid var(--brand); outline-offset: 2px; }
  .btn.ghost:disabled { opacity: .5; cursor: default; }
  .account-status { min-height: 20px; margin: 12px 0 0; color: var(--muted); font-size: 13px; line-height: 1.5; }
  .account-note { margin: 22px 0 0; padding-top: 10px; border-top: 1px solid #f1f3f4; color: var(--muted); font-size: 12px; line-height: 1.7; }
  @media (max-width: 520px) {
    .account-page { padding: 32px 16px 24px; }
    .account-card { background: none; padding: 0; box-shadow: none; }
  }
  @media (max-width: 400px) {
    .account-page { padding: 28px 12px 20px; }
    .account-title { font-size: 22px; }
  }
  @media (prefers-reduced-motion: reduce) { .btn { transition: none; } }
</style>
</head>
<body>
<main class="account-page">
  <header class="account-header">
    <svg class="account-logo" viewBox="0 0 20 20" role="img" aria-label="Artichoke">
      <path d="M19.4142 9.41421C19.7032 9.70324 19.8478 9.84776 19.9239 10.0315C20 10.2153 20 10.4197 20 10.8284V18C20 18.9428 20 19.4142 19.7071 19.7071C19.4142 20 18.9428 20 18 20H10.8284C10.4197 20 10.2153 20 10.0315 19.9239C9.84776 19.8478 9.70324 19.7032 9.41421 19.4142L5 15H13C13.9428 15 14.4142 15 14.7071 14.7071C15 14.4142 15 13.9428 15 13V5L19.4142 9.41421ZM9.17157 0C9.58032 0 9.7847 0 9.96847 0.0761205C10.1522 0.152241 10.2968 0.296756 10.5858 0.585786L15 5H7C6.05719 5 5.58579 5 5.29289 5.29289C5 5.58579 5 6.05719 5 7V15L0.585786 10.5858C0.296756 10.2968 0.152241 10.1522 0.0761205 9.96847C0 9.7847 0 9.58032 0 9.17157V2C0 1.05719 0 0.585786 0.292893 0.292893C0.585786 0 1.05719 0 2 0H9.17157Z" fill="#141C24"/>
      <path d="M19.4142 9.41421C19.7032 9.70324 19.8478 9.84776 19.9239 10.0315C20 10.2153 20 10.4197 20 10.8284V18C20 18.9428 20 19.4142 19.7071 19.7071C19.4142 20 18.9428 20 18 20H10.8284C10.4197 20 10.2153 20 10.0315 19.9239C9.84776 19.8478 9.70324 19.7032 9.41421 19.4142L5 15H13C13.9428 15 14.4142 15 14.7071 14.7071C15 14.4142 15 13.9428 15 13V5L19.4142 9.41421Z" fill="#00BBBB"/>
    </svg>
    <h1 class="account-title">Artichoke Account</h1>
    <p class="account-subtitle">この端末からログアウトします。</p>
  </header>

  <section class="account-card">
    <div class="account-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3"/><path d="M10 17l5-5-5-5"/><path d="M15 12H3"/></svg>
    </div>
    <h2 class="logout-title">ログアウトしますか？</h2>
    <p class="account-text">すべての Artichoke サービスで、この端末のログインが無効になります。</p>
    <p class="requester">要求元: <span id="requester">(確認中…)</span></p>
    <div class="actions">
      <button id="cancel" type="button" class="btn ghost">キャンセル</button>
      <button id="confirm" class="btn primary" type="button">ログアウト</button>
    </div>
    <p id="status" class="account-status" role="status" aria-live="polite"></p>
    <p class="account-note">ログアウトすると、この端末の認証情報は削除され、すべての Artichoke サービスでログインが無効になります。パスワードは変更されません。</p>
  </section>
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
