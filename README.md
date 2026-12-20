# Artichoke Account 実装・検証パッケージ

Google Doc「Artichoke Account 設計及び思想」に基づく、**Artichoke Account 中央システム**・**Sentaro 系列拡張**・**SK 系列接続仕様/リファレンス**の実装と自動テストです。

- 対象 Cloudflare アカウント（account ID・D1 ID・系列 Worker の URL は公開リポジトリでは伏せています。`wrangler.toml` のプレースホルダーを各自の値に置き換えてください）
  - Artichoke 中央: Cloudflare アカウント `Artichoke-DG`（公開 URL: `https://artichoke-account.artichoke-dg.workers.dev`）
  - Sentaro 既存 Worker/D1: 既存 Worker `sentaro-0f8-accounts` / 既存 D1（既存テーブル `accounts`・`login_rate_limit` は変更しない）

## ディレクトリ構成

```
artichoke-account/
├── README.md                              ← このファイル
├── package.json                           ← npm test / build スクリプト
├── index.html / page.css / host.js / logo.svg
│                                          ← 一般向けアカウント管理画面（GitHub Pages: https://artichoke-d-g.github.io/artichoke-account/）。
│                                            mosaicboard v5（共有エンジン: https://search3958.github.io/frameworks/mosaicboard/v5/）で描画
├── app/                                   ← 管理画面の mosaicboard アプリ（manifest.json / main.ui / logic.wren）
├── developer.html / developer.css / developer.js
│                                          ← 詳細・開発者向けコンソール（token_id・同期状態・復号キー・新ストレージ・移行結果）
├── artichoke-worker/                      ← 中央システム（Cloudflare Worker）
│   ├── wrangler.toml                      ← デプロイ設定（account_id / database_id はプレースホルダー）
│   ├── schema.sql                         ← D1 スキーマ（series, tokens, passkeys, recovery_flags, …）
│   ├── package.json
│   └── src/
│       ├── index.js                       ← ログイン6ステップ / 更新 / データアクセス / ログアウト / 管理API
│       ├── webauthn.js                    ← WebAuthn(パスキー) 登録・認証検証（ES256/RS256, DER→P1363）
│       ├── cbor.js                        ← CBOR デコーダ/エンコーダ（attestationObject・COSE 鍵）
│       ├── pages.js                       ← Worker 配信 HTML ホスト: /login(/ui/login)・/login.js・/logout(/logout.html)・/logout.js（CSP 付き）
│       └── util.js                        ← base64url / SHA-256 / HMAC / AES-256-GCM 等
├── artichoke-sdk/                         ← Web クライアントSDK
│   ├── artichoke-client.js                ← ArtichokeClient（ログイン・UI ログイン・端末鍵管理・24h更新・request_id・ログアウト）
│   ├── login.html / login.js              ← Worker 配信ログイン画面のコピー（pages.js と同一内容）
│   ├── logout.html / logout.js            ← ステップ0 ログアウト UI（Worker の pages.js と同一内容）
├── scripts/e2e-production-check.mjs       ← 本番実動確認（一時テストアカウントで 登録→Artichokeログイン→新ストレージ→移行→ログアウト）
├── sentaro-0f8-extension/                 ← Sentaro 系列（既存 sentaro-0f8-accounts への後方互換拡張）
│   ├── artichoke-extension.js             ← /v1/artichoke/* ハンドラ（verify / store-token-hash / data / revoke）
│   ├── schema_artichoke.sql               ← 追加テーブルのみ（既存テーブル変更なし）
│   ├── build-patched-worker.mjs           ← 既存 worker.js + 拡張を1ファイルに結合するビルド
│   ├── wrangler.toml                      ← 既存 Worker 用デプロイ設定（account_id / database_id はプレースホルダー）
│   └── dist/                              ← ビルド成果物（ローカルのみ・.gitignore 対象。現行 worker.js 全文を含むため公開しない）
├── sentaro-existing/                      ← 現行本番の読み取り専用バックアップ（ローカルのみ・.gitignore 対象）
│   ├── worker.js                          ← デプロイ済み worker.js（無改変・ローカル専用）
│   ├── schema.sql                         ← sqlite_master から取得した現行スキーマ
│   ├── bindings.json                      ← Binding/Secrets 名/D1 情報
│   └── NOTES.md                           ← 現行構造の分析メモ
├── PRODUCTION_STATUS.md                   ← 本番運用メモ（ローカルのみ・.gitignore 対象）
├── .gitignore                             ← ローカル専用ファイル・ビルド生成物の除外設定
├── docs/SK_SERIES_SPEC.md                 ← SK 系列 接続仕様書（完全な API 契約）
├── sk-reference/                          ← SK 側リファレンス実装（Worker + D1 + Firebase移行クライアント）
│   ├── sk-series-reference.mjs / schema.sql / wrangler.toml
│   ├── firebase-migration-client.js
│   └── README.md
└── tests/                                 ← Node.js 自動テスト（node:test + node:sqlite、外部依存なし）
    ├── helpers/{d1.mjs, harness.mjs, authenticator.mjs}
    ├── artichoke-login.test.mjs
    ├── artichoke-tokens.test.mjs
    ├── sentaro.test.mjs
    └── sdk.test.mjs
```

## テスト実行

```bash
cd artichoke-account
node --test tests/*.test.mjs   # Node 22.14+（node:sqlite / global fetch / Web Crypto を使用）
```

> **公開リポジトリでの注意**: `sentaro-existing/` と `sentaro-0f8-extension/dist/` は `.gitignore` で公開対象外にしています（現行本番 Worker の全文を含むため）。テストハーネス（`tests/helpers/harness.mjs`・`d1.mjs`）はこの 2 つを読み込むので、全 28 テストの実行にはローカルに `sentaro-existing/`（`worker.js`・`schema.sql`）とビルド済み `sentaro-0f8-extension/dist/worker.patched.mjs` が必要です。

テストは実際の Worker コード（中央 `src/index.js`、ビルド済み `dist/worker.patched.mjs`、SDK）をインメモリで実行し、D1 は `node:sqlite` 互換シム、系列間通信は HMAC 署名を検証するモック系列サーバー（Node の global fetch を差し替え）で行います。

`tests/register-compat.test.mjs` は上記のローカル専用ファイルを使わずに単独で実行できます（中央 Worker・D1 シム・HMAC 検証付きモック系列だけで動くので `node --test tests/register-compat.test.mjs`）。`/v1/auth/register` の 1–64 文字 ID と、外部認証系列（SK）での登録直後の挙動を検証します。

### カバレッジ（設計ドキュメント要件との対応）

| 要件 | 実装 | テスト |
|---|---|---|
| ログイン 6 ステップ・pending 検証・他系列通知完了後にのみ応答 | `artichoke-worker/src/index.js` `handleLogin` | `artichoke-login.test.mjs` 「login 6 steps…」（series-b を 150ms 遅延させ応答時間と通知完了を確認。verify 呼び出し時点の DB 行が `pending`/暗号文なし） |
| 新規登録 `POST /v1/auth/register`（系列の `/v1/artichoke/register` へ HMAC 中継 → 通常の 6 ステップログイン完了）・重複 ID 拒否・0F8 互換ハッシュ・ID は `normalizeUserId` と同じ 1–64 文字。系列が登録直後の password `verify` を `401 invalid_credentials` で拒否する外部認証系列（SK 等）では、登録は成功として `201 { ok:true, registered:true, id, series_id, login_completed:false }` を返す（トークン・復号キー・SSO Cookie なし。401 以外の失敗は従来どおりエラー） | `handleRegister` / `validateRegisterId` / 拡張 `handleRegister` | `artichoke-login.test.mjs`「register: …」2 件、`sentaro.test.mjs`「register extension…」（`v1$pbkdf2-sha256$12000$…` / `$8000$…`・`accounts` 行の既定値・0F8 ログイン互換）、`register-compat.test.mjs`（21〜64 文字 `sk_` ID・65 文字 `invalid_id`・SK 型の `login_completed:false`・Sentaro 型の従来挙動・401 以外の失敗） |
| AES-256-GCM 暗号化トークン・復号キーはサーバー DB に存在しない | `mintAndSync` / `decryptTokenRecord` / `handleLogin` | 同上（DB ダンプ全体に `decrypt_key`・生トークンが含まれないこと、暗号文が復号キーで復号でき SHA-256 が `token_hash` と一致すること） |
| ログイン方法はパスワードかパスキー（2 択。どちらもアカウントに設定可能） | `handleLogin` (`mode: password/passkey`。旧 `both` は後方互換のため API のみ受理し UI には出さない), `webauthn.js` | 「login modes: passkey registration/authentication and legacy 'both' (backend compatibility)」（登録・認証・リプレイ拒否・署名改ざん拒否・`both` で誤パスワード拒否） |
| トークン寿命 3 日・24h 再発行・旧トークン即時無効 | `handleRenew`（`TOKEN_TTL_MS=72h`, `RENEW_AFTER_MS=24h`） | `artichoke-tokens.test.mjs` テスト1（23h は `renewal_not_due`、24h+1s で更新、旧トークンは即 `token_revoked`） |
| 再送 30 秒猶予・再送で別新トークン発行＋直前新トークン即時無効・30 秒後拒否 | `handleRenew` revoked 分岐 + `token_retries` テーブル | 同上（同 `renewal_request_id` 10s 後の再送で T3 発行・T2 は `superseded_by_retry` で即失効・系列からも revoke。30.001s 後は `renewal_retry_window_expired`。別 `request_id` は `token_revoked`） |
| データアクセス 4 ステップ・`request_id` 重複排除 | `handleData` + `request_dedup` / 系列側 `artichoke_request_dedup` | `artichoke-login.test.mjs` 「data access 4 steps…」（Artichoke 再送は `X-Artichoke-Replayed: 1` で系列へ再送せず、返すのは `{dedup,replayed,status,ok}` の最小メタのみ。保存行も `{"dedup":true,"status":200,"ok":true}` だけで本文・復号データを含まない。24h TTL で自動掃除）、`sentaro.test.mjs`（系列単体で同 `request_id` の 2 回目が再実行されず最小メタ応答、期限切れ後の再実行） |
| ログアウト ステップ 0〜4・期限切れはクライアント完結 | `handleLogout`, `auth logout` SDK, `pages.js` | `artichoke-login.test.mjs` 「logout steps 0-4…」「logout UI page…」、`sdk.test.mjs` 「logout via iframe UI…」 |
| 系列間同期 最大3回リトライ → 失敗時フォールバック通知（所有系列のみ）→ 管理復帰フラグ → 次回要求で再発行指示 | `syncToSeries`（retries=3）, `findRelevantRecoveryFlags`, `handleReissue`, `/v1/admin/recovery` | `artichoke-tokens.test.mjs` テスト2・3（series-c 503 で試行数 4、`degraded/partial/failed_series/limited_to_series`、所有系列では利用可・失敗系列指定は 409、フラグ後 `token_reissue_required`、復旧後の再発行で全系列同期・フラグ解除） |
| Sentaro 新テーブル追加・既存無破壊・移行時全復号返却・新保存体系（パス平文・値のみ内部鍵 AES-256-GCM） | `sentaro-0f8-extension/artichoke-extension.js`, `schema_artichoke.sql`, `build-patched-worker.mjs` | `sentaro.test.mjs`（HMAC 検証、pending/revoked/expired、DB の path 平文・値暗号文・AAD によるパス差し替え検知、`/v1/migrate` で既存 0F8 暗号化ドメインを全復号返却＋新ストレージへ複製、スキップ・失敗が 0 件の完全移行時のみ `accounts.data` を `{"v":2,"domains":{}}` にクリア（1 件でもあれば不変）、既存 `/v1/data` は空を返す） |
| Worker 配信のログイン HTML ホスト（`/login` `/ui/login`・CSP・パスワード/パスキーの 2 択切替・**系列選択なし**・`ログイン`/`新規作成` 2 タブ） | `artichoke-worker/src/pages.js` (`LOGIN_HTML`/`LOGIN_JS`), `src/index.js` ルーティング | `artichoke-login.test.mjs` 「login HTML host page…」（200/CSP `connect-src 'self'`/`frame-ancestors`/ブランド色 `#00BBBB`・`#141C24`/2モード・`both` 不存在/`<select>`・系列ラベル・Sentaro 表記なし/新規作成フォーム・`:user-invalid`/インラインスクリプト・ハンドラなし/postMessage targetOrigin+nonce/HTML 属性エスケープ） |
| 系列の自動判定（`series_id` 省略時）: ログイン・パスキー options・新規登録 | `handleLogin`（有効な全系列へ順に verify、passkey はパスケイの系列）/ `handlePasskeyAuthOptions` / `handleRegister`（`DEFAULT_SERIES_ID` 既定 `sentaro`） | `artichoke-login.test.mjs` 「login/register/passkey without series_id…」（Sentaro・2番目のモック系列の探索、誤パスワードで全系列照会後の 401、pending→active と series_id 確定、パスキーは系列を自動取得、登録は既定系列、明示した未知系列は 400）・`sdk.test.mjs`「SDK: common client…」 |
| SDK: Worker ホストのログイン UI（iframe/popup）・既定 URL は `${baseUrl}/login`・strict origin/source/nonce 検証・資格情報保存 | `artichoke-sdk/artichoke-client.js` (`loginWithUI`, `_presentLoginUI`, `loginUiUrl`) | `sdk.test.mjs` 「login via Worker-hosted login UI…」（iframe/popup/cancel/偽 origin・nonce・source 無視/保存後にデータ要求成功） |
| SDK: 復号キー端末管理・24h 更新（同一 `renewal_request_id` 再送）・`request_id` 付きデータアクセス・復帰自動化・postMessage origin/nonce 検証 | `artichoke-sdk/artichoke-client.js` | `sdk.test.mjs` 全 6 テスト |
| SK 系列: 本番非接触・完全 API 契約仕様・Firebase 維持＋シャドウアカウント参照実装 | `docs/SK_SERIES_SPEC.md`, `sk-reference/` | 構文チェック（node --check）実施。SK 側実環境への接続は未実施（仕様書の手順を参照） |

## デプロイ手順（初回デプロイ用。本番反映状態は下記参照）

### A. Artichoke 中央 Worker（Artichoke-DG）

```bash
cd artichoke-worker
# 1) D1 作成（ダッシュボードで作成済みなら database_id を wrangler.toml に記入）
npx wrangler d1 create artichoke-account --location apac
# 2) スキーマ適用
npx wrangler d1 execute artichoke-account --file=schema.sql --remote
# 3) Secrets（値は各自生成。リポジトリ・ログに残さない）
npx wrangler secret put ADMIN_API_KEY        # 例: openssl rand -base64 32
npx wrangler secret put SERIES_AUTH_SECRET   # 系列と共有（Sentaro 側と同じ値）
# （任意）系列専用: npx wrangler secret put SERIES_SECRET_SENTARO
# 4) デプロイ
npx wrangler deploy
# 5) 系列登録（Sentaro）
curl -X POST https://artichoke-account.<subdomain>.workers.dev/v1/admin/series \
  -H "Authorization: Bearer $ADMIN_API_KEY" -H "Content-Type: application/json" \
  -d '{"series_id":"sentaro","name":"Sentaro","base_url":"https://<your-sentaro-series-worker>.workers.dev"}'
```

必要な Worker Secrets:
| 名前 | 用途 |
|---|---|
| `ADMIN_API_KEY` | `/v1/admin/*` の Bearer 認証（16 文字以上、実運用 32 文字以上推奨） |
| `SERIES_AUTH_SECRET` | 系列サーバー間 HMAC-SHA256 の共有シークレット（32 文字以上） |
| `SERIES_SECRET_<ID>`（任意） | 系列ごとに別シークレットにする場合（例 `SERIES_SECRET_SENTARO`） |

`[vars]`: `RP_ID`（WebAuthn RP ID、既定 `artichoke-d-g.github.io`）、`ALLOWED_ORIGINS`（カンマ区切り。コードの既定は `https://artichoke-d-g.github.io,https://search3958.github.io`、`wrangler.toml` は本番用に `https://artichoke.sk-hub.jp`・`https://sk-hub.jp`・`https://account.sk-hub.jp` も列挙）、`ARTICHOKE_RETRY_DELAY_MS`（既定 150）。

### D. Cookie 自動ログイン（中央 SSO）と `POST /v1/sso/bootstrap`

`ALLOWED_ORIGINS` に完全一致するページ（`https://artichoke-d-g.github.io`・`https://search3958.github.io`・`https://artichoke.sk-hub.jp`・`https://sk-hub.jp`・`https://account.sk-hub.jp`）は、中央の HttpOnly Cookie `artichoke_sso` で `/v1/sso/session`・`/v1/sso/issue`・`/v1/sso/check`・`/v1/sso/exchange` を利用できます（`passkey.html` の中継許可オリジンは広げていません）。

SK のようにログインの表側を自系列（Firebase）で持つ系列が中央 SSO セッションを作るための口が `POST /v1/sso/bootstrap` です（`Origin` は `ALLOWED_ORIGINS` のいずれか必須、Cookie を設定するため `Access-Control-Allow-Credentials: true`）。

- 入力: `{ series_id, id, grant }`
- `grant = base64url(payloadJson) + "." + base64url(HMAC-SHA256(seriesSecret, base64url(payloadJson)))`
  - `payload = { series_id, id, sub, iat, exp, nonce }`
  - `series_id` は系列 ID（例 `sk`）、`id` は中央のアカウント ID（例 `sk_` + 小文字の Firebase UID）でリクエストの `id` と完全一致させる。`sub` は系列側の識別子（情報用）。
  - `iat` / `exp` は **Unix 秒**。`1 <= exp - iat <= 300`（推奨 `exp = iat + 60`）。時計のずれは ±120 秒許容。
  - `nonce` は `[A-Za-z0-9_-]{16,64}`（18〜24 バイト乱数の base64url を推奨）。`sso_bootstrap_nonces` で単回消費し、再利用は `401 grant_reused`。
  - HMAC の鍵は系列シークレット（`seriesSecret(env, series)`。SK は `SERIES_SECRET_SK`）を UTF-8 としたもの、署名対象は送信する `base64url(payloadJson)` 文字列そのもの。
- 検証成功で通常ログインと同じ `{ ok, token_id, decrypt_key, series_id, id, expires_at, ... }` を返し、`Set-Cookie: artichoke_sso=...` を付与します（`mintAndSync` は `created_by: "series-sso"`）。
- 失敗: 署名不正・形式不正・`series_id`/`id` 不一致・期限切れは `401`（`invalid_grant` / `grant_expired` / `grant_not_yet_valid`）、許可外 Origin は `403 origin_not_allowed`。検証に失敗した grant は nonce を消費しません。
- **トップレベルフォーム版 `POST /v1/sso/bootstrap-form`**（Safari/ITP 向け）: 系列のページが隠しフォームで直接この Worker へ遷移し、`application/x-www-form-urlencoded` で `{ series_id, id, grant, return_to }` を POST します。サードパーティ Cookie を拒否するブラウザ（Safari/ITP）では、クロスサイト fetch の `Set-Cookie` が保存されないため、この経路で Worker オリジンをファーストパーティとして `artichoke_sso` Cookie を保存します。
  - `Origin` は `ALLOWED_ORIGINS` のいずれか必須（ブラウザが付ける Origin を検証。フォーム POST なので CSRF 対策も兼ねる）。grant はリクエスト本文にのみ載せ、URL には出しません（単回・60 秒は通常の bootstrap と同じ）。
  - `return_to` は HTTPS かつ `ALLOWED_ORIGINS` の完全一致オリジン（`/v1/sso/check` と同じ検証。フラグメントは捨てる）。
  - 成功時は 302 で `return_to` に戻り、`Set-Cookie: artichoke_sso=...`（HttpOnly / Secure / SameSite=None）、`Cache-Control: no-store`、`Referrer-Policy: no-referrer` を付けます。応答本文・リダイレクト先 URL に `token_id` / `decrypt_key` / grant は含めません。着地したページは既存の `trySilentSSO` または Safari/ITP のトップレベル往復（`/v1/sso/check` → `#artichoke_sso_code` → `/v1/sso/exchange`）でログインします。
  - `GET /v1/sso/session` の応答に `form_bootstrap: true` を入れています（系列のページが「フォーム版が対応済みか」を確かめるための目印）。
  - 失敗時は通常の API と同じ JSON エラー（`403 origin_not_allowed` / `400 invalid_return_to` / `415 form_required` / `401 invalid_grant` 等）を返します。

### E. プライバシーポリシーと同意の記録

- **Artichoke プライバシーポリシー**: `GET /privacy`（Worker 配信、唯一の URL `https://artichoke-account.artichoke-dg.workers.dev/privacy`）。`pages.js` の `PRIVACY_HTML`。スクリプトなしの静的 HTML（CSP `default-src 'none'; style-src 'unsafe-inline'; connect-src 'none'`）。管理画面の「プライバシーと利用規約」カード・管理画面フッター・`/login` の同意チェック欄から同じ URL にリンクします。
- **同意の記録（中央 D1 `consents`、1 アカウント 1 行）**: `user_id` / `series_id` / `policy_version` / `terms_agreed_at` / `privacy_agreed_at` / `source` / `created_at` / `updated_at`。`policy_version`（`index.js` の `POLICY_VERSION`）が現在の版と一致し、両方の日時があるときだけ「同意済み」とみなします（古い版・未記録は未同意）。
  - 記録経路: ログイン成功（`source: login`）・新規登録（`register`）・系列 bootstrap=SK の「接続する」（`series-connect`）・管理画面の同意ボタン `POST /v1/account/consent { agree: true }`（`admin`）。
  - ログイン画面 `/login` はログイン・新規作成の両フォームに同意チェック（未チェックでは送信しない）とプライバシーポリシーへのリンクを置きます。
  - `GET /v1/sso/session` と認証済み API（`/v1/passkeys/list`・`/v1/account/info`・`/v1/account/consent`）は `consent: { agreed, policy_version, terms_agreed_at, privacy_agreed_at, agreed_at, current_policy_version }` を返します。
  - **未同意のアカウントは SSO でも連携同意済みとして扱わない**: `POST /v1/sso/issue`・`POST /v1/sso/exchange` は `403 consent_required`、`GET /v1/sso/check` はハンドオフコードを発行せず `#artichoke_sso_none=1&artichoke_sso_consent_required=1&state=...` へ 302 します。
  - Sentaro 側 `frameworks/client-service.js` は `/v1/sso/session` の `consent.agreed` を確認し、未同意ならサイレント SSO・`/v1/sso/check` 往復・自動連携（紐付け・自動移行）・自動リカバリを行いません（`sso_skipped_consent_required` / `silent_sso_skipped_consent_required` / `auto_link_skipped_consent_required` / `artichoke_recover_skipped_consent_required` をログ）。端末の Artichoke 資格情報がある場合は `POST /v1/account/consent`（読み取り）で同意を確認します。
  - アカウント削除（`POST /v1/account/delete`）で `consents` 行も削除します。

### B. Sentaro 既存 Worker への後方互換拡張

1. 追加スキーマ適用（**追加テーブルのみ**。既存 `accounts` / `login_rate_limit` は変更しない）:
   ```bash
   cd sentaro-0f8-extension
   npx wrangler d1 execute sentaro-0f8-accounts --file=schema_artichoke.sql --remote
   ```
2. Secrets 追加（既存 `ACCOUNT_MASTER_SECRET` / `DOMAIN_INDEX_SECRET` / `TOKEN_PBKDF2_PEPPER` / `TOKEN_SIGNING_SECRET` はそのまま）:
   ```bash
   npx wrangler secret put SERIES_AUTH_SECRET   # Artichoke 中央と同じ値
   npx wrangler secret put STORAGE_MASTER_KEY   # 32 バイト base64url か 32 文字以上の乱数
   ```
3. パッチ済み Worker のビルド（`sentaro-existing/worker.js` は無改変のまま読み込み）:
   ```bash
   node sentaro-0f8-extension/build-patched-worker.mjs   # dist/worker.patched.mjs を生成
   ```
4. デプロイ（ロールバック用に現行版はローカルの `sentaro-existing/` に無改変で保存。公開リポジトリには含めない）:
   ```bash
   cd sentaro-0f8-extension
   npx wrangler deploy --config wrangler.toml
   ```
5. 確認: `GET /health`（従来の `service: sentaro-0f8-accounts`）と `GET /v1/artichoke/health` が両方 `ok:true`、既存の 0F8 ログイン・データ読み出しが従来通り動くこと。

### C. SDK の使い方（最小例）

```js
import { ArtichokeClient } from "./artichoke-sdk/artichoke-client.js";

const client = new ArtichokeClient({ baseUrl: "https://artichoke-account.example.workers.dev", seriesId: "sentaro" });

// ログイン（SDK 直接 API: パスワード / パスキー。旧 'both' はバックエンド互換のみ）
await client.login({ id: "alice", mode: "password", password: "…" });
// await client.login({ id: "alice", mode: "passkey" });
// await client.login({ id: "alice", mode: "both", password: "…" });

// 新規登録（系列に 0F8 互換のアカウントを作成し、そのまま 6 ステップログインを完了して資格情報を端末に保存）
await client.register({ id: "alice", password: "…" });

// ログイン（Worker がホストするログイン画面 /login を iframe か popup で開く）
//   loginUiUrl の既定値は `${baseUrl}/login`（Artichoke Worker ホスト）。
//   mode は表示方法（"iframe" | "popup"）、loginMode が認証方式（password | passkey の 2 択）。
//   tab で最初に開くタブ（"login" | "register"）を指定できる（両タブとも画面内で切替可能）。
//   画面は Worker と同一オリジンで fetch し、token_id + decrypt_key だけを nonce 付き postMessage で返す。
// 系列を指定しない共通クライアント: new ArtichokeClient({ baseUrl, seriesId: null })
//   → ログイン画面に系列は出ず、URL にも series を付けない。series_id を省略して API へ送り、
//     Worker が有効な全系列から該当アカウントの系列を自動判定する（新規登録は既定系列 DEFAULT_SERIES_ID、
//     未設定なら sentaro）。系列アプリ（Sentaro など）は従来どおり seriesId: "sentaro" を渡す。
await client.loginWithUI({ mode: "iframe", loginMode: "password" });
// await client.loginWithUI({ mode: "popup", loginMode: "passkey" }); // パスキーは popup 推奨
// await client.loginWithUI({ mode: "popup", tab: "register" }); // 新規作成タブから開始

// パスキー登録（ログイン中に実行。以後 mode:"passkey" が使える）
await client.registerPasskey({ label: "iPhone" });

// データアクセス（24h 経過時は自動更新、復帰フラグ時は自動再発行、ネットワーク再送は同一 request_id）
const put = await client.request({ method: "PUT", path: "/v1/storage/put", body: { path: "notes/hello.txt", value: "hello" } });
const got = await client.request({ method: "GET", path: "/v1/storage/get", body: { path: "notes/hello.txt" } });
console.log(got.response.data.value);

// 既存 0F8 データの移行（パスワードを渡して全復号返却→新ストレージへ複製）
const migrated = await client.request({ method: "POST", path: "/v1/migrate", body: { password: "…" } });

// ログアウト（iframe か popup の確認 UI → 全系列失効）
await client.logout({ mode: "iframe" });
```

## セキュリティ留意点（XSS を含む）

- **復号キー（`decrypt_key`）は端末ローカル（`localStorage`）にのみ保存**。サーバー DB には `key_check = SHA-256("artichoke-key-check\0" + decrypt_key)` だけを置き、キー本体や生トークンは保存しません（テストで DB ダンプ全体を検査）。
- **系列サーバー間は HMAC-SHA256 署名 + 5 分のタイムスタンプ窓**。共有シークレットは Worker Secret で管理し、フロントエンドに露出しません。
- **ログイン UI（Worker ホスト）** は `/login`（エイリアス `/ui/login`、インラインスタイルのみ）＋外部スクリプト `/login.js`。CSP ヘッダは `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'none'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self' <ALLOWED_ORIGINS>`（同一オリジンの `/v1/auth/*` だけを fetch 可）。画面は `origin` が `data-origins`（`ALLOWED_ORIGINS` をエスケープ注入）に含まれ、`nonce` が `^[A-Za-z0-9_-]{16,64}$` のときだけ、`window.opener`/`window.parent` へ `postMessage(..., requesterOrigin)` で `artichoke-login-success`（`token_id` + `decrypt_key` などの資格情報。パスワードや生トークンは含まない）または `artichoke-login-cancelled` を返します。SDK 側は `event.origin === Artichoke origin`、`event.source === 生成した iframe/popup`、`data.source === "artichoke-login"`、`nonce` 一致をすべて満たすメッセージだけを受理します。DOM は `textContent` のみで更新し、`innerHTML` 等は不使用。
- **ログアウト UI** は `/logout`（エイリアス `/logout.html`、インラインスタイルのみ）＋外部スクリプト `/logout.js`。CSP ヘッダは `default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self' <ALLOWED_ORIGINS>`。SDK 側は `event.origin === Artichoke origin`、`event.source === 生成した iframe/popup`、`nonce` 一致をすべて満たすメッセージだけを受理し、`targetOrigin` を指定して `postMessage` します（不正 origin・不正 nonce・別 source は無視することをテストで確認）。
- **汎用 XSS 対策の注意点**: (1) トークン認証情報を `localStorage` に置くため、自オリジンで任意スクリプトが走る XSS は復号キー窃取につながる。依存ライブラリ・サードパーティタグを最小化し、CSP（`script-src 'self'` 等）・Trusted Types・`innerHTML` への外部データ挿入禁止を徹底する。(2) 系列側 `verify` は `passkey.verified === true` マーカーを HMAC 認証済みチャネルでのみ信用する（ブラウザから直接叩ける endpoint ではない）。(3) 管理 API は Bearer `ADMIN_API_KEY` で保護し、UI にキーを埋め込まない。(4) `Origin` ヘッダは許可リスト（`ALLOWED_ORIGINS`）と Worker 自身のオリジン（ログイン画面 `/login` からの同一オリジン POST）に一致しない場合 403 で拒否し、CORS は `ALLOWED_ORIGINS` 一致時のみ反射。(5) エラーメッセージに秘密値・内部スタックを返さない（`internal_error` に丸める）。(6) パスキー検証は challenge の単回使用・有効期限 5 分・RP ID ハッシュ・origin・UP フラグ・署名カウンタ増加を確認する。

## アカウント管理画面（GitHub Pages）

`https://artichoke-d-g.github.io/artichoke-account/` はこのリポジトリのルートを GitHub Pages で配信しています。一般向けの画面は **mosaicboard v5**（共有エンジン `https://search3958.github.io/frameworks/mosaicboard/v5/web/app.js`）＋ Wren で描き、`host.js` が Artichoke SDK とつなぎます（系列を指定しない共通クライアント `seriesId: null`。以前の `artichoke.v1.sentaro.credentials` のログイン状態は引き継ぎ）。

- **未ログイン時**: 上部のシンプルなヘッダー（Artichoke ロゴ + `Artichoke Account`）＋中央にロゴ・`Artichoke Account`・短い説明・`ログイン` / `新規作成` ボタン（Worker ホストの `/login` をポップアップで開く。URL に `series` は付けず自動判定）。
- **ログイン後（左サイドバー＋右コンテンツ、スマホは下部ナビ）**:
  - **ホーム**: アバター・`こんにちは、{ID} さん`・案内・Google アカウント風の 2 列カード（`セキュリティ` / `データとプライバシー` への導線）。
  - **セキュリティ**: `ログイン方法: パスワード / パスキー`、パスキーの一覧・新規登録（このページのオリジンが `RP_ID=artichoke-d-g.github.io` と一致するため実動作）、ログアウト。
  - **データとプライバシー**: `0F8 データの引き継ぎ`（パスワード入力で移行）、利用規約・個人情報処理政策へのリンク。
- 一般向けの画面には `token_id`・`decrypt_key`・更新時刻・同期状態・内部エラーコードなどの詳細を表示しません（ブリッジも利用者向けメッセージだけを返す）。DOM は mosaicboard の検証済みコンポーネント（Wren の `UI.set` / `DOM.setContent`）だけで更新します。
- 下部フッターの小さな `詳細・開発者向け` リンクから **`developer.html`** へ。こちらには従来の詳細コンソール（`token_id`、同期状態、有効期限・24h 更新予定、端末専用復号キー先頭 4 文字、`artichoke_storage` の PUT/GET/LIST、移行結果の詳細）をそのまま置いています。
- 資格情報（`token_id` と端末専用の復号キー）は、このオリジンのブラウザにのみ保存されます（共通クライアントの保存キーは `artichoke.v1.common.credentials`）。

## 今後の拡張候補（パスワード変更など）

現在の実装はログイン（6 ステップ）・新規登録・トークン更新/再発行・データアクセス・ログアウト・パスキー・管理 API までで、パスワード変更はまだありません。既存の構造のまま次のように追加できる配置にしています。

- **配信 UI**: `artichoke-worker/src/pages.js` に `LOGIN_HTML` / `LOGIN_JS` / `LOGOUT_HTML` / `LOGOUT_JS` と同じ形で画面（HTML 定数 + 外部スクリプト定数）を追加し、`src/index.js` の `route()` に GET ルート（例: `/account`・`/account.js`）を登録、`isStatic` と `cspFor()`（`connect-src 'self'`・`script-src 'self'`）の対象に加えます。DOM 更新は `textContent` のみ、属性値は `escapeHtmlAttr()` でエスケープする既存方針をそのまま使えます。SDK から開く場合も `artichoke-sdk/artichoke-client.js` の `loginWithUI()` / `_presentLoginUI()` の origin・source・nonce 検証パターンを流用できます。
- **API ハンドラ**: `src/index.js` に `handleAccount*` を追加して `route()` へ登録します。認証は既存の `handleData` と同じ `authTokenCredentials()`（`id` + `token_id` + `decrypt_key`）＋ `validateRequestId()`＋`request_dedup` による重複排除、監査は `audit()`（`audit_log` テーブル）を使います。系列側の処理が必要なら `callSeriesOnce()` / `syncToAllSeries()` の HMAC 署名パターンで `/v1/artichoke/*` を呼び出します。
- **パスキー管理**: `/v1/passkeys/register/options`・`/v1/passkeys/register`・`/v1/passkeys/list`（`webauthn.js`）はすでに独立しているので、管理画面からそのまま呼び出せます。
- **DB**: `artichoke-worker/schema.sql` は `IF NOT EXISTS` の冪等な追加方式なので、パスワード管理等のテーブル・列はここへ追記します（既存テーブルは `ALTER` より新規テーブル追加が安全です）。
- **SDK**: `artichoke-sdk/artichoke-client.js` の `request()`（`request_id` 付きデータアクセス、24h 自動更新・復帰自動化つき）を再利用して管理用メソッドを追加できます。
- **Sentaro 系列拡張**: `sentaro-0f8-extension/artichoke-extension.js` の `handle()` に `/v1/artichoke/*` ハンドラを追加すれば、既存 0F8 Worker を書き換えずに系列側のアカウント操作を増やせます（`build-patched-worker.mjs` で再ビルド）。

## 本番反映状態（2026-12-20 時点・概要）

詳細な運用メモ（アカウント ID・D1 ID・デプロイ version・Secret 名など）は機微情報を含むため公開リポジトリには含めず、ローカルの `PRODUCTION_STATUS.md`（`.gitignore` 対象）に保管しています。概要:

| 対象 | 状態 |
|---|---|
| Artichoke-DG に D1 `artichoke-account` を作成 | **実施済み** |
| Artichoke D1 に `schema.sql` 適用（10 テーブル） | **実施済み** |
| `sentaro-0f8-accounts` D1 に `schema_artichoke.sql` 適用（追加 4 テーブル） | **実施済み**（既存 `accounts`・`login_rate_limit` は不変） |
| Artichoke Worker `artichoke-account` のデプロイ | **実施済み** — `https://artichoke-account.artichoke-dg.workers.dev`（`/health`・`/login`・`/ui/login`・`/login.js`・`/logout`・`/logout.html`・`/logout.js` すべて 200） |
| Artichoke Worker Secrets（`ADMIN_API_KEY` / `SERIES_AUTH_SECRET`） | **設定済み**（値は非公開。`/health` の `secretsConfigured` が両方 true） |
| Sentaro Worker のパッチ版デプロイ・新 Secrets（`SERIES_AUTH_SECRET` / `STORAGE_MASTER_KEY`） | **実施済み**（`/health` と `/v1/artichoke/health` とも `ok:true`。既存 Secrets は保持） |
| 系列登録（Artichoke → `sentaro`） | **実施済み**（`POST /v1/admin/series` → 201、一覧で有効を確認） |
| Artichoke → Sentaro の HMAC 疎通 | **実測 OK**（workers.dev 間サブリクエスト error 1042 なし） |
| 新ストレージ・`/v1/migrate` の本番実動 | **実測 OK**（一時テストアカウントで検証後に完全削除。既存 `accounts` は不変） |
| SK 系列 | **未接触**（仕様書とリファレンスのみ） |

残るのはユーザー自身の実アカウントでのログイン・移行テストです。
