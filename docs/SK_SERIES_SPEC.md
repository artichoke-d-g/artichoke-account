# SK 系列 接続仕様書（Artichoke Account Series Adapter Contract）

- 対象: SK 系列（Firebase 認証 + 新規 Cloudflare Worker アダプタ）を Artichoke Account 中央システムへ接続するための完全な API 契約
- 中央実装: `artichoke-worker/`（Cloudflare アカウント `Artichoke-DG`）
- 参照実装: `sk-reference/`（SK 側の本番環境には一切触れず、そのままデプロイ・接続できるアダプタ雛形）
- 版: v1.0（2026-12-20）
- 設計元: Google Doc「Artichoke Account 設計及び思想」、Sentaro 系列での検証済み実装（`sentaro-0f8-extension/` と同一契約）

---

## 1. 全体像

```
┌────────────────────────┐        ① login info / token hash        ┌────────────────────────┐
│  クライアント (Web SDK)  │ ─────────────────────────────────────▶ │  Artichoke 中央サーバー  │
│  artichoke-client.js    │ ◀───────────────────────────────────── │  (artichoke-account)   │
└────────────────────────┘   ⑤ token_id + decrypt_key (端末保持)    └───────┬────────┬───────┘
                                                                             │        │
                        HMAC 署名つき サーバー間通信 (/v1/artichoke/*)        │        │
                              ┌──────────────────────────────────────────────┘        │
                              ▼                                                     ▼
                   ┌────────────────────┐                                  ┌────────────────────┐
                   │  Sentaro 系列       │                                  │  SK 系列 (今回)     │
                   │ sentaro-0f8-accounts│                                 │ Firebase + Worker   │
                   │  + artichoke-extension                                 │ + シャドウアカウント │
                   └────────────────────┘                                  └────────────────────┘
```

- **Artichoke 中央**: トークン発行・暗号化保管（AES-256-GCM、復号キーはクライアントのみ保持）・系列間同期・再発行・管理 API を担当。
- **系列サーバー**: ログイン情報の検証、トークンハッシュの保管、データアクセス時のトークン検証と `request_id` による重複排除、データ保存を担当。
- 生トークンはクライアントへ返らない。クライアントは `token_id` と `decrypt_key` だけを持つ。
- 系列は生トークンを受け取るのは「データアクセス時に中央から転送されたとき」だけで、保存するのはトークンの SHA-256 ハッシュのみ。

---

## 2. サーバー間通信の共通規約

### 2.1 エンドポイント
中央は `series.base_url`（管理 API で登録）に対して次のパスを呼び出す。すべて `POST`（`/health` は `GET` も可）。

| パス | 用途 |
|---|---|
| `POST /v1/artichoke/verify` | ログイン情報の検証（ステップ 2–3）とトークンハッシュの pending 登録 |
| `POST /v1/artichoke/store-token-hash` | トークンハッシュの保管（ステップ 4、更新・再発行時の全系列同期） |
| `POST /v1/artichoke/data` | データアクセス（4 ステップのうち系列側の検証・重複排除・実行） |
| `POST /v1/artichoke/revoke` | トークン無効化（ログアウト、更新時の旧トークン失効、リトライ時の直前新トークン失効） |
| `GET  /v1/artichoke/health` | 任意。設定確認用（シークレット名の有無のみ返す。値は返さない） |

### 2.2 認証（HMAC-SHA256）
中央はすべての `POST /v1/artichoke/*` に次のヘッダを付ける。

| ヘッダ | 内容 |
|---|---|
| `Content-Type` | `application/json` |
| `X-Artichoke-Timestamp` | 現在時刻の Unix ミリ秒（10〜16 桁の数字） |
| `X-Artichoke-Signature` | 下記の文字列に対する HMAC-SHA256 の小文字 hex（64 文字） |
| `X-Artichoke-Series` | 中央の識別子（参考値。現在は `artichoke-account`） |

署名対象（本文は UTF-8 のまま、再シリアライズしない）:

```
{timestamp}\n{METHOD}\n{pathname}{search}\n{rawBody}
```

例:
```
1797724800000
POST
/v1/artichoke/store-token-hash
{"id":"alice","token_id":"tok_abc","token_hash":"…","issued_at":1797724800000,"expires_at":1797984000000}
```

検証ルール（系列側）:
1. 共有シークレットは Worker Secret `SERIES_AUTH_SECRET`（32 文字以上）。系列専用に分ける場合は `SERIES_SECRET_<SERIES_ID大文字>` を優先。
2. タイムスタンプが現在時刻から ±5 分以内であること（既定 300,000ms、`SERIES_TIMESTAMP_TOLERANCE_MS` で変更可）。
3. `timingSafeEqual` で署名比較。
4. 失敗時は `401` `{ "ok": false, "error": { "code": "series_auth_invalid" | "series_auth_required" | "series_auth_expired", "message": "…" } }`。

> 重要: 共有シークレット・パスワード・生トークン・復号キーをログに出さないこと。

### 2.3 リトライと冪等性
- 中央は `store-token-hash` / `revoke` が失敗（通信エラー・5xx・`ok:false`）した場合、**最大 3 回リトライ**（初回 + 3 回 = 最大 4 試行）。
- `data` は通信エラー・5xx のみ最大 3 回試行。`request_id` により重複排除されるため再送は安全。
- 従って系列側は `store-token-hash` / `revoke` / `data` を**冪等**に実装すること。

### 2.4 エラーエンベロープ
```json
{ "ok": false, "error": { "code": "invalid_credentials", "message": "ID or credentials are incorrect." } }
```

---

## 3. 系列アダプタが実装する API 契約

### 3.1 `POST /v1/artichoke/verify`

中央がステップ 2 でトークンを `pending` 状態で発行し、ログイン情報とトークンハッシュを送る。系列はログイン情報を検証し、成功した場合のみ pending トークンを active に昇格させる。

リクエスト:
```json
{
  "id": "alice",
  "mode": "password | passkey | both",
  "password": "…",                       // mode が password / both のときだけ含まれる
  "passkey": { "credential_id": "…", "verified": true }, // mode が passkey / both のときだけ含まれる
  "token_id": "tok_…",
  "token_hash": "64桁hex (SHA-256 of raw token)",
  "issued_at": 1797724800000,
  "expires_at": 1797984000000
}
```

各 mode の意味:
| mode | 系列が行う検証 |
|---|---|
| `password` | `id` + `password` を系列の既存認証基盤で検証する（Sentaro は 0F8 の `accounts.pw_hash1/2`、SK はシャドウアカウント方針によりパスワード検証は不可 → 下記参照） |
| `passkey` | パスキー（WebAuthn）の検証は**中央で完了済み**。系列は「正当な HMAC 通信であること」＋「その ID が存在すること」を確認する（`passkey.verified === true` を必須とする） |
| `both` | パスワード検証と `passkey.verified === true` の両方を要求する（MFA） |

処理手順（推奨）:
1. `id` を正規化（小文字化）。アカウント存在確認。
2. `artichoke_tokens` に `token_id` が無ければ `status='pending'` で仮登録（既存が `revoked` なら `409 token_revoked`、`user_id`/`token_hash` 不一致なら `409 token_conflict`）。
3. ログイン情報を検証。失敗 → pending 行を削除して `401 invalid_credentials`。
4. 成功 → `status='active'` に更新。

成功レスポンス `200`:
```json
{ "ok": true, "verified": true, "user": { "id": "alice", "name": "Alice" }, "token_id": "tok_…" }
```
中央は `verified === true` かつ 2xx のときだけ次へ進む。失敗は `401 invalid_credentials` を返す（中央はクライアントに `401 invalid_credentials` を返し、トークンを `rejected` にする）。

### 3.2 `POST /v1/artichoke/store-token-hash`

リクエスト:
```json
{
  "id": "alice",
  "token_id": "tok_…",
  "token_hash": "64桁hex",
  "issued_at": 1797724800000,
  "expires_at": 1797984000000
}
```
- `token_id` が未登録なら pending で挿入 → pending を active に更新（同一ハンドラ内で）。
- 既に active の同一 `token_id` なら更新して `ok:true`（冪等）。
- 既に `revoked` の `token_id` なら `409 token_revoked` を返し、**復活させない**。
- 成功レスポンス: `{ "ok": true, "stored": true, "token_id": "tok_…", "status": "active" }`

### 3.3 `POST /v1/artichoke/data`

リクエスト:
```json
{
  "id": "alice",
  "token_id": "tok_…",
  "token": "生トークン（中央が復号して転送）",
  "request_id": "req-… (8〜80文字 [A-Za-z0-9_-])",
  "request": { "method": "GET|POST|PUT|DELETE", "path": "/v1/storage/…", "query": {}, "body": {} }
}
```

系列の検証（必須）:
1. `artichoke_tokens` を `token_id` + `user_id` で検索。無ければ `401 token_invalid`。
2. `status === 'revoked'` → `401 token_revoked`。`status !== 'active'` → `401 token_invalid`。
3. `expires_at <= now` → `401 token_expired`（行を `expired` に更新）。
4. `SHA-256(token)` を `token_hash` と定数時間比較。不一致 → `401 token_invalid`。
5. **重複排除**: `artichoke_request_dedup` を `request_id` で検索。
   - 他ユーザーの `request_id` → `409 request_id_conflict`
   - `done` → 再実行せず、保存済みの最小メタだけの応答（`{ "ok": …, "request_id": "req-…", "dedup": true, "replayed": true, "status": <保存時の status> }`）を返す
   - `processing` のまま → `409 request_in_progress`（中央は再送する）
   - 無ければ `processing` で行作成 → 実行 → `done` + 最小限の要約 `{"dedup":true,"status":…,"ok":…}` を `response_json` に、`response_status` に status を保存する。**レスポンス本文・復号済みデータ・生リクエストは保存しない。** 24時間を超えた行は次のデータ要求時に自動で掃除する。

成功レスポンス（HTTP 200）:
```json
{
  "ok": true,
  "request_id": "req-…",
  "status": 200,
  "data": { "ok": true, "…": "…" }
}
```
`data.status` には因果的な実行結果（例: パスの未検出は 404、値が大きすぎる場合は 413）を入れ、HTTP 自体は 200 のエンベロープで返す。認証・トークン検証エラーのみ HTTP 4xx のエラーエンベロープ。重複排除の再送時は本文を返さず、上記の最小メタ応答だけを返す。

`request.path` として系列がサポートすべき論理パス（Sentaro と同じ）:

| path | method | body/query | 結果 `data` |
|---|---|---|---|
| `/v1/storage/list` | GET/POST | `{ prefix? }` | `{ ok:true, prefix, items:[{ path, value_chars, created_at, updated_at }] }` |
| `/v1/storage/get` | GET/POST | `{ path }` または query `path` | `{ ok:true, path, value, … }`（平文に復号して返す） |
| `/v1/storage/put` | PUT/POST | `{ path, value }` | `{ ok:true, path, stored:true, updated_at }` |
| `/v1/storage/delete` | DELETE/POST | `{ path }` | `{ ok:true, path, deleted }` |
| `/v1/migrate` | POST | `{ password? , data_access_key? }` | 既存暗号化データの全復号返却（系列固有） |

新保存体系（共通ルール）:
- 保存ディレクトリ／パス／キー名は**平文**で保存。
- 値（内容）のみを系列の Worker Secret `STORAGE_MASTER_KEY` から導出した AES-256-GCM 鍵で暗号化。
- AAD に `user_id` と `path` を束縛し、別パス・別ユーザーへのコピーで復号に失敗させる（例: `artichoke-storage\0{userId}\0{path}`）。
- 保存形式例: `v1.` + base64url(iv(12) || ciphertext+tag)。

### 3.4 `POST /v1/artichoke/revoke`

リクエスト:
```json
{ "id": "alice", "token_id": "tok_…", "token_hash": "64桁hex" }
```
- `user_id=id` かつ (`token_id` または `token_hash` 一致) かつ `status != 'revoked'` の行を `status='revoked', revoked_at=now` に更新。
- 何度呼んでも安全（冪等）。成功レスポンス: `{ "ok": true, "revoked": 1, "id": "alice", "token_id": "tok_…" }`

---

## 4. 中央システムの API（クライアント SDK 用・参考）

| メソッド・パス | 概要 |
|---|---|
| `POST /v1/auth/login` | `{series_id, id, mode, password?, passkey?}` → 6 ステップ後 `{token_id, decrypt_key, issued_at, expires_at, renew_after, sync:{status, failed_series, results}, degraded, limited_to_series}` |
| `POST /v1/auth/passkey/options` | `{series_id, id}` → `{challenge_id, options}`（WebAuthn assertion 用） |
| `POST /v1/passkeys/register/options` | `{id, token_id, decrypt_key}` → `{challenge_id, options}` |
| `POST /v1/passkeys/register` | `{id, token_id, decrypt_key, challenge_id, credential, label?}` → 201 |
| `POST /v1/passkeys/list` | `{id, token_id, decrypt_key}` → 登録パスキー一覧 |
| `POST /v1/token/renew` | `{id, token_id, decrypt_key, renewal_request_id}` → 24 時間後の再発行。旧トークンは即時無効、同一 `renewal_request_id` の再送のみ 30 秒猶予。再送すると別トークンを発行し直前の新トークンを即時無効化 |
| `POST /v1/token/reissue` | `{id, token_id, decrypt_key}` → 管理者復帰フラグ / 部分同期からの復帰。全系列へ再同期 |
| `POST /v1/data` | `{id, token_id, decrypt_key, request_id, request, series_id?}` → 4 ステップ実行。`request_id` 重複時は `X-Artichoke-Replayed: 1` で保存結果を返す |
| `POST /v1/auth/logout` | `{id, token_id, decrypt_key}` → ステップ 0–4。期限切れ等は `{already_invalid:true, client_only:true}` |
| `GET /logout.html`, `/logout.js` | ステップ 0 のログアウト UI（CSP 付き、postMessage の origin + nonce 検証） |
| `POST /v1/admin/series` | （Bearer `ADMIN_API_KEY`）系列登録 `{series_id, name, base_url, secret_env?, enabled?}` |
| `POST /v1/admin/recovery` | （同上）手動復帰フラグ `{scope:'global'|'series'|'token', target, enabled, reason?}` |
| `GET /v1/admin/recovery` | （同上）フラグ一覧 |

### 4.1 系列間同期の失敗と復帰
1. 他系列への `store-token-hash` が 3 回リトライ後も失敗 → 中央はログイン応答を `degraded:true, sync.status:'partial', failed_series:[…], limited_to_series:<所有系列>` で返す（**所有系列だけで使える状態**）。
2. 管理者が `POST /v1/admin/recovery {scope:'series', target:'<失敗系列>'}`（または `scope:'token'` / `scope:'global'`）でフラグを立てる。
3. 次回のクライアント要求（`/v1/data` など）で中央は `409 { code:'token_reissue_required', reissue:true, failed_series }` を返す。
4. SDK は `POST /v1/token/reissue` を呼ぶ。中央は新トークンを **全系列**（失敗していた系列を含む）へ再同期し、旧トークンを無効化。全系列成功ならフラグを解除し `recovery_completed:true` を返す。

---

## 5. SK 系列の接続設計（Firebase 維持 + シャドウアカウント）

### 5.1 方針
- SK の本番 Firebase / Cloudflare 環境には直接触らない。SK 側が次の「裏 Worker」を用意し、中央の系列として登録する。
- **Firebase 認証は維持**し、ログイン画面のオプションも Firebase を継続する。
- Firebase で認証済みのユーザーに対応する**シャドウアカウント**を裏 Worker（Cloudflare D1）に作成する。
  - ID: Firebase UID 由来の小文字 ID（参照実装は `firebase_uid.toLowerCase()`。中央の `normalizeUserId` は小文字化するため）。
  - パスワード: サーバー生成の完全ランダム値（例: 32 バイト以上）を PBKDF2 でハッシュ保存。**平文はどこにも保存せず、クライアントにも返さない**。
- クライアントは裏 ID を受け取り、**Firebase はサインアウト**して裏 ID のセッションへ移行する。
- 移行後のログイン画面でも Firebase オプションを維持: Firebase ログイン → 最新 ID トークンを裏 Worker の `/v1/shadow/from-firebase` に送信 → 同じシャドウアカウントへ交換。
- シャドウアカウントでのログイン検証（Artichoke `verify`）は、パスワードが誰にも知られないため **`mode:'passkey'`** を基本とする（Firebase ログイン交換後に Artichoke でパスキー登録 → 以後はパスキーで誰でもログイン）。`password`/`both` は参照実装では `401 invalid_credentials` を返す（仕様として明記）。

### 5.2 Firebase ID トークン検証（裏 Worker）
- クライアントから `POST /v1/shadow/from-firebase` に `{ idToken }` を送る（ブラウザからの呼び出しは Origin 許可リストで制限）。
- 裏 Worker は Google の公開 JWK `https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com` で RS256 署名を検証。
- クレーム検証:
  - `aud === FIREBASE_PROJECT_ID`
  - `iss === "https://securetoken.google.com/" + FIREBASE_PROJECT_ID`
  - `exp > now`, `iat <= now + 60s`
  - `sub`（Firebase UID）が非空、長さ ≤ 128
- JWK は `Cache-Control: max-age` に従いメモリキャッシュ。`kid` 不一致時に再取得。

### 5.3 交換エンドポイント（参照実装）
`POST /v1/shadow/from-firebase` リクエスト `{ "idToken": "…" }` →
```json
{
  "ok": true,
  "shadow_id": "firebaseuidlower",
  "created": true,
  "login_option": "firebase",
  "next": "sign_out_firebase_and_use_shadow_id"
}
```
- 既存シャドウアカウントがあればそのまま返す（`created:false`）。
- 戻り値にパスワード・ハッシュは含めない。

### 5.4 Artichoke 中央への系列登録
管理者が中央に次を登録する（`base_url` は裏 Worker の HTTPS URL、共有シークレットは両者一致）:
```bash
curl -X POST "$ARTICHOKE_BASE/v1/admin/series" \
  -H "Authorization: Bearer $ADMIN_API_KEY" -H "Content-Type: application/json" \
  -d '{"series_id":"sk","name":"SK","base_url":"https://sk-series-adapter.example.workers.dev"}'
```

---

## 6. SK 側デプロイ・チェックリスト

1. Cloudflare に D1 データベースを作成し、`sk-reference/schema.sql` を適用。
2. `sk-reference/wrangler.toml` の `database_id` を設定。
3. Worker Secrets を設定:
   - `SERIES_AUTH_SECRET`（Artichoke 中央と同一の 32 文字以上）
   - `STORAGE_MASTER_KEY`（32 バイト base64url または 32 文字以上のランダム文字列）
   - 必要なら `SERIES_SECRET_SK`（`SERIES_AUTH_SECRET` の代わりに系列専用値）
4. `[vars]`: `FIREBASE_PROJECT_ID`, `ALLOWED_ORIGINS`（例: `https://sk.example.com`）。
5. `wrangler deploy` 後、`GET /v1/artichoke/health` と `GET /health` を確認。
6. Artichoke の `POST /v1/admin/series` で `sk` を登録。
7. クライアントに `firebase-migration-client.js` 相当の交換処理を組み込み、移行後に Artichoke パスキーを登録させる。
8. `SERIES_AUTH_SECRET` の HMAC が一致しない場合は `401 series_auth_invalid` になるため、両者の値を確認する。

---

## 7. セキュリティ留意点（系列側）

- 保存するのは `token_hash` のみ。生トークン・パスワード・`decrypt_key` をログ・DB・レスポンスに含めない。
- `request_id` は 8〜80 文字 `[A-Za-z0-9_-]`。ユーザーをまたぐ再利用は `409 request_id_conflict`。
- `token_hash` 比較・HMAC 比較は定数時間比較を使う。
- タイムスタンプ検証で再生攻撃を防ぐ（±5 分）。
- 新ストレージの AAD に `user_id` と `path` を必ず含める（パスは平文なので差し替え攻撃を防ぐ）。
- 既存 `accounts` テーブル等の本番データは移行時に書き換えない（読み取りのみ。新しいテーブルと `/v1/migrate` の応答でクライアントへ返す）。
- XSS: ログアウト UI は外部スクリプトなし・CSP `default-src 'none'; script-src 'self'; connect-src 'none'`・`postMessage` は origin と nonce を検証。クライアントは `innerHTML` に外部データを入れない。トークンは `localStorage` に置く場合 XSS で窃取されうるため、スクリプトの信頼境界（依存ライブラリ・CSP・サードパーティタグ）を厳格に管理する。
