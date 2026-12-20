# SK 系列 リファレンス実装（adapter 雛形）

SK 側の本番 Firebase / Cloudflare 環境には触れていません。SK 側がそのままデプロイ・接続できる参照実装です。

## ファイル
| ファイル | 説明 |
|---|---|
| `sk-series-reference.mjs` | Cloudflare Worker（ES module）。Artichoke 系列アダプタ + Firebase → シャドウアカウント交換 |
| `schema.sql` | D1 スキーマ（`shadow_accounts`, `artichoke_tokens`, `artichoke_request_dedup`, `artichoke_storage`） |
| `wrangler.toml` | デプロイ設定（SK のアカウントで `wrangler d1 create` 後 `database_id` を設定） |
| `firebase-migration-client.js` | クライアント側の Firebase → シャドウ移行スニペット |

## 実装しているエンドポイント
- `GET /health`, `GET /v1/artichoke/health`
- `POST /v1/shadow/from-firebase`（`/v1/shadow/login` も同一処理）
- `POST /v1/artichoke/verify`（シャドウアカウントはパスワードが誰にも知られないため、Artichoke の検証済みパスキー assertion を伴う `mode:'passkey'` のみ許可）
- `POST /v1/artichoke/store-token-hash`
- `POST /v1/artichoke/data`（`/v1/storage/list|get|put|delete`、`/v1/migrate` は no-op）
- `POST /v1/artichoke/revoke`

すべての `/v1/artichoke/*` は `X-Artichoke-Timestamp` + `X-Artichoke-Signature`（HMAC-SHA256）で認証します（詳細は `../docs/SK_SERIES_SPEC.md`）。

## セットアップ手順（SK 側）
1. `wrangler d1 create sk-series-adapter` → 返った `database_id` を `wrangler.toml` に記入
2. `wrangler d1 execute sk-series-adapter --file=schema.sql --remote`
3. `[vars]` の `FIREBASE_PROJECT_ID` と `ALLOWED_ORIGINS` を設定
4. Secrets:
   - `wrangler secret put SERIES_AUTH_SECRET`（Artichoke 中央の `SERIES_AUTH_SECRET` と同じ値。系列専用にするなら `SERIES_SECRET_SK`）
   - `wrangler secret put STORAGE_MASTER_KEY`（32 バイト base64url か 32 文字以上のランダム文字列）
5. `wrangler deploy`
6. Artichoke 中央で系列を登録:
   `POST /v1/admin/series` `{"series_id":"sk","name":"SK","base_url":"https://<worker-url>"}`
7. クライアントに `firebase-migration-client.js` の `exchangeFirebaseForShadow` を組み込む

## セキュリティ注意
- シャドウアカウントのパスワードはサーバー生成の乱数で、**平文は保存も返却もしません**（PBKDF2-SHA256 100,000 回のハッシュのみ）。
- Firebase ID トークンは Google の公開 JWK（`securetoken@system.gserviceaccount.com`）で RS256 検証し、`aud` / `iss` / `exp` / `iat` を確認します。
- ストレージはパス平文・値のみ AES-256-GCM（`STORAGE_MASTER_KEY`、AAD に user_id と path）。
- トークンはハッシュのみ保存。`request_id` で重複排除。
