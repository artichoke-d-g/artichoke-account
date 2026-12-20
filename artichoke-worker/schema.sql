-- Artichoke Account central system — Cloudflare D1 schema (account: Artichoke-DG)
-- Apply: wrangler d1 execute artichoke-account --file=schema.sql --remote
-- All statements are additive / idempotent.

CREATE TABLE IF NOT EXISTS series (
  series_id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  base_url TEXT NOT NULL,
  secret_env TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS passkeys (
  credential_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  series_id TEXT NOT NULL,
  public_key_cose TEXT NOT NULL,
  algorithm INTEGER NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  fmt TEXT,
  aaguid TEXT,
  transports TEXT,
  label TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  challenge_id TEXT PRIMARY KEY NOT NULL,
  challenge TEXT NOT NULL,
  kind TEXT NOT NULL,            -- 'register' | 'authenticate'
  user_id TEXT NOT NULL,
  series_id TEXT,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tokens (
  token_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  series_id TEXT NOT NULL,          -- owning / authenticated series
  token_hash TEXT NOT NULL UNIQUE,  -- SHA-256 hex of the raw token (never stored plaintext)
  token_ciphertext TEXT,            -- base64url(iv || AES-256-GCM ciphertext) under client-held decrypt key
  key_check TEXT NOT NULL,          -- SHA-256("artichoke-key-check\0" + decrypt_key) — never the key itself
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,      -- issued_at + 72h (max 3 days)
  renew_after INTEGER NOT NULL,     -- issued_at + 24h
  status TEXT NOT NULL,             -- pending | active | rejected | revoked
  sync_status TEXT NOT NULL DEFAULT 'pending', -- pending | full | partial
  failed_series TEXT NOT NULL DEFAULT '[]',
  login_mode TEXT,
  created_by TEXT,                  -- login | renewal | renewal-retry | reissue
  revoked_at INTEGER,
  revoke_reason TEXT,
  retry_until INTEGER,              -- old token usable only for retry of the same renewal request within 30s
  superseded_by TEXT,
  renewal_request_id TEXT,
  last_synced_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_user ON tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash);

CREATE TABLE IF NOT EXISTS token_retries (
  old_token_id TEXT NOT NULL,
  renewal_request_id TEXT NOT NULL,
  issued_token_id TEXT NOT NULL,
  issued_count INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (old_token_id, renewal_request_id)
);

CREATE TABLE IF NOT EXISTS series_sync_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_id TEXT NOT NULL,
  series_id TEXT NOT NULL,
  action TEXT NOT NULL,             -- store-token-hash | revoke
  attempts INTEGER NOT NULL,
  ok INTEGER NOT NULL,
  last_error TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sync_log_token ON series_sync_log(token_id);

CREATE TABLE IF NOT EXISTS recovery_flags (
  scope TEXT NOT NULL,              -- global | series | token
  target TEXT NOT NULL,             -- '*' | series_id | token_id
  enabled INTEGER NOT NULL DEFAULT 1,
  reason TEXT,
  set_by TEXT,
  created_at INTEGER NOT NULL,
  cleared_at INTEGER,
  PRIMARY KEY (scope, target)
);

CREATE TABLE IF NOT EXISTS request_dedup (
  token_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  result_json TEXT NOT NULL,         -- minimal dedup summary only: {"dedup":true,"status":200,"ok":true} (never the response body / decrypted data)
  created_at INTEGER NOT NULL,
  PRIMARY KEY (token_id, request_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event TEXT NOT NULL,
  user_id TEXT,
  token_id TEXT,
  detail TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id, created_at);

-- Central single sign-on: an HttpOnly cookie (artichoke_sso) on the Worker origin points at one row.
-- secret_hash is SHA-256 of the cookie secret (the cookie value itself is never stored).
-- token_id is the anchor token issued by the login; renewals/reissues keep it up to date.
CREATE TABLE IF NOT EXISTS sso_sessions (
  session_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  series_id TEXT NOT NULL,
  token_id TEXT NOT NULL,
  secret_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER,
  revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_sso_sessions_token ON sso_sessions(token_id);
CREATE INDEX IF NOT EXISTS idx_sso_sessions_user ON sso_sessions(user_id);

-- Tokens minted through /v1/sso/issue (per origin), linked to their SSO session so a logout can
-- revoke exactly those tokens as well.
CREATE TABLE IF NOT EXISTS sso_issued_tokens (
  token_id TEXT PRIMARY KEY NOT NULL,
  session_id TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sso_issued_session ON sso_issued_tokens(session_id);

-- Short-lived single-use handoff codes for the top-level SSO check roundtrip (Safari/ITP safe).
-- /v1/sso/check stores only the SHA-256 of the random code (never the code itself) together with
-- the session it was issued for, the exact origin allowed to redeem it, and the CSRF state value.
-- expires_at is created_at + 30s; used_at is set the moment /v1/sso/exchange redeems it.
CREATE TABLE IF NOT EXISTS sso_handoff_codes (
  code_hash TEXT PRIMARY KEY NOT NULL,
  sso_session_id TEXT NOT NULL,
  target_origin TEXT NOT NULL,
  state TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sso_handoff_session ON sso_handoff_codes(sso_session_id);

-- Terms of service (each series) + privacy policy (Artichoke) consent: one current record per central
-- account. policy_version is the consent revision the user agreed to (e.g. "2026-12-21"); a record
-- with another version is treated as not agreed until it is recorded again. terms_agreed_at and
-- privacy_agreed_at are epoch milliseconds. series_id is the account's owning series.
-- source: login | register | admin | series-connect. Deleted together with the account.
CREATE TABLE IF NOT EXISTS consents (
  user_id TEXT PRIMARY KEY NOT NULL,
  series_id TEXT,
  policy_version TEXT NOT NULL,
  terms_agreed_at INTEGER,
  privacy_agreed_at INTEGER,
  source TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- Single-use nonces for POST /v1/sso/bootstrap series grants (SK adapter → central SSO cookie).
-- The grant itself is never stored; only its nonce is consumed once (PRIMARY KEY) and swept after
-- expiry. used_at is the moment the grant was redeemed. expires_at is epoch milliseconds.
CREATE TABLE IF NOT EXISTS sso_bootstrap_nonces (
  nonce TEXT PRIMARY KEY NOT NULL,
  series_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sso_bootstrap_expires ON sso_bootstrap_nonces(expires_at);
