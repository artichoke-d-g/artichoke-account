-- Artichoke Account — Sentaro series extension schema (ADDITIVE ONLY)
-- Target: existing D1 `sentaro-0f8-accounts` (database_id: <your-d1-database-id>)
-- Existing tables `accounts`, `login_rate_limit` and their data are NOT modified.
-- Apply: wrangler d1 execute sentaro-0f8-accounts --file=schema_artichoke.sql --remote

CREATE TABLE IF NOT EXISTS artichoke_tokens (
  token_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  series_id TEXT NOT NULL DEFAULT 'sentaro',
  token_hash TEXT NOT NULL,              -- SHA-256 hex of the raw token (raw token never stored)
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', -- pending | active | revoked | expired
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_artichoke_tokens_user ON artichoke_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_artichoke_tokens_hash ON artichoke_tokens(token_hash);

CREATE TABLE IF NOT EXISTS artichoke_request_dedup (
  request_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  token_id TEXT,
  status TEXT NOT NULL DEFAULT 'processing', -- processing | done
  response_json TEXT,                       -- minimal dedup summary only: {"dedup":true,"status":200,"ok":true} (never the response body / decrypted data)
  response_status INTEGER,                  -- HTTP/effective status of the stored dedup summary
  created_at INTEGER NOT NULL
);

-- New data storage: path (directory / key name) is PLAINTEXT; only the value is encrypted
-- (AES-256-GCM, key from Worker Secret STORAGE_MASTER_KEY) and authenticated with AAD user_id+path.
CREATE TABLE IF NOT EXISTS artichoke_storage (
  user_id TEXT NOT NULL,
  path TEXT NOT NULL,
  value_ciphertext TEXT NOT NULL,        -- "v1." + base64url(iv || ciphertext+tag)
  value_chars INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, path)
);

CREATE TABLE IF NOT EXISTS artichoke_migrations (
  user_id TEXT PRIMARY KEY NOT NULL,
  migrated_at INTEGER NOT NULL,
  domains_count INTEGER NOT NULL,
  details_json TEXT
);
