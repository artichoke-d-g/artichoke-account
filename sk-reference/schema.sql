-- SK series reference adapter — D1 schema
-- (SK-side Worker: Firebase stays as the login option; shadow accounts live here)

CREATE TABLE IF NOT EXISTS shadow_accounts (
  id TEXT PRIMARY KEY NOT NULL,              -- shadow ID = lowercase(firebase_uid)
  firebase_uid TEXT NOT NULL UNIQUE,
  pw_hash TEXT NOT NULL,                     -- random password hash (plaintext is never stored/returned)
  created_at INTEGER NOT NULL,
  last_login_at INTEGER
);

CREATE TABLE IF NOT EXISTS artichoke_tokens (
  token_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  series_id TEXT NOT NULL DEFAULT 'sk',
  token_hash TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',    -- pending | active | revoked | expired
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sk_artichoke_tokens_user ON artichoke_tokens(user_id);

CREATE TABLE IF NOT EXISTS artichoke_request_dedup (
  request_id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  token_id TEXT,
  status TEXT NOT NULL DEFAULT 'processing', -- processing | done
  response_json TEXT,                       -- minimal dedup summary only: {"dedup":true,"status":200,"ok":true} (never the response body / decrypted data)
  response_status INTEGER,
  created_at INTEGER NOT NULL
);

-- path plaintext, value AES-256-GCM ciphertext with STORAGE_MASTER_KEY (AAD binds user_id + path)
CREATE TABLE IF NOT EXISTS artichoke_storage (
  user_id TEXT NOT NULL,
  path TEXT NOT NULL,
  value_ciphertext TEXT NOT NULL,
  value_chars INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, path)
);
