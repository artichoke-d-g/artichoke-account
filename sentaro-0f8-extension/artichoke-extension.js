// Artichoke Account — Sentaro series extension for the existing `sentaro-0f8-accounts` Worker.
//
// Additive & backward compatible:
//  - Existing 0F8 endpoints, `accounts` / `login_rate_limit` tables and secrets are untouched.
//  - New tables are created by `schema_artichoke.sql` (artichoke_tokens, artichoke_request_dedup,
//    artichoke_storage, artichoke_migrations).
//  - Server-to-server endpoints under /v1/artichoke/* are HMAC-authenticated with SERIES_AUTH_SECRET.
//  - New storage: path/key plaintext, value encrypted with AES-256-GCM under STORAGE_MASTER_KEY (Worker Secret).
//  - Migration: decrypts all existing 0F8 encrypted domain payloads and returns them to the client,
//    then mirrors them into the new storage. Only when every legacy domain was copied with nothing
//    skipped or failed is `accounts.data` cleared to {"v":2,"domains":{}}; other columns stay untouched.
//  - request_id dedup (`artichoke_request_dedup`) stores only a tiny summary ({ dedup, status, ok })
//    and response_status — never request/response bodies or decrypted data.

export function createArtichokeExtension() {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const TOKEN_TTL_MS_DEFAULT = 3 * 24 * 60 * 60 * 1000;
  const SERIES_ID = "sentaro";
  const STORAGE_PREFIX = "v1.";
  // request_id dedup rows keep only a tiny summary ({ dedup, status, ok }) and are swept after 24h.
  const DEDUP_TTL_MS = 24 * 60 * 60 * 1000;
  const EMPTY_ACCOUNTS_DATA = JSON.stringify({ v: 2, domains: {} });
  // Limits copied from the existing 0F8 worker (sentaro-existing/worker.js CONFIG) and from this
  // extension, so the account-usage endpoint reports the values that are really enforced in code:
  //   accounts.data     : CONFIG.maxDataChars = 200,000 characters (assertDataSize / encryptDomainPayload)
  //   accounts.icon     : CONFIG.maxIconBytes  = 13 KB
  //   accounts name     : CONFIG.maxNameLength = 80 characters
  //   artichoke_storage : one value ≤ 100,000 characters (/v1/storage/put value_too_large)
  //                       /v1/storage/list returns up to 1000 paths (LIMIT 1000)
  //   password hashes   : CONFIG.passwordIterations1 / passwordIterations2 (12,000 / 8,000)
  const MAX_DATA_CHARS = 200_000;
  const MAX_ICON_BYTES = 13 * 1024;
  const MAX_NAME_LENGTH = 80;
  const MAX_STORAGE_VALUE_CHARS = 100_000;
  const MAX_STORAGE_PATHS = 1000;
  const PASSWORD_ITERATIONS_1 = 12_000;
  const PASSWORD_ITERATIONS_2 = 8_000;

  class ExtError extends Error {
    constructor(status, code, message, details = undefined) {
      super(message || code);
      this.status = status;
      this.code = code;
      this.details = details;
    }
  }

  // -------------------------------------------------------------------------
  // crypto / encoding helpers (self-contained; scoped inside the factory)
  // -------------------------------------------------------------------------

  function jsonResponse(body, status = 200) {
    return new Response(JSON.stringify(body), {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
      },
    });
  }

  function bytesToBase64Url(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function base64UrlToBytes(value) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid base64url.");
    const padded = value + "=".repeat((4 - (value.length % 4)) % 4);
    const binary = atob(padded.replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function timingSafeEqual(a, b) {
    const aa = typeof a === "string" ? encoder.encode(a) : a;
    const bb = typeof b === "string" ? encoder.encode(b) : b;
    if (!(aa instanceof Uint8Array) || !(bb instanceof Uint8Array) || aa.length !== bb.length) return false;
    let diff = 0;
    for (let i = 0; i < aa.length; i++) diff |= aa[i] ^ bb[i];
    return diff === 0;
  }

  async function sha256Bytes(value) {
    const data = typeof value === "string" ? encoder.encode(value) : value;
    return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  }

  async function sha256Hex(value) {
    return bytesToHex(await sha256Bytes(value));
  }

  async function hmacSha256(secret, value) {
    const raw = typeof secret === "string" ? encoder.encode(secret) : secret;
    const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
  }

  async function derivePbkdf2(password, saltBytes, iterations, hash) {
    const baseKey = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: saltBytes, iterations, hash }, baseKey, 256);
    return new Uint8Array(bits);
  }

  function parsePbkdf2Hash(record) {
    const parts = String(record).split("$");
    if (parts.length !== 5 || parts[0] !== "v1" || parts[1] !== "pbkdf2-sha256") return null;
    return { iterations: Number(parts[2]), salt: base64UrlToBytes(parts[3]), digest: base64UrlToBytes(parts[4]) };
  }

  async function verify0f8Password(password, record) {
    if (typeof password !== "string" || password.length < 8 || password.length > 128) return false;
    let parsed;
    try { parsed = parsePbkdf2Hash(record); } catch { return false; }
    if (!parsed || !Number.isSafeInteger(parsed.iterations) || parsed.iterations < 8000 || parsed.iterations > 600000) return false;
    const digest = await derivePbkdf2(password, parsed.salt, parsed.iterations, "SHA-256");
    return timingSafeEqual(digest, parsed.digest);
  }

  // Same hash format as the existing 0F8 worker: v1$pbkdf2-sha256$<iterations>$<salt_b64url>$<digest_b64url>
  // (pw_hash1 uses 12000 iterations, pw_hash2 uses 8000 — both must verify for a login to succeed).
  async function createPasswordHash(password, iterations) {
    const salt = new Uint8Array(32);
    crypto.getRandomValues(salt);
    const digest = await derivePbkdf2(password, salt, iterations, "SHA-256");
    return `v1$pbkdf2-sha256$${iterations}$${bytesToBase64Url(salt)}$${bytesToBase64Url(digest)}`;
  }

  function validateNewPassword(password) {
    if (typeof password !== "string") throw new ExtError(400, "invalid_password", "Password is required.");
    const length = [...password].length;
    if (length < 8 || length > 128) throw new ExtError(400, "invalid_password", "Password must be 8-128 characters.");
    return password;
  }

  // Same derivation as the existing 0F8 worker: PBKDF2-SHA512(password + "\0" + id, salt=SHA256("0f8-data-access-v2\0"+id), 12000)
  async function deriveDataAccessKey(password, id) {
    const salt = await sha256Bytes(`0f8-data-access-v2\0${id}`);
    return derivePbkdf2(`${password}\0${id}`, salt, 12000, "SHA-512");
  }

  async function deriveLegacyDataAccessKey(id, origin) {
    const salt = await sha256Bytes(`0f8-data-access-v1\0${origin}`);
    return derivePbkdf2(`${origin}\0${id}`, salt, 600000, "SHA-256");
  }

  function getSecret(env, name, label) {
    const direct = env?.[name];
    if (typeof direct === "string" && direct.length >= 32) return direct;
    const master = env?.ACCOUNT_MASTER_SECRET;
    if (typeof master === "string" && master.length >= 32) return `${master}\0${label}`;
    return null;
  }

  // --- Base122 (copy of the 0F8 encoding so stored legacy payloads decode identically) ---
  const BASE122_ALPHABET = Object.freeze(Array.from({ length: 122 }, (_, index) => String.fromCodePoint(0x0100 + index)));
  const BASE122_REVERSE = new Map(BASE122_ALPHABET.map((char, index) => [char, index]));
  const BASE122_RADIX = 122n;
  const BASE122_LOG2 = Math.log2(122);
  const BASE122_FULL_BLOCK_BYTES = 32;
  const BASE122_FULL_BLOCK_DIGITS = Math.ceil((BASE122_FULL_BLOCK_BYTES * 8) / BASE122_LOG2);

  function base122DigitsForBytes(byteLength) {
    return Math.ceil((byteLength * 8) / BASE122_LOG2);
  }

  function base122DecodeBlock(text, expectedBytes) {
    let value = 0n;
    for (const char of text) {
      const digit = BASE122_REVERSE.get(char);
      if (digit === undefined) throw new Error("Invalid Base122 character.");
      value = value * BASE122_RADIX + BigInt(digit);
    }
    const output = new Uint8Array(expectedBytes);
    for (let i = output.length - 1; i >= 0; i--) { output[i] = Number(value & 0xffn); value >>= 8n; }
    if (value !== 0n) throw new Error("Base122 block overflow.");
    return output;
  }

  function base122Decode(text) {
    if (typeof text !== "string" || text.length < 3) throw new Error("Invalid Base122 data.");
    const remainder = BASE122_REVERSE.get(text[0]);
    if (remainder === undefined || remainder > 31) throw new Error("Invalid Base122 remainder header.");
    const payload = text.slice(1);
    const tailChars = remainder > 0 ? base122DigitsForBytes(remainder) : 0;
    if (remainder === 0) {
      if (payload.length % BASE122_FULL_BLOCK_DIGITS !== 0) throw new Error("Invalid Base122 full-block length.");
    } else if (payload.length < tailChars || (payload.length - tailChars) % BASE122_FULL_BLOCK_DIGITS !== 0) {
      throw new Error("Invalid Base122 block layout.");
    }
    const fullChars = remainder === 0 ? payload.length : payload.length - tailChars;
    const byteLength = (fullChars / BASE122_FULL_BLOCK_DIGITS) * BASE122_FULL_BLOCK_BYTES + remainder;
    const raw = new Uint8Array(byteLength);
    let sourceOffset = 0;
    let targetOffset = 0;
    while (sourceOffset < fullChars) {
      raw.set(base122DecodeBlock(payload.slice(sourceOffset, sourceOffset + BASE122_FULL_BLOCK_DIGITS), BASE122_FULL_BLOCK_BYTES), targetOffset);
      sourceOffset += BASE122_FULL_BLOCK_DIGITS;
      targetOffset += BASE122_FULL_BLOCK_BYTES;
    }
    if (remainder > 0) raw.set(base122DecodeBlock(payload.slice(sourceOffset, sourceOffset + tailChars), remainder), targetOffset);
    if (raw.length < 4) throw new Error("Base122 data is incomplete.");
    const expectedLength = new DataView(raw.buffer, raw.byteOffset, 4).getUint32(0, false);
    if (expectedLength !== raw.length - 4) throw new Error("Base122 length check failed.");
    return raw.subarray(4);
  }

  function base122EncodeBlock(bytes, width) {
    let value = 0n;
    for (const byte of bytes) value = (value << 8n) | BigInt(byte);
    const digits = new Array(width);
    for (let i = width - 1; i >= 0; i--) {
      digits[i] = BASE122_ALPHABET[Number(value % BASE122_RADIX)];
      value /= BASE122_RADIX;
    }
    if (value !== 0n) throw new Error("Base122 block overflow.");
    return digits.join("");
  }

  // Same encoding as the 0F8 worker's base122Encode (4-byte big-endian length prefix + payload).
  function base122Encode(inputBytes) {
    if (!(inputBytes instanceof Uint8Array)) throw new TypeError("base122Encode expects Uint8Array.");
    const raw = new Uint8Array(4 + inputBytes.length);
    new DataView(raw.buffer).setUint32(0, inputBytes.length, false);
    raw.set(inputBytes, 4);
    const remainder = raw.length % BASE122_FULL_BLOCK_BYTES;
    let output = BASE122_ALPHABET[remainder];
    let offset = 0;
    const fullEnd = remainder === 0 ? raw.length : raw.length - remainder;
    while (offset < fullEnd) {
      output += base122EncodeBlock(raw.subarray(offset, offset + BASE122_FULL_BLOCK_BYTES), BASE122_FULL_BLOCK_DIGITS);
      offset += BASE122_FULL_BLOCK_BYTES;
    }
    if (remainder > 0) output += base122EncodeBlock(raw.subarray(fullEnd), base122DigitsForBytes(remainder));
    return output;
  }

  async function aesGcmDecryptWithKey(keyBytes, packed) {
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
    const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: packed.subarray(1, 13), tagLength: 128 }, key, packed.subarray(13));
    return new Uint8Array(plaintext);
  }

  // 0F8 v2 domain payload: plaintext JSON { v:1, items } → AES-256-GCM under the password-derived
  // data access key → version byte 2 || iv(12) || ciphertext → Base122 (exactly like encryptDomainPayload).
  function normalizeLegacyDomainPayload(value) {
    if (!value || typeof value !== "object" || Array.isArray(value) || value.v !== 1 || !value.items || typeof value.items !== "object" || Array.isArray(value.items)) {
      throw new Error("Invalid domain data.");
    }
    const items = {};
    for (const [key, itemValue] of Object.entries(value.items)) {
      if (key.length > 500 || typeof itemValue !== "string" || itemValue.length > 50_000) throw new Error("Invalid domain data item.");
      items[key] = itemValue;
    }
    return { v: 1, items };
  }

  async function encryptLegacyDomainPayload(payload, accessKeyBytes) {
    const normalized = normalizeLegacyDomainPayload(payload);
    const key = await crypto.subtle.importKey("raw", accessKeyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128 }, key, encoder.encode(JSON.stringify(normalized))));
    const packed = new Uint8Array(1 + 12 + ct.length);
    packed[0] = 2;
    packed.set(iv, 1);
    packed.set(ct, 13);
    const encoded = base122Encode(packed);
    if (encoded.length > MAX_DATA_CHARS) throw new ExtError(413, "domain_data_too_large", "Domain data exceeds the service limit.");
    return encoded;
  }

  async function decryptLegacyDomainPayload(encoded, accessKeyBytes) {
    if (typeof encoded !== "string" || encoded.length < 1 || encoded.length > MAX_DATA_CHARS) throw new ExtError(400, "invalid_encrypted_data", "Stored encrypted data is invalid.");
    for (const char of encoded) {
      const code = char.codePointAt(0);
      if (code < 0x0100 || code > 0x0179) throw new ExtError(400, "invalid_encrypted_data", "Stored encrypted data is invalid.");
    }
    let packed;
    try { packed = base122Decode(encoded); } catch { throw new ExtError(500, "stored_data_invalid", "Stored Base122 data is invalid."); }
    if (packed.length < 30 || packed[0] !== 2) throw new ExtError(403, "data_access_key_invalid", "Data access key is invalid or the stored data version is unsupported.");
    try {
      const plain = decoder.decode(await aesGcmDecryptWithKey(accessKeyBytes, packed));
      return normalizeLegacyDomainPayload(JSON.parse(plain));
    } catch {
      throw new ExtError(403, "data_access_key_invalid", "Data access key is invalid.");
    }
  }

  // -------------------------------------------------------------------------
  // Authentication of Artichoke central requests (HMAC, timestamp window)
  // -------------------------------------------------------------------------

  function seriesSecret(env) {
    const direct = env?.SERIES_AUTH_SECRET;
    if (typeof direct === "string" && direct.length >= 32) return direct;
    const perSeries = env?.SERIES_SECRET_SENTARO;
    if (typeof perSeries === "string" && perSeries.length >= 32) return perSeries;
    return null;
  }

  async function verifySeriesSignature(request, env, url, bodyText) {
    const secret = seriesSecret(env);
    if (!secret) throw new ExtError(503, "series_auth_unavailable", "SERIES_AUTH_SECRET is not configured.");
    const ts = request.headers.get("X-Artichoke-Timestamp") || "";
    const sig = request.headers.get("X-Artichoke-Signature") || "";
    if (!/^\d{10,16}$/.test(ts) || !/^[0-9a-f]{64}$/.test(sig)) throw new ExtError(401, "series_auth_required", "Artichoke signature headers are required.");
    const tolerance = Number(env.SERIES_TIMESTAMP_TOLERANCE_MS) || 300000;
    if (Math.abs(Date.now() - Number(ts)) > tolerance) throw new ExtError(401, "series_auth_expired", "Artichoke request timestamp is outside the allowed window.");
    const signedText = `${ts}\n${request.method.toUpperCase()}\n${url.pathname}${url.search}\n${bodyText}`;
    const expected = bytesToHex(await hmacSha256(secret, signedText));
    if (!timingSafeEqual(expected, sig)) throw new ExtError(401, "series_auth_invalid", "Artichoke signature is invalid.");
  }

  // -------------------------------------------------------------------------
  // New storage: path plaintext + value encrypted under STORAGE_MASTER_KEY
  // -------------------------------------------------------------------------

  async function storageKeyBytes(env) {
    const secret = env?.STORAGE_MASTER_KEY;
    if (typeof secret !== "string" || secret.length < 32) {
      throw new ExtError(500, "storage_key_missing", "STORAGE_MASTER_KEY (Worker Secret) is not configured.");
    }
    try {
      const bytes = base64UrlToBytes(secret);
      if (bytes.length === 32) return bytes;
    } catch { /* not base64url — fall through to hash derivation */ }
    return sha256Bytes(secret);
  }

  async function encryptStorageValue(env, userId, path, value) {
    const keyBytes = await storageKeyBytes(env);
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const aad = encoder.encode(`artichoke-storage\0${userId}\0${path}`);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, key, encoder.encode(value)));
    const packed = new Uint8Array(12 + ct.length);
    packed.set(iv, 0);
    packed.set(ct, 12);
    return STORAGE_PREFIX + bytesToBase64Url(packed);
  }

  async function decryptStorageValue(env, userId, path, stored) {
    if (typeof stored !== "string" || !stored.startsWith(STORAGE_PREFIX)) throw new ExtError(500, "stored_value_invalid", "Stored value format is invalid.");
    const keyBytes = await storageKeyBytes(env);
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
    const packed = base64UrlToBytes(stored.slice(STORAGE_PREFIX.length));
    const aad = encoder.encode(`artichoke-storage\0${userId}\0${path}`);
    try {
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: packed.subarray(0, 12), additionalData: aad, tagLength: 128 }, key, packed.subarray(12));
      return decoder.decode(pt);
    } catch {
      throw new ExtError(500, "stored_value_decrypt_failed", "Stored value could not be decrypted (key rotated or tampered).");
    }
  }

  async function putStorage(env, userId, path, value) {
    const now = Date.now();
    const ciphertext = await encryptStorageValue(env, userId, path, value);
    await env.DB.prepare(
      "INSERT INTO artichoke_storage (user_id, path, value_ciphertext, value_chars, created_at, updated_at) VALUES (?,?,?,?,?,?) " +
      "ON CONFLICT(user_id, path) DO UPDATE SET value_ciphertext=excluded.value_ciphertext, value_chars=excluded.value_chars, updated_at=excluded.updated_at"
    ).bind(userId, path, ciphertext, value.length, now, now).run();
    return now;
  }

  function validateStoragePath(path) {
    if (typeof path !== "string" || path.length < 1 || path.length > 500) throw new ExtError(400, "invalid_path", "path must be 1-500 characters.");
    // paths are stored in plaintext (directories / keys are not encrypted)
    if (!/^[A-Za-z0-9._~\-/:]+$/.test(path) || path.includes("..")) throw new ExtError(400, "invalid_path", "path contains unsupported characters.");
    return path;
  }

  function normalizeUserId(value) {
    if (typeof value !== "string") throw new ExtError(400, "invalid_id", "ID is required.");
    const id = value.trim().toLowerCase();
    if (id.length < 1 || id.length > 20 || !/^[a-z0-9._~!$&'()*+,;=:@%-]+$/.test(id)) throw new ExtError(400, "invalid_id", "ID is invalid.");
    return id;
  }

  function validateRequestId(value) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]{8,80}$/.test(value)) throw new ExtError(400, "invalid_request_id", "request_id must be 8-80 chars [A-Za-z0-9_-].");
    return value;
  }

  // -------------------------------------------------------------------------
  // Endpoint handlers
  // -------------------------------------------------------------------------

  async function handleHealth(env) {
    return jsonResponse({
      ok: !!(env?.DB && seriesSecret(env) && env?.STORAGE_MASTER_KEY),
      service: "sentaro-0f8-accounts+artichoke-extension",
      bindings: { db: !!env?.DB },
      secretsConfigured: {
        seriesAuthSecret: !!seriesSecret(env),
        storageMasterKey: typeof env?.STORAGE_MASTER_KEY === "string" && env.STORAGE_MASTER_KEY.length >= 32,
      },
    });
  }

  // Creates a brand-new 0F8 account (existing `accounts` table, existing hash format, existing defaults).
  // Only reachable through the HMAC-authenticated server-to-server channel (/v1/artichoke/register).
  async function handleRegister(env, body) {
    const id = normalizeUserId(body.id);
    const password = validateNewPassword(body.password);
    const existing = await env.DB.prepare("SELECT id FROM accounts WHERE id = ? LIMIT 1").bind(id).first();
    if (existing) throw new ExtError(409, "id_exists", "This ID is already registered.");
    const [pwHash1, pwHash2] = await Promise.all([
      createPasswordHash(password, 12000),
      createPasswordHash(password, 8000),
    ]);
    const rawName = typeof body.name === "string" ? body.name.trim().slice(0, 80) : "";
    const name = rawName || id;
    const accountInfo = JSON.stringify({ v: 1, name, iconMimeType: null });
    try {
      await env.DB.prepare(
        "INSERT INTO accounts (id, icon, pw_hash1, pw_hash2, token, data, account_info) VALUES (?, NULL, ?, ?, '[]', ?, ?)"
      ).bind(id, pwHash1, pwHash2, '{"v":2,"domains":{}}', accountInfo).run();
    } catch (error) {
      // Concurrent registration for the same ID: PRIMARY KEY constraint.
      const again = await env.DB.prepare("SELECT id FROM accounts WHERE id = ? LIMIT 1").bind(id).first();
      if (again) throw new ExtError(409, "id_exists", "This ID is already registered.");
      throw error;
    }
    return jsonResponse({ ok: true, registered: true, user: { id, name } }, 201);
  }

  async function handleVerify(env, body) {
    const id = normalizeUserId(body.id);
    const mode = String(body.mode || "password");
    const tokenId = String(body.token_id || "");
    const tokenHash = String(body.token_hash || "");
    if (!tokenId || !/^[0-9a-f]{64}$/.test(tokenHash)) throw new ExtError(400, "invalid_token_payload", "token_id and token_hash are required.");
    if (!["password", "passkey", "both"].includes(mode)) throw new ExtError(400, "invalid_mode", "Invalid login mode.");
    const now = Date.now();
    const issuedAt = Number(body.issued_at) || now;
    const expiresAt = Number(body.expires_at) || now + TOKEN_TTL_MS_DEFAULT;

    const account = await env.DB.prepare("SELECT id, pw_hash1, pw_hash2, account_info FROM accounts WHERE id = ? LIMIT 1").bind(id).first();
    if (!account) throw new ExtError(401, "invalid_credentials", "ID or credentials are incorrect.");

    // Pending until verification succeeds (never usable before this point).
    const existing = await env.DB.prepare("SELECT token_id, user_id, token_hash, status FROM artichoke_tokens WHERE token_id = ? LIMIT 1").bind(tokenId).first();
    if (existing) {
      if (existing.user_id !== id || existing.token_hash !== tokenHash) throw new ExtError(409, "token_conflict", "token_id already exists with different data.");
      if (existing.status === "revoked") throw new ExtError(409, "token_revoked", "Token has been revoked.");
    } else {
      await env.DB.prepare(
        "INSERT INTO artichoke_tokens (token_id, user_id, series_id, token_hash, issued_at, expires_at, status, created_at) VALUES (?,?,?,?,?,?,'pending',?)"
      ).bind(tokenId, id, SERIES_ID, tokenHash, issuedAt, expiresAt, now).run();
    }

    let passwordOk = true;
    if (mode === "password" || mode === "both") {
      passwordOk = typeof body.password === "string" && (await verify0f8Password(body.password, account.pw_hash1)) && (await verify0f8Password(body.password, account.pw_hash2));
    }
    // Passkey assertions are verified by Artichoke central before calling this endpoint over the HMAC channel.
    const passkeyOk = mode === "password" ? true : !!(body.passkey && body.passkey.verified === true);
    if (!passwordOk || !passkeyOk) {
      await env.DB.prepare("DELETE FROM artichoke_tokens WHERE token_id = ? AND status = 'pending'").bind(tokenId).run();
      throw new ExtError(401, "invalid_credentials", "ID or credentials are incorrect.");
    }

    await env.DB.prepare("UPDATE artichoke_tokens SET status = 'active' WHERE token_id = ? AND status = 'pending'").bind(tokenId).run();
    let name = id;
    try {
      const info = JSON.parse(account.account_info || "{}");
      if (typeof info.name === "string" && info.name) name = info.name.slice(0, 80);
    } catch { /* ignore */ }
    return jsonResponse({ ok: true, verified: true, user: { id, name }, token_id: tokenId });
  }

  async function handleStoreTokenHash(env, body) {
    const id = normalizeUserId(body.id);
    const tokenId = String(body.token_id || "");
    const tokenHash = String(body.token_hash || "");
    if (!tokenId || !/^[0-9a-f]{64}$/.test(tokenHash)) throw new ExtError(400, "invalid_token_payload", "token_id and token_hash are required.");
    const now = Date.now();
    const issuedAt = Number(body.issued_at) || now;
    const expiresAt = Number(body.expires_at) || now + TOKEN_TTL_MS_DEFAULT;
    const existing = await env.DB.prepare("SELECT token_id, status FROM artichoke_tokens WHERE token_id = ? LIMIT 1").bind(tokenId).first();
    if (existing && existing.status === "revoked") throw new ExtError(409, "token_revoked", "Token has been revoked.");
    if (!existing) {
      await env.DB.prepare(
        "INSERT INTO artichoke_tokens (token_id, user_id, series_id, token_hash, issued_at, expires_at, status, created_at) VALUES (?,?,?,?,?,?,'pending',?)"
      ).bind(tokenId, id, SERIES_ID, tokenHash, issuedAt, expiresAt, now).run();
    } else {
      await env.DB.prepare("UPDATE artichoke_tokens SET user_id = ?, token_hash = ?, issued_at = ?, expires_at = ? WHERE token_id = ? AND status != 'revoked'")
        .bind(id, tokenHash, issuedAt, expiresAt, tokenId).run();
    }
    await env.DB.prepare("UPDATE artichoke_tokens SET status = 'active' WHERE token_id = ? AND status = 'pending'").bind(tokenId).run();
    return jsonResponse({ ok: true, stored: true, token_id: tokenId, status: "active" });
  }

  async function handleRevoke(env, body) {
    const id = normalizeUserId(body.id);
    const tokenId = typeof body.token_id === "string" ? body.token_id : "";
    const tokenHash = typeof body.token_hash === "string" ? body.token_hash : "";
    if (!tokenId && !tokenHash) throw new ExtError(400, "invalid_token_payload", "token_id or token_hash is required.");
    const now = Date.now();
    let result;
    if (tokenId && tokenHash) {
      result = await env.DB.prepare("UPDATE artichoke_tokens SET status='revoked', revoked_at=? WHERE user_id=? AND status != 'revoked' AND token_id=? AND token_hash=?")
        .bind(now, id, tokenId, tokenHash).run();
    } else if (tokenId) {
      result = await env.DB.prepare("UPDATE artichoke_tokens SET status='revoked', revoked_at=? WHERE user_id=? AND status != 'revoked' AND token_id=?")
        .bind(now, id, tokenId).run();
    } else {
      result = await env.DB.prepare("UPDATE artichoke_tokens SET status='revoked', revoked_at=? WHERE user_id=? AND status != 'revoked' AND token_hash=?")
        .bind(now, id, tokenHash).run();
    }
    return jsonResponse({ ok: true, revoked: Number(result?.meta?.changes || 0), id, token_id: tokenId || undefined, token_hash: tokenHash || undefined });
  }

  async function executeDataRequest(env, userId, request) {
    if (!request || typeof request !== "object") throw new ExtError(400, "invalid_request", "request is required.");
    const method = String(request.method || "GET").toUpperCase();
    const path = String(request.path || "");
    const query = request.query && typeof request.query === "object" ? request.query : {};
    const body = request.body && typeof request.body === "object" ? request.body : {};

    if (path === "/v1/storage/list") {
      const basePrefix = typeof body.prefix === "string" ? body.prefix : (typeof query.prefix === "string" ? query.prefix : "");
      const rows = await env.DB.prepare("SELECT path, value_chars, created_at, updated_at FROM artichoke_storage WHERE user_id = ? AND path LIKE ? ESCAPE '\\' ORDER BY path LIMIT 1000")
        .bind(userId, basePrefix.replace(/[\\%_]/g, (m) => "\\" + m) + "%").all();
      return { status: 200, body: { ok: true, prefix: basePrefix, items: rows.results || [] } };
    }
    if (path === "/v1/storage/get") {
      const p = validateStoragePath(typeof body.path === "string" ? body.path : query.path);
      const row = await env.DB.prepare("SELECT path, value_ciphertext, value_chars, created_at, updated_at FROM artichoke_storage WHERE user_id = ? AND path = ? LIMIT 1").bind(userId, p).first();
      if (!row) return { status: 404, body: { ok: false, error: { code: "not_found", message: "Path not found." } } };
      const value = await decryptStorageValue(env, userId, p, row.value_ciphertext);
      return { status: 200, body: { ok: true, path: row.path, value, value_chars: row.value_chars, created_at: row.created_at, updated_at: row.updated_at } };
    }
    if (path === "/v1/storage/put") {
      if (method !== "PUT" && method !== "POST") return { status: 405, body: { ok: false, error: { code: "method_not_allowed", message: "Use PUT." } } };
      const p = validateStoragePath(body.path);
      if (body.value === undefined) return { status: 400, body: { ok: false, error: { code: "value_required", message: "value is required." } } };
      const value = typeof body.value === "string" ? body.value : JSON.stringify(body.value);
      if (value.length > 100_000) return { status: 413, body: { ok: false, error: { code: "value_too_large", message: "value exceeds 100000 characters." } } };
      const updatedAt = await putStorage(env, userId, p, value);
      return { status: 200, body: { ok: true, path: p, stored: true, updated_at: updatedAt } };
    }
    if (path === "/v1/storage/delete") {
      const p = validateStoragePath(typeof body.path === "string" ? body.path : query.path);
      const res = await env.DB.prepare("DELETE FROM artichoke_storage WHERE user_id = ? AND path = ?").bind(userId, p).run();
      return { status: 200, body: { ok: true, path: p, deleted: Number(res?.meta?.changes || 0) > 0 } };
    }
    if (path === "/v1/migrate") {
      return await handleMigration(env, userId, body);
    }
    return { status: 404, body: { ok: false, error: { code: "unsupported_request", message: "Unsupported request path." } } };
  }

  async function handleMigration(env, userId, input) {
    const account = await env.DB.prepare("SELECT id, pw_hash1, pw_hash2, data, account_info FROM accounts WHERE id = ? LIMIT 1").bind(userId).first();
    if (!account) return { status: 404, body: { ok: false, error: { code: "account_not_found", message: "Account not found." } } };

    let accessKey = null;
    if (typeof input.data_access_key === "string" && /^[A-Za-z0-9_-]{43}$/.test(input.data_access_key)) {
      try { accessKey = base64UrlToBytes(input.data_access_key); } catch { accessKey = null; }
    }
    if (!accessKey && typeof input.password === "string") {
      const [ok1, ok2] = await Promise.all([verify0f8Password(input.password, account.pw_hash1), verify0f8Password(input.password, account.pw_hash2)]);
      if (!ok1 || !ok2) return { status: 401, body: { ok: false, error: { code: "invalid_password", message: "Password is incorrect." } } };
      accessKey = await deriveDataAccessKey(input.password, userId);
    }
    if (!accessKey || accessKey.length !== 32) {
      return { status: 400, body: { ok: false, error: { code: "password_or_access_key_required", message: "password or data_access_key is required for migration." } } };
    }

    let stored;
    try { stored = JSON.parse(account.data || "{}"); } catch { stored = {}; }
    const domains = {};
    const skippedLegacy = [];
    const failed = [];
    const entries = stored && stored.domains && typeof stored.domains === "object" ? Object.entries(stored.domains) : [];

    // Already migrated earlier and the legacy data has already been cleared: keep the recorded
    // migration untouched instead of overwriting its counts with an empty re-run.
    if (entries.length === 0) {
      const prior = await env.DB.prepare("SELECT user_id, migrated_at, domains_count FROM artichoke_migrations WHERE user_id = ? LIMIT 1").bind(userId).first();
      if (prior) {
        return {
          status: 200,
          body: {
            ok: true, migrated: false, already: true, migrated_at: prior.migrated_at,
            domains_count: prior.domains_count, domains: {},
            skipped_legacy_keys: [], failed_keys: [], new_storage: { copied_paths: [] },
            legacy_data_cleared: true,
          },
        };
      }
    }

    for (const [key, enc] of entries) {
      if (typeof enc !== "string") { failed.push({ key, error: "invalid_entry" }); continue; }
      let origin = key;
      let legacy = false;
      if (key.startsWith("legacy:")) { legacy = true; origin = key.slice("legacy:".length); }
      if (!/^https?:\/\/[A-Za-z0-9.\-:]+$/i.test(origin) && !(legacy && origin.startsWith("https"))) {
        // Legacy v1 entries keyed only by an irreversible origin hash cannot be resolved without the origin.
        skippedLegacy.push(key);
        continue;
      }
      try {
        const packed = base122Decode(enc);
        let plaintext;
        if (packed.length >= 30 && packed[0] === 2) {
          plaintext = decoder.decode(await aesGcmDecryptWithKey(accessKey, packed));
        } else if (packed.length >= 30 && packed[0] === 1) {
          const legacyKey = await deriveLegacyDataAccessKey(userId, origin);
          const legacyPacked = new Uint8Array(packed.length);
          // legacy payload layout: version 1 || iv(12) || ct — normalize to the shared decrypt layout
          legacyPacked.set(packed);
          plaintext = decoder.decode(await aesGcmDecryptWithKey(legacyKey, legacyPacked));
        } else {
          throw new Error("unsupported encryption version");
        }
        const payload = JSON.parse(plaintext);
        const normalizedOrigin = new URL(origin).origin.toLowerCase();
        if (Object.prototype.hasOwnProperty.call(domains, normalizedOrigin)) {
          // Two legacy keys resolving to the same origin would overwrite each other; never clear
          // the legacy copy in that case.
          failed.push({ key, error: "duplicate_origin" });
          continue;
        }
        domains[normalizedOrigin] = payload;
      } catch (e) {
        failed.push({ key, error: e instanceof Error ? e.message : String(e) });
      }
    }

    const now = Date.now();
    const copiedPaths = [];
    for (const [origin, payload] of Object.entries(domains)) {
      const p = `domains/${origin}`;
      await putStorage(env, userId, p, JSON.stringify(payload));
      copiedPaths.push(p);
    }

    // Only when EVERY legacy domain was decrypted and copied to the new storage (nothing skipped,
    // nothing failed, one stored copy per legacy entry) is the legacy 0F8 accounts.data cleared.
    const allMigrated = skippedLegacy.length === 0 && failed.length === 0 &&
      copiedPaths.length === Object.keys(domains).length && copiedPaths.length === entries.length;
    let legacyDataCleared = false;
    if (allMigrated) {
      await env.DB.prepare("UPDATE accounts SET data = ? WHERE id = ?").bind(EMPTY_ACCOUNTS_DATA, userId).run();
      legacyDataCleared = true;
    }

    const details = { served: Object.keys(domains), skippedLegacy, failed, copiedPaths, legacy_data_cleared: legacyDataCleared };
    await env.DB.prepare(
      "INSERT INTO artichoke_migrations (user_id, migrated_at, domains_count, details_json) VALUES (?,?,?,?) " +
      "ON CONFLICT(user_id) DO UPDATE SET migrated_at=excluded.migrated_at, domains_count=excluded.domains_count, details_json=excluded.details_json"
    ).bind(userId, now, Object.keys(domains).length, JSON.stringify(details)).run();

    return {
      status: 200,
      body: {
        ok: true, migrated: true, migrated_at: now,
        domains_count: Object.keys(domains).length,
        domains,
        skipped_legacy_keys: skippedLegacy,
        failed_keys: failed,
        new_storage: { copied_paths: copiedPaths },
        legacy_data_cleared: legacyDataCleared,
      },
    };
  }

  // -------------------------------------------------------------------------
  // Automatic migration (HMAC channel only): called by the Artichoke central Worker right after
  // a password login was verified by this series. Same work as POST /v1/migrate through /v1/data,
  // but skips an account that was already migrated and returns only counts (never plaintext data).
  // -------------------------------------------------------------------------

  async function countDomainsItems(domains) {
    let count = 0;
    for (const payload of Object.values(domains || {})) {
      if (payload && payload.items && typeof payload.items === "object") count += Object.keys(payload.items).length;
    }
    return count;
  }

  async function handleAutoMigrate(env, body) {
    const id = normalizeUserId(body.id);
    const force = body.force === true;
    const password = typeof body.password === "string" && body.password.length > 0 ? body.password : null;
    const accessKey = typeof body.data_access_key === "string" && /^[A-Za-z0-9_-]{43}$/.test(body.data_access_key) ? body.data_access_key : null;
    if (!password && !accessKey) throw new ExtError(400, "credentials_required", "password or data_access_key is required.");

    const account = await env.DB.prepare("SELECT id, data FROM accounts WHERE id = ? LIMIT 1").bind(id).first();
    if (!account) throw new ExtError(404, "account_not_found", "Account not found.");

    const existing = await env.DB.prepare("SELECT user_id, migrated_at, domains_count, details_json FROM artichoke_migrations WHERE user_id = ? LIMIT 1").bind(id).first();
    if (existing && !force) {
      let items = 0;
      try { items = Number(JSON.parse(existing.details_json || "{}").items_count) || 0; } catch { /* ignore */ }
      return jsonResponse({ ok: true, migrated: false, already: true, migrated_at: existing.migrated_at, domains_count: existing.domains_count, items_count: items });
    }

    // No encrypted domains yet: leave no migration record behind so data written to 0F8 later can
    // still be carried over by a future login.
    let stored = {};
    try { stored = JSON.parse(account.data || "{}"); } catch { stored = {}; }
    const hasDomains = !!(stored && stored.domains && typeof stored.domains === "object" && Object.keys(stored.domains).length > 0);
    if (!hasDomains && !force) {
      return jsonResponse({ ok: true, migrated: false, empty: true, domains_count: 0, items_count: 0 });
    }

    const result = await handleMigration(env, id, password ? { password } : { data_access_key: accessKey });
    if (result.status !== 200 || !result.body || result.body.ok !== true) {
      const err = (result.body && result.body.error) || { code: "migration_failed", message: "Migration failed." };
      throw new ExtError(result.status || 500, err.code || "migration_failed", err.message || "Migration failed.");
    }
    const b = result.body;
    if (b.already === true) {
      // Nothing left to copy (e.g. a forced re-run after the legacy data was already cleared):
      // keep the recorded migration counts instead of overwriting them with an empty run.
      let items = 0;
      try { items = existing ? Number(JSON.parse(existing.details_json || "{}").items_count) || 0 : 0; } catch { items = 0; }
      return jsonResponse({ ok: true, migrated: false, already: true, migrated_at: b.migrated_at, domains_count: b.domains_count, items_count: items, legacy_data_cleared: true });
    }
    const domains_count = Number(b.domains_count) || 0;
    const items_count = await countDomainsItems(b.domains);
    const skipped_count = Array.isArray(b.skipped_legacy_keys) ? b.skipped_legacy_keys.length : 0;
    const failed_count = Array.isArray(b.failed_keys) ? b.failed_keys.length : 0;
    const copied_count = Array.isArray(b.new_storage && b.new_storage.copied_paths) ? b.new_storage.copied_paths.length : 0;
    const legacy_data_cleared = b.legacy_data_cleared === true;
    try {
      const details = {
        served: Object.keys(b.domains || {}), skippedLegacy: b.skipped_legacy_keys || [], failed: b.failed_keys || [],
        copiedPaths: (b.new_storage && b.new_storage.copied_paths) || [], items_count, legacy_data_cleared,
      };
      await env.DB.prepare("UPDATE artichoke_migrations SET details_json = ? WHERE user_id = ?").bind(JSON.stringify(details), id).run();
    } catch { /* the migration itself already succeeded */ }
    return jsonResponse({ ok: true, migrated: true, migrated_at: b.migrated_at, domains_count, items_count, skipped_count, failed_count, copied_count, legacy_data_cleared });
  }

  async function handleData(env, body) {
    const id = normalizeUserId(body.id);
    const tokenId = String(body.token_id || "");
    const rawToken = typeof body.token === "string" ? body.token : "";
    const requestId = validateRequestId(body.request_id);
    if (!tokenId || !rawToken) throw new ExtError(400, "invalid_token_payload", "token_id and token are required.");

    const rec = await env.DB.prepare("SELECT * FROM artichoke_tokens WHERE token_id = ? AND user_id = ? LIMIT 1").bind(tokenId, id).first();
    if (!rec) throw new ExtError(401, "token_invalid", "Token is unknown.");
    if (rec.status === "revoked") throw new ExtError(401, "token_revoked", "Token has been revoked.");
    if (rec.status !== "active") throw new ExtError(401, "token_invalid", "Token is not active.");
    const now = Date.now();
    if (Number(rec.expires_at) <= now) {
      await env.DB.prepare("UPDATE artichoke_tokens SET status='expired' WHERE token_id=? AND status='active'").bind(tokenId).run();
      throw new ExtError(401, "token_expired", "Token has expired.");
    }
    const hash = await sha256Hex(rawToken);
    if (!timingSafeEqual(hash, rec.token_hash)) throw new ExtError(401, "token_invalid", "Token does not match the stored hash.");

    // request_id dedup rows keep only a minimal summary ({ dedup, status, ok }) in response_json
    // plus response_status — never the request/response body or any decrypted data. Expired rows
    // are swept automatically on the next data request.
    try {
      await env.DB.prepare("DELETE FROM artichoke_request_dedup WHERE created_at < ?").bind(now - DEDUP_TTL_MS).run();
    } catch (e) {
      console.error("[artichoke-extension] dedup_sweep_failed", e instanceof Error ? e.message : String(e));
    }

    const existing = await env.DB.prepare("SELECT user_id, token_id, status, response_json, response_status FROM artichoke_request_dedup WHERE request_id = ? LIMIT 1").bind(requestId).first();
    if (existing) {
      if (existing.user_id !== id) throw new ExtError(409, "request_id_conflict", "request_id was already used by another user.");
      if (existing.status !== "done") throw new ExtError(409, "request_in_progress", "A request with this request_id is still being processed; retry.");
      let meta = null;
      try { meta = existing.response_json ? JSON.parse(existing.response_json) : null; } catch { meta = null; }
      const replayStatus = Number(existing.response_status ?? (meta && meta.status)) || 200;
      return jsonResponse({ ok: !!(meta && meta.ok === true), request_id: requestId, dedup: true, replayed: true, status: replayStatus }, 200);
    }
    await env.DB.prepare("INSERT INTO artichoke_request_dedup (request_id, user_id, token_id, status, created_at) VALUES (?,?,?,'processing',?)")
      .bind(requestId, id, tokenId, now).run();

    try {
      const result = await executeDataRequest(env, id, body.request);
      const outcome = { ok: true, request_id: requestId, status: result.status, data: result.body };
      const meta = JSON.stringify({ dedup: true, status: result.status, ok: true });
      await env.DB.prepare("UPDATE artichoke_request_dedup SET status='done', response_json=?, response_status=? WHERE request_id=?").bind(meta, result.status, requestId).run();
      return jsonResponse(outcome, 200);
    } catch (error) {
      if (error instanceof ExtError) {
        const outcome = { ok: false, request_id: requestId, error: { code: error.code, message: error.message, ...(error.details || {}) } };
        const meta = JSON.stringify({ dedup: true, status: error.status, ok: false });
        await env.DB.prepare("UPDATE artichoke_request_dedup SET status='done', response_json=?, response_status=? WHERE request_id=?").bind(meta, error.status, requestId).run();
        return jsonResponse(outcome, error.status);
      }
      await env.DB.prepare("DELETE FROM artichoke_request_dedup WHERE request_id = ?").bind(requestId).run();
      throw error;
    }
  }

  // -------------------------------------------------------------------------
  // Account management (HMAC channel only — called by the Artichoke central Worker)
  // -------------------------------------------------------------------------

  function parseAccountInfoObject(text, id) {
    let parsed = null;
    try { parsed = JSON.parse(text || "{}"); } catch { parsed = null; }
    const raw = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    const name = typeof raw.name === "string" && raw.name.trim() ? raw.name.trim().slice(0, MAX_NAME_LENGTH) : id;
    const iconMimeType = typeof raw.iconMimeType === "string" && /^image\/(png|jpeg|webp|gif)$/.test(raw.iconMimeType) ? raw.iconMimeType : null;
    return { raw, name, iconMimeType };
  }

  // POST /v1/artichoke/account/profile { id, action?: "get" | "update", name? }
  async function handleAccountProfile(env, body) {
    const id = normalizeUserId(body.id);
    const account = await env.DB.prepare("SELECT id, account_info FROM accounts WHERE id = ? LIMIT 1").bind(id).first();
    if (!account) throw new ExtError(404, "account_not_found", "Account not found.");
    const info = parseAccountInfoObject(account.account_info, id);
    let name = info.name;
    const wantsUpdate = body.action === "update" || typeof body.name === "string";
    if (wantsUpdate) {
      const requested = typeof body.name === "string" ? body.name.trim() : "";
      if (!requested) throw new ExtError(400, "invalid_name", "Name cannot be empty.");
      if ([...requested].length > MAX_NAME_LENGTH) throw new ExtError(400, "invalid_name", "Name must be 80 characters or fewer.");
      name = requested;
      // Keep every other account_info field (iconMimeType etc.); only `name` changes.
      const nextInfo = JSON.stringify({ ...info.raw, v: 1, name, iconMimeType: info.iconMimeType });
      let result = await env.DB.prepare("UPDATE accounts SET account_info = ? WHERE id = ? AND account_info = ?")
        .bind(nextInfo, id, account.account_info).run();
      if ((result?.meta?.changes ?? 0) < 1) {
        // One optimistic retry against the freshest row (another write landed in between).
        const latest = await env.DB.prepare("SELECT account_info FROM accounts WHERE id = ? LIMIT 1").bind(id).first();
        if (!latest) throw new ExtError(404, "account_not_found", "Account not found.");
        const fresh = parseAccountInfoObject(latest.account_info, id);
        const retryInfo = JSON.stringify({ ...fresh.raw, v: 1, name, iconMimeType: fresh.iconMimeType });
        result = await env.DB.prepare("UPDATE accounts SET account_info = ? WHERE id = ? AND account_info = ?")
          .bind(retryInfo, id, latest.account_info).run();
        if ((result?.meta?.changes ?? 0) < 1) throw new ExtError(409, "write_conflict", "The account was updated at the same time. Please try again.");
      }
    }
    return jsonResponse({ ok: true, account: { id, name, iconMimeType: info.iconMimeType } });
  }

  // POST /v1/artichoke/account/password { id, current_password, new_password }
  // Verifies the current password against both 0F8 hashes, re-encrypts any remaining 0F8 v2 domain
  // data with the new password-derived key (same rules as the 0F8 /v1/account/password), stores new
  // hashes in the existing `v1$pbkdf2-sha256$...` format, then revokes every token of the account.
  async function handleAccountPassword(env, body) {
    const id = normalizeUserId(body.id);
    const currentPassword = typeof body.current_password === "string" ? body.current_password : "";
    const newPassword = typeof body.new_password === "string" ? body.new_password : "";
    if (!currentPassword) throw new ExtError(400, "current_password_required", "Current password is required.");
    const newLength = [...newPassword].length;
    if (newLength < 8 || newLength > 128) throw new ExtError(400, "invalid_password", "Password must be 8-128 characters.");
    const account = await env.DB.prepare("SELECT id, pw_hash1, pw_hash2, data, account_info FROM accounts WHERE id = ? LIMIT 1").bind(id).first();
    if (!account) throw new ExtError(404, "account_not_found", "Account not found.");
    const [valid1, valid2] = await Promise.all([
      verify0f8Password(currentPassword, account.pw_hash1),
      verify0f8Password(currentPassword, account.pw_hash2),
    ]);
    if (!valid1 || !valid2) throw new ExtError(401, "invalid_current_password", "Current password is incorrect.");
    if (currentPassword === newPassword) throw new ExtError(400, "same_password", "New password must be different.");

    let stored = {};
    try { stored = JSON.parse(account.data || "{}"); } catch { stored = {}; }
    const domains = stored && stored.domains && typeof stored.domains === "object" && !Array.isArray(stored.domains) ? stored.domains : {};
    const domainKeys = Object.keys(domains);
    // Legacy v1 (hash-keyed) entries cannot be re-encrypted without their origin: refuse like 0F8 does.
    if ((stored && stored.v === 1 && domainKeys.length > 0) || domainKeys.some((key) => key.startsWith("legacy:"))) {
      throw new ExtError(409, "legacy_data_requires_migration", "Legacy data must be migrated before changing the password.");
    }
    let nextData = account.data;
    if (domainKeys.length > 0) {
      const oldAccessKey = await deriveDataAccessKey(currentPassword, id);
      const newAccessKey = await deriveDataAccessKey(newPassword, id);
      const reencrypted = { v: 2, domains: {} };
      for (const [domainOrigin, encrypted] of Object.entries(domains)) {
        const plain = await decryptLegacyDomainPayload(encrypted, oldAccessKey);
        reencrypted.domains[domainOrigin] = await encryptLegacyDomainPayload(plain, newAccessKey);
      }
      const serialized = JSON.stringify(reencrypted);
      if (serialized.length > MAX_DATA_CHARS) throw new ExtError(413, "data_too_large", `Total data must not exceed ${MAX_DATA_CHARS} characters.`);
      nextData = serialized;
    }

    const [pwHash1, pwHash2] = await Promise.all([
      createPasswordHash(newPassword, PASSWORD_ITERATIONS_1),
      createPasswordHash(newPassword, PASSWORD_ITERATIONS_2),
    ]);
    const result = await env.DB.prepare(
      "UPDATE accounts SET pw_hash1 = ?, pw_hash2 = ?, token = '[]', data = ? WHERE id = ? AND pw_hash1 = ? AND pw_hash2 = ? AND data = ?"
    ).bind(pwHash1, pwHash2, nextData, id, account.pw_hash1, account.pw_hash2, account.data).run();
    if ((result?.meta?.changes ?? 0) < 1) throw new ExtError(409, "write_conflict", "The account was updated at the same time. Please try again.");
    const revoked = await env.DB.prepare("UPDATE artichoke_tokens SET status = 'revoked', revoked_at = ? WHERE user_id = ? AND status != 'revoked'")
      .bind(Date.now(), id).run();
    return jsonResponse({ ok: true, password_changed: true, revoked_tokens: Number(revoked?.meta?.changes || 0) });
  }

  // POST /v1/artichoke/account/logout-all { id } — revoke every Artichoke token of the account and
  // clear the existing 0F8 session list (`accounts.token = '[]'`).
  async function handleAccountLogoutAll(env, body) {
    const id = normalizeUserId(body.id);
    const account = await env.DB.prepare("SELECT id FROM accounts WHERE id = ? LIMIT 1").bind(id).first();
    if (!account) throw new ExtError(404, "account_not_found", "Account not found.");
    const now = Date.now();
    const revoked = await env.DB.prepare("UPDATE artichoke_tokens SET status = 'revoked', revoked_at = ? WHERE user_id = ? AND status != 'revoked'")
      .bind(now, id).run();
    const cleared = await env.DB.prepare("UPDATE accounts SET token = '[]' WHERE id = ? AND token != '[]'").bind(id).run();
    return jsonResponse({
      ok: true, id, revoked_tokens: Number(revoked?.meta?.changes || 0), cleared_of8_sessions: Number(cleared?.meta?.changes || 0),
    });
  }

  // POST /v1/artichoke/account/delete { id, password } — verify the current password, then delete
  // the account and every piece of Sentaro-side data that belongs to it.
  async function handleAccountDelete(env, body) {
    const id = normalizeUserId(body.id);
    const password = typeof body.password === "string" ? body.password : "";
    const account = await env.DB.prepare("SELECT id, pw_hash1, pw_hash2 FROM accounts WHERE id = ? LIMIT 1").bind(id).first();
    if (!account) throw new ExtError(404, "account_not_found", "Account not found.");
    if (!password) throw new ExtError(400, "password_required", "Password is required.");
    const [valid1, valid2] = await Promise.all([
      verify0f8Password(password, account.pw_hash1),
      verify0f8Password(password, account.pw_hash2),
    ]);
    if (!valid1 || !valid2) throw new ExtError(401, "invalid_current_password", "Current password is incorrect.");
    const del = async (sql) => Number((await env.DB.prepare(sql).bind(id).run())?.meta?.changes || 0);
    const counts = {
      accounts: await del("DELETE FROM accounts WHERE id = ?"),
      tokens: await del("DELETE FROM artichoke_tokens WHERE user_id = ?"),
      storage: await del("DELETE FROM artichoke_storage WHERE user_id = ?"),
      migrations: await del("DELETE FROM artichoke_migrations WHERE user_id = ?"),
      dedup: await del("DELETE FROM artichoke_request_dedup WHERE user_id = ?"),
    };
    return jsonResponse({ ok: true, deleted: true, deleted_counts: counts });
  }

  // POST /v1/artichoke/account/usage { id } — actual usage of the Sentaro account and the limits that
  // the code really enforces (see MAX_DATA_CHARS comment at the top of this factory).
  //  - chars: accounts.data length + SUM(artichoke_storage.value_chars)  → compared with MAX_DATA_CHARS
  //  - bytes: UTF-8 bytes of accounts.data + plaintext bytes of every artichoke_storage value
  //           (AES-GCM ciphertext length == plaintext length; stored as "v1." + base64url(iv12||ct||tag16))
  //           + icon bytes + account_info bytes
  //  - domains: legacy domains still in accounts.data + artichoke_storage paths under "domains/"
  //  - items: number of stored paths in artichoke_storage (+ legacy domains still in accounts.data)
  async function handleAccountUsage(env, body) {
    const id = normalizeUserId(body.id);
    const account = await env.DB.prepare(
      "SELECT id, data, account_info, COALESCE(LENGTH(icon), 0) AS icon_bytes FROM accounts WHERE id = ? LIMIT 1"
    ).bind(id).first();
    if (!account) throw new ExtError(404, "account_not_found", "Account not found.");

    const legacyData = typeof account.data === "string" ? account.data : "";
    const legacyChars = legacyData.length;
    const legacyBytes = encoder.encode(legacyData).length;
    let legacyDomains = 0;
    try {
      const parsed = JSON.parse(legacyData || "{}");
      if (parsed && parsed.domains && typeof parsed.domains === "object") legacyDomains = Object.keys(parsed.domains).length;
    } catch { /* unreadable legacy data is counted by its raw size only */ }

    const rowsRes = await env.DB.prepare(
      "SELECT path, value_chars, LENGTH(value_ciphertext) AS ct_len FROM artichoke_storage WHERE user_id = ?"
    ).bind(id).all();
    const rows = rowsRes.results || [];
    let storageChars = 0;
    let storageBytes = 0;
    let storageDomains = 0;
    for (const row of rows) {
      const chars = Math.max(0, Number(row.value_chars) || 0);
      const ctLen = Math.max(0, Number(row.ct_len) || 0);
      storageChars += chars;
      // base64url without padding: decoded bytes = floor(n*3/4); minus 12-byte IV and 16-byte tag.
      if (ctLen > 3) storageBytes += Math.max(0, Math.floor(((ctLen - 3) * 3) / 4) - 28);
      if (typeof row.path === "string" && row.path.startsWith("domains/")) storageDomains += 1;
    }
    const storagePaths = rows.length;
    const iconBytes = Math.max(0, Number(account.icon_bytes) || 0);
    const accountInfoBytes = encoder.encode(typeof account.account_info === "string" ? account.account_info : "").length;

    const usedChars = legacyChars + storageChars;
    const usedBytes = legacyBytes + storageBytes + iconBytes + accountInfoBytes;
    const limitChars = MAX_DATA_CHARS;
    const percent = limitChars > 0 ? Math.min(100, Math.round((usedChars / limitChars) * 1000) / 10) : 0;
    return jsonResponse({
      ok: true,
      usage: {
        usedChars,
        usedBytes,
        limitChars,
        // Sentaro's per-account capacity is defined in characters by CONFIG.maxDataChars = 200,000.
        // limitBytes mirrors the same upper bound as a byte allowance for byte-based displays.
        limitBytes: limitChars,
        percent,
        domains: legacyDomains + storageDomains,
        items: storagePaths + legacyDomains,
        legacyDataChars: legacyChars,
        legacyDataBytes: legacyBytes,
        legacyDomains,
        storageChars,
        storageBytes,
        storagePaths,
        storageDomains,
        iconBytes,
        accountInfoBytes,
        limits: {
          maxDataChars: MAX_DATA_CHARS,
          maxStorageValueChars: MAX_STORAGE_VALUE_CHARS,
          maxStoragePaths: MAX_STORAGE_PATHS,
          maxIconBytes: MAX_ICON_BYTES,
          maxNameLength: MAX_NAME_LENGTH,
        },
      },
    });
  }

  // -------------------------------------------------------------------------
  // Entry point
  // -------------------------------------------------------------------------

  async function handle(request, env, ctx) {
    let url;
    try { url = new URL(request.url); } catch { return jsonResponse({ ok: false, error: { code: "bad_request", message: "Invalid URL." } }, 400); }
    const path = url.pathname.replace(/\/+$/, "") || "/";
    if (!path.startsWith("/v1/artichoke")) return null; // not ours — existing worker continues
    if (!env?.DB) return jsonResponse({ ok: false, error: { code: "db_missing", message: "D1 binding DB is missing." } }, 500);

    const method = request.method.toUpperCase();
    try {
      if (method === "GET" && path === "/v1/artichoke/health") return await handleHealth(env);
      if (method === "OPTIONS") return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
      if (method !== "POST") throw new ExtError(405, "method_not_allowed", "POST is required.");

      const bodyText = await request.text();
      if (bodyText.length > 400_000) throw new ExtError(413, "request_too_large", "Request body is too large.");
      await verifySeriesSignature(request, env, url, bodyText);
      let body;
      try { body = bodyText ? JSON.parse(bodyText) : {}; } catch { throw new ExtError(400, "invalid_json", "Invalid JSON."); }
      if (!body || typeof body !== "object" || Array.isArray(body)) throw new ExtError(400, "invalid_body", "A JSON object is required.");

      switch (path) {
        case "/v1/artichoke/verify": return await handleVerify(env, body);
        case "/v1/artichoke/register": return await handleRegister(env, body);
        case "/v1/artichoke/store-token-hash": return await handleStoreTokenHash(env, body);
        case "/v1/artichoke/data": return await handleData(env, body);
        case "/v1/artichoke/migrate": return await handleAutoMigrate(env, body);
        case "/v1/artichoke/revoke": return await handleRevoke(env, body);
        case "/v1/artichoke/account/profile": return await handleAccountProfile(env, body);
        case "/v1/artichoke/account/password": return await handleAccountPassword(env, body);
        case "/v1/artichoke/account/logout-all": return await handleAccountLogoutAll(env, body);
        case "/v1/artichoke/account/delete": return await handleAccountDelete(env, body);
        case "/v1/artichoke/account/usage": return await handleAccountUsage(env, body);
        default: throw new ExtError(404, "not_found", "Endpoint not found.");
      }
    } catch (error) {
      if (error instanceof ExtError) {
        return jsonResponse({ ok: false, error: { code: error.code, message: error.message, ...(error.details || {}) } }, error.status);
      }
      console.error("[artichoke-extension] request_failed", error instanceof Error ? error.stack || error.message : String(error));
      return jsonResponse({ ok: false, error: { code: "internal_error", message: "Internal server error." } }, 500);
    }
  }

  return { handle };
}
