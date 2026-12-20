// Artichoke Account — shared utilities (Web Crypto / Workers / Node 22 compatible)

export const encoder = new TextEncoder();
export const decoder = new TextDecoder();

export class ApiError extends Error {
  constructor(status, code, message, details = undefined) {
    super(message || code);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function jsonResponse(body, status = 200, extraHeaders = {}) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  return new Response(JSON.stringify(body), { status, headers });
}

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function bytesToBase64Url(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value)) {
    throw new ApiError(400, "invalid_base64url", "Value is not valid base64url.");
  }
  const padded = value + "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new ApiError(400, "invalid_hex", "Invalid hex value.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export async function sha256Bytes(value) {
  const data = typeof value === "string" ? encoder.encode(value) : value;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

export async function sha256Hex(value) {
  return bytesToHex(await sha256Bytes(value));
}

export async function hmacSha256(secretBytesOrString, value) {
  const raw = typeof secretBytesOrString === "string" ? encoder.encode(secretBytesOrString) : secretBytesOrString;
  const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, typeof value === "string" ? encoder.encode(value) : value));
}

export async function hmacHex(secret, value) {
  return bytesToHex(await hmacSha256(secret, value));
}

export function timingSafeEqual(a, b) {
  const aa = typeof a === "string" ? encoder.encode(a) : a;
  const bb = typeof b === "string" ? encoder.encode(b) : b;
  if (!(aa instanceof Uint8Array) || !(bb instanceof Uint8Array)) return false;
  if (aa.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < aa.length; i++) diff |= aa[i] ^ bb[i];
  return diff === 0;
}

// AES-256-GCM: returns iv(12) || ciphertext(with tag)
export async function aesGcmEncryptRaw(keyBytes, plaintextBytes, aad = undefined) {
  if (!(keyBytes instanceof Uint8Array) || keyBytes.length !== 32) throw new Error("AES-256 key must be 32 bytes.");
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const iv = randomBytes(12);
  const params = { name: "AES-GCM", iv, tagLength: 128 };
  if (aad) params.additionalData = typeof aad === "string" ? encoder.encode(aad) : aad;
  const ct = new Uint8Array(await crypto.subtle.encrypt(params, key, plaintextBytes));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv, 0);
  out.set(ct, 12);
  return out;
}

export async function aesGcmDecryptRaw(keyBytes, packed, aad = undefined) {
  if (!(keyBytes instanceof Uint8Array) || keyBytes.length !== 32) throw new Error("AES-256 key must be 32 bytes.");
  if (!(packed instanceof Uint8Array) || packed.length < 12 + 16) throw new Error("Ciphertext too short.");
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const params = { name: "AES-GCM", iv: packed.subarray(0, 12), tagLength: 128 };
  if (aad) params.additionalData = typeof aad === "string" ? encoder.encode(aad) : aad;
  try {
    return new Uint8Array(await crypto.subtle.decrypt(params, key, packed.subarray(12)));
  } catch {
    throw new ApiError(401, "decrypt_failed", "Ciphertext could not be decrypted with the supplied key.");
  }
}

export async function aesGcmEncryptB64(keyBytes, plaintext, aad = undefined) {
  const pt = typeof plaintext === "string" ? encoder.encode(plaintext) : plaintext;
  return bytesToBase64Url(await aesGcmEncryptRaw(keyBytes, pt, aad));
}

export async function aesGcmDecryptB64(keyBytes, b64, aad = undefined) {
  let packed;
  try {
    packed = base64UrlToBytes(b64);
  } catch {
    throw new ApiError(401, "decrypt_failed", "Ciphertext is not valid base64url.");
  }
  return decoder.decode(await aesGcmDecryptRaw(keyBytes, packed, aad));
}

export function safeJsonParse(text, fallback = null) {
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}

export function genId(prefix = "") {
  const random = bytesToBase64Url(randomBytes(12)).replace(/[-_]/g, "x").slice(0, 16);
  return `${prefix}${Date.now().toString(36)}${random}`.slice(0, prefix.length + 28);
}

export const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export function normalizeUserId(value) {
  if (typeof value !== "string") throw new ApiError(400, "invalid_id", "ID is required.");
  const id = value.trim().toLowerCase();
  if (id.length < 1 || id.length > 64) throw new ApiError(400, "invalid_id", "ID must be 1-64 characters.");
  if (!/^[a-z0-9._~!$&'()*+,;=:@%-]+$/.test(id)) throw new ApiError(400, "invalid_id", "ID contains unsupported characters.");
  return id;
}

export function validateRequestId(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{8,80}$/.test(value)) {
    throw new ApiError(400, "invalid_request_id", "request_id must be 8-80 characters of [A-Za-z0-9_-].");
  }
  return value;
}

export function getAllowedOrigins(env) {
  const raw = env.ALLOWED_ORIGINS || "https://artichoke-d-g.github.io,https://search3958.github.io";
  return String(raw).split(",").map((s) => s.trim().toLowerCase().replace(/\/+$/, "")).filter(Boolean);
}

export function isOriginAllowed(env, origin) {
  if (!origin || origin === "null") return false;
  return getAllowedOrigins(env).includes(origin.toLowerCase());
}

export function requireSecretValue(env, name, fallbackName = null) {
  const direct = env?.[name];
  if (typeof direct === "string" && direct.length >= 32) return direct;
  if (fallbackName) {
    const fb = env?.[fallbackName];
    if (typeof fb === "string" && fb.length >= 32) return fb;
  }
  throw new Error(`Missing or weak Worker secret: ${name}`);
}
