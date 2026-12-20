// WebAuthn (passkey) verification — registration & assertion, ES256 / RS256.
// No external dependencies; runs on Cloudflare Workers and Node 22 Web Crypto.

import { ApiError, encoder, base64UrlToBytes, bytesToBase64Url, bytesToHex, sha256Bytes, timingSafeEqual } from "./util.js";
import { decodeCbor, decodeCborWithOffset, encodeCbor } from "./cbor.js";

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

export function getRpId(env) {
  return env.RP_ID || "artichoke-d-g.github.io";
}

export function getExpectedOrigins(env) {
  return (env.ALLOWED_ORIGINS || "https://artichoke-d-g.github.io,https://search3958.github.io")
    .split(",").map((s) => s.trim().toLowerCase().replace(/\/+$/, "")).filter(Boolean);
}

function toBytes(value) {
  if (value instanceof Uint8Array) return value;
  return base64UrlToBytes(value);
}

function parseClientData(clientDataJSON) {
  const bytes = toBytes(clientDataJSON);
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new ApiError(400, "invalid_client_data", "clientDataJSON is not valid JSON.");
  }
  return { bytes, parsed };
}

function checkClientData(clientData, { expectedType, expectedChallenge, env }) {
  const { parsed } = clientData;
  if (!parsed || parsed.type !== expectedType) throw new ApiError(400, "invalid_client_data", "Unexpected clientData type.");
  if (typeof parsed.challenge !== "string" || !expectedChallenge || parsed.challenge !== expectedChallenge) {
    throw new ApiError(400, "challenge_mismatch", "Challenge does not match the issued challenge.");
  }
  const origins = getExpectedOrigins(env);
  if (typeof parsed.origin !== "string" || !origins.includes(parsed.origin.toLowerCase())) {
    throw new ApiError(403, "origin_not_allowed", "Client origin is not allowed.");
  }
  if (parsed.crossOrigin === true) {
    // Cross-origin WebAuthn is refused, with one narrow exception: an authentication assertion
    // produced by the passkey relay page on the RP ID's own origin (https://<RP_ID>/…) when the
    // Worker-hosted login popup embeds it in an iframe. That page IS the canonical RP origin and
    // only runs assertions requested by Artichoke/Sentaro origins, so the assertion is equivalent
    // to one made directly on the canonical origin. Registration and any other cross-origin
    // assertion stay blocked.
    const rpOrigin = `https://${getRpId(env)}`.toLowerCase();
    const relayAssertion = expectedType === "webauthn.get" && String(parsed.origin).toLowerCase() === rpOrigin;
    if (!relayAssertion) throw new ApiError(403, "cross_origin_not_allowed", "Cross-origin WebAuthn is not allowed.");
  }
}

export function parseAuthenticatorData(authDataBytes) {
  const bytes = toBytes(authDataBytes);
  if (bytes.length < 37) throw new ApiError(400, "invalid_authenticator_data", "Authenticator data too short.");
  const rpIdHash = bytes.slice(0, 32);
  const flags = bytes[32];
  const view = new DataView(bytes.buffer, bytes.byteOffset + 33, 4);
  const signCount = view.getUint32(0, false);
  let offset = 37;
  let attested = null;
  if (flags & FLAG_AT) {
    if (bytes.length < offset + 18) throw new ApiError(400, "invalid_authenticator_data", "Attested credential data truncated.");
    const aaguid = bytes.slice(offset, offset + 16);
    offset += 16;
    const credIdLen = (bytes[offset] << 8) | bytes[offset + 1];
    offset += 2;
    if (bytes.length < offset + credIdLen) throw new ApiError(400, "invalid_authenticator_data", "Credential ID truncated.");
    const credentialId = bytes.slice(offset, offset + credIdLen);
    offset += credIdLen;
    const { value: coseKey, offset: keyEnd } = decodeCborWithOffset(bytes.slice(offset));
    offset += keyEnd;
    attested = { aaguid, credentialId, coseKey };
  }
  return { rpIdHash, flags, signCount, attested, rest: bytes.slice(offset), raw: bytes };
}

export function parseCoseKey(coseBytesOrMap) {
  const map = coseBytesOrMap instanceof Map ? coseBytesOrMap : decodeCbor(toBytes(coseBytesOrMap));
  if (!(map instanceof Map)) throw new ApiError(400, "invalid_cose_key", "COSE key must be a CBOR map.");
  const kty = map.get(1);
  const alg = map.get(3);
  if (kty === 2 && alg === -7) {
    const crv = map.get(-1);
    const x = map.get(-2);
    const y = map.get(-3);
    if (crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
      throw new ApiError(400, "invalid_cose_key", "Unsupported EC2 COSE key.");
    }
    return { kty: "EC2", alg: -7, crv: "P-256", x, y };
  }
  if (kty === 3 && alg === -257) {
    const n = map.get(-1);
    const e = map.get(-2);
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array)) throw new ApiError(400, "invalid_cose_key", "Invalid RSA COSE key.");
    return { kty: "RSA", alg: -257, n, e };
  }
  throw new ApiError(400, "unsupported_algorithm", "Only ES256 (-7) and RS256 (-257) passkeys are supported.");
}

async function importCredentialKey(parsedKey) {
  if (parsedKey.kty === "EC2") {
    const raw = new Uint8Array(65);
    raw[0] = 0x04;
    raw.set(parsedKey.x, 1);
    raw.set(parsedKey.y, 33);
    return crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  }
  return crypto.subtle.importKey(
    "jwk",
    { kty: "RSA", n: bytesToBase64Url(parsedKey.n), e: bytesToBase64Url(parsedKey.e), ext: true, alg: "RS256" },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
}

// WebAuthn ES256 signatures are ASN.1 DER (SEQUENCE of two INTEGERs);
// Web Crypto verify() expects IEEE P1363 (r || s, 64 bytes).
export function derToP1363(der) {
  if (der instanceof Uint8Array && der.length === 64) return der;
  const bytes = der;
  if (bytes.length < 8 || bytes[0] !== 0x30) throw new ApiError(400, "invalid_signature", "Signature is not DER SEQUENCE.");
  let offset = 2;
  if (bytes[1] & 0x80) offset = 2 + (bytes[1] & 0x7f);
  const readInt = () => {
    if (bytes[offset++] !== 0x02) throw new ApiError(400, "invalid_signature", "Malformed DER integer.");
    let len = bytes[offset++];
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let i = 0; i < n; i++) len = (len << 8) | bytes[offset++];
    }
    let int = bytes.slice(offset, offset + len);
    offset += len;
    while (int.length > 32 && int[0] === 0) int = int.slice(1);
    const out = new Uint8Array(32);
    out.set(int, 32 - int.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  const out = new Uint8Array(64);
  out.set(r, 0);
  out.set(s, 32);
  return out;
}

async function verifySignatureWithKey(parsedKey, signatureBytes, data) {
  const key = await importCredentialKey(parsedKey);
  if (parsedKey.kty === "EC2") {
    return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToP1363(signatureBytes), data);
  }
  return crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, signatureBytes, data);
}

export function buildRegistrationOptions({ env, challenge, userId, existingCredentialIds = [], rpName = "Artichoke Account" }) {
  return {
    challenge,
    rp: { id: getRpId(env), name: rpName },
    user: { id: bytesToBase64Url(encoder.encode(userId)), name: userId, displayName: userId },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    timeout: 300000,
    attestation: "none",
    authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
    excludeCredentials: existingCredentialIds.map((id) => ({ type: "public-key", id })),
  };
}

export function buildAuthenticationOptions({ env, challenge, credentialIds = [] }) {
  return {
    challenge,
    rpId: getRpId(env),
    timeout: 300000,
    userVerification: "preferred",
    allowCredentials: credentialIds.map((id) => ({ type: "public-key", id })),
  };
}

export async function verifyRegistration({ env, expectedChallenge, attestationObject, clientDataJSON }) {
  const clientData = parseClientData(clientDataJSON);
  checkClientData(clientData, { expectedType: "webauthn.create", expectedChallenge, env });
  let att;
  try {
    att = decodeCbor(toBytes(attestationObject));
  } catch {
    throw new ApiError(400, "invalid_attestation", "attestationObject is not valid CBOR.");
  }
  if (!(att instanceof Map)) throw new ApiError(400, "invalid_attestation", "attestationObject must be a CBOR map.");
  const fmt = att.get("fmt");
  const authData = att.get("authData");
  const attStmt = att.get("attStmt");
  if (typeof fmt !== "string" || !(authData instanceof Uint8Array)) throw new ApiError(400, "invalid_attestation", "Missing fmt/authData.");
  const parsed = parseAuthenticatorData(authData);
  if (!(parsed.flags & FLAG_UP)) throw new ApiError(400, "user_not_present", "User presence flag is not set.");
  if (!(parsed.flags & FLAG_AT) || !parsed.attested) throw new ApiError(400, "invalid_attestation", "Attested credential data missing.");
  await verifyRpIdHash(parsed.rpIdHash, env);
  const coseKey = parseCoseKey(parsed.attested.coseKey);
  if (fmt !== "none") {
    if (fmt !== "packed" || !(attStmt instanceof Map) || attStmt.get("x5c")) {
      throw new ApiError(400, "unsupported_attestation", "Only 'none' or self-attested 'packed' attestation is supported.");
    }
    const alg = attStmt.get("alg");
    const sig = attStmt.get("sig");
    if (alg !== coseKey.alg || !(sig instanceof Uint8Array)) throw new ApiError(400, "invalid_attestation", "Self-attestation invalid.");
    const clientHash = await sha256Bytes(clientData.bytes);
    const signed = new Uint8Array(authData.length + clientHash.length);
    signed.set(authData, 0);
    signed.set(clientHash, authData.length);
    const ok = await verifySignatureWithKey(coseKey, sig, signed);
    if (!ok) throw new ApiError(400, "invalid_attestation", "Self-attestation signature invalid.");
  }
  return {
    credentialId: bytesToBase64Url(parsed.attested.credentialId),
    publicKeyCose: bytesToBase64Url(parsed.attested.coseKey instanceof Uint8Array ? parsed.attested.coseKey : encodeCbor(parsed.attested.coseKey)),
    algorithm: coseKey.alg,
    signCount: parsed.signCount,
    fmt,
    aaguid: bytesToHex(parsed.attested.aaguid),
  };
}

// attestation authData holds the raw COSE bytes only if we kept them; parseAuthenticatorData
// lost the raw slice. Re-encode from the map when needed.
export async function verifyAssertion({ env, expectedChallenge, authenticatorData, clientDataJSON, signature, publicKeyCose, algorithm, storedSignCount = 0 }) {
  const clientData = parseClientData(clientDataJSON);
  checkClientData(clientData, { expectedType: "webauthn.get", expectedChallenge, env });
  const parsed = parseAuthenticatorData(authenticatorData);
  if (!(parsed.flags & FLAG_UP)) throw new ApiError(400, "user_not_present", "User presence flag is not set.");
  await verifyRpIdHash(parsed.rpIdHash, env);
  const coseKey = parseCoseKey(publicKeyCose);
  if (typeof algorithm === "number" && algorithm !== coseKey.alg) throw new ApiError(400, "algorithm_mismatch", "Stored algorithm does not match key.");
  const clientHash = await sha256Bytes(clientData.bytes);
  const authBytes = parsed.raw;
  const signed = new Uint8Array(authBytes.length + clientHash.length);
  signed.set(authBytes, 0);
  signed.set(clientHash, authBytes.length);
  const ok = await verifySignatureWithKey(coseKey, toBytes(signature), signed);
  if (!ok) throw new ApiError(401, "passkey_signature_invalid", "Passkey signature verification failed.");
  if (parsed.signCount !== 0 || storedSignCount !== 0) {
    if (parsed.signCount <= storedSignCount) {
      throw new ApiError(401, "passkey_counter_invalid", "Passkey signature counter did not increase (possible cloned authenticator).");
    }
  }
  return { signCount: parsed.signCount, flags: parsed.flags, userVerified: !!(parsed.flags & FLAG_UV) };
}

async function verifyRpIdHash(rpIdHash, env) {
  const expected = await sha256Bytes(getRpId(env));
  if (!timingSafeEqual(rpIdHash, expected)) throw new ApiError(401, "rp_id_mismatch", "RP ID hash does not match.");
}
