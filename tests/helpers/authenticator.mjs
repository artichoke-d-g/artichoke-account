// Software WebAuthn authenticator for tests (ES256 / P-256, "none" attestation).
// Signs assertions with ASN.1 DER ECDSA signatures, exactly like real authenticators.
import { generateKeyPairSync, sign as nodeSign, createPrivateKey, createPublicKey } from "node:crypto";
import { encodeCbor } from "../../artichoke-worker/src/cbor.js";

const enc = new TextEncoder();
const b64url = (bytes) => Buffer.from(bytes).toString("base64url");
const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data));

export class SoftwareAuthenticator {
  constructor({ rpId = "artichoke-d-g.github.io", origin = "https://artichoke-d-g.github.io" } = {}) {
    this.rpId = rpId;
    this.origin = origin;
    this.signCount = 0;
    this.credentialId = crypto.getRandomValues(new Uint8Array(16));
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
    this.privateKeyObj = privateKey;
    this.privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
    const jwk = publicKey.export({ format: "jwk" });
    this.x = Buffer.from(jwk.x, "base64url");
    this.y = Buffer.from(jwk.y, "base64url");
  }

  coseKeyBytes() {
    const map = new Map([
      [1, 2],          // kty: EC2
      [3, -7],         // alg: ES256
      [-1, 1],         // crv: P-256
      [-2, new Uint8Array(this.x)],
      [-3, new Uint8Array(this.y)],
    ]);
    return encodeCbor(map);
  }

  async makeCredential({ challenge, credentialId } = {}) {
    if (credentialId) this.credentialId = credentialId;
    const rpIdHash = await sha256(this.rpId);
    const authData = new Uint8Array(32 + 1 + 4 + 16 + 2 + this.credentialId.length + this.coseKeyBytes().length);
    let o = 0;
    authData.set(rpIdHash, o); o += 32;
    authData[o++] = 0x45; // UP | UV | AT
    new DataView(authData.buffer).setUint32(o, this.signCount, false); o += 4;
    // aaguid 16 zero bytes already
    o += 16;
    authData[o++] = (this.credentialId.length >> 8) & 0xff;
    authData[o++] = this.credentialId.length & 0xff;
    authData.set(this.credentialId, o); o += this.credentialId.length;
    authData.set(this.coseKeyBytes(), o);
    const attStmt = new Map();
    const attestationObject = encodeCbor(new Map([["fmt", "none"], ["attStmt", attStmt], ["authData", authData]]));
    const clientDataJSON = enc.encode(JSON.stringify({ type: "webauthn.create", challenge, origin: this.origin, crossOrigin: false }));
    return {
      id: b64url(this.credentialId),
      rawId: b64url(this.credentialId),
      type: "public-key",
      response: { clientDataJSON: b64url(clientDataJSON), attestationObject: b64url(attestationObject), transports: ["internal"] },
    };
  }

  async makeAssertion({ challenge, challenge_id, origin = this.origin, rpId = this.rpId, corruptSignature = false, crossOrigin = false } = {}) {
    this.signCount += 1;
    const rpIdHash = await sha256(rpId);
    const authData = new Uint8Array(37);
    authData.set(rpIdHash, 0);
    authData[32] = 0x05; // UP | UV
    new DataView(authData.buffer).setUint32(33, this.signCount, false);
    const clientDataJSON = enc.encode(JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: crossOrigin === true }));
    const clientHash = await sha256(clientDataJSON);
    const signed = new Uint8Array(authData.length + clientHash.length);
    signed.set(authData, 0);
    signed.set(clientHash, authData.length);
    const keyObj = createPrivateKey(this.privateKeyPem);
    let sig = nodeSign("sha256", Buffer.from(signed), { key: keyObj, dsaEncoding: "der" });
    if (corruptSignature) { sig = Buffer.from(sig); sig[sig.length - 1] ^= 0xff; }
    return {
      challenge_id,
      credentialId: b64url(this.credentialId),
      authenticatorData: b64url(authData),
      clientDataJSON: b64url(clientDataJSON),
      signature: b64url(sig),
    };
  }
}
