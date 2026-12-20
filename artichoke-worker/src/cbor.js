// Minimal CBOR decoder/encoder for WebAuthn attestationObject & COSE keys.

export function decodeCbor(bytes) {
  const state = { bytes, offset: 0 };
  const value = readItem(state);
  return value;
}

export function decodeCborWithOffset(bytes) {
  const state = { bytes, offset: 0 };
  const value = readItem(state);
  return { value, offset: state.offset };
}

function readItem(state) {
  const { bytes } = state;
  if (state.offset >= bytes.length) throw new Error("CBOR: unexpected end of input.");
  const initial = bytes[state.offset++];
  const major = initial >> 5;
  const additional = initial & 0x1f;
  if (major === 7) {
    switch (additional) {
      case 20: return false;
      case 21: return true;
      case 22: return null;
      case 23: return undefined;
      case 24: return parseFloat8(bytes[state.offset++]); // 1-byte float (rare)
      case 25: return parseFloat16(bytes, state);
      case 26: {
        const buf = bytes.slice(state.offset, state.offset + 4);
        state.offset += 4;
        return new DataView(buf.buffer, buf.byteOffset, 4).getFloat32(0, false);
      }
      case 27: {
        const buf = bytes.slice(state.offset, state.offset + 8);
        state.offset += 8;
        return new DataView(buf.buffer, buf.byteOffset, 8).getFloat64(0, false);
      }
      default: throw new Error("CBOR: unsupported simple value.");
    }
  }
  const arg = readArgument(state, additional);
  switch (major) {
    case 0: return Number(arg);
    case 1: return -1 - Number(arg);
    case 2: {
      const out = bytes.slice(state.offset, state.offset + Number(arg));
      if (out.length !== Number(arg)) throw new Error("CBOR: truncated byte string.");
      state.offset += Number(arg);
      return out;
    }
    case 3: {
      const out = new TextDecoder().decode(bytes.slice(state.offset, state.offset + Number(arg)));
      state.offset += Number(arg);
      return out;
    }
    case 4: {
      const arr = [];
      for (let i = 0; i < Number(arg); i++) arr.push(readItem(state));
      return arr;
    }
    case 5: {
      const map = new Map();
      for (let i = 0; i < Number(arg); i++) {
        const key = readItem(state);
        const val = readItem(state);
        map.set(key, val);
      }
      return map;
    }
    case 6: return readItem(state); // tag: ignore tag number
    default: throw new Error("CBOR: unsupported major type.");
  }
}

function readArgument(state, additional) {
  const { bytes } = state;
  if (additional < 24) return additional;
  if (additional === 24) return bytes[state.offset++];
  if (additional === 25) {
    const v = (bytes[state.offset] << 8) | bytes[state.offset + 1];
    state.offset += 2;
    return v;
  }
  if (additional === 26) {
    const v = ((bytes[state.offset] << 24) | (bytes[state.offset + 1] << 16) | (bytes[state.offset + 2] << 8) | bytes[state.offset + 3]) >>> 0;
    state.offset += 4;
    return v;
  }
  if (additional === 27) {
    let v = 0n;
    for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(bytes[state.offset + i]);
    state.offset += 8;
    return Number(v);
  }
  throw new Error("CBOR: invalid additional info.");
}

function parseFloat16(bytes, state) {
  const half = (bytes[state.offset] << 8) | bytes[state.offset + 1];
  state.offset += 2;
  const sign = half >> 15 ? -1 : 1;
  const exp = (half >> 10) & 0x1f;
  const mant = half & 0x3ff;
  if (exp === 0) return sign * Math.pow(2, -14) * (mant / 1024);
  if (exp === 31) return mant ? NaN : sign * Infinity;
  return sign * Math.pow(2, exp - 15) * (1 + mant / 1024);
}

function parseFloat8(v) {
  return v / 100;
}

// --- Encoder (used by tests' software authenticator and internal helpers) ---

export function encodeCbor(value) {
  const chunks = [];
  writeItem(chunks, value);
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) { out.set(c, offset); offset += c.length; }
  return out;
}

function writeItem(chunks, value) {
  if (typeof value === "number") {
    if (Number.isInteger(value)) {
      if (value >= 0) writeHead(chunks, 0, value);
      else writeHead(chunks, 1, -1 - value);
      return;
    }
    // float64
    const buf = new Uint8Array(9);
    buf[0] = 0xfb;
    new DataView(buf.buffer).setFloat64(1, value, false);
    chunks.push(buf);
    return;
  }
  if (typeof value === "bigint") {
    throw new Error("BigInt CBOR not supported in encoder.");
  }
  if (typeof value === "boolean") {
    chunks.push(new Uint8Array([value ? 0xf5 : 0xf4]));
    return;
  }
  if (value === null) {
    chunks.push(new Uint8Array([0xf6]));
    return;
  }
  if (value instanceof Uint8Array) {
    writeHead(chunks, 2, value.length);
    chunks.push(value);
    return;
  }
  if (typeof value === "string") {
    const bytes = new TextEncoder().encode(value);
    writeHead(chunks, 3, bytes.length);
    chunks.push(bytes);
    return;
  }
  if (Array.isArray(value)) {
    writeHead(chunks, 4, value.length);
    for (const item of value) writeItem(chunks, item);
    return;
  }
  if (value instanceof Map) {
    writeHead(chunks, 5, value.size);
    for (const [k, v] of value.entries()) { writeItem(chunks, k); writeItem(chunks, v); }
    return;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value);
    writeHead(chunks, 5, entries.length);
    for (const [k, v] of entries) { writeItem(chunks, k); writeItem(chunks, v); }
    return;
  }
  throw new Error("Unsupported CBOR value.");
}

function writeHead(chunks, major, arg) {
  const m = major << 5;
  if (arg < 24) {
    chunks.push(new Uint8Array([m | arg]));
  } else if (arg < 0x100) {
    chunks.push(new Uint8Array([m | 24, arg]));
  } else if (arg < 0x10000) {
    chunks.push(new Uint8Array([m | 25, (arg >> 8) & 0xff, arg & 0xff]));
  } else if (arg < 0x100000000) {
    chunks.push(new Uint8Array([m | 26, (arg >>> 24) & 0xff, (arg >>> 16) & 0xff, (arg >>> 8) & 0xff, arg & 0xff]));
  } else {
    const out = new Uint8Array(9);
    out[0] = m | 27;
    let v = BigInt(arg);
    for (let i = 8; i >= 1; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
    chunks.push(out);
  }
}

export function cborMapGet(map, key) {
  if (!(map instanceof Map)) return undefined;
  return map.get(key);
}
