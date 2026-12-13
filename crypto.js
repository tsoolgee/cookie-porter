const ITERATIONS = 600000;
const MIN_ITERATIONS = 100000;
const DEFAULT_PAD_BUCKET = 4096;
const enc = new TextEncoder();
const dec = new TextDecoder();

function toB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

function fromB64(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function fillRandom(buf) {
  for (let i = 0; i < buf.length; i += 65536) {
    crypto.getRandomValues(buf.subarray(i, Math.min(i + 65536, buf.length)));
  }
  return buf;
}

async function streamTransform(bytes, stream) {
  const writer = stream.writable.getWriter();
  const writePromise = writer.write(bytes).then(() => writer.close());
  const chunks = [];
  const reader = stream.readable.getReader();
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  await writePromise;
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

async function gzipBytes(bytes) {
  return streamTransform(bytes, new CompressionStream("gzip"));
}

async function gunzipBytes(bytes) {
  return streamTransform(bytes, new DecompressionStream("gzip"));
}

function padBytes(bytes, bucketSize = DEFAULT_PAD_BUCKET) {
  const headerLen = 4;
  const minTotal = headerLen + bytes.length;
  const total = Math.ceil(minTotal / bucketSize) * bucketSize;
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  view.setUint32(0, bytes.length, false);
  out.set(bytes, headerLen);
  if (total > minTotal) {
    fillRandom(out.subarray(minTotal));
  }
  return out;
}

function unpadBytes(padded) {
  if (padded.length < 4) throw new Error("תוכן מוצפן פגום");
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const len = view.getUint32(0, false);
  if (4 + len > padded.length) throw new Error("תוכן מוצפן פגום");
  return padded.slice(4, 4 + len);
}

async function deriveKey(password, salt, iterations) {
  const material = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function sha256Hex(input) {
  const bytes = typeof input === "string" ? enc.encode(input) : input;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function evaluatePasswordStrength(password = "") {
  const len = password.length;
  let classes = 0;
  if (/[a-z]/.test(password)) classes++;
  if (/[A-Z]/.test(password)) classes++;
  if (/[0-9]/.test(password)) classes++;
  if (/[^a-zA-Z0-9]/.test(password)) classes++;

  const unique = new Set(password).size;
  const okForCloud = len >= 12 && unique >= 6;
  let label = "חלשה";
  let kind = "weak";
  if (len >= 16 && classes >= 3 && unique >= 8) {
    label = "חזקה מאוד";
    kind = "strong";
  } else if (okForCloud && (classes >= 2 || len >= 14)) {
    label = "טובה";
    kind = "good";
  } else if (len >= 6) {
    label = len < 12 ? "סבירה לקובץ מקומי (לענן נדרשים 12+ תווים)" : "פשוטה מדי — גוון תווים";
    kind = "fair";
  }
  return { length: len, classes, unique, okForCloud, label, kind };
}

export async function encryptJson(obj, password, { aad = "", compress = true, padBucket = DEFAULT_PAD_BUCKET } = {}) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, ITERATIONS);

  const rawJson = enc.encode(JSON.stringify(obj));
  let body = rawJson;
  let encoding = "raw";
  try {
    if (compress) {
      const zipped = await gzipBytes(rawJson);
      body = padBucket > 0 ? padBytes(zipped, padBucket) : zipped;
      zipped.fill(0);
      encoding = padBucket > 0 ? "gzip+pad" : "gzip";
    } else if (padBucket > 0) {
      body = padBytes(rawJson, padBucket);
      encoding = "pad";
    }

    const params = { name: "AES-GCM", iv };
    if (aad) params.additionalData = enc.encode(aad);
    const ct = await crypto.subtle.encrypt(params, key, body);
    return {
      v: 4,
      kdf: "PBKDF2-SHA256",
      iter: ITERATIONS,
      enc: encoding,
      salt: toB64(salt),
      iv: toB64(iv),
      ct: toB64(new Uint8Array(ct)),
    };
  } finally {
    rawJson.fill(0);
    if (body !== rawJson) body.fill(0);
  }
}

export async function decryptJson(box, password, { aad = "" } = {}) {
  if (!box?.salt || !box?.iv || !box?.ct) throw new Error("תוכן מוצפן פגום");
  const iterations = Number(box.iter ?? ITERATIONS);
  if (!Number.isFinite(iterations) || iterations < MIN_ITERATIONS) {
    throw new Error("הגדרות הצפנה לא תקינות בקובץ");
  }

  const key = await deriveKey(password, fromB64(box.salt), iterations);
  const params = { name: "AES-GCM", iv: fromB64(box.iv) };
  if (box.v >= 4 && aad) params.additionalData = enc.encode(aad);

  let plainBuf;
  try {
    plainBuf = await crypto.subtle.decrypt(params, key, fromB64(box.ct));
  } catch {
    throw new Error("סיסמה שגויה או קובץ פגום");
  }

  const plainBytes = new Uint8Array(plainBuf);
  let decodedBytes = plainBytes;
  try {
    if (box.enc === "gzip+pad") {
      const unpadded = unpadBytes(plainBytes);
      try {
        decodedBytes = await gunzipBytes(unpadded);
      } finally {
        unpadded.fill(0);
      }
    } else if (box.enc === "gzip") {
      decodedBytes = await gunzipBytes(plainBytes);
    } else if (box.enc === "pad") {
      decodedBytes = unpadBytes(plainBytes);
    }
    return JSON.parse(dec.decode(decodedBytes));
  } catch (e) {
    if (e?.message === "תוכן מוצפן פגום") throw e;
    throw new Error("תוכן מוצפן פגום");
  } finally {
    plainBytes.fill(0);
    if (decodedBytes !== plainBytes) decodedBytes.fill(0);
  }
}
