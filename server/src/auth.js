import crypto from "node:crypto";
import { argon2idAsync } from "@noble/hashes/argon2.js";

const DEFAULT_ARGON = { m: 65536, t: 3, p: 1, dkLen: 32 };
const BASE32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export async function hashPassword(password, opts = DEFAULT_ARGON) {
  const salt = crypto.randomBytes(16);
  const hash = await argon2idAsync(Buffer.from(password, "utf8"), salt, opts);
  return {
    alg: "argon2id",
    m: opts.m,
    t: opts.t,
    p: opts.p,
    salt: salt.toString("base64"),
    hash: Buffer.from(hash).toString("base64"),
  };
}

export async function verifyPassword(password, stored) {
  if (!stored || stored.alg !== "argon2id") return false;
  const salt = Buffer.from(stored.salt, "base64");
  const expected = Buffer.from(stored.hash, "base64");
  const actual = await argon2idAsync(Buffer.from(password, "utf8"), salt, {
    m: stored.m,
    t: stored.t,
    p: stored.p,
    dkLen: expected.length,
  });
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHA[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHA[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  const clean = String(str || "").toUpperCase().replace(/=+$/, "").replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHA.indexOf(ch);
    if (idx === -1) throw new Error("Invalid base32 character");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

export function buildOtpAuthUri(username, secret, issuer = "Cookie Porter") {
  const label = encodeURIComponent(`${issuer}:${username}`);
  const iss = encodeURIComponent(issuer);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${iss}&algorithm=SHA1&digits=6&period=30`;
}

export function totpAtStep(secretB32, step) {
  const key = base32Decode(secretB32);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac("sha1", key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

export function verifyTotp(secretB32, code, { nowMs = Date.now(), window = 1, lastUsedStep = null } = {}) {
  const normalized = String(code || "").trim();
  if (!/^\d{6}$/.test(normalized)) return { ok: false, step: null };
  const currentStep = Math.floor(nowMs / 1000 / 30);
  const codeBuf = Buffer.from(normalized, "utf8");
  for (let delta = -window; delta <= window; delta++) {
    const step = currentStep + delta;
    if (lastUsedStep !== null && step <= lastUsedStep) continue;
    const expected = Buffer.from(totpAtStep(secretB32, step), "utf8");
    if (crypto.timingSafeEqual(codeBuf, expected)) {
      return { ok: true, step };
    }
  }
  return { ok: false, step: null };
}
