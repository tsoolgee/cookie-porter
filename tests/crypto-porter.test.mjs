import test from "node:test";
import assert from "node:assert/strict";
import { encryptJson, decryptJson, sha256Hex, evaluatePasswordStrength } from "../crypto.js";
import { exportCookies, parseFile, FORMAT_VERSION } from "../porter.js";

const SAMPLE_COOKIES = [
  { name: "sid", value: "abc123", domain: ".example.com", path: "/", secure: true, httpOnly: true },
  { name: "prefs", value: "dark", domain: "app.example.org", path: "/", secure: true, httpOnly: false },
];

test("v4 export hides metadata and round-trips cleanly", async () => {
  const pass = "correct horse battery staple 42!";
  const { text } = await exportCookies(SAMPLE_COOKIES, pass, { scope: "cloud:alice", requireEncrypted: true });
  const parsedEnvelope = JSON.parse(text);

  assert.equal(parsedEnvelope.format, "cookie-porter");
  assert.equal(parsedEnvelope.version, FORMAT_VERSION);
  assert.equal(parsedEnvelope.encrypted, true);
  assert.equal(parsedEnvelope.scope, "cloud:alice");
  assert.equal("count" in parsedEnvelope, false);
  assert.equal("exportedAt" in parsedEnvelope, false);
  assert.equal("cookies" in parsedEnvelope, false);
  assert.equal(parsedEnvelope.box.v, 4);
  assert.equal(parsedEnvelope.box.enc, "gzip+pad");
  assert.equal(parsedEnvelope.box.iter, 600000);

  const imported = await parseFile(text, pass, { expectedScope: "cloud:alice" });
  assert.equal(imported.cookies.length, 2);
  assert.equal(imported.cookies[0].name, "sid");
  assert.ok(imported.exportedAt);
});

test("padding buckets hide exact payload size differences", async () => {
  const pass = "very-strong-passphrase-1234";
  const small = await exportCookies([SAMPLE_COOKIES[0]], pass);
  const mediumList = Array.from({ length: 12 }, (_, i) => ({
    name: `c_${i}`,
    value: `val_${i}_something`,
    domain: `sub${i}.example.com`,
    path: "/",
    secure: true,
    httpOnly: true,
  }));
  const medium = await exportCookies(mediumList, pass);

  const smallCtLen = Buffer.from(JSON.parse(small.text).box.ct, "base64").length;
  const medCtLen = Buffer.from(JSON.parse(medium.text).box.ct, "base64").length;
  // Both gzip+pad payloads fit inside the first 4096-byte bucket + 16-byte GCM tag.
  assert.equal(smallCtLen, 4096 + 16);
  assert.equal(medCtLen, 4096 + 16);
});

test("AAD rejects scope tampering or cross-account substitution", async () => {
  const pass = "very-strong-passphrase-1234";
  const { text } = await exportCookies(SAMPLE_COOKIES, pass, { scope: "cloud:alice", requireEncrypted: true });
  const tampered = JSON.parse(text);
  tampered.scope = "cloud:bob";

  await assert.rejects(
    () => parseFile(JSON.stringify(tampered), pass, { expectedScope: "cloud:bob" }),
    /סיסמה שגויה|קובץ פגום/
  );
  await assert.rejects(
    () => parseFile(text, pass, { expectedScope: "cloud:bob" }),
    /אינו תואם לחשבון/
  );
});

test("rejects weak passphrase or unencrypted file in cloud mode", async () => {
  await assert.rejects(
    () => exportCookies(SAMPLE_COOKIES, "short", { scope: "cloud:alice", requireEncrypted: true }),
    /חלשה מדי/
  );
  const { text: plain } = await exportCookies(SAMPLE_COOKIES, "");
  await assert.rejects(
    () => parseFile(plain, "", { expectedScope: "cloud:alice" }),
    /מוצפן/
  );
});

test("rejects KDF iteration downgrade below 100000", async () => {
  const box = await encryptJson({ hello: "world" }, "secret-passphrase");
  box.iter = 1000;
  await assert.rejects(() => decryptJson(box, "secret-passphrase"), /לא תקינות/);
});

test("remains backward compatible with legacy v3 encrypted files", async () => {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const keyMaterial = await crypto.subtle.importKey("raw", enc.encode("oldpass"), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 250000, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify({ cookies: SAMPLE_COOKIES })));
  const toB64 = (u) => Buffer.from(u).toString("base64");
  const legacyV3 = JSON.stringify({
    format: "cookie-porter",
    version: 3,
    exportedAt: "2026-12-01T00:00:00.000Z",
    count: 2,
    encrypted: true,
    box: { kdf: "PBKDF2-SHA256", iter: 250000, salt: toB64(salt), iv: toB64(iv), ct: toB64(new Uint8Array(ct)) },
  });

  const parsed = await parseFile(legacyV3, "oldpass");
  assert.equal(parsed.cookies.length, 2);
  assert.equal(parsed.version, 3);
});

test("sha256Hex and evaluatePasswordStrength helpers work", async () => {
  assert.equal(
    await sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
  assert.equal(evaluatePasswordStrength("123456").okForCloud, false);
  assert.equal(evaluatePasswordStrength("CorrectHorse!99").okForCloud, true);
});
