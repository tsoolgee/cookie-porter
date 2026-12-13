import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createApp } from "../src/app.js";
import { totpAtStep } from "../src/auth.js";
import { exportCookies, parseFile } from "../../porter.js";
import { sha256Hex } from "../../crypto.js";

function startTestServer(opts = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "cp-srv-"));
  const { handler, sessions } = createApp({
    dataDir,
    argonOpts: { m: 1024, t: 1, p: 1, dkLen: 32 }, // fast in unit tests; prod uses 64MiB
    ...opts,
  });
  const server = http.createServer(handler);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        sessions,
        close: () =>
          new Promise((res) => {
            server.close(() => {
              fs.rmSync(dataDir, { recursive: true, force: true });
              res();
            });
          }),
      });
    });
  });
}

test("register, strict CORS, no-store headers, and logout revocation", async () => {
  const srv = await startTestServer();
  try {
    // Malicious website origin blocked
    const evilRes = await fetch(`${srv.baseUrl}/api/health`, {
      headers: { Origin: "https://evil.example" },
    });
    assert.equal(evilRes.status, 403);

    // Chrome extension origin allowed
    const extOrigin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
    const regRes = await fetch(`${srv.baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: extOrigin },
      body: JSON.stringify({ username: "alice", password: "server-auth-password-99" }),
    });
    assert.equal(regRes.status, 201);
    assert.match(regRes.headers.get("cache-control"), /no-store/);
    assert.equal(regRes.headers.get("access-control-allow-origin"), extOrigin);
    const reg = await regRes.json();
    assert.ok(reg.token);

    // Authenticated vault fetch works
    const v1 = await fetch(`${srv.baseUrl}/api/vault`, {
      headers: { Authorization: `Bearer ${reg.token}` },
    });
    assert.equal(v1.status, 200);
    assert.equal((await v1.json()).exists, false);

    // Logout revokes token immediately
    const outRes = await fetch(`${srv.baseUrl}/api/logout`, {
      method: "POST",
      headers: { Authorization: `Bearer ${reg.token}` },
    });
    assert.equal(outRes.status, 200);

    const v2 = await fetch(`${srv.baseUrl}/api/vault`, {
      headers: { Authorization: `Bearer ${reg.token}` },
    });
    assert.equal(v2.status, 401);
  } finally {
    await srv.close();
  }
});

test("zero-knowledge vault flow: reject plaintext, optimistic locking, version history, local decrypt", async () => {
  const srv = await startTestServer();
  try {
    const regRes = await fetch(`${srv.baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "bob", password: "bob-server-password-123" }),
    });
    const { token } = await regRes.json();

    // Server rejects unencrypted envelope
    const { text: plainEnv } = await exportCookies(
      [{ name: "a", value: "1", domain: "example.com", path: "/" }],
      ""
    );
    const badPut = await fetch(`${srv.baseUrl}/api/vault`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ envelope: plainEnv, expectedVersion: 0 }),
    });
    assert.equal(badPut.status, 400);

    // Client encrypts locally with separate local passphrase
    const localPass = "MySuperSecretLocalPassphrase!2026";
    const { text: encEnv1 } = await exportCookies(
      [{ name: "sid", value: "secret_session_cookie", domain: ".github.com", path: "/", secure: true, httpOnly: true }],
      localPass,
      { scope: "cloud:bob", requireEncrypted: true }
    );
    const expectedHash1 = await sha256Hex(encEnv1);

    const put1 = await fetch(`${srv.baseUrl}/api/vault`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ envelope: encEnv1, expectedVersion: 0 }),
    });
    assert.equal(put1.status, 200);
    const saved1 = await put1.json();
    assert.equal(saved1.version, 1);
    assert.equal(saved1.sha256, expectedHash1);

    // Stale expectedVersion triggers 409 Conflict
    const conflict = await fetch(`${srv.baseUrl}/api/vault`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ envelope: encEnv1, expectedVersion: 0 }),
    });
    assert.equal(conflict.status, 409);

    // Upload 6 more versions and check retention (last 5 kept)
    let curVer = 1;
    for (let i = 0; i < 6; i++) {
      const { text: nextEnv } = await exportCookies(
        [{ name: "sid", value: `v_${i}`, domain: ".github.com", path: "/", secure: true }],
        localPass,
        { scope: "cloud:bob", requireEncrypted: true }
      );
      const p = await fetch(`${srv.baseUrl}/api/vault`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ envelope: nextEnv, expectedVersion: curVer }),
      });
      assert.equal(p.status, 200);
      curVer = (await p.json()).version;
    }
    assert.equal(curVer, 7);

    // Version 1 should be pruned (404), version 3 should exist (200)
    const oldV1 = await fetch(`${srv.baseUrl}/api/vault?version=1`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(oldV1.status, 404);

    const latestRes = await fetch(`${srv.baseUrl}/api/vault`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const latest = await latestRes.json();
    assert.equal(latest.version, 7);
    assert.equal(latest.versions.length, 5);

    // Decrypt locally with localPass (server never saw localPass)
    const decrypted = await parseFile(latest.envelope, localPass, { expectedScope: "cloud:bob" });
    assert.equal(decrypted.cookies[0].value, "v_5");
  } finally {
    await srv.close();
  }
});

test("TOTP 2FA setup, login challenge, replay protection, and account lockout", async () => {
  const srv = await startTestServer({ ipMaxPerMin: 100 });
  try {
    const regRes = await fetch(`${srv.baseUrl}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "carol", password: "carol-auth-password-1" }),
    });
    const { token } = await regRes.json();

    const setupRes = await fetch(`${srv.baseUrl}/api/2fa/setup`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    });
    const { secret, otpauthUri } = await setupRes.json();
    assert.match(otpauthUri, /^otpauth:\/\/totp\//);

    const step = Math.floor(Date.now() / 1000 / 30);
    const codeNow = totpAtStep(secret, step);
    const enableRes = await fetch(`${srv.baseUrl}/api/2fa/enable`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ totpCode: codeNow }),
    });
    assert.equal(enableRes.status, 200);

    // Login without 2FA returns requires2fa challenge
    const login1 = await fetch(`${srv.baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "carol", password: "carol-auth-password-1" }),
    });
    assert.equal(login1.status, 200);
    assert.equal((await login1.json()).requires2fa, true);

    // Replaying the exact same TOTP code from the same step is rejected
    const replay = await fetch(`${srv.baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "carol", password: "carol-auth-password-1", totpCode: codeNow }),
    });
    assert.equal(replay.status, 401);

    // Next step TOTP succeeds
    const codeNext = totpAtStep(secret, step + 1);
    const login2 = await fetch(`${srv.baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "carol", password: "carol-auth-password-1", totpCode: codeNext }),
    });
    assert.equal(login2.status, 200);
    assert.ok((await login2.json()).token);

    // 5 wrong passwords lock account
    for (let i = 0; i < 5; i++) {
      const bad = await fetch(`${srv.baseUrl}/api/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "carol", password: "wrong-password" }),
      });
      assert.equal(bad.status, 401);
    }
    const locked = await fetch(`${srv.baseUrl}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "carol", password: "carol-auth-password-1" }),
    });
    assert.equal(locked.status, 429);
  } finally {
    await srv.close();
  }
});
