import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as cloud from "../cloud.js";
import { exportCookies, parseFile } from "../porter.js";
import { createApp } from "../server/src/app.js";

function startServer() {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "cp-e2e-"));
  const { handler } = createApp({
    dataDir,
    argonOpts: { m: 1024, t: 1, p: 1, dkLen: 32 },
  });
  const server = http.createServer(handler);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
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

test("cloud.js enforces HTTPS for non-local hosts and runs full E2EE sync cycle", async () => {
  assert.throws(() => cloud.normalizeServerUrl("http://remote.example.com"), /HTTPS/);
  assert.equal(cloud.normalizeServerUrl("https://sync.example.com/"), "https://sync.example.com");
  assert.equal(cloud.normalizeServerUrl("http://127.0.0.1:3001/"), "http://127.0.0.1:3001");

  const srv = await startServer();
  try {
    const sess = await cloud.register(srv.baseUrl, "dana", "dana-server-secret-99");
    assert.equal(sess.username, "dana");
    assert.ok(cloud.getSession());

    const localPass = "LocalOnlyMasterPass!42";
    const { text } = await exportCookies(
      [{ name: "auth", value: "xyz", domain: ".site.org", path: "/", secure: true, httpOnly: true }],
      localPass,
      { scope: "cloud:dana", requireEncrypted: true }
    );

    const saved = await cloud.uploadVault(text, 0);
    assert.equal(saved.version, 1);

    const fetched = await cloud.fetchVault();
    assert.equal(fetched.exists, true);
    assert.equal(fetched.version, 1);

    const decoded = await parseFile(fetched.envelope, localPass, { expectedScope: "cloud:dana" });
    assert.equal(decoded.cookies[0].value, "xyz");

    await cloud.logout();
    assert.equal(cloud.getSession(), null);
  } finally {
    await srv.close();
  }
});
