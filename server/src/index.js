import http from "node:http";
import path from "node:path";
import { createApp } from "./app.js";

const PORT = Number(process.env.PORT || 3001);
const HOST = process.env.HOST || "0.0.0.0";
const DATA_DIR = process.env.DATA_DIR || path.resolve(process.cwd(), "data");
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS || 10 * 60 * 1000);
const REQUIRE_HTTPS = process.env.REQUIRE_HTTPS === "true";
const TRUST_PROXY = process.env.TRUST_PROXY === "true";

const { handler } = createApp({
  dataDir: DATA_DIR,
  allowedOrigins: ALLOWED_ORIGINS,
  sessionTtlMs: SESSION_TTL_MS,
  requireHttps: REQUIRE_HTTPS,
  trustProxy: TRUST_PROXY,
});

const server = http.createServer(handler);
server.listen(PORT, HOST, () => {
  console.log(`Cookie Porter Zero-Knowledge Server listening on http://${HOST}:${PORT}`);
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
  });
}
