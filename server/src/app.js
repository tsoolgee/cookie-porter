import http from "node:http";
import crypto from "node:crypto";
import {
  hashPassword,
  verifyPassword,
  generateTotpSecret,
  buildOtpAuthUri,
  verifyTotp,
} from "./auth.js";
import { RateLimiter } from "./ratelimit.js";
import { VaultStore } from "./store.js";

const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/;
const DEFAULT_MAX_BODY = 10 * 1024 * 1024;
const DEFAULT_SESSION_TTL_MS = 10 * 60 * 1000;

function sha256(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

function sendJson(res, status, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    Pragma: "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    ...extraHeaders,
  });
  res.end(payload);
}

async function readJsonBody(req, maxBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      const err = new Error("Payload too large");
      err.status = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    const err = new Error("Invalid JSON");
    err.status = 400;
    throw err;
  }
}

function isOriginAllowed(origin, allowedOrigins) {
  if (!origin) return true; // non-browser / same-origin / curl
  if (allowedOrigins && allowedOrigins.length > 0) {
    return allowedOrigins.includes(origin);
  }
  // When no explicit allowlist is set, permit Chrome extension origins (unpacked local IDs vary)
  // while blocking arbitrary websites from making cross-origin browser calls.
  return origin.startsWith("chrome-extension://");
}

function validateCloudEnvelope(envelopeText, username) {
  if (typeof envelopeText !== "string" || !envelopeText.length) {
    return "תוכן מוצפן חסר";
  }
  let obj;
  try {
    obj = JSON.parse(envelopeText);
  } catch {
    return "המעטפה אינה JSON תקין";
  }
  if (obj?.format !== "cookie-porter" || obj?.version !== 4) {
    return "נדרש פורמט cookie-porter v4";
  }
  if (obj?.encrypted !== true) {
    return "השרת דוחה קבצים לא מוצפנים";
  }
  if (obj?.scope !== `cloud:${username}`) {
    return "שיוך החשבון (scope) במעטפה אינו תואם";
  }
  const b = obj.box;
  if (!b || b.v !== 4 || b.kdf !== "PBKDF2-SHA256" || Number(b.iter) < 100000 || !b.salt || !b.iv || !b.ct) {
    return "מבנה ההצפנה (box) לא תקין";
  }
  if ("cookies" in obj || "payload" in obj || "count" in obj || "exportedAt" in obj) {
    return "אסור לכלול מטא-דאטה גלוי מחוץ להצפנה";
  }
  return null;
}

export function createApp({
  dataDir,
  allowedOrigins = [],
  sessionTtlMs = DEFAULT_SESSION_TTL_MS,
  maxBodyBytes = DEFAULT_MAX_BODY,
  requireHttps = false,
  trustProxy = false,
  argonOpts,
  ipMaxPerMin = 30,
} = {}) {
  const store = new VaultStore(dataDir);
  const limiter = new RateLimiter({ ipMaxPerMin });
  const sessions = new Map(); // sha256(token) -> { username, expiresAt }

  function pruneSessions(now = Date.now()) {
    for (const [k, s] of sessions.entries()) {
      if (s.expiresAt <= now) sessions.delete(k);
    }
  }

  function issueSession(username) {
    pruneSessions();
    const token = crypto.randomBytes(32).toString("base64url");
    const expiresAt = Date.now() + sessionTtlMs;
    sessions.set(sha256(token), { username, expiresAt });
    return { token, expiresAt: new Date(expiresAt).toISOString(), ttlSec: Math.floor(sessionTtlMs / 1000) };
  }

  function authenticate(req) {
    const auth = req.headers.authorization || "";
    const match = auth.match(/^Bearer\s+(.+)$/i);
    if (!match) return null;
    const tokenHash = sha256(match[1].trim());
    const sess = sessions.get(tokenHash);
    if (!sess) return null;
    if (sess.expiresAt <= Date.now()) {
      sessions.delete(tokenHash);
      return null;
    }
    return { tokenHash, username: sess.username, expiresAt: sess.expiresAt };
  }

  function clientIp(req) {
    if (trustProxy && req.headers["x-forwarded-for"]) {
      return String(req.headers["x-forwarded-for"]).split(",")[0].trim();
    }
    return req.socket?.remoteAddress || "unknown";
  }

  function isHttpsRequest(req) {
    if (req.socket?.encrypted) return true;
    if (trustProxy && String(req.headers["x-forwarded-proto"] || "").toLowerCase() === "https") return true;
    const host = String(req.headers.host || "");
    return host.startsWith("127.0.0.1") || host.startsWith("localhost") || host.startsWith("[::1]");
  }

  const handler = async (req, res) => {
    const origin = req.headers.origin;
    const corsHeaders = {};
    if (origin && isOriginAllowed(origin, allowedOrigins)) {
      corsHeaders["Access-Control-Allow-Origin"] = origin;
      corsHeaders["Vary"] = "Origin";
      corsHeaders["Access-Control-Allow-Headers"] = "Content-Type, Authorization, If-Match";
      corsHeaders["Access-Control-Allow-Methods"] = "GET, POST, PUT, OPTIONS";
    } else if (origin) {
      return sendJson(res, 403, { error: "Origin not allowed" });
    }

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        ...corsHeaders,
        "Cache-Control": "no-store",
        "Access-Control-Max-Age": "600",
      });
      return res.end();
    }

    if (requireHttps && !isHttpsRequest(req)) {
      return sendJson(res, 400, { error: "HTTPS required" }, corsHeaders);
    }

    const url = new URL(req.url, "http://localhost");
    const pathname = url.pathname;

    try {
      if (req.method === "GET" && pathname === "/api/health") {
        return sendJson(res, 200, { ok: true, zeroKnowledge: true }, corsHeaders);
      }

      if (req.method === "POST" && pathname === "/api/register") {
        const ipCheck = limiter.checkIp(clientIp(req));
        if (!ipCheck.allowed) {
          return sendJson(res, 429, { error: "יותר מדי בקשות, נסה שוב בעוד רגע" }, {
            ...corsHeaders,
            "Retry-After": String(ipCheck.retryAfterSec),
          });
        }
        const body = await readJsonBody(req, maxBodyBytes);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!USERNAME_RE.test(username)) {
          return sendJson(res, 400, { error: "שם משתמש חייב להכיל 3-32 תווים (אותיות באנגלית, ספרות, . _ -)" }, corsHeaders);
        }
        if (password.length < 10) {
          return sendJson(res, 400, { error: "סיסמת השרת חייבת להכיל לפחות 10 תווים" }, corsHeaders);
        }

        const created = await store.withUserLock(username, async () => {
          if (store.getUser(username)) return false;
          const passwordHash = await hashPassword(password, argonOpts);
          store.saveUser({
            username,
            passwordHash,
            totpEnabled: false,
            totpSecret: null,
            pendingTotpSecret: null,
            lastUsedTotpStep: null,
            createdAt: new Date().toISOString(),
          });
          return true;
        });
        if (!created) {
          return sendJson(res, 409, { error: "שם המשתמש כבר תפוס" }, corsHeaders);
        }
        const session = issueSession(username);
        return sendJson(res, 201, { username, totpEnabled: false, ...session }, corsHeaders);
      }

      if (req.method === "POST" && pathname === "/api/login") {
        const ipCheck = limiter.checkIp(clientIp(req));
        if (!ipCheck.allowed) {
          return sendJson(res, 429, { error: "יותר מדי ניסיונות כניסה" }, {
            ...corsHeaders,
            "Retry-After": String(ipCheck.retryAfterSec),
          });
        }
        const body = await readJsonBody(req, maxBodyBytes);
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const totpCode = body.totpCode !== undefined ? String(body.totpCode).trim() : "";

        const lock = limiter.checkAccountLock(username);
        if (lock.locked) {
          return sendJson(res, 429, { error: `החשבון נעול זמנית ל-${lock.retryAfterSec} שניות` }, {
            ...corsHeaders,
            "Retry-After": String(lock.retryAfterSec),
          });
        }

        const user = USERNAME_RE.test(username) ? store.getUser(username) : null;
        const ok = user ? await verifyPassword(password, user.passwordHash) : false;
        if (!ok) {
          if (username) limiter.recordFailure(username);
          return sendJson(res, 401, { error: "שם משתמש או סיסמת שרת שגויים" }, corsHeaders);
        }

        if (user.totpEnabled) {
          if (!totpCode) {
            return sendJson(res, 200, { requires2fa: true }, corsHeaders);
          }
          const check = verifyTotp(user.totpSecret, totpCode, { lastUsedStep: user.lastUsedTotpStep });
          if (!check.ok) {
            limiter.recordFailure(username);
            return sendJson(res, 401, { error: "קוד אימות דו-שלבי (2FA) שגוי", requires2fa: true }, corsHeaders);
          }
          await store.withUserLock(username, async () => {
            const fresh = store.getUser(username);
            fresh.lastUsedTotpStep = check.step;
            store.saveUser(fresh);
          });
        }

        limiter.clearFailures(username);
        const session = issueSession(username);
        return sendJson(res, 200, { username, totpEnabled: !!user.totpEnabled, ...session }, corsHeaders);
      }

      if (req.method === "POST" && pathname === "/api/logout") {
        const sess = authenticate(req);
        if (sess) sessions.delete(sess.tokenHash);
        return sendJson(res, 200, { ok: true }, corsHeaders);
      }

      // Authenticated endpoints below
      const sess = authenticate(req);
      if (!sess) {
        return sendJson(res, 401, { error: "פג תוקף ההתחברות לשרת — התחבר מחדש" }, corsHeaders);
      }

      if (req.method === "POST" && pathname === "/api/2fa/setup") {
        const secret = generateTotpSecret();
        await store.withUserLock(sess.username, async () => {
          const user = store.getUser(sess.username);
          user.pendingTotpSecret = secret;
          store.saveUser(user);
        });
        const otpauthUri = buildOtpAuthUri(sess.username, secret);
        return sendJson(res, 200, { secret, otpauthUri }, corsHeaders);
      }

      if (req.method === "POST" && pathname === "/api/2fa/enable") {
        const body = await readJsonBody(req, maxBodyBytes);
        const totpCode = String(body.totpCode || "").trim();
        const result = await store.withUserLock(sess.username, async () => {
          const user = store.getUser(sess.username);
          if (!user.pendingTotpSecret) return { error: "יש ליזום הגדרת 2FA תחילה", status: 400 };
          const check = verifyTotp(user.pendingTotpSecret, totpCode);
          if (!check.ok) return { error: "קוד 2FA אינו תקין", status: 400 };
          user.totpSecret = user.pendingTotpSecret;
          user.pendingTotpSecret = null;
          user.totpEnabled = true;
          user.lastUsedTotpStep = check.step;
          store.saveUser(user);
          return { ok: true };
        });
        if (result.error) return sendJson(res, result.status, { error: result.error }, corsHeaders);
        return sendJson(res, 200, { totpEnabled: true }, corsHeaders);
      }

      if (req.method === "POST" && pathname === "/api/2fa/disable") {
        const body = await readJsonBody(req, maxBodyBytes);
        const password = String(body.password || "");
        const totpCode = String(body.totpCode || "").trim();
        const result = await store.withUserLock(sess.username, async () => {
          const user = store.getUser(sess.username);
          if (!(await verifyPassword(password, user.passwordHash))) {
            return { error: "סיסמת שרת שגויה", status: 401 };
          }
          if (user.totpEnabled) {
            const check = verifyTotp(user.totpSecret, totpCode, { lastUsedStep: user.lastUsedTotpStep });
            if (!check.ok) return { error: "קוד 2FA שגוי", status: 401 };
          }
          user.totpEnabled = false;
          user.totpSecret = null;
          user.pendingTotpSecret = null;
          store.saveUser(user);
          return { ok: true };
        });
        if (result.error) return sendJson(res, result.status, { error: result.error }, corsHeaders);
        return sendJson(res, 200, { totpEnabled: false }, corsHeaders);
      }

      if (req.method === "GET" && pathname === "/api/vault") {
        const reqVer = url.searchParams.get("version");
        const vault = store.getVault(sess.username, reqVer);
        if (!vault) {
          return sendJson(res, 404, { error: "הגרסה המבוקשת לא נמצאה" }, corsHeaders);
        }
        const headers = { ...corsHeaders };
        if (vault.etag) headers["ETag"] = vault.etag;
        return sendJson(res, 200, vault, headers);
      }

      if (req.method === "PUT" && pathname === "/api/vault") {
        const body = await readJsonBody(req, maxBodyBytes);
        const envelopeText = typeof body.envelope === "string" ? body.envelope : "";
        const validationError = validateCloudEnvelope(envelopeText, sess.username);
        if (validationError) {
          return sendJson(res, 400, { error: validationError }, corsHeaders);
        }

        let expectedVersion = body.expectedVersion;
        if (expectedVersion === undefined && req.headers["if-match"]) {
          const m = String(req.headers["if-match"]).match(/^"?v(\d+)-/);
          if (m) expectedVersion = Number(m[1]);
        }

        try {
          const saved = await store.putVault(sess.username, envelopeText, expectedVersion);
          return sendJson(res, 200, saved, { ...corsHeaders, ETag: saved.etag });
        } catch (e) {
          if (e?.code === "CONFLICT") {
            return sendJson(
              res,
              409,
              {
                error: "הכספת בענן עודכנה ממכשיר אחר — טען או אשר דריסה",
                currentVersion: e.currentVersion,
                currentEtag: e.currentEtag,
              },
              corsHeaders
            );
          }
          throw e;
        }
      }

      return sendJson(res, 404, { error: "Not found" }, corsHeaders);
    } catch (err) {
      const status = err?.status || 500;
      const msg = status < 500 ? err.message : "שגיאת שרת פנימית";
      return sendJson(res, status, { error: msg }, corsHeaders);
    }
  };

  return { handler, store, sessions, limiter };
}
