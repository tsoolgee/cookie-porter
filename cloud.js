import { sha256Hex } from "./crypto.js";

// Session lives strictly in JS RAM — never persisted to localStorage or chrome.storage.
let session = null;

export function getSession() {
  if (!session) return null;
  if (Date.now() >= session.expiresAtMs) {
    session = null;
    return null;
  }
  return { ...session };
}

export function clearSession() {
  session = null;
}

export function normalizeServerUrl(raw) {
  let u;
  try {
    u = new URL(String(raw || "").trim());
  } catch {
    throw new Error("כתובת השרת אינה תקינה");
  }
  const isLocal = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && isLocal)) {
    throw new Error("חובה להשתמש בחיבור HTTPS מאובטח מול השרת");
  }
  return u.origin + u.pathname.replace(/\/+$/, "");
}

async function apiCall(serverUrl, path, { method = "GET", body, token } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers["Authorization"] = `Bearer ${token}`;

  let res;
  try {
    res = await fetch(`${serverUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: "no-store",
      credentials: "omit",
    });
  } catch {
    throw new Error("לא ניתן להתחבר לשרת");
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `שגיאת שרת (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function setSessionFromAuth(serverUrl, data) {
  session = {
    serverUrl,
    username: data.username,
    token: data.token,
    totpEnabled: !!data.totpEnabled,
    expiresAtMs: Date.parse(data.expiresAt) || Date.now() + 10 * 60_000,
    currentVersion: 0,
  };
  return getSession();
}

export async function register(rawUrl, username, password) {
  const serverUrl = normalizeServerUrl(rawUrl);
  const data = await apiCall(serverUrl, "/api/register", {
    method: "POST",
    body: { username, password },
  });
  return setSessionFromAuth(serverUrl, data);
}

export async function login(rawUrl, username, password, totpCode = "") {
  const serverUrl = normalizeServerUrl(rawUrl);
  const data = await apiCall(serverUrl, "/api/login", {
    method: "POST",
    body: { username, password, ...(totpCode ? { totpCode } : {}) },
  });
  if (data.requires2fa) {
    return { requires2fa: true, session: null };
  }
  return { requires2fa: false, session: setSessionFromAuth(serverUrl, data) };
}

export async function logout() {
  const cur = getSession();
  session = null;
  if (!cur) return;
  try {
    await apiCall(cur.serverUrl, "/api/logout", {
      method: "POST",
      token: cur.token,
    });
  } catch {
    // Best-effort revocation; local RAM token is already cleared.
  }
}

function requireSession() {
  const s = getSession();
  if (!s) throw new Error("לא מחובר לשרת — התחבר מחדש");
  return s;
}

export async function fetchVault(version = null) {
  const s = requireSession();
  const query = version ? `?version=${encodeURIComponent(version)}` : "";
  const data = await apiCall(s.serverUrl, `/api/vault${query}`, {
    method: "GET",
    token: s.token,
  });
  if (data.exists) {
    const actualHash = await sha256Hex(data.envelope);
    if (actualHash !== data.sha256) {
      throw new Error("אימות שלמות הקובץ מהשרת נכשל (SHA-256)");
    }
    if (!version && session) session.currentVersion = data.version;
  } else if (session) {
    session.currentVersion = 0;
  }
  return data;
}

export async function uploadVault(envelopeText, expectedVersion) {
  const s = requireSession();
  const localHash = await sha256Hex(envelopeText);
  const saved = await apiCall(s.serverUrl, "/api/vault", {
    method: "PUT",
    token: s.token,
    body: { envelope: envelopeText, expectedVersion },
  });
  if (saved.sha256 !== localHash) {
    throw new Error("אימות ההעלאה לשרת נכשל — הקובץ לא אומת");
  }
  if (session) session.currentVersion = saved.version;
  return saved;
}

export async function setup2FA() {
  const s = requireSession();
  return apiCall(s.serverUrl, "/api/2fa/setup", { method: "POST", token: s.token });
}

export async function enable2FA(totpCode) {
  const s = requireSession();
  const res = await apiCall(s.serverUrl, "/api/2fa/enable", {
    method: "POST",
    token: s.token,
    body: { totpCode },
  });
  if (session) session.totpEnabled = true;
  return res;
}

export async function disable2FA(password, totpCode) {
  const s = requireSession();
  const res = await apiCall(s.serverUrl, "/api/2fa/disable", {
    method: "POST",
    token: s.token,
    body: { password, totpCode },
  });
  if (session) session.totpEnabled = false;
  return res;
}
