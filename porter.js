import { encryptJson, decryptJson, evaluatePasswordStrength } from "./crypto.js";
import { stripCookie, isExpired, isValidCookie, toSetDetails } from "./util.js";

const BATCH = 50;
export const FORMAT_VERSION = 4;

export function makeAad(version, scope = "local") {
  return `cookie-porter:v${version}:${scope}`;
}

// In "split" incognito mode the page's cookie calls hit only the incognito store.
export async function readAll() {
  let cookies;
  try {
    cookies = await chrome.cookies.getAll({ partitionKey: {} });
  } catch {
    cookies = await chrome.cookies.getAll({});
  }
  const now = Date.now() / 1000;
  return cookies.filter((c) => !isExpired(c, now)).map(stripCookie);
}

export async function exportCookies(cookies, password, { scope = "local", requireEncrypted = false } = {}) {
  if (!cookies.length) throw new Error("אין קוקיז לייצוא");
  if (requireEncrypted) {
    if (!password) throw new Error("חובה להגדיר סיסמת הצפנה מקומית");
    const strength = evaluatePasswordStrength(password);
    if (!strength.okForCloud) {
      throw new Error("סיסמת ההצפנה חלשה מדי לשמירה בענן (נדרשים לפחות 12 תווים ו-6 תווים שונים)");
    }
  }

  const payload = {
    cookies,
    exportedAt: new Date().toISOString(),
    count: cookies.length,
  };

  if (!password) {
    return {
      text: JSON.stringify({
        format: "cookie-porter",
        version: FORMAT_VERSION,
        encrypted: false,
        payload,
      }),
      cookies,
    };
  }

  // Zero-metadata outer envelope: count and exportedAt remain strictly inside the ciphertext.
  const box = await encryptJson(payload, password, {
    aad: makeAad(FORMAT_VERSION, scope),
    compress: true,
    padBucket: 4096,
  });

  const file = {
    format: "cookie-porter",
    version: FORMAT_VERSION,
    encrypted: true,
    scope,
    box,
  };
  return { text: JSON.stringify(file), cookies };
}

export async function buildExport(password, options = {}) {
  const cookies = await readAll();
  return exportCookies(cookies, password, options);
}

export async function parseFile(text, password, { expectedScope } = {}) {
  let file;
  try {
    file = JSON.parse(text);
  } catch {
    throw new Error("הקובץ אינו JSON תקין");
  }
  if (file?.format !== "cookie-porter") throw new Error("זה לא קובץ של Cookie Porter");

  const version = Number(file.version || 3);
  if (expectedScope) {
    if (version < 4 || !file.encrypted) {
      throw new Error("קובץ ענן חייב להיות מוצפן בפורמט v4");
    }
    if (file.scope !== expectedScope) {
      throw new Error("הקובץ אינו תואם לחשבון הנוכחי");
    }
  }

  let payload = file.payload;
  if (file.encrypted) {
    if (!password) throw new Error("הקובץ מוצפן — הזן סיסמה");
    const aad = version >= 4 ? makeAad(version, file.scope || "local") : "";
    payload = await decryptJson(file.box, password, { aad });
  }

  if (!Array.isArray(payload?.cookies)) throw new Error("תוכן הקובץ פגום");
  const cookies = payload.cookies.filter(isValidCookie).map(stripCookie);
  if (!cookies.length) throw new Error("אין קוקיז בקובץ");

  // storage (localStorage/IndexedDB) may exist in legacy files but is ignored in this release.
  return {
    cookies,
    exportedAt: payload.exportedAt || file.exportedAt || null,
    scope: file.scope || "local",
    version,
  };
}

export async function writeAll(cookies) {
  const now = Date.now() / 1000;
  const valid = cookies.filter((c) => !isExpired(c, now));
  let written = 0;
  for (let i = 0; i < valid.length; i += BATCH) {
    const results = await Promise.allSettled(valid.slice(i, i + BATCH).map((c) => chrome.cookies.set(toSetDetails(c))));
    written += results.filter((r) => r.status === "fulfilled" && r.value).length;
  }
  return { written, failed: valid.length - written, expired: cookies.length - valid.length };
}
