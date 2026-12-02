import { encryptJson, decryptJson } from "./crypto.js";
import { stripCookie, isExpired, isValidCookie, toSetDetails } from "./util.js";

const BATCH = 50;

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

export async function buildExport(password, storage) {
  const cookies = await readAll();
  const storageSites = storage ? Object.keys(storage).length : 0;
  if (!cookies.length && !storageSites) throw new Error("אין קוקיז או אחסון לייצוא");
  const payload = { cookies };
  if (storageSites) payload.storage = storage;
  const file = {
    format: "cookie-porter",
    version: 3,
    exportedAt: new Date().toISOString(),
    count: cookies.length,
    storageSites,
    ...(password ? { encrypted: true, box: await encryptJson(payload, password) } : { encrypted: false, payload }),
  };
  return { text: JSON.stringify(file), cookies, storageSites };
}

export async function parseFile(text, password) {
  let file;
  try {
    file = JSON.parse(text);
  } catch {
    throw new Error("הקובץ אינו JSON תקין");
  }
  if (file?.format !== "cookie-porter") throw new Error("זה לא קובץ של Cookie Porter");
  let payload = file.payload;
  if (file.encrypted) {
    if (!password) throw new Error("הקובץ מוצפן — הזן סיסמה");
    payload = await decryptJson(file.box, password);
  }
  if (!Array.isArray(payload?.cookies)) throw new Error("תוכן הקובץ פגום");
  const cookies = payload.cookies.filter(isValidCookie).map(stripCookie);
  const storage = payload.storage && typeof payload.storage === "object" ? payload.storage : {};
  if (!cookies.length && !Object.keys(storage).length) throw new Error("הקובץ ריק");
  return { cookies, storage };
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
