// ───────────────────────────────────────────────────────────────────────────
// DORMANT / EXPERIMENTAL — not wired into the current release.
// Transfers localStorage + IndexedDB across machines (needed for apps like
// Telegram and WhatsApp Web, which don't keep their login in cookies).
// Kept here, inactive, for future use. The shipped extension handles cookies
// only; nothing imports this file, and the manifest requests no "scripting"
// permission, so this code never runs until it is explicitly re-enabled.
// ───────────────────────────────────────────────────────────────────────────

// Runs inside a site's page (via executeScript or directly in tests).
// Dumps localStorage + all IndexedDB databases into a JSON-safe object.
// Values that cannot be serialized (e.g. non-extractable CryptoKey) are skipped and counted.
export async function cpDump() {
  function b64(u8) {
    let s = "";
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
    return btoa(s);
  }
  async function enc(v) {
    if (v === undefined) return { $t: "undef" };
    if (v === null || typeof v === "number" || typeof v === "string" || typeof v === "boolean") return v;
    if (typeof v === "bigint") return { $t: "bigint", v: v.toString() };
    if (v instanceof Date) return { $t: "date", v: v.getTime() };
    if (v instanceof RegExp) return { $t: "re", s: v.source, f: v.flags };
    if (v instanceof ArrayBuffer) return { $t: "ab", v: b64(new Uint8Array(v)) };
    if (ArrayBuffer.isView(v)) return { $t: "view", k: v.constructor.name, v: b64(new Uint8Array(v.buffer, v.byteOffset, v.byteLength)) };
    if (v instanceof Blob) return { $t: "blob", mime: v.type, name: v.name, v: b64(new Uint8Array(await v.arrayBuffer())) };
    if (v instanceof Map) { const e = []; for (const [k, val] of v) e.push([await enc(k), await enc(val)]); return { $t: "map", v: e }; }
    if (v instanceof Set) { const e = []; for (const val of v) e.push(await enc(val)); return { $t: "set", v: e }; }
    if (Array.isArray(v)) { const a = []; for (const val of v) a.push(await enc(val)); return { $t: "arr", v: a }; }
    if (Object.prototype.toString.call(v) === "[object Object]") {
      const o = {}; for (const k of Object.keys(v)) o[k] = await enc(v[k]); return { $t: "obj", v: o };
    }
    throw new Error("unsupported:" + Object.prototype.toString.call(v));
  }

  const out = { local: {}, idb: [], skipped: 0 };
  try { for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); out.local[k] = localStorage.getItem(k); } } catch {}

  let dbs = [];
  try { dbs = (indexedDB.databases ? await indexedDB.databases() : []) || []; } catch {}
  for (const d of dbs) {
    if (!d.name) continue;
    try {
      const db = await new Promise((res, rej) => {
        const r = indexedDB.open(d.name);
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(r.error);
        r.onblocked = () => rej(new Error("blocked"));
      });
      const dbOut = { name: db.name, version: db.version, stores: [] };
      for (const sn of Array.from(db.objectStoreNames)) {
        const os = db.transaction(sn, "readonly").objectStore(sn);
        const config = { name: sn, keyPath: os.keyPath, autoIncrement: os.autoIncrement, indexes: [] };
        for (const inm of Array.from(os.indexNames)) {
          const ix = os.index(inm);
          config.indexes.push({ name: ix.name, keyPath: ix.keyPath, unique: ix.unique, multiEntry: ix.multiEntry });
        }
        const raw = await new Promise((res) => {
          const rows = [];
          const cq = os.openCursor();
          cq.onsuccess = (e) => { const c = e.target.result; if (c) { rows.push({ key: c.key, value: c.value }); c.continue(); } else res(rows); };
          cq.onerror = () => res(rows);
        });
        const records = [];
        for (const row of raw) {
          try { records.push({ k: config.keyPath != null ? null : await enc(row.key), v: await enc(row.value) }); }
          catch { out.skipped++; }
        }
        dbOut.stores.push({ config, records });
      }
      db.close();
      out.idb.push(dbOut);
    } catch {}
  }
  return out;
}

// Runs inside a site's page. Writes localStorage + recreates IndexedDB from a cpDump payload.
export async function cpRestore(payload) {
  function unb64(s) { const bin = atob(s); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; }
  function dec(v) {
    if (v === null || typeof v !== "object") return v;
    switch (v.$t) {
      case "undef": return undefined;
      case "bigint": return BigInt(v.v);
      case "date": return new Date(v.v);
      case "re": return new RegExp(v.s, v.f);
      case "ab": return unb64(v.v).buffer;
      case "view": { const b = unb64(v.v); return new self[v.k](b.buffer); }
      case "blob": return new Blob([unb64(v.v)], { type: v.mime });
      case "map": return new Map(v.v.map(([k, val]) => [dec(k), dec(val)]));
      case "set": return new Set(v.v.map(dec));
      case "arr": return v.v.map(dec);
      case "obj": { const o = {}; for (const k of Object.keys(v.v)) o[k] = dec(v.v[k]); return o; }
      default: return v;
    }
  }
  function open(name, version, upgrade) {
    return new Promise((res, rej) => {
      const r = version ? indexedDB.open(name, version) : indexedDB.open(name);
      if (upgrade) r.onupgradeneeded = (e) => upgrade(e.target.result, r.transaction);
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
      r.onblocked = () => rej(new Error("blocked"));
    });
  }

  const result = { local: 0, idb: 0, errors: [] };
  try {
    for (const [k, val] of Object.entries(payload.local || {})) localStorage.setItem(k, val);
    result.local = Object.keys(payload.local || {}).length;
  } catch (e) { result.errors.push("localStorage: " + e.message); }

  for (const info of payload.idb || []) {
    try {
      let db = await open(info.name);
      const missing = info.stores.filter((s) => !db.objectStoreNames.contains(s.config.name));
      if (missing.length) {
        const need = Math.max(db.version + 1, info.version || 1);
        db.close();
        db = await open(info.name, need, (udb) => {
          for (const s of missing) {
            const os = udb.createObjectStore(s.config.name, { keyPath: s.config.keyPath ?? null, autoIncrement: !!s.config.autoIncrement });
            for (const idx of s.config.indexes || []) { try { os.createIndex(idx.name, idx.keyPath, { unique: idx.unique, multiEntry: idx.multiEntry }); } catch {} }
          }
        });
      }
      for (const s of info.stores) {
        if (!db.objectStoreNames.contains(s.config.name) || !s.records.length) continue;
        await new Promise((res, rej) => {
          const tx = db.transaction(s.config.name, "readwrite");
          const os = tx.objectStore(s.config.name);
          for (const rec of s.records) {
            try { s.config.keyPath != null ? os.put(dec(rec.v)) : os.put(dec(rec.v), dec(rec.k)); } catch {}
          }
          tx.oncomplete = res; tx.onerror = () => rej(tx.error); tx.onabort = () => rej(tx.error);
        });
      }
      db.close();
      result.idb++;
    } catch (e) { result.errors.push(info.name + ": " + (e && e.message || e)); }
  }
  return result;
}

// --- orchestration (runs in the extension page) ---

function sameContextHttpTabs(tabs, incognito) {
  return tabs.filter((t) => t.incognito === incognito && /^https?:/.test(t.url || ""));
}

export async function captureOpenTabs(incognito) {
  const storage = {};
  const sites = [];
  if (!chrome.scripting) return { storage, sites };
  for (const t of sameContextHttpTabs(await chrome.tabs.query({}), incognito)) {
    const origin = new URL(t.url).origin;
    const host = new URL(t.url).hostname;
    if (sites.some((s) => s.origin === origin)) continue;
    try {
      const [res] = await chrome.scripting.executeScript({ target: { tabId: t.id }, func: cpDump });
      const data = res?.result;
      if (!data) { sites.push({ origin, host, error: "לא הוחזר מידע" }); continue; }
      const local = Object.keys(data.local).length;
      const idb = data.idb.length;
      if (local || idb) {
        storage[origin] = data;
        sites.push({ origin, host, local, idb, skipped: data.skipped });
      } else {
        sites.push({ origin, host, empty: true });
      }
    } catch (e) {
      sites.push({ origin, host, error: String(e && e.message || e) });
    }
  }
  return { storage, sites };
}

function waitComplete(tabId, timeout = 20000) {
  return new Promise((resolve) => {
    let done = false;
    const finish = () => { if (done) return; done = true; chrome.tabs.onUpdated.removeListener(onUpd); resolve(); };
    const onUpd = (id, info) => { if (id === tabId && info.status === "complete") finish(); };
    chrome.tabs.onUpdated.addListener(onUpd);
    chrome.tabs.get(tabId).then((t) => { if (t.status === "complete") finish(); }).catch(finish);
    setTimeout(finish, timeout);
  });
}

export async function restoreStorage(byOrigin, incognito, onProgress) {
  const win = await chrome.windows.getCurrent();
  const summary = [];
  for (const [origin, data] of Object.entries(byOrigin)) {
    onProgress?.(origin);
    try {
      const tab = await chrome.tabs.create({ url: origin + "/", windowId: win.id, active: false });
      await waitComplete(tab.id);
      const [res] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: cpRestore, args: [data] });
      await chrome.tabs.reload(tab.id);
      summary.push({ origin, ...(res?.result || {}) });
    } catch (e) { summary.push({ origin, error: String(e && e.message || e) }); }
  }
  return summary;
}
