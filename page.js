import { buildExport, parseFile, writeAll, readAll } from "./porter.js";
import { captureOpenTabs, restoreStorage } from "./storage.js";
import { countSites } from "./util.js";

const $ = (id) => document.getElementById(id);
const PAGE = chrome.runtime.getURL("page.html");
// "split" incognito mode: each context only ever sees its own cookie store
const INCOGNITO = chrome.extension.inIncognitoContext;
const WHERE = INCOGNITO ? "בחלון האנונימי" : "בפרופיל הרגיל";

const fromSites = (cookies) => {
  const n = countSites(cookies);
  return n === 1 ? "מאתר אחד" : `מ-${n} אתרים`;
};

function flash(el, text, kind) {
  el.textContent = text;
  el.className = `msg ${kind}`;
}

async function run(msgEl, btn, fn) {
  btn.disabled = true;
  flash(msgEl, "...", "");
  try {
    flash(msgEl, await fn(), "ok");
  } catch (e) {
    flash(msgEl, e.message, "err");
  } finally {
    btn.disabled = false;
  }
}

async function refreshStats() {
  const cookies = await readAll();
  $("stats").innerHTML = cookies.length
    ? `${WHERE} כרגע: <b>${cookies.length}</b> קוקיז ${fromSites(cookies)}`
    : `אין קוקיז ${WHERE} — טען קובץ כדי להתחבר`;
}

function setFile(file) {
  const dt = new DataTransfer();
  if (file) dt.items.add(file);
  $("importFile").files = dt.files;
  $("fileName").textContent = file?.name || "";
  $("importBtn").disabled = !file;
}

async function reloadTabsFor(cookies) {
  const domains = [...new Set(cookies.map((c) => c.domain.replace(/^\./, "")))];
  const me = await chrome.tabs.getCurrent();
  for (const t of await chrome.tabs.query({})) {
    if (t.incognito !== INCOGNITO || t.id === me?.id || !/^https?:/.test(t.url || "")) continue;
    const host = new URL(t.url).hostname;
    if (domains.some((d) => host === d || host.endsWith("." + d))) chrome.tabs.reload(t.id);
  }
}

function stamp() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}`;
}

function waitForDownload(id) {
  return new Promise((resolve, reject) => {
    const done = (state) => {
      if (state === "complete") { chrome.downloads.onChanged.removeListener(onChange); resolve(); }
      if (state === "interrupted") { chrome.downloads.onChanged.removeListener(onChange); reject(new Error("ההורדה נכשלה — לא נסגר כלום")); }
    };
    const onChange = (delta) => delta.id === id && delta.state && done(delta.state.current);
    chrome.downloads.onChanged.addListener(onChange);
    chrome.downloads.search({ id }).then(([item]) => item && done(item.state));
  });
}

async function doExport() {
  const plain = $("noEncrypt").checked;
  const password = plain ? "" : $("exportPass").value;
  if (!plain && password.length < 6) throw new Error("בחר סיסמה של 6 תווים לפחות, או סמן \"בלי הצפנה\"");
  const { storage, sites } = await captureOpenTabs(INCOGNITO);
  const { text, cookies, storageSites } = await buildExport(password, storage);
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  try {
    const id = await chrome.downloads.download({ url, filename: `cookies_${stamp()}.cookieporter`, conflictAction: "uniquify" });
    await waitForDownload(id);
  } finally {
    URL.revokeObjectURL(url);
  }

  let msg = `נשמרו ${cookies.length} קוקיז ${fromSites(cookies)}`;
  const captured = sites.filter((s) => storage[s.origin]);
  if (captured.length) {
    msg += ` + אחסון מ-${storageSites} אתרים: ` + captured.map((s) => `${s.host} (${s.local} localStorage${s.idb ? ", " + s.idb + " DB" : ""}${s.skipped ? `, ${s.skipped} דולגו` : ""})`).join(" · ");
  }
  const failed = sites.filter((s) => s.error);
  if (failed.length) msg += ` · לא נקרא אחסון מ: ` + failed.map((s) => `${s.host} — ${s.error}`).join("; ");
  if (!sites.length) msg += " · (לא היו אתרים פתוחים ללכוד מהם אחסון)";
  return { msg, problems: failed.length > 0 || (sites.length > 0 && !captured.length) };
}

async function closeIncognito() {
  const me = await chrome.windows.getCurrent();
  const wins = (await chrome.windows.getAll()).filter((w) => w.incognito);
  for (const w of wins) if (w.id !== me.id) await chrome.windows.remove(w.id);
  await chrome.windows.remove(me.id);
}

// ---------- mode-specific UI ----------

$("mode").textContent = INCOGNITO ? "אנונימי" : "פרופיל רגיל";
$("mode").className = `mode ${INCOGNITO ? "incognito" : "regular"}`;
$("exportCloseBtn").hidden = !INCOGNITO;
$("regularExtras").hidden = INCOGNITO;
$("note").textContent = INCOGNITO
  ? "הייצוא לוכד גם localStorage ו-IndexedDB (צריך לטלגרם ו-וואטסאפ) מכל האתרים הפתוחים בחלונות האנונימי. \"ייצא וסגור\" מחכה שההורדה תסתיים ורק אז סוגר את האנונימי, וכל הקוקיז והאחסון נמחקים. כל מי שמחזיק בקובץ יכול להתחבר לחשבונות שלך, אז כדאי להצפין אותו."
  : "הייצוא לוכד קוקיז וגם localStorage ו-IndexedDB (צריך לטלגרם ו-וואטסאפ) מכל האתרים הפתוחים בפרופיל הרגיל. הכל נשאר שמור בדפדפן כרגיל. כדאי להצפין את הקובץ.";

if (!INCOGNITO) {
  chrome.extension.isAllowedIncognitoAccess().then((allowed) => {
    $("notAllowed").hidden = allowed;
    $("openIncognito").disabled = !allowed;
  });
  $("openIncognito").onclick = () => chrome.windows.create({ incognito: true, url: PAGE });
  $("openSettings").onclick = () => chrome.tabs.create({ url: `chrome://extensions/?id=${chrome.runtime.id}` });
}

// ---------- import / export ----------

$("importFile").onchange = () => setFile($("importFile").files[0]);
const drop = $("drop");
drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = (e) => {
  e.preventDefault();
  drop.classList.remove("over");
  setFile(e.dataTransfer.files[0]);
};

$("importBtn").onclick = () => run($("importMsg"), $("importBtn"), async () => {
  const pass = $("importPass").value;
  const { cookies, storage } = await parseFile(await $("importFile").files[0].text(), pass);
  const r = await writeAll(cookies);
  if (pass && !$("exportPass").value) $("exportPass").value = pass;
  $("importPass").value = "";
  await reloadTabsFor(cookies);

  let extra = "";
  const origins = Object.keys(storage);
  if (origins.length) {
    const sum = await restoreStorage(storage, INCOGNITO, (o) => flash($("importMsg"), `טוען אחסון של ${new URL(o).hostname}...`, ""));
    extra = " · אחסון — " + sum.map((s) => {
      const host = new URL(s.origin).hostname;
      if (s.error) return `${host} ✗ ${s.error}`;
      const errs = s.errors?.length ? ` (שגיאות IDB: ${s.errors.join("; ")})` : "";
      return `${host}: ${s.local} localStorage${s.idb ? ", " + s.idb + " DB" : ""}${errs}`;
    }).join(" · ");
  }
  await refreshStats();
  const failed = r.failed ? ` (${r.failed} נכשלו)` : "";
  const expired = r.expired ? ` · ${r.expired} פגי תוקף דולגו` : "";
  return `התחברת: נטענו ${r.written} קוקיז ${fromSites(cookies)}${failed}${expired}${extra}`;
});

$("noEncrypt").onchange = (e) => { $("exportPass").disabled = e.target.checked; };
$("exportBtn").onclick = () => run($("exportMsg"), $("exportBtn"), async () => (await doExport()).msg);

let armedClose = false;
$("exportCloseBtn").onclick = () => run($("exportMsg"), $("exportCloseBtn"), async () => {
  const { msg, problems } = await doExport();
  // Don't close while there's a storage problem to read — otherwise the window vanishes with the message.
  if (problems && !armedClose) {
    armedClose = true;
    return msg + " · לא סגרתי את החלון כדי שתוכל לקרוא. לחץ שוב כדי לסגור בכל זאת.";
  }
  await closeIncognito();
  return msg;
});

refreshStats();
