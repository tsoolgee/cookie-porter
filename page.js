import { buildExport, parseFile, writeAll, readAll } from "./porter.js";
import { evaluatePasswordStrength } from "./crypto.js";
import { countSites } from "./util.js";
import * as cloud from "./cloud.js";

const $ = (id) => document.getElementById(id);
const PAGE = chrome.runtime.getURL("page.html");
// "split" incognito mode: each context only ever sees its own cookie store
const INCOGNITO = chrome.extension.inIncognitoContext;
const WHERE = INCOGNITO ? "בחלון האנונימי" : "בפרופיל הרגיל";

let activeTab = "local";
let cachedVault = null;

const fromSites = (cookies) => {
  const n = countSites(cookies);
  return n === 1 ? "מאתר אחד" : `מ-${n} אתרים`;
};

function flash(el, text, kind) {
  el.textContent = text;
  el.className = `msg ${kind}`;
}

async function run(msgEl, btn, fn) {
  if (btn) btn.disabled = true;
  flash(msgEl, "...", "");
  try {
    flash(msgEl, await fn(), "ok");
  } catch (e) {
    flash(msgEl, e.message, "err");
  } finally {
    if (btn) btn.disabled = false;
    syncCloudButtons();
  }
}

async function refreshStats() {
  const cookies = await readAll();
  $("stats").innerHTML = cookies.length
    ? `${WHERE} כרגע: <b>${cookies.length}</b> קוקיז ${fromSites(cookies)}`
    : `אין קוקיז ${WHERE} — טען כדי להתחבר`;
}

function setFile(file) {
  const dt = new DataTransfer();
  if (file) dt.items.add(file);
  $("importFile").files = dt.files;
  $("fileName").textContent = file?.name || "";
  $("importBtn").disabled = !file;
}

function updateStrength() {
  const el = $("passStrength");
  const isCloud = activeTab === "cloud";
  if ((!isCloud && $("noEncrypt").checked) || !$("exportPass").value) {
    el.textContent = "";
    el.className = "strength";
    return;
  }
  const s = evaluatePasswordStrength($("exportPass").value);
  el.textContent = `חוזק סיסמה: ${s.label}`;
  el.className = `strength ${s.kind}`;
}

function clearSecrets() {
  for (const id of ["importPass", "exportPass", "cloudPass", "cloudTotp", "cloudDecryptPass", "totpVerifyInput", "totpDisablePass", "totpDisableCode"]) {
    const el = $(id);
    if (el) el.value = "";
  }
  updateStrength();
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

async function doLocalExport() {
  const plain = $("noEncrypt").checked;
  const password = plain ? "" : $("exportPass").value;
  if (!plain && password.length < 6) throw new Error("בחר סיסמה של 6 תווים לפחות, או סמן \"בלי הצפנה\"");
  const { text, cookies } = await buildExport(password, { scope: "local" });
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  try {
    const id = await chrome.downloads.download({ url, filename: `cookies_${stamp()}.cookieporter`, conflictAction: "uniquify" });
    await waitForDownload(id);
  } finally {
    URL.revokeObjectURL(url);
  }
  return `נשמרו ${cookies.length} קוקיז ${fromSites(cookies)}`;
}

async function closeIncognito() {
  cloud.clearSession();
  clearSecrets();
  const me = await chrome.windows.getCurrent();
  const wins = (await chrome.windows.getAll()).filter((w) => w.incognito);
  for (const w of wins) if (w.id !== me.id) await chrome.windows.remove(w.id);
  await chrome.windows.remove(me.id);
}

// ---------- Cloud UI state ----------
function syncCloudButtons() {
  const s = cloud.getSession();
  const loggedIn = !!s;
  $("cloudLoginForm").hidden = loggedIn;
  $("cloudSessionBox").hidden = !loggedIn;
  $("cloudExportBtn").disabled = !loggedIn;
  $("cloudExportCloseBtn").disabled = !loggedIn;
  $("cloudImportBtn").disabled = !loggedIn || !cachedVault?.exists;

  if (loggedIn) {
    $("cloudSessionInfo").innerHTML = `מחובר כ־<b>${s.username}</b> (${s.totpEnabled ? "2FA פעיל" : "ללא 2FA"})`;
    $("totpStatusText").textContent = s.totpEnabled
      ? "אימות דו-שלבי (2FA) פעיל בחשבון זה."
      : "אימות דו-שלבי (2FA) כבוי. מומלץ להפעיל כדי להגן על הכספת בענן.";
    $("totpDisableArea").hidden = !s.totpEnabled;
    if (s.totpEnabled) $("totpSetupArea").hidden = true;
  } else {
    $("totpPanel").hidden = true;
    $("cloudConflictBox").hidden = true;
    $("cloudVersionSelect").hidden = true;
    $("cloudVaultInfo").textContent = "התחבר לשרת כדי לבדוק שמירה בענן";
  }
}

async function refreshCloudVault(version = null) {
  const s = cloud.getSession();
  if (!s) {
    cachedVault = null;
    syncCloudButtons();
    return;
  }
  const vault = await cloud.fetchVault(version);
  cachedVault = vault;
  if (!vault.exists) {
    $("cloudVaultInfo").textContent = "אין עדיין קובץ שמור בחשבון הענן הזה";
    $("cloudVersionSelect").hidden = true;
  } else {
    const dt = new Date(vault.updatedAt).toLocaleString("he-IL");
    $("cloudVaultInfo").innerHTML = `גרסה <b>v${vault.version}</b> · עודכן ${dt}`;
    const sel = $("cloudVersionSelect");
    sel.innerHTML = "";
    for (const v of vault.versions || []) {
      const opt = document.createElement("option");
      opt.value = String(v.version);
      opt.textContent = `v${v.version}`;
      if (v.version === vault.version) opt.selected = true;
      sel.appendChild(opt);
    }
    sel.hidden = (vault.versions || []).length <= 1;
  }
  syncCloudButtons();
}

async function doCloudExport({ forceOverwrite = false } = {}) {
  const s = cloud.getSession();
  if (!s) throw new Error("יש להתחבר לשרת תחילה");
  const password = $("exportPass").value;
  const { text, cookies } = await buildExport(password, {
    scope: `cloud:${s.username}`,
    requireEncrypted: true,
  });
  const expectedVersion = forceOverwrite ? null : s.currentVersion;
  try {
    const saved = await cloud.uploadVault(text, expectedVersion);
    $("cloudConflictBox").hidden = true;
    await refreshCloudVault();
    return `נשמרו בענן ${cookies.length} קוקיז ${fromSites(cookies)} (גרסה v${saved.version})`;
  } catch (e) {
    if (e.status === 409) {
      $("cloudConflictBox").hidden = false;
    }
    throw e;
  }
}

function switchTab(mode) {
  activeTab = mode;
  const isCloud = mode === "cloud";
  $("tabLocal").classList.toggle("active", !isCloud);
  $("tabCloud").classList.toggle("active", isCloud);

  $("cloudAuthPanel").hidden = !isCloud;
  $("localImportBox").hidden = isCloud;
  $("cloudImportBox").hidden = !isCloud;
  $("localExportActions").hidden = isCloud;
  $("cloudExportBox").hidden = !isCloud;
  $("noEncryptRow").hidden = isCloud;
  $("exportPass").disabled = !isCloud && $("noEncrypt").checked;
  $("step1Title").textContent = isCloud ? "כניסה — טען מהענן" : "כניסה — טען קובץ";
  $("step2Title").textContent = isCloud ? "יציאה — הצפן ושמור בענן" : "יציאה — שמור קובץ חדש";
  updateStrength();
  syncCloudButtons();
}

// ---------- mode-specific UI ----------
$("mode").textContent = INCOGNITO ? "אנונימי" : "פרופיל רגיל";
$("mode").className = `mode ${INCOGNITO ? "incognito" : "regular"}`;
$("exportCloseBtn").hidden = !INCOGNITO;
$("cloudExportCloseBtn").hidden = !INCOGNITO;
$("regularExtras").hidden = INCOGNITO;
$("note").textContent = INCOGNITO
  ? "הטוקן נשמר בזיכרון (RAM) בלבד. \"סגור את האנונימי\" מוודא שהשמירה הושלמה, מתנתק מהשרת וסוגר את כל חלונות האנונימי כך שכל הקוקיז נמחקים."
  : "בפרופיל הרגיל הקוקיז שנטענים נשארים שמורים בדפדפן כרגיל. סיסמת ההצפנה המקומית לעולם לא נשלחת לשרת.";

if (!INCOGNITO) {
  const savedUrl = localStorage.getItem("cp_last_server_url");
  if (savedUrl) $("serverUrl").value = savedUrl;
  chrome.extension.isAllowedIncognitoAccess().then((allowed) => {
    $("notAllowed").hidden = allowed;
    $("openIncognito").disabled = !allowed;
  });
  $("openIncognito").onclick = () => chrome.windows.create({ incognito: true, url: PAGE });
  $("openSettings").onclick = () => chrome.tabs.create({ url: `chrome://extensions/?id=${chrome.runtime.id}` });
}

$("tabLocal").onclick = () => switchTab("local");
$("tabCloud").onclick = () => switchTab("cloud");

// ---------- local import / export ----------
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
  const { cookies } = await parseFile(await $("importFile").files[0].text(), pass);
  const r = await writeAll(cookies);
  if (pass && !$("exportPass").value) $("exportPass").value = pass;
  $("importPass").value = "";
  updateStrength();
  await reloadTabsFor(cookies);
  await refreshStats();
  const failed = r.failed ? ` (${r.failed} נכשלו)` : "";
  const expired = r.expired ? ` · ${r.expired} פגי תוקף דולגו` : "";
  return `התחברת: נטענו ${r.written} קוקיז ${fromSites(cookies)}${failed}${expired}`;
});

$("exportPass").oninput = updateStrength;
$("noEncrypt").onchange = (e) => {
  $("exportPass").disabled = e.target.checked;
  updateStrength();
};
$("exportBtn").onclick = () => run($("exportMsg"), $("exportBtn"), doLocalExport);
$("exportCloseBtn").onclick = () => run($("exportMsg"), $("exportCloseBtn"), async () => {
  const text = await doLocalExport();
  await closeIncognito();
  return text;
});

// ---------- cloud auth / vault ----------
$("cloudRegisterBtn").onclick = () => run($("cloudAuthMsg"), $("cloudRegisterBtn"), async () => {
  const rawUrl = $("serverUrl").value;
  const s = await cloud.register(rawUrl, $("cloudUser").value, $("cloudPass").value);
  if (!INCOGNITO) localStorage.setItem("cp_last_server_url", s.serverUrl);
  $("cloudPass").value = "";
  await refreshCloudVault();
  return `נרשמת והתחברת בהצלחה כ־${s.username}`;
});

$("cloudLoginBtn").onclick = () => run($("cloudAuthMsg"), $("cloudLoginBtn"), async () => {
  const rawUrl = $("serverUrl").value;
  const res = await cloud.login(rawUrl, $("cloudUser").value, $("cloudPass").value, $("cloudTotp").value);
  if (res.requires2fa) {
    $("cloudTotp").hidden = false;
    $("cloudTotp").focus();
    throw new Error("נדרש קוד אימות דו-שלבי (2FA) — הזן קוד 6 ספרות ולחץ שוב על התחבר");
  }
  if (!INCOGNITO) localStorage.setItem("cp_last_server_url", res.session.serverUrl);
  $("cloudPass").value = "";
  $("cloudTotp").value = "";
  $("cloudTotp").hidden = true;
  await refreshCloudVault();
  return `מחובר לשרת כ־${res.session.username}`;
});

$("cloudLogoutBtn").onclick = () => run($("cloudAuthMsg"), $("cloudLogoutBtn"), async () => {
  await cloud.logout();
  cachedVault = null;
  clearSecrets();
  syncCloudButtons();
  return "התנתקת מהשרת והטוקן בוטל";
});

$("toggle2faBtn").onclick = async () => {
  const panel = $("totpPanel");
  panel.hidden = !panel.hidden;
  if (panel.hidden) return;
  const s = cloud.getSession();
  if (s && !s.totpEnabled) {
    try {
      const { secret, otpauthUri } = await cloud.setup2FA();
      $("totpSecretBox").textContent = `Secret: ${secret}\nURI: ${otpauthUri}`;
      $("totpSetupArea").hidden = false;
    } catch (e) {
      flash($("totpMsg"), e.message, "err");
    }
  }
};

$("enable2faBtn").onclick = () => run($("totpMsg"), $("enable2faBtn"), async () => {
  await cloud.enable2FA($("totpVerifyInput").value);
  $("totpVerifyInput").value = "";
  $("totpSetupArea").hidden = true;
  syncCloudButtons();
  return "2FA הופעל בהצלחה";
});

$("disable2faBtn").onclick = () => run($("totpMsg"), $("disable2faBtn"), async () => {
  await cloud.disable2FA($("totpDisablePass").value, $("totpDisableCode").value);
  $("totpDisablePass").value = "";
  $("totpDisableCode").value = "";
  syncCloudButtons();
  return "2FA בוטל";
});

$("cloudVersionSelect").onchange = () => run($("importMsg"), null, async () => {
  await refreshCloudVault($("cloudVersionSelect").value);
  return `נטענה תצוגה של גרסה v${$("cloudVersionSelect").value}`;
});

$("cloudImportBtn").onclick = () => run($("importMsg"), $("cloudImportBtn"), async () => {
  const s = cloud.getSession();
  if (!s) throw new Error("יש להתחבר לשרת תחילה");
  if (!cachedVault?.exists) throw new Error("אין קובץ זמין בענן");
  const pass = $("cloudDecryptPass").value;
  const { cookies } = await parseFile(cachedVault.envelope, pass, { expectedScope: `cloud:${s.username}` });
  const r = await writeAll(cookies);
  if (pass && !$("exportPass").value) $("exportPass").value = pass;
  $("cloudDecryptPass").value = "";
  updateStrength();
  await reloadTabsFor(cookies);
  await refreshStats();
  const failed = r.failed ? ` (${r.failed} נכשלו)` : "";
  const expired = r.expired ? ` · ${r.expired} פגי תוקף דולגו` : "";
  return `התחברת מהענן (v${cachedVault.version}): נטענו ${r.written} קוקיז ${fromSites(cookies)}${failed}${expired}`;
});

$("cloudExportBtn").onclick = () => run($("exportMsg"), $("cloudExportBtn"), () => doCloudExport());
$("cloudExportCloseBtn").onclick = () => run($("exportMsg"), $("cloudExportCloseBtn"), async () => {
  const msg = await doCloudExport();
  await cloud.logout();
  await closeIncognito();
  return msg;
});
$("cloudRefreshBtn").onclick = () => run($("exportMsg"), $("cloudRefreshBtn"), async () => {
  await refreshCloudVault();
  $("cloudConflictBox").hidden = true;
  return `סונכרן מול השרת (גרסה נוכחית: v${cloud.getSession()?.currentVersion || 0})`;
});
$("cloudForceBtn").onclick = () => run($("exportMsg"), $("cloudForceBtn"), () => doCloudExport({ forceOverwrite: true }));

refreshStats();
syncCloudButtons();
