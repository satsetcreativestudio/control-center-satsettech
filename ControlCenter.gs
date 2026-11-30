/**
 * =========================================================================
 * SATSET TECH - COMMAND CONTROL CENTER (Backend, v2.0)
 * =========================================================================
 * Milik pemilik SATSET TECH. Dipasang di Apps Script yang TERIKAT ke satu Google Sheet pribadi.
 * Tampilan: file HTML bernama  control-center  (isi control-center.html), bisa juga dibuka dari GitHub Pages.
 *
 * KEAMANAN (berbeda dari versi awal yang hanya memakai PIN 6 angka)
 * - Login kata sandi panjang (disimpan sebagai hash), batas percobaan, token sesi 6 jam.
 * - Jika dibuka dari akun Google pemilik (OWNER_EMAIL), tidak perlu kata sandi lagi.
 * - Semua perintah berhak istimewa ada di tabel API_ dan hanya bisa dipanggil lewat ccDispatch (wajib otentikasi),
 *   sehingga pengunjung lain tidak bisa memanggilnya lewat google.script.run. Fungsi setup hanya bisa
 *   dijalankan dari editor oleh pemilik.
 * - Komunikasi ke skrip client memakai tanda tangan HMAC (kunci tidak pernah dikirim, anti replay).
 * - Kunci pemantauan client disimpan di Script Properties (bukan di Sheet).
 * - Tidak ada fitur unduh data client. Control Center hanya melihat angka ringkas.
 * - Endpoint lead publik dibatasi: honeypot, batas frekuensi, sanitasi rumus, email notifikasi.
 *
 * SETUP (sekali saja)
 * 1. Buat Google Sheet baru -> Extensions -> Apps Script. Tempel file ini, lalu buat file HTML bernama
 *    control-center dan tempel isi control-center.html.
 * 2. Jalankan ccSetup() dari editor. Buka View -> Logs: di sana tertulis KATA SANDI AWAL. Catat lalu ganti di menu
 *    Pengaturan. (Lupa kata sandi? jalankan ccResetPassphrase() dari editor.)
 * 3. Jalankan ccInstallAutoMonitorTrigger() sekali (pemantauan tiap 10 menit + email peringatan).
 * 4. Deploy -> Web app, Execute as: Me.
 *    - Paling aman : Who has access = Only myself  (buka dari alamat script.google.com).
 *    - Dari GitHub Pages : Who has access = Anyone  (wajib login kata sandi; isi URL /exec di halaman HUD).
 * 5. Di halaman promosi, isi CC_LEAD_URL dengan URL /exec ini agar form booking masuk ke daftar Lead.
 */

var CC_CONFIG = {
  LATEST_VERSION: '10.7',
  OTP_EXPIRE_MINUTES: 15,
  SHEET_CLIENTS: 'CC_Clients',
  SHEET_LEADS: 'CC_Leads',
  SHEET_LOG: 'CC_AuditLog',
  TOKEN_TTL_SEC: 21600,
  LOGIN_MAX_FAILS: 8,
  LOGIN_LOCK_SEC: 900,
  MIN_PASS_LEN: 12
};

var CLIENT_HEADERS = [
  'id', 'name', 'event', 'startDate', 'endDate', 'plan', 'status',
  'picName', 'picWa', 'googleAccount', 'scriptUrl', 'adminUrl',
  'viewerUrl', 'tvUrl', 'payStatus', 'price', 'licenseUntil',
  'whiteLabel', 'brandName', 'brandUrl', 'brandWa', 'notes',
  'secret', 'lastOk', 'level', 'failCount', 'lastVersion',
  'lastCheckAt', 'statsJson', 'warningsJson', 'createdAt', 'updatedAt'
];
var LEAD_HEADERS = ['id', 'name', 'event', 'eventDate', 'plan', 'picName', 'picWa', 'notes', 'status', 'createdAt'];
var LOG_HEADERS = ['time', 'client', 'action', 'detail'];

/* ==================== UTILITAS ==================== */

function props_() { return PropertiesService.getScriptProperties(); }
function nowStr_() { return Utilities.formatDate(new Date(), 'Asia/Jakarta', 'yyyy-MM-dd HH:mm:ss'); }
function todayStr_() { return Utilities.formatDate(new Date(), 'Asia/Jakarta', 'yyyy-MM-dd'); }
function parseJsonSafe_(str, fallback) { if (!str) return fallback; try { return JSON.parse(str); } catch (e) { return fallback; } }
function jsonResponse_(obj) { return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON); }

function genId_(prefix) {
  return prefix + '-' + Utilities.formatDate(new Date(), 'Asia/Jakarta', 'yyMMdd') + '-' + Math.random().toString(36).substring(2, 7).toUpperCase();
}
function genSecret_() { return (Utilities.getUuid() + Utilities.getUuid()).replace(/-/g, ''); }

function toHex_(bytes) {
  return bytes.map(function (b) { var v = (b < 0 ? b + 256 : b).toString(16); return v.length === 1 ? '0' + v : v; }).join('');
}
function hmacHex_(key, value) { return toHex_(Utilities.computeHmacSha256Signature(String(value), String(key))); }
function safeEquals_(a, b) {
  a = String(a || ''); b = String(b || '');
  if (a.length !== b.length) return false;
  var r = 0;
  for (var i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function cmpVer_(a, b) {
  var pa = String(a || '0').split('.'), pb = String(b || '0').split('.');
  for (var i = 0; i < Math.max(pa.length, pb.length); i++) {
    var x = Number(pa[i] || 0), y = Number(pb[i] || 0);
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}
// Mencegah teks diawali = + - @ dibaca Google Sheets sebagai rumus; menjaga angka 0 di depan (nomor WhatsApp)
function safeCell_(v) {
  if (typeof v !== 'string' || !v) return v;
  return (/^[=+\-@]/.test(v) || /^0\d/.test(v)) ? "'" + v : v;
}

/* ==================== OTENTIKASI ==================== */

function assertEditorRun_() {
  var active = '', eff = '';
  try { active = Session.getActiveUser().getEmail(); eff = Session.getEffectiveUser().getEmail(); } catch (e) {}
  if (!active || !eff || active !== eff) throw new Error('Fungsi ini hanya dapat dijalankan dari editor Apps Script oleh pemilik.');
}

function hashPass_(p) {
  var salt = props_().getProperty('CC_SALT') || '';
  return toHex_(Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, salt + '|' + String(p)));
}

function randomPass_() {
  var chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  var out = '';
  for (var i = 0; i < 16; i++) out += chars.charAt(Math.floor(Math.random() * chars.length));
  return out;
}

function ccSetup() {
  assertEditorRun_();
  var P = props_();
  var email = '';
  try { email = Session.getEffectiveUser().getEmail(); } catch (e) {}
  if (email) P.setProperty('OWNER_EMAIL', email);
  if (!P.getProperty('CC_SALT')) P.setProperty('CC_SALT', Utilities.getUuid());
  var msg;
  if (!P.getProperty('CC_PASS_HASH')) {
    var pass = randomPass_();
    P.setProperty('CC_PASS_HASH', hashPass_(pass));
    msg = 'KATA SANDI AWAL Control Center: ' + pass + '  (catat, lalu ganti di menu Pengaturan)';
  } else {
    msg = 'Control Center sudah disiapkan sebelumnya.';
  }
  getDb_();
  Logger.log(msg);
  return msg;
}

function ccResetPassphrase() {
  assertEditorRun_();
  if (!props_().getProperty('CC_SALT')) props_().setProperty('CC_SALT', Utilities.getUuid());
  var pass = randomPass_();
  props_().setProperty('CC_PASS_HASH', hashPass_(pass));
  CacheService.getScriptCache().remove('cc_fails');
  Logger.log('KATA SANDI BARU Control Center: ' + pass);
  return 'Kata sandi baru ada di View -> Logs';
}

function isOwnerSession_() {
  try {
    var owner = props_().getProperty('OWNER_EMAIL');
    var active = Session.getActiveUser().getEmail();
    return !!(owner && active && owner === active);
  } catch (e) { return false; }
}

function issueToken_() {
  var t = (Utilities.getUuid() + Utilities.getUuid()).replace(/-/g, '');
  CacheService.getScriptCache().put('cct_' + t, '1', CC_CONFIG.TOKEN_TTL_SEC);
  return t;
}
function isValidToken_(t) {
  if (!t) return false;
  var c = CacheService.getScriptCache(), k = 'cct_' + String(t);
  if (c.get(k)) { c.put(k, '1', CC_CONFIG.TOKEN_TTL_SEC); return true; }
  return false;
}
function requireAuth_(token) {
  if (isOwnerSession_() || isValidToken_(token)) return;
  throw new Error('AUTH_REQUIRED');
}

// Terbuka untuk publik (dengan batas percobaan)
function ccLogin(pass) {
  var cache = CacheService.getScriptCache();
  var fails = Number(cache.get('cc_fails') || 0);
  if (fails >= CC_CONFIG.LOGIN_MAX_FAILS) throw new Error('Terlalu banyak percobaan login. Coba lagi sekitar 15 menit lagi.');
  var stored = props_().getProperty('CC_PASS_HASH');
  if (!stored) throw new Error('Control Center belum disiapkan. Jalankan ccSetup() dari editor.');
  if (!safeEquals_(hashPass_(String(pass || '')), stored)) {
    cache.put('cc_fails', String(fails + 1), CC_CONFIG.LOGIN_LOCK_SEC);
    Utilities.sleep(1200);
    throw new Error('Kata sandi salah.');
  }
  cache.remove('cc_fails');
  return { token: issueToken_() };
}

function ccWhoAmI() {
  return { owner: isOwnerSession_(), ready: !!props_().getProperty('CC_PASS_HASH'), version: CC_CONFIG.LATEST_VERSION };
}

// Satu-satunya pintu masuk perintah berhak istimewa (google.script.run dan fetch)
function ccDispatch(action, args, token) {
  requireAuth_(token);
  action = String(action || '');
  if (!Object.prototype.hasOwnProperty.call(API_, action)) throw new Error('Perintah tidak dikenali: ' + action);
  var readOnly = (action === 'ccListClients' || action === 'ccGetLog');
  var lock = null;
  if (!readOnly) { lock = LockService.getScriptLock(); lock.waitLock(25000); }
  try { return API_[action].apply(null, Array.isArray(args) ? args : []); }
  finally { if (lock) { try { lock.releaseLock(); } catch (e) {} } }
}

/* ==================== HTTP ENTRYPOINTS ==================== */

function doGet(e) {
  var p = (e && e.parameter) ? e.parameter : {};
  if (p.mode === 'json') return jsonResponse_({ ok: true, service: 'SATSET COMMAND CONTROL CENTER', version: CC_CONFIG.LATEST_VERSION });
  try {
    return HtmlService.createHtmlOutputFromFile('control-center').setTitle('SATSET TECH - Command HUD');
  } catch (err) {
    return jsonResponse_({ ok: true, service: 'SATSET COMMAND API READY', version: CC_CONFIG.LATEST_VERSION });
  }
}

function doPost(e) {
  try {
    var body = JSON.parse((e && e.postData && e.postData.contents) ? e.postData.contents : '{}');
    var action = String(body.action || '');
    var args = Array.isArray(body.args) ? body.args : [];
    if (action === 'submitLead') return jsonResponse_({ ok: true, data: submitLead_(body.payload || args[0] || {}) });
    if (action === 'ccLogin') return jsonResponse_({ ok: true, data: ccLogin(args[0]) });
    if (action === 'ccWhoAmI') return jsonResponse_({ ok: true, data: ccWhoAmI() });
    return jsonResponse_({ ok: true, data: ccDispatch(action, args, body.token) });
  } catch (err) {
    return jsonResponse_({ ok: false, error: err.message || String(err) });
  }
}

/* ==================== DATABASE (GOOGLE SHEET) ==================== */

function getDb_() {
  var ss = SpreadsheetApp.getActiveSpreadsheet();
  if (!ss) {
    var P = props_(), ssId = P.getProperty('CC_DB_ID');
    if (ssId) { try { ss = SpreadsheetApp.openById(ssId); } catch (e) { ss = null; } }
    if (!ss) { ss = SpreadsheetApp.create('SATSET_COMMAND_DATABASE'); P.setProperty('CC_DB_ID', ss.getId()); }
  }
  ensureSheet_(ss, CC_CONFIG.SHEET_CLIENTS, CLIENT_HEADERS);
  ensureSheet_(ss, CC_CONFIG.SHEET_LEADS, LEAD_HEADERS);
  ensureSheet_(ss, CC_CONFIG.SHEET_LOG, LOG_HEADERS);
  return ss;
}

function ensureSheet_(ss, name, headers) {
  var sh = ss.getSheetByName(name);
  if (!sh) {
    sh = ss.insertSheet(name);
    sh.getRange(1, 1, 1, headers.length).setValues([headers]).setFontWeight('bold');
    sh.setFrozenRows(1);
    try { sh.getRange(2, 1, 998, headers.length).setNumberFormat('@'); } catch (e) {} // semua kolom teks
  }
  return sh;
}

function readRecords_(sheetName, headers) {
  var sh = getDb_().getSheetByName(sheetName);
  var lastRow = sh.getLastRow();
  if (lastRow < 2) return [];
  var values = sh.getRange(2, 1, lastRow - 1, headers.length).getValues();
  return values.map(function (row, idx) {
    var obj = { _row: idx + 2 };
    headers.forEach(function (h, c) {
      var val = row[c];
      if (val instanceof Date) val = Utilities.formatDate(val, 'Asia/Jakarta', 'yyyy-MM-dd');
      obj[h] = val;
    });
    return obj;
  });
}

function writeRecord_(sheetName, headers, obj) {
  var sh = getDb_().getSheetByName(sheetName);
  var rowVals = headers.map(function (h) {
    if (h === 'secret') return ''; // kunci tidak pernah ditulis ke Sheet
    var v = obj[h];
    if (v === undefined || v === null) return '';
    return typeof v === 'string' ? safeCell_(v) : v;
  });
  if (obj._row) sh.getRange(obj._row, 1, 1, headers.length).setValues([rowVals]);
  else sh.appendRow(rowVals);
}

function appendLog_(clientName, action, detail) {
  try {
    var sh = getDb_().getSheetByName(CC_CONFIG.SHEET_LOG);
    sh.insertRowBefore(2);
    sh.getRange(2, 1, 1, LOG_HEADERS.length).setValues([[nowStr_(), safeCell_(clientName || 'SYSTEM'), action || '', safeCell_(String(detail || '').slice(0, 300))]]);
    if (sh.getLastRow() > 500) sh.deleteRows(501, sh.getLastRow() - 500);
  } catch (e) {}
}

/* ==================== KUNCI PEMANTAUAN (SCRIPT PROPERTIES) ==================== */

function getSecret_(id) { return props_().getProperty('SEC_' + id) || ''; }
function setSecret_(id, s) { props_().setProperty('SEC_' + id, s); }

function loadClientsRaw_() {
  var list = readRecords_(CC_CONFIG.SHEET_CLIENTS, CLIENT_HEADERS).filter(function (o) { return o.id; });
  list.forEach(function (r) { // migrasi: kunci lama di kolom Sheet dipindah ke Script Properties
    if (r.secret) { setSecret_(r.id, String(r.secret)); r.secret = ''; writeRecord_(CC_CONFIG.SHEET_CLIENTS, CLIENT_HEADERS, r); }
  });
  return list;
}

function findRawClient_(id) {
  var list = loadClientsRaw_();
  for (var i = 0; i < list.length; i++) if (String(list[i].id) === String(id)) return list[i];
  throw new Error('Client tidak ditemukan: ' + id);
}

/* ==================== BRAND GLOBAL ==================== */

function getGlobalBrand_() {
  return parseJsonSafe_(props_().getProperty('CC_GLOBAL_BRAND'), {
    name: 'SATSET TECH', latestVersion: CC_CONFIG.LATEST_VERSION,
    url: 'https://satsetcreativestudio.github.io/satset-tech-tournament-system/promotion.html',
    wa: '6287852416747', guideUrl: '', broadcastActive: false, broadcastText: '', maintenanceMode: false
  });
}

/* ==================== KOMUNIKASI KE SKRIP CLIENT (HMAC) ==================== */

function validScriptUrl_(u) { return /^https:\/\/script\.google\.com\/(a\/[^\/]+\/)?macros\/s\/[^\/]+\/exec/.test(String(u || '')); }

function buildRequest_(raw, cmd, args) {
  if (!validScriptUrl_(raw.scriptUrl)) throw new Error('URL Web App (/exec) client belum diisi atau tidak valid.');
  var secret = getSecret_(raw.id);
  if (!secret) throw new Error('Kunci pemantauan client belum ada.');
  var ts = Date.now(), nonce = Utilities.getUuid(), argsJson = JSON.stringify(args || {});
  var sig = hmacHex_(secret, [cmd, ts, nonce, argsJson].join('|'));
  return {
    url: raw.scriptUrl, method: 'post', contentType: 'text/plain;charset=utf-8', muteHttpExceptions: true, followRedirects: true,
    payload: JSON.stringify({ action: 'ccCall', cmd: cmd, ts: ts, nonce: nonce, argsJson: argsJson, sig: sig })
  };
}

function parseResponse_(res) {
  var json = parseJsonSafe_(res.getContentText(), null);
  if (!json) throw new Error('Respons client bukan JSON (HTTP ' + res.getResponseCode() + '). Periksa URL /exec dan pastikan Code.gs v10.7 sudah dideploy.');
  if (json.status !== 'ok') throw new Error(json.message || 'Client menolak perintah');
  return json;
}

function callClientScript_(raw, cmd, args) {
  var req = buildRequest_(raw, cmd, args);
  var url = req.url; delete req.url;
  return parseResponse_(UrlFetchApp.fetch(url, req));
}

/* ==================== PENILAIAN KESEHATAN ==================== */

function eventPhase_(raw, today) {
  if (!raw.startDate) return { live: false, near: false };
  var end = raw.endDate || raw.startDate;
  var live = today >= raw.startDate && today <= end;
  var sp = String(raw.startDate).split('-');
  var d = Math.round((Date.UTC(Number(sp[0]), Number(sp[1]) - 1, Number(sp[2])) - Date.parse(today + 'T00:00:00Z')) / 86400000);
  return { live: live, near: live || (today < raw.startDate && d <= 1) };
}

function computeWarnings_(raw, st) {
  var brand = getGlobalBrand_(), w = [];
  var target = brand.latestVersion || CC_CONFIG.LATEST_VERSION;
  if (st.version && cmpVer_(st.version, target) < 0) w.push('Versi Code.gs client (v' + st.version + ') tertinggal dari target v' + target);
  if (st.usingDefaults) w.push('Password / PIN admin client masih bawaan');
  if (st.backup && !st.backup.triggerInstalled) w.push('Backup otomatis belum dipasang di skrip client');
  else if (st.backup && st.backup.lastAt && (Date.now() - Date.parse(st.backup.lastAt)) > 48 * 3600 * 1000) w.push('Backup terakhir lebih dari 2 hari lalu');
  var fp = props_().getProperty('BFP_' + raw.id);
  if (fp && st.brandingFingerprint && fp !== st.brandingFingerprint) w.push('Branding di client tidak sesuai dengan yang dikirim Control Center');
  if (eventPhase_(raw, todayStr_()).live && st.lastWriteAt && (Date.now() - Date.parse(st.lastWriteAt)) > 90 * 60 * 1000) w.push('Tidak ada sinkronisasi > 90 menit saat event berlangsung');
  return w;
}

function recordOk_(raw, res) {
  var st = res.stats || {};
  raw.lastOk = true; raw.failCount = 0;
  raw.lastVersion = st.version || raw.lastVersion || '';
  raw.lastCheckAt = nowStr_();
  raw.statsJson = JSON.stringify(st);
  var warns = computeWarnings_(raw, st);
  raw.warningsJson = JSON.stringify(warns);
  raw.level = warns.length ? 'warn' : 'ok';
  raw.updatedAt = nowStr_();
  writeRecord_(CC_CONFIG.SHEET_CLIENTS, CLIENT_HEADERS, raw);
  props_().deleteProperty('ALERT_' + raw.id);
  appendLog_(raw.name, 'PING_OK', 'Online v' + (raw.lastVersion || '?') + ' | Peserta: ' + (st.participants || 0));
  return { ok: true, message: 'Online', stats: st };
}

function recordFail_(raw, message) {
  raw.lastOk = false; raw.failCount = Number(raw.failCount || 0) + 1;
  raw.level = 'down'; raw.lastCheckAt = nowStr_();
  raw.warningsJson = JSON.stringify([message]);
  raw.updatedAt = nowStr_();
  writeRecord_(CC_CONFIG.SHEET_CLIENTS, CLIENT_HEADERS, raw);
  appendLog_(raw.name, 'PING_FAIL', message);
  return { ok: false, message: message };
}

function checkMany_(rows) { // paralel dengan fetchAll
  var jobs = [], results = [];
  rows.forEach(function (raw) {
    try { jobs.push({ raw: raw, req: buildRequest_(raw, 'ping', {}) }); }
    catch (e) { results.push({ raw: raw, r: recordFail_(raw, e.message) }); }
  });
  if (jobs.length) {
    var resps = UrlFetchApp.fetchAll(jobs.map(function (j) { return j.req; }));
    jobs.forEach(function (j, i) {
      try { results.push({ raw: j.raw, r: recordOk_(j.raw, parseResponse_(resps[i])) }); }
      catch (e) { results.push({ raw: j.raw, r: recordFail_(j.raw, e.message) }); }
    });
  }
  return results;
}

/* ==================== HYDRATE & DAFTAR ==================== */

function hydrateClient_(raw) {
  var today = todayStr_();
  var stats = parseJsonSafe_(raw.statsJson, { classes: 0, participants: 0, checkedIn: 0, liveCourts: 0, results: 0 });
  var warnings = parseJsonSafe_(raw.warningsJson, []);
  var isWl = raw.whiteLabel === true || String(raw.whiteLabel).toUpperCase() === 'TRUE';
  var lo = String(raw.lastOk).toUpperCase();
  var lastOk = (raw.lastOk === true || lo === 'TRUE') ? true : ((raw.lastOk === false || lo === 'FALSE') ? false : '');

  var evCode = 'UPCOMING', evLabel = 'Terjadwal';
  if (raw.status === 'DONE' || raw.status === 'ARCHIVED') { evCode = 'DONE'; evLabel = 'Selesai'; }
  else if (raw.startDate && today >= raw.startDate && today <= (raw.endDate || raw.startDate)) { evCode = 'LIVE'; evLabel = 'LIVE Hari Ini'; }
  else if (raw.endDate && today > raw.endDate) { evCode = 'ENDED'; evLabel = 'Periode Lewat'; }

  var dyn = warnings.slice();
  if (raw.licenseUntil && today > raw.licenseUntil && ['DONE', 'ARCHIVED'].indexOf(raw.status) < 0) {
    dyn.push('Masa lisensi berakhir pada ' + raw.licenseUntil + ' (client hanya menerima banner pemberitahuan, layanan tidak diputus)');
  }
  if (raw.status === 'SUSPENDED') dyn.push('Lisensi dijeda: client menampilkan banner pemberitahuan (layanan tidak diputus)');

  var level = raw.level || 'idle';
  if (lastOk === false) level = 'down';
  else if (dyn.length > 0) level = 'warn';
  else if (lastOk === true) level = 'ok';

  return {
    _row: raw._row, id: raw.id, name: raw.name, event: raw.event, startDate: raw.startDate, endDate: raw.endDate,
    plan: raw.plan || 'PRO', status: raw.status || 'DRAFT', picName: raw.picName, picWa: raw.picWa,
    googleAccount: raw.googleAccount, scriptUrl: raw.scriptUrl, adminUrl: raw.adminUrl, viewerUrl: raw.viewerUrl, tvUrl: raw.tvUrl,
    payStatus: raw.payStatus || 'Belum bayar', price: Number(String(raw.price || '').replace(/\D/g, '')) || 0,
    licenseUntil: raw.licenseUntil, whiteLabel: isWl, brandName: raw.brandName, brandUrl: raw.brandUrl, brandWa: raw.brandWa,
    notes: raw.notes, lastOk: lastOk, level: level, failCount: Number(raw.failCount || 0), lastVersion: raw.lastVersion,
    lastCheckAt: raw.lastCheckAt, stats: stats, warnings: dyn, eventState: { code: evCode, label: evLabel }
  };
}

function detectAccountConflicts_(clients) {
  var active = clients.filter(function (c) { return c.status !== 'ARCHIVED' && c.status !== 'DONE' && c.startDate; });
  var out = [];
  for (var i = 0; i < active.length; i++) {
    for (var j = i + 1; j < active.length; j++) {
      var a = active[i], b = active[j];
      var aEnd = a.endDate || a.startDate, bEnd = b.endDate || b.startDate;
      if (!(a.startDate <= bEnd && b.startDate <= aEnd)) continue;
      var sameMail = a.googleAccount && b.googleAccount && String(a.googleAccount).toLowerCase() === String(b.googleAccount).toLowerCase();
      var sameHash = a.stats && b.stats && a.stats.ownerHash && a.stats.ownerHash === b.stats.ownerHash;
      if (sameMail || sameHash) out.push({ sameAccount: true, a: a.name, b: b.name, account: a.googleAccount || '' });
    }
  }
  return out;
}

/* ==================== API (hanya lewat ccDispatch) ==================== */

var API_ = {};

API_.ccListClients = function () {
  var brand = getGlobalBrand_();
  var clients = loadClientsRaw_().map(hydrateClient_);
  var leads = readRecords_(CC_CONFIG.SHEET_LEADS, LEAD_HEADERS).filter(function (l) { return l.id; }).reverse();
  var total = 0, pending = 0;
  clients.forEach(function (c) {
    if (c.status === 'ARCHIVED') return;
    if (c.payStatus === 'Lunas') total += c.price; else pending += c.price;
  });
  return {
    clients: clients, leads: leads, conflicts: detectAccountConflicts_(clients), brand: brand,
    latestVersion: brand.latestVersion || CC_CONFIG.LATEST_VERSION, today: todayStr_(),
    finance: { totalRevenue: total, pendingRevenue: pending }
  };
};

API_.ccCheckClient = function (id) {
  var raw = findRawClient_(id);
  try { return recordOk_(raw, callClientScript_(raw, 'ping', {})); }
  catch (e) { return recordFail_(raw, e.message); }
};

API_.ccCheckAll = function () {
  var rows = loadClientsRaw_().filter(function (c) { return c.status !== 'ARCHIVED' && c.scriptUrl; });
  var ok = 0, fail = 0;
  checkMany_(rows).forEach(function (x) { if (x.r.ok) ok++; else fail++; });
  return { ok: ok, fail: fail };
};

API_.ccPushBranding = function (id) {
  var raw = findRawClient_(id), g = getGlobalBrand_();
  var wl = (raw.whiteLabel === true || String(raw.whiteLabel).toUpperCase() === 'TRUE') && raw.brandName;
  var payload = {
    name: wl ? raw.brandName : g.name,
    url: wl ? (raw.brandUrl || '') : g.url,
    wa: wl ? (raw.brandWa || '') : g.wa,
    notice: {
      broadcastActive: !!g.broadcastActive, broadcastText: g.broadcastText || '', maintenance: !!g.maintenanceMode,
      suspended: raw.status === 'SUSPENDED', licenseUntil: raw.licenseUntil || ''
    }
  };
  var res = callClientScript_(raw, 'setBranding', payload);
  props_().setProperty('BFP_' + raw.id, res.fingerprint || '');
  appendLog_(raw.name, 'PUSH_BRANDING', 'Brand: ' + payload.name);
  return { ok: true, brand: payload };
};

API_.ccBroadcastAll = function () {
  var started = Date.now(), ok = 0, fail = 0;
  loadClientsRaw_().forEach(function (c) {
    if (c.status === 'ARCHIVED' || !c.scriptUrl || Date.now() - started > 270000) return;
    try { API_.ccPushBranding(c.id); ok++; } catch (e) { fail++; }
  });
  appendLog_('GLOBAL', 'BROADCAST_ALL', 'Sukses: ' + ok + ', Gagal: ' + fail);
  return { ok: ok, fail: fail };
};

API_.ccBackupNow = function (id) {
  var raw = findRawClient_(id);
  var res = callClientScript_(raw, 'backupNow', {});
  appendLog_(raw.name, 'BACKUP_DRIVE', res.name || '');
  return { ok: true, name: res.name || ('Backup_' + raw.id) };
};

API_.ccIssueReset = function (id) {
  var raw = findRawClient_(id);
  var res = callClientScript_(raw, 'issueResetCode', {});
  appendLog_(raw.name, 'ISSUE_RESET_CODE', 'Kode reset diterbitkan (' + (res.expiresInMinutes || CC_CONFIG.OTP_EXPIRE_MINUTES) + ' menit); kode tidak disimpan');
  return { code: res.code, minutes: res.expiresInMinutes || CC_CONFIG.OTP_EXPIRE_MINUTES };
};

API_.ccExtendLicense = function (id, days) {
  var raw = findRawClient_(id), today = todayStr_();
  var base = (raw.licenseUntil && raw.licenseUntil >= today) ? raw.licenseUntil : today;
  var p = base.split('-');
  var dt = new Date(Number(p[0]), Number(p[1]) - 1, Number(p[2]));
  dt.setDate(dt.getDate() + Number(days || 1));
  raw.licenseUntil = Utilities.formatDate(dt, 'Asia/Jakarta', 'yyyy-MM-dd');
  if (raw.status === 'DRAFT' || raw.status === 'GRACE') raw.status = 'ACTIVE';
  raw.updatedAt = nowStr_();
  writeRecord_(CC_CONFIG.SHEET_CLIENTS, CLIENT_HEADERS, raw);
  appendLog_(raw.name, 'EXTEND_LICENSE', '+' + days + ' hari -> ' + raw.licenseUntil);
  if (raw.scriptUrl) { try { API_.ccPushBranding(id); } catch (e) {} }
  return { licenseUntil: raw.licenseUntil };
};

API_.ccToggleSuspend = function (id, suspend) {
  var raw = findRawClient_(id);
  raw.status = suspend ? 'SUSPENDED' : 'ACTIVE';
  raw.updatedAt = nowStr_();
  writeRecord_(CC_CONFIG.SHEET_CLIENTS, CLIENT_HEADERS, raw);
  appendLog_(raw.name, suspend ? 'LICENSE_PAUSED' : 'LICENSE_RESUMED', 'Status -> ' + raw.status + ' (hanya banner, layanan tidak diputus)');
  if (raw.scriptUrl) { try { API_.ccPushBranding(id); } catch (e) {} }
  return { ok: true, status: raw.status };
};

API_.ccGetOnboarding = function (id) {
  var raw = findRawClient_(id);
  if (!getSecret_(raw.id)) setSecret_(raw.id, genSecret_());
  appendLog_(raw.name, 'VIEW_SECRET', 'Kunci pemantauan ditampilkan');
  return { client: hydrateClient_(raw), global: getGlobalBrand_(), secret: getSecret_(raw.id) };
};

API_.ccRotateSecret = function (id) {
  var raw = findRawClient_(id);
  var s = genSecret_();
  setSecret_(raw.id, s);
  props_().deleteProperty('BFP_' + raw.id);
  appendLog_(raw.name, 'ROTATE_SECRET', 'CC_SECRET diperbarui (client harus memperbarui Script Property)');
  return { secret: s };
};

API_.ccSupportSummary = function (id) {
  var c = hydrateClient_(findRawClient_(id)), st = c.stats || {}, bk = st.backup || {};
  var reg = st.registrations || {};
  return [
    '=== SATSET TECH SUPPORT SUMMARY ===',
    'Client      : ' + c.name + ' (' + c.id + ')',
    'Turnamen    : ' + (c.event || '-'),
    'Jadwal      : ' + (c.startDate || '?') + ' s/d ' + (c.endDate || '?'),
    'Paket/Status: ' + c.plan + ' / ' + c.status + ' (' + c.payStatus + ')',
    'Lisensi s/d : ' + (c.licenseUntil || '-'),
    'Akun Google : ' + (c.googleAccount || '-'),
    'Versi Code  : v' + (c.lastVersion || '?') + ' (Cek: ' + (c.lastCheckAt || '-') + ')',
    'Statistik   : ' + (st.classes || 0) + ' Kelas | ' + (st.participants || 0) + ' Peserta | ' + (st.checkedIn || 0) + ' Hadir | ' + (st.results || 0) + ' Hasil | ' + (st.liveCourts || 0) + ' Court live',
    'Pendaftaran : ' + (st.regOpen || '-') + ' (pending ' + (reg.pending || 0) + ', disetujui ' + (reg.approved || 0) + ', ditolak ' + (reg.rejected || 0) + ')',
    'Sinkron     : ' + (st.lastWriteAt || '-') + ' (' + (st.lastWriteAction || '-') + ')',
    'Password    : ' + (st.usingDefaults ? 'MASIH BAWAAN' : 'sudah diganti'),
    'Backup      : ' + (bk.triggerInstalled ? 'aktif' : 'belum dipasang') + ' | terakhir ' + (bk.lastAt || '-'),
    'Peringatan  : ' + ((c.warnings || []).join('; ') || 'tidak ada'),
    'Admin URL   : ' + (c.adminUrl || '-'),
    'Viewer URL  : ' + (c.viewerUrl || '-'),
    'TV URL      : ' + (c.tvUrl || '-')
  ].join('\n');
};

API_.ccSaveClient = function (o) {
  if (!o || !String(o.name || '').trim()) throw new Error('Nama penyelenggara / klub wajib diisi.');
  if (o.scriptUrl && String(o.scriptUrl).trim() && !validScriptUrl_(String(o.scriptUrl).trim())) {
    throw new Error('URL Apps Script harus berbentuk https://script.google.com/macros/s/.../exec');
  }
  var isNew = !o.id;
  var raw = isNew ? { id: genId_('CL'), lastOk: '', level: 'idle', failCount: 0, createdAt: nowStr_() } : findRawClient_(o.id);
  ['name', 'event', 'startDate', 'endDate', 'plan', 'status', 'picName', 'picWa', 'googleAccount', 'scriptUrl', 'adminUrl',
   'viewerUrl', 'tvUrl', 'payStatus', 'price', 'licenseUntil', 'brandName', 'brandUrl', 'brandWa', 'notes'].forEach(function (k) {
    raw[k] = o[k] !== undefined ? String(o[k]).trim() : (raw[k] || '');
  });
  if (!raw.status) raw.status = 'DRAFT';
  raw.whiteLabel = Boolean(o.whiteLabel);
  raw.updatedAt = nowStr_();
  var secret = '';
  if (isNew) { secret = genSecret_(); setSecret_(raw.id, secret); }
  writeRecord_(CC_CONFIG.SHEET_CLIENTS, CLIENT_HEADERS, raw);
  appendLog_(raw.name, isNew ? 'CREATE_CLIENT' : 'UPDATE_CLIENT', 'Paket: ' + raw.plan + ' | Status: ' + raw.status);
  return { id: raw.id, secret: secret };
};

API_.ccArchiveClient = function (id) {
  var raw = findRawClient_(id);
  raw.status = 'ARCHIVED'; raw.updatedAt = nowStr_();
  writeRecord_(CC_CONFIG.SHEET_CLIENTS, CLIENT_HEADERS, raw);
  appendLog_(raw.name, 'ARCHIVE_CLIENT', 'Client dipindahkan ke arsip');
  return { ok: true };
};

API_.ccSaveSettings = function (cfg) {
  var cur = getGlobalBrand_();
  var next = {
    name: String(cfg.name || cur.name || 'SATSET TECH').trim(),
    latestVersion: String(cfg.latestVersion || cur.latestVersion || CC_CONFIG.LATEST_VERSION).trim(),
    url: String(cfg.url || '').trim(), wa: String(cfg.wa || '').trim(), guideUrl: String(cfg.guideUrl || '').trim(),
    broadcastActive: Boolean(cfg.broadcastActive), broadcastText: String(cfg.broadcastText || '').trim().slice(0, 300),
    maintenanceMode: Boolean(cfg.maintenanceMode)
  };
  props_().setProperty('CC_GLOBAL_BRAND', JSON.stringify(next));
  appendLog_('GLOBAL', 'UPDATE_SETTINGS', 'Versi target v' + next.latestVersion + (next.maintenanceMode ? ' [BANNER PEMELIHARAAN ON]' : ''));
  return { ok: true, brand: next };
};

API_.ccChangePassphrase = function (oldPass, newPass) {
  if (!safeEquals_(hashPass_(String(oldPass || '')), props_().getProperty('CC_PASS_HASH') || '')) throw new Error('Kata sandi lama salah.');
  newPass = String(newPass || '');
  if (newPass.length < CC_CONFIG.MIN_PASS_LEN) throw new Error('Kata sandi baru minimal ' + CC_CONFIG.MIN_PASS_LEN + ' karakter.');
  props_().setProperty('CC_PASS_HASH', hashPass_(newPass));
  appendLog_('SYSTEM', 'CHANGE_PASSPHRASE', 'Kata sandi Control Center diganti');
  return { ok: true };
};

API_.ccGetLog = function (clientFilter, limit) {
  var rows = readRecords_(CC_CONFIG.SHEET_LOG, LOG_HEADERS);
  if (clientFilter) rows = rows.filter(function (r) { return r.client === clientFilter; });
  return rows.slice(0, Number(limit || 100));
};

/* ==================== LEADS ==================== */

// Public: dipanggil dari promotion.html. Dibatasi dan disanitasi.
function submitLead_(p) {
  p = p || {};
  if (String(p.website || p.hp || '').trim()) return { ok: true }; // honeypot: bot mengisi kolom tersembunyi
  var cache = CacheService.getScriptCache();
  var n = Number(cache.get('lead_h') || 0);
  if (n >= 30) throw new Error('Terlalu banyak permintaan. Coba lagi nanti.');
  cache.put('lead_h', String(n + 1), 3600);
  var cut = function (v, len) { return String(v == null ? '' : v).replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, len); };
  var wa = cut(p.picWa || p.wa, 20).replace(/[^\d+]/g, '');
  var pic = cut(p.picName || p.pic, 80);
  if (!wa && !pic) throw new Error('Nama atau nomor WhatsApp wajib diisi.');
  var perWaKey = 'lead_wa_' + wa, perWa = Number(cache.get(perWaKey) || 0);
  if (wa && perWa >= 5) throw new Error('Permintaan dari nomor ini sudah diterima. Kami akan menghubungi Anda.');
  if (wa) cache.put(perWaKey, String(perWa + 1), 21600);
  var lead = {
    id: genId_('LD'), name: cut(p.name || p.club || 'Calon Penyelenggara', 100), event: cut(p.event, 120),
    eventDate: cut(p.eventDate || p.date, 40), plan: cut(p.plan || 'PRO', 30), picName: pic, picWa: wa,
    notes: cut(p.notes, 500), status: 'NEW', createdAt: nowStr_()
  };
  var lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try { writeRecord_(CC_CONFIG.SHEET_LEADS, LEAD_HEADERS, lead); appendLog_(lead.name, 'NEW_LEAD', 'Paket: ' + lead.plan); }
  finally { try { lock.releaseLock(); } catch (e) {} }
  try {
    var owner = props_().getProperty('OWNER_EMAIL');
    if (owner) MailApp.sendEmail(owner, '[SATSET] Lead baru: ' + lead.name, 'Nama: ' + lead.name + '\nEvent: ' + lead.event + ' (' + lead.eventDate + ')\nPaket: ' + lead.plan + '\nPIC: ' + lead.picName + '\nWA: ' + lead.picWa + '\nCatatan: ' + lead.notes);
  } catch (e) {}
  return { ok: true, id: lead.id };
}

API_.ccConvertLeadToClient = function (leadId) {
  var target = null;
  readRecords_(CC_CONFIG.SHEET_LEADS, LEAD_HEADERS).forEach(function (l) { if (l.id === leadId) target = l; });
  if (!target) throw new Error('Lead tidak ditemukan');
  var created = API_.ccSaveClient({
    name: target.name, event: target.event, startDate: target.eventDate, endDate: target.eventDate, plan: target.plan || 'PRO',
    status: 'DRAFT', picName: target.picName, picWa: target.picWa, payStatus: 'Belum bayar', notes: target.notes
  });
  target.status = 'CONVERTED';
  writeRecord_(CC_CONFIG.SHEET_LEADS, LEAD_HEADERS, target);
  appendLog_(target.name, 'CONVERT_LEAD', 'Lead ' + leadId + ' -> Client ' + created.id);
  return { id: created.id };
};

API_.ccUpdateLeadStatus = function (leadId, status, notes) {
  var leads = readRecords_(CC_CONFIG.SHEET_LEADS, LEAD_HEADERS);
  for (var i = 0; i < leads.length; i++) {
    if (leads[i].id === leadId) {
      leads[i].status = String(status || '').slice(0, 20);
      if (notes) leads[i].notes = String(notes).slice(0, 500);
      writeRecord_(CC_CONFIG.SHEET_LEADS, LEAD_HEADERS, leads[i]);
      appendLog_(leads[i].name, 'LEAD_' + leads[i].status, leadId);
      return { ok: true };
    }
  }
  throw new Error('Lead tidak ditemukan');
};

/* ==================== PEMANTAUAN OTOMATIS (TRIGGER 10 MENIT) ==================== */

function ccInstallAutoMonitorTrigger() {
  assertEditorRun_();
  ScriptApp.getProjectTriggers().forEach(function (t) { if (t.getHandlerFunction() === 'ccAutoMonitor') ScriptApp.deleteTrigger(t); });
  ScriptApp.newTrigger('ccAutoMonitor').timeBased().everyMinutes(10).create();
  appendLog_('SYSTEM', 'INSTALL_TRIGGER', 'Auto-Monitor 10 menit diaktifkan');
  return 'Pemantauan otomatis aktif (tiap 10 menit).';
}

// Hanya jalan jika dipicu trigger terjadwal (bukan dipanggil bebas dari luar)
function ccAutoMonitor(e) {
  if (!e || !e.triggerUid) return;
  var lock = LockService.getScriptLock();
  try { lock.waitLock(20000); } catch (x) { return; }
  try {
    var today = todayStr_(), owner = props_().getProperty('OWNER_EMAIL');
    var rows = loadClientsRaw_().filter(function (c) {
      if (['ACTIVE', 'TRIAL', 'GRACE'].indexOf(c.status) < 0 || !c.scriptUrl) return false;
      var near = eventPhase_(c, today).near;
      var last = c.lastCheckAt ? Date.parse(String(c.lastCheckAt).replace(' ', 'T') + '+07:00') : 0;
      return near || (Date.now() - last) > 6 * 3600 * 1000;
    });
    checkMany_(rows).forEach(function (x) {
      var c = x.raw;
      if (!x.r.ok && Number(c.failCount) >= 2 && owner && eventPhase_(c, today).near && !props_().getProperty('ALERT_' + c.id)) {
        try {
          MailApp.sendEmail(owner, '[SATSET] ' + c.name + ' tidak merespons', 'Skrip client "' + c.name + '" gagal merespons ' + c.failCount + ' kali berturut-turut saat event (' + (c.event || '-') + ').\nDetail: ' + x.r.message);
          props_().setProperty('ALERT_' + c.id, nowStr_());
          appendLog_(c.name, 'ALERT_EMAIL', 'Email peringatan terkirim');
        } catch (err) {}
      }
    });
  } finally { try { lock.releaseLock(); } catch (x) {} }
}
