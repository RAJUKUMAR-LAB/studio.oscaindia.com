/*************************************************************************
 * 0. HIGH-SECURITY CRYPTO & PASSWORD GATES (ADMIN + LEADER PORTAL)
 *************************************************************************/
const ADMIN_ACCESS_PASSWORD_CUSTOM = "";
// SHA-256 digest of default Admin passcode (no plaintext default stored)
const ADMIN_ACCESS_PASSWORD_HASH = "5ee778fd946d6229016677835e5670e26a5b4e3a3c22d710c306731fdbe380b0";
const ADMIN_SESSION_IDLE_MS = 30 * 60 * 1000;
const AUTH_MAX_FAILED_ATTEMPTS = 3;
const ADMIN_BASE_LOCK_MS = 60 * 60 * 1000; // 1 hour on 3rd failed attempt
const ADMIN_ESCALATION_MULTIPLIER = 3; // 3x per attempt/round after 3 attempts exhausted
const ADMIN_MAX_STRIKES = 8;
const ADMIN_SEC_STORAGE_KEY = "osca_admin_sec_v2";
const ADMIN_SEC_COOKIE_NAME = "osca_adm_lk";
const ADMIN_SEC_CACHE_NAME = "osca-sec-guard-v1";
const ADMIN_SEC_CACHE_PATH = "/__osca_admin_sec_guard_v2__";
const ADMIN_ACTIVE_WIN_KEY = "osca_admin_active_win_v1";
function sha256Hex(str) { const bytes = new TextEncoder().encode(String(str || ""));
const K = [
0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,];
const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,];
const l = bytes.length;
const bitLen = l * 8;
const paddedLen = Math.ceil((l + 9) / 64) * 64;
const buf = new Uint8Array(paddedLen);
buf.set(bytes);
buf[l] = 0x80;
const view = new DataView(buf.buffer);
view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
view.setUint32(paddedLen - 4, bitLen >>> 0, false);
const w = new Uint32Array(64);
for (let i = 0; i < paddedLen; i += 64) { for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4, false);
for (let t = 16; t < 64; t++) { const s0 = ((w[t - 15] >>> 7) | (w[t - 15] << 25)) ^ ((w[t - 15] >>> 18) | (w[t - 15] << 14)) ^ (w[t - 15] >>> 3);
const s1 = ((w[t - 2] >>> 17) | (w[t - 2] << 15)) ^ ((w[t - 2] >>> 19) | (w[t - 2] << 13)) ^ (w[t - 2] >>> 10);
w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
}
let [a, b, c, d, e, f, g, h] = H;
for (let t = 0; t < 64; t++) { const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
const ch = (e & f) ^ (~e & g);
const temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
const maj = (a & b) ^ (a & c) ^ (b & c);
const temp2 = (S0 + maj) >>> 0;
h = g;
g = f;
f = e;
e = (d + temp1) >>> 0;
d = c;
c = b;
b = a;
a = (temp1 + temp2) >>> 0;
}
H[0] = (H[0] + a) >>> 0;
H[1] = (H[1] + b) >>> 0;
H[2] = (H[2] + c) >>> 0;
H[3] = (H[3] + d) >>> 0;
H[4] = (H[4] + e) >>> 0;
H[5] = (H[5] + f) >>> 0;
H[6] = (H[6] + g) >>> 0;
H[7] = (H[7] + h) >>> 0;
}
return H.map((x) => x.toString(16).padStart(8, "0")).join("");
}
function constantTimeEqual(a, b) {
  const s1 = String(a ?? "");
  const s2 = String(b ?? "");
  let diff = s1.length ^ s2.length;
  const maxLen = Math.max(s1.length, s2.length);
  for (let i = 0; i < maxLen; i++) {
    diff |= ((i < s1.length ? s1.charCodeAt(i) : 0) ^ (i < s2.length ? s2.charCodeAt(i) : 0));
  }
  return diff === 0;
}
function sha256RawBytes(inputStr) { const hex = sha256Hex(String(inputStr || ""));
const out = new Uint8Array(32);
for (let i = 0; i < 32; i++) { out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16) || 0;
}
return out;
}
const LEADER_LINK_CIPHER_KEY = "OSCA_INDIA_E2_LINK_AEAD_KEY_2026_V2";
const LEADER_TOKEN_PREFIX = "E2";
const B64U_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function bytesToBase64Url(bytes) { let out = "";
let i = 0;
while (i < bytes.length) { const b0 = bytes[i++] & 0xff;
const has1 = i < bytes.length;
const b1 = has1 ? (bytes[i++] & 0xff) : 0;
const has2 = i < bytes.length;
const b2 = has2 ? (bytes[i++] & 0xff) : 0;
const trip = (b0 << 16) | (b1 << 8) | b2;
out += B64U_ALPHABET[(trip >> 18) & 63];
out += B64U_ALPHABET[(trip >> 12) & 63];
if (has1) out += B64U_ALPHABET[(trip >> 6) & 63];
if (has2) out += B64U_ALPHABET[trip & 63];
}
return out;
}
function base64UrlToBytes(str) { const s = String(str || "");
if (!s || !/^[A-Za-z0-9_-]+$/.test(s) || (s.length % 4) === 1) return null;
const out = [];
let i = 0;
while (i < s.length) { const c0 = B64U_ALPHABET.indexOf(s[i++]);
const c1 = B64U_ALPHABET.indexOf(s[i++]);
const has2 = i < s.length;
const c2 = has2 ? B64U_ALPHABET.indexOf(s[i++]) : 0;
const has3 = i < s.length;
const c3 = has3 ? B64U_ALPHABET.indexOf(s[i++]) : 0;
if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) return null;
const trip = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
out.push((trip >> 16) & 0xff);
if (has2) out.push((trip >> 8) & 0xff);
if (has3) out.push(trip & 0xff);
}
return new Uint8Array(out);
}
function generateRandomBase64UrlToken(byteLen = 16) { const buf = new Uint8Array(byteLen);
if (typeof crypto !== "undefined" && crypto.getRandomValues) { crypto.getRandomValues(buf);
} else { for (let i = 0; i < byteLen; i++) buf[i] = Math.floor(Math.random() * 256);
}
return bytesToBase64Url(buf);
}
function isEncryptedLeaderToken(rawVal) { const s = String(rawVal || "").trim();
return /^4[A-Za-z0-9_-]{14}$/.test(s) || /^3[A-Za-z0-9_-]{22}$/.test(s) || /^E2[A-Za-z0-9_-]{24,128}$/.test(s);
}
function ensureLeaderShareSecret(leader) { if (!leader || leader.isDeleted) return "";
if (!leader.shareSecret || !/^[A-Za-z0-9_-]{10,64}$/.test(String(leader.shareSecret))) { leader.shareSecret = generateRandomBase64UrlToken(7);
}
if (!leader.shareSalt || !/^[A-Za-z0-9_-]{3,12}$/.test(String(leader.shareSalt))) { leader.shareSalt = generateRandomBase64UrlToken(2);
}
if (leader.lastLinkedName === undefined) {
const rawNm = String(leader.name || "").trim();
leader.lastLinkedName = /^Leader\s*#?\d*$/i.test(rawNm) ? "" : rawNm;
}
return leader.shareSecret;
}
function updateLeaderLiveLinkDom(leader, precomputedTok = null) {
if (!leader) return "";
const tok = precomputedTok || encryptLeaderLinkToken(leader);
document.querySelectorAll(`[data-leader-link-preview="${leader.id}"]`).forEach((el) => {
el.textContent = tok ? `?l=${tok}` : "Reset";
el.classList.remove("text-cyan-300");
el.classList.add("text-emerald-300");
});
if (typeof activeShareLeaderId !== "undefined" && activeShareLeaderId === leader.id) {
const linkVal = getPermanentLeaderLink(leader.id);
const linkEl = document.getElementById("share-link-input");
if (linkEl && linkEl.value !== linkVal) linkEl.value = linkVal;
const syncedMsg = syncShareMessageLinkLine(leader, linkVal);
updateShareWhatsAppHref(leader, linkVal, syncedMsg);
}
return tok;
}
const volatileClientAuthMap = new Map();
const CLIENT_LAST_TOKEN_LS_KEY = "osca_client_last_token_v1";
const CLIENT_LAST_DATE_LS_KEY = "osca_client_last_date_v1";
const CLIENT_NAME_HINT_PREFIX = "osca_client_name_hint_t_";
const CLIENT_PHOTO_HINT_PREFIX = "osca_client_photo_hint_t_";
const PWA_INSTALLED_LS_KEY = "osca_pwa_installed_v1";
const PWA_POPUP_SEEN_LS_KEY = "osca_pwa_popup_seen_v1";
const PWA_DECLINED_TOKEN_PREFIX = "osca_pwa_declined_";
let deferredPwaInstallPrompt = null;
function setVolatileClientAuth(leaderId, expectedHash) {
  const idStr = String(leaderId || "").replace(/^leader_/i, "").trim();
  if (!idStr) return;
  if (expectedHash) volatileClientAuthMap.set(idStr, String(expectedHash));
  else volatileClientAuthMap.delete(idStr);
}
function getVolatileClientAuth(leaderId) {
  const idStr = String(leaderId || "").replace(/^leader_/i, "").trim();
  return idStr ? (volatileClientAuthMap.get(idStr) || "") : "";
}
function clearVolatileClientAuth(leaderId = null) {
  if (!leaderId) { volatileClientAuthMap.clear(); }
  else { volatileClientAuthMap.delete(String(leaderId).replace(/^leader_/i, "").trim()); }
  try {
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const k = sessionStorage.key(i);
      if (k && k.startsWith("osca_client_auth_") && (!leaderId || k === `osca_client_auth_${leaderId}`)) {
        sessionStorage.removeItem(k);
      }
    }
  } catch (_) {}
}
function rotateLeaderTokenInPlace(leader, reasonName = null) {
if (!leader || isLeaderMarkedDeleted(leader)) return "";
clearVolatileClientAuth(leader.id);
leader.shareSecret = generateRandomBase64UrlToken(7);
leader.shareSalt = generateRandomBase64UrlToken(2);
leader.customShareLink = "";
if (reasonName !== null) leader.lastLinkedName = String(reasonName).trim();
const tok = encryptLeaderLinkToken(leader);
updateLeaderLiveLinkDom(leader, tok);
return tok;
}
function rotateLeaderShareCredentials(leader, reasonName = null) {
return rotateLeaderTokenInPlace(leader, reasonName);
}
function syncLeaderTokenIfNameChanged(leader, newRawName) {
if (!leader || isLeaderMarkedDeleted(leader)) return false;
const s = String(newRawName ?? "").trim();
const normNew = /^Leader\s*#?\d*$/i.test(s) ? "" : s;
const prevRaw = String(leader.lastLinkedName ?? "").trim();
const normPrev = /^Leader\s*#?\d*$/i.test(prevRaw) ? "" : prevRaw;
if (!leader.shareSecret || !leader.shareSalt) {
ensureLeaderShareSecret(leader);
leader.lastLinkedName = normNew;
updateLeaderLiveLinkDom(leader, encryptLeaderLinkToken(leader));
return false;
}
if (normNew !== normPrev) {
rotateLeaderTokenInPlace(leader, normNew);
return true;
}
return false;
}
function ensureAllAdminShareSecrets() { if (!isAdminUnlocked()) return false;
let updated = false;
(appState.leaders || []).forEach((l) => { if (!l || l.isDeleted) return;
if (!l.shareSecret || !l.shareSalt || !/^[A-Za-z0-9_-]{10,64}$/.test(String(l.shareSecret)) || !/^[A-Za-z0-9_-]{3,12}$/.test(String(l.shareSalt))) { ensureLeaderShareSecret(l);
updated = true;
}
});
return updated;
}
function leaderSecretMatchesDecoded(storedSecret, decodedTok) { if (!storedSecret || !decodedTok || !decodedTok.secret) return false;
if (constantTimeEqual(String(storedSecret), String(decodedTok.secret))) return true;
if (decodedTok.version === 4) { const rawSec4 = base64UrlToBytes(storedSecret);
if (!rawSec4 || rawSec4.length < 4) return false;
return constantTimeEqual(bytesToBase64Url(rawSec4.slice(0, 4)), String(decodedTok.secret));
}
if (decodedTok.version === 3) { const rawSec = base64UrlToBytes(storedSecret);
if (!rawSec || rawSec.length < 7) return false;
return constantTimeEqual(bytesToBase64Url(rawSec.slice(0, 7)), String(decodedTok.secret));
}
return false;
}
function encryptLeaderLinkToken(leader) { if (!leader || leader.isDeleted) return "";
ensureLeaderShareSecret(leader);
const num = parseInt(String(leader.number || leader.id || "0"), 10) || 0;
if (!num || num < 1 || !leader.shareSecret) return "";
const rawSec = base64UrlToBytes(leader.shareSecret);
const rawSalt = base64UrlToBytes(leader.shareSalt);
if (!rawSec || rawSec.length < 4 || !rawSalt || rawSalt.length < 1) return "";
if (num <= 65535) {
const saltByte = rawSalt.slice(0, 1);
const saltB64 = bytesToBase64Url(saltByte);
const sec4 = rawSec.slice(0, 4);
const plain4 = new Uint8Array(6);
plain4[0] = (num >> 8) & 0xff;
plain4[1] = num & 0xff;
plain4.set(sec4, 2);
const mask4 = sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|v4e|${saltB64}`);
const cipher4 = new Uint8Array(6);
for (let i = 0; i < 6; i++) cipher4[i] = (plain4[i] ^ mask4[i]) & 0xff;
const mac4 = sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|v4m|${saltB64}|${bytesToBase64Url(cipher4)}`).slice(0, 3);
const pkt4 = new Uint8Array(10);
pkt4.set(saltByte, 0);
pkt4.set(mac4, 1);
pkt4.set(cipher4, 4);
return `4${bytesToBase64Url(pkt4)}`;
}
if (rawSec.length < 7 || rawSalt.length < 2) return "";
const saltBytes = rawSalt.slice(0, 2);
const saltB64 = bytesToBase64Url(saltBytes);
const sec7 = rawSec.slice(0, 7);
const plain = new Uint8Array(10);
plain[0] = (num >> 16) & 0xff;
plain[1] = (num >> 8) & 0xff;
plain[2] = num & 0xff;
plain.set(sec7, 3);
const mask = sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|v3e|${saltB64}`);
const cipher = new Uint8Array(10);
for (let i = 0; i < 10; i++) cipher[i] = (plain[i] ^ mask[i]) & 0xff;
const macTag = sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|v3m|${saltB64}|${bytesToBase64Url(cipher)}`).slice(0, 4);
const pkt = new Uint8Array(16);
pkt.set(saltBytes, 0);
pkt.set(macTag, 2);
pkt.set(cipher, 6);
return `3${bytesToBase64Url(pkt)}`;
}
function decryptEncryptedLeaderToken(rawToken) { const tok = String(rawToken || "").trim();
if (/^4[A-Za-z0-9_-]{14}$/.test(tok)) { const pkt4 = base64UrlToBytes(tok.slice(1));
if (!pkt4 || pkt4.length !== 10 || bytesToBase64Url(pkt4) !== tok.slice(1)) return null;
const saltBytes4 = pkt4.slice(0, 1);
const saltB644 = bytesToBase64Url(saltBytes4);
const macGot4 = pkt4.slice(1, 4);
const cipher4 = pkt4.slice(4, 10);
const expMac4 = sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|v4m|${saltB644}|${bytesToBase64Url(cipher4)}`).slice(0, 3);
let diff4 = 0;
for (let k = 0; k < 3; k++) diff4 |= macGot4[k] ^ expMac4[k];
if (diff4 !== 0) return null;
const mask4 = sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|v4e|${saltB644}`);
const plain4 = new Uint8Array(6);
for (let i = 0; i < 6; i++) plain4[i] = (cipher4[i] ^ mask4[i]) & 0xff;
const num4 = (plain4[0] << 8) | plain4[1];
if (!num4 || num4 < 1) return null;
const sec4 = bytesToBase64Url(plain4.slice(2, 6));
return { version: 4, id: String(num4), number: num4, secret: sec4, token: tok };
}
if (/^3[A-Za-z0-9_-]{22}$/.test(tok)) { const pkt = base64UrlToBytes(tok.slice(1));
if (!pkt || pkt.length !== 16 || bytesToBase64Url(pkt) !== tok.slice(1)) return null;
const saltBytes = pkt.slice(0, 2);
const saltB64 = bytesToBase64Url(saltBytes);
const macGot = pkt.slice(2, 6);
const cipher = pkt.slice(6, 16);
const expMac = sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|v3m|${saltB64}|${bytesToBase64Url(cipher)}`).slice(0, 4);
let diff3 = 0;
for (let k = 0; k < 4; k++) diff3 |= macGot[k] ^ expMac[k];
if (diff3 !== 0) return null;
const mask = sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|v3e|${saltB64}`);
const plain = new Uint8Array(10);
for (let i = 0; i < 10; i++) plain[i] = (cipher[i] ^ mask[i]) & 0xff;
const num = (plain[0] << 16) | (plain[1] << 8) | plain[2];
if (!num || num < 1) return null;
const sec7 = bytesToBase64Url(plain.slice(3, 10));
return { version: 3, id: String(num), number: num, secret: sec7, token: tok };
}
if (!/^E2[A-Za-z0-9_-]{24,128}$/.test(tok)) return null;
const salt = tok.slice(2, 10);
const macGot = tok.slice(10, 26);
const cipherB64 = tok.slice(26);
const expectedMac = bytesToBase64Url(sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|mac|${salt}|${cipherB64}`).slice(0, 12),);
if (macGot.length !== expectedMac.length) return null;
let diff = 0;
for (let k = 0; k < macGot.length; k++) { diff |= macGot.charCodeAt(k) ^ expectedMac.charCodeAt(k);
}
if (diff !== 0) return null;
const cipherBytes = base64UrlToBytes(cipherB64);
if (!cipherBytes || cipherBytes.length < 16) return null;
let plainStr = "";
let blockIdx = -1;
let blockBytes = null;
for (let i = 0; i < cipherBytes.length; i++) { const bi = Math.floor(i / 32);
if (bi !== blockIdx) { blockIdx = bi;
blockBytes = sha256RawBytes(`${LEADER_LINK_CIPHER_KEY}|enc|${salt}|${bi}`);
}
plainStr += String.fromCharCode((cipherBytes[i] ^ blockBytes[i % 32]) & 0xff);
}
const parsed = plainStr.match(/^(\d{1,6})\|([A-Za-z0-9_-]{10,64})$/);
if (!parsed) return null;
const num = parseInt(parsed[1], 10);
if (!num || num < 1) return null;
return { version: 2, id: String(num), number: num, secret: parsed[2], token: tok };
}
const ADMIN_SEC_CFG_LS_KEY = "osca_admin_sec_cfg_v1";
function isLocalDevEnvironment() {
  return typeof window !== "undefined" && /^(127\.0\.0\.1|localhost)$/i.test(window.location.hostname || "");
}
function getDefaultAdminSecurityConfig() {
  return {
    passwordHash: ADMIN_ACCESS_PASSWORD_HASH,
    passwordMode: "pin6",
    strictReauthOnRefresh: true,
    bruteForceLockEnabled: true,
    maxFailedAttempts: 3,
    baseLockMinutes: 60,
    idleAutoLockEnabled: true,
    idleTimeoutMinutes: 30,
    mediaCopyShieldEnabled: true,
    showLockPolicySubtitle: true,
    updatedAt: 0,
  };
}
function normalizeAdminSecurityConfig(raw) {
  const def = getDefaultAdminSecurityConfig();
  if (!raw || typeof raw !== "object") return def;
  const h = String(raw.passwordHash || "").trim().toLowerCase();
  const mode = ["pin6", "alnum", "strong"].includes(String(raw.passwordMode || ""))
    ? String(raw.passwordMode)
    : def.passwordMode;
  const maxAtt = Number(raw.maxFailedAttempts) === 5 ? 5 : 3;
  const baseMin = Number(raw.baseLockMinutes) === 30 ? 30 : 60;
  const idleMin = [15, 30, 60].includes(Number(raw.idleTimeoutMinutes)) ? Number(raw.idleTimeoutMinutes) : 30;
  return {
    passwordHash: /^[a-f0-9]{64}$/.test(h) ? h : def.passwordHash,
    passwordMode: mode,
    strictReauthOnRefresh: raw.strictReauthOnRefresh !== false,
    bruteForceLockEnabled: raw.bruteForceLockEnabled !== false,
    maxFailedAttempts: maxAtt,
    baseLockMinutes: baseMin,
    idleAutoLockEnabled: raw.idleAutoLockEnabled !== false,
    idleTimeoutMinutes: idleMin,
    mediaCopyShieldEnabled: raw.mediaCopyShieldEnabled !== false,
    showLockPolicySubtitle: raw.showLockPolicySubtitle !== false,
    updatedAt: Number(raw.updatedAt) || 0,
  };
}
function getAdminSecurityConfig() {
  try {
    if (typeof appState !== "undefined" && appState && appState.adminSecurityConfig) {
      return normalizeAdminSecurityConfig(appState.adminSecurityConfig);
    }
  } catch (_) {}
  try {
    const raw = localStorage.getItem(ADMIN_SEC_CFG_LS_KEY);
    if (raw) return normalizeAdminSecurityConfig(JSON.parse(raw));
  } catch (_) {}
  return getDefaultAdminSecurityConfig();
}
function applyAdminSecurityConfigRuntime(cfgInput = null) {
  const cfg = normalizeAdminSecurityConfig(cfgInput || getAdminSecurityConfig());
  try { localStorage.setItem(ADMIN_SEC_CFG_LS_KEY, JSON.stringify(cfg)); } catch (_) {}
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.classList.remove("admin-route-blocked");
    document.documentElement.classList.toggle("osca-media-shield-off", !cfg.mediaCopyShieldEnabled);
  }
  return cfg;
}
function getExpectedAdminPasswordHash() {
  const custom = String(ADMIN_ACCESS_PASSWORD_CUSTOM || "").trim();
  if (custom) return sha256Hex(custom);
  return getAdminSecurityConfig().passwordHash || ADMIN_ACCESS_PASSWORD_HASH;
}
function isTrustedSyncParam(key, val) {
  if (key === "gdrive") return /^(?:https:\/\/script\.google\.com\/(?:a\/[^\/]+\/)?macros\/s\/[A-Za-z0-9_-]+\/exec|http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/[^\s]*)$/i.test(val);
  if (key === "g") return /^[A-Za-z0-9_-]{20,128}$/.test(val);
  return false;
}
let _cachedAdminDeviceFp = "";
function getAdminDeviceFingerprintHash() {
if (_cachedAdminDeviceFp) return _cachedAdminDeviceFp;
try {
const tz = (typeof Intl !== "undefined" && Intl.DateTimeFormat) ? Intl.DateTimeFormat().resolvedOptions().timeZone : "";
const raw = [navigator.userAgent || "", navigator.platform || "", navigator.language || "", screen?.width || 0, screen?.height || 0, screen?.colorDepth || 0, navigator.hardwareConcurrency || 0, navigator.deviceMemory || 0, tz].join("|");
_cachedAdminDeviceFp = sha256Hex(raw).slice(0, 32);
} catch (_) { _cachedAdminDeviceFp = "osca_dev_fallback"; }
return _cachedAdminDeviceFp;
}
const ADMIN_TAB_ID = (() => {
try {
let tid = sessionStorage.getItem("osca_tab_nonce");
if (!tid) { tid = generateRandomBase64UrlToken(6); sessionStorage.setItem("osca_tab_nonce", tid); }
return tid;
} catch (_) { return generateRandomBase64UrlToken(6); }
})();
let adminOtherWindowConflict = false;
const adminSecChannel = (typeof BroadcastChannel !== "undefined") ? new BroadcastChannel("osca_admin_security_bus") : null;
let _memAdminSecGuard = null;
let _adminGuardClearedExplicitly = false;
function pickStrongerGuardRecord(a, b) {
if (!a) return b || { fails: 0, lockUntil: 0, strikes: 0, lockedAt: 0, lastSeenWallTs: 0, deviceFp: "" };
if (!b) return a;
const lockA = Number(a.lockUntil) || 0;
const lockB = Number(b.lockUntil) || 0;
const strA = Number(a.strikes) || 0;
const strB = Number(b.strikes) || 0;
const failA = Number(a.fails) || 0;
const failB = Number(b.fails) || 0;
if (lockB > lockA || (lockB === lockA && strB > strA) || (lockB === lockA && strB === strA && failB > failA)) {
return { ...a, ...b, lockUntil: Math.max(lockA, lockB), strikes: Math.max(strA, strB), lastSeenWallTs: Math.max(Number(a.lastSeenWallTs) || 0, Number(b.lastSeenWallTs) || 0) };
}
return { ...b, ...a, lockUntil: Math.max(lockA, lockB), strikes: Math.max(strA, strB), lastSeenWallTs: Math.max(Number(a.lastSeenWallTs) || 0, Number(b.lastSeenWallTs) || 0) };
}
function readAdminCookieGuard() {
try {
const m = (document.cookie || "").match(/(?:^|;\s*)osca_adm_lk=([^;]+)/);
if (!m) return null;
const parsed = JSON.parse(decodeURIComponent(m[1]));
return parsed && typeof parsed === "object" ? parsed : null;
} catch (_) { return null; }
}
function writeAdminCookieGuard(rec, clearAll = false) {
try {
if (clearAll) {
document.cookie = `${ADMIN_SEC_COOKIE_NAME}=; path=/; max-age=0; SameSite=Lax`;
return;
}
const payload = encodeURIComponent(JSON.stringify({ fails: rec.fails || 0, strikes: rec.strikes || 0, lockUntil: rec.lockUntil || 0, lockedAt: rec.lockedAt || 0, lastSeenWallTs: rec.lastSeenWallTs || 0, deviceFp: rec.deviceFp || "" }));
document.cookie = `${ADMIN_SEC_COOKIE_NAME}=${payload}; path=/; max-age=31536000; SameSite=Lax`;
} catch (_) {}
}
function getAuthGuardState(scope) {
if (scope !== "admin") return { fails: 0, lockUntil: 0, strikes: 0 };
let lsRec = null;
try { lsRec = JSON.parse(localStorage.getItem(ADMIN_SEC_STORAGE_KEY) || "null"); } catch (_) {}
const ckRec = readAdminCookieGuard();
let best = pickStrongerGuardRecord(_memAdminSecGuard, pickStrongerGuardRecord(lsRec, ckRec));
const now = Date.now();
if (best && Number(best.lastSeenWallTs) > now + 15000 && Number(best.lockUntil) > 0) {
const drift = Number(best.lastSeenWallTs) - now;
best = { ...best, lockUntil: Number(best.lockUntil) + drift, lastSeenWallTs: now };
}
_memAdminSecGuard = best;
return best || { fails: 0, lockUntil: 0, strikes: 0, lockedAt: 0, lastSeenWallTs: 0, deviceFp: "" };
}
let _secGuardWriteRev = 0;
let _secGuardWriteQueue = Promise.resolve();
function queueSecStoreOp(opFn) {
const rev = ++_secGuardWriteRev;
_secGuardWriteQueue = _secGuardWriteQueue.then(async () => {
if (rev !== _secGuardWriteRev) return;
try { await opFn(); } catch (_) {}
});
return _secGuardWriteQueue;
}
function persistAdminSecurityGuard(rec, clearAll = false, broadcastIt = true) {
if (clearAll) {
_adminGuardClearedExplicitly = true;
_memAdminSecGuard = { fails: 0, lockUntil: 0, strikes: 0, lockedAt: 0, lastSeenWallTs: 0, deviceFp: "" };
try { localStorage.removeItem(ADMIN_SEC_STORAGE_KEY); } catch (_) {}
writeAdminCookieGuard(null, true);
queueSecStoreOp(async () => {
if (dbInstance) {
await new Promise((res) => {
try {
const tx = dbInstance.transaction([CONFIG_STORE], "readwrite");
tx.objectStore(CONFIG_STORE).delete(ADMIN_SEC_STORAGE_KEY);
tx.oncomplete = tx.onerror = tx.onabort = () => res();
} catch (_) { res(); }
});
}
if (typeof caches !== "undefined") {
const c = await caches.open(ADMIN_SEC_CACHE_NAME);
await c.delete(ADMIN_SEC_CACHE_PATH);
}
});
if (broadcastIt && adminSecChannel) { try { adminSecChannel.postMessage({ type: "ADMIN_LOCK_CLEARED", tabId: ADMIN_TAB_ID }); } catch (_) {} }
if (appState && appState.gdriveUrl) {
fetch(appState.gdriveUrl, { method: "POST", headers: { "Content-Type": "text/plain;charset=utf-8" }, body: JSON.stringify({ action: "saveSecurityLock", deviceFp: getAdminDeviceFingerprintHash(), fails: 0, strikes: 0, lockUntil: 0 }) }).catch(() => {});
}
return;
}
_adminGuardClearedExplicitly = false;
const cleanRec = {
fails: Number(rec.fails) || 0,
strikes: Number(rec.strikes) || 0,
lockUntil: Number(rec.lockUntil) || 0,
lockedAt: Number(rec.lockedAt) || 0,
lastSeenWallTs: Math.max(Date.now(), Number(rec.lastSeenWallTs) || 0),
deviceFp: rec.deviceFp || getAdminDeviceFingerprintHash(),
};
_memAdminSecGuard = cleanRec;
try { localStorage.setItem(ADMIN_SEC_STORAGE_KEY, JSON.stringify(cleanRec)); } catch (_) {}
writeAdminCookieGuard(cleanRec, false);
queueSecStoreOp(async () => {
if (dbInstance) {
await new Promise((res) => {
try {
const tx = dbInstance.transaction([CONFIG_STORE], "readwrite");
tx.objectStore(CONFIG_STORE).put(cleanRec, ADMIN_SEC_STORAGE_KEY);
tx.oncomplete = tx.onerror = tx.onabort = () => res();
} catch (_) { res(); }
});
}
if (typeof caches !== "undefined") {
const c = await caches.open(ADMIN_SEC_CACHE_NAME);
await c.put(ADMIN_SEC_CACHE_PATH, new Response(JSON.stringify(cleanRec), { headers: { "Content-Type": "application/json" } }));
}
});
if (broadcastIt && adminSecChannel) {
try { adminSecChannel.postMessage({ type: "ADMIN_LOCK_SYNC", tabId: ADMIN_TAB_ID, record: cleanRec }); } catch (_) {}
}
if (appState && appState.gdriveUrl && (cleanRec.lockUntil > Date.now() || cleanRec.strikes > 0)) {
fetch(appState.gdriveUrl, { method: "POST", headers: { "Content-Type": "text/plain;charset=utf-8" }, body: JSON.stringify({ action: "saveSecurityLock", ...cleanRec }) }).catch(() => {});
}
}
async function hydrateAdminSecurityGuardDeep() {
if (_adminGuardClearedExplicitly) return;
const found = [];
try {
if (dbInstance) {
const idbRec = await new Promise((res) => {
try {
const tx = dbInstance.transaction([CONFIG_STORE], "readonly");
const req = tx.objectStore(CONFIG_STORE).get(ADMIN_SEC_STORAGE_KEY);
req.onsuccess = () => res(req.result || null);
req.onerror = () => res(null);
} catch (_) { res(null); }
});
if (idbRec) found.push(idbRec);
}
} catch (_) {}
try {
if (typeof caches !== "undefined") {
const c = await caches.open(ADMIN_SEC_CACHE_NAME);
const resp = await c.match(ADMIN_SEC_CACHE_PATH);
if (resp && resp.ok) { const j = await resp.json(); if (j) found.push(j); }
}
} catch (_) {}
if (appState && appState.gdriveUrl && !activeClientLeaderId && !activeShareState) {
try {
const fp = getAdminDeviceFingerprintHash();
const remote = await fetchJsonWithTimeout(`${appState.gdriveUrl}?action=getSecurityLock&fp=${encodeURIComponent(fp)}&t=${Date.now()}`, { cache: "no-store" }, 4000);
if (remote && remote.record && Number(remote.record.lockUntil) > Date.now()) {
found.push({ ...remote.record, deviceFp: fp });
}
} catch (_) {}
}
if (_adminGuardClearedExplicitly || found.length === 0) return;
let merged = getAuthGuardState("admin");
let upgraded = false;
found.forEach((f) => {
const prevL = Number(merged.lockUntil) || 0;
const prevS = Number(merged.strikes) || 0;
const nxt = pickStrongerGuardRecord(merged, f);
if ((Number(nxt.lockUntil) || 0) > prevL || (Number(nxt.strikes) || 0) > prevS) upgraded = true;
merged = nxt;
});
if (upgraded && (merged.lockUntil > Date.now() || merged.strikes > 0)) {
persistAdminSecurityGuard(merged, false, true);
if (merged.lockUntil > Date.now() && isAdminUnlocked()) {
lockAdminPanel({ silent: true });
}
syncAdminSecurityLockUi();
}
}
function getPasswordCooldownRemainingMs(scope) {
if (scope !== "admin") return 0;
if (getAdminSecurityConfig().bruteForceLockEnabled === false) return 0;
const st = getAuthGuardState("admin");
return Math.max(0, (Number(st.lockUntil) || 0) - Date.now());
}
function formatDurationHms(ms) {
const totalSec = Math.max(0, Math.ceil(ms / 1000));
const hrs = Math.floor(totalSec / 3600);
const mins = Math.floor((totalSec % 3600) / 60);
const secs = totalSec % 60;
const hh = String(hrs).padStart(2, "0");
const mm = String(mins).padStart(2, "0");
const ss = String(secs).padStart(2, "0");
return { hrs, mins, secs, hh, mm, ss, clock: `${hh}:${mm}:${ss}`, verbose: `${hh} Hours : ${mm} Minutes : ${ss} Seconds` };
}
function recordFailedPasswordAttempt(scope) {
if (scope !== "admin") return { lockedMs: 0, remainingAttempts: 999999, strikes: 0 };
const secCfg = getAdminSecurityConfig();
if (secCfg.bruteForceLockEnabled === false) {
return { lockedMs: 0, remainingAttempts: 999999, strikes: 0 };
}
const maxAttempts = Number(secCfg.maxFailedAttempts) === 5 ? 5 : AUTH_MAX_FAILED_ATTEMPTS;
const baseLockMs = (Number(secCfg.baseLockMinutes) === 30 ? 30 : 60) * 60 * 1000;
const st = getAuthGuardState("admin");
const fp = getAdminDeviceFingerprintHash();
const curStrikes = Number(st.strikes) || 0;
const now = Date.now();
if (curStrikes >= 1) {
const nextStrikes = Math.min(ADMIN_MAX_STRIKES, curStrikes + 1);
const waitMs = baseLockMs * Math.pow(ADMIN_ESCALATION_MULTIPLIER, nextStrikes - 1);
const lockUntil = now + waitMs;
persistAdminSecurityGuard({ fails: 0, strikes: nextStrikes, lockUntil, lockedAt: now, lastSeenWallTs: now, deviceFp: fp }, false, true);
startAdminLockCountdownTicker();
return { lockedMs: waitMs, remainingAttempts: 0, strikes: nextStrikes };
}
const fails = (Number(st.fails) || 0) + 1;
if (fails >= maxAttempts) {
const nextStrikes = 1;
const waitMs = baseLockMs;
const lockUntil = now + waitMs;
persistAdminSecurityGuard({ fails: 0, strikes: nextStrikes, lockUntil, lockedAt: now, lastSeenWallTs: now, deviceFp: fp }, false, true);
startAdminLockCountdownTicker();
return { lockedMs: waitMs, remainingAttempts: 0, strikes: nextStrikes };
}
persistAdminSecurityGuard({ fails, strikes: 0, lockUntil: 0, lockedAt: 0, lastSeenWallTs: now, deviceFp: fp }, false, true);
return { lockedMs: 0, remainingAttempts: Math.max(0, maxAttempts - fails), strikes: 0 };
}
function clearFailedPasswordAttempts(scope) {
if (scope !== "admin") return;
persistAdminSecurityGuard(null, true, true);
stopAdminLockCountdownTicker();
syncAdminSecurityLockUi();
}
let adminCountdownTimer = null;
function stopAdminLockCountdownTicker() {
if (adminCountdownTimer) { clearInterval(adminCountdownTimer); adminCountdownTimer = null; }
}
function syncAdminSecurityLockUi() {
document.documentElement.classList.remove("admin-route-blocked");
const secCfg = getAdminSecurityConfig();
const subEl = document.getElementById("admin-lock-policy-subtitle");
if (subEl) {
subEl.classList.toggle("hidden", secCfg.showLockPolicySubtitle === false);
if (secCfg.bruteForceLockEnabled === false) {
subEl.textContent = "Protected Vault • Security Lockout Shield: OFF";
} else {
const maxAtt = Number(secCfg.maxFailedAttempts) === 5 ? 5 : AUTH_MAX_FAILED_ATTEMPTS;
const baseLabel = Number(secCfg.baseLockMinutes) === 30 ? "30 Min" : "1 Hour";
subEl.textContent = `Protected • ${maxAtt} wrong attempts = ${baseLabel} Lock (then 3x escalation)`;
}
}
const banner = document.getElementById("admin-device-lock-banner");
const cdEl = document.getElementById("admin-lock-countdown");
const cdLblEl = document.getElementById("admin-lock-countdown-label");
const stageWarnEl = document.getElementById("admin-lock-stage-warning");
const inp = document.getElementById("admin-password-input");
const btn = document.getElementById("admin-login-submit-btn");
const errEl = document.getElementById("admin-password-error");
adminOtherWindowConflict = false;
const st = getAuthGuardState("admin");
const remMs = Math.max(0, (Number(st.lockUntil) || 0) - Date.now());
if (remMs > 0) {
const fmt = formatDurationHms(remMs);
const strikes = Math.max(1, Number(st.strikes) || 1);
const nextHours = Math.pow(ADMIN_ESCALATION_MULTIPLIER, strikes);
if (banner) banner.classList.remove("hidden");
if (cdEl) cdEl.textContent = fmt.clock;
if (cdLblEl) cdLblEl.textContent = `${fmt.verbose} remaining`;
if (stageWarnEl) stageWarnEl.textContent = `WARNING (Lock #${strikes}): Device & all browser tabs/windows are locked. Reopening/refreshing continues this timer. Next failure escalates 3x (${nextHours} Hours).`;
if (inp) { inp.value = ""; inp.disabled = true; }
if (btn) btn.disabled = true;
if (errEl) {
errEl.innerHTML = `<i class="fa-solid fa-shield-halved mr-1"></i> Device locked for ${fmt.clock}. Wait until timer reaches 00:00:00.`;
errEl.classList.remove("hidden");
}
if (isAdminUnlocked()) { lockAdminPanel({ silent: true }); }
} else {
if (banner) banner.classList.add("hidden");
if (inp) inp.disabled = false;
if (btn) btn.disabled = false;
stopAdminLockCountdownTicker();
if (errEl && Number(st.strikes) >= 1) {
const nextHours = Math.pow(ADMIN_ESCALATION_MULTIPLIER, Number(st.strikes));
errEl.innerHTML = `<i class="fa-solid fa-triangle-exclamation mr-1 text-amber-400"></i> Cooldown complete. WARNING: Next wrong password locks device for ${nextHours} Hours (3x)!`;
errEl.classList.remove("hidden");
}
}
}
function startAdminLockCountdownTicker() {
syncAdminSecurityLockUi();
if (adminCountdownTimer) return;
adminCountdownTimer = setInterval(() => {
const rem = getPasswordCooldownRemainingMs("admin");
syncAdminSecurityLockUi();
if (rem <= 0) stopAdminLockCountdownTicker();
}, 250);
}
function registerActiveAdminWindowHeartbeat() {
  try { localStorage.removeItem(ADMIN_ACTIVE_WIN_KEY); } catch (_) {}
}
function releaseActiveAdminWindowHeartbeat() {
  try { localStorage.removeItem(ADMIN_ACTIVE_WIN_KEY); } catch (_) {}
}
function probeDuplicateAdminWindow() {
  adminOtherWindowConflict = false;
  try { localStorage.removeItem(ADMIN_ACTIVE_WIN_KEY); } catch (_) {}
  return Promise.resolve(false);
}
if (adminSecChannel) {
adminSecChannel.addEventListener("message", (ev) => {
const d = ev?.data;
if (!d || d.tabId === ADMIN_TAB_ID) return;
if (d.type === "ADMIN_LOCK_SYNC" && d.record) {
const merged = pickStrongerGuardRecord(getAuthGuardState("admin"), d.record);
_memAdminSecGuard = merged;
try { localStorage.setItem(ADMIN_SEC_STORAGE_KEY, JSON.stringify(merged)); } catch (_) {}
writeAdminCookieGuard(merged, false);
if (merged.lockUntil > Date.now()) {
if (isAdminUnlocked()) lockAdminPanel({ silent: true });
startAdminLockCountdownTicker();
} else {
syncAdminSecurityLockUi();
}
} else if (d.type === "ADMIN_LOCK_CLEARED") {
_adminGuardClearedExplicitly = true;
_memAdminSecGuard = { fails: 0, lockUntil: 0, strikes: 0, lockedAt: 0, lastSeenWallTs: 0, deviceFp: "" };
try { localStorage.removeItem(ADMIN_SEC_STORAGE_KEY); } catch (_) {}
writeAdminCookieGuard(null, true);
adminOtherWindowConflict = false;
syncAdminSecurityLockUi();
} else if (d.type === "ADMIN_LOCKED_ELSEWHERE") {
adminOtherWindowConflict = false;
syncAdminSecurityLockUi();
}
});
}
window.addEventListener("storage", (ev) => {
if (ev.key === ADMIN_SEC_STORAGE_KEY) {
if (!ev.newValue) { _memAdminSecGuard = { fails: 0, lockUntil: 0, strikes: 0, lockedAt: 0, lastSeenWallTs: 0, deviceFp: "" }; }
else { try { _memAdminSecGuard = pickStrongerGuardRecord(_memAdminSecGuard, JSON.parse(ev.newValue)); } catch (_) {} }
if (getPasswordCooldownRemainingMs("admin") > 0) startAdminLockCountdownTicker();
else syncAdminSecurityLockUi();
}
});
let volatileAdminUnlockedToken = "";
let volatileAdminLastActiveTs = 0;
function enforceStrictNavigationSecurity(reason = "nav") {
const secCfg = getAdminSecurityConfig();
const strictAdmin = secCfg.strictReauthOnRefresh !== false;
if (strictAdmin) {
volatileAdminUnlockedToken = "";
volatileAdminLastActiveTs = 0;
try {
sessionStorage.removeItem("osca_admin_unlocked");
sessionStorage.removeItem("osca_admin_token");
sessionStorage.removeItem("osca_admin_last_active");
} catch (_) {}
}
clearVolatileClientAuth();
isPreviewingFromAdmin = false;
adminPreviewDate = "";
if (typeof closeStudioEditor === "function") closeStudioEditor(true);
if (typeof closePhotoLightbox === "function") closePhotoLightbox();
if (typeof scrubLockedClientDomContainers === "function") scrubLockedClientDomContainers();
const params = new URLSearchParams(window.location.search);
const sp = params.get("share");
const lp = params.get("l") || params.get("leader");
if (lp && typeof enterClientSharedView === "function") {
const navTok = (isEncryptedLeaderToken(lp) ? String(lp).trim() : "") || activeClientLinkToken || lp;
activeClientVerified = false;
if (document.getElementById("client-view")) {
enterClientSharedView(navTok, { internalLeaderId: null });
}
} else if (!sp && strictAdmin) {
if (document.getElementById("admin-lock-screen")) {
lockAdminPanel({ silent: true, fromBroadcast: true });
} else {
document.documentElement.classList.add("admin-locked");
}
}
}
function isEditableMediaBypassTarget(target) {
if (!target || target.nodeType !== 1) return false;
const el = target.closest("input, textarea, select, [contenteditable='true'], #apps-script-code");
return Boolean(el);
}
(function initGlobalMediaCopyDownloadShield() {
if (window.__oscaMediaShieldInstalled) return;
window.__oscaMediaShieldInstalled = true;
document.addEventListener("contextmenu", (e) => {
if (getAdminSecurityConfig().mediaCopyShieldEnabled === false) return;
if (isEditableMediaBypassTarget(e.target)) return;
e.preventDefault();
e.stopPropagation();
}, true);
document.addEventListener("dragstart", (e) => {
if (getAdminSecurityConfig().mediaCopyShieldEnabled === false) return;
const t = e.target;
if (!t || t.nodeType !== 1) return;
if (t.tagName === "IMG" || t.tagName === "CANVAS" || t.closest(".osca-media-shield, .photo-grid-card, .leader-card, .osca-frame-card, #photo-lightbox-modal")) {
e.preventDefault();
e.stopPropagation();
}
}, true);
document.addEventListener("selectstart", (e) => {
if (getAdminSecurityConfig().mediaCopyShieldEnabled === false) return;
if (isEditableMediaBypassTarget(e.target)) return;
e.preventDefault();
}, true);
document.addEventListener("keydown", (e) => {
if (getAdminSecurityConfig().mediaCopyShieldEnabled === false) return;
if (e && (e.ctrlKey || e.metaKey)) {
const k = String(e.key || "").toLowerCase();
if (k === "s" || k === "u" || k === "p") {
e.preventDefault();
e.stopPropagation();
}
}
}, true);
})();
window.addEventListener("hashchange", () => {
const p = new URLSearchParams(window.location.search);
if (!p.get("share")) enforceStrictNavigationSecurity("hashchange");
});
window.addEventListener("popstate", () => {
enforceStrictNavigationSecurity("popstate");
});
window.addEventListener("pagehide", () => {
releaseActiveAdminWindowHeartbeat();
enforceStrictNavigationSecurity("pagehide");
});
window.addEventListener("pageshow", (ev) => {
const navEnt = (typeof performance !== "undefined" && performance.getEntriesByType) ? performance.getEntriesByType("navigation")[0] : null;
if ((ev && ev.persisted) || (navEnt && navEnt.type === "back_forward")) {
enforceStrictNavigationSecurity("pageshow-bfcache");
}
});
window.addEventListener("beforeunload", () => releaseActiveAdminWindowHeartbeat());
function touchAdminSessionActivity() {
const secCfg = getAdminSecurityConfig();
if (volatileAdminUnlockedToken) {
volatileAdminLastActiveTs = Date.now();
}
if (secCfg.strictReauthOnRefresh === false && sessionStorage.getItem("osca_admin_unlocked") === "true") {
try { sessionStorage.setItem("osca_admin_last_active", String(Date.now())); } catch (_) {}
}
}
function isAdminUnlocked() {
if (getPasswordCooldownRemainingMs("admin") > 0) return false;
const secCfg = getAdminSecurityConfig();
const expected = getExpectedAdminPasswordHash();
const idleLimitMs = (secCfg.idleAutoLockEnabled === false)
? 0
: ((Number(secCfg.idleTimeoutMinutes) || 30) * 60 * 1000);
if (volatileAdminUnlockedToken && constantTimeEqual(volatileAdminUnlockedToken, expected)) {
if (idleLimitMs > 0 && volatileAdminLastActiveTs && Date.now() - volatileAdminLastActiveTs > idleLimitMs) {
volatileAdminUnlockedToken = "";
volatileAdminLastActiveTs = 0;
return false;
}
return true;
}
if (secCfg.strictReauthOnRefresh === false && sessionStorage.getItem("osca_admin_unlocked") === "true") {
const ssTok = sessionStorage.getItem("osca_admin_token");
if (ssTok && constantTimeEqual(ssTok, expected)) {
const lastAct = Number(sessionStorage.getItem("osca_admin_last_active") || "0");
if (idleLimitMs > 0 && lastAct && Date.now() - lastAct > idleLimitMs) {
sessionStorage.removeItem("osca_admin_unlocked");
sessionStorage.removeItem("osca_admin_token");
sessionStorage.removeItem("osca_admin_last_active");
return false;
}
return true;
}
}
return false;
}
function toggleAdminPasswordVisibility() { const input = document.getElementById("admin-password-input");
const icon = document.getElementById("admin-pass-eye-icon");
if (!input || !icon) return;
if (input.type === "password") { input.type = "text";
icon.className = "fa-regular fa-eye-slash";
} else { input.type = "password";
icon.className = "fa-regular fa-eye";
}
}
async function submitAdminPassword(event) { if (event) event.preventDefault();
if (adminOtherWindowConflict) {
syncAdminSecurityLockUi();
showToast("Another Admin window is already active on this device.", "error");
return;
}
const input = document.getElementById("admin-password-input");
const errorEl = document.getElementById("admin-password-error");
const card = document.getElementById("admin-lock-card");
const cooldownMs = getPasswordCooldownRemainingMs("admin");
if (cooldownMs > 0) { const fmt = formatDurationHms(cooldownMs);
startAdminLockCountdownTicker();
if (errorEl) {
errorEl.innerHTML = `<i class="fa-solid fa-clock mr-1"></i> Device locked for ${fmt.clock}. Wait until countdown completes.`;
errorEl.classList.remove("hidden");
}
if (input) { input.value = ""; input.disabled = true; }
return;
}
const entered = String(input ? input.value : "").trim();
let expectedHash = getExpectedAdminPasswordHash();
if (entered && !constantTimeEqual(sha256Hex(entered), expectedHash) && window.__oscaDriveMetaSyncPromise) {
  try { await window.__oscaDriveMetaSyncPromise; } catch (_) {}
  expectedHash = getExpectedAdminPasswordHash();
}
if (entered && constantTimeEqual(sha256Hex(entered), expectedHash)) { clearFailedPasswordAttempts("admin");
await _secGuardWriteQueue;
const secCfg = getAdminSecurityConfig();
volatileAdminUnlockedToken = expectedHash;
volatileAdminLastActiveTs = Date.now();
try {
if (secCfg.strictReauthOnRefresh === false) {
sessionStorage.setItem("osca_admin_unlocked", "true");
sessionStorage.setItem("osca_admin_token", expectedHash);
sessionStorage.setItem("osca_admin_last_active", String(Date.now()));
} else {
sessionStorage.removeItem("osca_admin_unlocked");
sessionStorage.removeItem("osca_admin_token");
sessionStorage.removeItem("osca_admin_last_active");
}
} catch (_) {}
registerActiveAdminWindowHeartbeat();
if (adminSecChannel) { try { adminSecChannel.postMessage({ type: "ADMIN_UNLOCKED_ELSEWHERE", tabId: ADMIN_TAB_ID }); } catch (_) {} }
document.documentElement.classList.remove("admin-locked");
if (errorEl) errorEl.classList.add("hidden");
if (input) input.value = "";
if (ensureAllAdminShareSecrets()) { saveStateToDB();
}
const params = new URLSearchParams(window.location.search);
const viewModeParam = params.get("view");
renderCalendar();
renderLeadersBatch();
startLivePosterSlider();
if (viewModeParam === "leaders") { activateAllLeadersDirectoryTab();
} else { activateManagerView();
}
startBackgroundCloudPolling();
showToast("Admin Panel unlocked!", "success");
if (appState.gdriveUrl) { await loadFromGoogleDrive(false);
}
} else { const failRes = recordFailedPasswordAttempt("admin");
const failCfg = getAdminSecurityConfig();
if (errorEl) {
if (failCfg.bruteForceLockEnabled === false) {
errorEl.innerHTML = `<i class="fa-solid fa-circle-exclamation mr-1"></i> Incorrect Admin password! Please try again.`;
} else if (failRes.lockedMs > 0) {
const fmt = formatDurationHms(failRes.lockedMs);
errorEl.innerHTML = `<i class="fa-solid fa-shield-halved mr-1"></i> WARNING: Device &amp; Admin locked for ${fmt.clock}! All windows locked; next fail multiplies 3x.`;
} else if (failRes.remainingAttempts === 1) {
const lockLbl = Number(failCfg.baseLockMinutes) === 30 ? "30-Min" : "1-Hour";
errorEl.innerHTML = `<i class="fa-solid fa-triangle-exclamation mr-1 text-amber-400"></i> FINAL WARNING: Incorrect password! Only 1 attempt left before ${lockLbl} Device Lock.`;
} else {
const lockLbl = Number(failCfg.baseLockMinutes) === 30 ? "30-Min" : "1-Hour";
errorEl.innerHTML = `<i class="fa-solid fa-circle-exclamation mr-1"></i> Warning: Incorrect password (${failRes.remainingAttempts} attempts left before ${lockLbl} Lock).`;
}
errorEl.classList.remove("hidden");
}
syncAdminSecurityLockUi();
if (card) { card.classList.remove("shake-error");
void card.offsetWidth;
card.classList.add("shake-error");
}
if (input) { input.value = "";
if (!input.disabled) input.focus();
}
}
}
function lockAdminPanel(opts = {}) { if (typeof closeStudioEditor === "function") closeStudioEditor(true);
if (typeof closePhotoLightbox === "function") closePhotoLightbox();
if (typeof closeAdminSecurityModal === "function") closeAdminSecurityModal();
volatileAdminUnlockedToken = "";
volatileAdminLastActiveTs = 0;
try {
sessionStorage.removeItem("osca_admin_unlocked");
sessionStorage.removeItem("osca_admin_token");
sessionStorage.removeItem("osca_admin_last_active");
} catch (_) {}
releaseActiveAdminWindowHeartbeat();
if (!opts.fromBroadcast && adminSecChannel) { try { adminSecChannel.postMessage({ type: "ADMIN_LOCKED_ELSEWHERE", tabId: ADMIN_TAB_ID }); } catch (_) {} }
document.documentElement.classList.add("admin-locked");
// Wipe sensitive DOM cards while locked for high security
const listEl = document.getElementById("leaders-list-container");
const libEl = document.getElementById("saved-library-grid");
const postersEl = document.getElementById("date-posters-container");
if (listEl) listEl.innerHTML = "";
if (libEl) libEl.innerHTML = "";
if (postersEl) postersEl.innerHTML = "";
const errorEl = document.getElementById("admin-password-error");
if (errorEl) errorEl.classList.add("hidden");
syncAdminSecurityLockUi();
if (!opts.silent) showToast("Admin Panel locked.", "info");
setTimeout(() => { const input = document.getElementById("admin-password-input");
if (input && !input.disabled) input.focus();
}, 60);
}
["click", "keydown"].forEach((evtName) => { window.addEventListener(evtName, () => { touchAdminSessionActivity(); registerActiveAdminWindowHeartbeat(); }, { passive: true, });
});
setInterval(() => { if (isAdminUnlocked()) registerActiveAdminWindowHeartbeat();
if (typeof activeClientLeaderId !== "undefined" && !activeClientLeaderId && (volatileAdminUnlockedToken || sessionStorage.getItem("osca_admin_unlocked") === "true") && !isAdminUnlocked()
) { lockAdminPanel();
}
}, 5000);
let selectedAdminModalPwMode = "pin6";
function syncAdminPwModeButtonsUi(mode) {
const m = ["pin6", "alnum", "strong"].includes(String(mode || "")) ? String(mode) : "pin6";
selectedAdminModalPwMode = m;
document.querySelectorAll(".adm-pw-mode-btn").forEach((btn) => {
const active = btn.getAttribute("data-adm-pw-mode") === m;
btn.className = active
? "adm-pw-mode-btn px-3 py-2 rounded-xl border border-cyan-400/70 bg-cyan-500/15 text-cyan-200 text-xs font-bold flex items-center justify-center gap-1.5 transition shadow-sm"
: "adm-pw-mode-btn px-3 py-2 rounded-xl border border-slate-700 bg-slate-900/90 text-slate-300 text-xs font-bold flex items-center justify-center gap-1.5 transition hover:border-slate-500";
});
const pillEl = document.getElementById("adm-sec-pw-mode-pill");
if (pillEl) {
pillEl.textContent = m === "pin6" ? "Numeric PIN Mode" : m === "alnum" ? "Letters + Digits Mode" : "Strong Passphrase Mode";
}
const newEl = document.getElementById("adm-sec-new-pw");
const confEl = document.getElementById("adm-sec-conf-pw");
if (newEl) {
newEl.inputMode = m === "pin6" ? "numeric" : "text";
newEl.placeholder = m === "pin6" ? "Enter 4 to 12 digit PIN..." : m === "alnum" ? "Min 6 letters + numbers..." : "Min 8 strong chars (@#$&)...";
}
if (confEl) {
confEl.inputMode = m === "pin6" ? "numeric" : "text";
}
}
function selectAdminPwMode(mode) {
syncAdminPwModeButtonsUi(mode);
updateAdminNewPwStrength();
}
function toggleAdminModalPwField(inputId, iconId) {
const inp = document.getElementById(inputId);
const ico = document.getElementById(iconId);
if (!inp) return;
if (inp.type === "password") {
inp.type = "text";
if (ico) ico.className = "fa-regular fa-eye-slash";
} else {
inp.type = "password";
if (ico) ico.className = "fa-regular fa-eye";
}
}
function updateAdminNewPwStrength() {
const newVal = String(document.getElementById("adm-sec-new-pw")?.value || "");
const confVal = String(document.getElementById("adm-sec-conf-pw")?.value || "");
const bar = document.getElementById("adm-sec-strength-bar");
const txt = document.getElementById("adm-sec-strength-text");
if (!bar || !txt) return;
if (!newVal) {
bar.style.width = "0%";
bar.className = "h-full bg-slate-600 transition-all duration-200";
txt.textContent = "Enter a new PIN/password matching the selected format.";
txt.className = "text-[11px] text-slate-400";
return;
}
let score = 0;
if (newVal.length >= 6) score += 25;
if (newVal.length >= 8) score += 20;
if (/[A-Za-z]/.test(newVal)) score += 20;
if (/\d/.test(newVal)) score += 15;
if (/[^A-Za-z0-9]/.test(newVal)) score += 20;
const pct = Math.min(100, Math.max(15, score));
bar.style.width = `${pct}%`;
let label = "Weak";
let colorCls = "h-full bg-red-500 transition-all duration-200";
let txtCls = "text-[11px] text-red-300";
if (pct >= 80) { label = "Fortress Strong"; colorCls = "h-full bg-emerald-400 transition-all duration-200"; txtCls = "text-[11px] text-emerald-300"; }
else if (pct >= 55) { label = "Good / Strong"; colorCls = "h-full bg-cyan-400 transition-all duration-200"; txtCls = "text-[11px] text-cyan-300"; }
else if (pct >= 35) { label = "Medium PIN"; colorCls = "h-full bg-amber-400 transition-all duration-200"; txtCls = "text-[11px] text-amber-300"; }
bar.className = colorCls;
const matchNote = confVal ? (newVal === confVal ? " • Passwords Match ✓" : " • Passwords do NOT match!") : "";
txt.textContent = `Strength: ${label} (${newVal.length} chars)${matchNote}`;
txt.className = confVal && newVal !== confVal ? "text-[11px] text-red-300 font-bold" : txtCls;
}
function generateSuggestedAdminPassword() {
const m = selectedAdminModalPwMode || "pin6";
const rnd = (n) => {
const b = new Uint32Array(1);
if (typeof crypto !== "undefined" && crypto.getRandomValues) crypto.getRandomValues(b);
else b[0] = Math.floor(Math.random() * 0xffffffff);
return b[0] % n;
};
let gen = "";
if (m === "pin6") {
for (let i = 0; i < 6; i++) gen += String(rnd(10));
if (sha256Hex(gen) === ADMIN_ACCESS_PASSWORD_HASH) gen = "749285";
} else if (m === "alnum") {
const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
for (let i = 0; i < 8; i++) gen += chars.charAt(rnd(chars.length));
} else {
const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789@#&!$%";
for (let i = 0; i < 12; i++) gen += chars.charAt(rnd(chars.length));
}
const nInp = document.getElementById("adm-sec-new-pw");
const cInp = document.getElementById("adm-sec-conf-pw");
if (nInp) { nInp.value = gen; nInp.type = "text"; }
if (cInp) { cInp.value = gen; cInp.type = "text"; }
const nEye = document.getElementById("adm-sec-new-eye");
const cEye = document.getElementById("adm-sec-conf-eye");
if (nEye) nEye.className = "fa-regular fa-eye-slash";
if (cEye) cEye.className = "fa-regular fa-eye-slash";
updateAdminNewPwStrength();
showToast("Strong password generated! Save it before updating.", "info");
}
function copyNewAdminPwField() {
const val = String(document.getElementById("adm-sec-new-pw")?.value || "");
if (!val) { showToast("Enter or generate a new password first.", "info"); return; }
if (navigator.clipboard && navigator.clipboard.writeText) {
navigator.clipboard.writeText(val).catch(() => {});
} else {
const t = document.createElement("input");
t.value = val; document.body.appendChild(t); t.select(); document.execCommand("copy"); t.remove();
}
showToast("New password copied to clipboard!", "success");
}
function persistUpdatedAdminSecurityCfg(nextCfg) {
const normalized = normalizeAdminSecurityConfig({ ...nextCfg, updatedAt: Date.now() });
appState.adminSecurityConfig = normalized;
applyAdminSecurityConfigRuntime(normalized);
syncAdminSecurityLockUi();
saveStateToDB();
if (appState.gdriveUrl) syncNowToCloud(true);
return normalized;
}
function openAdminSecurityModal() {
if (!isAdminUnlocked()) {
showToast("Please unlock Admin Panel first.", "error");
return;
}
const cfg = getAdminSecurityConfig();
syncAdminPwModeButtonsUi(cfg.passwordMode);
const badge = document.getElementById("adm-sec-status-badge");
if (badge) {
const isDefaultPin = constantTimeEqual(getExpectedAdminPasswordHash(), ADMIN_ACCESS_PASSWORD_HASH);
badge.textContent = isDefaultPin
? "Default Admin PIN Active • All Security Shields Ready"
: "Custom Admin Password Active • SHA-256 Encrypted & Synced";
}
const curEl = document.getElementById("adm-sec-cur-pw");
const newEl = document.getElementById("adm-sec-new-pw");
const confEl = document.getElementById("adm-sec-conf-pw");
if (curEl) curEl.value = "";
if (newEl) newEl.value = "";
if (confEl) confEl.value = "";
updateAdminNewPwStrength();
const setChk = (id, v) => { const el = document.getElementById(id); if (el) el.checked = Boolean(v); };
const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = String(v); };
setChk("adm-tog-strict-reauth", cfg.strictReauthOnRefresh);
setChk("adm-tog-bruteforce", cfg.bruteForceLockEnabled);
setVal("adm-sel-max-attempts", cfg.maxFailedAttempts);
setVal("adm-sel-base-lock", cfg.baseLockMinutes);
setChk("adm-tog-idle-lock", cfg.idleAutoLockEnabled);
setVal("adm-sel-idle-mins", cfg.idleTimeoutMinutes);
setChk("adm-tog-media-shield", cfg.mediaCopyShieldEnabled);
setChk("adm-tog-lock-hint", cfg.showLockPolicySubtitle);
const modal = document.getElementById("admin-security-settings-modal");
if (modal) {
modal.classList.remove("hidden");
modal.classList.add("flex");
}
}
function closeAdminSecurityModal() {
const modal = document.getElementById("admin-security-settings-modal");
if (modal) {
modal.classList.add("hidden");
modal.classList.remove("flex");
}
}
function saveAdminCustomPassword() {
if (!isAdminUnlocked()) return;
const cur = String(document.getElementById("adm-sec-cur-pw")?.value || "").trim();
const nw = String(document.getElementById("adm-sec-new-pw")?.value || "").trim();
const cf = String(document.getElementById("adm-sec-conf-pw")?.value || "").trim();
const expected = getExpectedAdminPasswordHash();
if (!cur || !constantTimeEqual(sha256Hex(cur), expected)) {
showToast("Current Admin password does not match!", "error");
return;
}
const mode = selectedAdminModalPwMode || "pin6";
if (mode === "pin6" && !/^\d{4,12}$/.test(nw)) {
showToast("Numeric PIN mode requires 4 to 12 digits only (0-9).", "error");
return;
}
if (mode === "alnum" && (nw.length < 6 || !(/[A-Za-z]/.test(nw) && /\d/.test(nw)))) {
showToast("Letters + Digits mode requires at least 6 chars with both letters & digits.", "error");
return;
}
if (mode === "strong" && nw.length < 8) {
showToast("Strong Passphrase mode requires at least 8 characters.", "error");
return;
}
if (nw !== cf) {
showToast("New Password and Confirm Password do not match!", "error");
return;
}
const newHash = sha256Hex(nw);
const prevCfg = getAdminSecurityConfig();
volatileAdminUnlockedToken = newHash;
volatileAdminLastActiveTs = Date.now();
if (prevCfg.strictReauthOnRefresh === false) {
try { sessionStorage.setItem("osca_admin_token", newHash); } catch (_) {}
}
persistUpdatedAdminSecurityCfg({
...prevCfg,
passwordHash: newHash,
passwordMode: mode,
});
const curEl = document.getElementById("adm-sec-cur-pw");
const newEl = document.getElementById("adm-sec-new-pw");
const confEl = document.getElementById("adm-sec-conf-pw");
if (curEl) curEl.value = "";
if (newEl) newEl.value = "";
if (confEl) confEl.value = "";
updateAdminNewPwStrength();
const badge = document.getElementById("adm-sec-status-badge");
if (badge) badge.textContent = "Custom Admin Password Active • SHA-256 Encrypted & Synced";
showToast("Admin password updated & encrypted across devices!", "success");
}
function resetAdminPasswordToDefault() {
if (!isAdminUnlocked()) return;
const cur = String(document.getElementById("adm-sec-cur-pw")?.value || "").trim();
if (!cur || !constantTimeEqual(sha256Hex(cur), getExpectedAdminPasswordHash())) {
showToast("Enter current Admin password first to reset to Factory PIN.", "error");
return;
}
const prevCfg = getAdminSecurityConfig();
volatileAdminUnlockedToken = ADMIN_ACCESS_PASSWORD_HASH;
volatileAdminLastActiveTs = Date.now();
if (prevCfg.strictReauthOnRefresh === false) {
try { sessionStorage.setItem("osca_admin_token", ADMIN_ACCESS_PASSWORD_HASH); } catch (_) {}
}
persistUpdatedAdminSecurityCfg({
...prevCfg,
passwordHash: ADMIN_ACCESS_PASSWORD_HASH,
passwordMode: "pin6",
});
syncAdminPwModeButtonsUi("pin6");
const curEl = document.getElementById("adm-sec-cur-pw");
if (curEl) curEl.value = "";
const badge = document.getElementById("adm-sec-status-badge");
if (badge) badge.textContent = "Default Admin PIN Active • All Security Shields Ready";
showToast("Admin password reset to Factory PIN cleanly.", "success");
}
function saveAdminSecuritySettings() {
if (!isAdminUnlocked()) return;
const prevCfg = getAdminSecurityConfig();
const readChk = (id, defVal) => { const el = document.getElementById(id); return el ? Boolean(el.checked) : defVal; };
const readNum = (id, defVal) => { const el = document.getElementById(id); return el ? (Number(el.value) || defVal) : defVal; };
const updated = persistUpdatedAdminSecurityCfg({
...prevCfg,
strictReauthOnRefresh: readChk("adm-tog-strict-reauth", true),
bruteForceLockEnabled: readChk("adm-tog-bruteforce", true),
maxFailedAttempts: readNum("adm-sel-max-attempts", 3) === 5 ? 5 : 3,
baseLockMinutes: readNum("adm-sel-base-lock", 60) === 30 ? 30 : 60,
idleAutoLockEnabled: readChk("adm-tog-idle-lock", true),
idleTimeoutMinutes: [15, 30, 60].includes(readNum("adm-sel-idle-mins", 30)) ? readNum("adm-sel-idle-mins", 30) : 30,
mediaCopyShieldEnabled: readChk("adm-tog-media-shield", true),
showLockPolicySubtitle: readChk("adm-tog-lock-hint", true),
});
if (updated.bruteForceLockEnabled === false) {
clearFailedPasswordAttempts("admin");
}
if (updated.strictReauthOnRefresh === false) {
try {
sessionStorage.setItem("osca_admin_unlocked", "true");
sessionStorage.setItem("osca_admin_token", getExpectedAdminPasswordHash());
sessionStorage.setItem("osca_admin_last_active", String(Date.now()));
} catch (_) {}
} else {
try {
sessionStorage.removeItem("osca_admin_unlocked");
sessionStorage.removeItem("osca_admin_token");
sessionStorage.removeItem("osca_admin_last_active");
} catch (_) {}
}
closeAdminSecurityModal();
showToast("Admin security settings saved & applied across devices!", "success");
}
/*************************************************************************
 * 1. CONSTANTS, PROMO DATA & LIVE SYSTEM DATE ENGINE
 *************************************************************************/
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December",];
const DB_NAME = "OscaIndiaPoliticalDB_Final";
const DB_VERSION = 3;
const STORE_NAME = "politicalStore";
const CONFIG_STORE = "configStore";
const ASSETS_STORE = "assetsStore";
const DEFAULT_LEADER_SLOTS = 500;
const INITIAL_LEADER_LIMIT = 10;
const BATCH_SIZE = 50;
const CHUNK_RENDER_SIZE = 30;
const UPLOAD_CONCURRENCY = 5;
const DOWNLOAD_CONCURRENCY = 6;
const DRIVE_FETCH_TIMEOUT_MS = 12000;
const PUBLIC_PORTAL_ORIGIN = "https://studio.oscaindia.com";
const OSCA_OFFICIAL_WEBSITE = "https://oscaindia.com/";
const OSCA_OFFICIAL_LOGO_URL =
"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAARgAAACtCAMAAABcIJDMAAADAFBMVEVjUhpZHSVbKA7wWaTvqajnpitfDlUmJQ8tJiToIaFkVh3bH+WplxNnXVlnZF+XZhbULh7mo2PxZNCdKCuiXVvypuvoJGjizVqXGV6iG57z4dgnFg7ZVg6ZaSEgEg3ZWFwRGlcFZaj06qOlm5rTxxUa2e8iWhdY6wWkIxH8CwcBbO6lllu7xMSpFNdnl6AGC5oeTV8Sia/69wad91iacZZ6e4JbDVxqBZyZXRhW5/1gqiT/cgq6vcFUKQqmXhKpm58mDcteB92bc1v1ZmbqoWSd+JhllFP09LV0TRPMlyheLweliyP/7lrwsalp6W3kGvLWbgMs8ZCVI5UrqeMinzH/tP8AplUkWkg7UgB/qgD//9QA/wD/f9SZwwiTR/eFPAIAqlVVqqoAAP8g1CgAAAAEAgH6+/v3BAL6twIJBgL7xwXn6Oz81wMWFhQEAgH6Fg4uAwEGAwL85gYFAgH5qAIIBAIFAwIoJylJSEz99gc3NjhOAwLU1tlXVlj3mQJnZ2z5NjKoqKr6JggtGAf5KCbIyMv7NgVuBAKVlpeIiIv3hwP6V1IXFQm2t7hNFwH7Rwx1dXeOBgT7SUaveQL9+DHLlgTSAvHLiAVSJgL7Z2f9+VD85zDp12YYFw0sGQf2BK/b3eE8O0K5hwP5VRVuJwPw1lJvFwbUyGgaGyL5RDhbW2L8dnHTBgbvN/fe4eUoJSb6ZVmNJwOvFw7////55VD9h4mOFwqSNgH9+W5uNwQAiPr3WPXwBvatBwb2SPQwJgrQpQQWEwz0yC781y36Km+tOQL6VY8qIwoItPqvSAH5Bs7RFhH7WHH7lZL8d0v7WicnGiXyKPgFqPqvZgPQWANEO0QrCAkuAiurJQrOdwQqJA38iPL7Koz6Zi8BlvvVJvrteAQPJSjRaAT0Fvc1AwT5Z/L9hS/9+o2yVgGcnaHNtQb6N7EmGQrRKSeRRAT6OdT8eDX8dPL5N1L9h08VExApJyX25mwFByZYYmZn9g1INjj7l/WPaQb6RtRTAwH7h28mT6HCAAABAHRSTlP8+hH8/Pz95BX8E/z9+xD6+/z8/P78/Pz8/PxU+xaY/Pz8/P39/Pz8CwL8/vz8/f38/QP8/vwM/Wb7/QP9Up8I/f0IBgb9/QZHGKAUAwb9BKb9C/z9Bf0HDAYGAQb9/XYDAwH9APr8/Pwx/Pz8/NH8/HD8j/xQr/z8/Pz8/Pz8/Pz9/Pr8/Pz8/fz8/DH9+/z8/Pz7+/z8/Pn8+/z7EhH9/Pz8/Pz7/Pz8/Pz8/Pz8F/z8/AL7+/z7+/v8/Pz7/BL8Tvz8/Pz8+/z6/fv8+/v8/Pz8/Pv8K/z8/C/8/Pz8/Pv7/PwP/Pz7+vz8/C38+/z8+/z6bSr8/P38/Pz8/Ar7vFo+KQAAOPRJREFUeNrtnQd8VNW2uGfSK+nUUAT1qci1XNt7ttvL6738e8lOpp6cmcnMmUxJm0wKIdVwSYJgICGmQEwCCeEiKEHkcpEmIM2CCIoIKBfl+gT1rbX3PmfOJBOI5ffui5etwJQzZ875Zq2111577bU1WTdbyKa5iWASg9HbeVtxE4yqxdl8CxdUVCxYsGCh4yYYFReHb9PylkZoLdOEm2CUFuMgTU0j+bRFCvf/UYPRKw2e2AnxNU1jYG797oHh5tMS3Ox2/dhDLW/fe++nvEVnZdkATM1IvhXadw6M3iZ5KytCtTqvyzaKjYXce8stf8rabWZ7EJjvlipNsUkVxuxxm98b1NXYiXnevHtv+w22V39jtv9fACP6pn0HJWYb8V4HC7bqaJXQCAEwr776m7epxBBfpEGn0xkMCcJsJoIOTaLXmzhrMoOxkO7sGzWPOUAGMHRSMK++SsHYkYuvqQZaUw1xZE2B/+xAqqWlZc2cSQzmY+LNvnHzC1Nkc4Rgfq+AMZPgFoPHnCekZino1q2TGMw24po5ATDZlTaVxJDfz7sNubz55qtmYk6E5vUW3o5vmKOxCWB1Xsw3WW91TFowzxFzsfr+jUYj/lH+DjRJvz4Ahsz709tuY8aX3P591n4GL4sJV56+cmUamfRg1jtIocKkonBs667z87eLHYrxRTD33XffLdDuM5ujv/8n2P79zxDHMqvJZDKAfontmzZt0tomK5iPiVOWitZuaZWTNS809miVy3W4WhEZZmYc1Mgwi4L/RH//36ExMGS1DIY2YcUkBRMTUCSjs3O0HcUmOQ87W1VWBvxjYdQhFMyfKGAMBsOt/EzC8cnqxwgBRSokoZvZ6XqAo4Mu20J8nzFZOvzZZ06fAgZ1iYJZlk8lxiE4HA7LC5PFwVuvt8yJdjlVzeuRLQjclMMWNEyyWWyoNdIqFxeZCpdLEtP29IQPsrYnTQbzJwqYi8cOHjx1MHpSeb5TLIKzwhPaxzVKRNCHGkPBva6SKpXjiom2IQdbbm5uTqk2oErcxoi0EdvsSQTGInj943ophePZSQuIzGHFQCOYKoYF2u8YGPPtvCnqZ7t/8kjMFEewvxLc3idkSejPrYCRkXNVcQBMWlUOa7k5RWmhzZIQNnkGkZ8Ikuc6/r6ZWMYfSZFVzkRjQGJeyZFb6RgwvnT0ghPnZIVNEjCfkOtxyXaS63iooCte54NGBUxzEJh7v6e0t4m4ccPI9u3bR6Ini8TECNfTIyMYmOeuN/gmrm5nYUVxcfH7xYlE2wNml7VksDH33UaHkjA4uA3AtBvysE0aMCq/H/Tm/UraeISusgI8mG3X+TBYGXDzuru7nYcPg+OWNlgqk8ntADC/+fWv38T261ffJoSB0U0WMHYiVStYulcxlx/u9NNubC5CPr5+2JN2PdDwX7F/sKhUBeaW3zAub/76N5MODAyglUhUtdTZaQ5qcLOWGwWEHSr72rGnqqgkCAwTmUkIxkKkCjkQJ4XoXC1ZE5hBoL4wjpI6InoainKDVIk1qkq6gryCgkliY6YIxCV7dnWsU62sLgbD4sBmsz/3VWwVETu6LiTvhpaTszbXrQJzF4Jxl3dAq3FMCjBLSKfsuYLj75hFXPRZtXnK1xhzcp+fNzIaDG/6SQEGNEkO6vqJsN5h5uJTYVv/1Xu3Me2+f/j1m4jlrrveVMDMypoUYBzEVaj4rbMCUwLGEJYgBo2JzQajbPs4EjMGzG0MC4IRaLDB9p8kL98YjKAGE6OKwLhGU7E7zK5PK9GTq6gsdEWPuUN09SKqq6v9EdX+Og7mH27DkDjCefNte1bWJEocigkCMwuGhEZ5qij4OBuBoIR6KqnCGW15MoiL2exUDTtpaPOWQOu0xEwmMM8JZFUQGHmoXCmobMwnNhIiKOEvFOxBM5BEAVPBwHT+XmmExE2uVDMSDIa4nNWsVwpE8NdbiDMj5DjqMZdjigqMeTQYdXNAZoRdHzc5wcRgeKW7sri40kxiAjEJUjn+RJsSqbkRGA0EHNI1lkkKBieaXU6vUzUQ2EYk//Um9M320GAq/Ly5BAu6fpEjkSPTIh2TCMzhAJhPsGuhzRKYWloVsLlGGHvXwTxbZXHgNY9kHw3GCGDMCk2nDc8q4migIGEygXEGwDyHQ0KBCA6lK7apuHgqCnGKTZIkl8vlVVJmPKwjVhlfCqY6AGY9psgU6ADM0kkD5rnRYOClFf+SpeLiV6ZovasCg8zO/fsPFyse8wru3jnZ9DaCISowWQqY1ZMGTMxYMFnqKVolVOMvdHWC/QEtAgevzglZDJJUKEc0oWtfj6okedkMrlMKAQZV6alJA2ZFkPH9JGtUDohZ7o+qvXCvhX4gYWz1PFb8fkWdRCSzrGZeC4IhkmQ2d0oQ04HIFfHLasXAuIeG+vv7fbbvAhgIYclJZtVeMCAoA57iusLuwsK671VWeIl5v8vDp2eXjBpCmmWJoWCwV2LRnRcmEZhxVcmhKNJjTmKuMyIf+b5d3d11dWbzfj6CqHRkLRFCgEF7A2Ds8lRbWNYkAnN4HDB20smH2h4QjgfhLuEfb11dN3RNEPJ0ebsfBDJ1yox+UBRYUSVqY+SU6Ek7JHhuVGivWI7smcHOeiRz5fuJGlf0Th/plMzkbW93HZH2M6Gqs40C01n4YF1h3YMPPlhntmVlTb5lOSvGBQMCwy1MNdgXj9Fvlorrbv/ZfOPM+U8nRBOpk0jdn4IMMd/FQ1YEgwFDDHZY2m8ed3r3v3x3PQ4YgchpDHD373s8klTpuh0TFWfOHM7PTyA+6JachZKcW+S0q6VQ3bZlfafA6CECUc0Fxuy9++5C8j3XP/4Uucz//v9MsOafE/f7YNoaoBWOSttEiXF5WTMTwZ6V9Z1SJYgF8x7HSzorqhcQl+v2n85EiZk/7dYEza0oM6BHXsnMo+dKpi92QbJT7LI9mfXdAjNFiewZwaFdUNxN7o3+u7t/+tczs3/6Z3+WcOu5azpdO5DBgfj+YtmVUab5A2AsWd8xMCtAkx5kmgRyUVEhRUf/89/N/Lv//9d//bPbb49OyDu1a3EygAGVoT05MrAriqQC89XnGv6Lg4E+yVXJQyvm7so6SOn+59sgq/kff5a9UEN8ZzOHasvckk9yes18htdpUcB0fgckZjw/BkwMj/4Wgnl98FPiuv2+26Ddfvv3cD67fXf97pJySfIhGNZhe23fKTAxQmgwNgUM9jt1XrPr3vtuu+++e83RmNNQU568ZW2yG3wVrwKm0BEKjG2yglk5jsTAPFwAjLfQaXbNu+W2W26Z14khmcNR2qlpU6cCGKmw+zsC5vTp0xNSJRhAuhRVgiALA3PPvHmdUfsTU6NmxGoBjFP7WaHi+37HJOY6YFZVyAMlFwVzz6t33XPPD+6ZFzVjUfzzsdNjp/q84Po65fQa72QFw+edsVns+tDB8CAwh9nAeQGMezDQ67rnrjcBzA8XLVq0NeP52Nj46U6vtrDQBQGJIAaTyvjabQ7fZ4npCxZEYCtekJ7oc1j01wMDxtfp5RFdEBnJ2amZd89dd82jZOIPxMe/E6ut0yZ+r3A/kRgFaWx3bfwvDUZvcWgT0yMiZkZE7Bnsaa6qqmpuHtwTEZHuc9gZmMSQ3bXZeZgNCSQcKq+SpHvvATL3/OAHP3x40aITm5+P+rRQW1kJJoZF8Txyqt6NwPw/Gpz5Q4PRWwQthbKnp6+qoauoqJQnVeY2DO4BNK/9mJDPEkM6eMTJlyKBkTG7Op3SvatAk/7XD3/48MOL1h14fkZdxeH0ykpJHkRWyHHRYDC24DQSWJgRHa3BFh39FRJCwuyg//pvDUyYRfClA5TB5qq+vubmPkBTBGgwz5+yad6TTiBMLYUCg5LEjYwHOuj9kuSVXKtAkxYt+tU77/xqxsMVxc7K6vdhyrKzmmdJPymnaIUGA5K7U5Ow8Nmn589/77350BZohInd60MWon0g4oHPHN8OmJUgLAsyInqqGlB5oPVVVTU0qMAgmqkEJcY4FgwE/SUnHV4bscOmZFySa968eQ9DiyqsrnBWejyV8HEvzxpxBIIO+3kkvFcBEwMXk5QCRDZsxwXYOsjdHFkzP2LnREyQXiBRJ05sPnN1gVn/zcGEAWUwKlVFRcAFxKW5pweUqYthyVXS2osuiETrNIYMOxCn6/1sisbMyTgll8bpTCysXFDh9VYbe4v3g3T4+eT+tjFgjK1sEDnF7th5LeW994YZFN4gsXXN/AlM8oNSR109E//hhx9eijDr138zMH8FWMIjBotyS4u6AExVH1BpuDBQX1/udpeXl9dvCST8l8KiNB63rg4OVMHsPheZYhwwgwV2FnpXwZT/p93ewgp/a3YFpAGbK+S8xpixYDxGML5xICwJV94bXm4yYNOp2Rjm+/Q3zBEk2oxLH545s3nzh2cesH0zidGjbYHc9dJSsClApq+qaDcwCeRTut31a+XlMwM8oIId85LgVEMnBDdxITFb+GeGGWsnTCnV1VUWP+b33P0p0JIz0yqJLZAGCjaGg/FIcyxEEwnCstxKl4mq0cCDvJEblSACeXGHn/j8zKVLl85sjk+N/iZgfmyDjP6IohzggmS6GoCKWxTVYVhkI0tNbjl5wMhDUtuCLwmWgnrYXDTMJ+2nQuNydsNs24LiBYUSpo17lYU7n6jAmM0eyqUVRK0p4b33WpYv37B8+XKT1WrQFZwqoFQMhmOLgc00843y8cW5V1MvnThx9cSJ2NgZwjcAc16ombunii4zK0EwpWvLg6nIbOplE0wOtzIydY71QWuuocdO5LP0dXS9ADrBq+6F2WlXp/lt4NKtLNyxqea7zUyOPB7/KnPC8HvApKVlw/LGxuW6YxtF8RTDYooUxf5ThpHrZ/3CJF5axuYzJ65mXM0I136+/xuokp1oBweL+Oo7IANYVPnvdsz3stDZVLd7C09trycR3Px6BZW3gKG47sOVfE1+sZnOiUi4wEB6+20Jn8qp9g8SxTo9+TFhYwSY4q40a9a8t8EK4rJhQ0vL9mU78FLOcnkZaYffxn3oGlmZdd3MYXd4aipwycg4oQ1/4CvlCAeDsZH0weZS1vdg9xPAIvrgoe01+TBMYOciU0IK5WoExV7J8UngXODjuGQynkK+zORtCakANE8gfUrWwW0COVxJ9ch4t9OX8N4VkwnAgMRMy+ygV7Ixj3HZnkTjOuL11oihNotzT3x+6QRwyZiuPbNf+B9fEwxk6Mzt4ascEMsWN4eiTZ87ONjTk95BbHcqk2KymSl1mzNalQWfdYq5OO3Angn7bIbGXxfIj5EKlSnY95WVgc85FCkyLujUbID+2YRkGrefGmJX4uYGxpTCfzDh+iN/MpSRmnrpasbMmali+Axi/5p+zI8dYlXznsGuEi4KXFzc6Xv29DSAFJU2vJJGAoNg2cqUDJFEYyB3rDKo5MnhxM8qs+USF0Z/RSEU9iisuDuwDBnyGB2KJ8bT9YzGB8nq4Q1oShDMsn75BzqpywsIDKZyXk+RMHmkORVUCcBkRE1PJY6v6/kil4iIBr6SiouLmL4noqerlKoXSMeA/PPC13Jdyk3GHjuw5Fqyq2SZuBIPF3q40Ixdle2pAy7PySnDLL3T2Ovp9kWCuGAzWfN2uWVt3sW5oMBs09ts9hutEEuLCGdgUsXUKPLa1wQDelQVMbOqiHm29UxcoOcG3erqYmMBuorotPy95aVcl4j0WQb0rvzmnTa1lsMUtdNZTOuiUFkIWi9ZDP24Y4VSnAr8F6OxtdWzyrdm2MC4mI5R4yLY4YfowGVcCGbNpgn8+mh5m8MRzImMq19dYAJgLCS5IWJmM+fC1Mg9F4YFOEYKDKyTZZERFDBFolmrXQB33tuLpsQ8OnPBmegsrB4rLcbqulXAJUb5Xcy+ROiNjP63mzbIXHRUXGCeFk7kXqxjpnd7JCE3LASCuj4UEf4ygMm4Gq69pCUxXw/Ma2SoqzmiL4gLiAsGYDiZkrV0SCCTtxG3DMYN4wJtYbUH0HiKXUGL/fQCFZpuZ2KFX80GMlsxE091LK7a3w/ZaHd3QgFJEzaDKa8fr8MSlvWoQMSzBt4lTashlgkJzNxwAIMiExUbzozjv0w8lsPB3CGIpUXNsh4xrU7bA+LSx8kw/xevUwFTHgADDv9nh2F8iLHK4HIFMRZWD8Xr9EJmYjXNaa6GdN9P7wUsDn1Q52qW9ru8wKXRxNriDkyjOs2o9fORAFpeYfZEBKZ+kIIJTw2fnnoEBUZvE7ROZ7Qt5iuAsZDdLNhC5YWaurkRzV1VrPVVlQSGBfZQYPCuIK6AuVL2kKtBzaugO+r+lFcacqIvI2wbs17JZybt24etdGRkOlZD5GwH+PmXGXhXHSlOwFGzUYGZ+zIFMz18OsgYuA/a8BMnLp14wBEzYTB3Cu5cZcUz5eKu2tOAMQfKpWE3jCFl71f56noGJrdIJILKOx5/oSyGxTEFmi4lFrbFjQmcQGsytGAtQBgYnRJV0inuMnFFWn5wImYUBabnZQCDZKaHg8MDp9emZmzeum7dpQmNsjXcwpTnyGGWesalpxSDDjQcU1TvZsrlULn8DjKQq4AJAym97qJZuyMo+dBhCZEn9QKUG6rJa8ynVRIpF4uiZR06gzJIIscnsCKRuI8Ozn3lZSQzNTyKzALd0obPnHnizOatBy5JEwZjJ+61XDHWiowLOHRFlExfaT0VFyEobApGaTcDU1okV+i4rl17DkZZ8uzLOGtrwwg51gj5VkjmmKgoZZhA3MdMrKc2LL9Ibvx73ykwTeJgYkFgwHpPh7HBiTMgMlv36ycKRg+St7soRza87gbkwqIOqEYhZEEv+3c5RcnkW0rYdpCNppZGBJO/TAyMoCxQ74LLi8EKAnPjpFZqer9sfoWCmfqBlrxGAzNnNkNUZuu6rTPI30/Y+OJweQB9XlQksagnN4dFHbq62PjaMlZYt/Al9Q1p5NuZMLSQmhdp2V5rvq5GtYwYFGmpiSvS8k03KImgmN7kPa+8QsnExsIPh7331K2fb90KXGLJxG0MTdcXyy/k5gAFsbQ5EI+hXMZa1DsFkdvq3Iby67sV48RZ7wyRObHLyqqwmtpVnZuN1Jy1KgJDJiAwX4De1Fd9ycCEx4LA0EXdaRD4/RC5CA99BQePBp/c1MjububDa0BDuYTQlNfkPimnpEFko5AYtCGjp29WgNUVYRJoAgNbPfEdY3bXelDFZQm6MCYmLxMUGKZJPa9QMrFTUUAw6949PRbIzJjgknZNUGeJbUtVqVxBK5dysYU0B7tLFRODtneJTXB3pKXDLJzqa8/bSHt6ypcpKek1QenuS2DmTIACB+uD5b/pIPgvVlN+gVp1HaTmoJVzaYycUCUm7JMGUmByA8mEo8DQFWaiqJ0+XRvkaP1TzLiusEZ9Omz1DUVyODeXDiVD6Ql077w2RU7XEJC7w0Y65vY1dHU1NKcrP0iYTUzrSfly7759+y5HaBw/CnTdYnvSXKD1WdCUGRRN36Wjnp16jKhHy2tgXKzbm2jA/fr+2ZQYNCiZHMzLU9nJlEUcge/8m23gQ+yPOgyLC2OuH6iyW+YQd1FDjlJAazwu8OvyPgxMjJvMOi+4k7/sK6KBnIZ0/qPahY6+iC9robW11damfCY7JYKYBDJ0+aO9lyPSyXk1GN/FswZw7Zaps8EF0nHMyriYWiKJAxZj7BRs8qgjDiZfg3ZxOG5hDlP93pQ+SuZlKjBZp9GIomOpjAfCwPOKmpGRcfXq1Yw6Qf9PNwhtirlVyqQRDcmENOAqgSlNhmPIUDNOzpWWYGjiApNVCzmaEvFGLQWzb1/tG+nCT9D9sZH+vSl732hra9vX1paSDusE7QGJbTp78UWTdZPqx4Caxhu3o8CAvDRuaAIXuybyyrR0Ru7+jwWfBpIdlcOPA1zNwpSUhdrylMsUTDMTGDu6dxDgTJRHE38PVVmiUq+CW3PgrbfWXVpgHtO/aEb1wQ2lCpe1bjKOh+IQc2V9KxqCn+HCl3v6GoBLSe5adAYtFHFyxJ6usrKyWs4mE1UMRGvf5Y8Ayr59b0Br27sxZYFcZHUl/NRNFzeeXewLjBHBt2tftpxxsbYkoIsFBjq/ZSGBlUtxAklaM9zS8mw0I/NLGDk89fR7V6alpEyb++7evXthBhVGSXbKPC38c+iSzjxA2C8rkCMzrl7dvA5afPxb8etSM0ZnVmiCu5qiooDAgEvjuCO0wNTLAoPjAXIhIqKnr6sIuGwReSETm9iV0leGrbYsub4E0BwFkdaTob0pKC3QAEvtvjf2Xk6Zr7GpqjI1tYvEFiwwJhrJowIDPZQJu61G+MxxQTzW0gL9WP6VnWg3whykPXJ4mk4XCS3lMoABkQkXhTvptNvLqbEffv75h2cS7Xze9vOMS+vAq8H2FrStGS77eGDQN2lQKZI4Tqz5TgxRyHO0AxhAnL+nGbjk5pbLa4ttYtGXXSUUTFk9qWmDf9zkUTs5enkvmhxstQPlYn0bkLkcIZsfuWfMCiUwy4cjsWdZzTydBOEXRFxKN/5oXN6YBHPc58ENmnYFR+AIJvJdINPX15OOVwMfm54a+8GH4N9tjrJgzJ9M35pxiWE5EP/wvHmIJmNnzPrQYCxkbVGwIunH6Q3XVskjzlI3KR80QlKEzEWwnKbRwL0gQNDKSkDukmvLagegCAE5+uVeplptbcl4cDLIDZDZI+chrMR6TKquCgRml0kWmCsoMBupwAAYLHuMXKCoektjgoAMd42syaOz/RQM6lLfoBYmnjA8HR6OYD7fHAv3BM9nbM44w7k8DGedse6t+Lc2P2APLTFhxJ3boGQy4F2Gdmi/AMsrC1buBUL6jDMHsUfK3cKibahqA1UluRQMcnGXlZSBiZ5DBi6/wU1O7QDq3EAmWJs3Prq816f6Jn1Ae2eDwBxTLAwVmKfyKZl8SC8vYBvFYEsQ7hfIRuDC26GhzHc/+gjIDIKR1FOBef2DDz4AMFECcpnOuRw4EB8FZ314c/xbYGeCoxHqYPja0tJclSI57hzP8gYEppx0zMxGgYH+SB4P3yGUd5Wh38y4gBdaVibCcs/6j/aVUKNTW0ZDG+X7qFq98dHRcX4CtDAj25kLs5xamHYDdQGtBpQXkCIEMzw8nCDMgcCEzGVxO+kAiQEyX6bDSBQ8mPKXP0AwH3wei8V/SNRWGpc5AFyOwEmjNp8BA/zW1ihLSDBhMFxWgbmOIm0JuIAgMOmQiNbXBVGuASL302JJGZviLRmgsUB3PY40xH37Srg5plzErjamVfvc48xsgDU9uJxNFlgbqcAcpA6gKf8aOdhogjGVlYHRYIRvOedy0k3EQ5GLkcyXWjIbBSbt5ddjYxFMFBAkUR+eWEexHIjH4ttH4jM2I5jU4BvWBAQGuhi5s8nZMp4iAb8GReGKQN9gIoFZmAG01T8Btzatq0ie4wX7bZNdzuQ3uDVGLmBLkvdxe3N0HKcAbmlj5Hbu9MIoCcNVFAwIzMUWGDrkLc3H+duWNT6I8C1H65JXgFxIecFiBsbnoBbmlXAG5gPQZ8wLQSjvvPMOlZffL8o4sRW4HJghl7yx0wGfJmA5YKpRKVvoJsLpUBcLs5WlVUpfDQIhZkLiYgOCKYLCWuDWplV1yVjATgmnv0BnXJhFhj4qQ2MMDaDDD3f0DdnHERWBedQiRFvCVKOks8v59JL1RRSYs0xgrJqa7VaD9cV2tD2ABixxR+RIAdMjCFiIh/IWA5mP3p1L7CtRYMJfio19/fXXP5iOP9D0EwfeQSzvPE+5zLh0aSt02PEHomy8NhKJ8toeUsCAhcltqJLBbCHjTPTaYPapqjTQJYHz3dNThZqUUzodrwGwyKWKS3ZTdYScSTvE+2prmTUug1eFx0l5Wxn3/o4G/BaHmKkMHeiweulyHZ+QBG2B/SusBpxVMdTo4G+de5mVmuVGDRFPUUWCKgf9KFgpBRTM5SQSZqGxvJemvo5gkIt284HfIpXnn0e7iwYGemxob1FNgtgHvHQpUR+YPoFo+JfyLaPAhLS8s0haQ7NsekuZqUimAoOKldbPsTAyJW7lli1kYF8Jb6BeYYK7tpbrVW3AwtjEQx9lXnQE4jC76GiAzrwR6tzRpCrrwadg9KTz1ZjYEMpAQ8JMkQ7hFZ2KXIzto5QmYT2GZsKnTn0JuMSiwLhjt/4WGnCh4hO19cwByiV+hvA3bKx5ZNHW56PsMhg72ZJbFSGPB8YTmDDS0dDcI9d8vEDdXLE8t6uU5QGU0nfqBziY3UqM4Aviri3j/TeYpTscYm0bNzi1gcCojWS+29YmP0Xnjg0fkQXO4rufsjJIZ5FIEzloou+artE5BCowi/GSNo4UUDAnL/tsaHqTX35p6ktIhnVB8b+lZGIJNbybIbsW2ztUkzDCMGPz8/EwC6VE8Hbn7IloKJEnUEL6vCBWRc0RVSWB6SQH7XRySwOpnNDNc30ECxMYHw7Uci5rIQRnEcv2yYa4tl8e19nIjndr22rkD0FfvcNg4mB0IjO9FATmmBmSiDuPi5MP0kMMtFpI3kb0AsDQMDJziYWa3qlTKRhMvnWHr3uGgvktUjoCEJ6Pp2Dij1j+hs61R20FSBbZ+FJNmrmHdzcwUWAP7cE0VM38kgtMESrSaRrEca+VwaC77C7h0RxRVsdHBXcZFxjop2aBBwxcZIkRhUc5vP7ItrZ+RX4gPHPWym5dZzqIP8BGnp2IQJ4CwWB5iobVgMxA7UvBSTzsmIFzWZyE5cTE5ObfIZiXXo+int4zDAxVJOQyY9HzCGYRmJgY3F0kFdLWyUOBWYL6nKps+Z7hlk+HNLy/a5gZ0cUnTQaoPxdGe2M5Hy8Hnbx6Dma3YmHAYvOeqmQL1uM8ivZmgKPhRwEX0KNkxXvSo+m1ytOyuHlDzTErAwP/FaBPY2JvbkIWVGAKUGA2bi8oyKRcIjXYO5dXzeVg0PKGxz5DyTzDDAzISxQVmF8BjIfA8B5JXQeKZFG6a/DacgZnNpfKmmQLyWUqpENw+1xygcckYADfkRwYYUEHLs/DDXEduRMiEGW8/wbLO4cMvYGmhoIpKdvBhNNGjr7bVptJVNoHmsRzV1E+MAuEKhZ9pUmZs9XlwT4OpgIqMWhhOkbyChZnUpEpQF9ZPNrzu9/9DlUJO83YD56hjQoMmpvno6KowPyKjRWOLNoMiuQIOHgOshZNDL9BMZTTa4Ha+MiFLSRA145gGIyUz+0LcEGRCYChvU2YQ+yqkh0b9ISH9sE4aoAkMzD95LUvuH1Bj0b+RSDW0n7WKqf0NnFN0jEuhrOUEz7O0x0kNQYdszCn0A7B440XmS6hnLn37QUwKDAQ7Z3++TO8gYWJOgNcppMZFMzzUY451ObAIzaJoOGBhLU5g3J3A/bxi5BceuR0K8bFDmFKd3JfF5rc+hylox9SwNxBI5nlXYrHh11S2t4S6uEko79XUtsOR50H/+Vd8GncxBGWFUKTlqLA0JA4awVUgHQMTLSIlpeCAYOMft4x8RQDQ7X8clUDBfMScEmN5VxgqiAqFbjAvzO4xBDOZQaXCg3vTtfm9sju3ZYQmmQj05urmuWC3tTwWiAyNNRDp1rKlWlJeMhtDKYYrcQBQp+cHYuaBF4PjrthTKmAeRwC6R8xLsLKwPf5+hVN0lAQy0wyGCpA/fxd3zJQJCYxq7WRkYsLCmrEkxTMMRSYtpQuBmYqmR4eC42CmQ6Q4p/5LXbZATBRqcBlkTwUomBOE3dOruLp148dJkGaa7OCJbcLg+QQXnE3DBaxHprUB6IVMiPcWACwVKFXU85dm8y+Lhxbgn0SByiYMnBQapLebStBLgENhkShml0yiDzqL7W/yJ8bDtJC0zIYcO10p45R26vbDh113ibIvaJg8LiByDf2FVEb81I4ctEyMLHh2DvFI2AOZoY0Y/PWX4HhlbO4NSxW6V6bo9R3Lx/dWf/YQeaCv6tEM2l+HmQ79PTkytkRWwKDLHmyP6eheW4P2mp0gUsoGeYUl5XTWAQbItSmzIUozSguqEntdB5fASH26zgJsLazHPCc2Zg80KY8cRkWgwPruxj1CcaQCKYAPuc+FbnvjTQmMq9PnQqTklyZ4pELc2WYgxe/eR1Ymvgjwt9njQajGkAGRwHCBF9VjxIL5lzg/nv6lOwrOesMja9YXhqYmKJ/u2lXxXOqqaGBjrG8jA4qSyAKUVLWliwGhTkwg+pFDoZqDkiIDGYTm4ruX8beBzRN5CzvrxfrsAPjYK7BQZEnP0pyV1GJAS7TiTiVKxPnQo5EHfiV3EBeArO3XJXELTmKRJQHg4Es+uYAl9Iilp8nlg42y0kjcN9FgfE2zAKqIuq5pbtpXklJCU5UAVYI/hI75hpuaUOnD+nUZu4I5oJzTNzE5OmWsVzW/mNMlZZhZiL0rO27DJiUl0cdmf48HTXABnrw0OI8BsYNUYjIJpghAN936uvh2GGDJ0PJxMceQS+HHDkyYx3n8s4M9aw2B6MYCQpGdY1f0Cx6JX5VFOBSFeBSL0do6HhbBDKK2pUy+XLXF3VhaKIL/R9I+0KRGdi3D7vs2sy2oaBI7wuYu+rmJgbAaLQ70cbsWAr9tc6wEy0ggPXtOoVjSpy3BK/uEHrEuu3U4aFgChDM2ZHFBctw0prm4kXRJPfpqZ/HPhOLU9gWOtUfpY3d+g7YmXfWAZeY0YEqgSgrkLBXUozvHbCkq3mwQbWkjaec7W5u4GYX0nPrqxoC9hanz8sBQxHmSiQPICkMcbvrk7u6upLluU3M8y/fkgmzS22ZQ6q8gb9cYsFJs6SEyO2y7TVsX7MmZWE0kDkF4nGNjkwhn4G0H8rMGxmJpDua+XYdyjMYwNUlmNk1dIyanGUaGE3mNeE3waT6dHbhWu10yONESHaWh3wkKmpG6ubNm2fsJ0G5eRo50zAAJlceQt6By0UHexRxKW2gMWyYeSyn0wlrOZeGZllt0EPDn8FdXj+QnDzAUrFoli7SKqcpSHZlpry8vn5oiEog9w8gM4BokyI3DPO1jzo5uq0b2f6iVmzv39jEVQ7P6Nu4sb8GTyjg4x072unUDfwwQ4comLyRvMV51/gCK+wucJ4WZAaafBk2SkYbFRUFBsfxUKhUMzGgS6UwTR/2VyshrQ6wqMWFm109DMVLlCxGyI6okvXGTeeEBBbodTPhcihzacFz6hYyOqHRDuPGp0aGh9dEUhZqMPjcpGFVAgNJ5/IJA2e303tt36HLK6BhiLwXWQSAfvAhnJOTkwD1fLgSuArLOBlV5cpKx9yqNOw3YM3J4GBgJru0aICl4um/gGh3LovagIpc6GlQzLISDldVtA4kOdFZp5WqfEV5F5AwviRn09INw2t0IaCwYIvpmvryeSqo7QXVY3lH9R2LTSzQaYiGaQJMjBT4Mm223aLDrtpjLYhUiIwqMaBMuT2Dc9MjYM1JoHfJbbjAVrpBPrKeuyrQA7nTXpFHnkUXVCkA7OuEoHwhKA5hXzlqvbuSaQTT8e15jcPL1atk80YJToEpOig7BrIdlRPqYfOUQArUxl06ExcyKrAvBBIi7tSP3pYdCjSEWq6uUTwqd0CZcoogGVzd5zYUMXNBJUKPnTuKyFxYkV2kmB8cbquuGxJyvsia+Ga+kJfZ2Gg1BLDwf6njVoBP8wp0q8kLE0rA8x06pDOZtm8H5Xvhm5YwwKBxPaRQcbFZG7DFoCNFQ9xe6HnnDkMrurhY7qWLLpR/kyKhkJZYkD9/WOZCqeQVnMzMTN5xlLUdh46Bh3tuQmuxMGtiV+axgqd2fpONUjTqVQnlu5ODkFCL2pDMpUXRb4wX7lbm5nIRi6pr+eptFsSvre8Nm3hPhH9OtiUfHYI1HSxPXxRrOob6T+kSJlRHkdpiX434zTaQ0QTtVuPeglKwFhuj0lWUJmMJqm0Is4u7cY1taemFNJWWfY0WhmHvHTCTJhcn0OUtPnR0qHz00l2xo3+Xb2KFN+UeSzif9W2AoUkYYvnQBVxtgWvRG7qSjyprK4Kstp32x7hov1x+33b6a3z5nXfOhpjN49CNFHD/H2JOh44qCxcg34omk7P0MfQDJ7ZjwwpIOINUrfu/pTIpKx3MASkfGjqalnZ0aIgtzw/VmdlH/ZwTrlnyBbbTMTFhYWF3PPooBstnP6JtatqRSYXFoFu8o5yv9IMuTa90YuBU0cuY+EbOMXHfZv0Y2svTGgXl5R1DQ+3tNdii58SFqqGieFg2+9fdHPb/zJ79yBNnd10EtzWzAEY7J48yLIJt2xg7ft5iW/KfXHGIlVeG/t1unxWNXHw17eB976BtY3u79s//fA74IEENDkcBFzBbFz+rn1iz27fNwvb44//7kSf+9m//NvMktlOHdu3KzDx0aMdQjc8H3z9noqdTtyXqx1+lnT9//Pj580vgL/xXGS5plkTvNPt20ubb2dTUtGnTxou7zh46dRIG7hDWOJkJl30RNmpvatrJj/LB/4Fmxv9hoTl7ErL5+LvQ4Ava6RfA+QvY2k+I4eLXHMrcsXHjxvYOlNHgognKDoLyRoLy7onsCfl2m4VbJo1NM7zmypUrG3hbzhpd7IAZS2yRDH91g7qtUbenn2b/h2zskO0jIwYDnzykk/H4BTRTzIpdEvhyOK2KgRR06NgqnJGRkWnT1oz6prFtmurlaar2LPw/kUYPg6NTUlKejbYrYNh0jUFueM3W/MaW9+bPxLrEw7BQBq98VPGWCTXuwKpGghhGoBkKjS3D9Auys/mX8G/hRxcUBH9oog1PYOB/fa22XC7WA2D4ygbe8uWGlz48TNcPscUyoRpf1jn63/Fa4BsoGUADbT58DRXNfOWM/Bfii2m/bmOnC75Q9tJ1PhMAs/OpoLaMtqXMAMijFXjl2LKnvnZbjW3ZMvnUBdy60OtcbjVRQdHRL1q6TGmrx2/KEUsT8OnSpavZP1+tvYhtKf8jt3PRMpglwpjSMNBf13RAt7RrF/RK/f1gEN2hash85caqFdV0dLT379gF1vbkycUFzMAfAtO7ox+3x3TLe0T+oZq8OlrD5+VH7bnt89U0sVZTo42OFuRGA/xECGpEoK+x0wrCON+HLZr2TDXYM9GuCTq/Q4cOnd0FnszGTZva4cvoAX9ALoJtpcrBm/IJtOPHjy/R27fZt7G+/Tz4pnFxs+NmZ62Pm0JDGitWrlwZkxVz/CdZK1fCE3zKXsQHcX85ZcqU9Vn4cOULdMoqDh/DE3WDc4bNnv347Nlxcb/4xSOPPPFEUlLSE0888Qi0X8z+5S//YvbsMNp+vv7nP/9vcXAqdgr2HSvpFcElHY8Lw6craFu5ZGVY3Gw44wp0YFbiqdnDr+wH0RYW5ODJxUX1T45aLo2/8iyboGD87ysgKBuyIj49lgfG1ust16lUaKdnmPKj2dgeeeTPo7Xa6Dmzf7R+G92pl/rYz9GHY05gwctxwDDIYR8VacLDl8jxKotF/+14vnoz3wUA9qa2qRb+/kgorC6u1sJOhtUSOT4FoMasF1x+2MlkbKLrzwUnHOukg9+PBQm2OHGaQwE8DaGXSk8x1MWgv33cTx4n6RHF1ZIDalN5E6EiMq6pjoHaKrgpgW10AAqvRyKV/kr1FcCyLU2ixqsh2+JegIdefGj/VsDYJKWaS6F6CVUcrezokliJVdwYSnAQIy0rum3sxg11tNqQDYNOvLZdyF1LptDKXJUA+oWYsLiwrDlkATz/TPgrwUxrYmAFRQfxsOqlS0Zt/oXXIxXSLzquHs+uwQzxneR+C2kaxodmIe7bBYNXHLiaOHqHkovWyzRX+41QTMpMq+yOHf0zMIUQYV0S2EurLkRY6RNaPKeSzOErbOfQL3EJsJGBhxWMjpnC93IbxX8KoYea2ec/Vs/mjuCKZA2ZBeuXGsFLspq/jf1SgsFA5TUHRpntUHxxCrtmrHbTTSS+e2Md/UeA1bGgyrTeIwwvl6xngoBgHF6lEooEAvQjdi45YG3fhvv5+SUyB9fcWraBBgWD8ZM5H/MapBKZtR4//ST/MAMjSR7ccfzjKfKJGZj8/FuxU0mhbqKZxB23s5j3CytiVoTF6Vn8e8oSePFf2a++RL/iL+Pi/jWOPdbjAOmXf/Fv/3b/X8TcHwTG6HXWsYLNxAa76UowqcHAQO0b19tMVOi2lpKLxo+wYKRZgG3NoQCKCxO9OZgn6V0Vu1x1KGDb8H0XszZLHGY8FKsz0Y7RhTXWHaMlBn4Zwn8ooCdAWW0JP/0JfKGLCpvEPi9gJUYflg+QwUAaNNnUwsEQshMqkzi22eRqG8Rx/DhEA3a6JMEWl3UcA+Zm6mRYtjnoY8ssh+x86IPAmFmFKChiKEHhJCgeRfgvRIqLq+voVrKe6mJzRXV1Me7P52dWhG2wCvaYq5LtE7pjlIsNfQUb3QvHWAlJJ9sI7skFh7r81X4nSaRluoyJZDSYYnYqhoB+BEz1LPqF1dTGeKmV92IJI2PxTgeCiaSDDEicX9jIwSQ+e6Wl5el0iIpPS3lWk35l+Gn4Jt/CaRtarjyrwYUWSc9emaZJevbZheB2wuMNKYg1ZWGKVvPsQiEIjMQKX3r4Ji10WyQKhsoK3xHIiMUegWGdrCxyEaFEGcwsamI8XhYMMHvkmpHR8r6rxU5ak1/WNy/XVwUM8FAeVCgVJ5U9R7NpYWSnS1ZXswXA6CiY5WZxDRvUgalh47GFpB3+mYZy1KIhkezVFmCUhKU18jegAoopVMwaE8lFeB+emNiyMhkMYTsQFhNPYN/TEGD8aInly+xGvfG0wqNWrkoAhm8+ViER1Z6GlewzwFFiYIqhRBWVwiAwWNur0MUOzDbTB35qxQPV5GhReie8YKR11Crx5wcwGMXQbGrElTogMTWmfJMBHjRGN/FBsTU/klyEwwyUYM2GfCt79VaS1AIfMsGxrnYYuW2Al4LB1NXRuyhE2+lnO92YFTDFdDu2BS4nA4Mi/b4kQak2F5SxY72ol9kY6Dvk0n+FhHZoLixea6Q7hVaaVxXSwqNe2EuHc6OSJINBZfFX4+aA8GInUu/E9++mV+haRXGxz3vhy7GD96NgAphzUC4jISHfeiv8AVW6BprRjqxqcDh97SJwM8HyOJjMP4gdWFKjKf8c1AUACuI0+DBxwykS6LFWQzAYXou6lRoFJ9N8Z6UCRumVEAxekEceXDjr6qi745V7Jdh/Sy6IV0fvgd6618NvgoOBiprFFX65+5XBPMa7tEr6IpJy4kV4mJ7SE/nkzyfWQX09dh06qzVBYzVBAdf8JFhMaoLMEB/UFQfhwZtF47MUXoWfUNIkJsA6J80yEKydRNTlW88hviRpZ2S+NaEJQxJa0cdKplEwRrbzYHarE++8lRbaNWZ3Y81DCTEUw49PN0LFq/dLzEZSLLKRAYkxZn/KViCCHHnojrJYZ1NCFMbsSiN1kgh75g3s9GzGmr8yGD98Gf5Hd9pxeuSfy8PUDbTUyL7IKysslxir9ZyPhm3ytashimEmC2ngy2QFMCZcoLEUX/WlYEQSDtLAU+zdX4TPXbRiOc/t200mYAQfUOYVAYyLFTbs9aBdgKvp3c8uv5vemBlrqxJJDYa+QqDvlei1eeTrRYlhqQ6ghcbs6orRYN5OZM+o8TRWU0uuBoMWB0vpoQkyujyssja8zI6hYMz08/gXNTIMjAnuky5eupXgkiaSAOsCMcBl1fhMBg7GAMYXljrp8NVlFIyYZzUlXLTS8BX8ubUJHiUoE4scDGw+10l7EnDn0HfBS3GOAlPJweArHupO4AFOKl0uDma9ntBao3h8Md6Ik58L7uJuGrn2QpF0emYX3qgKjB+ugrhY9V8EI0GPXI27YLg4daTGwcD74CUWczB58HOTTZh3piGQj2agd+gTgUECrGkyIRiT4dwmK67gaQJSmoNWPLQGD2uHA65pNRjtx2MTlMEGBdPaq9iMumwP9NROFCH42XthpzEGxthrLMZ9LY1GP4VXDMYXr9+D19uLYFpBwsHGOLN7K7zg3/RmV6L++V14LjTYQFZy1hF6IN4Y/AhwUgDTqoChr7Ua8ZZb6TuAHbYuhW+H9+iJEAx8vppaPPYJBGOABCFIbzXtRAS3bqKImuDvpBqTDsEsAzAauO9okgQvaGowzJ0UCQxfFOER6o8GctkMuJRltmpIAHUyPczxsAnmXqjuDmUzPSAgFSCtxU4oognbaoGqGT3+zrt7e/3Q9fb2osjDbqseY3UxlJLMdjnhQ/468jFcbS8rbA0i4Yf3EQvIgPwZuD0PSkyrsboaTm+EvVg9vdVe8EL9va1+6kyBmr4Pb5klYJTt96NsVWfTSp6tvQgGPv8+nLjYDwfdTcEYEAyssEUza9Cd82EoPGEEQCX56NImAgsyzjVBNPVcwgjNNIcscwONLJ9DUpC9F7n9HK5JAEZxKonhYDCOsQ3uAKqYg3MCDh5cgye70OPprcA+2YNH3d0KYEA5euGJ0QOCDyriaYXf3IwPcaOTavp5Dy2H7fKwc6GprqSvQz8D9+QEEWjFD4LEuPBLaIfX6kFlq3vAxcBIqGpwCL6LX+TpxdNKFAycBKD6Pa0cjA7A1CxbraVgdOSsic8XqMDoRMy5x2kaAFNTAFjyliIYcSnLgoQVqJAeOwYMeJcsZ8JBVlWjwKCDAiJjNHr9HuP7cMEgGEZ/p7+X/kjd8K/RX4hbhhr9TjgCLE0rKhu0wsfgno1+uiGvVAzHeb7HuiM/nBf631Z/rxdc/F4URg98bx18CZqvxygY1gBMK5pt/Bp6Ka7H4NvxUiSv0Q/fhh+qSOSfYGBYw9s0i0+BMFw7COqCUnCNgYG1ppAZrFlmoGsTNh3UiChduPCJTrgkmTtQzlRgYL81aHIyyRJaGdPJ5/fA8NFS36xeJhSMhMedbAzo5GNBF25ULbH6+mYW+oXP00+wx6vMhGcISnSPdD6NCGfmD/FL2DarncrkI/9O/Bp+KeyLOuW3JPwK2JOVLkypqfHJn+SPazbBWuyaGvpceVVsaqIPzURL2WxHCcE8wk0aum4DYtE+FZgsOXzNRpWBWQOHRV3rkIz3JDiYvCTwnm2KEmZ3TLHfKArNP4NhDMc4b4b8nHyRFofDYpnodMViw4sJq0d0BWxhi7rZ1dkOjqDEoBVygqWc48juTJ2KKadJOtQ5D/J5+Ws01sBOINhVeZvcyAc+Rx/a9aoa4PzxCrtyplF37FBXnHKosr0coX43ll0jqF7daGDZrqA5NkvQFVmC00BG7yaNP9sKVq3NblfehCRJFlBfz1Mm6QH8RTgcjlWKR8qZkc9hPGlFIMtSz7+LhqDYiVfo2ef4WbLkxxhZCpxJPp5/SH66YtTV84fsqugh+Hl2JM3X1NvpojBWunM1TV7Us7vVB+dzarL+2BoVjRoNzNw0XS8/7o8PjD6URbkJRlVeeGw2+B85GGqDgvYuvAnmP28DzZtgboK52W6CuQnmJpibYG6C+YO1/wDpl7GjDuji9QAAAABJRU5ErkJggg==";
const OSCA_OFFICIAL_SIGNATURE_LIGHT_URL =
"https://lh3.googleusercontent.com/d/1hmNzn7C8DwCDjv2vwdjAwHPaubtIHFuj";
const OSCA_OFFICIAL_SIGNATURE_DARK_URL =
"https://lh3.googleusercontent.com/d/1SY3_N1qIZfB44wEv1Q3i1a9k0ZHx9TgL";
// PASTE YOUR GOOGLE APPS SCRIPT /exec URL INSIDE THE QUOTES BELOW ONCE
// Example: "https://script.google.com/macros/s/AKfycbxxxxxxxxxxxx/exec"
// Once pasted here, Phone, Laptop, PC & all Leader Links sync automatically with zero setup!
const isLocalDevHost = typeof window !== "undefined" && /^(127\.0\.0\.1|localhost)$/i.test(window.location.hostname || "");
const DEFAULT_GDRIVE_URL = isLocalDevHost
  ? ""
  : "https://script.google.com/macros/s/AKfycby0tS6ftrJwEk22HqLvX6r0NsQsxsh_MIZojG6U_YFZug2Ykb7wcfjGODm8kYwY32Ww/exec";
const BUILTIN_GDRIVE_REV = "2026-12-13_YwY32Ww";
const BUILTIN_GDRIVE_REV_LS_KEY = "osca_builtin_gdrive_rev_v1";
const CUSTOM_GDRIVE_URL_LS_KEY = "osca_custom_gdrive_url_v1";
const CUSTOM_GDRIVE_COOKIE_NAME = "osca_custom_gd";
let __oscaExplicitUrlGdriveThisBoot = false;
let __oscaMigratedBuiltinGDriveThisBoot = false;
function isValidGDriveEndpointUrl(rawUrl) {
const s = String(rawUrl || "").trim();
if (!s) return false;
if (/^https:\/\/script\.google\.com\/(?:a\/[^\/]+\/)?macros\/s\/[A-Za-z0-9_-]+\/exec$/i.test(s)) return true;
if (isLocalDevHost && /^http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/[^\s]*$/i.test(s)) return true;
return false;
}
function readCustomGDriveOverride() {
try {
const lsVal = String(localStorage.getItem(CUSTOM_GDRIVE_URL_LS_KEY) || "").trim();
if (lsVal && isValidGDriveEndpointUrl(lsVal)) return lsVal;
} catch (_) {}
try {
if (typeof document !== "undefined" && document.cookie) {
const m = document.cookie.match(new RegExp(`(?:^|;\\s*)${CUSTOM_GDRIVE_COOKIE_NAME}=([^;]+)`));
if (m) {
const ckVal = decodeURIComponent(m[1] || "").trim();
if (ckVal && isValidGDriveEndpointUrl(ckVal)) {
try { localStorage.setItem(CUSTOM_GDRIVE_URL_LS_KEY, ckVal); } catch (_) {}
return ckVal;
}
}
}
} catch (_) {}
return "";
}
function writeCustomGDriveOverride(urlStr) {
const clean = String(urlStr || "").trim();
const valid = clean && isValidGDriveEndpointUrl(clean) ? clean : "";
try {
if (valid) localStorage.setItem(CUSTOM_GDRIVE_URL_LS_KEY, valid);
else localStorage.removeItem(CUSTOM_GDRIVE_URL_LS_KEY);
} catch (_) {}
try {
if (typeof document !== "undefined") {
const secFlag = window.location.protocol === "https:" ? "; Secure" : "";
if (valid) {
document.cookie = `${CUSTOM_GDRIVE_COOKIE_NAME}=${encodeURIComponent(valid)}; max-age=31536000; path=/; SameSite=Lax${secFlag}`;
} else {
document.cookie = `${CUSTOM_GDRIVE_COOKIE_NAME}=; max-age=0; path=/; SameSite=Lax${secFlag}`;
}
}
} catch (_) {}
return valid;
}
function appendCustomGDriveParamIfNeeded(urlObj) {
if (!urlObj) return urlObj;
const activeGUrl = String(appState?.gdriveUrl || "").trim();
const defGUrl = String(DEFAULT_GDRIVE_URL || "").trim();
if (activeGUrl && activeGUrl !== defGUrl) {
const macroMatch = !isLocalDevHost ? activeGUrl.match(/^https:\/\/script\.google\.com\/macros\/s\/([A-Za-z0-9_-]+)\/exec$/i) : null;
if (macroMatch) {
urlObj.searchParams.set("g", macroMatch[1]);
} else {
urlObj.searchParams.set("gdrive", activeGUrl);
}
}
return urlObj;
}
function resolveInitialGDriveUrl() {
try {
const bootParams = typeof window !== "undefined" ? new URLSearchParams(window.location.search || "") : null;
const qG = bootParams ? bootParams.get("g") : null;
const qGd = bootParams ? bootParams.get("gdrive") : null;
if ((qG && isTrustedSyncParam("g", qG)) || (qGd && isTrustedSyncParam("gdrive", qGd))) {
__oscaExplicitUrlGdriveThisBoot = true;
}
} catch (_) {}
if (!__oscaExplicitUrlGdriveThisBoot && !isLocalDevHost && DEFAULT_GDRIVE_URL && DEFAULT_GDRIVE_URL.trim()) {
try {
const prevRev = String(localStorage.getItem(BUILTIN_GDRIVE_REV_LS_KEY) || "");
if (prevRev !== BUILTIN_GDRIVE_REV) {
__oscaMigratedBuiltinGDriveThisBoot = true;
writeCustomGDriveOverride("");
localStorage.setItem("osca_gdrive_url", DEFAULT_GDRIVE_URL.trim());
localStorage.setItem(BUILTIN_GDRIVE_REV_LS_KEY, BUILTIN_GDRIVE_REV);
return DEFAULT_GDRIVE_URL.trim();
}
} catch (_) {}
}
const custom = readCustomGDriveOverride();
if (custom) {
try { localStorage.setItem("osca_gdrive_url", custom); } catch (_) {}
return custom;
}
const saved = (localStorage.getItem("osca_gdrive_url") || "").trim();
if (saved && isValidGDriveEndpointUrl(saved)) return saved;
if (DEFAULT_GDRIVE_URL && DEFAULT_GDRIVE_URL.trim()) {
localStorage.setItem("osca_gdrive_url", DEFAULT_GDRIVE_URL.trim());
try { localStorage.setItem(BUILTIN_GDRIVE_REV_LS_KEY, BUILTIN_GDRIVE_REV); } catch (_) {}
return DEFAULT_GDRIVE_URL.trim();
}
return "";
}
function sanitizeSafeUrl(rawUrl, allowMediaData = false) { const s = String(rawUrl || "").trim();
if (!s) return "";
const lower = s.toLowerCase();
if (/^(javascript|vbscript|file):/.test(lower)) return "";
if (lower.startsWith("data:")) {
if (
allowMediaData &&
/^data:(image|application\/pdf)\//i.test(lower)
) { return s;
}
return "";
}
if (lower.startsWith("blob:") && allowMediaData) return s;
if (/^https?:\/\//i.test(lower)) return s;
return "";
}
function getLiveTodayString() { const now = new Date();
const y = now.getFullYear();
const m = String(now.getMonth() + 1).padStart(2, "0");
const d = String(now.getDate()).padStart(2, "0");
return `${y}-${m}-${d}`;
}
const HINDI_MONTHS = ["जनवरी", "फरवरी", "मार्च", "अप्रैल", "मई", "जून", "जुलाई", "अगस्त", "सितंबर", "अक्टूबर", "नवंबर", "दिसंबर",];
function formatDisplayDate(dateStr) { const [y, m, d] = dateStr.split("-").map(Number);
return `${d} ${MONTHS[m - 1].slice(0, 3)} ${y}`;
}
function formatHindiDisplayDate(dateStr) { const [y, m, d] = String(dateStr || liveTodayStr)
.split("-")
.map(Number);
const monthName = HINDI_MONTHS[(m || 1) - 1] || MONTHS[(m || 1) - 1];
return `${d} ${monthName} ${y}`;
}
function normalizeDateKey(rawKey) { const s = String(rawKey || "").trim();
if (!s) return "";
const m1 = s.match(/^(\d{4})[-_/](\d{1,2})[-_/](\d{1,2})$/);
if (m1) { const mo = parseInt(m1[2], 10), dy = parseInt(m1[3], 10);
if (mo >= 1 && mo <= 12 && dy >= 1 && dy <= 31) {
return `${m1[1]}-${String(mo).padStart(2, "0")}-${String(dy).padStart(2, "0")}`;
}
}
const m2 = s.match(/^(\d{1,2})[-_/](\d{1,2})[-_/](\d{4})$/);
if (m2) { const dy = parseInt(m2[1], 10), mo = parseInt(m2[2], 10);
if (mo >= 1 && mo <= 12 && dy >= 1 && dy <= 31) {
return `${m2[3]}-${String(mo).padStart(2, "0")}-${String(dy).padStart(2, "0")}`;
}
}
return s;
}
function parseLeaderSlotNumber(item) { if (!item) return null;
const raw = item.number !== undefined && item.number !== null && item.number !== "" ? item.number : item.id;
const num = parseInt(String(raw || "").replace(/^leader_/i, ""), 10);
return Number.isFinite(num) && num >= 1 ? num : null;
}
function isLoadedAssetValue(val) { return Boolean(val && typeof val === "string" && val !== "__ASSET_REF__" && val !== "__LOCAL_ASSET__",);
}
let liveTodayStr = getLiveTodayString();
let liveTodayParts = liveTodayStr.split("-").map(Number);
let appState = { selectedYear: liveTodayParts[0], selectedMonth: liveTodayParts[1] - 1, selectedDate: liveTodayStr, postersByDate: {}, leaders: [], deletedAssetIds: [], deletedLeaderIds: [], purgedLeaderIds: [], gdriveUrl: resolveInitialGDriveUrl(), adminSecurityConfig: null, };
appState.adminSecurityConfig = applyAdminSecurityConfigRuntime(null);
let libraryFilterMode = "date"; // "date" | "all"
let libraryFilterDate = liveTodayStr;
let libraryTypeFilter = "all"; // "all" | "posters" | "pngs"
let renderedLeaderLimit = INITIAL_LEADER_LIMIT;
let slideIndex = 0;
let slideInterval = null;
let autoSlideEnabled = true;
let dbInstance = null;
let isPreviewingFromAdmin = false;
let adminPreviewDate = "";
let activeClientLeaderId = null;
let activeClientLinkToken = "";
let activeClientVerified = false;
let activeShareLeaderId = null;
let activeShareLastLink = "";
let activeBillLeaderId = null;
const billSourceCache = Object.create(null);
let isSyncingNow = false;
let isPullingNow = false;
let pendingSyncAfterCurrent = false;
let autoPollInterval = null;
let chunkRenderFrameId = null;
let fieldSyncDebounceTimer = null;
let oscaWebsiteDeferredTimer = null;
let oscaWebsiteObserver = null;
let remoteApiVersion = Number(localStorage.getItem("osca_gdrive_api_version") || "1",);
function normalizeQualityMode(val) { const s = String(val || "")
.trim()
.toLowerCase();
if (s === "1" || s === "normal") return 1;
return "hq";
}
let downloadQualityScale = normalizeQualityMode(localStorage.getItem("osca_download_quality_scale") || "hq",);
let downloadEnhanceEnabled = downloadQualityScale === "hq";
const syncedAssetIds = new Set();
const dbCachedAssetIds = new Set();
const renderUrlCache = new Map();
function makeUniqueNameToken() { const now = new Date();
	const hh = String(now.getHours()).padStart(2, "0");
	const mm = String(now.getMinutes()).padStart(2, "0");
	const ss = String(now.getSeconds()).padStart(2, "0");
	const rnd = Math.random().toString(36).slice(2, 5);
	return `${hh}${mm}${ss}_${rnd}`;
}
function buildUniqueMediaFilename(rawName, slotTag, fallbackExt = "png") { const raw = String(rawName || "").trim();
	const extMatch = raw.match(/\.([a-z0-9]{2,5})$/i);
	const ext = String((extMatch ? extMatch[1] : fallbackExt) || fallbackExt).toLowerCase();
	const rawBase = raw.replace(/\.[^.]+$/, "").replace(/[^a-z0-9_-]+/gi, "_").replace(/^_+|_+$/g, "");
	const cleanBase = (rawBase || slotTag || "Media").slice(0, 26);
	const cleanTag = String(slotTag || "").replace(/[^a-z0-9_-]+/gi, "_").replace(/^_+|_+$/g, "");
	return `${cleanBase}${cleanTag ? "_" + cleanTag : ""}_${makeUniqueNameToken()}.${ext}`;
}
function ensureUniqueDownloadFilename(rawName, fallbackExt = "png") {
	const raw = String(rawName || `OSCA_Media.${fallbackExt}`).trim();
	const extMatch = raw.match(/\.([a-z0-9]{2,5})$/i);
	const ext = String((extMatch ? extMatch[1] : fallbackExt) || fallbackExt).toLowerCase();
	const base = raw.replace(/\.[^.]+$/, "").replace(/[\\/:*?"<>|]+/g, "_").replace(/\s+/g, "_");
	return `${base || "OSCA_Media"}_${makeUniqueNameToken()}.${ext}`;
}
const DATE_GALLERY_PAGE_SIZE = 12;
const LIBRARY_PAGE_SIZE = 16;
const SHARE_PAGE_SIZE = 12;
const ZIP_DOWNLOAD_CONCURRENCY = 3;
const BLOB_INLINE_THRESHOLD_BYTES = 120 * 1024 * 1024;
const BLOB_REF_PREFIX = "blobref://";
const blobAssetCache = new Map();
const blobObjectUrlCache = new Map();
const assetMemoryCache = new Map();
const thumbMemoryCache = new Map();
const inFlightAssetPromises = new Map();
const loadedDatePages = new Set();
const activeDateFetchSet = new Set();
let availableDateCounts = {};
let dateGalleryLimit = DATE_GALLERY_PAGE_SIZE;
let libraryRenderedLimit = LIBRARY_PAGE_SIZE;
const selectedDatePosterIds = new Set();
let datePostersObserver = null;
let savedLibraryObserver = null;
let sharedPhotosObserver = null;
let activeLightboxAsset = null;
let activeShareState = null;
function setRemoteApiVersion(v) { const num = Number(v || 1);
if (num > 0 && num !== remoteApiVersion) { remoteApiVersion = num;
localStorage.setItem("osca_gdrive_api_version", String(num));
}
}
function isBlobRefValue(val) { return Boolean(typeof val === "string" && val.startsWith(BLOB_REF_PREFIX)); }
function getBlobRefId(val) { return isBlobRefValue(val) ? val.slice(BLOB_REF_PREFIX.length) : ""; }
function registerLargeBlobAsset(assetId, blob, opts = {}) { if (!assetId || !blob) return "";
blobAssetCache.set(assetId, blob);
const oldObj = blobObjectUrlCache.get(assetId);
if (oldObj && oldObj.startsWith("blob:")) { try { URL.revokeObjectURL(oldObj); } catch (_) {}
}
let objUrl = "";
try { objUrl = URL.createObjectURL(blob);
blobObjectUrlCache.set(assetId, objUrl);
} catch (_) {}
const ref = `${BLOB_REF_PREFIX}${assetId}`;
assetMemoryCache.set(assetId, ref);
if (!opts.skipIdbWrite) writeSingleAssetToIDB(assetId, blob);
return ref;
}
function hydrateStoredAssetValue(id, rawVal) { if (!rawVal) return rawVal;
if (typeof Blob !== "undefined" && rawVal instanceof Blob) { return registerLargeBlobAsset(id, rawVal, { skipIdbWrite: true });
}
return rawVal;
}
function arrayBufferToBase64(buffer) { const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
const CHUNK = 0x8000;
let bin = "";
for (let i = 0; i < bytes.length; i += CHUNK) { bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
}
return btoa(bin);
}
function decodeBase64ChunkListToBlob(chunkParts, mime = "image/png") { const byteSlices = [];
let carry = "";
for (let i = 0; i < chunkParts.length; i++) { let seg = String(chunkParts[i] || "");
if (i === 0) { const commaIdx = seg.indexOf(",");
if (commaIdx !== -1) { const hdr = seg.slice(0, commaIdx);
const mm = hdr.match(/data:([^;]+)/i);
if (mm && !mime) mime = mm[1];
seg = seg.slice(commaIdx + 1);
}
}
seg = carry + seg.replace(/\s+/g, "");
const rem = seg.length % 4;
const decodeLen = i === chunkParts.length - 1 ? seg.length : seg.length - rem;
carry = i === chunkParts.length - 1 ? "" : seg.slice(decodeLen);
if (decodeLen > 0) { const binStr = atob(seg.slice(0, decodeLen));
const u8 = new Uint8Array(binStr.length);
for (let j = 0; j < binStr.length; j++) u8[j] = binStr.charCodeAt(j);
byteSlices.push(u8);
}
}
return new Blob(byteSlices, { type: mime || "image/png" });
}
async function assembleChunkedResponseToAsset(cacheKey, totalChunks, totalLength, mime, fetchChunkFn) { const indices = Array.from({ length: totalChunks }, (_, i) => i);
const parts = await runWithConcurrency(indices, 3, fetchChunkFn);
if (!parts.every(Boolean)) return null;
const estChars = totalLength || parts.reduce((acc, s) => acc + String(s || "").length, 0);
if (estChars > 150000000) { const blob = decodeBase64ChunkListToBlob(parts, mime || "image/png");
await writeSingleAssetToIDB(cacheKey, blob);
return registerLargeBlobAsset(cacheKey, blob, { skipIdbWrite: true });
}
const joined = parts.join("");
assetMemoryCache.set(cacheKey, joined);
writeSingleAssetToIDB(cacheKey, joined);
return joined;
}
async function readMediaInputAsset(file, assetId) { if (!file) return "";
if ((file.size || 0) <= BLOB_INLINE_THRESHOLD_BYTES) { const dataUrl = await readFileAsDataURL(file);
try { renderUrlCache.set(dataUrl, URL.createObjectURL(file)); } catch (_) {}
return dataUrl;
}
const ref = registerLargeBlobAsset(assetId, file, { skipIdbWrite: true });
await writeSingleAssetToIDB(assetId, file);
return ref;
}
async function resolveAssetBlob(assetId, rawVal) { if (typeof Blob !== "undefined" && rawVal instanceof Blob) return rawVal;
if (isBlobRefValue(rawVal)) { const rid = getBlobRefId(rawVal) || assetId;
if (rid && blobAssetCache.has(rid)) return blobAssetCache.get(rid);
if (rid) { const idbVal = await readSingleAssetFromIDB(rid);
if (idbVal instanceof Blob) { blobAssetCache.set(rid, idbVal);
return idbVal;
}
if (typeof idbVal === "string" && idbVal.startsWith("data:")) return dataUrlToBlob(idbVal);
}
}
if (typeof rawVal === "string" && rawVal.startsWith("data:")) return dataUrlToBlob(rawVal);
if (typeof rawVal === "string" && rawVal.startsWith("blob:")) { try { const r = await fetch(rawVal); if (r.ok) return await r.blob(); } catch (_) {}
}
if (typeof rawVal === "string" && /^https?:\/\//i.test(rawVal)) {
const fid = extractDriveFileId(rawVal);
if (fid && appState.gdriveUrl) { const proxied = await fetchDriveFileViaAppsScript(fid);
if (proxied) return await resolveAssetBlob(assetId, proxied);
}
try { const r = await fetch(rawVal); if (r.ok) return await r.blob(); } catch (_) {}
}
return null;
}
function dataUrlToBlob(dataUrl) { const commaIdx = dataUrl.indexOf(",");
if (commaIdx === -1) return null;
const header = dataUrl.slice(0, commaIdx);
const body = dataUrl.slice(commaIdx + 1);
const mimeMatch = header.match(/data:([^;]+)/i);
const mime = mimeMatch ? mimeMatch[1] : "application/octet-stream";
if (header.includes(";base64")) {
// Decode in 3MB base64 slices (divisible by 4) so large files never hit string/atob memory spikes
const SLICE_CHARS = 3145728;
if (body.length <= SLICE_CHARS) { const binStr = atob(body);
const bytes = new Uint8Array(binStr.length);
for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
return new Blob([bytes], { type: mime });
}
const parts = [];
for (let pos = 0; pos < body.length; pos += SLICE_CHARS) { const chunkStr = atob(body.slice(pos, pos + SLICE_CHARS));
const chunkBytes = new Uint8Array(chunkStr.length);
for (let j = 0; j < chunkStr.length; j++) chunkBytes[j] = chunkStr.charCodeAt(j);
parts.push(chunkBytes);
}
return new Blob(parts, { type: mime });
}
return new Blob([decodeURIComponent(body)], { type: mime });
}
/**
 * Converts large data: URLs once into short blob: object URLs so
 * 500 leader cards reuse one decoded image without duplicating MBs of base64 text.
 */
function getRenderSrc(rawSrc) { if (!rawSrc || typeof rawSrc !== "string") return "";
if (isBlobRefValue(rawSrc)) { const bid = getBlobRefId(rawSrc);
if (blobObjectUrlCache.has(bid)) return blobObjectUrlCache.get(bid);
const blob = blobAssetCache.get(bid);
if (blob) { try { const u = URL.createObjectURL(blob); blobObjectUrlCache.set(bid, u); return u; } catch (_) {}
}
return "";
}
if (!rawSrc.startsWith("data:") || rawSrc.length < 2048) return rawSrc;
const cached = renderUrlCache.get(rawSrc);
if (cached) return cached;
try { const blob = dataUrlToBlob(rawSrc);
if (!blob) return rawSrc;
const objUrl = URL.createObjectURL(blob);
renderUrlCache.set(rawSrc, objUrl);
return objUrl;
} catch (e) { return rawSrc;
}
}
async function runWithConcurrency(items, limit, worker) { if (!items || items.length === 0) return [];
const results = new Array(items.length);
let nextIdx = 0;
const workerCount = Math.min(limit, items.length);
await Promise.all(Array.from({ length: workerCount }, async () => { while (nextIdx < items.length) { const current = nextIdx++;
results[current] = await worker(items[current], current);
}
}),);
return results;
}
function getDisplayPosterSrc(poster) { if (!poster) return "";
if (poster.dataUrl && !poster.isAssetRef) { return getRenderSrc(poster.dataUrl);
}
const thm = poster.thumbDataUrl || thumbMemoryCache.get(poster.id) || "";
return thm ? getRenderSrc(thm) : "";
}
async function readSingleAssetFromIDB(key) { if (!key) return null;
if (!dbInstance) await initDB();
if (!dbInstance) return null;
return new Promise((resolve) => { try { const tx = dbInstance.transaction([ASSETS_STORE], "readonly");
const req = tx.objectStore(ASSETS_STORE).get(key);
req.onsuccess = () => resolve(req.result || null);
req.onerror = () => resolve(null);
} catch (_) { resolve(null);
}
});
}
async function writeSingleAssetToIDB(key, value) { if (!key || !value) return false;
if (!dbInstance) await initDB();
if (!dbInstance) return false;
return new Promise((resolve) => { try { const tx = dbInstance.transaction([ASSETS_STORE], "readwrite");
tx.objectStore(ASSETS_STORE).put(value, key);
tx.oncomplete = () => { dbCachedAssetIds.add(key);
resolve(true);
};
tx.onerror = () => resolve(false);
} catch (_) { resolve(false);
}
});
}
function saveLocalShareRecord(record) { if (!record || !record.shareId) return;
const items = Array.isArray(record.items) ? record.items : [];
items.forEach((it) => { if (it && it.pngOverlayId && isLoadedAssetValue(it.pngOverlayDataUrl)) { assetMemoryCache.set(it.pngOverlayId, it.pngOverlayDataUrl);
writeSingleAssetToIDB(it.pngOverlayId, it.pngOverlayDataUrl);
}
});
const lite = { shareId: record.shareId, title: record.title || "", dateKey: record.dateKey || "", createdAt: record.createdAt || Date.now(), hasPosters: items.length > 0, totalCount: items.length, items: items.map((it) => ({ id: it.id, kind: "poster", type: it.type || "image/jpeg", name: it.name || "Photo", dateKey: it.dateKey || record.dateKey || "", uploadedAt: it.uploadedAt || 0, pngOverlayId: it.pngOverlayId || null, })), };
try {
localStorage.setItem(
`osca_local_share_${record.shareId}`,
JSON.stringify(lite),);
} catch (_) {}
}
function getLocalShareRecord(shareId) { if (!shareId) return null;
try {
const raw = localStorage.getItem(`osca_local_share_${shareId}`);
if (!raw) return null;
return JSON.parse(raw);
} catch (_) { return null;
}
}
async function createPosterThumbnailDataUrl(srcUrl, maxDim = 360) { const resolved = isBlobRefValue(srcUrl) ? getRenderSrc(srcUrl) : srcUrl;
if (!resolved || typeof resolved !== "string" || (!resolved.startsWith("data:image/") && !resolved.startsWith("blob:"))) { return ""; }
if (resolved.startsWith("data:") && resolved.length < 18000) return resolved;
return new Promise((resolve) => { const img = new Image();
img.onload = () => { try { const w = img.naturalWidth || img.width || 0;
const h = img.naturalHeight || img.height || 0;
if (!w || !h) { resolve("");
return;
}
const scale = Math.min(1, maxDim / Math.max(w, h));
const tw = Math.max(1, Math.round(w * scale));
const th = Math.max(1, Math.round(h * scale));
const canvas = document.createElement("canvas");
canvas.width = tw;
canvas.height = th;
const ctx = canvas.getContext("2d");
ctx.imageSmoothingEnabled = true;
ctx.imageSmoothingQuality = "high";
ctx.drawImage(img, 0, 0, tw, th);
let out = "";
try { out = canvas.toDataURL("image/webp", 0.74);
} catch (_) {}
if (!out || !out.startsWith("data:image/webp")) { out = canvas.toDataURL("image/jpeg", 0.78);
}
canvas.width = 0;
canvas.height = 0;
resolve(out && (!resolved.startsWith("data:") || out.length < resolved.length) ? out : "");
} catch (_) { resolve("");
}
};
img.onerror = () => resolve("");
img.src = resolved;
});
}
async function ensurePosterOriginalLoaded(poster) { if (!poster || !poster.id) return null;
if (poster.dataUrl && !poster.isAssetRef && isLoadedAssetValue(poster.dataUrl)) { assetMemoryCache.set(poster.id, poster.dataUrl);
return poster.dataUrl;
}
const url = await fetchDriveAsset(poster.id);
if (url) { poster.dataUrl = url;
delete poster.isAssetRef;
syncedAssetIds.add(poster.id);
}
return poster.dataUrl || null;
}
function setSyncPillVisible(visible, label = "Syncing...") { const pill = document.getElementById("header-sync-pill");
if (!pill) return;
if (visible) {
pill.innerHTML = `<i class="fa-solid fa-rotate fa-spin mr-1"></i> ${escapeHtml(label)}`;
pill.classList.remove("hidden");
} else { pill.classList.add("hidden");
}
}
function buildRefreshedOscaWebsiteUrl() { const sep = OSCA_OFFICIAL_WEBSITE.includes("?") ? "&" : "?";
return `${OSCA_OFFICIAL_WEBSITE}${sep}refresh=${Date.now()}`;
}
function reloadClientOscaWebsite(silent = false) { const frame = document.getElementById("client-osca-website-frame");
if (!frame) return;
frame.src = buildRefreshedOscaWebsiteUrl();
if (!silent) showToast("oscaindia.com रीलोड हो रहा है...", "info");
}
function openFreshOscaWebsite(event, anchorEl) { if (event && typeof event.preventDefault === "function") event.preventDefault();
const freshUrl = buildRefreshedOscaWebsiteUrl();
reloadClientOscaWebsite(true);
try {
const win = window.open(freshUrl, "_blank", "noopener,noreferrer");
if (win) return false;
} catch (_) {}
if (anchorEl && anchorEl.setAttribute) {
anchorEl.setAttribute("href", freshUrl);
}
return true;
}
function scheduleDeferredOscaWebsiteLoad(forceRefresh = false) { const frame = document.getElementById("client-osca-website-frame");
if (!frame) return;
if (frame.getAttribute("src") && !forceRefresh) return;
const loadNow = () => { if (forceRefresh || !frame.getAttribute("src")) { frame.src = buildRefreshedOscaWebsiteUrl();
}
if (oscaWebsiteObserver) { oscaWebsiteObserver.disconnect();
oscaWebsiteObserver = null;
}
if (oscaWebsiteDeferredTimer) { clearTimeout(oscaWebsiteDeferredTimer);
oscaWebsiteDeferredTimer = null;
}
};
if (forceRefresh && frame.getAttribute("src")) { loadNow();
return;
}
if ("IntersectionObserver" in window && !oscaWebsiteObserver) { oscaWebsiteObserver = new IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) loadNow();
}, { rootMargin: "300px" },);
oscaWebsiteObserver.observe(frame);
}
if (!oscaWebsiteDeferredTimer) { oscaWebsiteDeferredTimer = setTimeout(loadNow, 1500);
}
}
/*************************************************************************
 * 2. DIRECT GOOGLE DRIVE IMAGE URL CONVERTER
 *************************************************************************/
function extractDriveFileId(rawUrl) { const url = String(rawUrl || "").trim();
if (!url) return null;
const fileMatch = url.match(/drive\.google\.com\/file\/d\/([a-zA-Z0-9_-]+)/);
if (fileMatch && fileMatch[1]) return fileMatch[1];
const openMatch = url.match(/drive\.google\.com\/open\?id=([a-zA-Z0-9_-]+)/);
if (openMatch && openMatch[1]) return openMatch[1];
const ucMatch = url.match(/drive\.google\.com\/(?:uc|thumbnail)\?.*id=([a-zA-Z0-9_-]+)/,);
if (ucMatch && ucMatch[1]) return ucMatch[1];
const lh3Match = url.match(/lh3\.googleusercontent\.com\/d\/([a-zA-Z0-9_-]+)/,);
if (lh3Match && lh3Match[1]) return lh3Match[1];
return null;
}
function normalizeImageUrl(rawUrl) { const url = String(rawUrl || "").trim();
if (!url) return "";
const fileId = extractDriveFileId(url);
if (fileId) {
return `https://drive.google.com/thumbnail?id=${fileId}&sz=w1600`;
}
return sanitizeSafeUrl(url, true);
}
/*************************************************************************
 * 3. MULTI-LAYER PERSISTENCE (IndexedDB v3 Split Asset Store + localStorage)
 *************************************************************************/
function initDB() { return new Promise((resolve) => { try { const req = indexedDB.open(DB_NAME, DB_VERSION);
req.onupgradeneeded = (e) => { const db = e.target.result;
if (!db.objectStoreNames.contains(STORE_NAME)) { db.createObjectStore(STORE_NAME);
}
if (!db.objectStoreNames.contains(CONFIG_STORE)) { db.createObjectStore(CONFIG_STORE);
}
if (!db.objectStoreNames.contains(ASSETS_STORE)) { db.createObjectStore(ASSETS_STORE);
}
};
req.onsuccess = (e) => { dbInstance = e.target.result;
resolve(dbInstance);
};
req.onerror = () => resolve(null);
} catch (err) { resolve(null);
}
});
}
const LEADER_PNG_SLOTS = ["png1", "png2"];
const LEADER_PNG_LS_KEY = "osca_leader_pngs_fallback_v1";
function escapeRegexStr(str) { return String(str || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function readLeaderPngLocalFallback() { try { const raw = localStorage.getItem(LEADER_PNG_LS_KEY);
if (!raw) return {};
const parsed = JSON.parse(raw);
return parsed && typeof parsed === "object" ? parsed : {};
} catch (err) { return {};
}
}
function writeLeaderPngLocalFallback(leaders) { try { const fallbackMap = {};
let totalChars = 0;
const MAX_PER_PNG_CHARS = 450000;
const MAX_TOTAL_CHARS = 1900000;
const delSet = new Set(appState.deletedAssetIds || []);
(leaders || []).forEach((l) => { if (!l || l.isDeleted) return;
const storeEntry = (pk, val, aid) => { if (!aid || delSet.has(aid) || !isLoadedAssetValue(val)) return;
if (fallbackMap[aid]) return;
const valStr = String(val);
if (valStr.startsWith("https://") || valStr.startsWith("http://")) {
if (totalChars + valStr.length <= MAX_TOTAL_CHARS) { fallbackMap[aid] = valStr;
totalChars += valStr.length;
}
return;
}
if (valStr.startsWith("data:") && valStr.length <= MAX_PER_PNG_CHARS && totalChars + valStr.length <= MAX_TOTAL_CHARS) { fallbackMap[aid] = valStr;
totalChars += valStr.length;
}
};
LEADER_PNG_SLOTS.forEach((pk) => {
storeEntry(pk, l[pk], l[`${pk}Id`] || `${pk}_${l.id}`);
});
if (l.pngsByDate && typeof l.pngsByDate === "object") { Object.keys(l.pngsByDate)
.sort((a, b) => b.localeCompare(a))
.forEach((dk) => { const bucket = l.pngsByDate[dk];
if (!bucket || typeof bucket !== "object") return;
LEADER_PNG_SLOTS.forEach((pk) => {
storeEntry(pk, bucket[pk], bucket[`${pk}Id`]);
});
});
}
});
if (Object.keys(fallbackMap).length > 0) { localStorage.setItem(LEADER_PNG_LS_KEY, JSON.stringify(fallbackMap));
} else { localStorage.removeItem(LEADER_PNG_LS_KEY);
}
} catch (err) {}
}
function findOrphanLeaderSlotInMap(sourceMap, delSet, leaderId, slotKey) { if (!sourceMap || !leaderId || !slotKey) return null;
const escapedId = escapeRegexStr(String(leaderId));
const rx = new RegExp(
`^${escapeRegexStr(slotKey)}_(?:leader_)?${escapedId}(?:_(\\d{4}-\\d{2}-\\d{2}))?(?:_(\\d+))?$`,
);
let best = null;
const visit = (val, key) => { if (!key || (delSet && delSet.has(key)) || !isLoadedAssetValue(val)) return;
const m = String(key).match(rx);
if (!m) return;
const ts = m[2] ? parseInt(m[2], 10) : 0;
if (!best || ts >= best.ts) { best = { id: String(key), val, ts };
}
};
if (typeof sourceMap.forEach === "function") { sourceMap.forEach((val, key) => visit(val, key));
} else { Object.keys(sourceMap).forEach((key) => visit(sourceMap[key], key));
}
return best;
}
function handleLeaderPngLoadError(imgEl, leaderId, slotKey) { if (!imgEl) return;
const curSrc = String(imgEl.getAttribute("src") || "");
const fileId = extractDriveFileId(curSrc);
const stage = imgEl.dataset.fallbackStage || "";
if (fileId && !stage) { imgEl.dataset.fallbackStage = "1";
imgEl.src = `https://lh3.googleusercontent.com/d/${fileId}=w1600`;
return;
}
if (fileId && stage === "1") { imgEl.dataset.fallbackStage = "2";
imgEl.src = `https://drive.google.com/uc?export=view&id=${fileId}`;
return;
}
if (stage !== "failed") { imgEl.dataset.fallbackStage = "failed";
imgEl.style.opacity = "0";
if (isAdminUnlocked() && !imgEl.dataset.warned) { imgEl.dataset.warned = "1";
showToast("Drive PNG link could not load — make sure Drive sharing is 'Anyone with the link' or upload the PNG file directly.", "error",);
}
}
}
window.handleLeaderPngLoadError = handleLeaderPngLoadError;
function restoreStateMetaBackup() { try { const rawMeta = localStorage.getItem("osca_state_meta_backup");
if (!rawMeta) return;
const meta = JSON.parse(rawMeta);
if (!meta) return;
if (meta.adminSecurityConfig && typeof meta.adminSecurityConfig === "object") {
const rCfg = normalizeAdminSecurityConfig(meta.adminSecurityConfig);
const lCfg = getAdminSecurityConfig();
if (rCfg.updatedAt >= lCfg.updatedAt) {
appState.adminSecurityConfig = applyAdminSecurityConfigRuntime(rCfg);
}
}
const delSet = new Set(Array.isArray(meta.deletedAssetIds) ? meta.deletedAssetIds : [],);
const canRecoverFromDrive = Boolean(appState.gdriveUrl || resolveInitialGDriveUrl(),);
const fallbackMap = readLeaderPngLocalFallback();
if (meta.postersByDate) { const cleanedPosters = {};
Object.keys(meta.postersByDate).forEach((dk) => { const list = (meta.postersByDate[dk] || [])
.map((p) => { if (!p || !p.id || delSet.has(p.id)) return null;
if (p.isLocalAsset && !p.dataUrl) { return canRecoverFromDrive ? { ...p, isLocalAsset: undefined, isAssetRef: true }
: null;
}
return p;
})
.filter(Boolean);
if (list.length > 0) cleanedPosters[dk] = list;
});
appState.postersByDate = cleanedPosters;
}
if (Array.isArray(meta.leaders)) { appState.leaders = meta.leaders.map((l) => { if (!l) return l;
const copy = { ...l };
LEADER_PNG_SLOTS.forEach((pk) => {
const idKey = `${pk}Id`;
if (copy[idKey] && delSet.has(copy[idKey])) { copy[pk] = null;
copy[idKey] = null;
} else if (!isLoadedAssetValue(copy[pk])) { const fbDirect = copy[idKey] ? fallbackMap[copy[idKey]] : null;
if (isLoadedAssetValue(fbDirect)) { copy[pk] = fbDirect;
} else if (!(Number(copy[`${pk}WipedAt`]) > 0)) { const orphanFb = findOrphanLeaderSlotInMap(fallbackMap, delSet, copy.id, pk,);
if (orphanFb) { copy[pk] = orphanFb.val;
copy[idKey] = orphanFb.id;
copy[`${pk}Date`] = extractDateStrFromAssetOrTs(orphanFb.id, orphanFb.ts) || copy[`${pk}Date`] || "";
} else if (copy[pk] === "__LOCAL_ASSET__" || copy[idKey]) { copy[pk] = canRecoverFromDrive && copy[idKey] ? "__ASSET_REF__" : null;
} else { copy[pk] = null;
}
} else { copy[pk] = null;
}
}
});
if (copy.pngsByDate && typeof copy.pngsByDate === "object") { const cleanPngDates = {};
Object.keys(copy.pngsByDate).forEach((rawDk) => { const dk = normalizeDateKey(rawDk);
const sb = copy.pngsByDate[rawDk];
if (!dk || !sb || typeof sb !== "object") return;
const outBucket = {};
LEADER_PNG_SLOTS.forEach((pk) => {
const idKey = `${pk}Id`;
const aid = sb[idKey] || null;
if (sb[`${pk}Cleared`] === true) {
outBucket[pk] = null;
outBucket[idKey] = null;
outBucket[`${pk}Date`] = "";
outBucket[`${pk}Cleared`] = true;
} else if (aid && delSet.has(aid)) { outBucket[pk] = null;
outBucket[idKey] = null;
outBucket[`${pk}Date`] = "";
} else if (isLoadedAssetValue(sb[pk])) { outBucket[pk] = sb[pk];
outBucket[idKey] = aid;
outBucket[`${pk}Date`] = sb[`${pk}Date`] || dk;
if (sb[`${pk}Name`]) outBucket[`${pk}Name`] = sb[`${pk}Name`];
} else if (aid) { const fbVal = fallbackMap[aid] || null;
if (isLoadedAssetValue(fbVal)) { outBucket[pk] = fbVal;
outBucket[idKey] = aid;
outBucket[`${pk}Date`] = sb[`${pk}Date`] || dk;
} else if (canRecoverFromDrive) { outBucket[pk] = "__ASSET_REF__";
outBucket[idKey] = aid;
outBucket[`${pk}Date`] = sb[`${pk}Date`] || dk;
}
}
});
if (Object.keys(outBucket).length > 0) cleanPngDates[dk] = outBucket;
});
copy.pngsByDate = cleanPngDates;
}
if (copy.namesByDate && typeof copy.namesByDate === "object") { copy.namesByDate = sanitizeNamesByDateMap(copy.namesByDate, true);
} else { copy.namesByDate = {};
}
if (copy.bill && copy.bill.id && delSet.has(copy.bill.id)) { copy.bill = null;
} else if (copy.bill && copy.bill.isLocalAsset && !copy.bill.dataUrl) { copy.bill = canRecoverFromDrive && copy.bill.id ? { ...copy.bill, isLocalAsset: undefined, isAssetRef: true }
: null;
}
return normalizeLeaderDateMaps(copy);
});
}
if (Array.isArray(meta.deletedAssetIds)) { appState.deletedAssetIds = meta.deletedAssetIds.slice(-1500);
}
if (Array.isArray(meta.deletedLeaderIds)) { appState.deletedLeaderIds = meta.deletedLeaderIds.slice(-1000);
}
appState.purgedLeaderIds = [];
appState.deletedLeaderIds = [];
try { localStorage.removeItem(PURGED_LEADERS_LS_KEY); } catch (_) {}
appState.leaders = (appState.leaders || []).map((l) => (l && l.isDeleted ? { ...l, isDeleted: false, deletedAt: 0 } : l));
} catch (err) {}
}
function resolveDefaultGDriveUrl(cfgUrl, cfgCustomUrl = "", cfgRev = "") {
if (!__oscaExplicitUrlGdriveThisBoot && !isLocalDevHost && DEFAULT_GDRIVE_URL.trim() && (__oscaMigratedBuiltinGDriveThisBoot || cfgRev !== BUILTIN_GDRIVE_REV)) {
writeCustomGDriveOverride("");
appState.gdriveUrl = DEFAULT_GDRIVE_URL.trim();
try {
localStorage.setItem("osca_gdrive_url", appState.gdriveUrl);
localStorage.setItem(BUILTIN_GDRIVE_REV_LS_KEY, BUILTIN_GDRIVE_REV);
} catch (_) {}
return cfgUrl !== appState.gdriveUrl || Boolean(cfgCustomUrl) || cfgRev !== BUILTIN_GDRIVE_REV;
}
const customOverride = readCustomGDriveOverride() || (isValidGDriveEndpointUrl(cfgCustomUrl) ? String(cfgCustomUrl).trim() : "");
if (customOverride) {
writeCustomGDriveOverride(customOverride);
appState.gdriveUrl = customOverride;
localStorage.setItem("osca_gdrive_url", customOverride);
return false;
}
if (!appState.gdriveUrl && cfgUrl && isValidGDriveEndpointUrl(cfgUrl)) {
appState.gdriveUrl = cfgUrl.trim();
localStorage.setItem("osca_gdrive_url", appState.gdriveUrl);
}
if (!appState.gdriveUrl && DEFAULT_GDRIVE_URL.trim()) {
appState.gdriveUrl = DEFAULT_GDRIVE_URL.trim();
localStorage.setItem("osca_gdrive_url", appState.gdriveUrl);
}
return false;
}
async function loadStateFromDB() { await initDB();
if (!dbInstance) { restoreStateMetaBackup();
resolveDefaultGDriveUrl("", "", BUILTIN_GDRIVE_REV);
return;
}
return new Promise((resolve) => { try { const tx = dbInstance.transaction([STORE_NAME, CONFIG_STORE, ASSETS_STORE], "readonly",);
const store = tx.objectStore(STORE_NAME);
const cfgStore = tx.objectStore(CONFIG_STORE);
const assetsStore = tx.objectStore(ASSETS_STORE);
const stateReq = store.get("fullState");
const cfgReq = cfgStore.get("gdriveUrl");
const cfgCustomReq = cfgStore.get("customGdriveUrl");
const cfgRevReq = cfgStore.get("builtinGdriveRev");
const syncedReq = cfgStore.get("syncedAssetIds");
const assetsMap = new Map();
assetsStore.openCursor().onsuccess = (ev) => { const cursor = ev.target.result;
if (cursor) { assetsMap.set(cursor.key, cursor.value);
dbCachedAssetIds.add(cursor.key);
cursor.continue();
}
};
tx.oncomplete = () => { if (Array.isArray(syncedReq.result)) { syncedReq.result.forEach((id) => syncedAssetIds.add(id));
}
if (stateReq.result) { const dbDelSet = new Set(Array.isArray(stateReq.result.deletedAssetIds)
? stateReq.result.deletedAssetIds
: [],);
const canDriveRecover = Boolean(cfgReq.result || appState.gdriveUrl || DEFAULT_GDRIVE_URL.trim(),);
const rawPosters = stateReq.result.postersByDate || {};
const hydratedPosters = {};
Object.keys(rawPosters).forEach((dateKey) => { const list = (rawPosters[dateKey] || [])
.map((p) => { if (!p || !p.id || dbDelSet.has(p.id)) return null;
const cachedThumb = assetsMap.get("thm_" + p.id) || thumbMemoryCache.get(p.id) || "";
if (cachedThumb) thumbMemoryCache.set(p.id, cachedThumb);
if (p.isLocalAsset && !p.dataUrl) { const cachedData = hydrateStoredAssetValue(p.id, assetsMap.get(p.id));
if (cachedData) { assetMemoryCache.set(p.id, cachedData);
return { ...p, dataUrl: cachedData, thumbDataUrl: cachedThumb || undefined, isLocalAsset: undefined, };
}
return canDriveRecover
? { ...p, thumbDataUrl: cachedThumb || undefined, isLocalAsset: undefined, isAssetRef: true, }
: null;
}
if (p.dataUrl && (p.dataUrl.startsWith("data:") || isBlobRefValue(p.dataUrl))) { assetMemoryCache.set(p.id, p.dataUrl);
}
return cachedThumb
? { ...p, thumbDataUrl: cachedThumb }
: p;
})
.filter(Boolean);
if (list.length > 0) hydratedPosters[dateKey] = list;
});
appState.postersByDate = hydratedPosters;
const fallbackMap = readLeaderPngLocalFallback();
let recoveredLocalOrphan = false;
appState.leaders = (stateReq.result.leaders || []).map((l) => { if (!l) return l;
const copy = { ...l };
LEADER_PNG_SLOTS.forEach((pk) => {
const idKey = `${pk}Id`;
if (copy[idKey] && dbDelSet.has(copy[idKey])) { copy[pk] = null;
copy[idKey] = null;
} else if (!isLoadedAssetValue(copy[pk])) { const directVal = (copy[idKey] && (hydrateStoredAssetValue(copy[idKey], assetsMap.get(copy[idKey])) || fallbackMap[copy[idKey]])) || null;
if (isLoadedAssetValue(directVal)) { copy[pk] = directVal;
} else if (!(Number(copy[`${pk}WipedAt`]) > 0)) { const orphanAsset = findOrphanLeaderSlotInMap(assetsMap, dbDelSet, copy.id, pk,) || findOrphanLeaderSlotInMap(fallbackMap, dbDelSet, copy.id, pk,);
if (orphanAsset) { copy[pk] = orphanAsset.val;
copy[idKey] = orphanAsset.id;
copy[`${pk}Date`] = extractDateStrFromAssetOrTs(orphanAsset.id, orphanAsset.ts) || copy[`${pk}Date`] || "";
recoveredLocalOrphan = true;
} else if (copy[idKey] && canDriveRecover) { copy[pk] = "__ASSET_REF__";
} else { copy[pk] = null;
}
}
}
});
if (copy.bill && copy.bill.id && dbDelSet.has(copy.bill.id)) { copy.bill = null;
} else if (copy.bill && copy.bill.isLocalAsset && !copy.bill.dataUrl) { const billData = assetsMap.get(copy.bill.id);
copy.bill = billData
? { ...copy.bill, dataUrl: billData, isLocalAsset: undefined }
: canDriveRecover && copy.bill.id
? { ...copy.bill, isLocalAsset: undefined, isAssetRef: true }
: null;
}
if (copy.pngsByDate && typeof copy.pngsByDate === "object") { const idbPngDates = {};
Object.keys(copy.pngsByDate).forEach((rawDk) => { const dk = normalizeDateKey(rawDk);
const sb = copy.pngsByDate[rawDk];
if (!dk || !sb || typeof sb !== "object") return;
const outBucket = {};
LEADER_PNG_SLOTS.forEach((pk) => {
const idKey = `${pk}Id`;
const aid = sb[idKey] || null;
if (sb[`${pk}Cleared`] === true) {
outBucket[pk] = null;
outBucket[idKey] = null;
outBucket[`${pk}Date`] = "";
outBucket[`${pk}Cleared`] = true;
} else if (aid && dbDelSet.has(aid)) { outBucket[pk] = null;
outBucket[idKey] = null;
outBucket[`${pk}Date`] = "";
} else if (isLoadedAssetValue(sb[pk])) { outBucket[pk] = sb[pk];
outBucket[idKey] = aid;
outBucket[`${pk}Date`] = sb[`${pk}Date`] || dk;
if (sb[`${pk}Name`]) outBucket[`${pk}Name`] = sb[`${pk}Name`];
} else if (aid) { const val = hydrateStoredAssetValue(aid, assetsMap.get(aid)) || fallbackMap[aid] || null;
if (isLoadedAssetValue(val)) { outBucket[pk] = val;
outBucket[idKey] = aid;
outBucket[`${pk}Date`] = sb[`${pk}Date`] || dk;
} else if (canDriveRecover) { outBucket[pk] = "__ASSET_REF__";
outBucket[idKey] = aid;
outBucket[`${pk}Date`] = sb[`${pk}Date`] || dk;
}
}
});
if (Object.keys(outBucket).length > 0) idbPngDates[dk] = outBucket;
});
copy.pngsByDate = idbPngDates;
}
if (copy.namesByDate && typeof copy.namesByDate === "object") { copy.namesByDate = sanitizeNamesByDateMap(copy.namesByDate, true);
} else { copy.namesByDate = {};
}
return normalizeLeaderDateMaps(copy);
});
if (Array.isArray(stateReq.result.deletedAssetIds)) { appState.deletedAssetIds = stateReq.result.deletedAssetIds.slice(-1500);
}
if (stateReq.result.adminSecurityConfig && typeof stateReq.result.adminSecurityConfig === "object") {
const dbCfg = normalizeAdminSecurityConfig(stateReq.result.adminSecurityConfig);
const curCfg = getAdminSecurityConfig();
if (dbCfg.updatedAt >= curCfg.updatedAt) {
appState.adminSecurityConfig = applyAdminSecurityConfigRuntime(dbCfg);
}
}
const hadLegacyPurged = Boolean(
(Array.isArray(stateReq.result.purgedLeaderIds) && stateReq.result.purgedLeaderIds.length > 0) ||
(Array.isArray(stateReq.result.deletedLeaderIds) && stateReq.result.deletedLeaderIds.length > 0) ||
readPurgedLeadersLocalBackup().length > 0 ||
(appState.leaders || []).some((l) => l && l.isDeleted)
);
appState.purgedLeaderIds = [];
appState.deletedLeaderIds = [];
try { localStorage.removeItem(PURGED_LEADERS_LS_KEY); } catch (_) {}
appState.leaders = (appState.leaders || []).map((l) => (l && l.isDeleted ? { ...l, isDeleted: false, deletedAt: 0 } : l));
const didMigrateGDrive = resolveDefaultGDriveUrl(cfgReq.result, cfgCustomReq.result, cfgRevReq.result);
if (recoveredLocalOrphan || hadLegacyPurged || didMigrateGDrive) { setTimeout(() => { saveStateToDB();
}, 50);
}
} else { restoreStateMetaBackup();
if (resolveDefaultGDriveUrl(cfgReq.result, cfgCustomReq.result, cfgRevReq.result)) {
setTimeout(() => { saveStateToDB(); }, 50);
}
}
resolve();
};
tx.onerror = () => { restoreStateMetaBackup();
resolveDefaultGDriveUrl("");
resolve();
};
} catch (err) { restoreStateMetaBackup();
resolveDefaultGDriveUrl("");
resolve();
}
});
}
function queueMediaBlobOrDataForDB(aid, rawVal, pendingEntries) { const isBlobRef = isBlobRefValue(rawVal);
	const storeVal = isBlobRef ? blobAssetCache.get(getBlobRefId(rawVal) || aid) : rawVal;
	if (storeVal && (!isBlobRef || !dbCachedAssetIds.has(aid))) pendingEntries.push([aid, storeVal]);
	return storeVal;
}
function saveStateToDB() { if (appState.gdriveUrl) { localStorage.setItem("osca_gdrive_url", appState.gdriveUrl);
}
const pendingAssetEntries = [];
const compactPosters = {};
const delSet = new Set(appState.deletedAssetIds || []);
Object.keys(appState.postersByDate || {}).forEach((dateKey) => { const items = (appState.postersByDate[dateKey] || [])
.filter((p) => p && p.id && !delSet.has(p.id))
.map((p) => { if (p && p.thumbDataUrl && p.thumbDataUrl.startsWith("data:")) { pendingAssetEntries.push(["thm_" + p.id, p.thumbDataUrl]);
thumbMemoryCache.set(p.id, p.thumbDataUrl);
}
if (p && p.dataUrl && isUploadableMediaData(p.dataUrl)) { queueMediaBlobOrDataForDB(p.id, p.dataUrl, pendingAssetEntries);
return { id: p.id, name: p.name, dateKey: p.dateKey || dateKey, uploadedAt: p.uploadedAt || Date.now(), isLocalAsset: true, };
}
if (p && p.thumbDataUrl) { const copyP = { ...p };
delete copyP.thumbDataUrl;
return copyP;
}
return p;
});
if (items.length > 0) compactPosters[dateKey] = items;
});
const isClientCtx = Boolean(activeClientLeaderId) && !isAdminUnlocked();
const sourceLeaders = isClientCtx
? (appState.leaders || []).filter((l) => l && (l.id === activeClientLeaderId || String(l.number) === String(activeClientLeaderId)),)
: (appState.leaders || []);
const compactLeaders = sourceLeaders.map((l) => { const compactPngsByDate = {};
if (l.pngsByDate && typeof l.pngsByDate === "object") { Object.keys(l.pngsByDate).forEach((rawDk) => { const dk = normalizeDateKey(rawDk);
const sb = l.pngsByDate[rawDk];
if (!dk || !sb || typeof sb !== "object") return;
const outB = {};
let hasAny = false;
LEADER_PNG_SLOTS.forEach((pk) => {
const aidKey = `${pk}Id`;
if (sb[`${pk}Cleared`] === true) {
outB[pk] = null;
outB[aidKey] = null;
outB[`${pk}Date`] = "";
outB[`${pk}Cleared`] = true;
hasAny = true;
return;
}
const val = sb[pk];
const aid = sb[aidKey] || null;
if (val && typeof val === "string" && isUploadableMediaData(val)) {
const finalId = aid || `${pk}_${l.id}_${dk}_${Date.now()}`;
queueMediaBlobOrDataForDB(finalId, val, pendingAssetEntries);
outB[pk] = "__LOCAL_ASSET__";
outB[aidKey] = finalId;
outB[`${pk}Date`] = sb[`${pk}Date`] || dk;
if (sb[`${pk}Name`]) outB[`${pk}Name`] = sb[`${pk}Name`];
hasAny = true;
} else if (val || aid) { outB[pk] = val || null;
outB[aidKey] = aid;
outB[`${pk}Date`] = sb[`${pk}Date`] || dk;
if (sb[`${pk}Name`]) outB[`${pk}Name`] = sb[`${pk}Name`];
hasAny = true;
}
});
if (hasAny) compactPngsByDate[dk] = outB;
});
}
const cleanNamesByDate = serializeLeaderNamesForStorage(l);
const copy = {
id: l.id,
number: l.number,
name: l.name,
nameDate: l.nameDate || "",
namesByDate: cleanNamesByDate,
lastLinkedName: l.lastLinkedName || "",
phone: l.phone,
address: l.address || "",
portalPassword: l.portalPassword || "",
portalPasswordHash:
l.portalPasswordHash ||
(l.portalPassword ? sha256Hex(l.portalPassword) : ""), shareSecret: l.shareSecret || "", shareSalt: l.shareSalt || "", customShareLink: l.customShareLink || "", png1: l.png1, png1Id: l.png1Id, png1Date: l.png1Date || "", png1Name: l.png1Name || "", png1WipedAt: Number(l.png1WipedAt) || 0, png2: l.png2, png2Id: l.png2Id, png2Date: l.png2Date || "", png2Name: l.png2Name || "", png2WipedAt: Number(l.png2WipedAt) || 0, pngsByDate: compactPngsByDate, watermark: normalizeLeaderWatermark(l.watermark) || null, bill: l.bill, billMeta: l.billMeta || null, isDeleted: false, deletedAt: 0, updatedAt: l.updatedAt || 0, };
LEADER_PNG_SLOTS.forEach((pk) => {
	if (copy[pk] && isUploadableMediaData(copy[pk])) {
	const aid = copy[`${pk}Id`] || `${pk}_${copy.id}`;
	copy[`${pk}Id`] = aid;
	queueMediaBlobOrDataForDB(aid, copy[pk], pendingAssetEntries);
	copy[pk] = "__LOCAL_ASSET__";
	}
});
if (copy.bill && copy.bill.dataUrl && copy.bill.dataUrl.startsWith("data:")
) {
const aid = copy.bill.id || `bill_${copy.id}`;
pendingAssetEntries.push([aid, copy.bill.dataUrl]);
copy.bill = { id: aid, name: copy.bill.name, type: copy.bill.type, isLocalAsset: true, };
}
return copy;
});
const compactSnapshot = { postersByDate: compactPosters, leaders: isClientCtx ? compactLeaders
.map((l) => ({ ...l, phone: "", portalPassword: "", customShareLink: "", }))
: compactLeaders, deletedAssetIds: (appState.deletedAssetIds || []).slice(-1500), deletedLeaderIds: (appState.deletedLeaderIds || []).slice(-1000), purgedLeaderIds: (appState.purgedLeaderIds || []).slice(-1000), adminSecurityConfig: isClientCtx ? undefined : getAdminSecurityConfig(), updatedAt: Date.now(), };
// Never store plaintext passwords, personal phones/addresses, or link secrets in unencrypted localStorage backups
const redactedMetaBackup = { ...compactSnapshot, leaders: (compactSnapshot.leaders || []).map((l) => l ? { ...l, phone: "", address: "", portalPassword: "", shareSecret: "", shareSalt: "", }
: l,), };
try { localStorage.setItem("osca_state_meta_backup", JSON.stringify(redactedMetaBackup),);
} catch (err) {}
writeLeaderPngLocalFallback(isClientCtx ? sourceLeaders : (appState.leaders || []));
if (!dbInstance) return Promise.resolve(false);
const isClosingErr = (err) => /closing|InvalidStateError|AbortError/i.test(`${err?.name || ""} ${err?.message || err || ""}`);
return new Promise((resolve) => { try { const tx = dbInstance.transaction([STORE_NAME, CONFIG_STORE, ASSETS_STORE], "readwrite",);
const store = tx.objectStore(STORE_NAME);
const cfgStore = tx.objectStore(CONFIG_STORE);
const assetsStore = tx.objectStore(ASSETS_STORE);
const pendingDbIds = [];
pendingAssetEntries.forEach(([aid, dataUrl]) => { if (!dbCachedAssetIds.has(aid)) { assetsStore.put(dataUrl, aid);
pendingDbIds.push(aid);
}
});
store.put(compactSnapshot, "fullState");
cfgStore.put(appState.gdriveUrl || "", "gdriveUrl");
cfgStore.put(readCustomGDriveOverride(), "customGdriveUrl");
cfgStore.put(BUILTIN_GDRIVE_REV, "builtinGdriveRev");
cfgStore.put(Array.from(syncedAssetIds), "syncedAssetIds");
const saveMetaOnlyFallback = (reason) => {
if (isClosingErr(reason)) { resolve(false); return; }
try { const mTx = dbInstance.transaction([STORE_NAME, CONFIG_STORE], "readwrite");
mTx.objectStore(STORE_NAME).put(compactSnapshot, "fullState");
mTx.objectStore(CONFIG_STORE).put(appState.gdriveUrl || "", "gdriveUrl");
mTx.objectStore(CONFIG_STORE).put(readCustomGDriveOverride(), "customGdriveUrl");
mTx.objectStore(CONFIG_STORE).put(BUILTIN_GDRIVE_REV, "builtinGdriveRev");
mTx.objectStore(CONFIG_STORE).put(Array.from(syncedAssetIds), "syncedAssetIds");
mTx.oncomplete = () => resolve(false);
mTx.onerror = () => resolve(false);
} catch (_) { console.error("IndexedDB fallback error:", reason);
resolve(false);
}
};
tx.oncomplete = () => { pendingDbIds.forEach((id) => dbCachedAssetIds.add(id));
resolve(true);
};
tx.onerror = (ev) => { const err = ev?.target?.error || ev;
if (!isClosingErr(err)) console.error("IndexedDB tx error:", err);
saveMetaOnlyFallback(err);
};
tx.onabort = (ev) => { const err = ev?.target?.error || ev;
if (!isClosingErr(err)) console.error("IndexedDB tx aborted:", err);
saveMetaOnlyFallback(err);
};
} catch (err) { if (!isClosingErr(err)) console.error("IndexedDB save error:", err);
resolve(false);
}
});
}
let _debouncedSaveDbTimer = null;
function scheduleStateSaveDB(delayMs = 180) {
if (_debouncedSaveDbTimer) clearTimeout(_debouncedSaveDbTimer);
_debouncedSaveDbTimer = setTimeout(() => {
_debouncedSaveDbTimer = null;
saveStateToDB();
}, delayMs);
}
function flushPendingStateSave() {
if (_debouncedSaveDbTimer) {
clearTimeout(_debouncedSaveDbTimer);
_debouncedSaveDbTimer = null;
saveStateToDB();
}
}
function markAssetsDeleted(assetIds) { const ids = (assetIds || []).filter(Boolean);
if (!ids.length) return;
const delSet = new Set(appState.deletedAssetIds || []);
ids.forEach((id) => { delSet.add(id);
dbCachedAssetIds.delete(id);
syncedAssetIds.delete(id);
});
appState.deletedAssetIds = Array.from(delSet).slice(-1500);
if (dbInstance) { try { const tx = dbInstance.transaction([ASSETS_STORE], "readwrite");
const assetsStore = tx.objectStore(ASSETS_STORE);
ids.forEach((id) => assetsStore.delete(id));
} catch (err) {}
}
}
function clearLocalAssetCachesById(aid) { if (!aid) return;
assetMemoryCache.delete(aid);
thumbMemoryCache.delete(aid);
blobAssetCache.delete(aid);
const bObj = blobObjectUrlCache.get(aid);
if (bObj && bObj.startsWith("blob:")) { try { URL.revokeObjectURL(bObj); } catch (_) {} }
blobObjectUrlCache.delete(aid);
dbCachedAssetIds.delete(aid);
dbCachedAssetIds.delete(`thm_${aid}`);
selectedDatePosterIds.delete(aid);
}
function isAppStandaloneInstalled() {
  try {
    if (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) return true;
    if (window.navigator && window.navigator.standalone === true) return true;
    if (localStorage.getItem(PWA_INSTALLED_LS_KEY) === "1") return true;
  } catch (_) {}
  return false;
}
function getPwaTokenKey(tokenStr = "") {
  const raw = String(tokenStr || activeClientLinkToken || new URLSearchParams(window.location.search).get("l") || new URLSearchParams(window.location.search).get("leader") || "").trim();
  return raw ? sha256Hex(raw).slice(0, 12) : "global";
}
function syncClientPwaInstallUi() {
  const installed = isAppStandaloneInstalled();
  try {
    document.documentElement.classList.toggle("is-pwa-installed", installed);
  } catch (_) {}
  const dlBtn = document.getElementById("client-pwa-download-btn");
  if (dlBtn) {
    dlBtn.classList.toggle("hidden", installed);
  }
  const modal = document.getElementById("client-pwa-popup-modal");
  if (modal && installed) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}
function markClientPwaInstalled() {
  try {
    localStorage.setItem(PWA_INSTALLED_LS_KEY, "1");
    localStorage.setItem(PWA_POPUP_SEEN_LS_KEY, "1");
  } catch (_) {}
  deferredPwaInstallPrompt = null;
  syncClientPwaInstallUi();
}
function maybeShowLifetimeClientPwaPopup(tokenStr = "") {
  if (isPreviewingFromAdmin || isAppStandaloneInstalled()) return false;
  try {
    if (localStorage.getItem(PWA_POPUP_SEEN_LS_KEY) === "1") return false;
    const tokKey = getPwaTokenKey(tokenStr);
    if (localStorage.getItem(`${PWA_DECLINED_TOKEN_PREFIX}${tokKey}`) === "1") return false;
    const modal = document.getElementById("client-pwa-popup-modal");
    if (!modal) return false;
    localStorage.setItem(PWA_POPUP_SEEN_LS_KEY, "1");
    modal.classList.remove("hidden");
    modal.classList.add("flex");
    return true;
  } catch (_) {}
  return false;
}
function declineClientPwaInstallPopup() {
  const modal = document.getElementById("client-pwa-popup-modal");
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
  try {
    localStorage.setItem(PWA_POPUP_SEEN_LS_KEY, "1");
    localStorage.setItem(`${PWA_DECLINED_TOKEN_PREFIX}${getPwaTokenKey()}`, "1");
  } catch (_) {}
}
async function triggerClientPwaInstall(fromPopup = false) {
  const modal = document.getElementById("client-pwa-popup-modal");
  if (fromPopup && modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
    try { localStorage.setItem(PWA_POPUP_SEEN_LS_KEY, "1"); } catch (_) {}
  }
  if (isAppStandaloneInstalled()) {
    syncClientPwaInstallUi();
    return true;
  }
  if (deferredPwaInstallPrompt) {
    try {
      deferredPwaInstallPrompt.prompt();
      const choice = await deferredPwaInstallPrompt.userChoice;
      if (choice && choice.outcome === "accepted") {
        markClientPwaInstalled();
        showToast("OSCA INDIA ऐप सफलतापूर्वक इंस्टॉल हो गया!", "success");
        return true;
      }
      if (fromPopup) declineClientPwaInstallPopup();
      deferredPwaInstallPrompt = null;
      return false;
    } catch (_) {}
  }
  const ua = navigator.userAgent || "";
  const isIos = /iPhone|iPad|iPod/i.test(ua);
  showToast(
    isIos
      ? "Safari के Share (⬆️) बटन पर टैप कर 'Add to Home Screen' चुनें!"
      : "ब्राउज़र मेन्यू (⋮) में 'Install App / Add to Home Screen' पर टैप करें!",
    "info",
    4500,
  );
  return false;
}
window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  deferredPwaInstallPrompt = e;
  syncClientPwaInstallUi();
});
window.addEventListener("appinstalled", () => {
  markClientPwaInstalled();
});
function formatHindiLeaderNameLabel(rawName) {
  const clean = String(rawName || "").trim();
  if (!clean || /^Leader\s*#?\d*$/i.test(clean) || /^नेता\s*जी$/i.test(clean)) return "";
  return clean;
}
function saveClientNameHintForToken(tokenStr, leaderObj) {
  const tok = String(tokenStr || "").trim();
  if (!tok || !leaderObj) return;
  const rawName = formatHindiLeaderNameLabel(getLeaderDisplayNameForDate(leaderObj, liveTodayStr));
  if (!rawName) return;
  try {
    localStorage.setItem(`${CLIENT_NAME_HINT_PREFIX}${getPwaTokenKey(tok)}`, rawName);
  } catch (_) {}
}
function saveClientPhotoHintForToken(tokenStr, rawSrc) {
  const tok = String(tokenStr || "").trim();
  if (!tok || !rawSrc || !isLoadedAssetValue(rawSrc)) return;
  const tokKey = getPwaTokenKey(tok);
  const src = getRenderSrc(rawSrc);
  if (!src) return;
  if (src.startsWith("data:") && src.length <= 16000) {
    try { localStorage.setItem(`${CLIENT_PHOTO_HINT_PREFIX}${tokKey}`, src); } catch (_) {}
    return;
  }
  try {
    const img = new Image();
    img.crossOrigin = "anonymous";
    img.referrerPolicy = "no-referrer";
    img.onload = () => {
      try {
        const w = 112;
        const h = 140;
        const c = document.createElement("canvas");
        c.width = w;
        c.height = h;
        const cx = c.getContext("2d");
        cx.clearRect(0, 0, w, h);
        const arImg = (img.naturalWidth || w) / Math.max(1, img.naturalHeight || h);
        const arBox = w / h;
        let dw = w, dh = h, dx = 0, dy = 0;
        if (arImg > arBox) { dh = w / arImg; dy = (h - dh) / 2; }
        else { dw = h * arImg; dx = (w - dw) / 2; }
        cx.drawImage(img, dx, dy, dw, dh);
        const compact = c.toDataURL("image/png");
        if (compact && compact.length <= 28000) {
          localStorage.setItem(`${CLIENT_PHOTO_HINT_PREFIX}${tokKey}`, compact);
        } else {
          cx.fillStyle = "#0b1120";
          cx.fillRect(0, 0, w, h);
          cx.drawImage(img, dx, dy, dw, dh);
          const jpgCompact = c.toDataURL("image/jpeg", 0.72);
          if (jpgCompact && jpgCompact.length <= 18000) {
            localStorage.setItem(`${CLIENT_PHOTO_HINT_PREFIX}${tokKey}`, jpgCompact);
          }
        }
      } catch (_) {}
    };
    img.src = src;
  } catch (_) {}
}
function resolveClientPreviewPhotoSrc(leaderObj, tokenStr = "", explicitSrc = "") {
  if (explicitSrc && isLoadedAssetValue(explicitSrc)) return getRenderSrc(explicitSrc);
  if (leaderObj && typeof leaderObj === "object") {
    const p1 = getLeaderPngForDateStrict(leaderObj, "png1", liveTodayStr);
    if (p1 && isLoadedAssetValue(p1.data)) return getRenderSrc(p1.data);
    const p2 = getLeaderPngForDateStrict(leaderObj, "png2", liveTodayStr);
    if (p2 && isLoadedAssetValue(p2.data)) return getRenderSrc(p2.data);
    if (isLoadedAssetValue(leaderObj.png1)) return getRenderSrc(leaderObj.png1);
    if (isLoadedAssetValue(leaderObj.png2)) return getRenderSrc(leaderObj.png2);
  }
  if (tokenStr) {
    try {
      const hint = localStorage.getItem(`${CLIENT_PHOTO_HINT_PREFIX}${getPwaTokenKey(tokenStr)}`) || "";
      if (hint && isLoadedAssetValue(hint)) return hint;
    } catch (_) {}
  }
  return "";
}
function updateClientLoadingWelcome(leaderOrName, tokenStr = "", photoSrcHint = "") {
  const welcomeEl = document.getElementById("client-loading-welcome");
  const statusEl = document.getElementById("client-loading-status");
  const photoWrapEl = document.getElementById("client-loading-photo-wrap");
  const photoImgEl = document.getElementById("client-loading-photo");
  let resolvedName = "";
  const leaderObj = (leaderOrName && typeof leaderOrName === "object") ? leaderOrName : null;
  if (typeof leaderOrName === "string") {
    resolvedName = formatHindiLeaderNameLabel(leaderOrName);
  } else if (leaderObj) {
    resolvedName = formatHindiLeaderNameLabel(getLeaderDisplayNameForDate(leaderObj, liveTodayStr));
  }
  if (!resolvedName && tokenStr) {
    try {
      resolvedName = formatHindiLeaderNameLabel(localStorage.getItem(`${CLIENT_NAME_HINT_PREFIX}${getPwaTokenKey(tokenStr)}`) || "");
    } catch (_) {}
  }
  if (welcomeEl) {
    if (resolvedName) {
      welcomeEl.innerHTML = `\u{1F64F} स्वागत है माननीय <span id="client-loading-leader-name" class="text-cyan-300">${escapeHtml(resolvedName)}</span> जी!`;
    } else {
      welcomeEl.innerHTML = `\u{1F64F} स्वागत है माननीय <span id="client-loading-leader-name" class="text-cyan-300">नेता जी</span>`;
    }
  }
  if (statusEl && resolvedName) {
    statusEl.textContent = "आपके नाम व फ़ोटो के साथ आज का विशेष पोस्टर तैयार हो रहा है \u2728 कृपया प्रतीक्षा करें...";
  }
  const crestEl = document.getElementById("client-loading-neta-crest");
  if (photoWrapEl && photoImgEl) {
    const resolvedPhoto = resolveClientPreviewPhotoSrc(leaderObj, tokenStr, photoSrcHint);
    if (resolvedPhoto) {
      if (photoImgEl.getAttribute("src") !== resolvedPhoto) photoImgEl.setAttribute("src", resolvedPhoto);
      photoWrapEl.classList.remove("hidden");
      photoWrapEl.classList.add("flex");
      if (crestEl) crestEl.classList.add("hidden");
    } else {
      photoWrapEl.classList.add("hidden");
      photoWrapEl.classList.remove("flex");
      if (crestEl) crestEl.classList.remove("hidden");
    }
  }
}
function purgeNonTodayClientPosters() {
  if (!appState || !appState.postersByDate) return;
  Object.keys(appState.postersByDate).forEach((dk) => {
    if (dk !== liveTodayStr) {
      const removedList = appState.postersByDate[dk] || [];
      removedList.forEach((p) => { if (p && p.id) clearLocalAssetCachesById(p.id); });
      delete appState.postersByDate[dk];
    }
  });
}
async function wipeAllClientDeviceCacheStorage(options = {}) {
  clearVolatileClientAuth();
  try { assetMemoryCache.clear(); } catch (_) {}
  try { thumbMemoryCache.clear(); } catch (_) {}
  try { blobAssetCache.clear(); } catch (_) {}
  try {
    blobObjectUrlCache.forEach((url) => {
      if (url && String(url).startsWith("blob:")) { try { URL.revokeObjectURL(url); } catch (_) {} }
    });
    blobObjectUrlCache.clear();
  } catch (_) {}
  try { dbCachedAssetIds.clear(); } catch (_) {}
  try { syncedAssetIds.clear(); } catch (_) {}
  try { selectedDatePosterIds.clear(); } catch (_) {}
  if (appState) {
    appState.postersByDate = {};
    appState.leaders = [];
    appState.deletedAssetIds = [];
    appState.deletedLeaderIds = [];
    appState.purgedLeaderIds = [];
  }
  try {
    localStorage.removeItem(STATE_META_BACKUP_KEY);
    localStorage.removeItem(LEADER_PNG_LS_KEY);
    localStorage.removeItem(PURGED_LEADERS_LS_KEY);
    localStorage.removeItem(CLIENT_LAST_DATE_LS_KEY);
    if (!options.keepLastToken) localStorage.removeItem(CLIENT_LAST_TOKEN_LS_KEY);
    for (let i = localStorage.length - 1; i >= 0; i--) {
      const k = localStorage.key(i);
      if (k && (k.startsWith(CLIENT_NAME_HINT_PREFIX) || k.startsWith(CLIENT_PHOTO_HINT_PREFIX))) {
        localStorage.removeItem(k);
      }
    }
  } catch (_) {}
  if (dbInstance) {
    await new Promise((resolve) => {
      try {
        const tx = dbInstance.transaction([STORE_NAME, ASSETS_STORE], "readwrite");
        tx.objectStore(STORE_NAME).clear();
        tx.objectStore(ASSETS_STORE).clear();
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
        tx.onabort = () => resolve(false);
      } catch (_) {
        resolve(false);
      }
    });
  }
  ensureLeaderSlots();
}
function collectAllLeaderAssetIds(leader) { if (!leader || typeof leader !== "object") return [];
const ids = new Set();
if (leader.png1Id) ids.add(leader.png1Id);
if (leader.png2Id) ids.add(leader.png2Id);
if (leader.bill && leader.bill.id) ids.add(leader.bill.id);
if (leader.pngsByDate && typeof leader.pngsByDate === "object") { Object.keys(leader.pngsByDate).forEach((dk) => { const bucket = leader.pngsByDate[dk];
if (!bucket || typeof bucket !== "object") return;
LEADER_PNG_SLOTS.forEach((pk) => { const aid = bucket[`${pk}Id`];
if (aid) ids.add(aid);
});
});
}
return Array.from(ids);
}
async function permanentlyDeleteAssetsFromCloudAndLocal(assetIds, options = {}) { const ids = Array.from(new Set((assetIds || []).filter(Boolean)));
if (!ids.length) return;
ids.forEach((aid) => clearLocalAssetCachesById(aid));
markAssetsDeleted(ids);
await saveStateToDB();
if (appState.gdriveUrl) { try { if (remoteApiVersion >= 2) { await postToDriveWithRetry({ action: "deleteAssetsBatch", assetIds: ids, });
} else { await Promise.all(ids.map((aid) => postToDriveWithRetry({ action: "deleteAsset", assetId: aid, }).catch(() => {}),),);
}
} catch (_) { await Promise.all(ids.map((aid) => postToDriveWithRetry({ action: "deleteAsset", assetId: aid, }).catch(() => {}),),);
}
if (!options.skipSync) { await syncNowToCloud(true);
}
}
}
const PURGED_LEADERS_LS_KEY = "osca_purged_leaders_v1";
function readPurgedLeadersLocalBackup() { try { const raw = localStorage.getItem(PURGED_LEADERS_LS_KEY);
if (!raw) return [];
const arr = JSON.parse(raw);
return Array.isArray(arr) ? arr.map((x) => String(x).replace(/^leader_/i, "").trim()).filter(Boolean) : [];
} catch (_) { return [];
}
}
function writePurgedLeadersLocalBackup(ids) { try { const clean = Array.from(new Set((ids || []).map((x) => String(x).replace(/^leader_/i, "").trim()).filter(Boolean))).slice(-1000);
if (clean.length > 0) localStorage.setItem(PURGED_LEADERS_LS_KEY, JSON.stringify(clean));
else localStorage.removeItem(PURGED_LEADERS_LS_KEY);
} catch (_) {}
}
function markLeaderDeleted(leaderNum) { const key = String(leaderNum || "").replace(/^leader_/i, "").trim();
if (!key) return;
const set = new Set(appState.deletedLeaderIds || []);
set.add(key);
appState.deletedLeaderIds = Array.from(set).slice(-1000);
}
function markLeaderPurged(leaderNum) { const key = String(leaderNum || "").replace(/^leader_/i, "").trim();
if (!key) return;
markLeaderDeleted(key);
const set = new Set([...(appState.purgedLeaderIds || []), ...readPurgedLeadersLocalBackup()]);
set.add(key);
appState.purgedLeaderIds = Array.from(set).slice(-1000);
writePurgedLeadersLocalBackup(appState.purgedLeaderIds);
}
function unmarkLeaderDeleted(leaderNum) { const key = String(leaderNum || "").replace(/^leader_/i, "").trim();
if (!key) return;
appState.deletedLeaderIds = (appState.deletedLeaderIds || []).filter((x) => x !== key,);
appState.purgedLeaderIds = (appState.purgedLeaderIds || []).filter((x) => x !== key,);
writePurgedLeadersLocalBackup(appState.purgedLeaderIds);
}
function isLeaderMarkedDeleted(leader, rawParam = "") { const key = String((leader && (leader.number || leader.id)) || rawParam || "",).replace(/^leader_/i, "").trim();
if (leader && leader.isDeleted) return true;
if (key && (appState.deletedLeaderIds || []).includes(key)) return true;
if (key && ((appState.purgedLeaderIds || []).includes(key) || readPurgedLeadersLocalBackup().includes(key))) return true;
return false;
}
/*************************************************************************
 * 4. TOAST & CONFIRMATION CONTROLS
 *************************************************************************/
function showToast(message, type = "success") { const container = document.getElementById("toast-container");
const toast = document.createElement("div");
const styles = { success: "bg-slate-900/95 text-white border-emerald-400 border border-emerald-500/30", error: "bg-red-950/95 text-white border-red-400 border border-red-500/30", info: "bg-slate-900/95 text-white border-cyan-400 border border-cyan-500/30", };
const icons = { success: "fa-circle-check text-emerald-400", error: "fa-circle-exclamation text-red-400", info: "fa-circle-info text-cyan-400", };
toast.className = `pointer-events-auto flex items-center gap-3 px-4 py-3 rounded-xl shadow-xl border-l-4 ${styles[type] || styles.info} text-xs sm:text-sm font-medium transition-all duration-300`;
toast.innerHTML = `<i class="fa-solid ${icons[type] || icons.info} text-base shrink-0"></i><span>${message}</span>`;
container.appendChild(toast);
setTimeout(() => { toast.style.opacity = "0";
setTimeout(() => toast.remove(), 300);
}, 3200);
}
function showConfirm(title, message, onConfirm, altOpts = null) { const modal = document.getElementById("confirm-modal");
document.getElementById("confirm-title").textContent = title;
document.getElementById("confirm-message").textContent = message;
const okBtn = document.getElementById("confirm-ok-btn");
let altBtn = document.getElementById("confirm-alt-btn");
if (!altBtn && okBtn && okBtn.parentNode) { altBtn = document.createElement("button");
altBtn.id = "confirm-alt-btn";
altBtn.className = "hidden px-4 py-2.5 rounded-xl text-sm font-bold text-white bg-rose-700 hover:bg-rose-600 transition shadow-sm";
okBtn.parentNode.appendChild(altBtn);
}
const defaultOkClass = "px-4 py-2.5 rounded-xl text-sm font-semibold text-white bg-red-600 hover:bg-red-500 transition shadow-sm";
const defaultAltClass = "hidden px-4 py-2.5 rounded-xl text-sm font-bold text-white bg-rose-700 hover:bg-rose-600 transition shadow-sm";
const cancelBtn = document.getElementById("confirm-cancel-btn");
if (okBtn) {
okBtn.className = (altOpts && altOpts.okClass) || defaultOkClass;
okBtn.textContent = (altOpts && altOpts.okLabel) || "Yes, Proceed";
}
const close = () => { modal.classList.add("hidden");
modal.classList.remove("flex");
if (okBtn) okBtn.className = defaultOkClass;
if (altBtn) { altBtn.className = defaultAltClass;
altBtn.onclick = null;
}
};
okBtn.onclick = () => { close();
onConfirm();
};
if (altBtn) { if (altOpts && typeof altOpts.onAlt === "function") { altBtn.className = (altOpts.altClass || "px-4 py-2.5 rounded-xl text-sm font-bold text-white bg-rose-700 hover:bg-rose-600 transition shadow-sm");
altBtn.textContent = altOpts.altLabel || "Permanent Delete";
altBtn.onclick = () => { close();
altOpts.onAlt();
};
} else { altBtn.className = defaultAltClass;
altBtn.onclick = null;
}
}
cancelBtn.onclick = close;
modal.classList.remove("hidden");
modal.classList.add("flex");
}
/*************************************************************************
 * 5. LEADER SLOTS (#1 TO #500) & SAVED LIBRARY
 *************************************************************************/
function createSample4x5Poster(labelText = "TODAY'S 4:5 POSTER") {
const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="1000" viewBox="0 0 800 1000">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#070a12"/><stop offset="50%" stop-color="#0e1526"/><stop offset="100%" stop-color="#0a1628"/></linearGradient></defs><rect width="800" height="1000" fill="url(#g)"/><rect x="55" y="55" width="690" height="630" rx="28" fill="none" stroke="#00f0ff" stroke-opacity="0.55" stroke-width="4" stroke-dasharray="14 10"/><text x="400" y="295" font-family="Arial, sans-serif" font-size="38" font-weight="bold" fill="#00f0ff" text-anchor="middle">OSCA INDIA STUDIO</text><text x="400" y="350" font-family="Arial, sans-serif" font-size="28" font-weight="bold" fill="#ffffff" text-anchor="middle">${labelText}</text><text x="400" y="405" font-family="Arial, sans-serif" font-size="21" fill="#94a3b8" text-anchor="middle">4:5 Aspect Ratio Campaign Poster Stage</text>
</svg>`;
return "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
}
function ensureLeaderSlots() {
appState.purgedLeaderIds = [];
appState.deletedLeaderIds = [];
try { localStorage.removeItem(PURGED_LEADERS_LS_KEY); } catch (_) {}
const existingByNum = new Map();
let maxSeenNum = 0;
const canMintSecrets = isAdminUnlocked();
appState.leaders.forEach((l) => { const num = parseLeaderSlotNumber(l);
if (num) { maxSeenNum = Math.max(maxSeenNum, num);
const prev = existingByNum.get(num);
if (!prev || (l.updatedAt || 0) >= (prev.updatedAt || 0)) {
const rawName = String(l.name || "").trim();
const cleanName = l.isDeleted ? "" : (rawName || `Leader #${num}`);
const nextObj = {
...l,
id: String(num),
number: num,
name: cleanName || `Leader #${num}`,
nameDate: l.isDeleted ? "" : l.nameDate || "",
namesByDate: l.isDeleted ? {} : sanitizeNamesByDateMap(l.namesByDate, false),
phone: l.isDeleted ? "" : l.phone || "",
address: l.isDeleted ? "" : l.address || "",
portalPassword: l.isDeleted ? "" : l.portalPassword || "",
portalPasswordHash: l.isDeleted
? ""
: l.portalPasswordHash ||
(l.portalPassword ? sha256Hex(l.portalPassword) : ""),
shareSecret: l.isDeleted ? "" : String(l.shareSecret || ""),
shareSalt: l.isDeleted ? "" : String(l.shareSalt || ""),
customShareLink: l.isDeleted ? "" : l.customShareLink || "",
png1: l.isDeleted ? null : l.png1, png1Id: l.isDeleted ? null : l.png1Id, png2: l.isDeleted ? null : l.png2, png2Id: l.isDeleted ? null : l.png2Id, pngsByDate: l.isDeleted ? {} : (l.pngsByDate && typeof l.pngsByDate === "object" ? l.pngsByDate : {}), watermark: l.isDeleted ? null : (normalizeLeaderWatermark(l.watermark) || null), bill: l.isDeleted ? null : l.bill, billMeta: l.isDeleted ? null : l.billMeta || null, isDeleted: false, deletedAt: 0, updatedAt: l.isDeleted ? 0 : (l.updatedAt || 0), };
if (canMintSecrets && (!nextObj.shareSecret || !nextObj.shareSalt)) { ensureLeaderShareSecret(nextObj);
}
existingByNum.set(num, nextObj);
}
}
});
const targetCount = Math.max(DEFAULT_LEADER_SLOTS, appState.leaders.length, maxSeenNum);
const normalized = [];
for (let num = 1; num <= targetCount; num++) {
if (existingByNum.has(num)) { normalized.push(existingByNum.get(num));
} else {
const createdSlot = {
id: String(num),
number: num,
name: `Leader #${num}`,
nameDate: "",
namesByDate: {},
phone: "", address: "", portalPassword: "", portalPasswordHash: "", shareSecret: "", shareSalt: "", customShareLink: "", png1: null, png1Id: null, png2: null, png2Id: null, pngsByDate: {}, watermark: null, bill: null, billMeta: null, isDeleted: false, deletedAt: 0, };
if (canMintSecrets) { ensureLeaderShareSecret(createdSlot);
}
normalized.push(createdSlot);
}
}
normalized.sort((a, b) => (a.number || 0) - (b.number || 0));
appState.leaders = normalized.map((l) => normalizeLeaderDateMaps(l));
saveStateToDB();
}
function addNewLeaderSlot() { let maxNum = 0;
appState.leaders.forEach((l) => { const n = parseLeaderSlotNumber(l) || Number(l.number) || 0;
if (n > maxNum) maxNum = n;
});
const nextNum = maxNum + 1;
const newLeader = {
id: String(nextNum),
number: nextNum,
name: `Leader #${nextNum}`,
nameDate: "",
namesByDate: {},
phone: "", address: "", portalPassword: "", portalPasswordHash: "", shareSecret: "", shareSalt: "", customShareLink: "", png1: null, png1Id: null, png2: null, png2Id: null, pngsByDate: {}, watermark: null, bill: null, billMeta: null, };
ensureLeaderShareSecret(newLeader);
appState.leaders.push(newLeader);
renderedLeaderLimit = appState.leaders.length;
saveStateToDB();
renderLeadersBatch(false);
jumpToLeaderSection(newLeader.id);
if (appState.gdriveUrl) syncNowToCloud(true);
showToast(`Added Leader #${nextNum}!`, "success");
}
function extractDateStrFromAssetOrTs(rawId, tsVal) { const m = String(rawId || "").match(/(\d{4}-\d{2}-\d{2})/);
if (m) return m[1];
const num = Number(tsVal) || 0;
if (num > 0) { const dt = new Date(num);
if (!Number.isNaN(dt.getTime())) { const y = dt.getFullYear();
const mo = String(dt.getMonth() + 1).padStart(2, "0");
const da = String(dt.getDate()).padStart(2, "0");
return `${y}-${mo}-${da}`;
}
}
const tsMatch = String(rawId || "").match(/_(\d{12,14})(?:_|$)/);
if (tsMatch) { const dt = new Date(Number(tsMatch[1]));
if (!Number.isNaN(dt.getTime())) { const y = dt.getFullYear();
const mo = String(dt.getMonth() + 1).padStart(2, "0");
const da = String(dt.getDate()).padStart(2, "0");
return `${y}-${mo}-${da}`;
}
}
return "";
}
function getLeaderAssetDate(leader, slotKey) { if (!leader) return "";
if (slotKey === "png1") { return (normalizeDateKey(leader.png1Date) || extractDateStrFromAssetOrTs(leader.png1Id, 0)
);
}
if (slotKey === "png2") { return (normalizeDateKey(leader.png2Date) || extractDateStrFromAssetOrTs(leader.png2Id, 0)
);
}
return "";
}
function isGenericPlaceholderLeaderName(name, leaderNum = 0) { const s = String(name || "").trim();
if (!s) return true;
if (/^Leader\s*#?\d*$/i.test(s)) return true;
if (leaderNum && s.toLowerCase() === `leader #${leaderNum}`) return true;
return false;
}
function sanitizeNamesByDateMap(rawMap, trimValues = false) { const out = {};
if (!rawMap || typeof rawMap !== "object") return out;
Object.keys(rawMap).forEach((rawDk) => { const dk = normalizeDateKey(rawDk);
const val = rawMap[rawDk];
if (!dk || val === undefined || val === null) return;
const rawNm = typeof val === "object" ? String(val.name ?? "") : String(val);
const nm = trimValues ? rawNm.trim() : rawNm;
const ts = typeof val === "object" ? (Number(val.updatedAt) || 0) : 0;
const existing = out[dk];
if (!existing || ts >= (Number(existing.updatedAt) || 0)) { out[dk] = { name: nm, updatedAt: ts };
}
});
return out;
}
function mergeLeaderNamesMaps(primaryMap, secondaryMap, preferPrimaryOnTie = true) { const a = sanitizeNamesByDateMap(primaryMap, true);
const b = sanitizeNamesByDateMap(secondaryMap, true);
const out = { ...a };
Object.keys(b).forEach((dk) => { const entryB = b[dk];
const entryA = out[dk];
if (!entryA) { out[dk] = entryB;
} else { const tsA = Number(entryA.updatedAt) || 0;
const tsB = Number(entryB.updatedAt) || 0;
if (tsB > tsA || (tsB === tsA && !preferPrimaryOnTie)) { out[dk] = entryB;
}
}
});
return out;
}
function inferLegacyLeaderNameDate(leader) { if (!leader || typeof leader !== "object") return liveTodayStr;
const explicit = normalizeDateKey(leader.nameDate);
if (explicit) return explicit;
const byDate = leader.pngsByDate && typeof leader.pngsByDate === "object" ? leader.pngsByDate : {};
const pngDates = Object.keys(byDate).filter((rawDk) => { const dk = normalizeDateKey(rawDk);
const b = byDate[rawDk];
return dk && b && (b.png1 || b.png1Id || b.png2 || b.png2Id);
}).sort((a, b) => b.localeCompare(a));
if (pngDates.length > 0) { return pngDates.includes(liveTodayStr) ? liveTodayStr : normalizeDateKey(pngDates[0]);
}
const top1Date = normalizeDateKey(leader.png1Date) || (leader.png1Id ? extractDateStrFromAssetOrTs(leader.png1Id, 0) : "");
const top2Date = normalizeDateKey(leader.png2Date) || (leader.png2Id ? extractDateStrFromAssetOrTs(leader.png2Id, 0) : "");
const topDates = [top1Date, top2Date].filter(Boolean).sort((a, b) => b.localeCompare(a));
if (topDates.length > 0) { return topDates.includes(liveTodayStr) ? liveTodayStr : topDates[0];
}
const updDate = leader.updatedAt ? extractDateStrFromAssetOrTs("", leader.updatedAt) : "";
return updDate || liveTodayStr;
}
function serializeLeaderNamesForStorage(leader) { return {};
}
function refreshLeaderTopLevelName(leader) { if (!leader || typeof leader !== "object") return;
if (leader.namesByDate && typeof leader.namesByDate === "object" && Object.keys(leader.namesByDate).length > 0 && isGenericPlaceholderLeaderName(leader.name, leader.number)) {
const entries = Object.values(leader.namesByDate)
.filter((e) => e && !isGenericPlaceholderLeaderName(typeof e === "object" ? e.name : e, leader.number))
.sort((a, b) => (Number(b?.updatedAt) || 0) - (Number(a?.updatedAt) || 0));
if (entries.length > 0) {
const best = entries[0];
leader.name = String(typeof best === "object" ? best.name : best).trim();
}
}
leader.namesByDate = {};
leader.nameDate = "";
}
function getLeaderNameForDateStrict(leader, targetDate = null) { if (!leader || isLeaderMarkedDeleted(leader)) return "";
const topNm = String(leader.name || "").trim();
if (!isGenericPlaceholderLeaderName(topNm, leader.number)) return topNm;
const map = leader.namesByDate && typeof leader.namesByDate === "object" ? leader.namesByDate : null;
if (map) {
const entries = Object.values(map)
.filter((e) => e && !isGenericPlaceholderLeaderName(typeof e === "object" ? e.name : e, leader.number))
.sort((a, b) => (Number(b?.updatedAt) || 0) - (Number(a?.updatedAt) || 0));
if (entries.length > 0) {
const best = entries[0];
return String(typeof best === "object" ? best.name : best).trim();
}
}
return "";
}
function getLeaderDisplayNameForDate(leader, targetDate = null) { if (!leader) return "Leader";
const strict = getLeaderNameForDateStrict(leader, targetDate);
if (strict) return strict;
return `Leader #${leader.number || leader.id || ""}`;
}
function setLeaderNameForDate(leader, targetDate, rawValue, ts = Date.now()) { if (!leader) return;
leader.name = String(rawValue ?? "");
leader.nameDate = "";
leader.namesByDate = {};
}
function getActiveClientViewDate() {
  if (isPreviewingFromAdmin && isAdminUnlocked()) {
    return normalizeDateKey(adminPreviewDate || appState.selectedDate) || liveTodayStr;
  }
  return liveTodayStr;
}
function getContextTargetDate() {
  if (isPreviewingFromAdmin && isAdminUnlocked()) {
    return getActiveClientViewDate();
  }
  if (activeClientLeaderId || isLeaderDirectoryReadOnly || !isAdminUnlocked()) {
    return liveTodayStr;
  }
  return normalizeDateKey(appState.selectedDate) || liveTodayStr;
}
function createDefaultLeaderWatermark() {
  return {
    enabled: false,
    srcType: "osca",
    dataUrl: "",
    xPct: 86,
    yPct: 10,
    scalePct: 14,
    opacity: 82,
    rot: 0,
    layout: "single",
    placement: "top",
    updatedAt: 0,
  };
}
function normalizeLeaderWatermark(raw) {
  if (!raw || typeof raw !== "object") return null;
  const hasCustom = raw.srcType === "custom" && isLoadedAssetValue(raw.dataUrl);
  return {
    enabled: Boolean(raw.enabled),
    srcType: hasCustom ? "custom" : "osca",
    dataUrl: hasCustom ? String(raw.dataUrl || "") : "",
    xPct: Math.min(96, Math.max(4, Number(raw.xPct ?? 86))),
    yPct: Math.min(96, Math.max(4, Number(raw.yPct ?? 10))),
    scalePct: Math.min(45, Math.max(6, Number(raw.scalePct ?? 14))),
    opacity: Math.min(100, Math.max(10, Number(raw.opacity ?? 82))),
    rot: Math.min(45, Math.max(-45, Number(raw.rot ?? 0))),
    layout: raw.layout === "tile" ? "tile" : "single",
    placement: raw.placement === "poster" ? "poster" : "top",
    updatedAt: Number(raw.updatedAt) || 0,
  };
}
function resolveLeaderWatermarkSrc(wm) {
  if (wm && wm.srcType === "custom" && isLoadedAssetValue(wm.dataUrl)) {
    return wm.dataUrl;
  }
  return OSCA_OFFICIAL_LOGO_URL;
}
function buildLeaderWatermarkOverlayHtml(leader, forceLayer = "") {
  const wm = normalizeLeaderWatermark(leader?.watermark);
  if (!wm || !wm.enabled) return "";
  const src = getRenderSrc(resolveLeaderWatermarkSrc(wm));
  const zClass = forceLayer === "poster" || wm.placement === "poster" ? "z-[5]" : "z-[15]";
  const baseAlpha = (wm.opacity / 100).toFixed(2);
  if (wm.layout === "tile") {
    const pts = [[20, 20], [50, 20], [80, 20], [35, 50], [65, 50], [20, 80], [50, 80], [80, 80]];
    const tileAlpha = Math.min(0.65, (wm.opacity / 100) * 0.75).toFixed(2);
    const items = pts.map(([px, py]) =>
      `<img src="${src}" alt="" loading="lazy" decoding="async" style="position:absolute;left:${px}%;top:${py}%;width:${wm.scalePct}%;height:auto;opacity:${tileAlpha};transform:translate(-50%,-50%) rotate(${wm.rot}deg);" class="osca-leader-watermark pointer-events-none select-none object-contain" />`
    ).join("");
    return `<div data-leader-watermark="tile" class="osca-leader-watermark-wrap pointer-events-none absolute inset-0 overflow-hidden ${zClass}">${items}</div>`;
  }
  return `<img src="${src}" alt="" data-leader-watermark="single" loading="lazy" decoding="async" style="position:absolute;left:${wm.xPct}%;top:${wm.yPct}%;width:${wm.scalePct}%;height:auto;opacity:${baseAlpha};transform:translate(-50%,-50%) rotate(${wm.rot}deg);" class="osca-leader-watermark pointer-events-none select-none object-contain drop-shadow ${zClass}" />`;
}
function renderWatermarkImageToCtxSync(ctx, cw, ch, wm, img) {
  if (!wm || !wm.enabled || !img) return false;
  const iw = img.naturalWidth || img.width || 0;
  const ih = img.naturalHeight || img.height || 0;
  if (!iw || !ih) return false;
  const drawW = Math.max(20, cw * (wm.scalePct / 100));
  const drawH = drawW * (ih / iw);
  const rad = (wm.rot * Math.PI) / 180;
  const pts = wm.layout === "tile"
    ? [[0.2, 0.2], [0.5, 0.2], [0.8, 0.2], [0.35, 0.5], [0.65, 0.5], [0.2, 0.8], [0.5, 0.8], [0.8, 0.8]]
    : [[wm.xPct / 100, wm.yPct / 100]];
  ctx.save();
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = "high";
  ctx.globalAlpha = wm.layout === "tile" ? Math.min(0.65, (wm.opacity / 100) * 0.75) : (wm.opacity / 100);
  pts.forEach(([fx, fy]) => {
    ctx.save();
    ctx.translate(cw * fx, ch * fy);
    if (rad) ctx.rotate(rad);
    ctx.drawImage(img, -drawW / 2, -drawH / 2, drawW, drawH);
    ctx.restore();
  });
  ctx.restore();
  return true;
}
async function drawLeaderWatermarkToCtx(ctx, cw, ch, rawWm) {
  const wm = normalizeLeaderWatermark(rawWm);
  if (!wm || !wm.enabled) return false;
  const src = resolveLeaderWatermarkSrc(wm);
  let img = await loadStudioUntaintedImage(src).catch(() => null);
  if (!img && src !== OSCA_OFFICIAL_LOGO_URL) {
    img = await loadStudioUntaintedImage(OSCA_OFFICIAL_LOGO_URL).catch(() => null);
  }
  if (!img) return false;
  return renderWatermarkImageToCtxSync(ctx, cw, ch, wm, img);
}
function getLeaderAssetIdsForSlot(leader, slotKey, excludeId = null) {
if (!leader || typeof leader !== "object" || !slotKey) return [];
const ids = new Set();
const idProp = `${slotKey}Id`;
if (leader[idProp] && leader[idProp] !== excludeId) ids.add(leader[idProp]);
const byDate = leader.pngsByDate && typeof leader.pngsByDate === "object" ? leader.pngsByDate : {};
Object.keys(byDate).forEach((dk) => {
const b = byDate[dk];
if (b && typeof b === "object" && b[idProp] && b[idProp] !== excludeId) {
ids.add(b[idProp]);
}
});
return Array.from(ids);
}
function refreshLeaderTopLevelSlot(leader, slotKey) { if (!leader) return;
const idProp = `${slotKey}Id`;
const dateProp = `${slotKey}Date`;
const nameProp = `${slotKey}Name`;
const clearedProp = `${slotKey}Cleared`;
const delSet = new Set(appState.deletedAssetIds || []);
const byDate = leader.pngsByDate && typeof leader.pngsByDate === "object" ? leader.pngsByDate : {};
const dates = Object.keys(byDate).filter((dk) => { const b = byDate[dk];
return b && !b[clearedProp] && (b[slotKey] || b[idProp]) && !(b[idProp] && delSet.has(b[idProp]));
});
if (dates.length === 0) { leader[slotKey] = null;
leader[idProp] = null;
leader[dateProp] = "";
leader[nameProp] = "";
return;
}
dates.sort((a, b) => b.localeCompare(a));
const preferred = dates.includes(liveTodayStr) ? liveTodayStr : dates[0];
const srcBucket = byDate[preferred];
leader[slotKey] = srcBucket[slotKey] || null;
leader[idProp] = srcBucket[idProp] || null;
leader[dateProp] = srcBucket[dateProp] || preferred;
if (srcBucket[nameProp]) leader[nameProp] = srcBucket[nameProp];
}
function normalizeLeaderDateMaps(leader) { if (!leader || typeof leader !== "object") return leader;
if (!leader.pngsByDate || typeof leader.pngsByDate !== "object") { leader.pngsByDate = {};
}
leader.namesByDate = sanitizeNamesByDateMap(leader.namesByDate, false);
if (leader.isDeleted) { leader.namesByDate = {};
leader.nameDate = "";
} else {
refreshLeaderTopLevelName(leader);
}
if (leader.lastLinkedName === undefined) {
const rawNm = String(leader.name || "").trim();
leader.lastLinkedName = isGenericPlaceholderLeaderName(rawNm, leader.number) ? "" : rawNm;
}
const delSet = new Set(appState.deletedAssetIds || []);
// Purge deleted entries and preserve explicit single-date clears in per-date maps
Object.keys(leader.pngsByDate).forEach((rawDk) => { const dk = normalizeDateKey(rawDk);
const b = leader.pngsByDate[rawDk];
if (!dk || !b || typeof b !== "object") { delete leader.pngsByDate[rawDk];
return;
}
if (dk !== rawDk) { leader.pngsByDate[dk] = b;
delete leader.pngsByDate[rawDk];
}
LEADER_PNG_SLOTS.forEach((pk) => {
const aid = b[`${pk}Id`];
if (b[`${pk}Cleared`] === true) {
b[pk] = null;
b[`${pk}Id`] = null;
b[`${pk}Date`] = "";
b[`${pk}Name`] = "";
return;
}
if (aid && delSet.has(aid)) { b[pk] = null;
b[`${pk}Id`] = null;
b[`${pk}Date`] = "";
}
});
});
// Purge deleted top-level PNG slots; only backfill upload date if not explicitly cleared
LEADER_PNG_SLOTS.forEach((pk) => {
const aid = leader[`${pk}Id`] || null;
const val = leader[pk] || null;
if (aid && delSet.has(aid)) { leader[pk] = null;
leader[`${pk}Id`] = null;
leader[`${pk}Date`] = "";
leader[`${pk}Name`] = "";
return;
}
const slotDate = getLeaderAssetDate(leader, pk);
if (slotDate && (val || aid)) {
const existingBucket = leader.pngsByDate[slotDate];
if (existingBucket && existingBucket[`${pk}Cleared`] === true) return;
if (!leader.pngsByDate[slotDate]) leader.pngsByDate[slotDate] = {};
const bucket = leader.pngsByDate[slotDate];
const hasSlotInBucket = Object.prototype.hasOwnProperty.call(bucket, pk);
if (!hasSlotInBucket || (!bucket[pk] && !bucket[`${pk}Id`])) {
bucket[pk] = val;
bucket[`${pk}Id`] = aid;
bucket[`${pk}Date`] = slotDate;
if (leader[`${pk}Name`] && !bucket[`${pk}Name`]) bucket[`${pk}Name`] = leader[`${pk}Name`];
}
}
});
LEADER_PNG_SLOTS.forEach((pk) => {
if (!leader[pk] && !leader[`${pk}Id`] && !(Number(leader[`${pk}WipedAt`]) > 0)) {
refreshLeaderTopLevelSlot(leader, pk);
}
});
return leader;
}
function getLeaderPngForDateStrict(leader, slotKey, targetDate = null) { if (!leader) return { data: null, id: null, dateKey: "" };
const dKey = normalizeDateKey(targetDate) || getContextTargetDate();
const delSet = new Set(appState.deletedAssetIds || []);
const idProp = `${slotKey}Id`;
const dateProp = `${slotKey}Date`;
const nameProp = `${slotKey}Name`;
const clearedProp = `${slotKey}Cleared`;
const byDate = leader.pngsByDate && typeof leader.pngsByDate === "object" ? leader.pngsByDate : null;
if (byDate && byDate[dKey] && typeof byDate[dKey] === "object") { const bucket = byDate[dKey];
if (bucket[clearedProp] === true) return { data: null, id: null, dateKey: "", name: "" };
const bId = bucket[idProp] || null;
const bVal = bucket[slotKey] || null;
if ((!bId || !delSet.has(bId)) && (bVal || bId)) {
return { data: bVal || "__ASSET_REF__", id: bId, dateKey: normalizeDateKey(bucket[dateProp]) || dKey, name: bucket[nameProp] || leader[nameProp] || "", };
}
}
// All-dates PNG fallback: show uploaded/linked frame PNG across all dates
const topId = leader[idProp] || null;
const topVal = leader[slotKey] || null;
if ((!topId || !delSet.has(topId)) && (topVal || topId)) {
return { data: topVal || "__ASSET_REF__", id: topId, dateKey: getLeaderAssetDate(leader, slotKey) || dKey, name: leader[nameProp] || "", };
}
if (byDate) {
const altDates = Object.keys(byDate).sort((a, b) => {
if (a === liveTodayStr && b !== liveTodayStr) return -1;
if (b === liveTodayStr && a !== liveTodayStr) return 1;
return b.localeCompare(a);
});
for (let i = 0; i < altDates.length; i++) {
const dk = altDates[i];
const b = byDate[dk];
if (!b || typeof b !== "object" || b[clearedProp] === true) continue;
const bId = b[idProp] || null;
const bVal = b[slotKey] || null;
if ((!bId || !delSet.has(bId)) && (bVal || bId)) {
return { data: bVal || "__ASSET_REF__", id: bId, dateKey: normalizeDateKey(b[dateProp]) || dk || dKey, name: b[nameProp] || leader[nameProp] || "", };
}
}
}
return { data: null, id: null, dateKey: "", name: "" };
}
function setLeaderPngSlotForDate(leader, slotKey, targetDate, dataUrl, assetId, fileName = "") { if (!leader) return null;
const dKey = normalizeDateKey(targetDate) || liveTodayStr;
normalizeLeaderDateMaps(leader);
const idProp = `${slotKey}Id`;
const dateProp = `${slotKey}Date`;
const nameProp = `${slotKey}Name`;
const clearedProp = `${slotKey}Cleared`;
const prevId = leader.pngsByDate[dKey]?.[idProp] || leader[idProp] || null;
// Clear previous per-date overrides & single-date clears for this slot so new PNG shows across all dates
Object.keys(leader.pngsByDate).forEach((dk) => {
const b = leader.pngsByDate[dk];
if (!b || typeof b !== "object") return;
delete b[slotKey];
delete b[idProp];
delete b[dateProp];
delete b[nameProp];
delete b[clearedProp];
if (Object.keys(b).length === 0) delete leader.pngsByDate[dk];
});
if (!leader.pngsByDate[dKey]) leader.pngsByDate[dKey] = {};
leader.pngsByDate[dKey][slotKey] = dataUrl;
leader.pngsByDate[dKey][idProp] = assetId;
leader.pngsByDate[dKey][dateProp] = dKey;
if (fileName) leader.pngsByDate[dKey][nameProp] = fileName;
leader[slotKey] = dataUrl;
leader[idProp] = assetId;
leader[dateProp] = dKey;
if (fileName) leader[nameProp] = fileName;
leader[`${slotKey}WipedAt`] = 0;
return prevId;
}
function clearLeaderPngSlotForDate(leader, slotKey, targetDate, scope = "all") { if (!leader) return [];
const dKey = normalizeDateKey(targetDate) || getContextTargetDate();
normalizeLeaderDateMaps(leader);
const idProp = `${slotKey}Id`;
const dateProp = `${slotKey}Date`;
const nameProp = `${slotKey}Name`;
const clearedProp = `${slotKey}Cleared`;
if (scope === "single") {
const delSet = new Set(appState.deletedAssetIds || []);
const topValid = (leader[slotKey] || leader[idProp]) && !(leader[idProp] && delSet.has(leader[idProp]));
if (!topValid) {
const fallbackBucket = (leader.pngsByDate[dKey] && (leader.pngsByDate[dKey][slotKey] || leader.pngsByDate[dKey][idProp]))
? { b: leader.pngsByDate[dKey], dk: dKey }
: Object.keys(leader.pngsByDate)
.sort((a, b) => b.localeCompare(a))
.map((dk) => ({ b: leader.pngsByDate[dk], dk }))
.find((ent) => ent.b && !ent.b[clearedProp] && (ent.b[slotKey] || ent.b[idProp]) && !(ent.b[idProp] && delSet.has(ent.b[idProp])));
if (fallbackBucket) {
leader[slotKey] = fallbackBucket.b[slotKey] || null;
leader[idProp] = fallbackBucket.b[idProp] || null;
leader[dateProp] = fallbackBucket.b[dateProp] || fallbackBucket.dk;
if (fallbackBucket.b[nameProp]) leader[nameProp] = fallbackBucket.b[nameProp];
}
}
const prevBucket = leader.pngsByDate[dKey] || {};
const bucketAssetId = prevBucket[idProp] || null;
if (!leader.pngsByDate[dKey]) leader.pngsByDate[dKey] = {};
leader.pngsByDate[dKey][slotKey] = null;
leader.pngsByDate[dKey][idProp] = null;
leader.pngsByDate[dKey][dateProp] = "";
leader.pngsByDate[dKey][nameProp] = "";
leader.pngsByDate[dKey][clearedProp] = true;
const stillUsedElsewhere = bucketAssetId && (
leader[idProp] === bucketAssetId ||
Object.keys(leader.pngsByDate).some((dk) => dk !== dKey && leader.pngsByDate[dk] && leader.pngsByDate[dk][idProp] === bucketAssetId)
);
return bucketAssetId && !stillUsedElsewhere ? [bucketAssetId] : [];
}
const removedIds = getLeaderAssetIdsForSlot(leader, slotKey);
leader[slotKey] = null;
leader[idProp] = null;
leader[dateProp] = "";
leader[nameProp] = "";
leader[`${slotKey}WipedAt`] = Date.now();
Object.keys(leader.pngsByDate).forEach((dk) => {
const b = leader.pngsByDate[dk];
if (!b || typeof b !== "object") return;
delete b[slotKey];
delete b[idProp];
delete b[dateProp];
delete b[nameProp];
delete b[clearedProp];
if (Object.keys(b).length === 0) delete leader.pngsByDate[dk];
});
return removedIds;
}
function getStrictPostersForDate(dateStr, readyOnly = false) { const dKey = normalizeDateKey(dateStr) || liveTodayStr;
const delSet = new Set(appState.deletedAssetIds || []);
const list = (appState.postersByDate && appState.postersByDate[dKey]) || [];
return list.filter((p) => { if (!p || !p.id || delSet.has(p.id)) return false;
const normOwnDate = p.dateKey ? normalizeDateKey(p.dateKey) : "";
if (p.dateKey && normOwnDate !== dKey) return false;
const explicitIdMatch = String(p.id).match(/(\d{4}-\d{2}-\d{2})/);
if (!p.dateKey && explicitIdMatch && normalizeDateKey(explicitIdMatch[1]) !== dKey) { return false;
}
if (readyOnly) { return Boolean((p.dataUrl && !p.isAssetRef) || p.thumbDataUrl || thumbMemoryCache.get(p.id),);
}
return true;
});
}
function syncLibraryFilterButtonsUI() { const dateInput = document.getElementById("library-date-filter");
if (dateInput && libraryFilterDate) { dateInput.value = libraryFilterDate;
}
const dateBtn = document.getElementById("lib-mode-date-btn");
const allBtn = document.getElementById("lib-mode-all-btn");
const subtitleEl = document.getElementById("library-subtitle");
const delDateBtn = document.getElementById("lib-delete-date-btn");
const activeTarget = libraryFilterDate || appState.selectedDate || liveTodayStr;
if (dateBtn && allBtn) { if (libraryFilterMode === "date") { dateBtn.className = "app-tap px-3 py-1.5 rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 text-slate-950 text-xs font-extrabold transition";
allBtn.className = "app-tap px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs font-bold transition";
} else { dateBtn.className = "app-tap px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs font-bold transition";
allBtn.className = "app-tap px-3 py-1.5 rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 text-slate-950 text-xs font-extrabold transition";
}
}
if (subtitleEl) {
subtitleEl.textContent =
libraryFilterMode === "date"
? `Showing all photos, posters & PNGs for ${formatDisplayDate(activeTarget)}`
: "Showing all saved dates archive across posters & leader PNGs";
}
if (delDateBtn) {
delDateBtn.innerHTML = `<i class="fa-solid fa-trash-can"></i><span>Delete ${libraryFilterMode === "date" ? formatDisplayDate(activeTarget) : "Selected Date"}</span>`;
}
document.querySelectorAll(".lib-cat-btn").forEach((btn) => { const cat = btn.getAttribute("data-lib-cat");
const isAct = cat === libraryTypeFilter;
btn.className = `lib-cat-btn app-tap px-2.5 py-1 rounded-lg text-[11px] font-bold transition border ${
isAct
? "bg-cyan-500/20 border-cyan-400/50 text-cyan-200"
: "bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-300"
}`;
});
}
function setLibraryFilterDate(dateVal) { if (!dateVal) return;
libraryFilterDate = dateVal;
libraryFilterMode = "date";
const [y, m] = dateVal.split("-").map(Number);
if (y && m) { appState.selectedYear = y;
appState.selectedMonth = m - 1;
appState.selectedDate = dateVal;
renderCalendar();
} else { renderSavedLibrary();
}
}
function setLibraryFilterMode(mode) { libraryFilterMode = mode === "all" ? "all" : "date";
if (libraryFilterMode === "date" && !libraryFilterDate) { libraryFilterDate = appState.selectedDate || liveTodayStr;
}
renderSavedLibrary();
}
function setLibraryToday() { refreshLiveDateIfChanged();
libraryFilterDate = liveTodayStr;
libraryFilterMode = "date";
appState.selectedYear = liveTodayParts[0];
appState.selectedMonth = liveTodayParts[1] - 1;
appState.selectedDate = liveTodayStr;
renderCalendar();
}
function setLibraryTypeFilter(cat) { libraryTypeFilter = ["all", "posters", "pngs"].includes(cat)
? cat
: "all";
renderSavedLibrary();
}
function confirmDeleteLeaderAssetFromLibrary(slot, leaderId, dateKey = "") { const leader = appState.leaders.find((l) => l.id === leaderId);
if (!leader) return;
const targetDate = normalizeDateKey(dateKey) || getContextTargetDate();
promptRemoveLeaderPng(leader.id, slot, targetDate);
}
function deleteAllLibraryItemsForSelectedDate() { const targetDate = libraryFilterDate || appState.selectedDate || liveTodayStr;
const posterList = getStrictPostersForDate(targetDate, false);
const totalCount = posterList.length;
if (totalCount === 0) {
showToast(
`No saved posters found for ${formatDisplayDate(targetDate)}.`,
"info",);
return;
}
showConfirm(
`Delete ALL Posters for ${formatDisplayDate(targetDate)}?`,
`Permanently delete ${posterList.length} poster(s) for ${formatDisplayDate(targetDate)} across IndexedDB & Google Drive?`,
async () => { const idsToDelete = [...posterList.map((p) => p.id)];
delete appState.postersByDate[targetDate];
slideIndex = 0;
updateAllLiveSlides();
if (activeClientLeaderId) { enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
}
await permanentlyDeleteAssetsFromCloudAndLocal(idsToDelete);
renderCalendar();
renderSavedLibrary();
showToast(
`Deleted ${totalCount} poster(s) completely for ${formatDisplayDate(targetDate)}!`,
"info",);
},);
}
function renderSavedLibrary() { const grid = document.getElementById("saved-library-grid");
const badge = document.getElementById("library-summary-badge");
if (!grid || !badge) return;
syncLibraryFilterButtonsUI();
const targetDate = normalizeDateKey(libraryFilterDate || appState.selectedDate) || liveTodayStr;
const dateItems = [];
let totalPosterRefs = 0;
Object.keys(appState.postersByDate || {})
.sort((a, b) => b.localeCompare(a))
.forEach((dateKey) => { if (libraryFilterMode === "date" && dateKey !== targetDate) return;
getStrictPostersForDate(dateKey, false).forEach((p, idx) => { totalPosterRefs++;
dateItems.push({ dateKey, poster: p, idx });
});
});
const pngItems = [];
let totalPngRefs = 0;
appState.leaders.forEach((l) => { if (!l || l.isDeleted) return;
const pngSlotLabels = [{ prop: "png1", slot: "PNG 1" }, { prop: "png2", slot: "PNG 2" }];
if (libraryFilterMode === "date") {
pngSlotLabels.forEach(({ prop, slot }) => {
const res = getLeaderPngForDateStrict(l, prop, targetDate);
if (res.data || res.id) {
totalPngRefs++;
if (isLoadedAssetValue(res.data)) {
pngItems.push({ leader: l, slot, slotKey: prop, dateKey: targetDate, src: res.data, });
}
}
});
return;
}
const leaderPngDates = new Set(Object.keys((l.pngsByDate && typeof l.pngsByDate === "object") ? l.pngsByDate : {}));
LEADER_PNG_SLOTS.forEach((pk) => { const pd = getLeaderAssetDate(l, pk);
if (pd) leaderPngDates.add(pd);
});
leaderPngDates.add(targetDate);
pngSlotLabels.forEach(({ prop, slot }) => {
const seenSlotAssets = new Set();
Array.from(leaderPngDates)
.sort((a, b) => b.localeCompare(a))
.forEach((pDate) => {
const res = getLeaderPngForDateStrict(l, prop, pDate);
if (res.data || res.id) {
const dedupeKey = res.id || (isLoadedAssetValue(res.data) ? `raw:${res.data.slice(0, 64)}:${res.data.length}` : pDate);
if (seenSlotAssets.has(dedupeKey)) return;
seenSlotAssets.add(dedupeKey);
totalPngRefs++;
if (isLoadedAssetValue(res.data)) {
pngItems.push({ leader: l, slot, slotKey: prop, dateKey: res.dateKey || pDate, src: res.data, });
}
}
});
});
});
const showPosters = libraryTypeFilter === "all" || libraryTypeFilter === "posters";
const showPngs = libraryTypeFilter === "all" || libraryTypeFilter === "pngs";
const readyPosters = showPosters ? dateItems : [];
const readyPngs = showPngs ? pngItems : [];
badge.textContent = `${dateItems.length} Posters • ${pngItems.length} PNGs${libraryFilterMode === "date" ? ` (${formatDisplayDate(targetDate)})` : ""}`;
const loadMoreWrap = document.getElementById("saved-library-load-more-wrap");
if (readyPosters.length === 0 && readyPngs.length === 0) { if (loadMoreWrap) loadMoreWrap.classList.add("hidden");
grid.innerHTML = `
<div class="col-span-full py-6 text-center text-xs text-slate-400"> ${
libraryFilterMode === "date"
? `No photos, posters, or PNGs found for <strong class="text-cyan-300">${formatDisplayDate(targetDate)}</strong>. Upload above or switch to <button type="button" onclick="setLibraryFilterMode('all')" class="text-cyan-400 underline font-bold">All Dates</button>.`
: "No saved posters or leader PNG frames yet."
} </div>
`;
return;
}
const unifiedEntries = [];
readyPosters.forEach((entry) => unifiedEntries.push({ type: "poster", entry }));
readyPngs.forEach((entry) => unifiedEntries.push({ type: "png", entry }));
const visibleEntries = unifiedEntries.slice(0, libraryRenderedLimit);
const cards = [];
const missingThumbPosters = [];
visibleEntries.forEach((itemWrap) => { if (itemWrap.type === "poster") { const { dateKey, poster } = itemWrap.entry;
const displaySrc = getDisplayPosterSrc(poster);
if (!displaySrc && appState.gdriveUrl && poster.id) { missingThumbPosters.push({ dateKey, poster });
}
cards.push(`
<div onclick="jumpToSavedDate('${dateKey}')" role="button" tabindex="0" class="photo-grid-card group relative aspect-4-5 rounded-xl overflow-hidden bg-slate-900 border border-slate-700 hover:border-cyan-400/60 shadow-sm text-left transition cursor-pointer"> ${
displaySrc
? `<img src="${displaySrc}" draggable="false" loading="lazy" decoding="async" alt="${dateKey}" class="w-full h-full object-cover group-hover:scale-105 transition" />`
: `<div class="w-full h-full flex items-center justify-center bg-slate-800 text-slate-400 text-[10px] font-bold animate-pulse px-2 text-center">Loading thumbnail...</div>`
} <span class="osca-media-shield cursor-pointer" oncontextmenu="return false;" ondragstart="return false;"></span><span class="pointer-events-none z-20 absolute top-1.5 left-1.5 px-1.5 py-0.5 rounded bg-slate-950/85 border border-cyan-500/30 text-cyan-300 text-[9px] font-bold uppercase">
Poster </span><div class="absolute top-1.5 right-1.5 z-20 flex items-center gap-1"><button type="button" onclick="event.stopPropagation(); openPosterStudioEditor('${dateKey}', '${poster.id}')" title="Edit Poster in Studio" class="admin-edit-btn w-7 h-7 rounded-lg bg-indigo-600/95 hover:bg-indigo-500 text-white flex items-center justify-center text-xs shadow-md transition"><i class="fa-solid fa-pen-to-square"></i></button><button type="button" onclick="event.stopPropagation(); removeDatePoster('${dateKey}', '${poster.id}')" title="Delete Permanently" class="w-7 h-7 rounded-lg bg-red-600/95 hover:bg-red-500 text-white flex items-center justify-center text-xs shadow-md transition"><i class="fa-solid fa-trash-can"></i></button></div><span class="pointer-events-none z-20 absolute bottom-1 inset-x-1 px-1.5 py-0.5 rounded bg-slate-950/90 border border-cyan-500/20 text-white text-[10px] font-bold truncate"><i class="fa-regular fa-calendar mr-1 text-cyan-400"></i>${formatDisplayDate(dateKey)} </span></div>
`);
} else { const { leader, slot, slotKey, dateKey, src } = itemWrap.entry;
const libLeaderName = getLeaderDisplayNameForDate(leader, dateKey || targetDate);
const dateTag = dateKey ? ` • ${formatDisplayDate(dateKey)}` : "";
cards.push(`
<div onclick="jumpToLeaderSection('${leader.id}')" role="button" tabindex="0" class="photo-grid-card group relative aspect-4-5 rounded-xl overflow-hidden bg-slate-900 border border-slate-700 hover:border-emerald-400/60 shadow-sm text-left transition cursor-pointer"><img src="${getRenderSrc(src)}" draggable="false" loading="lazy" decoding="async" alt="${escapeHtml(libLeaderName)}" class="w-full h-full object-contain group-hover:scale-105 transition" /><span class="osca-media-shield cursor-pointer" oncontextmenu="return false;" ondragstart="return false;"></span><span class="pointer-events-none z-20 absolute top-1.5 left-1.5 px-1.5 py-0.5 rounded bg-slate-950/85 border border-emerald-500/30 text-emerald-300 text-[9px] font-bold uppercase"> ${slot} </span><div class="absolute top-1.5 right-1.5 z-20 flex items-center gap-1"><button type="button" onclick="event.stopPropagation(); openLeaderPngStudioEditor('${leader.id}', '${slotKey}', '${dateKey}')" title="Edit ${slot} in Studio" class="admin-edit-btn w-7 h-7 rounded-lg bg-indigo-600/95 hover:bg-indigo-500 text-white flex items-center justify-center text-xs shadow-md transition"><i class="fa-solid fa-pen-to-square"></i></button><button type="button" onclick="event.stopPropagation(); confirmDeleteLeaderAssetFromLibrary('${slotKey}', '${leader.id}', '${dateKey}')" title="Delete ${slot} Permanently"
class="w-7 h-7 rounded-lg bg-red-600/95 hover:bg-red-500 text-white flex items-center justify-center text-xs shadow-md transition"><i class="fa-solid fa-trash-can"></i></button></div><span class="pointer-events-none z-20 absolute bottom-1 inset-x-1 px-1.5 py-0.5 rounded bg-emerald-950/90 border border-emerald-500/30 text-emerald-200 text-[10px] font-bold truncate">
#${leader.number} ${escapeHtml(libLeaderName)}${escapeHtml(dateTag)} </span></div>
`);
}
});
grid.innerHTML = cards.join("");
if (loadMoreWrap) { loadMoreWrap.classList.toggle("hidden", visibleEntries.length >= unifiedEntries.length,);
}
setupSavedLibraryObserver();
if (missingThumbPosters.length > 0 && appState.gdriveUrl) { hydrateVisiblePosterThumbnails(missingThumbPosters.map((x) => x.poster));
}
}
function loadMoreLibraryItemsPage() { libraryRenderedLimit += LIBRARY_PAGE_SIZE;
renderSavedLibrary();
}
function setupSavedLibraryObserver() { if (typeof IntersectionObserver === "undefined") return;
const sentinel = document.getElementById("saved-library-scroll-sentinel");
if (!sentinel) return;
if (savedLibraryObserver) savedLibraryObserver.disconnect();
savedLibraryObserver = new IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) { const wrap = document.getElementById("saved-library-load-more-wrap");
if (wrap && !wrap.classList.contains("hidden")) { loadMoreLibraryItemsPage();
}
}
}, { rootMargin: "220px" },);
savedLibraryObserver.observe(sentinel);
}
function jumpToSavedDate(dateStr) { const [y, m] = dateStr.split("-").map(Number);
appState.selectedYear = y;
appState.selectedMonth = m - 1;
appState.selectedDate = dateStr;
libraryFilterDate = dateStr;
libraryFilterMode = "date";
dateGalleryLimit = DATE_GALLERY_PAGE_SIZE;
libraryRenderedLimit = LIBRARY_PAGE_SIZE;
selectedDatePosterIds.clear();
renderCalendar();
if (isAdminUnlocked() && !activeClientLeaderId) { renderLeadersBatch(true, true);
updateAllLiveSlides();
}
if (appState.gdriveUrl) { loadDateStateFromDrive(dateStr, 0, DATE_GALLERY_PAGE_SIZE);
}
document
.getElementById("calendar-section")
.scrollIntoView({ behavior: "smooth" });
}
/*************************************************************************
 * 6. 12-MONTH CALENDAR & DAILY 4:5 POSTER MANAGEMENT
 *************************************************************************/
function populateYearDropdown() { const select = document.getElementById("year-select");
if (!select) return;
const currentYear = liveTodayParts[0];
const years = new Set([2025, 2026, 2027, 2028, currentYear, currentYear + 1, appState.selectedYear,]);
select.innerHTML = Array.from(years)
.sort((a, b) => a - b)
.map(
(yr) =>
`<option value="${yr}" ${yr === appState.selectedYear ? "selected" : ""}>${yr}</option>`,
)
.join("");
}
function renderCalendar() { populateYearDropdown();
const monthsGrid = document.getElementById("months-grid");
monthsGrid.innerHTML = MONTHS.map((mName, idx) => { const isSelected = idx === appState.selectedMonth;
const isTodayMonth = appState.selectedYear === liveTodayParts[0] && idx === liveTodayParts[1] - 1;
const monthPrefix = `${appState.selectedYear}-${String(idx + 1).padStart(2, "0")}-`;
const hasAnyPosterInMonth = Object.keys(appState.postersByDate).some((k) => k.startsWith(monthPrefix) && (appState.postersByDate[k] || []).length > 0,) || Object.keys(availableDateCounts || {}).some((k) => k.startsWith(monthPrefix) && Number(availableDateCounts[k] || 0) > 0,);
return `
<button onclick="selectMonth(${idx})" class="relative py-2 px-2 rounded-xl text-xs font-bold transition text-center border ${
isSelected
? "bg-gradient-to-r from-cyan-400 to-sky-500 text-slate-950 border-cyan-300 shadow-md shadow-cyan-500/20 font-extrabold"
: "bg-slate-900/90 text-slate-200 border-slate-800 hover:border-cyan-500/50 hover:bg-slate-800"
}"> ${mName.slice(0, 3)}
${hasAnyPosterInMonth ? `<span class="absolute top-1 right-1 w-1.5 h-1.5 rounded-full ${isSelected ? "bg-emerald-950" : "bg-emerald-400"}"></span>` : ""}
${isTodayMonth && !hasAnyPosterInMonth ? `<span class="absolute top-1 right-1 w-1.5 h-1.5 rounded-full ${isSelected ? "bg-slate-950" : "bg-cyan-400"}"></span>` : ""}
</button>
`;
}).join("");
const daysInMonth = new Date(appState.selectedYear, appState.selectedMonth + 1, 0,).getDate();
document.getElementById("selected-month-heading").textContent =
`${MONTHS[appState.selectedMonth]} ${appState.selectedYear} — Select Date`;
const datesGrid = document.getElementById("dates-grid");
let html = "";
for (let d = 1; d <= daysInMonth; d++) {
const dateStr = `${appState.selectedYear}-${String(appState.selectedMonth + 1).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
const isSelected = dateStr === appState.selectedDate;
const isToday = dateStr === liveTodayStr;
const count = Math.max((appState.postersByDate[dateStr] || []).length, Number(availableDateCounts[dateStr] || 0),);
html += `
<button onclick="selectDate('${dateStr}')" class="relative flex flex-col items-center justify-center py-2 rounded-xl text-xs font-bold border transition ${
isSelected
? "bg-gradient-to-br from-cyan-400 to-sky-500 text-slate-950 border-cyan-300 shadow-md scale-105 font-extrabold"
: isToday
? "bg-cyan-500/15 text-cyan-300 border-cyan-400/60"
: "bg-slate-900/80 text-slate-200 border-slate-800 hover:border-slate-600"
}"><span>${d}</span><div class="flex items-center gap-0.5 mt-0.5 h-1.5">
${isToday ? `<span class="w-1.5 h-1.5 rounded-full ${isSelected ? "bg-slate-950" : "bg-cyan-400"}"></span>` : ""}
${count > 0 ? `<span class="w-1.5 h-1.5 rounded-full ${isSelected ? "bg-emerald-950" : "bg-emerald-400"}"></span>` : ""}
</div></button>
`;
}
datesGrid.innerHTML = html;
renderActiveDatePosters();
renderSavedLibrary();
}
function changeYear(year) { appState.selectedYear = parseInt(year, 10);
const m = String(appState.selectedMonth + 1).padStart(2, "0");
appState.selectedDate = `${appState.selectedYear}-${m}-01`;
libraryFilterDate = appState.selectedDate;
dateGalleryLimit = DATE_GALLERY_PAGE_SIZE;
libraryRenderedLimit = LIBRARY_PAGE_SIZE;
slideIndex = 0;
selectedDatePosterIds.clear();
renderCalendar();
if (isAdminUnlocked() && !activeClientLeaderId) { renderLeadersBatch(true, true);
updateAllLiveSlides();
}
if (appState.gdriveUrl) { loadDateStateFromDrive(appState.selectedDate, 0, DATE_GALLERY_PAGE_SIZE);
}
}
function selectMonth(monthIdx) { appState.selectedMonth = monthIdx;
const m = String(monthIdx + 1).padStart(2, "0");
if (appState.selectedYear === liveTodayParts[0] && monthIdx === liveTodayParts[1] - 1) { appState.selectedDate = liveTodayStr;
} else {
appState.selectedDate = `${appState.selectedYear}-${m}-01`;
}
libraryFilterDate = appState.selectedDate;
dateGalleryLimit = DATE_GALLERY_PAGE_SIZE;
libraryRenderedLimit = LIBRARY_PAGE_SIZE;
slideIndex = 0;
selectedDatePosterIds.clear();
renderCalendar();
if (isAdminUnlocked() && !activeClientLeaderId) { renderLeadersBatch(true, true);
updateAllLiveSlides();
}
if (appState.gdriveUrl) { loadDateStateFromDrive(appState.selectedDate, 0, DATE_GALLERY_PAGE_SIZE);
}
}
function addDaysToDateKey(dateKey, deltaDays = 0) {
  const clean = normalizeDateKey(dateKey) || liveTodayStr;
  const parts = clean.split("-").map(Number);
  const dt = new Date(Date.UTC(parts[0], (parts[1] || 1) - 1, (parts[2] || 1) + Number(deltaDays || 0)));
  const y = dt.getUTCFullYear();
  const m = String(dt.getUTCMonth() + 1).padStart(2, "0");
  const d = String(dt.getUTCDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}
function shiftSelectedAdminDate(deltaDays = 0) {
  const nextDate = addDaysToDateKey(appState.selectedDate || liveTodayStr, deltaDays);
  const pts = nextDate.split("-").map(Number);
  appState.selectedYear = pts[0];
  appState.selectedMonth = (pts[1] || 1) - 1;
  selectDate(nextDate);
}
function openAdminDatePreview(leaderId = null, targetDate = null) {
  if (!isAdminUnlocked()) {
    showToast("Admin must be unlocked to preview any date.", "error");
    return;
  }
  const chosenDate = normalizeDateKey(targetDate || appState.selectedDate) || liveTodayStr;
  let targetLeader = leaderId
    ? appState.leaders.find((l) => l && !l.isDeleted && l.id === String(leaderId))
    : null;
  if (!targetLeader && activeClientLeaderId) {
    targetLeader = appState.leaders.find((l) => l && !l.isDeleted && l.id === String(activeClientLeaderId)) || null;
  }
  if (!targetLeader) {
    targetLeader =
      appState.leaders.find((l) => l && !l.isDeleted && !/^Leader\s*#?\d*$/i.test(String(getLeaderNameForDateStrict(l, chosenDate) || l.name || ""))) ||
      appState.leaders.find((l) => l && !l.isDeleted) ||
      null;
  }
  if (!targetLeader) {
    showToast("No active leader slot available to preview.", "error");
    return;
  }
  adminPreviewDate = chosenDate;
  isPreviewingFromAdmin = true;
  slideIndex = 0;
  const encTok = encryptLeaderLinkToken(targetLeader);
  activeClientLinkToken = encTok || "";
  activeClientVerified = true;
  enterClientSharedView(encTok || targetLeader.id, { internalLeaderId: targetLeader.id });
  if (appState.gdriveUrl) {
    loadDateStateFromDrive(chosenDate, 0, DATE_GALLERY_PAGE_SIZE).then((hasNew) => {
      if (hasNew && isPreviewingFromAdmin && isAdminUnlocked() && getActiveClientViewDate() === chosenDate) {
        enterClientSharedView(targetLeader.id, { internalLeaderId: targetLeader.id, preserveScroll: true });
      }
    }).catch(() => {});
  }
}
function syncAdminDatePreviewToolbarUi(leader, viewDate) {
  const bar = document.getElementById("admin-date-preview-bar");
  if (!bar) return;
  const showBar = Boolean(isPreviewingFromAdmin && isAdminUnlocked());
  bar.classList.toggle("hidden", !showBar);
  if (!showBar) return;
  const picker = document.getElementById("admin-preview-date-picker");
  if (picker && picker.value !== viewDate) picker.value = viewDate;
  const statusEl = document.getElementById("admin-preview-date-status");
  if (statusEl) {
    statusEl.textContent =
      viewDate === liveTodayStr
        ? `Showing Today (${formatDisplayDate(viewDate)}) Posters & PNGs`
        : `Showing ${formatDisplayDate(viewDate)} Posters & PNGs (Admin Only)`;
  }
  const selEl = document.getElementById("admin-preview-leader-select");
  if (selEl) {
    const activeLeaders = (appState.leaders || []).filter((l) => l && !l.isDeleted).slice(0, 100);
    if (leader && !activeLeaders.some((l) => l.id === leader.id)) {
      activeLeaders.unshift(leader);
    }
    selEl.innerHTML = activeLeaders
      .map((l) => {
        const nm = getLeaderDisplayNameForDate(l, viewDate);
        return `<option value="${escapeHtml(l.id)}">#${l.number} ${escapeHtml(nm)}</option>`;
      })
      .join("");
    if (leader) selEl.value = leader.id;
  }
}
function shiftAdminPreviewDate(deltaDays = 0) {
  if (!isPreviewingFromAdmin || !isAdminUnlocked()) return;
  const nextDate = addDaysToDateKey(getActiveClientViewDate(), deltaDays);
  jumpAdminPreviewDate(nextDate);
}
function jumpAdminPreviewDate(rawDate = "") {
  if (!isPreviewingFromAdmin || !isAdminUnlocked()) return;
  const targetDate = normalizeDateKey(rawDate) || liveTodayStr;
  adminPreviewDate = targetDate;
  const pts = targetDate.split("-").map(Number);
  appState.selectedYear = pts[0];
  appState.selectedMonth = (pts[1] || 1) - 1;
  appState.selectedDate = targetDate;
  slideIndex = 0;
  const targetId = activeClientLeaderId || (appState.leaders[0] && appState.leaders[0].id);
  if (!targetId) return;
  enterClientSharedView(targetId, { internalLeaderId: targetId, preserveScroll: true });
  if (appState.gdriveUrl) {
    loadDateStateFromDrive(targetDate, 0, DATE_GALLERY_PAGE_SIZE).then((hasNew) => {
      if (hasNew && isPreviewingFromAdmin && isAdminUnlocked() && getActiveClientViewDate() === targetDate) {
        enterClientSharedView(targetId, { internalLeaderId: targetId, preserveScroll: true });
      }
    }).catch(() => {});
  }
}
function switchAdminPreviewLeader(leaderId) {
  if (!isPreviewingFromAdmin || !isAdminUnlocked() || !leaderId) return;
  openAdminDatePreview(leaderId, getActiveClientViewDate());
}
function selectDate(dateStr) { appState.selectedDate = dateStr;
libraryFilterDate = dateStr;
libraryFilterMode = "date";
dateGalleryLimit = DATE_GALLERY_PAGE_SIZE;
libraryRenderedLimit = LIBRARY_PAGE_SIZE;
slideIndex = 0;
selectedDatePosterIds.clear();
renderCalendar();
if (isAdminUnlocked() && !activeClientLeaderId) { renderLeadersBatch(true, true);
updateAllLiveSlides();
}
if (appState.gdriveUrl) { loadDateStateFromDrive(dateStr, 0, DATE_GALLERY_PAGE_SIZE);
}
}
function jumpToToday() { refreshLiveDateIfChanged();
appState.selectedYear = liveTodayParts[0];
appState.selectedMonth = liveTodayParts[1] - 1;
appState.selectedDate = liveTodayStr;
libraryFilterDate = liveTodayStr;
libraryFilterMode = "date";
dateGalleryLimit = DATE_GALLERY_PAGE_SIZE;
libraryRenderedLimit = LIBRARY_PAGE_SIZE;
slideIndex = 0;
selectedDatePosterIds.clear();
renderCalendar();
if (isAdminUnlocked() && !activeClientLeaderId) { renderLeadersBatch(true, true);
updateAllLiveSlides();
}
if (appState.gdriveUrl) { loadDateStateFromDrive(liveTodayStr, 0, DATE_GALLERY_PAGE_SIZE);
}
showToast(`Jumped to Today: ${formatDisplayDate(liveTodayStr)}`, "info");
}
function updateDateSelectionBarState(dateStr) { const posters = getStrictPostersForDate(dateStr, false);
const selectionBar = document.getElementById("date-selection-bar");
const progressPill = document.getElementById("date-posters-progress-pill");
const selectedCountPill = document.getElementById("date-selected-count-pill");
const shareSelectedBtn = document.getElementById("share-selected-photos-btn");
if (selectionBar) { selectionBar.classList.toggle("hidden", posters.length === 0);
}
if (progressPill) { const loadedThumbs = posters.filter((p) => Boolean(getDisplayPosterSrc(p))).length;
progressPill.textContent = `${loadedThumbs} / ${posters.length} Ready`;
}
const selPosterCount = posters.filter((p) => selectedDatePosterIds.has(p.id)).length;
if (selectedCountPill) {
selectedCountPill.textContent = `${selPosterCount} Selected`;
}
if (shareSelectedBtn) { shareSelectedBtn.disabled = selPosterCount === 0;
}
}
function renderActiveDatePosters() { const dateStr = normalizeDateKey(appState.selectedDate) || liveTodayStr;
document.getElementById("active-date-badge").textContent = formatDisplayDate(dateStr);
const todayPill = document.getElementById("active-date-today-pill");
if (dateStr === liveTodayStr) { todayPill.classList.remove("hidden");
} else { todayPill.classList.add("hidden");
}
const posters = getStrictPostersForDate(dateStr, false);
const container = document.getElementById("date-posters-container");
const loadMoreWrap = document.getElementById("date-posters-load-more-wrap");
updateDateSelectionBarState(dateStr);
if (posters.length === 0) { if (loadMoreWrap) loadMoreWrap.classList.add("hidden");
container.innerHTML = `
<div class="col-span-full py-8 px-4 rounded-2xl border-2 border-dashed border-slate-700 bg-slate-900/60 text-center"><i class="fa-regular fa-image text-3xl text-slate-600 mb-2"></i><p class="text-xs sm:text-sm font-semibold text-slate-300">No 4:5 posters uploaded for ${formatDisplayDate(dateStr)} yet.</p><p class="text-[11px] text-slate-400 mt-0.5">Click "Upload 4:5 Poster(s)" or paste a Google Drive link above.</p></div>
`;
} else { const visibleSlice = posters.slice(0, dateGalleryLimit);
const missingThumbs = [];
container.innerHTML = visibleSlice
.map((poster, idx) => { const displaySrc = getDisplayPosterSrc(poster);
if (!displaySrc && appState.gdriveUrl) { missingThumbs.push(poster);
}
const isChecked = selectedDatePosterIds.has(poster.id);
return `
<div class="photo-grid-card group relative bg-slate-900 rounded-xl overflow-hidden border ${isChecked ? "border-emerald-400 ring-2 ring-emerald-400/50" : "border-slate-700"} shadow-sm aspect-4-5 transition"> ${
displaySrc
? `<img src="${displaySrc}" draggable="false" loading="lazy" decoding="async" alt="${escapeHtml(poster.name || `Poster ${idx + 1}`)}" class="w-full h-full object-cover" />`
: `<div class="w-full h-full flex items-center justify-center bg-slate-800 text-slate-400 text-xs font-semibold animate-pulse">Loading...</div>`
} <span onclick="openPhotoLightbox('date', '${dateStr}', '${poster.id}')" oncontextmenu="return false;" ondragstart="return false;" class="osca-media-shield cursor-pointer"></span><button type="button" onclick="event.stopPropagation(); toggleDatePosterSelection('${poster.id}')" title="${isChecked ? "Deselect Photo" : "Select Photo to Share"}" class="app-tap absolute top-1.5 left-1.5 z-20 px-1.5 py-0.5 rounded-md border text-[9px] sm:text-[10px] font-extrabold shadow-md flex items-center gap-0.5 sm:gap-1 transition ${
isChecked
? "bg-emerald-500 border-emerald-300 text-slate-950"
: "bg-slate-950/90 border-slate-600 text-slate-200 hover:border-emerald-400"
}"><i class="fa-solid ${isChecked ? "fa-square-check" : "fa-square"}"></i><span>#${idx + 1}</span></button><div class="absolute top-1.5 right-1.5 z-20 flex items-center gap-0.5 sm:gap-1"><button type="button" onclick="event.stopPropagation(); openPhotoLightbox('date', '${dateStr}', '${poster.id}')" title="View & Download Full Photo" class="w-6 h-6 sm:w-7 sm:h-7 rounded-md sm:rounded-lg bg-slate-950/90 hover:bg-cyan-500 hover:text-slate-950 border border-slate-600 text-cyan-300 flex items-center justify-center text-[10px] sm:text-xs shadow-md transition"><i class="fa-solid fa-expand"></i></button><button type="button" onclick="event.stopPropagation(); openPosterStudioEditor('${dateStr}', '${poster.id}')" title="Edit Poster in Studio" class="admin-edit-btn w-6 h-6 sm:w-7 sm:h-7 rounded-md sm:rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white flex items-center justify-center text-[10px] sm:text-xs shadow-md transition"><i class="fa-solid fa-pen-to-square"></i></button><button type="button" onclick="event.stopPropagation(); removeDatePoster('${dateStr}', '${poster.id}')" title="Remove Poster" class="w-6 h-6 sm:w-7 sm:h-7 rounded-md sm:rounded-lg bg-red-600 hover:bg-red-700 text-white flex items-center justify-center text-[10px] sm:text-xs shadow-md transition"><i class="fa-solid fa-trash-can"></i></button></div></div>
`;
})
.join("");
if (loadMoreWrap) { loadMoreWrap.classList.toggle("hidden", visibleSlice.length >= posters.length);
}
setupDatePostersObserver();
if (missingThumbs.length > 0 && appState.gdriveUrl && !activeDateFetchSet.has(dateStr)
) { hydrateVisiblePosterThumbnails(missingThumbs, () => { if (appState.selectedDate === dateStr) renderActiveDatePosters();
});
}
}
}
function loadMoreDatePostersPage() { const dateStr = appState.selectedDate;
dateGalleryLimit += DATE_GALLERY_PAGE_SIZE;
renderActiveDatePosters();
if (appState.gdriveUrl) { loadDateStateFromDrive(dateStr, Math.max(0, dateGalleryLimit - DATE_GALLERY_PAGE_SIZE), DATE_GALLERY_PAGE_SIZE);
}
}
function setupDatePostersObserver() { if (typeof IntersectionObserver === "undefined") return;
const sentinel = document.getElementById("date-posters-scroll-sentinel");
if (!sentinel) return;
if (datePostersObserver) datePostersObserver.disconnect();
datePostersObserver = new IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) { const wrap = document.getElementById("date-posters-load-more-wrap");
if (wrap && !wrap.classList.contains("hidden")) { loadMoreDatePostersPage();
}
}
}, { rootMargin: "240px" },);
datePostersObserver.observe(sentinel);
}
function readFileAsDataURL(file) { return new Promise((resolve, reject) => { const reader = new FileReader();
reader.onload = () => resolve(reader.result);
reader.onerror = reject;
reader.readAsDataURL(file);
});
}
async function applyPosterUpdateImmediately(dateStr) { await saveStateToDB();
renderCalendar();
renderSavedLibrary();
if (dateStr === getContextTargetDate()) { const posters = getStrictlyCurrentDatePosters(dateStr);
slideIndex = Math.max(0, posters.length - 1);
updateAllLiveSlides();
if (isAdminUnlocked() && !activeClientLeaderId) { renderLeadersBatch(true, true);
}
if (dateStr === liveTodayStr && activeClientLeaderId) { enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
}
}
}
async function handleDatePosterUpload(event) { const files = Array.from(event.target.files || []);
if (!files.length) return;
const dateStr = appState.selectedDate;
if (!appState.postersByDate[dateStr]) { appState.postersByDate[dateStr] = [];
}
try { const baseTs = Date.now();
const pids = files.map((_, idx) => `poster_${dateStr}_${baseTs}_${idx}_${Math.random().toString(36).slice(2, 7)}`);
const dataUrls = await Promise.all(files.map((f, idx) => readMediaInputAsset(f, pids[idx])));
const thumbUrls = await runWithConcurrency(dataUrls, 4, (u) =>
createPosterThumbnailDataUrl(u, 360),);
const existingPosterCnt = (appState.postersByDate[dateStr] || []).length;
dataUrls.forEach((dataUrl, idx) => { const pid = pids[idx];
const thumbDataUrl = thumbUrls[idx] || "";
assetMemoryCache.set(pid, dataUrl);
if (thumbDataUrl) thumbMemoryCache.set(pid, thumbDataUrl);
const pExt = /png/i.test(String(files[idx]?.type || files[idx]?.name || "")) ? "png" : "jpg";
const uniquePosterName = buildUniqueMediaFilename(files[idx]?.name || "Poster", `${dateStr}_P${existingPosterCnt + idx + 1}`, pExt);
appState.postersByDate[dateStr].push({ id: pid, dataUrl, thumbDataUrl: thumbDataUrl || undefined, dateKey: dateStr, name: uniquePosterName, uploadedAt: baseTs + idx, });
});
event.target.value = "";
await applyPosterUpdateImmediately(dateStr);
if (appState.gdriveUrl) syncNowToCloud(false);
showToast(
`${files.length} 4:5 poster(s) saved for ${formatDisplayDate(dateStr)}!`,
"success",);
} catch (err) { console.error(err);
event.target.value = "";
showToast("Failed to read/save poster file. Please try again.", "error");
}
}
function addDatePosterFromDriveLink() { const input = document.getElementById("date-gdrive-link-input");
const converted = normalizeImageUrl(input.value);
if (!converted) { showToast("Please paste a valid Google Drive or image URL.", "error");
return;
}
const dateStr = normalizeDateKey(appState.selectedDate) || liveTodayStr;
if (!appState.postersByDate[dateStr]) { appState.postersByDate[dateStr] = [];
}
appState.postersByDate[dateStr].push({
id: `poster_${dateStr}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
dataUrl: converted, dateKey: dateStr, name: "Google Drive Poster", uploadedAt: Date.now(), });
input.value = "";
applyPosterUpdateImmediately(dateStr);
if (appState.gdriveUrl) syncNowToCloud(false);
showToast(
`Google Drive poster added for ${formatDisplayDate(dateStr)}!`,
"success",);
}
function removeDatePoster(dateStr, posterId) { showConfirm("Remove Poster Permanently?", "This 4:5 poster will be completely deleted from this date across all devices & Google Drive.", async () => { const remaining = (appState.postersByDate[dateStr] || []).filter((p) => p && p.id !== posterId,);
if (remaining.length > 0) appState.postersByDate[dateStr] = remaining;
else delete appState.postersByDate[dateStr];
slideIndex = 0;
renderCalendar();
renderSavedLibrary();
if (dateStr === getContextTargetDate()) { updateAllLiveSlides();
if (isAdminUnlocked() && !activeClientLeaderId) { renderLeadersBatch(true, true);
}
if (dateStr === liveTodayStr && activeClientLeaderId) { enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
}
}
await permanentlyDeleteAssetsFromCloudAndLocal([posterId]);
showToast("Poster permanently deleted.", "info");
},);
}
/*************************************************************************
 * 7. STRICT LIVE SYSTEM DATE POSTER ENGINE & MIDNIGHT ROLLOVER
 *************************************************************************/
function getStrictlyCurrentDatePosters(targetDateOverride = null) { refreshLiveDateIfChanged();
const dKey = normalizeDateKey(targetDateOverride) || liveTodayStr;
const ready = getStrictPostersForDate(dKey, true);
if (ready.length > 0) { return ready;
}
const labelPrefix = dKey === liveTodayStr ? "TODAY (" : "";
const labelSuffix = dKey === liveTodayStr ? ") " : " ";
return [
{
id: `sample_${dKey}`,
dateKey: dKey,
dataUrl: createSample4x5Poster(
`${labelPrefix}${formatDisplayDate(dKey)}${labelSuffix}4:5 POSTER`,
),
name: `${formatDisplayDate(dKey)} Placeholder Poster`,
},];
}
function refreshLiveDateIfChanged() {
const nowStr = getLiveTodayString();
if (nowStr !== liveTodayStr) {
liveTodayStr = nowStr;
liveTodayParts = nowStr.split("-").map(Number);
slideIndex = 0;
const hdrDate = document.getElementById("header-today-date");
if (hdrDate) hdrDate.textContent = `Today: ${formatDisplayDate(liveTodayStr)}`;
if (activeClientLeaderId) {
purgeNonTodayClientPosters();
try { localStorage.setItem(CLIENT_LAST_DATE_LS_KEY, liveTodayStr); } catch (_) {}
enterClientSharedView(activeClientLinkToken || activeClientLeaderId, { preserveScroll: true });
if (appState.gdriveUrl && activeClientLinkToken) {
loadClientFastFromDrive(activeClientLinkToken, { isBackground: false });
}
} else if (isAdminUnlocked()) {
renderCalendar();
renderLeadersBatch();
}
return true;
}
return false;
}
function startLivePosterSlider() { if (slideInterval) clearInterval(slideInterval);
slideInterval = setInterval(() => { refreshLiveDateIfChanged();
if (!autoSlideEnabled) return;
const posters = getStrictlyCurrentDatePosters(getContextTargetDate());
if (posters.length > 1) { slideIndex = (slideIndex + 1) % posters.length;
updateAllLiveSlides();
}
}, 3200);
}
setInterval(() => {
if (activeClientLeaderId && !isPullingNow) refreshLiveDateIfChanged();
}, 30000);
window.addEventListener("pageshow", () => {
refreshLiveDateIfChanged();
syncClientPwaInstallUi();
});
function syncAutoSlideButtonsUI() {
document.querySelectorAll(".autoslide-toggle-btn").forEach((btn) => {
if (btn.id === "client-autoslide-toggle-btn") {
btn.innerHTML = autoSlideEnabled
? `<i class="fa-solid fa-play text-emerald-400 mr-1"></i> ऑटो-स्लाइड: चालू`
: `<i class="fa-solid fa-pause text-cyan-400 mr-1"></i> ऑटो-स्लाइड: बंद`;
} else {
btn.innerHTML = autoSlideEnabled
? `<i class="fa-solid fa-play text-emerald-400 mr-1"></i> Auto-Slide: ON`
: `<i class="fa-solid fa-pause text-cyan-400 mr-1"></i> Auto-Slide: OFF`;
}
});
}
function toggleAutoSlide() { autoSlideEnabled = !autoSlideEnabled;
syncAutoSlideButtonsUI();
showToast(activeClientLeaderId ? autoSlideEnabled ? "ऑटो-स्लाइड चालू किया गया।" : "ऑटो-स्लाइड रोका गया।" : autoSlideEnabled ? "Auto-slide resumed." : "Auto-slide paused.", "info",);
}
function manualSlidePoster(dir) { const posters = getStrictlyCurrentDatePosters(getContextTargetDate());
if (posters.length <= 1) return;
slideIndex = (slideIndex + dir + posters.length) % posters.length;
updateAllLiveSlides();
}
function getFrameSlideIndex(totalCount, slotKey = "png1", baseIdx = slideIndex) { const n = Math.max(1, Number(totalCount) || 1);
const fwdIdx = ((Number(baseIdx) || 0) % n + n) % n;
if (slotKey === "png2") { return (n - 1 - fwdIdx + n) % n;
}
return fwdIdx;
}
function updateAllLiveSlides() { const targetDate = getContextTargetDate();
const posters = getStrictlyCurrentDatePosters(targetDate);
const n = Math.max(1, posters.length);
["png1", "png2"].forEach((slotKey) => { const idx = getFrameSlideIndex(n, slotKey, slideIndex);
const active = posters[idx];
const renderSrc = getDisplayPosterSrc(active);
const imgs = document.querySelectorAll(slotKey === "png1" ? '.live-today-poster-img[data-frame-slot="png1"], .live-today-poster-img:not([data-frame-slot])' : '.live-today-poster-img[data-frame-slot="png2"]',);
if (renderSrc) { imgs.forEach((img) => { if (img.getAttribute("src") !== renderSrc) { img.src = renderSrc;
}
});
}
if (active && active.id && !String(active.id).startsWith("sample_") && (!active.dataUrl || active.isAssetRef) && appState.gdriveUrl) { ensurePosterOriginalLoaded(active).then((fullUrl) => { if (fullUrl) { const latestPosters = getStrictlyCurrentDatePosters(targetDate);
const latestIdx = getFrameSlideIndex(Math.max(1, latestPosters.length), slotKey, slideIndex);
const currentActive = latestPosters[latestIdx];
if (currentActive && currentActive.id === active.id) { const fullSrc = getRenderSrc(fullUrl);
imgs.forEach((img) => { img.src = fullSrc;
});
}
}
});
}
document.querySelectorAll(
slotKey === "png1"
? '.slide-counter-badge[data-frame-slot="png1"], .slide-counter-badge:not([data-frame-slot])'
: '.slide-counter-badge[data-frame-slot="png2"]',
).forEach((badge) => { badge.textContent = `${idx + 1}/${n}`;
});
});
const showNav = posters.length > 1;
document.querySelectorAll(".slide-nav-btn").forEach((btn) => { btn.classList.toggle("hidden", !showNav);
});
}
/*************************************************************************
 * 8. LEADERS DIRECTORY (#1 TO #500) — INCREMENTAL + CHUNKED FAST RENDER
 *************************************************************************/
function cancelChunkedLeaderRender() { if (chunkRenderFrameId !== null) { cancelAnimationFrame(chunkRenderFrameId);
chunkRenderFrameId = null;
}
}
function updateLeaderBatchControls(limit, total) {
const badgeEl = document.getElementById("leader-count-badge");
if (badgeEl) badgeEl.textContent = `${limit} of ${total} Active`;
const renderedEl = document.getElementById("rendered-count-text");
if (renderedEl) renderedEl.textContent = String(limit);
const totalEl = document.getElementById("total-leaders-text");
if (totalEl) totalEl.textContent = String(total);
const addOneBtn = document.getElementById("add-one-leader-btn");
const addOneTxt = document.getElementById("add-one-leader-btn-text");
const bottomFooter = document.getElementById("bottom-batch-footer");
if (bottomFooter) {
bottomFooter.classList.toggle("hidden", isLeaderDirectoryReadOnly);
}
if (addOneBtn && addOneTxt) {
const nextNum = limit < total ? limit + 1 : total + 1;
addOneTxt.textContent = `+ Add One (Leader #${nextNum} जोड़ें)`;
}
}
function addOneLeaderSection() {
if (renderedLeaderLimit < appState.leaders.length) {
renderedLeaderLimit = Math.min(appState.leaders.length, renderedLeaderLimit + 1);
renderLeadersBatch(false, true);
const revealed = appState.leaders[renderedLeaderLimit - 1];
if (revealed) {
setTimeout(() => {
const card = document.getElementById(`card-${revealed.id}`);
if (card) card.scrollIntoView({ behavior: "smooth", block: "center" });
}, 30);
showToast(`Added Leader #${revealed.number} (${renderedLeaderLimit}/${appState.leaders.length})!`, "success");
}
} else {
addNewLeaderSlot();
}
}
function loadNextLeaderBatch() { renderedLeaderLimit = Math.min(appState.leaders.length, renderedLeaderLimit + BATCH_SIZE,);
renderLeadersBatch(false);
}
function renderAllLeadersImmediately() { renderedLeaderLimit = appState.leaders.length;
renderLeadersBatch(false);
showToast(
`Loading all ${appState.leaders.length} leader sections smoothly...`,
"success",);
}
function jumpToLeaderNumber(num) { const exact = appState.leaders.find((l) => l.number === num);
if (exact) { jumpToLeaderSection(exact.id);
return;
}
const fallback = appState.leaders.find((l) => l.number >= num) || appState.leaders[appState.leaders.length - 1];
if (fallback) { jumpToLeaderSection(fallback.id);
showToast(`Leader #${num} permanently deleted — jumped to #${fallback.number}.`, "info");
}
}
let isLeaderDirectoryReadOnly = false;
function buildReadOnlyLeaderCardHtml(leader, activePosterSrc, totalSlides) { const isDeleted = isLeaderMarkedDeleted(leader);
const billGenerated = hasGeneratedBillPdf(leader);
const bMeta = leader.billMeta || {};
const todayStrDisplay = formatDisplayDate(liveTodayStr);
if (isDeleted) {
return `
<article id="card-${leader.id}" data-leader-number="${leader.number}" class="leader-card glass-card rounded-2xl shadow-lg border border-red-500/35 bg-red-950/20 overflow-hidden transition-all"><div class="p-4 flex flex-wrap items-center justify-between gap-3"><div class="flex items-center gap-2.5 min-w-0"><span class="w-10 h-10 rounded-xl bg-red-600 text-white font-display font-extrabold text-xs sm:text-sm flex items-center justify-center shrink-0">#${leader.number}</span><div class="min-w-0"><h3 class="font-display font-bold text-sm sm:text-base text-slate-300">Leader #${leader.number}</h3><span class="px-2 py-0.5 rounded-full bg-red-500/15 border border-red-500/30 text-red-300 text-[10px] font-extrabold uppercase">Link Disabled • Removed</span></div></div></div></article>
`;
}
const slotsReady = ["png1", "png2"]
.map((slotKey, idx) => {
const frameLabel = `PNG Frame ${idx + 1}`;
const pngSlot = getLeaderPngForDateStrict(leader, slotKey, liveTodayStr);
const pngData = pngSlot.data;
const pngReady = isLoadedAssetValue(pngData);
const pngPending = pngData === "__ASSET_REF__" || pngData === "__LOCAL_ASSET__";
const pngSrc = pngReady ? getRenderSrc(pngData) : "";
const roPosters = getStrictlyCurrentDatePosters(liveTodayStr);
const frameIdx = getFrameSlideIndex(roPosters.length, slotKey);
const framePosterSrc = getDisplayPosterSrc(roPosters[frameIdx]) || activePosterSrc;
const navHiddenClass = totalSlides > 1 ? "" : "hidden";
return `
<div class="rounded-2xl border border-slate-800 bg-slate-900/70 p-3 flex flex-col"><div class="flex items-center justify-between mb-2.5"><span class="text-xs font-extrabold uppercase tracking-wider text-slate-200 flex items-center gap-1.5"><span class="w-2 h-2 rounded-full ${pngReady ? "bg-emerald-400" : pngPending ? "bg-sky-400 animate-pulse" : "bg-amber-400"}"></span> ${frameLabel} </span><span data-frame-slot="${slotKey}" class="slide-counter-badge px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-cyan-300 text-[10px] font-bold"> ${frameIdx + 1}/${totalSlides} </span></div><div class="relative w-full max-w-[280px] mx-auto aspect-4-5 rounded-xl overflow-hidden bg-slate-950 shadow-inner border border-slate-700 select-none"><img src="${framePosterSrc}" draggable="false" loading="lazy" decoding="async" referrerpolicy="no-referrer" alt="Today's Poster" data-frame-slot="${slotKey}" class="live-today-poster-img absolute inset-0 w-full h-full object-cover transition-opacity duration-500" />${buildLeaderWatermarkOverlayHtml(leader)} ${
pngReady
? `<img src="${pngSrc}" draggable="false" loading="lazy" decoding="async" referrerpolicy="no-referrer" onerror="handleLeaderPngLoadError(this, '${leader.id}', '${slotKey}')" alt="${frameLabel}" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
: pngPending
? `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-sky-950/90 text-white p-2 text-center border border-sky-400/30">
<p class="text-[11px] font-bold text-sky-200"><i class="fa-solid fa-rotate fa-spin mr-1"></i> Loading ${frameLabel}...</p>
</div>`
: `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-slate-950/85 text-white p-2 text-center border border-slate-700">
<p class="text-[11px] font-bold text-slate-300">${frameLabel} Pending</p>
</div>`
} <span class="osca-media-shield" oncontextmenu="return false;" ondragstart="return false;"></span><button onclick="manualSlidePoster(-1)" title="Previous Poster" class="slide-nav-btn ${navHiddenClass} absolute left-2 top-1/2 -translate-y-1/2 z-20 w-7 h-7 rounded-full bg-black/60 hover:bg-black/80 text-white flex items-center justify-center text-xs"><i class="fa-solid fa-chevron-left"></i></button><button onclick="manualSlidePoster(1)" title="Next Poster" class="slide-nav-btn ${navHiddenClass} absolute right-2 top-1/2 -translate-y-1/2 z-20 w-7 h-7 rounded-full bg-black/60 hover:bg-black/80 text-white flex items-center justify-center text-xs"><i class="fa-solid fa-chevron-right"></i></button></div><div class="mt-3 grid grid-cols-2 gap-2"><button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 1, enhance: false })" class="app-tap py-2 px-3 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-bold transition flex items-center justify-center gap-1.5"><i class="fa-solid fa-download text-cyan-400"></i> Download Normal </button><button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 'hq', enhance: true })" class="app-tap py-2 px-3 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs font-extrabold transition flex items-center justify-center gap-1.5 shadow-xs"><i class="fa-solid fa-gem"></i> Download Highest </button></div></div>
`;
})
.join("");
return `
<article id="card-${leader.id}" data-leader-number="${leader.number}" class="leader-card glass-card rounded-2xl shadow-lg border border-slate-800 overflow-hidden transition-all"><!-- TOP HEADER: Read-Only Slot Badge + Name Only (NO Phone Number, NO Delete, NO Edit) --><div class="p-3.5 sm:p-5 bg-gradient-to-r from-slate-900/90 to-navy-900/80 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3"><div class="flex items-center gap-2.5 min-w-0"><span class="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/35 text-cyan-300 font-display font-extrabold text-xs sm:text-sm flex items-center justify-center shrink-0 shadow-sm">
#${leader.number} </span><div class="min-w-0"><p class="text-[10px] font-bold uppercase tracking-wider text-slate-400">Authorized Leader (View Only)</p><h3 class="font-display font-bold text-sm sm:text-base text-white truncate">
${escapeHtml(getLeaderDisplayNameForDate(leader, liveTodayStr))}
</h3></div></div><div class="flex flex-wrap items-center gap-1.5 shrink-0"><span class="px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[10px] font-extrabold uppercase"><i class="fa-solid fa-calendar-day mr-1"></i> ${todayStrDisplay} Only </span><span class="px-2.5 py-1 rounded-full bg-slate-800 border border-slate-700 text-slate-300 text-[10px] font-bold uppercase"><i class="fa-solid fa-eye text-cyan-400 mr-1"></i> Read-Only </span></div></div><!-- OFFICIAL BILL DOWNLOAD BOX (Replaces Upload Bill Box) --><div class="px-4 sm:px-5 py-3 bg-slate-900/70 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3"><div class="flex items-center gap-2.5 min-w-0"><div class="w-8 h-8 rounded-lg ${billGenerated ? "bg-emerald-500/15 border border-emerald-500/30 text-emerald-300" : "bg-amber-500/15 border border-amber-500/30 text-amber-300"} flex items-center justify-center shrink-0"><i class="fa-solid fa-file-pdf"></i></div><div class="min-w-0"><div class="flex flex-wrap items-center gap-1.5"><span class="text-xs font-bold text-slate-100">Official Bill / Invoice (PDF)</span> ${
billGenerated
? `<span class="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px] font-bold">PDF READY</span>
<span class="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 text-[10px] font-mono font-bold">Rs. ${escapeHtml(String(bMeta.total || 0))} • ${escapeHtml(bMeta.status || "PAID")}</span>`
: `<span class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300 text-[10px] font-mono font-bold">Rs. 0 • NOT GENERATED</span>`
} </div><span class="text-[11px] text-slate-400 block truncate max-w-md"> ${
billGenerated
? escapeHtml(
`${bMeta.service ? bMeta.service + " • " : ""}${leader.bill.name}`,
)
: "Official PDF bill will be available for download once generated"
} </span></div></div><div class="flex flex-wrap items-center gap-2 shrink-0"> ${
billGenerated
? `<button type="button" onclick="viewLeaderCardBillPdf('${leader.id}')"
class="app-tap px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-cyan-500/40 text-cyan-200 text-xs font-bold transition">
<i class="fa-solid fa-eye mr-1"></i> View PDF
</button>
<button type="button" onclick="downloadLeaderCardBillPdf('${leader.id}')"
class="app-tap px-3.5 py-1.5 rounded-lg bg-gradient-to-r from-amber-400 to-cyan-400 hover:from-amber-300 hover:to-cyan-300 text-slate-950 text-xs font-extrabold transition shadow-xs">
<i class="fa-solid fa-file-arrow-down mr-1"></i> Download Bill PDF
</button>`
: `<span class="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-400 text-xs font-bold">
<i class="fa-solid fa-lock text-amber-400 mr-1"></i> Rs. 0 • Not Generated
</span>`
} </div></div><!-- CURRENT DAY POSTERS BAR (ONLY 2 OPTIONS: Normal & Highest) --><div class="px-3.5 sm:px-5 pt-3.5 pb-1 bg-navy-900/40 flex flex-col sm:flex-row sm:items-center justify-between gap-2"><span class="text-xs font-bold text-slate-200 flex items-center gap-1.5"><i class="fa-solid fa-images text-cyan-400"></i> Today's 4:5 Posters (${todayStrDisplay} Only) </span><div class="grid grid-cols-2 sm:flex items-center gap-2"><button type="button" onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 1, enhance: false })" class="app-tap px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-bold transition"><i class="fa-solid fa-download text-cyan-400 mr-1"></i> Normal Both </button><button type="button" onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 'hq', enhance: true })"
class="app-tap px-3 py-1.5 rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs font-extrabold transition shadow-xs"><i class="fa-solid fa-gem mr-1"></i> Highest Both </button></div></div><div class="p-3.5 sm:p-5 grid grid-cols-1 sm:grid-cols-2 gap-4 sm:gap-6 bg-navy-950/40"> ${slotsReady} </div><div class="px-4 sm:px-5 py-2.5 bg-slate-900/80 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400"><span><i class="fa-solid fa-lock text-emerald-400 mr-1"></i> Current Day (${todayStrDisplay}) Read-Only Leader View — Downloads Only</span><span class="text-cyan-300 font-semibold">OSCA INDIA Verified</span></div></article>
`;
}
function buildLeaderCardHtml(leader, activePosterSrc, totalSlides) { if (isLeaderDirectoryReadOnly) { return buildReadOnlyLeaderCardHtml(leader, activePosterSrc, totalSlides);
}
const isDeleted = isLeaderMarkedDeleted(leader);
const activeDate = getContextTargetDate();
const dateScopedName = isDeleted ? "" : getLeaderNameForDateStrict(leader, activeDate);
const billReady = Boolean(leader.bill && isLoadedAssetValue(leader.bill.dataUrl),);
const billIsPdf = Boolean(leader.bill && ((leader.bill.type || "").includes("pdf") || (leader.bill.name || "").toLowerCase().endsWith(".pdf") || (leader.bill.dataUrl || "").startsWith("data:application/pdf")),);
const billHref = billReady ? getRenderSrc(leader.bill.dataUrl) : "";
const hasPw = Boolean(leader.portalPassword || leader.portalPasswordHash);
const billGenerated = hasGeneratedBillPdf(leader);
return `
<article id="card-${leader.id}" data-leader-number="${leader.number}" class="leader-card glass-card rounded-2xl shadow-lg border ${isDeleted ? "border-red-500/40 bg-red-950/20" : "border-slate-800"} overflow-hidden transition-all"><!-- COMPACT TOP BAR: #Slot + Name + Phone + Compact Bill + Delete --><div class="p-3 sm:px-4 sm:py-3 bg-gradient-to-r ${isDeleted ? "from-red-950/40 to-slate-900/80" : "from-slate-900/90 to-navy-900/80"} border-b border-slate-800 flex flex-wrap items-center justify-between gap-2.5"><div class="flex items-center gap-2.5 flex-1 min-w-[200px]"><span class="w-9 h-9 rounded-xl ${isDeleted ? "bg-red-600 text-white" : "bg-cyan-500/15 border border-cyan-500/35 text-cyan-300"} font-display font-extrabold text-xs flex items-center justify-center shrink-0">
#${leader.number} </span><div class="flex-1 min-w-0"><input type="text" data-leader-sync="${leader.id}:name" value="${escapeHtml(dateScopedName)}" ${isDeleted ? "disabled" : ""} oninput="updateLeaderPersonalField('${leader.id}', 'name', this.value, this)" onchange="updateLeaderField('${leader.id}', 'name', this.value)" placeholder="Leader Name..." class="w-full font-display font-bold text-sm sm:text-base ${isDeleted ? "text-slate-500 cursor-not-allowed" : "text-white"} bg-transparent border-b border-transparent hover:border-slate-700 focus:border-cyan-400 focus:outline-none py-0.5 truncate" /></div>
${isDeleted ? `<span class="px-2 py-0.5 rounded-full bg-red-500/15 border border-red-500/30 text-red-300 text-[10px] font-bold uppercase shrink-0">Deleted</span>` : ""}
</div><div class="flex flex-wrap items-center gap-1.5 sm:gap-2 shrink-0"><div class="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950/80 border border-slate-700/80"><i class="fa-solid fa-phone ${isDeleted ? "text-slate-500" : "text-cyan-400"} text-[11px]"></i><input type="tel" data-leader-sync="${leader.id}:phone" value="${escapeHtml(leader.phone)}" ${isDeleted ? "disabled" : ""} oninput="updateLeaderPersonalField('${leader.id}', 'phone', this.value, this)" onchange="updateLeaderField('${leader.id}', 'phone', this.value)" placeholder="Phone No..." class="w-28 sm:w-32 font-mono font-bold text-xs ${isDeleted ? "text-slate-500 cursor-not-allowed" : "text-slate-100"} bg-transparent focus:outline-none" /></div> ${
!isDeleted
? `
<div class="flex items-center gap-1">
<button type="button" onclick="openBillCustomizerModal('${leader.id}')" title="Open Bill PDF"
class="app-tap px-2.5 py-1.5 rounded-lg ${billGenerated ? "bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-300" : "bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-300"} text-[11px] font-extrabold transition flex items-center gap-1">
<i class="fa-solid fa-file-invoice-dollar"></i>
<span>${billGenerated ? `Bill ₹${escapeHtml(String(leader.billMeta.total))}` : "Bill"}</span>
</button>
${
leader.bill && billReady
? `<a href="${billHref}" download="${escapeHtml(leader.bill.name)}" title="${billIsPdf ? "Download Bill PDF" : "Download Bill"}"
class="px-2 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-[11px] font-extrabold transition"><i class="fa-solid fa-download"></i></a><button type="button" onclick="removeLeaderBill('${leader.id}')" title="Remove Bill" class="px-2 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-600 text-red-300 hover:text-white border border-red-500/30 text-[11px] transition"><i class="fa-solid fa-xmark"></i>
</button>`
: ""
}
<label title="${leader.bill ? "Replace Bill File" : "Upload Bill File"}"
class="cursor-pointer px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 text-[11px] transition">
<i class="fa-solid fa-upload"></i>
<input type="file" accept="image/*,.pdf" class="hidden" onchange="handleLeaderBillUpload(event, '${leader.id}')" />
              </label>
            </div>
          `
              : ""
          }
          <button onclick="resetLeaderSlot('${leader.id}')"
            title="Reset Leader #${leader.number} (Remove PNGs, Name &amp; Password)"
            class="app-tap px-2.5 h-8 rounded-lg bg-amber-500/15 hover:bg-red-600 text-amber-300 hover:text-white border border-amber-500/35 text-[11px] font-bold flex items-center justify-center gap-1 transition shrink-0">
            <i class="fa-solid fa-rotate-left text-xs"></i>
            <span class="hidden sm:inline">Reset</span>
          </button>
        </div>
      </div>
      ${
        isDeleted
          ? `
        <div class="px-4 py-3 bg-amber-950/30 flex flex-wrap items-center justify-between gap-3">
          <span class="text-xs text-amber-200"><i class="fa-solid fa-rotate-left text-amber-400 mr-1.5"></i>Slot #${leader.number} was previously reset/disabled.</span>
          <button onclick="resetLeaderSlot('${leader.id}', true)"
            class="px-3 py-1.5 rounded-lg bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-xs font-extrabold transition shrink-0">
            <i class="fa-solid fa-rotate-left mr-1"></i> Reset &amp; Activate #${leader.number}
          </button>
        </div>
      `
          : `
      <!-- COMPACT DETAILS BAR: Address + Portal Password + Save -->
      <div class="px-3 sm:px-4 py-2.5 bg-slate-900/45 border-b border-slate-800 flex flex-wrap items-center gap-2">
        <input type="text"
          data-leader-sync="${leader.id}:address"
          value="${escapeHtml(leader.address || "")}"
          oninput="updateLeaderPersonalField('${leader.id}', 'address', this.value, this)"
          onchange="updateLeaderField('${leader.id}', 'address', this.value)"
          placeholder="Address (City / District)..."
          class="flex-1 min-w-[160px] px-2.5 py-1.5 rounded-lg bg-slate-950/90 border border-slate-700 focus:border-cyan-400 text-xs text-white placeholder-slate-500 outline-none" />
        <div class="flex items-center gap-1 min-w-[175px]">
          <div class="relative flex-1">
            <input type="password"
              id="leader-pw-${leader.id}"
              data-leader-sync="${leader.id}:portalPassword"
              value="${escapeHtml(leader.portalPassword || "")}"
              oninput="updateLeaderPersonalField('${leader.id}', 'portalPassword', this.value, this)"
              placeholder="Portal Password..."
              autocomplete="new-password"
              class="w-full pl-2.5 pr-7 py-1.5 rounded-lg bg-slate-950/90 border border-slate-700 focus:border-cyan-400 text-xs font-mono text-emerald-300 placeholder-slate-500 outline-none" />
            <button type="button" onclick="toggleLeaderCardPassword('${leader.id}')" title="Show/Hide Password"
              class="absolute right-1.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-cyan-300 text-xs p-0.5">
              <i id="leader-pw-eye-${leader.id}" class="fa-regular fa-eye"></i>
            </button>
          </div>
          <button type="button" onclick="generateLeaderPortalPassword('${leader.id}')" title="Auto PIN"
            class="app-tap px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[10px] font-bold text-cyan-300 shrink-0">
            Auto
          </button>
        </div>
        <button type="button" data-leader-lock-badge="${leader.id}" onclick="toggleLeaderPasswordLock('${leader.id}')"
          title="${hasPw ? "Click to remove password & make link Direct Open" : "No password set — link opens directly (optional)"}"
          class="app-tap px-2.5 py-1 rounded-md text-[10px] font-bold border transition shrink-0 ${hasPw ? "bg-emerald-500/15 hover:bg-amber-500/20 border-emerald-500/30 text-emerald-300" : "bg-slate-800 hover:bg-slate-700 border-slate-700 text-slate-300"}">
          ${hasPw ? '<i class="fa-solid fa-lock mr-1"></i>Locked (Tap to Unlock)' : '<i class="fa-solid fa-lock-open mr-1 text-amber-300"></i>Open (Direct)'}
        </button>
        <button type="button" onclick="saveLeaderDetails('${leader.id}')"
          class="app-tap px-3 py-1.5 rounded-lg bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-xs font-extrabold transition shrink-0">
          <i class="fa-solid fa-floppy-disk mr-1"></i> Save
        </button>
      </div>
      <!-- PNG FRAMES 1 & 2 -->
      <div class="px-3 sm:px-4 pt-3 pb-1 bg-navy-900/30 flex flex-wrap items-center justify-between gap-2">
        <span class="text-xs font-bold text-slate-200 flex items-center gap-1.5">
          <i class="fa-solid fa-images text-cyan-400"></i> PNG Frame 1 &amp; 2
          <span class="px-1.5 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[10px] font-bold">All Dates</span>
        </span>
        <div class="flex flex-wrap items-center gap-1.5">
          <label class="app-tap cursor-pointer inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-[11px] font-extrabold transition">
            <i class="fa-solid fa-cloud-arrow-up"></i>
            <span>Upload Both</span>
            <input type="file" accept="image/png,image/*" multiple class="hidden" onchange="handleLeaderBothPngUpload(event, '${leader.id}')" />
          </label>
          <button type="button" onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 1, enhance: false })"
            class="app-tap inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-[11px] font-bold transition">
            <i class="fa-solid fa-download text-cyan-400"></i>
            <span>Normal Both</span>
          </button>
          <button type="button" onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 'hq', enhance: true })"
            class="app-tap inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-[11px] font-extrabold transition">
            <i class="fa-solid fa-gem"></i>
            <span>Highest Both</span>
          </button>
        </div>
      </div>
      <div class="p-3 sm:p-4 grid grid-cols-1 sm:grid-cols-2 gap-3.5 bg-navy-950/35">
        ${renderPngFrameCard(leader, "png1", "PNG Frame 1", activePosterSrc, totalSlides)}
        ${renderPngFrameCard(leader, "png2", "PNG Frame 2", activePosterSrc, totalSlides)}
      </div>
      <!-- SHARE LINK FOOTER -->
      <div class="px-3 sm:px-4 py-2.5 bg-slate-900/75 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2">
        <span class="text-[11px] text-slate-400 flex items-center gap-1.5 min-w-0">
          <i class="fa-solid fa-lock text-emerald-400 shrink-0"></i>
          <code data-leader-link-preview="${leader.id}" class="font-mono text-cyan-300 truncate max-w-[180px] sm:max-w-none">?l=${escapeHtml(encryptLeaderLinkToken(leader))}</code>
          <span class="hidden sm:inline text-slate-500">• Auto-Updates on Name Change</span>
        </span>
        <div class="flex items-center gap-1.5 shrink-0">
          <button type="button" onclick="copyLeaderCardLinkFast('${leader.id}')" title="Fast Copy Encrypted Link"
            class="app-tap px-2.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 text-xs font-bold transition">
            <i class="fa-regular fa-copy"></i>
          </button>
          <button type="button" onclick="openAdminDatePreview('${leader.id}')" title="Preview Selected Date for Leader #${leader.number}"
            class="app-tap flex items-center justify-center gap-1 px-2.5 py-2 rounded-xl bg-indigo-500/20 hover:bg-indigo-500/35 border border-indigo-400/40 text-indigo-200 text-xs font-bold transition">
            <i class="fa-solid fa-eye text-cyan-300"></i>
            <span class="hidden sm:inline">Preview</span>
          </button>
          <button onclick="openShareModal('${leader.id}')"
            class="app-tap flex items-center justify-center gap-1.5 px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-xs font-extrabold transition">
            <i class="fa-solid fa-share-nodes"></i>
            <span>Share Link</span>
          </button>
        </div>
      </div>
      `
      }
    </article>
  `;
}
function renderSingleLeaderCard(leaderId) {
  const cardEl = document.getElementById(`card-${leaderId}`);
  if (!cardEl) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const activeTargetDate = getContextTargetDate();
  const posters = getStrictlyCurrentDatePosters(activeTargetDate);
  const activePoster = posters[slideIndex % posters.length];
  const activePosterSrc = getDisplayPosterSrc(activePoster);
  cardEl.outerHTML = buildLeaderCardHtml(
    leader,
    activePosterSrc,
    posters.length,
  );
}
function renderLeadersBatch(reset = true, syncRender = false) {
  cancelChunkedLeaderRender();
  const total = appState.leaders.length;
  const limit = Math.min(renderedLeaderLimit, total);
  const container = document.getElementById("leaders-list-container");
  if (!container) return;
  const activeTargetDate = getContextTargetDate();
  const posters = getStrictlyCurrentDatePosters(activeTargetDate);
  const activePoster = posters[slideIndex % posters.length];
  const activePosterSrc = getDisplayPosterSrc(activePoster);
  let startIdx = 0;
  if (
    !reset &&
    container.children.length > 0 &&
    container.children.length <= limit
  ) {
    startIdx = container.children.length;
    if (startIdx >= limit) {
      updateLeaderBatchControls(limit, total);
      return;
    }
  } else {
    container.innerHTML = "";
  }
  const firstEnd = syncRender
    ? limit
    : Math.min(limit, startIdx + CHUNK_RENDER_SIZE);
  if (firstEnd > startIdx) {
    const firstSlice = appState.leaders.slice(startIdx, firstEnd);
    const firstHtml = firstSlice
      .map((l) => buildLeaderCardHtml(l, activePosterSrc, posters.length))
      .join("");
    if (startIdx === 0) {
      container.innerHTML = firstHtml;
    } else {
      container.insertAdjacentHTML("beforeend", firstHtml);
    }
    if (appState.gdriveUrl) {
      firstSlice.forEach((l) => hydrateSingleLeaderOnDemand(l.id));
    }
  }
  updateLeaderBatchControls(firstEnd, total);
  if (firstEnd < limit) {
    let cursor = firstEnd;
    const renderNextChunk = () => {
      const latestPosters = getStrictlyCurrentDatePosters(getContextTargetDate());
      const latestSrc = getDisplayPosterSrc(
        latestPosters[slideIndex % latestPosters.length],
      );
      const nextEnd = Math.min(limit, cursor + CHUNK_RENDER_SIZE);
      const nextSlice = appState.leaders.slice(cursor, nextEnd);
      const chunkHtml = nextSlice
        .map((l) => buildLeaderCardHtml(l, latestSrc, latestPosters.length))
        .join("");
      container.insertAdjacentHTML("beforeend", chunkHtml);
      if (appState.gdriveUrl) {
        nextSlice.forEach((l) => hydrateSingleLeaderOnDemand(l.id));
      }
      cursor = nextEnd;
      updateLeaderBatchControls(cursor, total);
      if (cursor < limit) {
        chunkRenderFrameId = requestAnimationFrame(renderNextChunk);
      } else {
        chunkRenderFrameId = null;
      }
    };
    chunkRenderFrameId = requestAnimationFrame(renderNextChunk);
  }
}
function renderPngFrameCard(
  leader,
  slotKey,
  frameLabel,
  activePosterSrc,
  totalSlides,
  targetDate = null,
) {
  const activeDate = normalizeDateKey(targetDate) || getContextTargetDate();
  const pngSlot = getLeaderPngForDateStrict(leader, slotKey, activeDate);
  const pngData = pngSlot.data;
  const pngReady = isLoadedAssetValue(pngData);
  const pngPending =
    pngData === "__ASSET_REF__" || pngData === "__LOCAL_ASSET__";
  const pngSrc = pngReady ? getRenderSrc(pngData) : "";
  const framePosters = getStrictlyCurrentDatePosters(activeDate);
  const framePosterIdx = getFrameSlideIndex(framePosters.length, slotKey);
  const framePosterSrc = getDisplayPosterSrc(framePosters[framePosterIdx]) || activePosterSrc;
  const navHiddenClass = totalSlides > 1 ? "" : "hidden";
  return `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/70 p-3 flex flex-col">
      <div class="flex items-center justify-between mb-2.5">
        <span class="text-xs font-extrabold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
          <span class="w-2 h-2 rounded-full ${pngReady ? "bg-emerald-400" : pngPending ? "bg-sky-400 animate-pulse" : "bg-cyan-400"}"></span>
          ${frameLabel}
        </span>
        <div class="flex items-center gap-1.5">
          <span data-frame-slot="${slotKey}" class="slide-counter-badge px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-cyan-300 text-[10px] font-bold">
            ${framePosterIdx + 1}/${totalSlides}
          </span>
          ${
            pngReady || pngPending
              ? `
            <button type="button" onclick="promptRemoveLeaderPng('${leader.id}', '${slotKey}', '${activeDate}')"
              title="Delete PNG (Choose Single Date or All Dates Permanently)"
              class="px-2.5 py-1 rounded-lg bg-red-500/20 hover:bg-red-600 border border-red-500/40 text-red-200 hover:text-white text-[11px] font-bold transition shadow-xs">
              <i class="fa-solid fa-trash-can mr-1"></i> Delete PNG
            </button>
          `
              : ""
          }
        </div>
      </div>
      <div ${
        pngReady && getStrictPostersForDate(activeDate, true).length > 0
          ? `onclick="openLeaderPngStudioEditor('${leader.id}', '${slotKey}', '${activeDate}')" title="Click to Edit ${frameLabel} over Poster (Admin Only)"`
          : ""
      } class="relative w-full max-w-[280px] mx-auto aspect-4-5 rounded-xl overflow-hidden bg-slate-950 shadow-inner border border-slate-700 select-none ${
        pngReady && getStrictPostersForDate(activeDate, true).length > 0
          ? "cursor-pointer group/frame hover:ring-2 hover:ring-cyan-400/75 transition"
          : ""
      }">
        <img src="${framePosterSrc}" draggable="false" loading="lazy" decoding="async" referrerpolicy="no-referrer" alt="Today's Poster" data-frame-slot="${slotKey}" class="live-today-poster-img absolute inset-0 w-full h-full object-cover transition-opacity duration-500" />${buildLeaderWatermarkOverlayHtml(leader)}
        ${
          pngReady
            ? `<img src="${pngSrc}" draggable="false" loading="lazy" decoding="async" referrerpolicy="no-referrer" onerror="handleLeaderPngLoadError(this, '${leader.id}', '${slotKey}')" alt="${frameLabel}" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />${
                getStrictPostersForDate(activeDate, true).length > 0
                  ? `<span class="admin-edit-btn pointer-events-none absolute top-2 right-2 z-20 px-2 py-0.5 rounded-full bg-indigo-600/90 border border-indigo-300/40 text-white text-[9px] font-extrabold shadow flex items-center gap-1 opacity-90 group-hover/frame:opacity-100"><i class="fa-solid fa-pen-to-square text-cyan-300"></i> Edit Frame ${slotKey === "png2" ? "2" : "1"}</span>`
                  : ""
              }`
            : pngPending
              ? `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-sky-950/90 text-white p-2.5 text-center border border-sky-400/30">
                 <p class="text-[11px] font-bold text-sky-200"><i class="fa-solid fa-rotate fa-spin mr-1"></i> Loading ${frameLabel} from Drive...</p>
               </div>`
              : leader.pngsByDate && leader.pngsByDate[activeDate] && leader.pngsByDate[activeDate][`${slotKey}Cleared`] === true
                ? `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-amber-950/90 text-white p-2.5 text-center border border-amber-500/35">
                   <p class="text-[11px] font-bold text-amber-300">${frameLabel} Deleted for ${formatDisplayDate(activeDate)}</p>
                   <p class="text-[10px] text-slate-300">Single-date removed • Upload / Link PNG to restore across all dates</p>
                 </div>`
                : `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-slate-950/85 text-white p-2.5 text-center border border-cyan-500/30">
                   <p class="text-[11px] font-bold text-cyan-300">${frameLabel} Empty (All Dates)</p>
                   <p class="text-[10px] text-slate-300">Upload PNG or paste Drive link — shows across all dates</p>
                 </div>`
        }
        <span class="osca-media-shield" oncontextmenu="return false;" ondragstart="return false;"></span>
        <button onclick="event.stopPropagation(); manualSlidePoster(-1)" title="Previous Poster" class="slide-nav-btn ${navHiddenClass} absolute left-2 top-1/2 -translate-y-1/2 z-20 w-7 h-7 rounded-full bg-black/60 hover:bg-black/80 text-white flex items-center justify-center text-xs">
          <i class="fa-solid fa-chevron-left"></i>
        </button>
        <button onclick="event.stopPropagation(); manualSlidePoster(1)" title="Next Poster" class="slide-nav-btn ${navHiddenClass} absolute right-2 top-1/2 -translate-y-1/2 z-20 w-7 h-7 rounded-full bg-black/60 hover:bg-black/80 text-white flex items-center justify-center text-xs">
          <i class="fa-solid fa-chevron-right"></i>
        </button>
      </div>
      <div class="mt-2.5 space-y-1.5">
        <div class="grid grid-cols-2 gap-1.5">
          <label class="app-tap cursor-pointer flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-semibold transition text-center">
            <i class="fa-solid fa-image text-cyan-400"></i>
            <span>${pngData ? "Change PNG" : "Upload PNG"}</span>
            <input type="file" accept="image/png,image/*" class="hidden" onchange="handleLeaderPngUpload(event, '${leader.id}', '${slotKey}')" />
          </label>
          <button type="button" onclick="openLeaderPngStudioEditor('${leader.id}', '${slotKey}')" title="Open Transparent PNG Studio Editor (Admin Only)"
            class="admin-edit-btn app-tap flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-lg bg-gradient-to-r from-indigo-500/90 to-purple-600/90 hover:from-indigo-400 hover:to-purple-500 border border-indigo-400/40 text-white text-xs font-bold transition">
            <i class="fa-solid fa-wand-magic-sparkles text-cyan-300"></i>
            <span>${pngData ? "Edit PNG" : "Studio PNG"}</span>
          </button>
        </div>${pngSlot.name ? `<p class="text-[10px] text-cyan-200/80 text-center truncate px-1" title="${escapeHtml(pngSlot.name)}">${escapeHtml(pngSlot.name)}</p>` : ""}
        <div class="grid grid-cols-2 gap-1.5">
          <button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 1, enhance: false })"
            class="app-tap py-1.5 px-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-bold transition flex items-center justify-center gap-1">
            <i class="fa-solid fa-download text-cyan-400"></i> Download Normal
          </button>
          <button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 'hq', enhance: true })"
            class="app-tap py-1.5 px-2.5 rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs font-extrabold transition flex items-center justify-center gap-1">
            <i class="fa-solid fa-gem"></i> Download Highest
          </button>
        </div>
      </div>
      <div class="mt-1.5 flex items-center gap-1.5">
        <input id="png-link-${leader.id}-${slotKey}" type="url" placeholder="Paste Google Drive PNG link..." class="flex-1 px-2.5 py-1 rounded-lg border border-slate-700 bg-slate-900 text-slate-100 placeholder-slate-500 text-[11px] outline-none focus:border-cyan-400" />
        <button onclick="setLeaderPngFromDriveLink('${leader.id}', '${slotKey}')" class="px-2.5 py-1 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-bold shrink-0">
          Link PNG
        </button>
      </div>
    </div>
  `;
}
async function fetchDriveFileViaAppsScript(fileId) {
  if (!fileId || !appState.gdriveUrl) return null;
  const cacheKey = `drv_${fileId}`;
  if (assetMemoryCache.has(cacheKey)) return assetMemoryCache.get(cacheKey);
  const idbVal = hydrateStoredAssetValue(cacheKey, await readSingleAssetFromIDB(cacheKey));
  if (idbVal) {
    assetMemoryCache.set(cacheKey, idbVal);
    return idbVal;
  }
  try {
    const info = await fetchJsonWithTimeout(
      `${appState.gdriveUrl}?action=getDriveFile&fileId=${encodeURIComponent(fileId)}&t=${Date.now()}`,
      { cache: "no-store" },
      35000,
    );
    if (!info || info.ok === false) return null;
    if (info.dataUrl) {
      assetMemoryCache.set(cacheKey, info.dataUrl);
      writeSingleAssetToIDB(cacheKey, info.dataUrl);
      return info.dataUrl;
    }
    if (info.chunked && info.totalChunks > 0) {
      return await assembleChunkedResponseToAsset(
        cacheKey,
        info.totalChunks,
        info.totalLength || 0,
        info.mime || "image/png",
        async (ci) => {
          const ch = await fetchJsonWithTimeout(
            `${appState.gdriveUrl}?action=getDriveFile&fileId=${encodeURIComponent(fileId)}&chunk=${ci}&t=${Date.now()}`,
            { cache: "no-store" },
            30000,
          );
          return ch && ch.chunkData ? ch.chunkData : "";
        },
      );
    }
  } catch (_) {}
  return null;
}
function scheduleCloudSync(silent = true, delayMs = 450) {
  if (!appState.gdriveUrl) return;
  if (fieldSyncDebounceTimer) clearTimeout(fieldSyncDebounceTimer);
  fieldSyncDebounceTimer = setTimeout(() => {
    fieldSyncDebounceTimer = null;
    syncNowToCloud(silent);
  }, delayMs);
}
function copyLeaderCardLinkFast(leaderId) {
  flushPendingStateSave();
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const linkStr = getPermanentLeaderLink(leaderId);
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(linkStr).catch(() => {});
  } else {
    const tmp = document.createElement("input");
    tmp.value = linkStr; document.body.appendChild(tmp); tmp.select(); document.execCommand("copy"); tmp.remove();
  }
  showToast(`Copied latest encrypted link for #${leader.number}!`, "success");
}
function updateLeaderField(leaderId, field, value) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  if (field === "name") {
    const cleanVal = String(value || "").trim();
    setLeaderNameForDate(leader, null, cleanVal, Date.now());
    syncLeaderTokenIfNameChanged(leader, cleanVal);
  } else {
    const prevVal = String(leader[field] ?? "");
    leader[field] = value;
    if (String(value ?? "") !== prevVal) rotateLeaderShareCredentials(leader);
  }
  leader.updatedAt = Date.now();
  flushPendingStateSave();
  saveStateToDB();
  scheduleCloudSync(true, 450);
}
function updateLeaderLockBadgeDom(leaderId, hasPw) { const badge = document.querySelector(`[data-leader-lock-badge="${leaderId}"]`);
if (!badge) return;
badge.className = `app-tap px-2.5 py-1 rounded-md text-[10px] font-bold border transition shrink-0 ${
hasPw
? "bg-emerald-500/15 hover:bg-amber-500/20 border-emerald-500/30 text-emerald-300"
: "bg-slate-800 hover:bg-slate-700 border-slate-700 text-slate-300"
}`;
badge.title = hasPw
? "Click to remove password & make link Direct Open"
: "No password set — link opens directly (optional)";
badge.innerHTML = hasPw
? '<i class="fa-solid fa-lock mr-1"></i>Locked (Tap to Unlock)'
: '<i class="fa-solid fa-lock-open mr-1 text-amber-300"></i>Open (Direct)';
}
async function toggleLeaderPasswordLock(leaderId) { const leader = appState.leaders.find((l) => l.id === leaderId);
if (!leader) return;
const hasPw = Boolean(leader.portalPassword || leader.portalPasswordHash);
const inp = document.getElementById(`leader-pw-${leaderId}`);
if (hasPw) { leader.portalPassword = "";
leader.portalPasswordHash = "";
leader.updatedAt = Date.now();
if (inp) inp.value = "";
clearVolatileClientAuth(leader.id);
rotateLeaderShareCredentials(leader);
updateLeaderLockBadgeDom(leaderId, false);
showToast(`Password removed for #${leader.number} — new Direct Open link ready (old link expired)!`, "info");
await saveStateToDB();
if (appState.gdriveUrl) await syncNowToCloud(false);
} else { if (inp) inp.focus();
showToast("No password needed! Type one only if you want to lock this leader's link.", "info");
}
}
function updateLeaderPersonalField(leaderId, field, value, sourceEl = null) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  let linkRotated = false;
  if (field === "portalPassword") {
    const cleanPw = String(value || "").trim();
    const nextHash = cleanPw ? sha256Hex(cleanPw) : "";
    const changed = String(leader.portalPasswordHash || "") !== nextHash || String(leader.portalPassword || "") !== cleanPw;
    leader.portalPassword = cleanPw;
    leader.portalPasswordHash = nextHash;
    updateLeaderLockBadgeDom(leaderId, Boolean(leader.portalPasswordHash));
    if (changed) {
      rotateLeaderShareCredentials(leader);
      linkRotated = true;
    }
  } else if (field === "name") {
    const rawStr = String(value || "");
    setLeaderNameForDate(leader, null, rawStr, Date.now());
    linkRotated = syncLeaderTokenIfNameChanged(leader, rawStr);
  } else {
    const changed = String(leader[field] ?? "") !== String(value ?? "");
    leader[field] = value;
    if (changed && (field === "phone" || field === "address")) {
      rotateLeaderShareCredentials(leader);
      linkRotated = true;
    }
  }
  leader.updatedAt = Date.now();
  const selector = `[data-leader-sync="${CSS.escape ? CSS.escape(`${leaderId}:${field}`) : `${leaderId}:${field}`}"]`;
  document.querySelectorAll(selector).forEach((el) => {
    if (el !== sourceEl && el.value !== value) {
      el.value = value;
    }
  });
  if (activeClientLeaderId === leaderId) {
    if (field === "name") {
      const nEl = document.getElementById("client-leader-name");
      if (nEl) nEl.textContent = getLeaderDisplayNameForDate(leader, liveTodayStr);
    } else if (field === "phone") {
      const pEl = document.getElementById("client-leader-phone");
      if (pEl) {
        pEl.innerHTML = `<i class="fa-solid fa-phone mr-1.5 text-cyan-400"></i>${escapeHtml(value || "Verified Leader")}`;
      }
    } else if (field === "address") {
      const aEl = document.getElementById("client-leader-address");
      if (aEl) {
        if (String(value || "").trim()) {
          aEl.innerHTML = `<i class="fa-solid fa-location-dot mr-1.5 text-cyan-400"></i>${escapeHtml(value)}`;
          aEl.classList.remove("hidden");
        } else {
          aEl.classList.add("hidden");
        }
      }
    }
  }
  scheduleStateSaveDB(180);
  scheduleCloudSync(true, linkRotated ? 220 : 450);
}
function toggleLeaderCardPassword(leaderId) {
  const inp = document.getElementById(`leader-pw-${leaderId}`);
  const icon = document.getElementById(`leader-pw-eye-${leaderId}`);
  if (!inp || !icon) return;
  if (inp.type === "password") {
    inp.type = "text";
    icon.className = "fa-regular fa-eye-slash";
  } else {
    inp.type = "password";
    icon.className = "fa-regular fa-eye";
  }
}
function generateLeaderPortalPassword(leaderId) {
  let pin = "";
  if (window.crypto && window.crypto.getRandomValues) {
    const arr = new Uint32Array(1);
    window.crypto.getRandomValues(arr);
    pin = String(100000 + (arr[0] % 900000));
  } else {
    pin = String(Math.floor(100000 + Math.random() * 900000));
  }
  const inp = document.getElementById(`leader-pw-${leaderId}`);
  if (inp) {
    inp.value = pin;
    inp.type = "password";
    const icon = document.getElementById(`leader-pw-eye-${leaderId}`);
    if (icon) icon.className = "fa-regular fa-eye";
  }
  updateLeaderPersonalField(leaderId, "portalPassword", pin, inp);
  showToast("Generated secure Portal PIN (tap eye icon to view).", "info");
}
async function saveLeaderDetails(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const activeDate = getContextTargetDate();
  const card = document.getElementById(`card-${leaderId}`);
  if (card) {
    const nameIn = card.querySelectorAll(
      `[data-leader-sync="${leaderId}:name"]`,
    );
    const nameVal = String((nameIn[1] || nameIn[0])?.value || "").trim();
    const phoneIn = card.querySelectorAll(
      `[data-leader-sync="${leaderId}:phone"]`,
    );
    const phoneVal = String((phoneIn[1] || phoneIn[0])?.value || "").trim();
    const addrIn = card.querySelector(
      `[data-leader-sync="${leaderId}:address"]`,
    );
    const addrVal = String(addrIn?.value || "").trim();
    const pwIn = document.getElementById(`leader-pw-${leaderId}`);
    const pwVal = String(pwIn?.value || "").trim();
    const prevPhone = String(leader.phone || "").trim();
    const prevAddr = String(leader.address || "").trim();
    const prevPwHash = String(getExpectedLeaderPasswordHash(leader) || "");
    const nextPwHash = pwVal ? sha256Hex(pwVal) : "";
    const otherFieldChanged = phoneVal !== prevPhone || addrVal !== prevAddr || nextPwHash !== prevPwHash;
    setLeaderNameForDate(leader, activeDate, nameVal, Date.now());
    const nameRotated = syncLeaderTokenIfNameChanged(leader, nameVal);
    leader.phone = phoneVal;
    leader.address = addrVal;
    ensureLeaderShareSecret(leader);
    if (pwVal) {
      leader.portalPassword = pwVal;
      leader.portalPasswordHash = nextPwHash;
    } else {
      leader.portalPassword = "";
      leader.portalPasswordHash = "";
      clearVolatileClientAuth(leader.id);
    }
    if (!nameRotated && otherFieldChanged) {
      rotateLeaderShareCredentials(leader, nameVal);
    }
    updateLeaderLockBadgeDom(leader.id, Boolean(leader.portalPasswordHash));
  }
  leader.updatedAt = Date.now();
  flushPendingStateSave();
  await saveStateToDB();
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (appState.gdriveUrl) syncNowToCloud(false);
  showToast(
    `Saved #${leader.number} (${getLeaderDisplayNameForDate(leader, activeDate)} • All Dates)${leader.portalPasswordHash ? " • Password Protected" : " • Direct Open"}!`,
    "success",
  );
}
async function notifyDriveLeaderDeleted(
  leaderId,
  leaderNumber,
  oldName,
  oldIds,
  removeSlot = false,
) {
  if (!appState.gdriveUrl) return;
  setSyncPillVisible(
    true,
    removeSlot
      ? `Removing #${leaderNumber} permanently...`
      : `Deleting #${leaderNumber} from Drive...`,
  );
  try {
    const deleteBody = {
      action: "deleteLeaderCompletely",
      leaderId,
      leaderNumber,
      leaderName: oldName,
      assetIds: oldIds,
      removeSlot: Boolean(removeSlot),
    };
    if (remoteApiVersion >= 2) {
      try {
        await postToDriveWithRetry(deleteBody);
      } catch (err) {
        console.error(err);
      }
      if (removeSlot) {
        await syncNowToCloud(true);
      }
    } else {
      await Promise.all(
        oldIds.map((aid) =>
          postToDriveWithRetry({
            action: "deleteAsset",
            assetId: aid,
          }).catch(() => {}),
        ),
      );
      await syncNowToCloud(true);
      if (remoteApiVersion >= 2) {
        await postToDriveWithRetry(deleteBody).catch(() => {});
      }
    }
  } catch (err) {
    console.error(err);
  } finally {
    setSyncPillVisible(false);
  }
}
async function notifyDriveLeaderReset(leaderId, leaderNumber, oldName, oldIds) {
  if (!appState.gdriveUrl) return;
  setSyncPillVisible(true, `Resetting #${leaderNumber} on Google Drive...`);
  try {
    const resetBody = {
      action: remoteApiVersion >= 5 ? "resetLeader" : "deleteLeaderCompletely",
      leaderId,
      leaderNumber,
      leaderName: oldName,
      assetIds: oldIds,
      resetSlot: true,
      removeSlot: false,
    };
    if (remoteApiVersion >= 2) {
      try { await postToDriveWithRetry(resetBody); } catch (err) { console.error(err); }
      await syncNowToCloud(true);
    } else {
      await Promise.all((oldIds || []).map((aid) => postToDriveWithRetry({ action: "deleteAsset", assetId: aid }).catch(() => {})));
      await syncNowToCloud(true);
    }
  } catch (err) {
    console.error(err);
  } finally {
    setSyncPillVisible(false);
  }
}
function resetLeaderSlot(leaderId, skipConfirm = false) {
  const leader = appState.leaders.find((l) => l.id === leaderId || String(l.number) === String(leaderId));
  if (!leader) return;
  const runReset = async () => {
    const targetIdx = appState.leaders.findIndex((l) => l.id === leaderId || String(l.number) === String(leaderId));
    if (targetIdx === -1) return;
    const target = appState.leaders[targetIdx];
    const slotNum = parseLeaderSlotNumber(target) || Number(target.number) || Number(target.id);
    const slotKey = String(slotNum || target.id).replace(/^leader_/i, "").trim();
    const oldName = getLeaderDisplayNameForDate(target, getContextTargetDate());
    const oldIds = collectAllLeaderAssetIds(target);
    if (oldIds.length) {
      oldIds.forEach((aid) => clearLocalAssetCachesById(aid));
      markAssetsDeleted(oldIds);
    }
    clearVolatileClientAuth(target.id);
    unmarkLeaderDeleted(slotKey);
    const nowTs = Date.now();
    appState.leaders[targetIdx] = {
      id: slotKey,
      number: Number(slotKey) || slotNum || target.number,
      name: "",
      nameDate: "",
      namesByDate: {},
      lastLinkedName: "",
      phone: "",
      address: "",
      portalPassword: "",
      portalPasswordHash: "",
      shareSecret: generateRandomBase64UrlToken(7),
      shareSalt: generateRandomBase64UrlToken(2),
      customShareLink: "",
      png1: null,
      png1Id: null,
      png1Date: "",
      png1Name: "",
      png2: null,
      png2Id: null,
      png2Date: "",
      png2Name: "",
      pngsByDate: {},
      watermark: null,
      bill: null,
      billMeta: null,
      isDeleted: false,
      deletedAt: 0,
      updatedAt: nowTs,
    };
    flushPendingStateSave();
    renderSingleLeaderCard(slotKey);
    renderSavedLibrary();
    if (activeClientLeaderId === target.id || activeClientLeaderId === slotKey) {
      enterInvalidLeaderLinkView();
    }
    await saveStateToDB();
    showToast(`Leader #${slotKey} reset! All PNGs, Name & Password cleared across all dates & new link ready.`, "success");
    await notifyDriveLeaderReset(target.id, slotNum || Number(slotKey) || 0, oldName, oldIds);
  };
  if (skipConfirm) {
    runReset();
    return;
  }
  showConfirm(
    `Reset Leader #${leader.number}?`,
    `Removes ALL PNG Frame 1 & Frame 2 (across all dates), Name, Phone, Address, Portal Password, and Bill for #${leader.number} (${getLeaderDisplayNameForDate(leader, getContextTargetDate())}), invalidates old shared links with a new link, and keeps Slot #${leader.number} fresh & active.`,
    runReset,
    { okLabel: `Yes, Reset #${leader.number}` },
  );
}
function deleteLeader(leaderId) {
  resetLeaderSlot(leaderId, false);
}
function reactivateLeaderSlot(leaderId) {
  resetLeaderSlot(leaderId, true);
}
async function handleLeaderPngUpload(event, leaderId, slotKey) {
  const file = event.target.files?.[0];
  if (!file) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const targetDate = normalizeDateKey(appState.selectedDate) || liveTodayStr;
  try {
    const nowTs = Date.now();
    const newId = `${slotKey}_${leader.id}_${targetDate}_${nowTs}`;
    const dataUrl = await readMediaInputAsset(file, newId);
    const uniquePngName = buildUniqueMediaFilename(file.name || `${slotKey}_Frame`, `L${leader.number}_${slotKey}_${targetDate}`, "png");
    const oldIds = getLeaderAssetIdsForSlot(leader, slotKey, newId);
    setLeaderPngSlotForDate(leader, slotKey, targetDate, dataUrl, newId, uniquePngName);
    leader.updatedAt = nowTs;
    rotateLeaderShareCredentials(leader);
    event.target.value = "";
    renderSingleLeaderCard(leader.id);
    renderSavedLibrary();
    if (activeClientLeaderId === leader.id) {
      enterClientSharedView(leader.id, { preserveScroll: true });
    }
    if (oldIds.length) {
      await permanentlyDeleteAssetsFromCloudAndLocal(oldIds);
    } else {
      await saveStateToDB();
      if (appState.gdriveUrl) syncNowToCloud(false);
    }
    showToast(
      `Saved ${slotKey === "png1" ? "PNG Frame 1" : "PNG Frame 2"} (All Dates) for #${leader.number}!`,
      "success",
    );
  } catch (err) {
    console.error(err);
    event.target.value = "";
    showToast("Failed to read/save PNG file. Please try again.", "error");
  }
}
async function handleLeaderBothPngUpload(event, leaderId) {
  const files = Array.from(event.target.files || []).slice(0, 2);
  if (!files.length) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const targetDate = normalizeDateKey(appState.selectedDate) || liveTodayStr;
  try {
    const nowTs = Date.now();
    const gen1 = `png1_${leader.id}_${targetDate}_${nowTs}`;
    const gen2 = `png2_${leader.id}_${targetDate}_${nowTs + 1}`;
    const dataUrls = await Promise.all([
      files[0] ? readMediaInputAsset(files[0], gen1) : Promise.resolve(null),
      files[1] ? readMediaInputAsset(files[1], gen2) : Promise.resolve(null),
    ]);
    const rawOldIds = [];
    let newId1 = null;
    let newId2 = null;
    if (dataUrls[0]) {
      newId1 = gen1;
      const u1 = buildUniqueMediaFilename(files[0]?.name || "Frame1", `L${leader.number}_png1_${targetDate}`, "png");
      rawOldIds.push(...getLeaderAssetIdsForSlot(leader, "png1", newId1));
      setLeaderPngSlotForDate(leader, "png1", targetDate, dataUrls[0], newId1, u1);
    }
    if (dataUrls[1]) {
      newId2 = gen2;
      const u2 = buildUniqueMediaFilename(files[1]?.name || "Frame2", `L${leader.number}_png2_${targetDate}`, "png");
      rawOldIds.push(...getLeaderAssetIdsForSlot(leader, "png2", newId2));
      setLeaderPngSlotForDate(leader, "png2", targetDate, dataUrls[1], newId2, u2);
    }
    leader.updatedAt = nowTs;
    rotateLeaderShareCredentials(leader);
    event.target.value = "";
    renderSingleLeaderCard(leader.id);
    renderSavedLibrary();
    if (activeClientLeaderId === leader.id) {
      enterClientSharedView(leader.id, { preserveScroll: true });
    }
    const oldIds = Array.from(new Set(rawOldIds)).filter(
      (id) => id && id !== newId1 && id !== newId2,
    );
    if (oldIds.length) {
      await permanentlyDeleteAssetsFromCloudAndLocal(oldIds, { skipSync: true });
    } else {
      await saveStateToDB();
    }
    if (appState.gdriveUrl) syncNowToCloud(false);
    showToast(
      files.length === 2
        ? `Saved PNG Frame 1 & 2 (All Dates) for #${leader.number}!`
        : `Saved PNG Frame 1 (All Dates) for #${leader.number}!`,
      "success",
    );
  } catch (err) {
    console.error(err);
    event.target.value = "";
    showToast("Failed to read/save PNG files. Please try again.", "error");
  }
}
async function setLeaderPngFromDriveLink(leaderId, slotKey) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  const input = document.getElementById(`png-link-${leaderId}-${slotKey}`);
  if (!leader || !input) return;
  const converted = normalizeImageUrl(input.value);
  if (!converted) {
    showToast("Please paste a valid Google Drive PNG link.", "error");
    return;
  }
  const targetDate = normalizeDateKey(appState.selectedDate) || liveTodayStr;
  const nowTs = Date.now();
  const newId = `${slotKey}_${leader.id}_${targetDate}_${nowTs}`;
  const oldIds = getLeaderAssetIdsForSlot(leader, slotKey, newId);
  setLeaderPngSlotForDate(leader, slotKey, targetDate, converted, newId);
  leader.updatedAt = nowTs;
  rotateLeaderShareCredentials(leader);
  input.value = "";
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (activeClientLeaderId === leader.id) {
    enterClientSharedView(leader.id, { preserveScroll: true });
  }
  if (oldIds.length) {
    await permanentlyDeleteAssetsFromCloudAndLocal(oldIds);
  } else {
    await saveStateToDB();
    if (appState.gdriveUrl) syncNowToCloud(false);
  }
  showToast(
    `Google Drive PNG (All Dates) linked & saved for #${leader.number}!`,
    "success",
  );
}
function promptRemoveLeaderPng(leaderId, slotKey, targetDate = null) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const dKey = normalizeDateKey(targetDate) || getContextTargetDate();
  const frameLabel = slotKey === "png1" ? "PNG Frame 1" : "PNG Frame 2";
  const displayName = getLeaderDisplayNameForDate(leader, dKey);
  showConfirm(
    `Delete ${frameLabel} (#${leader.number})?`,
    `Choose whether to permanently delete ${frameLabel} for #${leader.number} (${displayName}) from ONLY ${formatDisplayDate(dKey)} (Single Date) or permanently across ALL Dates (this device & Google Drive).`,
    () => {
      removeLeaderPng(leader.id, slotKey, dKey, "single");
    },
    {
      okLabel: `Single Date (${formatDisplayDate(dKey)})`,
      okClass: "px-4 py-2.5 rounded-xl text-sm font-bold text-slate-950 bg-amber-400 hover:bg-amber-300 transition shadow-sm",
      altLabel: "All Dates (Permanent Delete)",
      altClass: "px-4 py-2.5 rounded-xl text-sm font-bold text-white bg-red-600 hover:bg-red-500 transition shadow-sm",
      onAlt: () => {
        removeLeaderPng(leader.id, slotKey, dKey, "all");
      },
    },
  );
}
async function removeLeaderPng(leaderId, slotKey, targetDate = null, scope = "all") {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const dKey = normalizeDateKey(targetDate) || getContextTargetDate();
  const mode = scope === "single" ? "single" : "all";
  const removedIds = clearLeaderPngSlotForDate(leader, slotKey, dKey, mode);
  leader.updatedAt = Date.now();
  rotateLeaderShareCredentials(leader);
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (activeClientLeaderId === leader.id && (mode === "all" || dKey === liveTodayStr)) {
    enterClientSharedView(leader.id, { preserveScroll: true });
  }
  if (removedIds.length > 0) {
    await permanentlyDeleteAssetsFromCloudAndLocal(removedIds);
  } else {
    await saveStateToDB();
    if (appState.gdriveUrl) syncNowToCloud(true);
  }
  const frameLabel = slotKey === "png1" ? "PNG Frame 1" : "PNG Frame 2";
  showToast(
    mode === "single"
      ? `Permanently deleted ${frameLabel} for ${formatDisplayDate(dKey)} only (other dates kept).`
      : `Permanently deleted ${frameLabel} across ALL dates from this device & Google Drive.`,
    "info",
  );
}
async function handleLeaderBillUpload(event, leaderId) {
  const file = event.target.files?.[0];
  if (!file) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  try {
    const dataUrl = await readFileAsDataURL(file);
    const oldId = leader.bill && leader.bill.id;
    leader.bill = {
      id: `bill_${leader.id}_${Date.now()}`,
      dataUrl,
      name: file.name,
      type: file.type,
    };
    if (
      (file.type && file.type.startsWith("image/")) ||
      dataUrl.startsWith("data:image/")
    ) {
      billSourceCache[leader.id] = {
        name: file.name,
        dataUrl,
      };
      leader.billMeta = {
        ...(leader.billMeta || {}),
        sourceImageName: file.name,
        uploadedAt: Date.now(),
      };
    }
    leader.updatedAt = Date.now();
    rotateLeaderShareCredentials(leader);
    if (oldId) markAssetsDeleted([oldId]);
    event.target.value = "";
    await saveStateToDB();
    renderSingleLeaderCard(leader.id);
    if (activeClientLeaderId === leader.id) {
      enterClientSharedView(leader.id, { preserveScroll: true });
    }
    if (appState.gdriveUrl) {
      if (oldId)
        postToDriveWithRetry({ action: "deleteAsset", assetId: oldId }).catch(
          () => {},
        );
      syncNowToCloud(false);
    }
    showToast(
      `Bill saved for #${leader.number}! Click "Customize & Send PDF" to send PDF bill.`,
      "success",
    );
  } catch (err) {
    console.error(err);
    event.target.value = "";
    showToast("Failed to read/save bill file. Please try again.", "error");
  }
}
function removeLeaderBill(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const oldId = leader.bill && leader.bill.id;
  leader.bill = null;
  leader.billMeta = null;
  delete billSourceCache[leader.id];
  leader.updatedAt = Date.now();
  rotateLeaderShareCredentials(leader);
  renderSingleLeaderCard(leader.id);
  if (activeClientLeaderId === leader.id) {
    enterClientSharedView(leader.id, { preserveScroll: true });
  }
  if (oldId) {
    permanentlyDeleteAssetsFromCloudAndLocal([oldId]);
  } else {
    saveStateToDB();
  }
  showToast("Bill removed permanently.", "info");
}
function blobToDataUrl(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsDataURL(blob);
  });
}
function dataUrlToUint8Array(dataUrl) {
  const commaIdx = String(dataUrl || "").indexOf(",");
  const b64 = commaIdx !== -1 ? dataUrl.slice(commaIdx + 1) : dataUrl;
  const SLICE_CHARS = 3145728;
  if (b64.length <= SLICE_CHARS) {
    const binStr = atob(b64);
    const bytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
    return bytes;
  }
  const chunks = [];
  let totalLen = 0;
  for (let pos = 0; pos < b64.length; pos += SLICE_CHARS) {
    const binStr = atob(b64.slice(pos, pos + SLICE_CHARS));
    const chunkBytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) chunkBytes[i] = binStr.charCodeAt(i);
    chunks.push(chunkBytes);
    totalLen += chunkBytes.length;
  }
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const ch of chunks) {
    out.set(ch, offset);
    offset += ch.length;
  }
  return out;
}
function drawCanvasTextWrapped(
  ctx,
  text,
  x,
  y,
  maxW,
  lineHeight,
  maxLines = 4,
) {
  const raw = String(text || "").trim();
  if (!raw) return y;
  const paragraphs = raw.split(/\r?\n/);
  let curY = y;
  let lineCount = 0;
  for (const para of paragraphs) {
    const words = para.split(/\s+/);
    let line = "";
    for (let i = 0; i < words.length; i++) {
      const testLine = line ? `${line} ${words[i]}` : words[i];
      if (ctx.measureText(testLine).width > maxW && line) {
        ctx.fillText(line, x, curY);
        curY += lineHeight;
        lineCount++;
        if (lineCount >= maxLines) return curY;
        line = words[i];
      } else {
        line = testLine;
      }
    }
    if (line) {
      ctx.fillText(line, x, curY);
      curY += lineHeight;
      lineCount++;
      if (lineCount >= maxLines) return curY;
    }
  }
  return curY;
}
function buildPdfBlobFromCanvases(pageCanvases) {
  const encoder = new TextEncoder();
  const chunks = [];
  let byteOffset = 0;
  const appendBytes = (u8) => {
    chunks.push(u8);
    byteOffset += u8.length;
  };
  const appendAscii = (str) => appendBytes(encoder.encode(str));
  const pageCount = pageCanvases.length;
  // Objects: 1=Catalog, 2=Pages, then 3 objs per page (Page, Content, Image)
  const totalObjs = 2 + pageCount * 3;
  const offsets = new Array(totalObjs + 1).fill(0);
  appendAscii("%PDF-1.4\n%\xFF\xFF\xFF\xFF\n");
  const pageIds = [];
  for (let i = 0; i < pageCount; i++) {
    pageIds.push(3 + i * 3);
  }
  // 1: Catalog
  offsets[1] = byteOffset;
  appendAscii("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
  // 2: Pages
  offsets[2] = byteOffset;
  appendAscii(
    `2 0 obj\n<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageCount} >>\nendobj\n`,
  );
  // Per-page objects
  for (let i = 0; i < pageCount; i++) {
    const canvas = pageCanvases[i];
    const pObjId = 3 + i * 3;
    const cObjId = pObjId + 1;
    const imObjId = pObjId + 2;
    const jpgDataUrl = canvas.toDataURL("image/jpeg", 0.93);
    const jpgBytes = dataUrlToUint8Array(jpgDataUrl);
    const contentStream = `q\n595.28 0 0 841.89 0 0 cm\n/Im0 Do\nQ\n`;
    const contentBytes = encoder.encode(contentStream);
    offsets[pObjId] = byteOffset;
    appendAscii(
      `${pObjId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] /Resources << /XObject << /Im0 ${imObjId} 0 R >> >> /Contents ${cObjId} 0 R >>\nendobj\n`,
    );
    offsets[cObjId] = byteOffset;
    appendAscii(
      `${cObjId} 0 obj\n<< /Length ${contentBytes.length} >>\nstream\n`,
    );
    appendBytes(contentBytes);
    appendAscii("\nendstream\nendobj\n");
    offsets[imObjId] = byteOffset;
    appendAscii(
      `${imObjId} 0 obj\n<< /Type /XObject /Subtype /Image /Width ${canvas.width} /Height ${canvas.height} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpgBytes.length} >>\nstream\n`,
    );
    appendBytes(jpgBytes);
    appendAscii("\nendstream\nendobj\n");
  }
  const xrefOffset = byteOffset;
  appendAscii(`xref\n0 ${totalObjs + 1}\n`);
  appendAscii("0000000000 65535 f \n");
  for (let id = 1; id <= totalObjs; id++) {
    appendAscii(`${String(offsets[id]).padStart(10, "0")} 00000 n \n`);
  }
  appendAscii(
    `trailer\n<< /Size ${totalObjs + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`,
  );
  return new Blob(chunks, { type: "application/pdf" });
}
let oscaJsPdfLoadPromise = null;
function loadExternalScript(src) {
  return new Promise((resolve, reject) => {
    const existing = Array.from(document.querySelectorAll("script[src]")).find(
      (s) => s.src === src,
    );
    if (existing && existing.dataset.loaded === "true") {
      resolve();
      return;
    }
    const script = document.createElement("script");
    script.src = src;
    script.onload = () => {
      script.dataset.loaded = "true";
      resolve();
    };
    script.onerror = () => reject(new Error(`Failed to load script: ${src}`));
    document.head.appendChild(script);
  });
}
function loadOscaJsPdf() {
  if (
    window.jspdf &&
    window.jspdf.jsPDF &&
    window.jspdf.jsPDF.API &&
    window.jspdf.jsPDF.API.autoTable
  ) {
    return Promise.resolve();
  }
  if (!oscaJsPdfLoadPromise) {
    oscaJsPdfLoadPromise = loadExternalScript(
      "https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js",
    )
      .then(() =>
        loadExternalScript(
          "https://cdnjs.cloudflare.com/ajax/libs/jspdf-autotable/3.8.2/jspdf.plugin.autotable.min.js",
        ),
      )
      .catch((err) => {
        oscaJsPdfLoadPromise = null;
        throw err;
      });
  }
  return oscaJsPdfLoadPromise;
}
function formatInvoiceDateDisplay(dateStr) {
  const m = String(dateStr || "")
    .trim()
    .match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) {
    return (
      dateStr ||
      new Date().toLocaleDateString("en-IN", {
        day: "2-digit",
        month: "short",
        year: "numeric",
      })
    );
  }
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];
  const mon = months[Math.max(0, Math.min(11, Number(m[2]) - 1))] || "Jan";
  return `${m[3]} ${mon} ${m[1]}`;
}
function inferBillCategory(serviceName) {
  const s = String(serviceName || "").toLowerCase();
  if (s.includes("single") && s.includes("poster")) {
    return "Single 4:5 Poster";
  }
  if (s.includes("poster only")) {
    return "Monthly Posters Only";
  }
  return "Political Campaign";
}
function formatBillRs(val) {
  const n = Math.max(0, Number(val) || 0);
  return `Rs. ${n.toLocaleString("en-IN")}`;
}
async function renderOscaInvoiceCanvasFallbackBlob(
  details,
  logoDataUrl,
  sigDataUrl,
) {
  const A4_W = 1240;
  const A4_H = 1754;
  const pages = [];
  const [logoImg, sigImg] = await Promise.all([
    logoDataUrl
      ? loadImageElement(logoDataUrl).catch(() => null)
      : Promise.resolve(null),
    sigDataUrl
      ? loadImageElement(sigDataUrl).catch(() => null)
      : Promise.resolve(null),
  ]);
  const c1 = document.createElement("canvas");
  c1.width = A4_W;
  c1.height = A4_H;
  const ctx = c1.getContext("2d");
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, A4_W, A4_H);
  // Header band (#080c14 + #00f0ff bar matching oscaindia.com)
  ctx.fillStyle = "#080c14";
  ctx.fillRect(0, 0, A4_W, 212);
  ctx.fillStyle = "#00f0ff";
  ctx.fillRect(0, 207, A4_W, 7);
  if (logoImg && logoImg.naturalWidth > 0) {
    const h = 144;
    const w = Math.round((logoImg.naturalWidth / logoImg.naturalHeight) * h);
    ctx.drawImage(logoImg, 78, 30, w, h);
  }
  ctx.fillStyle = "#ffffff";
  ctx.font = "700 40px Helvetica, Arial, sans-serif";
  ctx.fillText("OSCA INDIA", 354, 82);
  ctx.fillStyle = "#00f0ff";
  ctx.font = "700 19px Helvetica, Arial, sans-serif";
  ctx.fillText("POLITICAL SOCIAL MEDIA MANAGER", 354, 114);
  ctx.fillStyle = "#94a3b8";
  ctx.font = "500 17px Helvetica, Arial, sans-serif";
  ctx.fillText(
    "Premier Graphic Studio • oscaindia.com • IG: @oscaindia",
    354,
    148,
  );
  const dispDate = formatInvoiceDateDisplay(details.billDate);
  ctx.textAlign = "right";
  ctx.fillStyle = "#00f0ff";
  ctx.font = "700 38px Helvetica, Arial, sans-serif";
  ctx.fillText("TAX INVOICE / BILL", A4_W - 78, 82);
  ctx.fillStyle = "#ffffff";
  ctx.font = "500 21px Helvetica, Arial, sans-serif";
  ctx.fillText(`Invoice No: ${details.invoiceNo}`, A4_W - 78, 118);
  ctx.fillText(`Date: ${dispDate}`, A4_W - 78, 148);
  ctx.textAlign = "left";
  // Service Provider (Left)
  ctx.fillStyle = "#0f172a";
  ctx.font = "700 22px Helvetica, Arial, sans-serif";
  ctx.fillText("SERVICE PROVIDER (STUDIO):", 82, 260);
  ctx.fillStyle = "#475569";
  ctx.font = "500 20px Helvetica, Arial, sans-serif";
  ctx.fillText("OSCA INDIA Creative Design Studio", 82, 290);
  ctx.fillText("Owner / Director: Tanishq Sunil", 82, 316);
  ctx.fillText("Studio: Bhairo Kothi, Sitamarhi, Bihar 843302", 82, 342);
  ctx.fillText("WhatsApp / Call: +91 6200177076 • 7321066208", 82, 368);
  ctx.fillText("Email: kumar2121sunil@gmail.com", 82, 394);
  ctx.fillText(
    `Payment: ${details.status || "PAID"} • Online UPI (6200177076@ptsbi)`,
    82,
    420,
  );
  // Billed To (Right rounded box)
  ctx.fillStyle = "#f8fafc";
  ctx.fillRect(678, 248, 480, 168);
  ctx.strokeStyle = "#e2e8f0";
  ctx.lineWidth = 2;
  ctx.strokeRect(678, 248, 480, 168);
  ctx.fillStyle = "#0f172a";
  ctx.font = "700 22px Helvetica, Arial, sans-serif";
  ctx.fillText("BILLED TO (CLIENT):", 706, 284);
  ctx.fillStyle = "#1e293b";
  ctx.font = "500 20px Helvetica, Arial, sans-serif";
  ctx.fillText(
    `Client: ${details.name || `Leader #${details.leaderNumber}`}`,
    706,
    316,
  );
  ctx.fillText(`Phone / WA: ${details.phone || "+91 6200177076"}`, 706, 344);
  drawCanvasTextWrapped(
    ctx,
    `Address: ${details.address || `Leader Slot #${details.leaderNumber}`}`,
    706,
    372,
    430,
    24,
    2,
  );
  // Service Table
  const tableTop = 452;
  ctx.fillStyle = "#080c14";
  ctx.fillRect(82, tableTop, A4_W - 164, 56);
  ctx.fillStyle = "#ffffff";
  ctx.font = "700 21px Helvetica, Arial, sans-serif";
  ctx.fillText("#", 106, tableTop + 36);
  ctx.fillText("Design Service Description", 162, tableTop + 36);
  ctx.fillText("Category", 590, tableTop + 36);
  ctx.fillText("Qty", 808, tableTop + 36);
  ctx.textAlign = "right";
  ctx.fillText("Rate", 996, tableTop + 36);
  ctx.fillText("Total (INR)", A4_W - 102, tableTop + 36);
  ctx.textAlign = "left";
  const rowTop = tableTop + 56;
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(82, rowTop, A4_W - 164, 150);
  ctx.strokeStyle = "#e2e8f0";
  ctx.strokeRect(82, rowTop, A4_W - 164, 150);
  ctx.fillStyle = "#1e293b";
  ctx.font = "500 20px Helvetica, Arial, sans-serif";
  ctx.fillText("1", 106, rowTop + 44);
  const serviceText =
    details.service ||
    "Political Social Media & Daily Poster Package";
  const nextY = drawCanvasTextWrapped(
    ctx,
    serviceText,
    162,
    rowTop + 44,
    405,
    26,
    2,
  );
  if (details.desc) {
    ctx.fillStyle = "#64748b";
    ctx.font = "400 17px Helvetica, Arial, sans-serif";
    drawCanvasTextWrapped(ctx, details.desc, 162, nextY + 4, 405, 22, 3);
  }
  ctx.fillStyle = "#1e293b";
  ctx.font = "500 19px Helvetica, Arial, sans-serif";
  drawCanvasTextWrapped(
    ctx,
    inferBillCategory(serviceText),
    590,
    rowTop + 44,
    190,
    24,
    2,
  );
  ctx.fillText("1", 818, rowTop + 44);
  ctx.textAlign = "right";
  ctx.fillText(formatBillRs(details.total), 996, rowTop + 44);
  ctx.fillText(formatBillRs(details.total), A4_W - 102, rowTop + 44);
  ctx.textAlign = "left";
  // Mint Payment Box & Right Totals Card
  const midY = rowTop + 190;
  ctx.fillStyle = "#f0fdfa";
  ctx.fillRect(82, midY, 560, 194);
  ctx.strokeStyle = "#99f6e4";
  ctx.strokeRect(82, midY, 560, 194);
  ctx.fillStyle = "#0d9488";
  ctx.font = "700 21px Helvetica, Arial, sans-serif";
  ctx.fillText("OFFICIAL PAYMENT INFO & CONFIRMATION", 108, midY + 38);
  ctx.fillStyle = "#1e293b";
  ctx.font = "500 19px Helvetica, Arial, sans-serif";
  ctx.fillText(
    `• Mode: Online UPI (6200177076@ptsbi) • ${details.status || "PAID"}`,
    108,
    midY + 74,
  );
  ctx.fillText("• UPI ID: 6200177076@ptsbi (OSCA INDIA)", 108, midY + 104);
  ctx.fillText(
    "• Hotline & WhatsApp: +91 6200177076 / 7321066208",
    108,
    midY + 134,
  );
  ctx.fillText("• Official Website: https://oscaindia.com", 108, midY + 164);
  ctx.fillStyle = "#f8fafc";
  ctx.fillRect(678, midY, 480, 194);
  ctx.strokeStyle = "#cbd5e1";
  ctx.strokeRect(678, midY, 480, 194);
  ctx.fillStyle = "#475569";
  ctx.font = "500 20px Helvetica, Arial, sans-serif";
  ctx.fillText("Total Amount:", 706, midY + 38);
  ctx.fillText("Paid / Advance:", 706, midY + 72);
  ctx.fillText("Taxes / GST (0% Inclusive):", 706, midY + 106);
  ctx.textAlign = "right";
  ctx.fillText(formatBillRs(details.total), 1126, midY + 38);
  ctx.fillText(formatBillRs(details.paid), 1126, midY + 72);
  ctx.fillText("Rs. 0", 1126, midY + 106);
  ctx.textAlign = "left";
  ctx.strokeStyle = "#0f172a";
  ctx.beginPath();
  ctx.moveTo(702, midY + 126);
  ctx.lineTo(1134, midY + 126);
  ctx.stroke();
  const balDue = Math.max(0, Number(details.balance) || 0);
  ctx.fillStyle = "#0f172a";
  ctx.font = "700 25px Helvetica, Arial, sans-serif";
  ctx.fillText(
    balDue > 0 ? "Balance Due:" : "Net Total Paid:",
    706,
    midY + 164,
  );
  ctx.textAlign = "right";
  ctx.fillStyle = "#0096d6";
  ctx.fillText(
    balDue > 0
      ? formatBillRs(balDue)
      : formatBillRs(details.paid || details.total),
    1126,
    midY + 164,
  );
  ctx.textAlign = "left";
  // Bottom Terms & Unboxed Floating Signature
  const termsY = midY + 245;
  ctx.fillStyle = "#0f172a";
  ctx.font = "700 20px Helvetica, Arial, sans-serif";
  ctx.fillText("TERMS & DELIVERY CONDITIONS:", 82, termsY);
  ctx.fillStyle = "#64748b";
  ctx.font = "400 18px Helvetica, Arial, sans-serif";
  ctx.fillText(
    "1. High-Res 4:5 campaign posters & branded graphics delivered via OSCA Studio Portal.",
    82,
    termsY + 30,
  );
  ctx.fillText(
    "2. Includes dual PNG frame branding & permanent daily leader link access.",
    82,
    termsY + 56,
  );
  drawCanvasTextWrapped(
    ctx,
    `3. ${details.notes || "Thank you for choosing OSCA INDIA. Support: +91 7321066208"}`,
    82,
    termsY + 82,
    660,
    24,
    2,
  );
  const sigCx = 1004;
  ctx.textAlign = "center";
  ctx.fillStyle = "#0f172a";
  ctx.font = "700 20px Helvetica, Arial, sans-serif";
  ctx.fillText("FOR OSCA INDIA", sigCx, termsY);
  if (sigImg && sigImg.naturalWidth > 0) {
    const sw = 214;
    const sh = Math.round((sigImg.naturalHeight / sigImg.naturalWidth) * sw);
    ctx.drawImage(sigImg, Math.round(sigCx - sw / 2), termsY + 10, sw, sh);
  }
  ctx.fillStyle = "#0f172a";
  ctx.font = "700 21px Helvetica, Arial, sans-serif";
  ctx.fillText("Tanishq Sunil", sigCx, termsY + 90);
  ctx.fillStyle = "#64748b";
  ctx.font = "400 18px Helvetica, Arial, sans-serif";
  ctx.fillText("Founder & Studio Owner", sigCx, termsY + 114);
  ctx.textAlign = "left";
  // Dark Footer matching PDF #1
  ctx.fillStyle = "#080c14";
  ctx.fillRect(0, A4_H - 65, A4_W, 65);
  ctx.textAlign = "center";
  ctx.fillStyle = "#cbd5e1";
  ctx.font = "400 18px Helvetica, Arial, sans-serif";
  ctx.fillText(
    "Thank you for choosing OSCA INDIA! Owner: Tanishq Sunil • Studio: Bhairo Kothi, Sitamarhi • IG: @oscaindia • WA: +91 6200177076",
    A4_W / 2,
    A4_H - 26,
  );
  ctx.textAlign = "left";
  pages.push(c1);
  if (details.photoDataUrl && details.photoDataUrl.startsWith("data:image/")) {
    try {
      const refImg = await loadImageElement(details.photoDataUrl);
      if (refImg && refImg.naturalWidth > 0) {
        const c2 = document.createElement("canvas");
        c2.width = A4_W;
        c2.height = A4_H;
        const ctx2 = c2.getContext("2d");
        ctx2.fillStyle = "#ffffff";
        ctx2.fillRect(0, 0, A4_W, A4_H);
        ctx2.fillStyle = "#080c14";
        ctx2.fillRect(0, 0, A4_W, 130);
        ctx2.fillStyle = "#00f0ff";
        ctx2.fillRect(0, 128, A4_W, 5);
        ctx2.fillStyle = "#ffffff";
        ctx2.font = "700 28px Helvetica, Arial, sans-serif";
        ctx2.fillText(
          `ATTACHED BILL REFERENCE — Invoice #${details.invoiceNo}`,
          64,
          64,
        );
        ctx2.fillStyle = "#94a3b8";
        ctx2.font = "500 18px Helvetica, Arial, sans-serif";
        ctx2.fillText(
          `Leader: ${details.name} (#${details.leaderNumber}) • Phone: ${details.phone || "N/A"}`,
          64,
          102,
        );
        const maxW = A4_W - 128;
        const maxH = A4_H - 220;
        const ratio = Math.min(
          maxW / refImg.naturalWidth,
          maxH / refImg.naturalHeight,
        );
        const drawW = Math.round(refImg.naturalWidth * ratio);
        const drawH = Math.round(refImg.naturalHeight * ratio);
        const drawX = Math.round((A4_W - drawW) / 2);
        const drawY = 175 + Math.round((maxH - drawH) / 2);
        ctx2.drawImage(refImg, drawX, drawY, drawW, drawH);
        pages.push(c2);
      }
    } catch (_) {}
  }
  try {
    return buildPdfBlobFromCanvases(pages);
  } finally {
    pages.forEach((p) => {
      p.width = 0;
      p.height = 0;
    });
  }
}
async function renderOscaInvoicePdfBlob(details) {
  const [logoDataUrl, sigDataUrl] = await Promise.all([
    loadExternalCorsDataUrl(OSCA_OFFICIAL_LOGO_URL).catch(() => null),
    loadExternalCorsDataUrl(OSCA_OFFICIAL_SIGNATURE_LIGHT_URL).catch(
      () => null,
    ),
  ]);
  try {
    await loadOscaJsPdf();
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({
      orientation: "portrait",
      unit: "mm",
      format: "a4",
    });
    const invoiceNo =
      details.invoiceNo || `OSCA-INV-${Date.now().toString().slice(-6)}`;
    const dateStr = formatInvoiceDateDisplay(details.billDate);
    const serviceTitle =
      details.service ||
      "Political Social Media & Daily Poster Package";
    const serviceDesc =
      details.desc ||
      "Daily 4:5 campaign posters, dual PNG frame branding & permanent link access.";
    const totalAmt = Math.max(0, Number(details.total) || 0);
    const paidAmt = Math.max(0, Number(details.paid) || 0);
    const balAmt = Math.max(0, Number(details.balance) || 0);
    const payStatus = details.status || (balAmt > 0 ? "PARTIAL" : "PAID");
    // 1. Header Banner matching oscaindia.com Tax Invoice (#080c14 + #00f0ff)
    doc.setFillColor(8, 12, 20);
    doc.rect(0, 0, 210, 36, "F");
    doc.setFillColor(0, 240, 255);
    doc.rect(0, 35, 210, 1.2, "F");
    if (logoDataUrl) {
      try {
        const logoFmt = logoDataUrl.startsWith("data:image/png")
          ? "PNG"
          : "JPEG";
        doc.addImage(logoDataUrl, logoFmt, 14, 6, 39, 24.1);
      } catch (_) {}
    }
    doc.setFont("helvetica", "bold");
    doc.setFontSize(15);
    doc.setTextColor(255, 255, 255);
    doc.text("OSCA INDIA", 60, 14);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(7.5);
    doc.setTextColor(0, 240, 255);
    doc.text("POLITICAL SOCIAL MEDIA MANAGER", 60, 19.5);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(6.6);
    doc.setTextColor(148, 163, 184);
    doc.text(
      "Premier Graphic Studio • oscaindia.com • IG: @oscaindia",
      60,
      25.5,
    );
    doc.setFont("helvetica", "bold");
    doc.setFontSize(15);
    doc.setTextColor(0, 240, 255);
    doc.text("TAX INVOICE / BILL", 196, 14, { align: "right" });
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(255, 255, 255);
    doc.text(`Invoice No: ${invoiceNo}`, 196, 20, { align: "right" });
    doc.text(`Date: ${dateStr}`, 196, 25.5, { align: "right" });
    // 2. Service Provider (Left) & Billed To Rounded Card (Right)
    doc.setFont("helvetica", "bold");
    doc.setFontSize(8.5);
    doc.setTextColor(15, 23, 42);
    doc.text("SERVICE PROVIDER (STUDIO):", 14, 44);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(71, 85, 105);
    doc.text("OSCA INDIA Creative Design Studio", 14, 49);
    doc.text("Owner / Director: Tanishq Sunil", 14, 53);
    doc.text("Studio: Bhairo Kothi, Sitamarhi, Bihar 843302", 14, 57);
    doc.text("WhatsApp / Call: +91 6200177076 • 7321066208", 14, 61);
    doc.text("Email: kumar2121sunil@gmail.com", 14, 65);
    doc.text(`Payment: ${payStatus} • Online UPI (6200177076@ptsbi)`, 14, 69);
    doc.setFillColor(248, 250, 252);
    doc.roundedRect(115, 42, 81, 28, 2, 2, "F");
    doc.setDrawColor(226, 232, 240);
    doc.roundedRect(115, 42, 81, 28, 2, 2, "D");
    doc.setFont("helvetica", "bold");
    doc.setFontSize(8.5);
    doc.setTextColor(15, 23, 42);
    doc.text("BILLED TO (CLIENT):", 120, 48);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(30, 41, 59);
    doc.text(
      `Client: ${details.name || `Leader #${details.leaderNumber}`}`,
      120,
      53,
    );
    doc.text(`Phone / WA: ${details.phone || "+91 6200177076"}`, 120, 58);
    const addrLines = doc.splitTextToSize(
      `Address: ${details.address || `Leader Slot #${details.leaderNumber}`}`,
      72,
    );
    doc.text(addrLines.slice(0, 2), 120, 63);
    // 3. Service Breakdown Table (jspdf-autotable)
    const tableDesc = serviceDesc
      ? `${serviceTitle}\n${serviceDesc}`
      : serviceTitle;
    doc.autoTable({
      startY: 77,
      head: [
        [
          "#",
          "Design Service Description",
          "Category",
          "Qty",
          "Rate",
          "Total (INR)",
        ],
      ],
      body: [
        [
          1,
          tableDesc,
          inferBillCategory(serviceTitle),
          1,
          formatBillRs(totalAmt),
          formatBillRs(totalAmt),
        ],
      ],
      theme: "grid",
      headStyles: {
        fillColor: [8, 12, 20],
        textColor: [255, 255, 255],
        fontStyle: "bold",
        fontSize: 8.5,
        halign: "center",
      },
      columnStyles: {
        0: { halign: "center", cellWidth: 10 },
        1: { halign: "left", cellWidth: 80 },
        2: { halign: "left", cellWidth: 35 },
        3: { halign: "center", cellWidth: 13 },
        4: { halign: "right", cellWidth: 22 },
        5: { halign: "right", cellWidth: 22 },
      },
      styles: {
        fontSize: 8,
        cellPadding: 3.5,
        textColor: [30, 41, 59],
        lineColor: [226, 232, 240],
      },
      alternateRowStyles: { fillColor: [248, 250, 252] },
    });
    // 4. Official Payment Info (Left Mint Box) & Totals Summary (Right Card)
    const yBase = doc.lastAutoTable.finalY + 6;
    doc.setFillColor(240, 253, 250);
    doc.roundedRect(14, yBase, 95, 32, 2, 2, "F");
    doc.setDrawColor(153, 246, 228);
    doc.roundedRect(14, yBase, 95, 32, 2, 2, "D");
    doc.setFont("helvetica", "bold");
    doc.setFontSize(8.5);
    doc.setTextColor(13, 148, 136);
    doc.text("OFFICIAL PAYMENT INFO & CONFIRMATION", 18, yBase + 6);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(30, 41, 59);
    doc.text(`• Mode: Online UPI (${payStatus})`, 18, yBase + 12);
    doc.text("• UPI ID: 6200177076@ptsbi (OSCA INDIA)", 18, yBase + 17);
    doc.text(
      "• Hotline & WhatsApp: +91 6200177076 / 7321066208",
      18,
      yBase + 22,
    );
    doc.text("• Official Website: https://oscaindia.com", 18, yBase + 27);
    doc.setFillColor(248, 250, 252);
    doc.roundedRect(115, yBase, 81, 32, 2, 2, "F");
    doc.setDrawColor(203, 213, 225);
    doc.roundedRect(115, yBase, 81, 32, 2, 2, "D");
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(71, 85, 105);
    doc.text("Total Package Amount:", 120, yBase + 6);
    doc.text(formatBillRs(totalAmt), 190, yBase + 6, { align: "right" });
    doc.text("Paid / Advance:", 120, yBase + 12);
    doc.text(formatBillRs(paidAmt), 190, yBase + 12, { align: "right" });
    doc.text("Taxes / GST (0% Inclusive):", 120, yBase + 18);
    doc.text("Rs. 0", 190, yBase + 18, { align: "right" });
    doc.setDrawColor(15, 23, 42);
    doc.line(119, yBase + 21, 192, yBase + 21);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(10);
    doc.setTextColor(15, 23, 42);
    doc.text(balAmt > 0 ? "Balance Due:" : "Net Total Paid:", 120, yBase + 27);
    doc.setTextColor(0, 150, 214);
    doc.text(
      balAmt > 0 ? formatBillRs(balAmt) : formatBillRs(paidAmt || totalAmt),
      190,
      yBase + 27,
      { align: "right" },
    );
    // 5. Terms & Delivery Conditions (Left) & Clean Floating Signature (Right)
    const termsY = yBase + 40;
    doc.setFont("helvetica", "bold");
    doc.setFontSize(8);
    doc.setTextColor(15, 23, 42);
    doc.text("TERMS & DELIVERY CONDITIONS:", 14, termsY);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(
      "1. High-Res 4:5 campaign posters & branded graphics delivered via OSCA Studio Portal.",
      14,
      termsY + 4.5,
    );
    doc.text(
      "2. Includes dual PNG frame branding & permanent daily leader link access.",
      14,
      termsY + 8.5,
    );
    const noteLines = doc.splitTextToSize(
      `3. ${details.notes || "Thank you for choosing OSCA INDIA. Support: +91 7321066208"}`,
      125,
    );
    doc.text(noteLines.slice(0, 2), 14, termsY + 12.5);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(8);
    doc.setTextColor(15, 23, 42);
    doc.text("FOR OSCA INDIA", 170, termsY, { align: "center" });
    if (sigDataUrl) {
      try {
        const sigFmt = sigDataUrl.startsWith("data:image/png") ? "PNG" : "JPEG";
        doc.addImage(sigDataUrl, sigFmt, 152, termsY + 1.5, 36, 10);
      } catch (_) {}
    }
    doc.setFont("helvetica", "bold");
    doc.setFontSize(8.5);
    doc.setTextColor(15, 23, 42);
    doc.text("Tanishq Sunil", 170, termsY + 14.5, { align: "center" });
    doc.setFont("helvetica", "normal");
    doc.setFontSize(7);
    doc.setTextColor(100, 116, 139);
    doc.text("Founder & Studio Owner", 170, termsY + 18, { align: "center" });
    // 6. Bottom Dark Footer Band matching PDF #1
    doc.setFillColor(8, 12, 20);
    doc.rect(0, 286, 210, 11, "F");
    doc.setFont("helvetica", "normal");
    doc.setFontSize(7.5);
    doc.setTextColor(203, 213, 225);
    doc.text(
      "Thank you for choosing OSCA INDIA! Owner: Tanishq Sunil • Studio: Bhairo Kothi, Sitamarhi • IG: @oscaindia • WA: +91 6200177076",
      105,
      293,
      { align: "center" },
    );
    // 7. Optional Page 2: Attached Reference Bill Image
    if (
      details.photoDataUrl &&
      details.photoDataUrl.startsWith("data:image/")
    ) {
      try {
        const refImg = await loadImageElement(details.photoDataUrl);
        if (refImg && refImg.naturalWidth > 0) {
          doc.addPage();
          doc.setFillColor(8, 12, 20);
          doc.rect(0, 0, 210, 24, "F");
          doc.setFillColor(0, 240, 255);
          doc.rect(0, 23.5, 210, 1, "F");
          doc.setFont("helvetica", "bold");
          doc.setFontSize(12);
          doc.setTextColor(255, 255, 255);
          doc.text(`ATTACHED BILL REFERENCE — Invoice #${invoiceNo}`, 14, 11);
          doc.setFont("helvetica", "normal");
          doc.setFontSize(8);
          doc.setTextColor(148, 163, 184);
          doc.text(
            `Client: ${details.name} (#${details.leaderNumber}) • Phone: ${details.phone || "N/A"}`,
            14,
            18,
          );
          const maxW = 182;
          const maxH = 240;
          const ratio = Math.min(
            maxW / refImg.naturalWidth,
            maxH / refImg.naturalHeight,
          );
          const dw = refImg.naturalWidth * ratio;
          const dh = refImg.naturalHeight * ratio;
          const dx = 14 + (maxW - dw) / 2;
          const dy = 32 + (maxH - dh) / 2;
          const refFmt = details.photoDataUrl.startsWith("data:image/png")
            ? "PNG"
            : "JPEG";
          doc.addImage(details.photoDataUrl, refFmt, dx, dy, dw, dh);
          doc.setFillColor(8, 12, 20);
          doc.rect(0, 286, 210, 11, "F");
          doc.setFont("helvetica", "normal");
          doc.setFontSize(7.5);
          doc.setTextColor(203, 213, 225);
          doc.text(
            "OSCA INDIA Official Bill Reference Attachment • https://oscaindia.com",
            105,
            293,
            { align: "center" },
          );
        }
      } catch (_) {}
    }
    return doc.output("blob");
  } catch (err) {
    console.warn("jsPDF load/render fallback triggered:", err);
    return await renderOscaInvoiceCanvasFallbackBlob(
      details,
      logoDataUrl,
      sigDataUrl,
    );
  }
}
const DEFAULT_BILL_PACKAGE =
  "Political Social Media & Daily Poster Package";
const BILL_PACKAGE_PRESETS = {
  "Political Social Media & Daily Poster Package":
    "Daily 4:5 campaign posters, dual PNG frame branding & permanent link access.",
  "Poster Only Monthly Package":
    "Monthly campaign package for Daily 4:5 Posters only with dual PNG frame branding & permanent portal link access.",
  "Single Poster":
    "Single custom 4:5 political campaign poster (1080×1350) with PNG frame branding & High Quality delivery.",
  "Festival & Event Poster Combo":
    "Custom political festival, jayanti & special event 4:5 posters with dual PNG frame branding.",
  "Election Campaign Full Poster Pack":
    "Complete 30-day election campaign 4:5 poster suite with custom dual PNG frame branding & portal access.",
};
function hasGeneratedBillPdf(leader) {
  if (!leader || !leader.bill || !isLoadedAssetValue(leader.bill.dataUrl)) {
    return false;
  }
  const meta = leader.billMeta;
  if (!meta || !(Number(meta.total) > 0)) {
    return false;
  }
  const isPdf =
    leader.bill.type === "application/pdf" ||
    String(leader.bill.name || "")
      .toLowerCase()
      .endsWith(".pdf") ||
    String(leader.bill.dataUrl || "").startsWith("data:application/pdf");
  return Boolean(isPdf || meta.generatedAt);
}
function applyBillPackagePreset(presetVal) {
  const serviceEl = document.getElementById("bill-cust-service");
  const descEl = document.getElementById("bill-cust-desc");
  if (!serviceEl) return;
  if (presetVal === "__custom__") {
    serviceEl.focus();
    return;
  }
  serviceEl.value = presetVal || DEFAULT_BILL_PACKAGE;
  if (descEl && BILL_PACKAGE_PRESETS[presetVal]) {
    descEl.value = BILL_PACKAGE_PRESETS[presetVal];
  }
}
function updateBillBalancePreview(syncStatus = false) {
  const total = Math.max(
    0,
    Number(document.getElementById("bill-cust-total")?.value || 0),
  );
  const paid = Math.max(
    0,
    Number(document.getElementById("bill-cust-paid")?.value || 0),
  );
  const balance = Math.max(0, total - paid);
  const preview = document.getElementById("bill-cust-balance-preview");
  if (preview) {
    preview.textContent = `Rs. ${balance}`;
  }
  if (syncStatus) {
    const statusEl = document.getElementById("bill-cust-status");
    if (statusEl) {
      if (total <= 0 || paid <= 0) statusEl.value = "PENDING";
      else if (paid >= total) statusEl.value = "PAID";
      else statusEl.value = "PARTIAL";
    }
  }
  const genPill = document.getElementById("bill-cust-gen-pill");
  const activeLeader = activeBillLeaderId
    ? appState.leaders.find((l) => l.id === activeBillLeaderId)
    : null;
  if (genPill) {
    if (hasGeneratedBillPdf(activeLeader) && total > 0) {
      genPill.className =
        "px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[10px] font-bold";
      genPill.textContent = `PDF Generated • Rs. ${total}`;
    } else if (total > 0) {
      genPill.className =
        "px-2 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[10px] font-bold";
      genPill.textContent = `Ready to Generate • Rs. ${total}`;
    } else {
      genPill.className =
        "px-2 py-0.5 rounded-full bg-slate-800 border border-slate-700 text-slate-300 text-[10px] font-bold";
      genPill.textContent = "Bill: Rs. 0 • Not Generated";
    }
  }
}
function setBillModalPhotoPreview(dataUrl, labelName) {
  const thumb = document.getElementById("bill-cust-source-thumb");
  const status = document.getElementById("bill-cust-source-status");
  if (dataUrl && dataUrl.startsWith("data:image/")) {
    if (thumb) {
      thumb.src = dataUrl;
      thumb.classList.remove("hidden");
    }
    if (status) {
      status.textContent = `Attached Photo: ${labelName || "Uploaded Bill Receipt"}`;
    }
  } else {
    if (thumb) {
      thumb.removeAttribute("src");
      thumb.classList.add("hidden");
    }
    if (status) {
      status.textContent = "No uploaded reference image attached (optional)";
    }
  }
}
function openBillCustomizerModal(leaderId) {
  refreshLiveDateIfChanged();
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  if (isLeaderMarkedDeleted(leader)) {
    showToast("Cannot customize bill for a deleted leader slot.", "error");
    return;
  }
  activeBillLeaderId = leaderId;
  const meta = leader.billMeta || {};
  const activeBillDate = getContextTargetDate();
  const billStrictName = getLeaderNameForDateStrict(leader, activeBillDate);
  const billDisplayName = getLeaderDisplayNameForDate(leader, activeBillDate);
  document.getElementById("bill-modal-title").textContent =
    `Customize PDF Bill — #${leader.number} ${billStrictName}`;
  document.getElementById("bill-cust-name").value = billDisplayName;
  document.getElementById("bill-cust-phone").value = leader.phone || "";
  document.getElementById("bill-cust-address").value = leader.address || "";
  const serviceVal = meta.service || DEFAULT_BILL_PACKAGE;
  const initTotal = meta.total !== undefined ? Number(meta.total) : 0;
  const initPaid = meta.paid !== undefined ? Number(meta.paid) : 0;
  document.getElementById("bill-cust-invoice-no").value =
    meta.invoiceNo ||
    `OSCA-${liveTodayStr.replace(/-/g, "")}-${String(leader.number).padStart(3, "0")}`;
  document.getElementById("bill-cust-date").value =
    meta.billDate || liveTodayStr;
  document.getElementById("bill-cust-status").value =
    meta.status || (initTotal > 0 ? "PAID" : "PENDING");
  const presetEl = document.getElementById("bill-cust-package-preset");
  if (presetEl) {
    presetEl.value = Object.prototype.hasOwnProperty.call(
      BILL_PACKAGE_PRESETS,
      serviceVal,
    )
      ? serviceVal
      : "__custom__";
  }
  document.getElementById("bill-cust-service").value = serviceVal;
  document.getElementById("bill-cust-desc").value =
    meta.desc ||
    BILL_PACKAGE_PRESETS[serviceVal] ||
    BILL_PACKAGE_PRESETS[DEFAULT_BILL_PACKAGE];
  document.getElementById("bill-cust-total").value = initTotal;
  document.getElementById("bill-cust-paid").value = initPaid;
  document.getElementById("bill-cust-notes").value =
    meta.notes || "Thank you for trusting OSCA INDIA. Support: +91 7321066208";
  updateBillBalancePreview(false);
  let refPhoto = billSourceCache[leader.id]?.dataUrl || "";
  let refName = billSourceCache[leader.id]?.name || meta.sourceImageName || "";
  if (
    !refPhoto &&
    leader.bill &&
    leader.bill.dataUrl &&
    leader.bill.dataUrl.startsWith("data:image/")
  ) {
    refPhoto = leader.bill.dataUrl;
    refName = leader.bill.name;
    billSourceCache[leader.id] = { name: refName, dataUrl: refPhoto };
  }
  setBillModalPhotoPreview(refPhoto, refName);
  const incCheck = document.getElementById("bill-cust-include-photo");
  if (incCheck) incCheck.checked = Boolean(refPhoto);
  const modal = document.getElementById("bill-customizer-modal");
  modal.classList.remove("hidden");
  modal.classList.add("flex");
}
function closeBillCustomizerModal() {
  const modal = document.getElementById("bill-customizer-modal");
  if (!modal) return;
  modal.classList.add("hidden");
  modal.classList.remove("flex");
  activeBillLeaderId = null;
  const thumbEl = document.getElementById("bill-cust-source-thumb");
  if (thumbEl) {
    thumbEl.src = "";
    thumbEl.classList.add("hidden");
  }
}
async function handleBillCustomizerPhotoPick(event) {
  const file = event.target.files?.[0];
  if (!file || !activeBillLeaderId) return;
  try {
    const dataUrl = await readFileAsDataURL(file);
    billSourceCache[activeBillLeaderId] = { name: file.name, dataUrl };
    setBillModalPhotoPreview(dataUrl, file.name);
    const incCheck = document.getElementById("bill-cust-include-photo");
    if (incCheck) incCheck.checked = true;
    event.target.value = "";
  } catch (err) {
    showToast("Failed to attach bill photo.", "error");
  }
}
async function handleBillGenerateAndSend(actionMode = "send") {
  if (!activeBillLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeBillLeaderId);
  if (!leader) return;
  const name =
    document.getElementById("bill-cust-name").value.trim() ||
    `Leader #${leader.number}`;
  const phone = document.getElementById("bill-cust-phone").value.trim();
  const address = document.getElementById("bill-cust-address").value.trim();
  const invoiceNo =
    document.getElementById("bill-cust-invoice-no").value.trim() ||
    `OSCA-${leader.number}`;
  const billDate =
    document.getElementById("bill-cust-date").value || liveTodayStr;
  const status = document.getElementById("bill-cust-status").value || "PENDING";
  const service =
    document.getElementById("bill-cust-service").value.trim() ||
    DEFAULT_BILL_PACKAGE;
  const desc = document.getElementById("bill-cust-desc").value.trim();
  const total = Math.max(
    0,
    Number(document.getElementById("bill-cust-total").value || 0),
  );
  const paid = Math.max(
    0,
    Number(document.getElementById("bill-cust-paid").value || 0),
  );
  const balance = Math.max(0, total - paid);
  if (!service) {
    showToast("Please select or enter a Service / Package title.", "error");
    document.getElementById("bill-cust-service")?.focus();
    return;
  }
  if (!(total > 0)) {
    showToast(
      "Bill is Rs. 0! Fill Total Amount (> 0) before generating PDF.",
      "error",
    );
    document.getElementById("bill-cust-total")?.focus();
    return;
  }
  const notes = document.getElementById("bill-cust-notes").value.trim();
  const includePhoto = Boolean(
    document.getElementById("bill-cust-include-photo")?.checked,
  );
  const photoDataUrl =
    includePhoto && billSourceCache[leader.id]
      ? billSourceCache[leader.id].dataUrl
      : "";
  // Sync updated personal details back to leader record
  leader.name = name;
  leader.phone = phone;
  leader.address = address;
  const nowTs = Date.now();
  leader.billMeta = {
    invoiceNo,
    billDate,
    status,
    service,
    desc,
    total,
    paid,
    balance,
    notes,
    sourceImageName: billSourceCache[leader.id]?.name || "",
    generatedAt: nowTs,
    updatedAt: nowTs,
  };
  try {
    showToast("Generating Official A4 PDF Bill...", "info");
    const pdfBlob = await renderOscaInvoicePdfBlob({
      leaderNumber: leader.number,
      name,
      phone,
      address,
      invoiceNo,
      billDate,
      status,
      service,
      desc,
      total,
      paid,
      balance,
      notes,
      photoDataUrl,
    });
    const pdfDataUrl = await blobToDataUrl(pdfBlob);
    const safeName = name.replace(/[^a-z0-9]/gi, "_");
    const pdfFilename = `OSCA_Bill_${safeName}_${invoiceNo}.pdf`;
    const oldId = leader.bill && leader.bill.id;
    leader.bill = {
      id: `bill_${leader.id}_${Date.now()}`,
      name: pdfFilename,
      type: "application/pdf",
      dataUrl: pdfDataUrl,
    };
    leader.updatedAt = Date.now();
    rotateLeaderShareCredentials(leader);
    if (oldId) markAssetsDeleted([oldId]);
    await saveStateToDB();
    renderSingleLeaderCard(leader.id);
    if (activeClientLeaderId === leader.id) {
      enterClientSharedView(leader.id, { preserveScroll: true });
    }
    if (appState.gdriveUrl) {
      if (oldId)
        postToDriveWithRetry({ action: "deleteAsset", assetId: oldId }).catch(
          () => {},
        );
      syncNowToCloud(true);
    }
    // Always download PDF cleanly so Admin also holds a copy
    triggerBlobDownload(pdfBlob, pdfFilename);
    closeBillCustomizerModal();
    if (actionMode === "send") {
      const pdfFile = new File([pdfBlob], pdfFilename, {
        type: "application/pdf",
      });
      const leaderLink = getPermanentLeaderLink(leader.id);
      const waBillMsg = buildLeaderShareMessage(
        leader,
        leaderLink,
        false,
        true,
      );
      const isMobile = /Android|iPhone|iPad|iPod|Mobile/i.test(
        navigator.userAgent || "",
      );
      if (
        isMobile &&
        navigator.canShare &&
        navigator.canShare({ files: [pdfFile] })
      ) {
        try {
          await navigator.share({
            files: [pdfFile],
            title: pdfFilename,
            text: waBillMsg,
          });
          showToast(
            "PDF Bill & Share Message sent directly to Leader!",
            "success",
          );
          return;
        } catch (shareErr) {
          if (shareErr && shareErr.name === "AbortError") return;
        }
      }
      try {
        navigator.clipboard?.writeText(waBillMsg).catch(() => {});
      } catch (_) {}
      openShareModal(leader.id, { includeBill: true });
      showToast(
        `Official PDF Bill generated (${pdfFilename}) & added to Share Link!`,
        "success",
      );
    } else {
      showToast(`PDF Bill downloaded & saved: ${pdfFilename}`, "success");
    }
  } catch (err) {
    console.error("PDF generation failed:", err);
    showToast("Could not generate PDF bill. Please try again.", "error");
  }
}
async function hydrateClientBillIfNeeded(leader) {
  if (
    leader &&
    leader.bill &&
    leader.bill.isAssetRef &&
    leader.bill.id &&
    appState.gdriveUrl
  ) {
    showToast("Loading your Official Bill PDF from cloud...", "info");
    const fetched = await fetchDriveAsset(leader.bill.id);
    if (fetched) {
      applyLeaderAssetToMemory(
        leader,
        "bill",
        leader.bill.id,
        fetched,
        leader.bill,
      );
      saveStateToDB();
    }
  }
}
async function openOrDownloadLeaderBill(leader, downloadMode = true) {
  await hydrateClientBillIfNeeded(leader);
  if (!hasGeneratedBillPdf(leader)) {
    showToast(
      leader && leader.bill && !isLoadedAssetValue(leader.bill.dataUrl)
        ? "Bill PDF is still loading from cloud. Please wait a second."
        : "Bill is Rs. 0 (not generated yet).",
      "info",
    );
    return;
  }
  const rawUrl = getRenderSrc(leader.bill.dataUrl);
  if (!downloadMode) {
    if (rawUrl.startsWith("data:")) {
      const bytes = dataUrlToUint8Array(rawUrl);
      const mime = leader.bill.type || "application/pdf";
      const blobUrl = URL.createObjectURL(new Blob([bytes], { type: mime }));
      window.open(blobUrl, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60000);
    } else {
      window.open(rawUrl, "_blank", "noopener,noreferrer");
    }
    return;
  }
  if (rawUrl.startsWith("data:")) {
    const bytes = dataUrlToUint8Array(rawUrl);
    const mime = leader.bill.type || "application/pdf";
    triggerBlobDownload(
      new Blob([bytes], { type: mime }),
      leader.bill.name || "OSCA_Bill.pdf",
    );
  } else {
    const a = document.createElement("a");
    a.href = rawUrl;
    a.download = leader.bill.name || "OSCA_Bill.pdf";
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    document.body.appendChild(a);
    a.click();
    a.remove();
  }
  showToast("Downloading Official Bill PDF!", "success");
}
async function viewLeaderCardBillPdf(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  return openOrDownloadLeaderBill(leader, false);
}
async function downloadLeaderCardBillPdf(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  return openOrDownloadLeaderBill(leader, true);
}
async function viewClientBillPdf() {
  if (!activeClientLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeClientLeaderId);
  return openOrDownloadLeaderBill(leader, false);
}
async function downloadClientBillPdf() {
  if (!activeClientLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeClientLeaderId);
  return openOrDownloadLeaderBill(leader, true);
}
/*************************************************************************
 * 9. HD 4:5 COMPOSITE DOWNLOADER (FAST ASYNC BLOB EXPORT)
 *************************************************************************/
function loadImageElement(src) { return new Promise((resolve, reject) => { const img = new Image();
if (src && /^https?:\/\//i.test(src)) img.crossOrigin = "anonymous";
img.onload = () => resolve(img);
img.onerror = reject;
img.src = src;
});
}
async function loadExternalCorsDataUrl(url) { if (!url) return null;
if (/^https?:\/\//i.test(url)) {
const controller = new AbortController();
const t = setTimeout(() => controller.abort(), 6000);
try { const res = await fetch(url, { mode: "cors", cache: "force-cache", signal: controller.signal, });
clearTimeout(t);
if (res.ok) { const blob = await res.blob();
return await blobToDataUrl(blob);
}
} catch (_) { clearTimeout(t);
}
}
return url;
}
async function loadExternalCorsImage(url) { if (!url) return null;
const resolved = await loadExternalCorsDataUrl(url);
return await loadImageElement(resolved || url);
}
function canvasToBlobAsync(canvas, mime = "image/png") { return new Promise((resolve, reject) => { canvas.toBlob((blob) => { if (blob) resolve(blob);
else reject(new Error("Canvas toBlob failed"));
}, mime);
});
}
function triggerBlobDownload(blob, filename) { const blobUrl = URL.createObjectURL(blob);
const link = document.createElement("a");
link.download = filename;
link.href = blobUrl;
document.body.appendChild(link);
link.click();
link.remove();
setTimeout(() => URL.revokeObjectURL(blobUrl), 10000);
}
function formatExportByteSize(bytes) { const mb = (Number(bytes) || 0) / (1024 * 1024);
return mb >= 1
? `${mb.toFixed(2)} MB`
: `${Math.max(1, Math.round((bytes || 0) / 1024))} KB`;
}
function getDownloadQualityLabel(scale = downloadQualityScale) { const mode = normalizeQualityMode(scale);
return mode === "hq"
? "Highest Quality (Max 10 MB • 3240×4050)"
: "Normal Quality (1080×1350 Standard HD)";
}
function syncDownloadQualityControlsUI() { const activeMode = normalizeQualityMode(downloadQualityScale);
const specText = getDownloadQualityLabel(activeMode);
const hindiSpecText = activeMode === "hq" ? "हाईएस्ट क्वालिटी (Max 10 MB • 3240×4050)" : "नॉर्मल क्वालिटी (1080×1350)";
document.querySelectorAll(".admin-quality-spec").forEach((el) => { el.textContent = el.id === "client-quality-spec" ? hindiSpecText : specText;
});
document.querySelectorAll(".quality-scale-btn").forEach((btn) => { const btnMode = normalizeQualityMode(btn.getAttribute("data-quality-btn"));
const active = btnMode === activeMode;
btn.className = `quality-scale-btn app-tap px-3 py-1.5 rounded-xl sm:rounded-lg text-[11px] sm:text-xs font-bold border transition ${
active
? "bg-emerald-500 text-slate-950 border-emerald-400 shadow-xs font-extrabold"
: "bg-slate-900 text-slate-300 border-slate-700 hover:bg-slate-800"
}`;
});
}
function setDownloadQualityScale(scale) { const normalized = normalizeQualityMode(scale);
downloadQualityScale = normalized;
downloadEnhanceEnabled = normalized === "hq";
localStorage.setItem("osca_download_quality_scale", String(normalized));
localStorage.setItem("osca_download_enhance", downloadEnhanceEnabled ? "1" : "0",);
syncDownloadQualityControlsUI();
showToast(
activeClientLeaderId
? normalized === "hq"
? "डाउनलोड क्वालिटी: हाईएस्ट HD चुनी गई"
: "डाउनलोड क्वालिटी: नॉर्मल चुनी गई"
: `Download quality set to ${getDownloadQualityLabel()}`,
"info",);
}
function toggleDownloadEnhance() { setDownloadQualityScale(downloadQualityScale === "hq" ? 1 : "hq");
}
function computeSafeExportDimensions(baseImg, overlayImg, scaleMode = 2, maxWidthOverride = null,) { const mode = normalizeQualityMode(scaleMode);
const srcBaseW = (baseImg && (baseImg.naturalWidth || baseImg.width)) || 1080;
const srcOverlayW = (overlayImg && (overlayImg.naturalWidth || overlayImg.width)) || 0;
const maxNativeW = Math.max(srcBaseW, srcOverlayW, 1080);
let targetW = mode === "hq" ? 3240 : 1080 * mode;
if (mode === 1 && maxNativeW > targetW) { targetW = Math.min(maxNativeW, 1440);
} else if (mode === 2 && maxNativeW > targetW) { targetW = Math.min(maxNativeW, 2700);
}
if (maxWidthOverride && maxWidthOverride > 0) { targetW = Math.min(targetW, maxWidthOverride);
}
// Keep within safe canvas memory limits across iOS WebKit (16.2 MP) and desktop browsers
const ua = typeof navigator !== "undefined" ? navigator.userAgent || "" : "";
const isAppleMobile = /iPhone|iPad|iPod/i.test(ua);
const maxPixelArea = isAppleMobile ? 16200000 : 25000000;
let targetH = Math.round(targetW * 1.25);
if (targetW * targetH > maxPixelArea) { targetW = Math.floor(Math.sqrt(maxPixelArea / 1.25) / 4) * 4;
targetH = Math.round(targetW * 1.25);
}
return { targetW, targetH, effectiveMode: mode };
}
function drawProgressiveUpscale(source, srcW, srcH, targetW, targetH) { let curW = Math.max(1, Math.round(srcW || targetW));
let curH = Math.max(1, Math.round(srcH || targetH));
let current = source;
let currentIsTemp = false;
// Step-up in <=1.75x increments to avoid single-pass bilinear blur
while (curW * 1.75 < targetW || curH * 1.75 < targetH) { const nextW = Math.min(targetW, Math.round(curW * 1.75));
const nextH = Math.min(targetH, Math.round(nextW * (targetH / targetW)));
const stepCanvas = document.createElement("canvas");
stepCanvas.width = nextW;
stepCanvas.height = nextH;
const stepCtx = stepCanvas.getContext("2d");
stepCtx.imageSmoothingEnabled = true;
stepCtx.imageSmoothingQuality = "high";
stepCtx.drawImage(current, 0, 0, nextW, nextH);
if (currentIsTemp) { current.width = 0;
current.height = 0;
}
current = stepCanvas;
currentIsTemp = true;
curW = nextW;
curH = nextH;
}
const outCanvas = document.createElement("canvas");
outCanvas.width = targetW;
outCanvas.height = targetH;
const outCtx = outCanvas.getContext("2d", { willReadFrequently: true });
outCtx.imageSmoothingEnabled = true;
outCtx.imageSmoothingQuality = "high";
outCtx.drawImage(current, 0, 0, targetW, targetH);
if (currentIsTemp) { current.width = 0;
current.height = 0;
}
return outCanvas;
}
/**
 * Pure pixel-level Clarity, Luma Unsharp Mask & Vibrance enhancer.
 * Uses luminance-only edge sharpening + alpha masking so transparent PNG overlays
 * gain crisp typography & edges without dark halos or chroma noise.
 */
function enhancePixelBufferRGBA(data, width, height, options = {}) { const sharpness = options.sharpness !== undefined ? options.sharpness : 0.65;
const contrast = options.contrast !== undefined ? options.contrast : 1.06;
const vibrance = options.vibrance !== undefined ? options.vibrance : 1.06;
const threshold = options.threshold !== undefined ? options.threshold : 3;
const radius = Math.max(1, Math.min(4, Number(options.radius) || 2));
const preserveAlpha = Boolean(options.preserveAlpha);
const totalPixels = width * height;
if (totalPixels < 9) return data;
// 256-entry Contrast LUT centered at 128
const lut = new Uint8ClampedArray(256);
for (let i = 0; i < 256; i++) { const v = 128 + (i - 128) * contrast;
lut[i] = v < 0 ? 0 : v > 255 ? 255 : (v + 0.5) | 0;
}
// Single-channel Luminance snapshot (4x less RAM than RGBA copy)
const lum = new Uint8ClampedArray(totalPixels);
for (let i = 0, p = 0; i < totalPixels; i++, p += 4) { const a = data[p + 3];
if (preserveAlpha && a < 16) { lum[i] = 0;
continue;
}
const r = lut[data[p]];
const g = lut[data[p + 1]];
const b = lut[data[p + 2]];
let outR = r;
let outG = g;
let outB = b;
const lVal = (77 * r + 150 * g + 29 * b) >> 8;
if (vibrance > 1.001) { const maxC = r > g ? (r > b ? r : b) : g > b ? g : b;
const minC = r < g ? (r < b ? r : b) : g < b ? g : b;
const satRatio = maxC > 0 ? (maxC - minC) / 255 : 0;
const vGain = 1 + (vibrance - 1) * (1 - satRatio * 0.55);
outR = lVal + (r - lVal) * vGain;
outG = lVal + (g - lVal) * vGain;
outB = lVal + (b - lVal) * vGain;
}
data[p] = outR < 0 ? 0 : outR > 255 ? 255 : (outR + 0.5) | 0;
data[p + 1] = outG < 0 ? 0 : outG > 255 ? 255 : (outG + 0.5) | 0;
data[p + 2] = outB < 0 ? 0 : outB > 255 ? 255 : (outB + 0.5) | 0;
lum[i] = lVal;
}
if (sharpness <= 0.01) return data;
// Separable radius-adaptive Unsharp Mask (radius scales with 1x/2x/4x upscaling)
const hBlur = new Uint8ClampedArray(totalPixels);
const winSize = radius * 2 + 1;
const invWin = 1 / winSize;
if (!preserveAlpha) {
// O(1) sliding window horizontal pass
for (let y = 0; y < height; y++) { const row = y * width;
let sum = lum[row] * radius;
for (let k = 0; k <= radius; k++) { sum += lum[row + Math.min(width - 1, k)];
}
for (let x = 0; x < width; x++) { hBlur[row + x] = (sum * invWin + 0.5) | 0;
const addX = Math.min(width - 1, x + radius + 1);
const subX = Math.max(0, x - radius);
sum += lum[row + addX] - lum[row + subX];
}
}
// O(1) sliding window vertical pass + Luma Unsharp Mask composite
for (let x = 0; x < width; x++) { let sum = hBlur[x] * radius;
for (let k = 0; k <= radius; k++) { sum += hBlur[Math.min(height - 1, k) * width + x];
}
for (let y = 0; y < height; y++) { const idx = y * width + x;
const blurL = (sum * invWin + 0.5) | 0;
const diff = lum[idx] - blurL;
if (diff > threshold || diff < -threshold) { let boost = Math.round(diff * sharpness);
if (boost > 48) boost = 48;
else if (boost < -48) boost = -48;
const p = idx << 2;
const r2 = data[p] + boost;
const g2 = data[p + 1] + boost;
const b2c = data[p + 2] + boost;
data[p] = r2 < 0 ? 0 : r2 > 255 ? 255 : r2;
data[p + 1] = g2 < 0 ? 0 : g2 > 255 ? 255 : g2;
data[p + 2] = b2c < 0 ? 0 : b2c > 255 ? 255 : b2c;
}
const addY = Math.min(height - 1, y + radius + 1);
const subY = Math.max(0, y - radius);
sum += hBlur[addY * width + x] - hBlur[subY * width + x];
}
}
} else {
// Alpha-clamped separable blur for transparent PNG overlays (prevents dark halos)
for (let y = 0; y < height; y++) { const row = y * width;
for (let x = 0; x < width; x++) { const idx = row + x;
const c = lum[idx];
if (data[(idx << 2) + 3] < 24) { hBlur[idx] = c;
continue;
}
let s = 0;
for (let dx = -radius; dx <= radius; dx++) { const sx = x + dx < 0 ? 0 : x + dx >= width ? width - 1 : x + dx;
const si = row + sx;
s += data[(si << 2) + 3] < 24 ? c : lum[si];
}
hBlur[idx] = (s * invWin + 0.5) | 0;
}
}
for (let y = 0; y < height; y++) { const row = y * width;
for (let x = 0; x < width; x++) { const idx = row + x;
const p = idx << 2;
if (data[p + 3] < 24) continue;
const mid = hBlur[idx];
let s = 0;
for (let dy = -radius; dy <= radius; dy++) { const sy = y + dy < 0 ? 0 : y + dy >= height ? height - 1 : y + dy;
const si = sy * width + x;
s += data[(si << 2) + 3] < 24 ? mid : hBlur[si];
}
const diff = lum[idx] - ((s * invWin + 0.5) | 0);
if (diff > threshold || diff < -threshold) { let boost = Math.round(diff * sharpness);
if (boost > 44) boost = 44;
else if (boost < -44) boost = -44;
const r2 = data[p] + boost;
const g2 = data[p + 1] + boost;
const b2c = data[p + 2] + boost;
data[p] = r2 < 0 ? 0 : r2 > 255 ? 255 : r2;
data[p + 1] = g2 < 0 ? 0 : g2 > 255 ? 255 : g2;
data[p + 2] = b2c < 0 ? 0 : b2c > 255 ? 255 : b2c;
}
}
}
}
return data;
}
function applyCanvasClarityEnhance(canvas, scaleMode = 2, isOverlayPng = false,) { const w = canvas.width;
const h = canvas.height;
if (!w || !h) return;
const ctx = canvas.getContext("2d", { willReadFrequently: true });
if (!ctx) return;
const isHq = scaleMode === "hq" || Number(scaleMode) >= 3;
const is2x = !isHq && Number(scaleMode) >= 2;
const preset = isOverlayPng
? isHq
? { sharpness: 0.62, contrast: 1.04, vibrance: 1.03, threshold: 4, radius: 3, preserveAlpha: true, }
: is2x
? { sharpness: 0.52, contrast: 1.03, vibrance: 1.03, threshold: 4, radius: 2, preserveAlpha: true, }
: { sharpness: 0.35, contrast: 1.02, vibrance: 1.02, threshold: 5, radius: 1, preserveAlpha: true, }
: isHq
? { sharpness: 0.76, contrast: 1.07, vibrance: 1.08, threshold: 3, radius: 3, preserveAlpha: false, }
: is2x
? { sharpness: 0.65, contrast: 1.06, vibrance: 1.07, threshold: 3, radius: 2, preserveAlpha: false, }
: { sharpness: 0.42, contrast: 1.05, vibrance: 1.05, threshold: 4, radius: 1, preserveAlpha: false, };
const imgData = ctx.getImageData(0, 0, w, h);
enhancePixelBufferRGBA(imgData.data, w, h, preset);
ctx.putImageData(imgData, 0, 0);
}
const MAX_EXPORT_PNG_DOWNLOAD_BYTES = 10 * 1024 * 1024;
async function renderCompositeExport(leader, slotKey, chosenPoster, opts = {}) { const activeDate = normalizeDateKey(chosenPoster && chosenPoster.dateKey) || getContextTargetDate();
if (chosenPoster && chosenPoster.id && !String(chosenPoster.id).startsWith("sample_") && (!chosenPoster.dataUrl || chosenPoster.isAssetRef) && appState.gdriveUrl) { await ensurePosterOriginalLoaded(chosenPoster);
}
const strictSlot = getLeaderPngForDateStrict(leader, slotKey, activeDate);
let rawOverlay = strictSlot.data;
const overlayAssetId = strictSlot.id;
if (rawOverlay === "__ASSET_REF__" && overlayAssetId && appState.gdriveUrl) { const fetched = await fetchDriveAsset(overlayAssetId);
if (fetched) { applyLeaderAssetToMemory(leader, slotKey, overlayAssetId, fetched, { dateKey: activeDate, });
rawOverlay = fetched;
saveStateToDB();
renderSingleLeaderCard(leader.id);
}
}
const baseSrc = getDisplayPosterSrc(chosenPoster);
const overlaySrc = isLoadedAssetValue(rawOverlay)
? getRenderSrc(rawOverlay)
: null;
const [baseImg, overlayImg] = await Promise.all([loadImageElement(baseSrc), overlaySrc ? loadImageElement(overlaySrc) : Promise.resolve(null),]);
const requestedMode = opts.scale !== undefined ? normalizeQualityMode(opts.scale)
: normalizeQualityMode(downloadQualityScale);
const useEnhance = opts.enhance !== undefined ? Boolean(opts.enhance) : downloadEnhanceEnabled;
const runRenderPass = async (modePass, maxWidthOverride = null) => { const { targetW, targetH } = computeSafeExportDimensions(baseImg, overlayImg, modePass, maxWidthOverride,);
const baseCanvas = drawProgressiveUpscale(baseImg, baseImg.naturalWidth || 1080, baseImg.naturalHeight || 1350, targetW, targetH,);
if (useEnhance) { applyCanvasClarityEnhance(baseCanvas, modePass, false);
}
let overlayCanvas = null;
if (overlayImg) { overlayCanvas = drawProgressiveUpscale(overlayImg, overlayImg.naturalWidth || 1080, overlayImg.naturalHeight || 1350, targetW, targetH,);
if (useEnhance) { applyCanvasClarityEnhance(overlayCanvas, modePass, true);
}
}
const outCanvas = document.createElement("canvas");
outCanvas.width = targetW;
outCanvas.height = targetH;
const outCtx = outCanvas.getContext("2d");
outCtx.imageSmoothingEnabled = true;
outCtx.imageSmoothingQuality = "high";
outCtx.drawImage(baseCanvas, 0, 0, targetW, targetH);
baseCanvas.width = 0;
baseCanvas.height = 0;
const wmCfg = normalizeLeaderWatermark(leader?.watermark);
if (wmCfg && wmCfg.enabled && wmCfg.placement === "poster") {
  await drawLeaderWatermarkToCtx(outCtx, targetW, targetH, wmCfg);
}
if (overlayCanvas) { outCtx.drawImage(overlayCanvas, 0, 0, targetW, targetH);
overlayCanvas.width = 0;
overlayCanvas.height = 0;
}
if (wmCfg && wmCfg.enabled && wmCfg.placement !== "poster") {
  await drawLeaderWatermarkToCtx(outCtx, targetW, targetH, wmCfg);
}
try { const blob = await canvasToBlobAsync(outCanvas, "image/png");
return { blob, width: targetW, height: targetH, scale: modePass, enhanced: useEnhance, };
} finally { outCanvas.width = 0;
outCanvas.height = 0;
}
};
const MAX_SAFE_PNG_BYTES = MAX_EXPORT_PNG_DOWNLOAD_BYTES - 2048;
let result = null;
try { result = await runRenderPass(requestedMode);
} catch (err) { if (requestedMode === "hq") { result = await runRenderPass(2);
} else { throw err;
}
}
for (let attempt = 0; attempt < 5 && result && result.blob && result.blob.size > MAX_SAFE_PNG_BYTES; attempt++) { const curW = result.width || 3240;
	if (curW <= 560) break;
	const ratio = Math.min(0.86, Math.sqrt((MAX_SAFE_PNG_BYTES * 0.86) / result.blob.size));
	let nextW = Math.max(540, Math.floor((curW * ratio) / 8) * 8);
	if (nextW >= curW) nextW = Math.max(540, Math.floor((curW * 0.82) / 8) * 8);
	result = await runRenderPass(requestedMode, nextW);
}
return result;
}
async function renderCompositeBlob(leader, slotKey, chosenPoster, opts = {}) { const res = await renderCompositeExport(leader, slotKey, chosenPoster, opts);
return res.blob;
}
function buildExportFilename(leader, slotKey, posterIdx, exp) { const dKey = getContextTargetDate();
const eff = getLeaderPngForDateStrict(leader, slotKey, dKey);
const cleanPngBase = String(eff.name || slotKey).replace(/\.[^.]+$/, "").replace(/[^a-z0-9_-]+/gi, "_").slice(0, 22);
const safeName = getLeaderDisplayNameForDate(leader, dKey).replace(
/[^a-z0-9]/gi, "_",);
const modeTag = exp.scale === "hq" ? "HQ" : `${exp.scale}x`;
const tag = `${modeTag}_${exp.height}p${exp.enhanced ? "_Enhanced" : ""}`;
return `${safeName}_${cleanPngBase || slotKey}_${dKey}_p${posterIdx + 1}_${tag}_${makeUniqueNameToken()}.png`;
}
async function downloadCompositeHD(leaderId, slotKey, specificPosterIdx = null, options = {},) { const leader = appState.leaders.find((l) => l.id === leaderId);
if (!leader) return;
const activeDate = getContextTargetDate();
const posters = getStrictlyCurrentDatePosters(activeDate);
const idx = specificPosterIdx !== null ? specificPosterIdx : getFrameSlideIndex(posters.length, slotKey);
const chosenPoster = posters[idx] || posters[0];
const mode = options.scale !== undefined ? normalizeQualityMode(options.scale)
: normalizeQualityMode(downloadQualityScale);
const enhance = options.enhance !== undefined ? Boolean(options.enhance) : mode === "hq";
try {
showToast(
`Preparing ${mode === "hq" ? "Highest Quality (Max 10 MB PNG)" : "Normal Quality (1080×1350)"} PNG poster...`,
"info",);
const exp = await renderCompositeExport(leader, slotKey, chosenPoster, { scale: mode, enhance, });
triggerBlobDownload(exp.blob, buildExportFilename(leader, slotKey, idx, exp),);
const sizeLabel = formatExportByteSize(exp.blob.size);
showToast(
`Downloaded ${exp.scale === "hq" ? "Highest Quality" : "Normal Quality"} (${exp.width}×${exp.height} • ${sizeLabel}) PNG!`,
"success",);
} catch (err) { console.error(err);
showToast("Cross-origin Drive image prevented canvas merge; opening direct image.", "info",);
window.open(chosenPoster.dataUrl, "_blank");
}
}
async function downloadBothLeaderFramesHD(leaderId, specificPosterIdx = null, options = {},) { const leader = appState.leaders.find((l) => l.id === leaderId);
if (!leader) return;
const activeDate = getContextTargetDate();
const posters = getStrictlyCurrentDatePosters(activeDate);
const mode = options.scale !== undefined ? normalizeQualityMode(options.scale)
: normalizeQualityMode(downloadQualityScale);
const enhance = options.enhance !== undefined ? Boolean(options.enhance) : mode === "hq";
const slots = [];
if (getLeaderPngForDateStrict(leader, "png1", activeDate).data) slots.push("png1");
if (getLeaderPngForDateStrict(leader, "png2", activeDate).data) slots.push("png2");
if (slots.length === 0) slots.push("png1");
const slotIndices = slots.map((slot) => specificPosterIdx !== null ? specificPosterIdx : getFrameSlideIndex(posters.length, slot));
const chosenPosters = slotIndices.map((sIdx) => posters[sIdx] || posters[0]);
try {
showToast(
`Preparing ${slots.length === 2 ? "Frame 1 & 2" : "Frame 1"} in ${mode === "hq" ? "Highest Quality (Max 10 MB PNG)" : "Normal Quality (1080×1350)"}...`,
"info",);
const exportsList = await Promise.all(slots.map((slot, sPos) => renderCompositeExport(leader, slot, chosenPosters[sPos], { scale: mode, enhance, }),),);
exportsList.forEach((exp, bIdx) => { const slot = slots[bIdx];
const fname = buildExportFilename(leader, slot, slotIndices[bIdx], exp);
if (bIdx === 0) { triggerBlobDownload(exp.blob, fname);
} else { setTimeout(() => triggerBlobDownload(exp.blob, fname), 350 * bIdx);
}
});
const firstExp = exportsList[0];
const sizeLabel = formatExportByteSize(firstExp.blob.size);
const modePrefix = firstExp.scale === "hq" ? "Highest Quality" : "Normal Quality";
showToast(
slots.length === 2
? `Downloaded both frames in ${modePrefix} (${firstExp.width}×${firstExp.height} • ${sizeLabel})!`
: `Downloaded ${modePrefix} (${firstExp.width}×${firstExp.height} • ${sizeLabel}) PNG!`,
"success",);
} catch (err) { console.error(err);
showToast("Cross-origin Drive image prevented canvas merge; opening direct image.", "info",);
if (chosenPosters[0]) window.open(chosenPosters[0].dataUrl, "_blank");
}
}
function downloadBothClientFramesHD(options = {}) { if (!activeClientLeaderId) return;
downloadBothLeaderFramesHD(activeClientLeaderId, null, options);
}
/*************************************************************************
 * 10. STICKY BOTTOM SEARCH BAR (AUTO-JUMP & HIGHLIGHT)
 *************************************************************************/
let searchMatches = [];
function handleBottomSearch(rawQuery) { const query = rawQuery.trim().toLowerCase();
const dropdown = document.getElementById("search-results-dropdown");
const clearBtn = document.getElementById("clear-search-btn");
if (!query) { dropdown.classList.add("hidden");
clearBtn.classList.add("hidden");
searchMatches = [];
return;
}
clearBtn.classList.remove("hidden");
const numQuery = query.replace(/^#/, "");
const activeSearchDate = getContextTargetDate();
searchMatches = appState.leaders.filter((l) => { const curDateName = getLeaderNameForDateStrict(l, activeSearchDate).toLowerCase();
const anyDateNameHit = Object.values((l && l.namesByDate && typeof l.namesByDate === "object") ? l.namesByDate : {}).some((entry) => {
const nm = typeof entry === "object" ? String(entry?.name ?? "") : String(entry ?? "");
return nm.toLowerCase().includes(query);
});
const topHit = (l.name || "").toLowerCase().includes(query);
const nameMatch = curDateName.includes(query) || anyDateNameHit || topHit;
const phoneMatch = isLeaderDirectoryReadOnly
? false
: (l.phone || "").toLowerCase().includes(query);
const numberMatch = String(l.number) === numQuery || String(l.number).startsWith(numQuery);
return nameMatch || phoneMatch || numberMatch;
});
if (searchMatches.length === 0) {
dropdown.innerHTML = `<div class="p-3.5 text-xs text-slate-500 text-center">No leader found for "${escapeHtml(rawQuery)}"</div>`;
dropdown.classList.remove("hidden");
return;
}
if (!isLeaderDirectoryReadOnly) { const digitsOnly = query.replace(/\D/g, "");
if (digitsOnly.length >= 10) { const phoneHit = searchMatches.find((l) => (l.phone || "").replace(/\D/g, "").includes(digitsOnly),);
if (phoneHit) { jumpToLeaderSection(phoneHit.id);
return;
}
}
}
if (/^#?\d+$/.test(query)) { const exactNum = parseInt(numQuery, 10);
const exactHit = searchMatches.find((l) => l.number === exactNum);
if (exactHit && searchMatches.length === 1) { jumpToLeaderSection(exactHit.id);
return;
}
}
dropdown.innerHTML = searchMatches
.slice(0, 15)
.map(
(l) => `
<button onclick="jumpToLeaderSection('${l.id}')" class="w-full px-4 py-2.5 text-left hover:bg-cyan-500/15 flex items-center justify-between gap-3 transition"><div class="flex items-center gap-2.5 min-w-0"><span class="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-xs font-bold shrink-0">#${l.number}</span><span class="font-bold text-xs sm:text-sm text-white truncate">${escapeHtml(getLeaderDisplayNameForDate(l, activeSearchDate))}</span></div> ${
isLeaderDirectoryReadOnly
? `<span class="text-[11px] font-bold text-cyan-400 shrink-0">View</span>`
: `<span class="text-xs font-mono text-slate-400 shrink-0">${escapeHtml(l.phone || "No Phone")}</span>`
} </button>
`,
)
.join("");
dropdown.classList.remove("hidden");
}
function jumpToFirstSearchResult() { if (searchMatches.length > 0) { jumpToLeaderSection(searchMatches[0].id);
} else { showToast("Enter a leader name, phone number, or #1..#500.", "info");
}
}
function hydrateSingleLeaderOnDemand(leaderId) { if (!appState.gdriveUrl) return;
const leader = appState.leaders.find((l) => l.id === leaderId);
if (!leader || isLeaderMarkedDeleted(leader)) return;
const delSet = new Set(appState.deletedAssetIds || []);
const activeTargetDate = getContextTargetDate();
const tasks = [];
const queuedIds = new Set();
const queueTask = (t) => {
if (!t || !t.assetId || queuedIds.has(`${t.slot}:${t.assetId}`)) return;
queuedIds.add(`${t.slot}:${t.assetId}`);
tasks.push(t);
};
["png1", "png2"].forEach((pk) => {
const vid = leader[`${pk}Id`];
if (vid && !delSet.has(vid) && !isLoadedAssetValue(leader[pk])) { queueTask({ slot: pk, assetId: vid });
}
const dSlot = getLeaderPngForDateStrict(leader, pk, activeTargetDate);
if (dSlot.id && !delSet.has(dSlot.id) && !isLoadedAssetValue(dSlot.data)) { queueTask({ slot: pk, assetId: dSlot.id, billMeta: { dateKey: activeTargetDate } });
}
});
if (leader.bill && leader.bill.id && !delSet.has(leader.bill.id) && !isLoadedAssetValue(leader.bill.dataUrl)
) { tasks.push({ slot: "bill", assetId: leader.bill.id, billMeta: leader.bill, });
}
if (!tasks.length) return;
Promise.all(tasks.map(async (t) => { const url = await fetchDriveAsset(t.assetId);
return applyLeaderAssetToMemory(leader, t.slot, t.assetId, url, t.billMeta,);
}))
.then((res) => { if (res.some(Boolean)) { saveStateToDB();
renderSingleLeaderCard(leader.id);
renderSavedLibrary();
if (activeClientLeaderId === leader.id) { enterClientSharedView(leader.id, { preserveScroll: true });
}
}
})
.catch(() => {});
}
function jumpToLeaderSection(leaderId) { const idx = appState.leaders.findIndex((l) => l.id === leaderId);
if (idx === -1) return;
if (idx + 1 > renderedLeaderLimit) { renderedLeaderLimit = Math.min(appState.leaders.length, Math.ceil((idx + 1) / BATCH_SIZE) * BATCH_SIZE,);
renderLeadersBatch(false, true);
} else if (!document.getElementById(`card-${leaderId}`)) {
renderLeadersBatch(false, true);
}
hydrateSingleLeaderOnDemand(leaderId);
document.getElementById("search-results-dropdown").classList.add("hidden");
if (window.innerWidth < 768) { toggleMobileSearchSheet(false);
}
setTimeout(() => {
const el = document.getElementById(`card-${leaderId}`);
if (el) { el.scrollIntoView({ behavior: "smooth", block: "center" });
el.classList.remove("leader-highlight");
void el.offsetWidth;
el.classList.add("leader-highlight");
}
}, 40);
}
function clearBottomSearch() { document.getElementById("bottom-search-input").value = "";
handleBottomSearch("");
}
/*************************************************************************
 * 11. PERMANENT DYNAMIC DATE-LOCKED CLIENT LINK (?leader=<id>) + EDITABLE LINK
 *************************************************************************/
function getBasePortalUrl() { const loc = window.location;
if (loc.protocol === "http:" || loc.protocol === "https:") { if (loc.hostname && (loc.hostname.includes("netlify.app") || loc.hostname.includes("oscaindia.com"))
) {
return `${loc.origin}${loc.pathname}`;
}
}
return `${PUBLIC_PORTAL_ORIGIN}/`;
}
function slugifyLeaderName(name) { return String(name || "")
.trim()
.toLowerCase()
.replace(/[\s_]+/g, "-")
.replace(/[^\p{L}\p{N}-]+/gu, "")
.replace(/-+/g, "-")
.replace(/^-|-$/g, "");
}
function isLegacyPlainLeaderUrl(rawUrl) { try { const u = new URL(String(rawUrl || "").trim(), getBasePortalUrl());
const lp = u.searchParams.get("l") || u.searchParams.get("leader");
const legacyId = u.searchParams.get("id");
if (!lp && !legacyId) return false;
if (lp && isEncryptedLeaderToken(lp) && !legacyId) return false;
return true;
} catch (_) { return false;
}
}
function buildDefaultLeaderLink(leaderId) { const url = new URL(getBasePortalUrl());
url.search = "";
url.hash = "";
const leader = appState.leaders.find((l) => l.id === leaderId);
const encToken = leader ? encryptLeaderLinkToken(leader) : "";
if (encToken) { url.searchParams.set("l", encToken);
}
appendCustomGDriveParamIfNeeded(url);
return url.toString();
}
function getPermanentLeaderLink(leaderId) { const leader = appState.leaders.find((l) => l.id === leaderId);
if (leader && leader.customShareLink && leader.customShareLink.trim() && !isLegacyPlainLeaderUrl(leader.customShareLink)) { return leader.customShareLink.trim();
}
return buildDefaultLeaderLink(leaderId);
}
function buildLeaderShareMessage(
leader,
linkValue,
includePassword = false,
includeBill = null,
) {
const leaderName =
(leader ? getLeaderNameForDateStrict(leader, liveTodayStr) : "") ||
`नेता #${(leader && leader.number) || ""}`;
const hindiDate = formatHindiDisplayDate(liveTodayStr);
const finalLink = String(linkValue || "").trim() || (leader ? getPermanentLeaderLink(leader.id) : getBasePortalUrl());
const passwordLine =
includePassword && leader && leader.portalPassword
? `\n\u{1F510} Portal Password: ${leader.portalPassword}`
: "";
const billReady = hasGeneratedBillPdf(leader);
const shouldIncludeBill = billReady && (includeBill === null ? true : Boolean(includeBill));
let billSectionBlock = "";
if (shouldIncludeBill) { const bm = leader.billMeta || {};
billSectionBlock = [
"",
"\u{1F4C4} आधिकारिक बिल / इनवॉइस (Official PDF Bill):",
`\u2022 पैकेज: ${bm.service || DEFAULT_BILL_PACKAGE}`,
`\u2022 बिल नं.: ${bm.invoiceNo || `OSCA-${leader.number}`} | दिनांक: ${bm.billDate || liveTodayStr}`,
`\u2022 कुल राशि: Rs. ${bm.total || 0} | जमा: Rs. ${bm.paid || 0} | बकाया: Rs. ${bm.balance || 0} (${bm.status || "PAID"})`,
`\u2022 PDF फ़ाइल: ${(leader.bill && leader.bill.name) || "OSCA_Official_Bill.pdf"}`,
"\u{1F449} ऊपर दिए गए लिंक से लॉगिन करके आप अपना Official Bill PDF भी डाउनलोड कर सकते हैं।",].join("\n");
}
  return [
    `\u{1F64F} नमस्कार माननीय *${leaderName}* जी,`,
    "",
    `\u{1F4C5} आज दिनांक *${hindiDate}* का आपका आधिकारिक राजनीतिक पोस्टर तैयार है।`,
    "",
    "\u{1F517} पोस्टर देखने एवं डाउनलोड करने का लिंक:",
    finalLink + passwordLine + billSectionBlock,
    "",
    "\u2728 *विशेष जानकारी:* यह आपका स्थायी लिंक है — प्रतिदिन की तारीख के अनुसार नया आधिकारिक पोस्टर अपने आप अपडेट मिलेगा।",
    "",
    "\u{1F310} *OSCA INDIA — पॉलिटिकल सोशल मीडिया मैनेजर*",
    "\u2022 आधिकारिक वेबसाइट: https://oscaindia.com/",
    "\u2022 इंस्टाग्राम: https://www.instagram.com/oscaindia?knvt=MWs3N2lrdGVzY3gwbw==",
    "\u2022 कॉल एवं व्हाट्सएप सहायता: +91 7321066208",
    "\u2022 कार्यालय: भैरो कोठी, सीतामढ़ी, बिहार 843302",
    "",
    "\u{1F6E1}\uFE0F \u00A9 Osca India • यह लिंक केवल संबंधित अधिकृत नेता जी के उपयोग हेतु है (बिना अनुमति बदलाव, कॉपी या अनधिकृत वितरण प्रतिबंधित है)।",
  ].join("\n");
}
function getShareToggleFlags() { return { includePw: Boolean(document.getElementById("share-include-password")?.checked,), includeBill: Boolean(document.getElementById("share-include-bill")?.checked,), };
}
function syncShareMessageLinkLine(leader, newLink) { const msgEl = document.getElementById("share-message-input");
const effectiveLink = String(newLink || "").trim() || buildDefaultLeaderLink(leader.id);
const flags = getShareToggleFlags();
if (!msgEl) { return buildLeaderShareMessage(leader, effectiveLink, flags.includePw, flags.includeBill,);
}
const currentVal = String(msgEl.value || "");
if (!currentVal.trim()) { const built = buildLeaderShareMessage(leader, effectiveLink, flags.includePw, flags.includeBill,);
msgEl.value = built;
activeShareLastLink = effectiveLink;
return built;
}
const marker = "\u{1F517} पोस्टर देखने एवं डाउनलोड करने का लिंक:\n";
const markerIdx = currentVal.indexOf(marker);
if (markerIdx !== -1) { const afterMarker = currentVal.slice(markerIdx + marker.length);
const lineEnd = afterMarker.indexOf("\n");
const updated = currentVal.slice(0, markerIdx + marker.length) + effectiveLink + (lineEnd === -1 ? "" : afterMarker.slice(lineEnd));
msgEl.value = updated;
activeShareLastLink = effectiveLink;
return updated;
}
if (activeShareLastLink && currentVal.includes(activeShareLastLink)) { const updated = currentVal.split(activeShareLastLink).join(effectiveLink);
msgEl.value = updated;
activeShareLastLink = effectiveLink;
return updated;
}
activeShareLastLink = effectiveLink;
return currentVal;
}
function handleWhatsAppDirectClick() { const msgEl = document.getElementById("share-message-input");
if (!msgEl) return;
const text = String(msgEl.value || "");
if (!text) return;
try { if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).catch(() => {});
}
} catch (_) {}
showToast("Full emoji message copied & opening WhatsApp!", "success");
}
function updateShareWhatsAppHref(leader, linkValue, customMessage = null) { const cleanPhone = ((leader && leader.phone) || "").replace(/\D/g, "");
const waNum = cleanPhone.length === 10 ? `91${cleanPhone}` : cleanPhone;
const finalLink = String(linkValue || "").trim() || getPermanentLeaderLink(leader.id);
const msgEl = document.getElementById("share-message-input");
const rawMessage = typeof customMessage === "string" ? customMessage : msgEl && msgEl.value.trim()
? msgEl.value
: buildLeaderShareMessage(leader, finalLink);
const encodedMessage = encodeURIComponent(rawMessage);
const phonePrefix = waNum ? `phone=${encodeURIComponent(waNum)}&` : "";
const directAppUrl = `whatsapp://send/?${phonePrefix}text=${encodedMessage}`;
const isMobileDevice = /Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent || "",);
const directWebUrl = isMobileDevice
? directAppUrl
: `https://web.whatsapp.com/send/?${phonePrefix}text=${encodedMessage}`;
const appBtn = document.getElementById("share-whatsapp-app-btn");
if (appBtn) { appBtn.href = directAppUrl;
}
const webBtn = document.getElementById("share-whatsapp-btn");
if (webBtn) { webBtn.href = directWebUrl;
if (isMobileDevice) { webBtn.removeAttribute("target");
} else { webBtn.setAttribute("target", "_blank");
}
}
}
function openShareModal(leaderId, options = {}) { refreshLiveDateIfChanged();
const leader = appState.leaders.find((l) => l.id === leaderId);
if (!leader) return;
if (isLeaderMarkedDeleted(leader)) {
showToast(
`Leader #${leader.number} is deleted and its link is disabled. Click Reuse Slot to reactivate.`,
"error",);
return;
}
activeShareLeaderId = leaderId;
const hadSecretBefore = Boolean(leader.shareSecret && leader.shareSalt);
const link = getPermanentLeaderLink(leaderId);
if (!hadSecretBefore && leader.shareSecret) { saveStateToDB();
}
activeShareLastLink = link;
document.getElementById("share-modal-title").textContent =
`Permanent Link: ${getLeaderDisplayNameForDate(leader, liveTodayStr)} (#${leader.number})`;
document.getElementById("share-today-label").textContent = formatDisplayDate(liveTodayStr);
document.getElementById("share-link-input").value = link;
const pwPill = document.getElementById("share-password-pill");
const pwPrev = document.getElementById("share-password-value-preview");
const incCheck = document.getElementById("share-include-password");
const incWrap = document.getElementById("share-include-password-wrap");
const copyPinBtn = document.getElementById("share-copy-password-btn");
const hasPw = Boolean(leader.portalPassword || leader.portalPasswordHash);
if (incCheck) incCheck.checked = false;
if (pwPill) { if (hasPw) { pwPill.className = "px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[11px] font-bold";
pwPill.innerHTML = '<i class="fa-solid fa-shield-halved mr-1"></i> Password Protected';
} else { pwPill.className = "px-2.5 py-1 rounded-full bg-amber-500/15 border border-amber-500/30 text-amber-300 text-[11px] font-bold";
pwPill.innerHTML = '<i class="fa-solid fa-unlock mr-1"></i> No Password Set';
}
}
if (pwPrev) {
pwPrev.textContent = leader.portalPassword
? `PIN: ${leader.portalPassword}`
: hasPw
? "Protected by SHA-256 hash"
: "Set password in Personal Details";
}
if (incWrap) incWrap.classList.toggle("hidden", !leader.portalPassword);
if (copyPinBtn) copyPinBtn.classList.toggle("hidden", !leader.portalPassword);
const billReady = hasGeneratedBillPdf(leader);
const billPill = document.getElementById("share-bill-pill");
const billMetaPrev = document.getElementById("share-bill-meta-preview");
const incBillCheck = document.getElementById("share-include-bill");
const incBillWrap = document.getElementById("share-include-bill-wrap");
const shareBillPdfBtn = document.getElementById("share-bill-pdf-btn");
const openBillCustBtn = document.getElementById("share-open-bill-cust-btn");
const shouldCheckBill = billReady && (options.includeBill !== undefined ? Boolean(options.includeBill) : true);
if (incBillCheck) incBillCheck.checked = shouldCheckBill;
if (incBillWrap) { incBillWrap.classList.toggle("hidden", !billReady);
incBillWrap.classList.toggle("flex", billReady);
}
if (shareBillPdfBtn) shareBillPdfBtn.classList.toggle("hidden", !billReady);
if (billPill) { if (billReady) { const bm = leader.billMeta || {};
billPill.className = "px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[11px] font-bold";
billPill.innerHTML = `<i class="fa-solid fa-file-pdf mr-1"></i> PDF Bill Ready • Rs. ${escapeHtml(String(bm.total || 0))}`;
} else { billPill.className = "px-2.5 py-1 rounded-full bg-slate-800 border border-slate-700 text-slate-300 text-[11px] font-bold";
billPill.innerHTML = '<i class="fa-solid fa-file-invoice mr-1"></i> Bill: Rs. 0 (Not Generated)';
}
}
if (billMetaPrev) { if (billReady) { const bm = leader.billMeta || {};
billMetaPrev.textContent = `${bm.service || DEFAULT_BILL_PACKAGE} • ${leader.bill.name}`;
} else { billMetaPrev.textContent = "Fill bill amount (> Rs. 0) to generate & attach PDF";
}
}
if (openBillCustBtn) { openBillCustBtn.innerHTML = billReady ? '<i class="fa-solid fa-pen-to-square mr-1"></i> Edit Bill PDF' : '<i class="fa-solid fa-file-invoice-dollar mr-1"></i> Generate Bill PDF';
}
const fullMessage = buildLeaderShareMessage(leader, link, false, shouldCheckBill,);
const msgEl = document.getElementById("share-message-input");
if (msgEl) msgEl.value = fullMessage;
updateShareWhatsAppHref(leader, link, fullMessage);
document.getElementById("preview-client-btn").onclick = () => { closeShareModal();
openAdminDatePreview(leader.id);
};
const modal = document.getElementById("share-modal");
modal.classList.remove("hidden");
modal.classList.add("flex");
}
function onShareOptionToggled() { if (!activeShareLeaderId) return;
const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
if (!leader) return;
const flags = getShareToggleFlags();
const linkVal = document.getElementById("share-link-input")?.value || getPermanentLeaderLink(leader.id);
const rebuilt = buildLeaderShareMessage(leader, linkVal, flags.includePw, flags.includeBill,);
const msgEl = document.getElementById("share-message-input");
if (msgEl) msgEl.value = rebuilt;
activeShareLastLink = linkVal;
updateShareWhatsAppHref(leader, linkVal, rebuilt);
}
function onShareIncludePasswordToggled() { onShareOptionToggled();
}
function openBillFromShareModal() { const targetLeaderId = activeShareLeaderId;
closeShareModal();
if (targetLeaderId) { openBillCustomizerModal(targetLeaderId);
}
}
async function shareLeaderBillPdfFromModal() { if (!activeShareLeaderId) return;
const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
if (!hasGeneratedBillPdf(leader)) { showToast("Bill is Rs. 0 (not generated yet). Generate PDF bill first.", "info",);
return;
}
const rawUrl = getRenderSrc(leader.bill.dataUrl);
const filename =
leader.bill.name ||
`OSCA_Bill_${getLeaderDisplayNameForDate(leader, getContextTargetDate()).replace(/[^a-z0-9]/gi, "_")}.pdf`;
try { let blob = null;
if (rawUrl.startsWith("data:")) { const bytes = dataUrlToUint8Array(rawUrl);
blob = new Blob([bytes], { type: leader.bill.type || "application/pdf" });
} else { const resp = await fetch(rawUrl);
blob = await resp.blob();
}
const pdfFile = new File([blob], filename, { type: "application/pdf" });
const msgEl = document.getElementById("share-message-input");
const shareText = msgEl ? msgEl.value : "";
if (navigator.canShare && navigator.canShare({ files: [pdfFile] })) { try { await navigator.share({ files: [pdfFile], title: filename, text: shareText, });
showToast("Official PDF Bill shared!", "success");
return;
} catch (err) { if (err && err.name === "AbortError") return;
}
}
triggerBlobDownload(blob, filename);
showToast(
`Downloaded ${filename}! Attach this PDF directly in WhatsApp chat.`,
"success",);
} catch (err) { console.error("Share bill PDF error:", err);
showToast("Could not prepare PDF file for sharing.", "error");
}
}
function copyLeaderPortalPassword() { if (!activeShareLeaderId) return;
const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
const pw = String((leader && leader.portalPassword) || "").trim();
if (!pw) { showToast("No password set for this leader yet.", "info");
return;
}
if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard .writeText(pw)
.then(() => showToast(`Portal password copied: ${pw}`, "success"))
.catch(() => showToast(`Portal Password: ${pw}`, "info"));
} else {
showToast(`Portal Password: ${pw}`, "info");
}
}
function onShareLinkEdited(newVal) { if (!activeShareLeaderId) return;
const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
if (!leader) return;
leader.customShareLink = String(newVal || "").trim();
saveStateToDB();
const syncedMsg = syncShareMessageLinkLine(leader, leader.customShareLink);
updateShareWhatsAppHref(leader, leader.customShareLink, syncedMsg);
}
function onShareMessageEdited(newMsg) { if (!activeShareLeaderId) return;
const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
if (!leader) return;
const linkVal = document.getElementById("share-link-input")?.value || getPermanentLeaderLink(leader.id);
updateShareWhatsAppHref(leader, linkVal, String(newMsg || ""));
}
function resetShareMessage() { if (!activeShareLeaderId) return;
const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
if (!leader) return;
const linkInput = document.getElementById("share-link-input");
const currentLink = String((linkInput && linkInput.value) || "").trim() || getPermanentLeaderLink(leader.id);
const flags = getShareToggleFlags();
const freshMsg = buildLeaderShareMessage(leader, currentLink, flags.includePw, flags.includeBill,);
const msgEl = document.getElementById("share-message-input");
if (msgEl) msgEl.value = freshMsg;
activeShareLastLink = currentLink;
updateShareWhatsAppHref(leader, currentLink, freshMsg);
showToast("Custom share message restored!", "info");
}
function copyShareMessage() { const msgEl = document.getElementById("share-message-input");
if (!msgEl) return;
const text = String(msgEl.value || "");
if (!text) return;
const fallbackCopy = () => { msgEl.focus();
msgEl.select();
msgEl.setSelectionRange(0, text.length);
document.execCommand("copy");
showToast("Full custom share message copied!", "success");
};
if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard .writeText(text)
.then(() => showToast("Full custom share message copied!", "success"))
.catch(fallbackCopy);
} else { fallbackCopy();
}
}
function saveCustomShareLink() { if (!activeShareLeaderId) return;
const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
if (!leader) return;
const input = document.getElementById("share-link-input");
const val = String(input.value || "").trim();
const defaultEncLink = buildDefaultLeaderLink(leader.id);
if (val && isLegacyPlainLeaderUrl(val)) { showToast("Plain ?leader=name/id links are disabled for security. Use encrypted link!", "error");
input.value = defaultEncLink;
return;
}
leader.customShareLink = val === defaultEncLink ? "" : val;
leader.updatedAt = Date.now();
saveStateToDB();
const effective = leader.customShareLink || defaultEncLink;
const syncedMsg = syncShareMessageLinkLine(leader, effective);
updateShareWhatsAppHref(leader, effective, syncedMsg);
if (appState.gdriveUrl) syncNowToCloud(true);
showToast("Share link saved!", "success");
}
function resetCustomShareLink() { if (!activeShareLeaderId) return;
const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
if (!leader) return;
leader.customShareLink = "";
leader.updatedAt = Date.now();
const defaultLink = buildDefaultLeaderLink(leader.id);
document.getElementById("share-link-input").value = defaultLink;
saveStateToDB();
const syncedMsg = syncShareMessageLinkLine(leader, defaultLink);
updateShareWhatsAppHref(leader, defaultLink, syncedMsg);
if (appState.gdriveUrl) syncNowToCloud(true);
showToast("Reset to encrypted link!", "info");
}
async function rotateLeaderShareLink() { if (!activeShareLeaderId) return;
const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
if (!leader) return;
leader.shareSecret = generateRandomBase64UrlToken(7);
leader.shareSalt = generateRandomBase64UrlToken(2);
leader.customShareLink = "";
leader.updatedAt = Date.now();
const newLink = buildDefaultLeaderLink(leader.id);
const linkEl = document.getElementById("share-link-input");
if (linkEl) linkEl.value = newLink;
const syncedMsg = syncShareMessageLinkLine(leader, newLink);
updateShareWhatsAppHref(leader, newLink, syncedMsg);
showToast("New encrypted link generated! Old shared links are now disabled.", "success");
if (appState.gdriveUrl) { await syncNowToCloud(true);
} else { await saveStateToDB();
}
}
function closeShareModal() { const modal = document.getElementById("share-modal");
modal.classList.add("hidden");
modal.classList.remove("flex");
activeShareLeaderId = null;
const linkInp = document.getElementById("share-link-input");
const msgInp = document.getElementById("share-message-input");
if (linkInp) linkInp.value = "";
if (msgInp) msgInp.value = "";
}
function copyShareLink() { const input = document.getElementById("share-link-input");
if (activeShareLeaderId) { const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
if (leader) { const typedVal = String(input.value || "").trim();
const defaultLink = buildDefaultLeaderLink(leader.id);
if (typedVal && !isLegacyPlainLeaderUrl(typedVal)) { leader.customShareLink = typedVal === defaultLink ? "" : typedVal;
saveStateToDB();
}
const effective = leader.customShareLink || defaultLink;
const syncedMsg = syncShareMessageLinkLine(leader, effective);
updateShareWhatsAppHref(leader, effective, syncedMsg);
}
}
input.select();
input.setSelectionRange(0, 99999);
document.execCommand("copy");
showToast("Encrypted link copied!", "success");
}
function resolveLeaderByParam(paramVal, options = {}) { const opts = typeof options === "object" && options ? options : { internalLeaderId: options };
const internalId = opts.internalLeaderId ? String(opts.internalLeaderId).replace(/^leader_/i, "").trim() : "";
if (internalId && ((isPreviewingFromAdmin && isAdminUnlocked()) || (activeClientVerified && String(activeClientLeaderId) === internalId))) { const byInternal = appState.leaders.find((l) => l.id === internalId || String(l.number) === internalId);
if (byInternal) return byInternal;
}
const decoded = decryptEncryptedLeaderToken(paramVal);
if (!decoded) return null;
const byNum = appState.leaders.find((l) => l.id === decoded.id || String(l.number) === String(decoded.number));
if (isLeaderMarkedDeleted(byNum, decoded.id)) {
return { id: decoded.id, number: decoded.number, name: `Leader #${decoded.number}`, isDeleted: true };
}
if (!byNum) return null;
if (!opts.skipSecretCheck) { if (!leaderSecretMatchesDecoded(byNum.shareSecret, decoded)) { return null;
}
}
return byNum;
}
function getExpectedLeaderPasswordHash(leader) { if (!leader) return "";
if (leader.portalPasswordHash) return String(leader.portalPasswordHash);
if (leader.portalPassword) return sha256Hex(String(leader.portalPassword));
return "";
}
function isClientPortalUnlocked(leader) { if (!leader) return false;
if (isPreviewingFromAdmin && isAdminUnlocked()) return true;
const expectedHash = getExpectedLeaderPasswordHash(leader);
if (!expectedHash) return true;
return getVolatileClientAuth(leader.id) === expectedHash;
}
function toggleClientPasswordVisibility() { const input = document.getElementById("client-password-input");
const icon = document.getElementById("client-pass-eye-icon");
if (!input || !icon) return;
if (input.type === "password") { input.type = "text";
icon.className = "fa-regular fa-eye-slash";
} else { input.type = "password";
icon.className = "fa-regular fa-eye";
}
}
function submitClientPortalPassword(event) { if (event) event.preventDefault();
const params = new URLSearchParams(window.location.search);
const paramLeader = activeClientLinkToken || params.get("l") || params.get("leader");
const leader = resolveLeaderByParam(paramLeader, { internalLeaderId: activeClientVerified ? activeClientLeaderId : null });
if (!leader) return;
const input = document.getElementById("client-password-input");
const errorEl = document.getElementById("client-password-error");
const lockCard = document.getElementById("client-lock-card") || document.getElementById("client-lock-screen");
const entered = String(input ? input.value : "").trim();
const expectedHash = getExpectedLeaderPasswordHash(leader);
if (entered && expectedHash && constantTimeEqual(sha256Hex(entered), expectedHash)) {
setVolatileClientAuth(leader.id, expectedHash);
if (errorEl) errorEl.classList.add("hidden");
if (input) input.value = "";
if (appState.gdriveUrl) { loadClientFastFromDrive(paramLeader, { isBackground: true, pwHash: expectedHash, });
}
enterClientSharedView(paramLeader, { internalLeaderId: leader.id });
showToast("लीडर पोर्टल सफलतापूर्वक खुल गया!", "success");
} else {
if (errorEl) {
errorEl.innerHTML = `<i class="fa-solid fa-circle-exclamation mr-1"></i> गलत पासवर्ड। कृपया सही पासवर्ड दर्ज करें।`;
errorEl.classList.remove("hidden");
}
if (lockCard) { lockCard.classList.remove("shake-error");
void lockCard.offsetWidth;
lockCard.classList.add("shake-error");
}
if (input) { input.value = "";
input.focus();
}
}
}
function scrubLockedClientDomContainers() { ["client-frames-container", "client-all-today-grid"].forEach((elId) => { const el = document.getElementById(elId);
if (el) el.innerHTML = "";
});
const addrEl = document.getElementById("client-leader-address");
const phoneEl = document.getElementById("client-leader-phone");
if (addrEl) { addrEl.textContent = "";
addrEl.classList.add("hidden");
}
if (phoneEl) { phoneEl.textContent = "";
phoneEl.classList.add("hidden");
}
}
function lockClientPortal() { if (!activeClientLeaderId) return;
const lockedId = activeClientLeaderId;
clearVolatileClientAuth(lockedId);
isPreviewingFromAdmin = false;
scrubLockedClientDomContainers();
const params = new URLSearchParams(window.location.search);
const leaderParam = activeClientLinkToken || params.get("l") || params.get("leader") || lockedId;
enterClientSharedView(leaderParam, { internalLeaderId: activeClientVerified ? lockedId : null });
showToast("लीडर पोर्टल सुरक्षित रूप से लॉक हो गया।", "info");
}
const CLIENT_FRONT_POSTER_LIMIT = 10;
let clientPosterShowAll = false;
let clientVisiblePosterLimit = CLIENT_FRONT_POSTER_LIMIT;
let lastClientLeaderRenderedId = null;
async function selectClientTodayPoster(posterIdx, posterId = null) { const viewDate = getActiveClientViewDate();
const rawToday = getStrictPostersForDate(viewDate, false);
const posters = getStrictlyCurrentDatePosters(viewDate);
const targetPoster = (posterId ? rawToday.find((p) => p && p.id === posterId) : null) || rawToday[Number(posterIdx) || 0] || posters[Number(posterIdx) || 0];
if (!targetPoster) return;
const initialIdx = posters.findIndex((p) => p && p.id === targetPoster.id);
if (initialIdx >= 0) { slideIndex = initialIdx;
updateAllLiveSlides();
if (activeClientLeaderId) { enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
}
}
const framesTargetEl = document.getElementById("client-frames-container") || document.getElementById("client-quality-bar");
if (framesTargetEl) { framesTargetEl.scrollIntoView({ behavior: "smooth", block: "start", });
}
if ((!targetPoster.dataUrl || targetPoster.isAssetRef) && !String(targetPoster.id).startsWith("sample_") && appState.gdriveUrl) { showToast("फुल HD क्वालिटी पोस्टर लोड हो रहा है...", "info");
await ensurePosterOriginalLoaded(targetPoster);
const updatedPosters = getStrictlyCurrentDatePosters(viewDate);
const resolvedIdx = Math.max(0, updatedPosters.findIndex((p) => p && p.id === targetPoster.id),);
slideIndex = resolvedIdx;
updateAllLiveSlides();
if (activeClientLeaderId) { enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
}
}
}
function toggleClientPostersViewMore() { const totalCount = getStrictPostersForDate(getActiveClientViewDate(), false).length;
if (clientVisiblePosterLimit >= totalCount) { clientVisiblePosterLimit = CLIENT_FRONT_POSTER_LIMIT;
clientPosterShowAll = false;
} else { clientVisiblePosterLimit = Math.min(totalCount, clientVisiblePosterLimit + 12);
clientPosterShowAll = clientVisiblePosterLimit >= totalCount;
}
if (activeClientLeaderId) { enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
}
}
function enterInvalidLeaderLinkView() { if (typeof closeStudioEditor === "function") closeStudioEditor(true);
activeClientLeaderId = null;
activeClientLinkToken = "";
activeClientVerified = false;
isPreviewingFromAdmin = false;
adminPreviewDate = "";
document.documentElement.classList.remove("admin-locked");
document.getElementById("admin-lock-screen").classList.add("hidden");
document.getElementById("admin-view").classList.add("hidden");
document.getElementById("admin-header-controls").classList.add("hidden");
document.getElementById("bottom-search-bar").classList.add("hidden");
document.getElementById("client-view").classList.remove("hidden");
document.documentElement.classList.add("is-client-link", "client-ready");
const exitBtn = document.getElementById("client-preview-exit");
if (exitBtn) exitBtn.classList.add("hidden");
const invalidBanner = document.getElementById("client-invalid-link-banner");
const deletedBanner = document.getElementById("client-deleted-banner");
const lockScreen = document.getElementById("client-lock-screen");
const activeContent = document.getElementById("client-active-content");
const framesEl = document.getElementById("client-frames-container");
const gridEl = document.getElementById("client-all-today-grid");
scrubLockedClientDomContainers();
if (invalidBanner) invalidBanner.classList.remove("hidden");
if (deletedBanner) deletedBanner.classList.add("hidden");
if (lockScreen) lockScreen.classList.add("hidden");
if (activeContent) activeContent.classList.add("hidden");
if (framesEl) framesEl.innerHTML = "";
if (gridEl) gridEl.innerHTML = "";
document.getElementById("mode-badge").innerHTML = `<i class="fa-solid fa-shield-halved text-[10px]"></i> अमान्य लिंक`;
}
function enterClientSharedView(leaderParam, options = {}) { refreshLiveDateIfChanged();
const internalFallbackId = options.internalLeaderId || (activeClientVerified && String(leaderParam) === String(activeClientLeaderId) ? activeClientLeaderId : null) || (isPreviewingFromAdmin && isAdminUnlocked() ? leaderParam : null);
const leader = resolveLeaderByParam(leaderParam, { internalLeaderId: internalFallbackId });
if (!leader) { enterInvalidLeaderLinkView();
return;
}
if (lastClientLeaderRenderedId !== leader.id) { clientPosterShowAll = false;
lastClientLeaderRenderedId = leader.id;
}
if (typeof closeStudioEditor === "function") closeStudioEditor(true);
activeClientLeaderId = leader.id;
if (isEncryptedLeaderToken(leaderParam)) activeClientLinkToken = String(leaderParam).trim();
if (!leader.isDeleted && !isLeaderMarkedDeleted(leader, leaderParam)) activeClientVerified = true;
document.documentElement.classList.remove("admin-locked");
document.getElementById("admin-lock-screen").classList.add("hidden");
document.getElementById("admin-view").classList.add("hidden");
document.getElementById("admin-header-controls").classList.add("hidden");
document.getElementById("bottom-search-bar").classList.add("hidden");
document.getElementById("client-view").classList.remove("hidden");
document.documentElement.classList.add("is-client-link", "client-ready");
const exitBtn = document.getElementById("client-preview-exit");
if (isPreviewingFromAdmin) { exitBtn.classList.remove("hidden");
} else { exitBtn.classList.add("hidden");
}
const invalidBanner = document.getElementById("client-invalid-link-banner");
const deletedBanner = document.getElementById("client-deleted-banner");
const lockScreen = document.getElementById("client-lock-screen");
const activeContent = document.getElementById("client-active-content");
const framesEl = document.getElementById("client-frames-container");
const gridEl = document.getElementById("client-all-today-grid");
if (invalidBanner) invalidBanner.classList.add("hidden");
if (isLeaderMarkedDeleted(leader, leaderParam)) { if (deletedBanner) deletedBanner.classList.remove("hidden");
if (lockScreen) lockScreen.classList.add("hidden");
if (activeContent) activeContent.classList.add("hidden");
if (framesEl) framesEl.innerHTML = "";
if (gridEl) gridEl.innerHTML = "";
document.getElementById("mode-badge").innerHTML =
`<i class="fa-solid fa-link-slash text-[10px]"></i> लिंक बंद`;
return;
}
if (deletedBanner) deletedBanner.classList.add("hidden");
if (!isPreviewingFromAdmin && activeClientLinkToken && !leader.isDeleted) {
try {
localStorage.setItem(CLIENT_LAST_TOKEN_LS_KEY, activeClientLinkToken);
localStorage.setItem(CLIENT_LAST_DATE_LS_KEY, liveTodayStr);
} catch (_) {}
saveClientNameHintForToken(activeClientLinkToken, leader);
updateClientLoadingWelcome(leader, activeClientLinkToken);
}
if (!isClientPortalUnlocked(leader)) { if (activeContent) activeContent.classList.add("hidden");
scrubLockedClientDomContainers();
syncClientPwaInstallUi();
if (lockScreen) lockScreen.classList.remove("hidden");
const lockNameEl = document.getElementById("client-lock-leader-name");
const lockSubEl = document.getElementById("client-lock-date-subtitle");
const clientTodayName = getLeaderNameForDateStrict(leader, liveTodayStr) || `लीडर #${leader.number}`;
if (lockNameEl) {
lockNameEl.textContent = clientTodayName;
}
if (lockSubEl) {
lockSubEl.textContent = `आज (${formatDisplayDate(liveTodayStr)}) के पोस्टर खोलने के लिए पासवर्ड दर्ज करें।`;
}
document.getElementById("mode-badge").innerHTML =
`<i class="fa-solid fa-user-lock text-[10px]"></i> लॉक्ड`;
setTimeout(() => { const inp = document.getElementById("client-password-input");
if (inp) inp.focus();
}, 60);
scheduleDeferredOscaWebsiteLoad(false);
return;
}
if (lockScreen) lockScreen.classList.add("hidden");
if (activeContent) activeContent.classList.remove("hidden");
const viewDate = getActiveClientViewDate();
syncClientPwaInstallUi();
syncAdminDatePreviewToolbarUi(leader, viewDate);
if (!isPreviewingFromAdmin) {
setTimeout(() => {
maybeShowLifetimeClientPwaPopup(activeClientLinkToken || "");
}, 320);
}
const lockPortalBtn = document.getElementById("client-lock-portal-btn");
if (lockPortalBtn) { lockPortalBtn.classList.toggle("hidden", !getExpectedLeaderPasswordHash(leader),);
}
document.getElementById("mode-badge").innerHTML =
isPreviewingFromAdmin && isAdminUnlocked()
? `<i class="fa-solid fa-eye text-[10px]"></i> Admin Preview (${formatDisplayDate(viewDate)})`
: `<i class="fa-solid fa-calendar-day text-[10px]"></i> दैनिक पोर्टल`;
const slotBadgeEl = document.getElementById("client-slot-badge");
if (slotBadgeEl) slotBadgeEl.textContent = `#${leader.number}`;
const securityPillEl = document.getElementById("client-security-pill");
if (securityPillEl) { const hasPw = Boolean(getExpectedLeaderPasswordHash(leader));
securityPillEl.innerHTML = isPreviewingFromAdmin && isAdminUnlocked()
? `<i class="fa-solid fa-calendar-days text-cyan-400 mr-1"></i> ${escapeHtml(formatDisplayDate(viewDate))} Preview`
: hasPw
? `<i class="fa-solid fa-shield-halved text-emerald-400 mr-1"></i> सुरक्षित`
: `<i class="fa-solid fa-calendar-check text-emerald-400 mr-1"></i> केवल आज के लिए`;
}
const pkgPillEl = document.getElementById("client-leader-package-pill");
if (pkgPillEl) { const pkgTitle = (leader.billMeta && leader.billMeta.service) || DEFAULT_BILL_PACKAGE;
pkgPillEl.innerHTML = `<i class="fa-solid fa-crown text-amber-400"></i> <span>${escapeHtml(pkgTitle)}</span>`;
}
document.getElementById("client-leader-name").textContent = getLeaderDisplayNameForDate(leader, viewDate);
const clientPhoneEl = document.getElementById("client-leader-phone");
if (clientPhoneEl) { clientPhoneEl.textContent = "";
clientPhoneEl.classList.add("hidden");
}
const addrEl = document.getElementById("client-leader-address");
if (addrEl) {
if (String(leader.address || "").trim()) {
addrEl.innerHTML = `<i class="fa-solid fa-location-dot mr-1.5 text-cyan-400"></i>${escapeHtml(leader.address)}`;
addrEl.classList.remove("hidden");
} else { addrEl.classList.add("hidden");
}
}
document.getElementById("client-today-date-box").textContent = formatDisplayDate(viewDate);
const allTodayPosters = getStrictPostersForDate(viewDate, false);
const hasRealTodayPosters = allTodayPosters.length > 0;
const p1StrictClient = getLeaderPngForDateStrict(leader, "png1", viewDate);
const p2StrictClient = getLeaderPngForDateStrict(leader, "png2", viewDate);
const showPosterFramesArea = true;
const clientQualityBar = document.getElementById("client-quality-bar");
if (clientQualityBar) { clientQualityBar.classList.toggle("hidden", !showPosterFramesArea);
}
if (framesEl) { framesEl.classList.toggle("hidden", !showPosterFramesArea);
}
const todaysPosters = getStrictlyCurrentDatePosters(viewDate);
if (!isPreviewingFromAdmin && activeClientLinkToken) {
const photoPreviewHint = resolveClientPreviewPhotoSrc(leader, activeClientLinkToken, getDisplayPosterSrc(todaysPosters[0]));
if (photoPreviewHint) saveClientPhotoHintForToken(activeClientLinkToken, photoPreviewHint);
updateClientLoadingWelcome(leader, activeClientLinkToken, photoPreviewHint);
}
const navHiddenClass = todaysPosters.length > 1 ? "" : "hidden";
if (showPosterFramesArea) { document.getElementById("client-frames-container").innerHTML = ["png1", "png2",] .map((slotKey, idx) => { const pStrictSlot = idx === 0 ? p1StrictClient : p2StrictClient;
const pngData = pStrictSlot.data;
const pngId = pStrictSlot.id;
const pngReady = isLoadedAssetValue(pngData);
const pngPending = !pngReady && (pngData === "__ASSET_REF__" || pngData === "__LOCAL_ASSET__" || Boolean(pngId && !(appState.deletedAssetIds || []).includes(pngId)));
const pngSrc = pngReady ? getRenderSrc(pngData) : "";
const cFrameIdx = getFrameSlideIndex(todaysPosters.length, slotKey);
const cPoster = todaysPosters[cFrameIdx] || todaysPosters[0];
const cPosterSrc = getDisplayPosterSrc(cPoster);
return `
<div class="glass-card osca-frame-card ${idx === 0 ? "osca-stagger-2" : "osca-stagger-3"} rounded-2xl shadow-xl border border-cyan-500/30 bg-gradient-to-b from-slate-900/95 via-[#0b1326] to-slate-950 p-2 sm:p-4 flex flex-col min-w-0"><div class="flex items-center justify-between mb-1.5 sm:mb-3 gap-1"><span class="font-display font-extrabold text-[11px] sm:text-sm text-white flex items-center gap-1 truncate"><span class="w-2 h-2 rounded-full shrink-0 ${pngReady ? "bg-emerald-400" : pngPending ? "bg-sky-400 animate-pulse" : "bg-amber-400"}"></span>
फ्रेम ${idx + 1} </span><div class="flex items-center gap-1 shrink-0"><span class="hidden sm:inline-flex px-2 py-0.5 rounded-full ${pngReady ? "bg-emerald-500/15 border border-emerald-500/30 text-emerald-300" : pngPending ? "bg-sky-500/15 border border-sky-500/30 text-sky-300" : "bg-amber-500/15 border border-amber-500/30 text-amber-300"} text-[10px] font-bold"> ${pngReady ? "तैयार" : pngPending ? "लोड हो रहा..." : "खाली"} </span><span data-frame-slot="${slotKey}" class="slide-counter-badge px-1.5 sm:px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[10px] sm:text-xs font-extrabold"> ${cFrameIdx + 1}/${todaysPosters.length} </span></div></div><div class="relative w-full aspect-4-5 rounded-xl overflow-hidden bg-slate-950 border border-slate-800 shadow-inner select-none"><img src="${cPosterSrc}" draggable="false" decoding="async" referrerpolicy="no-referrer" alt="आज का पोस्टर" data-frame-slot="${slotKey}" class="live-today-poster-img absolute inset-0 w-full h-full object-cover" />${buildLeaderWatermarkOverlayHtml(leader)} ${
pngReady
? `<img src="${pngSrc}" draggable="false" decoding="async" referrerpolicy="no-referrer" onerror="handleLeaderPngLoadError(this, '${leader.id}', '${slotKey}')" alt="लीडर फ्रेम" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
: pngPending
? `<div class="absolute inset-x-2 bottom-2 z-10 rounded-lg bg-sky-950/90 text-white p-1.5 text-center border border-sky-400/30">
<p class="text-[9px] sm:text-[11px] font-bold text-sky-200"><i class="fa-solid fa-rotate fa-spin mr-1"></i> फ्रेम ${idx + 1} लोड हो रहा है...</p>
</div>`
: ""
} <span class="osca-media-shield" oncontextmenu="return false;" ondragstart="return false;"></span><button onclick="manualSlidePoster(-1)" class="slide-nav-btn ${navHiddenClass} absolute left-1 sm:left-2 top-1/2 -translate-y-1/2 z-20 w-6 h-6 sm:w-8 sm:h-8 rounded-full bg-black/65 text-white flex items-center justify-center text-[10px] sm:text-sm"><i class="fa-solid fa-chevron-left"></i></button><button onclick="manualSlidePoster(1)" class="slide-nav-btn ${navHiddenClass} absolute right-1 sm:right-2 top-1/2 -translate-y-1/2 z-20 w-6 h-6 sm:w-8 sm:h-8 rounded-full bg-black/65 text-white flex items-center justify-center text-[10px] sm:text-sm"><i class="fa-solid fa-chevron-right"></i></button></div><div class="mt-2 sm:mt-3 grid grid-cols-1 sm:grid-cols-2 gap-1.5 sm:gap-2"><button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 'hq', enhance: true })" class="app-tap osca-btn-sheen py-2 sm:py-2.5 px-2 sm:px-3 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-400 hover:from-emerald-400 hover:to-cyan-300 text-slate-950 text-[10px] sm:text-xs font-extrabold transition flex items-center justify-center gap-1 shadow"><i class="fa-solid fa-gem"></i> <span>डाउनलोड हाईएस्ट</span> </button><button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 1, enhance: false })" class="app-tap py-1.5 sm:py-2.5 px-2 sm:px-3 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-[10px] sm:text-xs font-bold transition flex items-center justify-center gap-1"><i class="fa-solid fa-download text-cyan-400"></i> <span>डाउनलोड नॉर्मल</span> </button></div></div>
`;
})
.join("");
} else { framesEl.innerHTML = "";
}
const allSection = document.getElementById("client-all-today-section");
const allGrid = document.getElementById("client-all-today-grid");
const viewMoreWrap = document.getElementById("client-posters-view-more-wrap");
const viewMoreBtn = document.getElementById("client-posters-view-more-btn");
const subTextEl = document.getElementById("client-posters-subtext");
const readyPosters = allTodayPosters.filter((p) => Boolean(getDisplayPosterSrc(p)));
if (allTodayPosters.length > 0) { allSection.classList.remove("hidden");
const activePosterObj = todaysPosters[slideIndex % todaysPosters.length];
const activePosterId = activePosterObj ? activePosterObj.id : "";
const totalCount = allTodayPosters.length;
const effectiveLimit = clientPosterShowAll ? totalCount : clientVisiblePosterLimit;
const hasMore = totalCount > CLIENT_FRONT_POSTER_LIMIT;
const visiblePosters = allTodayPosters.slice(0, effectiveLimit);
const missingClientThumbs = [];
document.getElementById("client-today-count-pill").textContent =
visiblePosters.length < totalCount
? `${totalCount} में से ${visiblePosters.length} पोस्टर`
: isPreviewingFromAdmin && isAdminUnlocked()
? `${formatDisplayDate(viewDate)} के ${totalCount} पोस्टर`
: `आज के ${totalCount} पोस्टर`;
if (subTextEl) {
const viewDateLabel = formatDisplayDate(viewDate);
subTextEl.textContent =
visiblePosters.length < totalCount
? `${viewDateLabel} के ${visiblePosters.length} पोस्टर दिख रहे हैं। किसी भी पोस्टर पर क्लिक करें — वह ऊपर फ्रेम में दिखेगा और वहीं से डाउनलोड होगा।`
: `${isPreviewingFromAdmin && isAdminUnlocked() ? `प्रीव्यू दिनांक (${viewDateLabel})` : `केवल आज (${viewDateLabel})`} के पोस्टर। किसी भी पोस्टर पर क्लिक करें — वह ऊपर फ्रेम में दिखेगा और वहीं से डाउनलोड होगा।`;
}
if (viewMoreWrap && viewMoreBtn) { if (hasMore) { const remaining = totalCount - visiblePosters.length;
viewMoreWrap.classList.remove("hidden");
viewMoreBtn.innerHTML =
remaining <= 0
? `<i class="fa-solid fa-chevron-up"></i> <span>कम पोस्टर दिखाएं (शीर्ष 10)</span>`
: `<i class="fa-solid fa-images"></i> <span>अगले ${Math.min(12, remaining)} पोस्टर देखें (+${remaining} और)</span>`;
} else { viewMoreWrap.classList.add("hidden");
}
}
const frame1Src = isLoadedAssetValue(p1StrictClient.data)
? getRenderSrc(p1StrictClient.data)
: "";
allGrid.innerHTML = visiblePosters
.map((p, pIdx) => { const dispSrc = getDisplayPosterSrc(p);
if (!dispSrc && appState.gdriveUrl) missingClientThumbs.push(p);
const isCurrent = p.id === activePosterId;
return `
<button type="button" onclick="selectClientTodayPoster(${pIdx}, '${escapeHtml(p.id)}')" title="ऊपर फ्रेम में पोस्टर #${pIdx + 1} देखें व डाउनलोड करें" class="photo-grid-card osca-poster-tile w-full text-left cursor-pointer rounded-xl border ${isCurrent ? "border-cyan-400 ring-2 ring-cyan-400/60 bg-slate-900 shadow-lg shadow-cyan-500/15" : "border-slate-800 bg-slate-900/75 hover:border-cyan-400/70"} p-2 flex flex-col gap-1.5 transition"><span class="w-full flex items-center justify-between text-[11px] font-bold text-slate-200"><span>#${pIdx + 1}${isCurrent ? " • फ्रेम में" : ""}</span><span class="text-cyan-300 text-[10px]">${formatDisplayDate(viewDate)}</span></span><span class="relative block w-full aspect-4-5 rounded-lg overflow-hidden bg-slate-950 border border-slate-700 transition"> ${
dispSrc
? `<img src="${dispSrc}" draggable="false" loading="lazy" decoding="async" referrerpolicy="no-referrer" alt="पोस्टर ${pIdx + 1}" class="w-full h-full object-cover" />`
: `<span class="w-full h-full flex items-center justify-center bg-slate-800 text-slate-400 text-[10px] font-bold animate-pulse">लोड हो रहा है...</span>`
}
${buildLeaderWatermarkOverlayHtml(leader, "poster")}
${frame1Src ? `<img src="${frame1Src}" draggable="false" loading="lazy" decoding="async" referrerpolicy="no-referrer" onerror="handleLeaderPngLoadError(this, '${leader.id}', 'png1')" alt="फ्रेम 1" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />` : ""}
<span class="osca-media-shield cursor-pointer" oncontextmenu="return false;" ondragstart="return false;"></span>
</span></button>
`;
})
.join("");
if (missingClientThumbs.length > 0 && appState.gdriveUrl) { hydrateVisiblePosterThumbnails(missingClientThumbs, () => { if (activeClientLeaderId === leader.id) { enterClientSharedView(leader.id, { preserveScroll: true });
}
});
}
} else { allSection.classList.add("hidden");
if (viewMoreWrap) viewMoreWrap.classList.add("hidden");
}
// Update Top Live Content Stats Strip (Hindi)
const statPostersEl = document.getElementById("client-stat-posters");
if (statPostersEl) {
statPostersEl.textContent = `${allTodayPosters.length || readyPosters.length} तैयार`;
}
const statFramesEl = document.getElementById("client-stat-frames");
if (statFramesEl) { const readyFrameCount = (isLoadedAssetValue(p1StrictClient.data) ? 1 : 0) + (isLoadedAssetValue(p2StrictClient.data) ? 1 : 0);
statFramesEl.textContent = readyFrameCount === 2 ? "2/2 तैयार" : readyFrameCount === 1 ? "1/2 तैयार" : "प्रतीक्षारत";
}
syncAutoSlideButtonsUI();
syncDownloadQualityControlsUI();
if (appState.gdriveUrl) { hydrateSingleLeaderOnDemand(leader.id);
}
scheduleDeferredOscaWebsiteLoad(!options.preserveScroll);
if (!options.preserveScroll) { window.scrollTo({ top: 0, behavior: "smooth" });
}
}
function applyAdminDirectoryToolbarMode(readOnlyFlag) { isLeaderDirectoryReadOnly = Boolean(readOnlyFlag);
const calendarSec = document.getElementById("calendar-section");
if (calendarSec)
calendarSec.classList.toggle("hidden", isLeaderDirectoryReadOnly);
const bottomBatchFooter = document.getElementById("bottom-batch-footer");
if (bottomBatchFooter) bottomBatchFooter.classList.toggle("hidden", isLeaderDirectoryReadOnly);
document.querySelectorAll(".admin-only-quality-btn, .admin-edit-btn").forEach((el) => { el.classList.toggle("hidden", isLeaderDirectoryReadOnly);
});
const dirTitle = document.getElementById("leaders-dir-title");
if (dirTitle) {
dirTitle.textContent = isLeaderDirectoryReadOnly
? `Leader View — Current Day Only (${formatDisplayDate(liveTodayStr)})`
: "Leaders Directory (#1 – #500)";
}
const dirSub = document.getElementById("leaders-dir-subtitle");
if (dirSub) {
dirSub.textContent = isLeaderDirectoryReadOnly
? `Today's (${formatDisplayDate(liveTodayStr)}) 4:5 Posters (Read-Only).`
: "Upload leader PNGs & share daily poster links.";
}
const searchInp = document.getElementById("bottom-search-input");
if (searchInp) { searchInp.placeholder = isLeaderDirectoryReadOnly ? "Search Leader Name or #1..#500 to jump automatically..." : "Search Leader Name, Phone Number, or #1..#500 to jump automatically...";
}
syncDownloadQualityControlsUI();
}
function activateManagerView() { isPreviewingFromAdmin = false;
adminPreviewDate = "";
activeClientLeaderId = null;
activeClientLinkToken = "";
activeClientVerified = false;
document.documentElement.classList.remove("is-client-link", "client-ready");
const url = new URL(window.location.href);
url.searchParams.delete("l");
url.searchParams.delete("leader");
url.searchParams.delete("view");
window.history.replaceState({}, "", url.toString());
document.getElementById("client-view").classList.add("hidden");
document.getElementById("client-preview-exit").classList.add("hidden");
if (!isAdminUnlocked()) { document.documentElement.classList.add("admin-locked");
return;
}
document.documentElement.classList.remove("admin-locked");
document.getElementById("admin-view").classList.remove("hidden");
document.getElementById("admin-header-controls").classList.remove("hidden");
document.getElementById("bottom-search-bar").classList.remove("hidden");
applyAdminDirectoryToolbarMode(false);
document.getElementById("mode-badge").innerHTML =
`<i class="fa-solid fa-shield-halved text-[10px]"></i> Admin`;
renderLeadersBatch(true, true);
}
function exitClientPreview() { isPreviewingFromAdmin = false;
adminPreviewDate = "";
activateManagerView();
renderCalendar();
}
/*************************************************************************
 * 12. READ-ONLY LEADER VIEW DIRECTORY (?view=leaders)
 *************************************************************************/
function openAllLeadersNewTab() { saveStateToDB();
const url = new URL(getBasePortalUrl());
url.search = "";
url.hash = "";
url.searchParams.set("view", "leaders");
appendCustomGDriveParamIfNeeded(url);
const newWin = window.open(url.toString(), "_blank");
if (!newWin) { window.history.pushState({}, "", url.toString());
activateAllLeadersDirectoryTab();
}
}
function activateAllLeadersDirectoryTab() { if (!isAdminUnlocked()) { document.documentElement.classList.add("admin-locked");
return;
}
if (typeof closeStudioEditor === "function") closeStudioEditor(true);
activeClientLeaderId = null;
activeClientLinkToken = "";
activeClientVerified = false;
document.documentElement.classList.remove("is-client-link", "client-ready", "admin-locked",);
document.getElementById("client-view").classList.add("hidden");
document.getElementById("client-preview-exit").classList.add("hidden");
document.getElementById("admin-view").classList.remove("hidden");
document.getElementById("admin-header-controls").classList.remove("hidden");
document.getElementById("bottom-search-bar").classList.remove("hidden");
applyAdminDirectoryToolbarMode(true);
document.getElementById("mode-badge").innerHTML =
`<i class="fa-solid fa-eye text-[10px]"></i> Leader View (${formatDisplayDate(liveTodayStr)})`;
renderLeadersBatch(true, true);
window.scrollTo({ top: 0, behavior: "smooth" });
}
/*************************************************************************
 * 13. GOOGLE DRIVE MULTI-FILE CLOUD SYNC & CROSS-DEVICE MERGE ENGINE
 *************************************************************************/
function extractGDriveDeploymentKeyId(urlStr) {
const s = String(urlStr || "").trim();
if (!s) return "";
const m = s.match(/\/macros\/s\/([A-Za-z0-9_-]+)\/exec/i);
if (m && m[1]) return m[1].length > 8 ? `...${m[1].slice(-8)}` : m[1];
return isLocalDevHost ? "local-dev" : "custom";
}
function syncGDriveModalUi() {
const modeBadge = document.getElementById("gdrive-endpoint-mode-badge");
const keyBadge = document.getElementById("gdrive-key-id-badge");
const resetBtn = document.getElementById("gdrive-reset-default-btn");
const curUrl = String(appState.gdriveUrl || "").trim();
const defUrl = String(DEFAULT_GDRIVE_URL || "").trim();
const isCustom = Boolean(readCustomGDriveOverride() || (curUrl && defUrl && curUrl !== defUrl));
if (modeBadge) {
if (!curUrl) {
modeBadge.textContent = "Not Connected";
modeBadge.className = "px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-amber-500/15 text-amber-300 border border-amber-500/35";
} else if (isCustom) {
modeBadge.textContent = "Custom Permanent Endpoint Active";
modeBadge.className = "px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/35";
} else {
modeBadge.textContent = "Built-in Default Active";
modeBadge.className = "px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/35";
}
}
if (keyBadge) {
const kid = extractGDriveDeploymentKeyId(curUrl);
if (kid) {
keyBadge.textContent = `Key ID: ${kid}`;
keyBadge.classList.remove("hidden");
} else {
keyBadge.classList.add("hidden");
}
}
if (resetBtn) {
const showReset = Boolean(defUrl && isCustom);
resetBtn.classList.toggle("hidden", !showReset);
}
}
function syncGDriveInputEyeIcon(isVisible) {
const icon = document.getElementById("gdrive-toggle-eye-icon");
if (icon) {
icon.className = isVisible ? "fa-solid fa-eye-slash text-xs" : "fa-solid fa-eye text-xs";
}
}
function toggleGDriveUrlVisibility() {
const inp = document.getElementById("gdrive-url-input");
if (!inp) return;
const showNow = inp.type === "password";
inp.type = showNow ? "text" : "password";
syncGDriveInputEyeIcon(showNow);
}
function prepareChangeGDriveUrl() {
const inp = document.getElementById("gdrive-url-input");
if (!inp) return;
inp.type = "text";
syncGDriveInputEyeIcon(true);
inp.focus();
inp.select();
}
function handleGDriveInputTyping() {
const inp = document.getElementById("gdrive-url-input");
if (!inp) return;
if (!inp.value.trim() && inp.type === "password") {
inp.type = "text";
syncGDriveInputEyeIcon(true);
}
}
function openGDriveModal() {
const inp = document.getElementById("gdrive-url-input");
if (inp) {
inp.value = appState.gdriveUrl || "";
inp.type = appState.gdriveUrl ? "password" : "text";
syncGDriveInputEyeIcon(!appState.gdriveUrl);
}
updateGDriveStatus();
syncGDriveModalUi();
const modal = document.getElementById("gdrive-modal");
modal.classList.remove("hidden");
modal.classList.add("flex");
}
function closeGDriveModal() { const modal = document.getElementById("gdrive-modal");
modal.classList.add("hidden");
modal.classList.remove("flex");
}
function updateGDriveStatus() { const dot = document.getElementById("gdrive-dot");
const statusEl = document.getElementById("gdrive-status-text");
const verAlert = document.getElementById("gdrive-version-alert");
if (appState.gdriveUrl) { const needsUpgrade = remoteApiVersion < 3;
if (dot) { dot.className = needsUpgrade ? "w-2 h-2 rounded-full bg-amber-400 animate-pulse" : "w-2 h-2 rounded-full bg-emerald-400";
}
if (statusEl) {
const isCustom = Boolean(readCustomGDriveOverride() || (DEFAULT_GDRIVE_URL.trim() && appState.gdriveUrl !== DEFAULT_GDRIVE_URL.trim()));
const srcTag = isCustom ? "Custom Permanent URL" : "Built-in Default";
statusEl.textContent = needsUpgrade
? `Status: Connected [${srcTag}] (Apps Script v${remoteApiVersion} • Update to v5 for Unlimited Poster & PNG Cloud Sync)`
: `Status: Connected [${srcTag}] (Apps Script v${remoteApiVersion} • Unlimited Poster & PNG Cloud Sync Active)`;
}
if (verAlert) { verAlert.classList.toggle("hidden", !needsUpgrade);
}
} else { if (dot) dot.className = "w-2 h-2 rounded-full bg-amber-400";
if (statusEl)
statusEl.textContent = "Status: Not connected (Paste your Google Apps Script /exec URL above)";
if (verAlert) verAlert.classList.add("hidden");
}
syncGDriveModalUi();
}
async function verifyGDriveEndpointReachable(urlStr) {
const t0 = Date.now();
const pingRes = await fetchJsonWithTimeout(`${urlStr}?action=ping&t=${Date.now()}`, { cache: "no-store", retries: 1 }, 9000);
if (!pingRes || typeof pingRes !== "object") return { ok: false, pingRes: null, ms: Date.now() - t0 };
const validOk = Boolean(pingRes.ok || pingRes.apiVersion || pingRes.postersByDate || pingRes.leaders);
return { ok: validOk, pingRes, ms: Date.now() - t0 };
}
async function pushEndpointRedirectPointer(oldUrl, targetUrl) {
const cleanOld = String(oldUrl || "").trim();
const cleanTarget = String(targetUrl || "").trim();
if (!cleanOld || cleanOld === cleanTarget || !isValidGDriveEndpointUrl(cleanOld)) return false;
try {
const res = await fetch(cleanOld, {
method: "POST",
headers: { "Content-Type": "text/plain;charset=utf-8" },
body: JSON.stringify({ action: "setEndpointRedirect", targetUrl: cleanTarget, updatedAt: Date.now() }),
keepalive: true,
});
return Boolean(res && res.ok);
} catch (_) { return false; }
}
async function testGDriveEndpointConnection() {
const inp = document.getElementById("gdrive-url-input");
const rawVal = String(inp ? inp.value : appState.gdriveUrl || "").trim();
if (!rawVal) {
showToast("Please enter a Google Apps Script /exec URL to test.", "error");
return false;
}
if (/script\.google\.com\/.*\/dev(?:[/?#]|$)/i.test(rawVal)) {
showToast("Use the deployed /exec URL (not /dev test URL).", "error");
return false;
}
if (!isValidGDriveEndpointUrl(rawVal)) {
showToast("Invalid URL! It must be a Google Apps Script Web App URL ending with /exec.", "error");
return false;
}
const statusEl = document.getElementById("gdrive-status-text");
if (statusEl) statusEl.textContent = "Testing Google Apps Script endpoint...";
const check = await verifyGDriveEndpointReachable(rawVal);
if (!check.ok) {
updateGDriveStatus();
showToast("Connection failed! Check Web App deployment: Execute as Me, Who has access = Anyone.", "error");
return false;
}
if (statusEl) statusEl.textContent = `Test Passed! Connected to Apps Script v${Number(check.pingRes?.apiVersion || 1)} in ${check.ms}ms.`;
showToast(`Endpoint reachable! Apps Script v${Number(check.pingRes?.apiVersion || 1)} (${check.ms}ms)`, "success");
return true;
}
async function applyPermanentGDriveUrlSwitch(newUrl, options = {}) {
const val = String(newUrl || "").trim();
const prevUrl = String(appState.gdriveUrl || "").trim();
const defUrl = String(DEFAULT_GDRIVE_URL || "").trim();
const isResetToDef = Boolean(options.isReset || (defUrl && val === defUrl));
if (!val && !isResetToDef) {
writeCustomGDriveOverride("");
appState.gdriveUrl = "";
localStorage.removeItem("osca_gdrive_url");
await saveStateToDB();
updateGDriveStatus();
showToast("Google Drive URL cleared.", "info");
return true;
}
const changed = val !== prevUrl;
if (isResetToDef) {
writeCustomGDriveOverride("");
} else {
writeCustomGDriveOverride(val);
}
appState.gdriveUrl = val;
localStorage.setItem("osca_gdrive_url", val);
try { localStorage.setItem(BUILTIN_GDRIVE_REV_LS_KEY, BUILTIN_GDRIVE_REV); } catch (_) {}
if (changed) {
syncedAssetIds.clear();
const redirTasks = [];
if (prevUrl && prevUrl !== val) redirTasks.push(pushEndpointRedirectPointer(prevUrl, isResetToDef ? "" : val));
if (defUrl && defUrl !== val && defUrl !== prevUrl) redirTasks.push(pushEndpointRedirectPointer(defUrl, isResetToDef ? "" : val));
if (isResetToDef && defUrl) redirTasks.push(pushEndpointRedirectPointer(defUrl, ""));
if (redirTasks.length > 0) {
await Promise.race([Promise.allSettled(redirTasks), new Promise((r) => setTimeout(r, 1800))]);
}
}
const inp = document.getElementById("gdrive-url-input");
if (inp) {
inp.value = val;
inp.type = val ? "password" : "text";
syncGDriveInputEyeIcon(!val);
}
await saveStateToDB();
updateGDriveStatus();
await loadFromGoogleDrive(false);
await syncNowToCloud(false, changed);
showToast(
isResetToDef
? "Reverted to Built-in Google Apps Script endpoint & synced!"
: "Google Apps Script URL permanently changed & synced across all links!",
"success",
);
return true;
}
async function saveGDriveUrl() {
const inp = document.getElementById("gdrive-url-input");
const val = String(inp ? inp.value : "").trim();
if (!val) {
if (!isLocalDevHost && DEFAULT_GDRIVE_URL.trim()) {
showToast("Please paste a valid /exec URL, or click Reset to Default.", "error");
return false;
}
return await applyPermanentGDriveUrlSwitch("");
}
if (/script\.google\.com\/.*\/dev(?:[/?#]|$)/i.test(val)) {
showToast("Please paste the deployed Web App URL ending in /exec (not /dev).", "error");
return false;
}
if (!isValidGDriveEndpointUrl(val)) {
showToast("Please paste a valid Google Apps Script Web App URL ending with /exec.", "error");
return false;
}
const prevUrl = String(appState.gdriveUrl || "").trim();
if (val !== prevUrl) {
const statusEl = document.getElementById("gdrive-status-text");
if (statusEl) statusEl.textContent = "Verifying new Apps Script endpoint before switching...";
const pingCheck = await verifyGDriveEndpointReachable(val);
if (!pingCheck.ok) {
updateGDriveStatus();
showToast("Cannot connect to new Apps Script URL (check Anyone access & /exec URL). Previous endpoint kept safe.", "error");
return false;
}
if (pingCheck.pingRes?.apiVersion) setRemoteApiVersion(pingCheck.pingRes.apiVersion);
}
return await applyPermanentGDriveUrlSwitch(val);
}
async function resetGDriveUrlToDefault() {
const defUrl = String(DEFAULT_GDRIVE_URL || "").trim();
if (!defUrl) {
showToast("Built-in default endpoint is only configured for production domain.", "info");
return false;
}
return await applyPermanentGDriveUrlSwitch(defUrl, { isReset: true });
}
function applyEndpointRedirectLocally(nextUrl) {
const cleanNext = String(nextUrl || "").trim();
if (!isValidGDriveEndpointUrl(cleanNext)) return false;
const defUrl = String(DEFAULT_GDRIVE_URL || "").trim();
if (defUrl && cleanNext === defUrl) writeCustomGDriveOverride("");
else if (!isLocalDevHost || readCustomGDriveOverride()) writeCustomGDriveOverride(cleanNext);
appState.gdriveUrl = cleanNext;
try { localStorage.setItem("osca_gdrive_url", cleanNext); } catch (_) {}
updateGDriveStatus();
return true;
}
async function fetchEndpointJsonWithRedirect(buildUrlFn, options = {}, timeoutMs = DRIVE_FETCH_TIMEOUT_MS, maxHops = 2) {
for (let hop = 0; hop <= maxHops; hop++) {
const baseUrl = String(appState.gdriveUrl || "").trim();
if (!baseUrl) return null;
const reqUrl = buildUrlFn(baseUrl);
const data = await fetchJsonWithTimeout(reqUrl, options, timeoutMs);
if (data && data.redirectGdriveUrl && isValidGDriveEndpointUrl(data.redirectGdriveUrl)) {
const nextUrl = String(data.redirectGdriveUrl).trim();
if (nextUrl && nextUrl !== baseUrl) {
applyEndpointRedirectLocally(nextUrl);
continue;
}
}
return data;
}
return null;
}
function copyCrossDeviceAdminLink() { if (!appState.gdriveUrl) { showToast("Please connect your Google Apps Script URL first.", "error");
return;
}
const url = new URL(getBasePortalUrl());
url.search = "";
url.hash = "";
url.searchParams.set("gdrive", appState.gdriveUrl);
const tempInput = document.createElement("input");
tempInput.value = url.toString();
document.body.appendChild(tempInput);
tempInput.select();
document.execCommand("copy");
tempInput.remove();
showToast("Cross-Device Link copied! Open once on your other device.", "success",);
}
function copyAppsScriptCode() { const el = document.getElementById("apps-script-code");
el.select();
document.execCommand("copy");
showToast("Google Apps Script code copied!", "success");
}
let lastCloudPullAt = 0;
async function fetchJsonWithTimeout(url, options = {}, timeoutMs = DRIVE_FETCH_TIMEOUT_MS,) {
const maxTries = Math.max(1, Number(options.retries ?? 1));
const fetchOpts = { ...options };
delete fetchOpts.retries;
for (let attempt = 1; attempt <= maxTries; attempt++) {
const controller = new AbortController();
const timer = setTimeout(() => controller.abort(), timeoutMs);
try {
const res = await fetch(url, { ...fetchOpts, signal: controller.signal });
if (res.status === 403 || res.status === 404) return null;
if (!res.ok) {
if (attempt === maxTries) return null;
await new Promise((r) => setTimeout(r, 250 * attempt));
continue;
}
const data = await res.json();
if (data && data.apiVersion) setRemoteApiVersion(data.apiVersion);
return data;
} catch (err) {
if (attempt === maxTries) return null;
await new Promise((r) => setTimeout(r, 280 * attempt));
} finally {
clearTimeout(timer);
}
}
return null;
}
async function postToDriveWithRetry(payloadObj, retries = 3) { const bodyStr = JSON.stringify(payloadObj);
const timeoutMs = Math.min(65000, Math.max(25000, Math.round((bodyStr.length / 100000) * 1500)),);
for (let attempt = 1; attempt <= retries; attempt++) { const controller = new AbortController();
const timer = setTimeout(() => controller.abort(), timeoutMs);
try { const res = await fetch(appState.gdriveUrl, { method: "POST", redirect: "follow", headers: { "Content-Type": "text/plain;charset=utf-8" }, body: bodyStr, signal: controller.signal, });
if (!res.ok) {
throw new Error(`HTTP ${res.status}`);
}
const txt = await res.text().catch(() => "");
if (txt) { try { const parsed = JSON.parse(txt);
if (parsed && parsed.apiVersion) { setRemoteApiVersion(parsed.apiVersion); updateGDriveStatus(); }
if (parsed && parsed.status === "error") { throw new Error(parsed.message || "Apps Script returned error"); }
if (parsed && parsed.status === "ignored" && (payloadObj.action === "saveAssetChunk" || payloadObj.action === "finalizeAssetChunks")) { throw new Error("Apps Script needs v5 deployment for chunked sync");
}
} catch (parseErr) { if (parseErr && parseErr.message && parseErr.message !== "Unexpected token" && txt.trim().startsWith("{")) { throw parseErr; }
}
}
return true;
} catch (err) {
if (attempt === retries) {
// Legacy proxy/network fallback only when online and non-HTTP CORS opaque block occurs
if (typeof navigator !== "undefined" && navigator.onLine !== false && err && err.name !== "AbortError" && !/^HTTP \d+/.test(err.message || "")
) { const fbCtrl = new AbortController();
const fbTimer = setTimeout(() => fbCtrl.abort(), timeoutMs);
try { await fetch(appState.gdriveUrl, { method: "POST", mode: "no-cors", headers: { "Content-Type": "text/plain;charset=utf-8" }, body: bodyStr, signal: fbCtrl.signal, });
return true;
} catch (_) { throw err;
} finally { clearTimeout(fbTimer);
}
}
throw err;
}
await new Promise((r) => setTimeout(r, 500 * attempt));
} finally { clearTimeout(timer);
}
}
return false;
}
function isUploadableMediaData(val) { return Boolean(val && typeof val === "string" && (val.startsWith("data:") || isBlobRefValue(val)));
}
function canUploadMediaWithApi(rawVal, allowChunkMode = remoteApiVersion >= 3) { if (allowChunkMode) return true;
	if (!rawVal || isBlobRefValue(rawVal)) return false;
	return rawVal.length <= 8500000;
}
function buildCompactStatePayload(forceUploadAll = false, allowChunkMode = remoteApiVersion >= 3) { const todayUnsynced = [];
const leaderUnsynced = [];
const otherDateUnsynced = [];
const seenUploadIds = new Set();
const compactPostersByDate = {};
const delSet = new Set(appState.deletedAssetIds || []);
let droppedOversizedAssets = 0;
const sortedDateKeys = Object.keys(appState.postersByDate).sort((a, b) => { if (a === liveTodayStr) return -1;
if (b === liveTodayStr) return 1;
return a.localeCompare(b);
});
sortedDateKeys.forEach((dateKey) => { const targetQueue = dateKey === liveTodayStr ? todayUnsynced : otherDateUnsynced;
const list = (appState.postersByDate[dateKey] || [])
.filter((p) => p && p.id && !delSet.has(p.id))
.map((p) => { if (p && isUploadableMediaData(p.dataUrl)) { if (!canUploadMediaWithApi(p.dataUrl, allowChunkMode)) { droppedOversizedAssets += 1; return null; }
	if ((forceUploadAll || !syncedAssetIds.has(p.id)) && !seenUploadIds.has(p.id)) { targetQueue.push({ assetId: p.id, dataUrl: p.dataUrl, mime: p.type || "image/jpeg", thumbDataUrl: p.thumbDataUrl || thumbMemoryCache.get(p.id) || "", });
	seenUploadIds.add(p.id);
	}
	return { id: p.id, name: p.name, dateKey: p.dateKey || dateKey, uploadedAt: p.uploadedAt || Date.now(), isAssetRef: true, };
}
return p;
}).filter(Boolean);
if (list.length > 0) compactPostersByDate[dateKey] = list;
});
// Sort strictly by leader number (#1, #2, #3...) and queue PNG 1 + PNG 2 together per leader
const orderedLeaders = [...appState.leaders]
.filter(Boolean)
.sort((a, b) => (a.number || 0) - (b.number || 0),);
const compactLeaders = orderedLeaders.map((l) => { const compactPngsByDate = {};
if (l.pngsByDate && typeof l.pngsByDate === "object") { Object.keys(l.pngsByDate).forEach((rawDk) => { const dk = normalizeDateKey(rawDk);
const sb = l.pngsByDate[rawDk];
if (!dk || !sb || typeof sb !== "object") return;
const outB = {};
let hasAny = false;
LEADER_PNG_SLOTS.forEach((pk) => {
const idKey = `${pk}Id`;
if (sb[`${pk}Cleared`] === true) {
outB[pk] = null;
outB[idKey] = null;
outB[`${pk}Date`] = "";
outB[`${pk}Cleared`] = true;
hasAny = true;
return;
}
const aid = sb[idKey] || null;
if (aid && delSet.has(aid)) return;
const val = sb[pk];
if (val && typeof val === "string" && isUploadableMediaData(val)) {
const finalId = aid || `${pk}_${l.id}_${dk}_${Date.now()}`;
if (canUploadMediaWithApi(val, allowChunkMode)) { if ((forceUploadAll || !syncedAssetIds.has(finalId)) && !seenUploadIds.has(finalId)) { leaderUnsynced.push({ assetId: finalId, dataUrl: val, mime: "image/png" });
	seenUploadIds.add(finalId);
	}
	outB[pk] = "__ASSET_REF__";
	outB[idKey] = finalId;
	outB[`${pk}Date`] = sb[`${pk}Date`] || dk;
	if (sb[`${pk}Name`]) outB[`${pk}Name`] = sb[`${pk}Name`];
	hasAny = true;
} else { droppedOversizedAssets += 1; }
} else if (val || aid) { outB[pk] = val || null;
outB[idKey] = aid;
outB[`${pk}Date`] = sb[`${pk}Date`] || dk;
if (sb[`${pk}Name`]) outB[`${pk}Name`] = sb[`${pk}Name`];
hasAny = true;
}
});
if (hasAny) compactPngsByDate[dk] = outB;
});
}
const cleanNamesByDate = serializeLeaderNamesForStorage(l);
const copy = {
id: l.id,
number: l.number,
name: l.name,
nameDate: l.nameDate || "",
namesByDate: cleanNamesByDate,
lastLinkedName: l.lastLinkedName || "",
phone: l.phone,
address: l.address || "",
portalPassword: l.portalPassword || "",
portalPasswordHash:
l.portalPasswordHash ||
(l.portalPassword ? sha256Hex(l.portalPassword) : ""), shareSecret: l.shareSecret || "", shareSalt: l.shareSalt || "", customShareLink: l.customShareLink || "", png1: l.png1, png1Id: l.png1Id, png1Date: l.png1Date || "", png1Name: l.png1Name || "", png1WipedAt: Number(l.png1WipedAt) || 0, png2: l.png2, png2Id: l.png2Id, png2Date: l.png2Date || "", png2Name: l.png2Name || "", png2WipedAt: Number(l.png2WipedAt) || 0, pngsByDate: compactPngsByDate, watermark: normalizeLeaderWatermark(l.watermark) || null, bill: l.bill, billMeta: l.billMeta || null, isDeleted: false, deletedAt: 0, updatedAt: l.updatedAt || 0, };
LEADER_PNG_SLOTS.forEach((pk) => {
if (copy[pk] && isUploadableMediaData(copy[pk])) {
const aid = copy[`${pk}Id`] || `${pk}_${copy.id}`;
copy[`${pk}Id`] = aid;
if (canUploadMediaWithApi(copy[pk], allowChunkMode)) { if ((forceUploadAll || !syncedAssetIds.has(aid)) && !seenUploadIds.has(aid)) { leaderUnsynced.push({ assetId: aid, dataUrl: copy[pk], mime: "image/png" });
	seenUploadIds.add(aid);
	}
	copy[pk] = "__ASSET_REF__";
} else { droppedOversizedAssets += 1; copy[pk] = null; copy[`${pk}Id`] = null; }
}
});
if (copy.bill && copy.bill.dataUrl && copy.bill.dataUrl.startsWith("data:")
) {
const aid = copy.bill.id || `bill_${copy.id}`;
if ((forceUploadAll || !syncedAssetIds.has(aid)) && !seenUploadIds.has(aid)
) { leaderUnsynced.push({ assetId: aid, dataUrl: copy.bill.dataUrl });
seenUploadIds.add(aid);
}
copy.bill = { id: aid, name: copy.bill.name, type: copy.bill.type, isAssetRef: true, };
}
return copy;
});
const unsyncedAssets = [...todayUnsynced, ...leaderUnsynced, ...otherDateUnsynced,];
return { compactPostersByDate, compactLeaders, unsyncedAssets, droppedOversizedAssets, };
}
function buildAssetUploadBatches(assets, maxAssetsPerBatch = 3, maxBytesPerBatch = 3500000,) { const batches = [];
let current = [];
let currentBytes = 0;
for (const asset of assets) { const size = (asset.dataUrl || "").length;
if (current.length > 0 && (current.length >= maxAssetsPerBatch || currentBytes + size > maxBytesPerBatch)
) { batches.push(current);
current = [];
currentBytes = 0;
}
current.push(asset);
currentBytes += size;
}
if (current.length > 0) batches.push(current);
return batches;
}
/**
 * Pulls remote state first so phone & laptop uploads merge cleanly,
 * then pushes any new local uploads to Google Drive in #1 -> #2 -> #3 order.
 */
async function manualFullCloudRefreshAndSync() { if (!appState.gdriveUrl) { openGDriveModal();
showToast("Paste your Google Apps Script /exec URL to connect Phone & Laptop.", "info",);
return;
}
showToast("Syncing between Phone, Laptop & Google Drive...", "info");
await loadFromGoogleDrive(false);
await syncNowToCloud(false);
}
function mergeLeaderDateMapsForSync(targetLeader, fallbackLeader, deletedSet) { let rescued = false;
const mergedNames = mergeLeaderNamesMaps(serializeLeaderNamesForStorage(targetLeader), serializeLeaderNamesForStorage(fallbackLeader), true);
if (Object.keys(mergedNames).length > 0) { const prevNamesJson = JSON.stringify(targetLeader.namesByDate || {});
targetLeader.namesByDate = mergedNames;
refreshLeaderTopLevelName(targetLeader);
if (JSON.stringify(mergedNames) !== prevNamesJson) rescued = true;
}
const pngDates = new Set([...Object.keys(targetLeader?.pngsByDate || {}), ...Object.keys(fallbackLeader?.pngsByDate || {}),]);
if (pngDates.size > 0) { targetLeader.pngsByDate = targetLeader.pngsByDate && typeof targetLeader.pngsByDate === "object" ? { ...targetLeader.pngsByDate }
: {};
const fbUpdatedAt = Number(fallbackLeader?.updatedAt) || 0;
pngDates.forEach((rawDk) => { const dk = normalizeDateKey(rawDk);
if (!dk) return;
const cur = targetLeader.pngsByDate[dk] && typeof targetLeader.pngsByDate[dk] === "object" ? { ...targetLeader.pngsByDate[dk] }
: targetLeader.pngsByDate[rawDk] && typeof targetLeader.pngsByDate[rawDk] === "object" ? { ...targetLeader.pngsByDate[rawDk] }
: {};
const fb = fallbackLeader?.pngsByDate?.[dk] || fallbackLeader?.pngsByDate?.[rawDk] || null;
LEADER_PNG_SLOTS.forEach((pk) => {
const idKey = `${pk}Id`;
const targetWiped = (Number(targetLeader?.[`${pk}WipedAt`]) || 0) > fbUpdatedAt;
if (targetWiped) {
cur[pk] = null;
cur[idKey] = null;
cur[`${pk}Date`] = "";
delete cur[`${pk}Cleared`];
return;
}
if (cur[`${pk}Cleared`] === true) {
cur[pk] = null;
cur[idKey] = null;
cur[`${pk}Date`] = "";
cur[`${pk}Cleared`] = true;
return;
}
if (cur[idKey] && deletedSet.has(cur[idKey])) { cur[pk] = null;
cur[idKey] = null;
}
// If targetLeader replaced the global asset for this slot with a different ID, don't merge stale fallback overrides
const replacedGlobalSlot = Boolean(targetLeader?.[idKey] && fallbackLeader?.[idKey] && targetLeader[idKey] !== fallbackLeader[idKey]);
if (replacedGlobalSlot) return;
if (!cur[pk] && fb && fb[`${pk}Cleared`] !== true && fb[pk] && (!fb[idKey] || !deletedSet.has(fb[idKey]))
) { cur[pk] = fb[pk];
cur[idKey] = fb[idKey] || cur[idKey] || null;
if (fb[`${pk}Date`]) cur[`${pk}Date`] = fb[`${pk}Date`];
if (fb[`${pk}Name`] && !cur[`${pk}Name`]) cur[`${pk}Name`] = fb[`${pk}Name`];
rescued = true;
}
});
if (Object.keys(cur).length > 0) targetLeader.pngsByDate[dk] = cur;
});
}
return rescued;
}
async function uploadLargeAssetToDriveChunks(assetId, dataOrBlob, meta = {}, onChunkProgress = null,) { if (!assetId || !dataOrBlob || !appState.gdriveUrl) return false;
let blob = typeof Blob !== "undefined" && dataOrBlob instanceof Blob ? dataOrBlob : null;
if (!blob && isBlobRefValue(dataOrBlob)) { blob = await resolveAssetBlob(assetId, dataOrBlob);
}
if (blob) {
const BIN_CHUNK = 2400000; // divisible by 3 -> clean zero-padding intermediate base64 chunks
const totalChunks = Math.max(1, Math.ceil(blob.size / BIN_CHUNK));
const mime = meta.mime || blob.type || "image/png";
const header = `data:${mime};base64,`;
const totalLength = header.length + Math.ceil(blob.size / 3) * 4;
const indices = Array.from({ length: totalChunks }, (_, i) => i);
let doneChunks = 0;
await runWithConcurrency(indices, 2, async (ci) => { const start = ci * BIN_CHUNK;
const end = Math.min(blob.size, start + BIN_CHUNK);
const buf = await blob.slice(start, end).arrayBuffer();
const b64 = arrayBufferToBase64(buf);
const chunkData = ci === 0 ? header + b64 : b64;
await postToDriveWithRetry({ action: "saveAssetChunk", assetId, chunk: ci, chunkData });
doneChunks++;
if (typeof onChunkProgress === "function") onChunkProgress(doneChunks, totalChunks);
});
await postToDriveWithRetry({ action: "finalizeAssetChunks", assetId, totalChunks, totalLength, mime, thumbDataUrl: meta.thumbDataUrl || "" });
return true;
}
const str = String(dataOrBlob || "");
if (!str) return false;
const chunkSize = str.length > 35000000 ? 3600000 : str.length > 10000000 ? 1800000 : 700000;
const totalChunks = Math.ceil(str.length / chunkSize);
const indices = Array.from({ length: totalChunks }, (_, i) => i);
let doneChunks = 0;
await runWithConcurrency(indices, 2, async (ci) => { const chunkData = str.substring(ci * chunkSize, (ci + 1) * chunkSize);
await postToDriveWithRetry({ action: "saveAssetChunk", assetId, chunk: ci, chunkData, });
doneChunks++;
if (typeof onChunkProgress === "function") { onChunkProgress(doneChunks, totalChunks);
}
});
await postToDriveWithRetry({ action: "finalizeAssetChunks", assetId, totalChunks, totalLength: str.length, mime: meta.mime || "image/png", thumbDataUrl: meta.thumbDataUrl || "", });
return true;
}
async function syncNowToCloud(silent = false, forceUploadAll = false) { if (!appState.gdriveUrl) { await saveStateToDB();
if (!silent)
showToast("Saved locally! Connect Google Drive URL to sync across devices.", "info",);
return;
}
if (isSyncingNow) { pendingSyncAfterCurrent = true;
await saveStateToDB();
return;
}
isSyncingNow = true;
setSyncPillVisible(true, "Syncing to Drive...");
const progressEl = document.getElementById("sync-progress-text");
let needsBackgroundPull = false;
try { await saveStateToDB();
// Fast metadata-only pull FIRST so remoteApiVersion & existing Drive deletions/items are known before compacting payload
const remoteState = await fetchJsonWithTimeout(
`${appState.gdriveUrl}?action=getState&metaOnly=1&t=${Date.now()}`,
{ cache: "no-store" }, 25000,);
let pingRes = null;
if (remoteState && remoteState.apiVersion) { setRemoteApiVersion(remoteState.apiVersion);
updateGDriveStatus();
} else {
pingRes = await fetchJsonWithTimeout(`${appState.gdriveUrl}?action=ping&t=${Date.now()}`, { cache: "no-store" }, 8000);
if (pingRes && pingRes.apiVersion) setRemoteApiVersion(pingRes.apiVersion);
updateGDriveStatus();
}
const liveVer = Number((remoteState && remoteState.apiVersion) || (pingRes && pingRes.apiVersion) || 0);
const serverLegacyOnly = liveVer > 0 && liveVer < 3;
let allowChunkMode = !serverLegacyOnly;
let { compactPostersByDate, compactLeaders, unsyncedAssets, droppedOversizedAssets, } = buildCompactStatePayload(forceUploadAll, allowChunkMode);
const deletedSet = new Set([...(appState.deletedAssetIds || []), ...(remoteState && Array.isArray(remoteState.deletedAssetIds)
? remoteState.deletedAssetIds
: []),]);
appState.deletedAssetIds = Array.from(deletedSet).slice(-1500);
const deletedLeaderSet = new Set();
appState.purgedLeaderIds = [];
appState.deletedLeaderIds = [];
try { localStorage.removeItem(PURGED_LEADERS_LS_KEY); } catch (_) {}
if (remoteState && remoteState.postersByDate) { Object.keys(remoteState.postersByDate).forEach((dateKey) => { const localList = (compactPostersByDate[dateKey] || []).filter((p) => p && !deletedSet.has(p.id),);
const seen = new Set(localList.map((p) => p.id));
(remoteState.postersByDate[dateKey] || []).forEach((rItem) => { if (rItem && rItem.id && !seen.has(rItem.id) && !deletedSet.has(rItem.id)
) { localList.push(rItem);
seen.add(rItem.id);
needsBackgroundPull = true;
}
});
if (localList.length > 0) compactPostersByDate[dateKey] = localList;
else delete compactPostersByDate[dateKey];
});
}
if (remoteState && Array.isArray(remoteState.leaders)) { const remoteMap = new Map(remoteState.leaders.map((l) => [l.id, l]));
compactLeaders.forEach((localL, i) => { const remoteL = remoteMap.get(localL.id);
const leaderKey = String(localL.number);
const localDeletedAt = Number(localL.deletedAt) || 0;
const remoteDeletedAt = Number(remoteL?.deletedAt) || 0;
const localUpdated = Number(localL.updatedAt) || 0;
const remoteUpdated = Number(remoteL?.updatedAt) || 0;
// If either side deleted more recently than the newest active edit, keep deleted
const newestDelete = Math.max(localL.isDeleted ? Math.max(localDeletedAt, localUpdated) : 0, remoteL?.isDeleted ? Math.max(remoteDeletedAt, remoteUpdated) : 0,);
const newestActive = Math.max(!localL.isDeleted ? localUpdated : 0, remoteL && !remoteL.isDeleted ? remoteUpdated : 0,);
if (newestDelete > 0 && newestDelete >= newestActive) { deletedLeaderSet.add(leaderKey);
compactLeaders[i] = { id: localL.id, number: localL.number, name: "", phone: "", address: "", portalPassword: "", portalPasswordHash: "", customShareLink: "", png1: null, png1Id: null, png2: null, png2Id: null, bill: null, billMeta: null, isDeleted: true, deletedAt: newestDelete, updatedAt: newestDelete, };
return;
}
if (newestActive > newestDelete) { deletedLeaderSet.delete(leaderKey);
}
if (remoteL && !remoteL.isDeleted && remoteUpdated > localUpdated) { const merged = { ...remoteL, isDeleted: false, deletedAt: 0 };
if (merged.png1Id && deletedSet.has(merged.png1Id)) { merged.png1 = null;
merged.png1Id = null;
}
if (merged.png2Id && deletedSet.has(merged.png2Id)) { merged.png2 = null;
merged.png2Id = null;
}
if (merged.bill && merged.bill.id && deletedSet.has(merged.bill.id)) { merged.bill = null;
}
// Never drop local non-deleted PNG/Media slots or personal data unless remote explicitly wiped the slot more recently
["png1", "png2"].forEach((pk) => {
const idKey = `${pk}Id`;
const wipedRemotely = (Number(merged[`${pk}WipedAt`]) || 0) >= localUpdated;
if (!wipedRemotely && !merged[pk] && localL[pk] && (!localL[idKey] || !deletedSet.has(localL[idKey]))
) { merged[pk] = localL[pk];
merged[idKey] = localL[idKey] || merged[idKey] || null;
if (localL[`${pk}Date`])
merged[`${pk}Date`] = localL[`${pk}Date`];
}
});
if ((!merged.name || isGenericPlaceholderLeaderName(merged.name, merged.number)) && localL.name && !isGenericPlaceholderLeaderName(localL.name, merged.number) && !Object.prototype.hasOwnProperty.call(merged.namesByDate || {}, liveTodayStr)
) { merged.name = localL.name;
}
if (!merged.phone && localL.phone) merged.phone = localL.phone;
if (!merged.address && localL.address)
merged.address = localL.address;
if (!merged.portalPassword && localL.portalPassword)
merged.portalPassword = localL.portalPassword;
if (!merged.portalPasswordHash && localL.portalPasswordHash)
merged.portalPasswordHash = localL.portalPasswordHash;
if (!merged.shareSecret && localL.shareSecret) { merged.shareSecret = localL.shareSecret;
merged.shareSalt = localL.shareSalt || merged.shareSalt || "";
}
if (!merged.billMeta && localL.billMeta)
merged.billMeta = localL.billMeta;
if (!merged.watermark && localL.watermark)
merged.watermark = localL.watermark;
if (!merged.bill && localL.bill && (!localL.bill.id || !deletedSet.has(localL.bill.id))
)
merged.bill = localL.bill;
mergeLeaderDateMapsForSync(merged, localL, deletedSet);
compactLeaders[i] = merged;
needsBackgroundPull = true;
} else if (remoteL && !remoteL.isDeleted) {
// Local is newer (e.g. edited name/phone/bill), but rescue any non-deleted remote PNG/Bill missing locally unless locally wiped
if (!localL.shareSecret && remoteL.shareSecret) { localL.shareSecret = remoteL.shareSecret;
localL.shareSalt = remoteL.shareSalt || "";
}
["png1", "png2"].forEach((pk) => {
const idKey = `${pk}Id`;
const wipedLocally = (Number(localL[`${pk}WipedAt`]) || 0) > remoteUpdated || (Number(localL[`${pk}WipedAt`]) > 0 && !localL[pk] && !localL[idKey]);
if (!wipedLocally && !localL[pk] && !localL[idKey] && remoteL[pk] && (!remoteL[idKey] || !deletedSet.has(remoteL[idKey]))
) { localL[pk] = remoteL[pk];
localL[idKey] = remoteL[idKey] || null;
if (remoteL[`${pk}Date`])
localL[`${pk}Date`] = remoteL[`${pk}Date`];
needsBackgroundPull = true;
}
});
if (!localL.bill && remoteL.bill && (!remoteL.bill.id || !deletedSet.has(remoteL.bill.id))
) { localL.bill = remoteL.bill;
needsBackgroundPull = true;
}
if (mergeLeaderDateMapsForSync(localL, remoteL, deletedSet)) { needsBackgroundPull = true;
}
}
});
}
appState.deletedLeaderIds = [];
appState.purgedLeaderIds = [];
const uploadStatePayloadAndAssets = async (useChunk, curPosters, curLeaders, curAssets) => { const payload = { postersByDate: curPosters, leaders: curLeaders, deletedAssetIds: appState.deletedAssetIds, deletedLeaderIds: appState.deletedLeaderIds, purgedLeaderIds: appState.purgedLeaderIds, adminSecurityConfig: getAdminSecurityConfig(), savedAt: Date.now(), };
	if (useChunk && curAssets.length > 0) { const CHUNK_THRESHOLD = 750000;
	const isChunkedItem = (a) => isBlobRefValue(a.dataUrl) || (a.dataUrl || "").length > CHUNK_THRESHOLD;
	const chunkedAssets = curAssets.filter(isChunkedItem);
	const smallAssets = curAssets.filter((a) => !isChunkedItem(a));
	let completed = 0;
	for (const bigAsset of chunkedAssets) {
	await uploadLargeAssetToDriveChunks(bigAsset.assetId, bigAsset.dataUrl || "", { mime: bigAsset.mime || "image/png", thumbDataUrl: bigAsset.thumbDataUrl || "", }, (doneChunks, totalChunks) => {
	const chMsg = `Uploading (${doneChunks}/${totalChunks} chunks)...`;
	if (progressEl) { progressEl.classList.remove("hidden"); progressEl.textContent = chMsg; }
	setSyncPillVisible(true, chMsg);
	});
	syncedAssetIds.add(bigAsset.assetId);
	completed++;
	}
	if (smallAssets.length > 0) { const batches = buildAssetUploadBatches(smallAssets, 3, 2500000);
	for (let bIdx = 0; bIdx < batches.length; bIdx++) { const batch = batches[bIdx];
	const isLastBatch = bIdx === batches.length - 1;
	await postToDriveWithRetry({ action: "saveBatch", assets: batch, payload: isLastBatch ? payload : null, });
	batch.forEach((a) => syncedAssetIds.add(a.assetId));
	completed += batch.length;
	const statusMsg = `Batch Uploading ${completed}/${curAssets.length} file(s)...`;
	if (progressEl) { progressEl.classList.remove("hidden"); progressEl.textContent = statusMsg; }
	setSyncPillVisible(true, statusMsg);
	}
	} else { await postToDriveWithRetry({ action: "saveState", payload });
	}
	await saveStateToDB();
	return;
	}
	if (remoteApiVersion >= 2 && curAssets.length > 0) { const batches = buildAssetUploadBatches(curAssets, 3, 3500000);
	let completed = 0;
	for (let bIdx = 0; bIdx < batches.length; bIdx++) { const batch = batches[bIdx];
	const isLastBatch = bIdx === batches.length - 1;
	await postToDriveWithRetry({ action: "saveBatch", assets: batch, payload: isLastBatch ? payload : null, });
	batch.forEach((a) => syncedAssetIds.add(a.assetId));
	completed += batch.length;
	const statusMsg = `Batch Uploading ${completed}/${curAssets.length} file(s)...`;
	if (progressEl) { progressEl.classList.remove("hidden"); progressEl.textContent = statusMsg; }
	setSyncPillVisible(true, statusMsg);
	}
	await saveStateToDB();
	return;
	}
	if (curAssets.length > 0) { let completed = 0;
	await runWithConcurrency(curAssets, UPLOAD_CONCURRENCY, async (asset) => { await postToDriveWithRetry({ action: "saveAsset", assetId: asset.assetId, dataUrl: asset.dataUrl, });
	syncedAssetIds.add(asset.assetId);
	completed++;
	const statusMsg = `Uploading ${completed}/${curAssets.length} new file(s)...`;
	if (progressEl) { progressEl.classList.remove("hidden"); progressEl.textContent = statusMsg; }
	setSyncPillVisible(true, statusMsg);
	});
	await saveStateToDB();
	}
	await postToDriveWithRetry({ action: "saveState", payload });
	await saveStateToDB();
};
try { await uploadStatePayloadAndAssets(allowChunkMode, compactPostersByDate, compactLeaders, unsyncedAssets);
} catch (upErr) { if (allowChunkMode && String(upErr?.message || "").includes("Apps Script needs v5")) { setRemoteApiVersion(1);
	updateGDriveStatus();
	const fallback = buildCompactStatePayload(forceUploadAll, false);
	droppedOversizedAssets = fallback.droppedOversizedAssets;
	await uploadStatePayloadAndAssets(false, fallback.compactPostersByDate, fallback.compactLeaders, fallback.unsyncedAssets);
	} else { throw upErr;
	}
}
if (progressEl) progressEl.classList.add("hidden");
if (!silent) { updateGDriveStatus();
	if (droppedOversizedAssets > 0) { showToast("Saved & synced! Note: Update Apps Script v5 in Google Drive modal to cloud-sync large files >6 MB.", "info");
	} else {
	showToast(unsyncedAssets.length > 0 ? `Synced ${unsyncedAssets.length} new file(s) to Drive!` : "Synced across devices!", "success");
	}
}
} catch (err) { console.error(err);
if (progressEl) progressEl.classList.add("hidden");
if (!silent)
showToast("Drive sync failed. Check Apps Script URL & deployment.", "error",);
} finally { isSyncingNow = false;
setSyncPillVisible(false);
if (pendingSyncAfterCurrent) { pendingSyncAfterCurrent = false;
syncNowToCloud(true);
} else if (needsBackgroundPull) { loadFromGoogleDrive(false);
}
}
}
async function fetchDriveAsset(assetId) { if (!assetId) return null;
if (assetMemoryCache.has(assetId)) return assetMemoryCache.get(assetId);
const idbVal = hydrateStoredAssetValue(assetId, await readSingleAssetFromIDB(assetId));
if (idbVal) { assetMemoryCache.set(assetId, idbVal);
return idbVal;
}
if (!appState.gdriveUrl) return null;
const inflightKey = `full:${assetId}`;
if (inFlightAssetPromises.has(inflightKey)) { return await inFlightAssetPromises.get(inflightKey);
}
const p = (async () => {
try {
for (let attempt = 1; attempt <= 2; attempt++) {
const data = await fetchJsonWithTimeout(
`${appState.gdriveUrl}?action=getAsset&id=${encodeURIComponent(assetId)}&t=${Date.now()}`,
{ cache: "no-store" }, 35000,);
if (data && data.chunked && data.totalChunks > 0) {
const assembled = await assembleChunkedResponseToAsset(
assetId,
data.totalChunks,
data.totalLength || 0,
data.mime || "image/png",
async (ci) => {
const ch = await fetchJsonWithTimeout(
`${appState.gdriveUrl}?action=getAssetChunk&id=${encodeURIComponent(assetId)}&chunk=${ci}&t=${Date.now()}`,
{ cache: "no-store" }, 30000,);
return ch && ch.chunkData ? ch.chunkData : "";
},);
if (assembled) return assembled;
}
if (data && data.dataUrl) { assetMemoryCache.set(assetId, data.dataUrl);
writeSingleAssetToIDB(assetId, data.dataUrl);
return data.dataUrl;
}
if (attempt < 2) await new Promise((r) => setTimeout(r, 400));
}
return null;
} finally { inFlightAssetPromises.delete(inflightKey);
}
})();
inFlightAssetPromises.set(inflightKey, p);
return await p;
}
async function fetchDriveAssetThumb(assetId) { if (!assetId) return null;
if (assetMemoryCache.has(assetId)) return assetMemoryCache.get(assetId);
if (thumbMemoryCache.has(assetId)) return thumbMemoryCache.get(assetId);
const idbThumb = await readSingleAssetFromIDB(`thm_${assetId}`);
if (idbThumb) { thumbMemoryCache.set(assetId, idbThumb);
return idbThumb;
}
const idbFull = await readSingleAssetFromIDB(assetId);
if (idbFull) { assetMemoryCache.set(assetId, idbFull);
return idbFull;
}
if (!appState.gdriveUrl) return null;
const inflightKey = `thm:${assetId}`;
if (inFlightAssetPromises.has(inflightKey)) { return await inFlightAssetPromises.get(inflightKey);
}
const p = (async () => { try { const actionName = remoteApiVersion >= 3 ? "getAssetThumb" : "getAsset";
const data = await fetchJsonWithTimeout(
`${appState.gdriveUrl}?action=${actionName}&id=${encodeURIComponent(assetId)}&t=${Date.now()}`,
{ cache: "no-store" }, 12000,);
if (data && data.dataUrl) { if (data.isThumb) { thumbMemoryCache.set(assetId, data.dataUrl);
writeSingleAssetToIDB(`thm_${assetId}`, data.dataUrl);
} else { assetMemoryCache.set(assetId, data.dataUrl);
writeSingleAssetToIDB(assetId, data.dataUrl);
}
return data.dataUrl;
}
return null;
} finally { inFlightAssetPromises.delete(inflightKey);
}
})();
inFlightAssetPromises.set(inflightKey, p);
return await p;
}
async function hydrateVisiblePosterThumbnails(postersList, onBatchUpdate) { if (!appState.gdriveUrl || !Array.isArray(postersList) || postersList.length === 0) { return;
}
const queue = postersList.filter((p) => p && p.id && !getDisplayPosterSrc(p),);
if (!queue.length) return;
const results = await runWithConcurrency(queue, DOWNLOAD_CONCURRENCY, async (poster) => { const url = await fetchDriveAssetThumb(poster.id);
if (!url) return false;
if (thumbMemoryCache.get(poster.id) === url && !assetMemoryCache.has(poster.id)) { poster.thumbDataUrl = url;
} else { poster.dataUrl = url;
delete poster.isAssetRef;
}
syncedAssetIds.add(poster.id);
return true;
},);
if (results.some(Boolean)) { saveStateToDB();
updateAllLiveSlides();
if (typeof onBatchUpdate === "function") onBatchUpdate();
}
}
async function loadDateStateFromDrive(dateStr, offset = 0, limit = DATE_GALLERY_PAGE_SIZE,) { if (!appState.gdriveUrl || !dateStr) return false;
if (remoteApiVersion < 3) { const existingList = (appState.postersByDate[dateStr] || []).slice(offset, offset + limit,);
await hydrateVisiblePosterThumbnails(existingList, () => { if (appState.selectedDate === dateStr) renderActiveDatePosters();
renderSavedLibrary();
});
return true;
}
const pageKey = `${dateStr}:${offset}:${limit}`;
if (loadedDatePages.has(pageKey)) { const slice = (appState.postersByDate[dateStr] || []).slice(offset, offset + limit,);
await hydrateVisiblePosterThumbnails(slice, () => { if (appState.selectedDate === dateStr) renderActiveDatePosters();
});
return true;
}
loadedDatePages.add(pageKey);
activeDateFetchSet.add(dateStr);
try {
const data = await fetchEndpointJsonWithRedirect(
  (base) => `${base}?action=getDateState&date=${encodeURIComponent(dateStr)}&offset=${offset}&limit=${limit}&t=${Date.now()}`,
  { cache: "no-store" },
  12000,
);
if (!data || data.error) { loadedDatePages.delete(pageKey);
return false;
}
if (data.apiVersion) setRemoteApiVersion(data.apiVersion);
if (data.adminSecurityConfig && typeof data.adminSecurityConfig === "object") {
const remoteSec = normalizeAdminSecurityConfig(data.adminSecurityConfig);
const localSec = getAdminSecurityConfig();
if (remoteSec.updatedAt > localSec.updatedAt) {
appState.adminSecurityConfig = applyAdminSecurityConfigRuntime(remoteSec);
syncAdminSecurityLockUi();
}
}
const delSet = new Set(appState.deletedAssetIds || []);
const existing = appState.postersByDate[dateStr] || [];
const byId = new Map(existing.filter((x) => x && x.id).map((x) => [x.id, x]));
const remotePosters = Array.isArray(data.posters) ? data.posters : [];
remotePosters.forEach((rp) => { if (!rp || !rp.id || delSet.has(rp.id)) return;
const rpDate = rp.dateKey ? normalizeDateKey(rp.dateKey) : "";
if (rp.dateKey && rpDate !== dateStr) return;
const rpIdDateMatch = String(rp.id).match(/(\d{4}-\d{2}-\d{2})/);
if (!rp.dateKey && rpIdDateMatch && normalizeDateKey(rpIdDateMatch[1]) !== dateStr) return;
const thumbVal = rp.thumbDataUrl || rp.thumbUrl || "";
const cur = byId.get(rp.id);
if (cur) { if (thumbVal && !cur.thumbDataUrl) { cur.thumbDataUrl = thumbVal;
thumbMemoryCache.set(rp.id, thumbVal);
writeSingleAssetToIDB(`thm_${rp.id}`, thumbVal);
}
if (rp.dataUrl && (!cur.dataUrl || cur.isAssetRef)) { cur.dataUrl = rp.dataUrl;
delete cur.isAssetRef;
assetMemoryCache.set(rp.id, rp.dataUrl);
writeSingleAssetToIDB(rp.id, rp.dataUrl);
}
} else { const entry = { id: rp.id, name: rp.name || "Poster", dateKey: rp.dateKey || dateStr, uploadedAt: rp.uploadedAt || Date.now(), thumbDataUrl: thumbVal || undefined, dataUrl: rp.dataUrl || undefined, isAssetRef: rp.dataUrl ? undefined : true, };
if (entry.thumbDataUrl) thumbMemoryCache.set(entry.id, entry.thumbDataUrl);
if (entry.dataUrl) assetMemoryCache.set(entry.id, entry.dataUrl);
existing.push(entry);
byId.set(entry.id, entry);
}
});
if (existing.length > 0) appState.postersByDate[dateStr] = existing;
const remoteTotal = typeof data.totalPosters === "number" ? data.totalPosters : typeof data.totalCount === "number" ? data.totalCount : null;
if (remoteTotal !== null) { availableDateCounts[dateStr] = remoteTotal;
}
activeDateFetchSet.delete(dateStr);
await hydrateVisiblePosterThumbnails((appState.postersByDate[dateStr] || []).slice(offset, offset + limit), () => { if (appState.selectedDate === dateStr) renderActiveDatePosters();
},);
saveStateToDB();
updateAllLiveSlides();
if (appState.selectedDate === dateStr) { renderActiveDatePosters();
}
renderSavedLibrary();
return true;
} catch (_) { activeDateFetchSet.delete(dateStr);
loadedDatePages.delete(pageKey);
return false;
}
}
async function restoreFromDriveManual() { if (!appState.gdriveUrl) { showToast("Enter and connect your Google Apps Script URL first.", "error");
return;
}
showToast("Fetching latest posters & PNGs from Google Drive...", "info");
await loadFromGoogleDrive(true);
}
async function scanDriveByDateAndName() { if (!appState.gdriveUrl) { showToast("Enter and connect your Google Apps Script URL first.", "error");
return;
}
showToast("Scanning Google Drive folders by Date & Leader Name...", "info");
await loadFromGoogleDrive(true, { scanFolders: true });
}
function applyLeaderAssetToMemory(leader, slot, assetId, dataUrl, meta) { if (!dataUrl || !leader) return false;
normalizeLeaderDateMaps(leader);
const metaDate = normalizeDateKey((meta && meta.dateKey) || extractDateStrFromAssetOrTs(assetId, meta && meta.uploadedAt));
if (slot === "png1" || slot === "png2") {
if (metaDate && leader.pngsByDate[metaDate] && !leader.pngsByDate[metaDate][`${slot}Cleared`]) {
const b = leader.pngsByDate[metaDate];
if (b[`${slot}Id`] === assetId || (!b[slot] && !b[`${slot}Id`])) {
b[slot] = dataUrl;
b[`${slot}Id`] = assetId;
b[`${slot}Date`] = b[`${slot}Date`] || metaDate;
}
}
if (!(Number(leader[`${slot}WipedAt`]) > 0) && (!leader[slot] || leader[`${slot}Id`] === assetId || !metaDate)) {
leader[slot] = dataUrl;
leader[`${slot}Id`] = assetId;
if (metaDate && !leader[`${slot}Date`]) leader[`${slot}Date`] = metaDate;
}
} else if (slot === "bill" && meta) { leader.bill = { id: assetId, name: meta.name, type: meta.type, dataUrl, };
}
syncedAssetIds.add(assetId);
return true;
}
function setClientLoadingStatus(msg) { const el = document.getElementById("client-loading-status");
if (el) el.textContent = msg;
}
function wipeLeaderSlotAsDeleted(target, deletedAtTs = Date.now()) { const key = String((target && typeof target === "object" ? target.number || target.id : target) || "",)
.replace(/^leader_/i, "")
.trim();
if (!key) return null;
markLeaderDeleted(key);
const ts = Number(deletedAtTs) || Date.now();
const idx = appState.leaders.findIndex((l) => l.id === key || String(l.number) === key,);
if (idx !== -1) { const prev = appState.leaders[idx];
const oldIds = collectAllLeaderAssetIds(prev);
if (oldIds.length) { oldIds.forEach((aid) => clearLocalAssetCachesById(aid));
markAssetsDeleted(oldIds);
}
appState.leaders[idx] = { id: key, number: Number(key) || prev.number, name: "", nameDate: "", namesByDate: {}, phone: "", address: "", portalPassword: "", portalPasswordHash: "", shareSecret: "", shareSalt: "", customShareLink: "", png1: null, png1Id: null, png2: null, png2Id: null, pngsByDate: {}, watermark: null, bill: null, billMeta: null, isDeleted: true, deletedAt: ts, updatedAt: ts, };
return appState.leaders[idx];
}
const createdDeleted = { id: key, number: Number(key) || 0, name: "", nameDate: "", namesByDate: {}, phone: "", address: "", portalPassword: "", portalPasswordHash: "", shareSecret: "", shareSalt: "", customShareLink: "", png1: null, png1Id: null, png2: null, png2Id: null, pngsByDate: {}, watermark: null, bill: null, billMeta: null, isDeleted: true, deletedAt: ts, updatedAt: ts, };
appState.leaders.push(createdDeleted);
return createdDeleted;
}
function upsertClientLeaderInState(remoteLeader) { if (!remoteLeader) return null;
if (remoteLeader.isDeleted) { return wipeLeaderSlotAsDeleted(remoteLeader, remoteLeader.deletedAt || remoteLeader.updatedAt || Date.now(),);
}
const idx = appState.leaders.findIndex((l) => l.id === remoteLeader.id || String(l.number) === String(remoteLeader.number),);
const prev = idx !== -1 ? appState.leaders[idx] : {};
const delSet = new Set(appState.deletedAssetIds || []);
const pickLeaderSlotAsset = (slotProp) => {
const idProp = `${slotProp}Id`;
const rVal = remoteLeader[slotProp];
const rId = remoteLeader[idProp];
const pVal = prev[slotProp];
const pId = prev[idProp];
const rWiped = Number(remoteLeader[`${slotProp}WipedAt`]) || 0;
if ((rWiped > 0 && rWiped >= (Number(prev.updatedAt) || 0)) || (rVal === null && !rId && (Number(remoteLeader.updatedAt) || 0) > (Number(prev.updatedAt) || 0))) {
return { val: null, id: null };
}
if (rId && delSet.has(rId)) return { val: null, id: null };
if (isLoadedAssetValue(rVal)) return { val: rVal, id: rId || pId || null };
if (rId && !delSet.has(rId)) { if (isLoadedAssetValue(pVal) && pId === rId)
return { val: pVal, id: pId };
return { val: "__ASSET_REF__", id: rId };
}
if (isLoadedAssetValue(pVal) && (!pId || !delSet.has(pId))) { return { val: pVal, id: pId || null };
}
if (pId && !delSet.has(pId)) { return { val: pVal || "__ASSET_REF__", id: pId };
}
return { val: null, id: null };
};
const mPng1 = pickLeaderSlotAsset("png1");
const mPng2 = pickLeaderSlotAsset("png2");
const pickLeaderMediaObj = (remObj, prevObj, hasKey) => { if (remObj && remObj.id && delSet.has(remObj.id)) return null;
if (remObj && isLoadedAssetValue(remObj.dataUrl)) { return { ...remObj, isAssetRef: undefined };
}
if (remObj && remObj.id && !delSet.has(remObj.id)) { if (prevObj && prevObj.id === remObj.id && isLoadedAssetValue(prevObj.dataUrl)) { return { ...remObj, dataUrl: prevObj.dataUrl, isAssetRef: undefined };
}
return { ...remObj, isAssetRef: true };
}
if (hasKey && remObj === null) return null;
if (prevObj && (!prevObj.id || !delSet.has(prevObj.id))) return prevObj;
return null;
};
const mBill = pickLeaderMediaObj(remoteLeader.bill, prev.bill, "bill" in remoteLeader,);
const mergedPngsByDate = {};
const allClientPngDates = new Set([...Object.keys((prev.pngsByDate && typeof prev.pngsByDate === "object") ? prev.pngsByDate : {}), ...Object.keys((remoteLeader.pngsByDate && typeof remoteLeader.pngsByDate === "object") ? remoteLeader.pngsByDate : {}),]);
allClientPngDates.forEach((rawDk) => { const dk = normalizeDateKey(rawDk);
if (!dk) return;
const pb = (prev.pngsByDate && prev.pngsByDate[rawDk]) || (prev.pngsByDate && prev.pngsByDate[dk]) || {};
const rb = (remoteLeader.pngsByDate && remoteLeader.pngsByDate[rawDk]) || (remoteLeader.pngsByDate && remoteLeader.pngsByDate[dk]) || {};
const outB = {};
LEADER_PNG_SLOTS.forEach((pk) => {
const idK = `${pk}Id`;
const rId = rb[idK] || null;
const rVal = rb[pk] || null;
const pId = pb[idK] || null;
const pVal = pb[pk] || null;
if (rb[`${pk}Cleared`] === true) {
outB[pk] = null;
outB[idK] = null;
outB[`${pk}Date`] = "";
outB[`${pk}Cleared`] = true;
} else if (rId && delSet.has(rId)) { outB[pk] = null;
outB[idK] = null;
outB[`${pk}Date`] = "";
} else if (isLoadedAssetValue(rVal)) { outB[pk] = rVal;
outB[idK] = rId || pId || null;
outB[`${pk}Date`] = dk;
} else if (rId) { outB[pk] = isLoadedAssetValue(pVal) && pId === rId ? pVal : "__ASSET_REF__";
outB[idK] = rId;
outB[`${pk}Date`] = dk;
} else if (Object.keys(rb).length === 0 && (isLoadedAssetValue(pVal) || pId) && (!pId || !delSet.has(pId))) { outB[pk] = pVal || "__ASSET_REF__";
outB[idK] = pId;
outB[`${pk}Date`] = dk;
}
});
if (Object.keys(outB).length > 0) mergedPngsByDate[dk] = outB;
});
const mergedNamesClient = mergeLeaderNamesMaps(serializeLeaderNamesForStorage(remoteLeader), serializeLeaderNamesForStorage(prev), true);
const clientTodayResolved = Object.prototype.hasOwnProperty.call(mergedNamesClient, liveTodayStr)
? mergedNamesClient[liveTodayStr].name
: (Object.keys(mergedNamesClient).length > 0 ? "" : (remoteLeader.name || prev.name || `Leader #${remoteLeader.number}`));
const merged = normalizeLeaderDateMaps({
id: remoteLeader.id || prev.id || String(remoteLeader.number),
number: remoteLeader.number || prev.number,
name: clientTodayResolved,
nameDate: remoteLeader.nameDate || (clientTodayResolved ? liveTodayStr : ""),
namesByDate: mergedNamesClient,
phone:
remoteLeader.phone !== undefined ? remoteLeader.phone : prev.phone || "",
address: remoteLeader.address !== undefined ? remoteLeader.address : prev.address || "", portalPassword: remoteLeader.portalPassword !== undefined ? remoteLeader.portalPassword : prev.portalPassword || "", portalPasswordHash: remoteLeader.portalPasswordHash !== undefined ? remoteLeader.portalPasswordHash : prev.portalPasswordHash || (remoteLeader.portalPassword ? sha256Hex(remoteLeader.portalPassword)
: ""),
shareSecret: remoteLeader.shareSecret || prev.shareSecret || "",
shareSalt: remoteLeader.shareSalt || prev.shareSalt || "",
customShareLink: remoteLeader.customShareLink || prev.customShareLink || "",
png1: mPng1.val,
png1Id: mPng1.id,
png1Date: remoteLeader.png1Date !== undefined ? (remoteLeader.png1Date || "") : (prev.png1Date || ""),
png1WipedAt: Math.max(Number(remoteLeader.png1WipedAt) || 0, Number(prev.png1WipedAt) || 0),
png2: mPng2.val, png2Id: mPng2.id, png2Date: remoteLeader.png2Date !== undefined ? (remoteLeader.png2Date || "") : (prev.png2Date || ""), png2WipedAt: Math.max(Number(remoteLeader.png2WipedAt) || 0, Number(prev.png2WipedAt) || 0), pngsByDate: mergedPngsByDate, watermark: normalizeLeaderWatermark(remoteLeader.watermark !== undefined ? remoteLeader.watermark : prev.watermark) || null, bill: mBill, billMeta: remoteLeader.billMeta !== undefined ? remoteLeader.billMeta : prev.billMeta || null, isDeleted: false, deletedAt: 0, updatedAt: Math.max(prev.updatedAt || 0, remoteLeader.updatedAt || 0), });
if (merged.png1 && merged.png1Id) syncedAssetIds.add(merged.png1Id);
if (merged.png2 && merged.png2Id) syncedAssetIds.add(merged.png2Id);
if (idx !== -1) { appState.leaders[idx] = merged;
} else { appState.leaders.push(merged);
}
return merged;
}
/**
 * Ultra-fast Client Link (?leader=<id>) loader:
 * 1) Fetches 1st today poster + Leader's PNG 1 & PNG 2 FIRST in 1 fast call (or 3 parallel calls on v1).
 * 2) Immediately opens the client view without waiting for remaining today posters.
 * 3) Hydrates remaining today posters (#2, #3...) silently in the background.
 */
async function loadClientFastFromDrive(leaderParam, options = {}) { if (!appState.gdriveUrl || isPullingNow) return false;
isPullingNow = true;
lastCloudPullAt = Date.now();
const isBg = Boolean(options.isBackground);
if (!isBg) { setClientLoadingStatus("आज का पहला पोस्टर और PNG फ्रेम लोड हो रहा है...");
}
try { const resolvedToken = isEncryptedLeaderToken(leaderParam) ? String(leaderParam).trim() : (activeClientLinkToken || "");
const decodedToken = decryptEncryptedLeaderToken(resolvedToken);
if (!decodedToken) { if (!isBg) enterInvalidLeaderLinkView();
return false;
}
const cleanedParam = String(decodedToken.id);
const matchedLocal = appState.leaders.find((l) => l.id === cleanedParam || String(l.number) === cleanedParam,);
const authPwHash =
options.pwHash ||
getVolatileClientAuth(cleanedParam) ||
(matchedLocal ? getVolatileClientAuth(matchedLocal.id) : "") || "";
const earlyPrefetch = (!isBg && !authPwHash && window.__oscaEarlyLeaderFastFetch) ? window.__oscaEarlyLeaderFastFetch : null;
window.__oscaEarlyLeaderFastFetch = null;
let data = null;
if (
earlyPrefetch &&
earlyPrefetch.token === resolvedToken &&
earlyPrefetch.gUrl === appState.gdriveUrl &&
earlyPrefetch.date === liveTodayStr &&
earlyPrefetch.promise
) {
data = await earlyPrefetch.promise.catch(() => null);
if (data && data.redirectGdriveUrl && isValidGDriveEndpointUrl(data.redirectGdriveUrl)) {
const nextUrl = String(data.redirectGdriveUrl).trim();
if (nextUrl && nextUrl !== appState.gdriveUrl) {
applyEndpointRedirectLocally(nextUrl);
data = null;
}
}
}
if (!data) {
data = await fetchEndpointJsonWithRedirect(
(base) => `${base}?action=getLeaderFast&token=${encodeURIComponent(resolvedToken)}&date=${encodeURIComponent(liveTodayStr)}&firstOnly=1${authPwHash ? `&pwHash=${encodeURIComponent(authPwHash)}` : ""}&t=${Date.now()}`,
{ cache: "no-store", retries: 2 },
18000,
);
}
if (!data) {
if (matchedLocal && leaderSecretMatchesDecoded(matchedLocal.shareSecret, decodedToken) && !matchedLocal.isDeleted) {
activeClientLeaderId = matchedLocal.id;
activeClientLinkToken = resolvedToken;
activeClientVerified = true;
updateClientLoadingWelcome(matchedLocal, resolvedToken);
enterClientSharedView(resolvedToken, { preserveScroll: isBg });
showToast("इंटरनेट धीमा है — सेव किया गया आज का पोस्टर दिखाया जा रहा है।", "info");
return true;
}
if (!isBg && !activeClientVerified) enterInvalidLeaderLinkView();
return false;
}
if (data.apiVersion) setRemoteApiVersion(data.apiVersion);
if (data.adminSecurityConfig && typeof data.adminSecurityConfig === "object") {
const remoteSec = normalizeAdminSecurityConfig(data.adminSecurityConfig);
const localSec = getAdminSecurityConfig();
if (remoteSec.updatedAt > localSec.updatedAt) {
appState.adminSecurityConfig = applyAdminSecurityConfigRuntime(remoteSec);
syncAdminSecurityLockUi();
}
}
if (data.leaderInvalidToken) {
await wipeAllClientDeviceCacheStorage();
enterInvalidLeaderLinkView();
return false;
}
const deletedSet = new Set([...(appState.deletedAssetIds || []), ...(Array.isArray(data.deletedAssetIds) ? data.deletedAssetIds : []),]);
appState.deletedAssetIds = Array.from(deletedSet).slice(-500);
const deletedLeaderSet = new Set();
appState.deletedLeaderIds = [];
appState.purgedLeaderIds = [];
try { localStorage.removeItem(PURGED_LEADERS_LS_KEY); } catch (_) {}
const existingLocalLeader = matchedLocal;
const existingToday = appState.postersByDate[liveTodayStr] || [];
const existingById = new Map(existingToday.filter((p) => p && p.id).map((p) => [p.id, p]),);
let extraPosterRefs = [];
if (data.fastBundle) { if (data.lockedByServer && data.leader) { if (data.leader.shareSecret && !leaderSecretMatchesDecoded(data.leader.shareSecret, decodedToken)) {
await wipeAllClientDeviceCacheStorage();
enterInvalidLeaderLinkView();
return false;
}
unmarkLeaderDeleted(data.leader.number || data.leader.id);
const lockedMerged = upsertClientLeaderInState(data.leader);
if (lockedMerged && !lockedMerged.shareSecret) lockedMerged.shareSecret = decodedToken.secret;
updateClientLoadingWelcome(lockedMerged || data.leader, resolvedToken);
saveClientNameHintForToken(resolvedToken, lockedMerged || data.leader);
if (!isBg) { setClientLoadingStatus("आपका पोर्टल सुरक्षित है — कृपया पासवर्ड दर्ज करें..."); }
activeClientLeaderId = lockedMerged ? lockedMerged.id : cleanedParam;
activeClientLinkToken = resolvedToken;
activeClientVerified = true;
enterClientSharedView(resolvedToken, { preserveScroll: isBg });
saveStateToDB();
return true;
}
if (data.leaderDeleted || (data.leader && data.leader.isDeleted)) {
await wipeAllClientDeviceCacheStorage();
wipeLeaderSlotAsDeleted(cleanedParam, data.leader?.deletedAt || Date.now(),);
activeClientLeaderId = cleanedParam;
activeClientLinkToken = resolvedToken;
enterClientSharedView(resolvedToken, { preserveScroll: isBg });
saveStateToDB();
return true;
}
if (data.leader) { if (data.leader.shareSecret && !leaderSecretMatchesDecoded(data.leader.shareSecret, decodedToken)) {
await wipeAllClientDeviceCacheStorage();
enterInvalidLeaderLinkView();
return false;
}
const localDeletedAt = existingLocalLeader?.isDeleted ? Math.max(Number(existingLocalLeader.deletedAt) || 0, Number(existingLocalLeader.updatedAt) || 0,)
: 0;
const remoteUpdated = Number(data.leader.updatedAt) || 0;
const serverSaysDeleted = deletedLeaderSet.has(String(data.leader.number || cleanedParam)) && remoteUpdated <= localDeletedAt;
if ((localDeletedAt > 0 && localDeletedAt >= remoteUpdated) || serverSaysDeleted) { wipeLeaderSlotAsDeleted(data.leader, localDeletedAt || Date.now());
activeClientLeaderId = cleanedParam;
activeClientLinkToken = resolvedToken;
enterClientSharedView(resolvedToken, { preserveScroll: isBg });
saveStateToDB();
return true;
}
unmarkLeaderDeleted(data.leader.number || data.leader.id);
const fastMerged = upsertClientLeaderInState(data.leader);
if (fastMerged && !fastMerged.shareSecret) fastMerged.shareSecret = decodedToken.secret;
updateClientLoadingWelcome(fastMerged || data.leader, resolvedToken);
saveClientNameHintForToken(resolvedToken, fastMerged || data.leader);
activeClientLeaderId = fastMerged ? fastMerged.id : cleanedParam;
activeClientLinkToken = resolvedToken;
activeClientVerified = true;
if (fastMerged) { const fastAssetFetches = [];
const seenFastIds = new Set();
["png1", "png2"].forEach((pk) => {
const dateBucket = (fastMerged.pngsByDate && fastMerged.pngsByDate[liveTodayStr]) || {};
if (dateBucket[`${pk}Cleared`] === true) return;
const vid = data.leader[`${pk}Id`] || fastMerged[`${pk}Id`];
const curVal = isLoadedAssetValue(dateBucket[pk]) ? dateBucket[pk] : fastMerged[pk];
if (
vid &&
!deletedSet.has(vid) &&
!seenFastIds.has(vid) &&
(!isLoadedAssetValue(curVal) || (dateBucket[`${pk}Id`] || fastMerged[`${pk}Id`]) !== vid)
) { seenFastIds.add(vid);
fastAssetFetches.push(fetchDriveAsset(vid).then((url) => { if (url) applyLeaderAssetToMemory(fastMerged, pk, vid, url, { dateKey: liveTodayStr });
}),);
}
});
if (fastAssetFetches.length > 0) { await Promise.allSettled(fastAssetFetches); }
}
const previewSrc = resolveClientPreviewPhotoSrc(fastMerged || data.leader, resolvedToken, (Array.isArray(data.todayPosters) && data.todayPosters[0]?.dataUrl) || "");
if (previewSrc) saveClientPhotoHintForToken(resolvedToken, previewSrc);
updateClientLoadingWelcome(fastMerged || data.leader, resolvedToken, previewSrc);
if (!isBg) {
setClientLoadingStatus("आपके नाम व फ़ोटो के साथ आज का पोस्टर तैयार है \u2728");
}
} else if (deletedLeaderSet.has(cleanedParam)) { wipeLeaderSlotAsDeleted(cleanedParam, Date.now());
activeClientLeaderId = cleanedParam;
activeClientLinkToken = resolvedToken;
enterClientSharedView(resolvedToken, { preserveScroll: isBg });
saveStateToDB();
return true;
} else { enterInvalidLeaderLinkView();
return false;
}
const refs = (Array.isArray(data.todayPosterRefs) ? data.todayPosterRefs : []).filter((r) => r && r.id && !deletedSet.has(r.id));
const firstHydrated = Array.isArray(data.todayPosters) && data.todayPosters[0] ? data.todayPosters[0] : null;
const mergedToday = [];
refs.forEach((ref, idx) => { if (idx === 0 && firstHydrated && firstHydrated.id === ref.id && firstHydrated.dataUrl) { syncedAssetIds.add(ref.id);
mergedToday.push({ id: ref.id, name: firstHydrated.name || ref.name, dataUrl: firstHydrated.dataUrl, uploadedAt: ref.uploadedAt || Date.now(), });
} else { const cached = existingById.get(ref.id);
if (ref.thumbDataUrl) { thumbMemoryCache.set(ref.id, ref.thumbDataUrl);
writeSingleAssetToIDB(`thm_${ref.id}`, ref.thumbDataUrl);
}
if (cached && cached.dataUrl && !cached.isAssetRef) { syncedAssetIds.add(ref.id);
if (ref.thumbDataUrl && !cached.thumbDataUrl) { cached.thumbDataUrl = ref.thumbDataUrl;
}
mergedToday.push(cached);
} else { const placeholder = { id: ref.id, name: ref.name, dateKey: ref.dateKey || liveTodayStr, thumbDataUrl: ref.thumbDataUrl || (cached && cached.thumbDataUrl) || thumbMemoryCache.get(ref.id) || undefined, uploadedAt: ref.uploadedAt || Date.now(), isAssetRef: true, };
mergedToday.push(placeholder);
if (!placeholder.thumbDataUrl && idx < clientVisiblePosterLimit) { extraPosterRefs.push(placeholder);
}
}
}
});
if (refs.length > 0 || existingToday.length > 0) { if (mergedToday.length > 0)
appState.postersByDate[liveTodayStr] = mergedToday;
else delete appState.postersByDate[liveTodayStr];
}
} else if (data.postersByDate || data.leaders) {
// Backward-compatible v1 Apps Script fast client path:
// ONLY match by decoded.id AND verify shareSecret matches strictly!
const matchedLeader = (data.leaders || []).find((l) => l.id === cleanedParam || String(l.number) === cleanedParam,);
const remoteLeader = matchedLeader || null;
const remoteDeletedAt = remoteLeader?.isDeleted
? Math.max(Number(remoteLeader.deletedAt) || 0, Number(remoteLeader.updatedAt) || 0,)
: 0;
const localDeletedAt = existingLocalLeader?.isDeleted
? Math.max(Number(existingLocalLeader.deletedAt) || 0, Number(existingLocalLeader.updatedAt) || 0,)
: 0;
const effectiveDeletedAt = Math.max(remoteDeletedAt, localDeletedAt);
const remoteActiveUpdate = remoteLeader && !remoteLeader.isDeleted ? Number(remoteLeader.updatedAt) || 0 : 0;
if ((remoteLeader && remoteLeader.isDeleted) || (!remoteLeader && deletedLeaderSet.has(cleanedParam)) || (effectiveDeletedAt > 0 && effectiveDeletedAt >= remoteActiveUpdate) || (deletedLeaderSet.has(cleanedParam) && remoteActiveUpdate <= effectiveDeletedAt)
) { wipeLeaderSlotAsDeleted(cleanedParam, effectiveDeletedAt || Date.now());
activeClientLeaderId = cleanedParam;
activeClientLinkToken = resolvedToken;
enterClientSharedView(resolvedToken, { preserveScroll: isBg });
saveStateToDB();
return true;
}
if (!remoteLeader || !leaderSecretMatchesDecoded(remoteLeader.shareSecret, decodedToken)) {
await wipeAllClientDeviceCacheStorage();
enterInvalidLeaderLinkView();
return false;
}
activeClientLeaderId = remoteLeader.id;
activeClientLinkToken = resolvedToken;
activeClientVerified = true;
if (remoteLeader && !remoteLeader.isDeleted && remoteActiveUpdate > effectiveDeletedAt) { unmarkLeaderDeleted(remoteLeader.number || cleanedParam);
}
const remoteToday = ((data.postersByDate && data.postersByDate[liveTodayStr]) || []).filter((p) => p && p.id && !deletedSet.has(p.id));
const initialFetches = [];
let mergedLeader = remoteLeader
? upsertClientLeaderInState({ ...remoteLeader, png1: remoteLeader.png1 === "__ASSET_REF__" ? undefined : remoteLeader.png1, png2: remoteLeader.png2 === "__ASSET_REF__" ? undefined : remoteLeader.png2, })
: null;
if (remoteLeader && mergedLeader) {
["png1", "png2"].forEach((pk) => {
const vid = remoteLeader[`${pk}Id`] || mergedLeader[`${pk}Id`];
if (
vid &&
!deletedSet.has(vid) &&
(!isLoadedAssetValue(mergedLeader[pk]) ||
mergedLeader[`${pk}Id`] !== vid)
) { initialFetches.push(fetchDriveAsset(vid).then((url) => { if (url) applyLeaderAssetToMemory(mergedLeader, pk, vid, url);
}),);
}
});
if (remoteLeader.bill && remoteLeader.bill.id && remoteLeader.bill.isAssetRef && !deletedSet.has(remoteLeader.bill.id) && (!mergedLeader.bill || mergedLeader.bill.id !== remoteLeader.bill.id || !isLoadedAssetValue(mergedLeader.bill.dataUrl))
) { initialFetches.push(fetchDriveAsset(remoteLeader.bill.id).then((url) => { if (url) { applyLeaderAssetToMemory(mergedLeader, "bill", remoteLeader.bill.id, url, remoteLeader.bill,);
}
}),);
}
}
const mergedToday = [];
remoteToday.forEach((item, idx) => { const cached = existingById.get(item.id);
if (cached && cached.dataUrl && !cached.isAssetRef) { syncedAssetIds.add(item.id);
mergedToday.push(cached);
} else if (item.isAssetRef || !item.dataUrl) { const placeholder = { id: item.id, name: item.name, uploadedAt: item.uploadedAt || Date.now(), isAssetRef: true, };
mergedToday.push(placeholder);
if (idx === 0) { initialFetches.push(fetchDriveAsset(item.id).then((url) => { if (url) { placeholder.dataUrl = url;
delete placeholder.isAssetRef;
syncedAssetIds.add(item.id);
}
}),);
} else if (idx < clientVisiblePosterLimit) { extraPosterRefs.push(placeholder);
}
} else { mergedToday.push(item);
}
});
appState.postersByDate[liveTodayStr] = mergedToday;
if (initialFetches.length > 0) { await Promise.all(initialFetches);
}
}
enterClientSharedView(leaderParam, { preserveScroll: isBg });
saveStateToDB();
// Lazily fetch remaining front-page thumbnails (#2..#10) asynchronously
if (extraPosterRefs.length > 0) { runWithConcurrency(extraPosterRefs.slice(0, clientVisiblePosterLimit), DOWNLOAD_CONCURRENCY, async (placeholder) => { const url = await fetchDriveAssetThumb(placeholder.id);
if (url) { if (thumbMemoryCache.get(placeholder.id) === url && !assetMemoryCache.has(placeholder.id)) { placeholder.thumbDataUrl = url;
} else { placeholder.dataUrl = url;
delete placeholder.isAssetRef;
}
syncedAssetIds.add(placeholder.id);
return true;
}
return false;
},)
.then((bgRes) => { if (bgRes.some(Boolean)) { saveStateToDB();
if (activeClientLeaderId) { enterClientSharedView(activeClientLeaderId, { preserveScroll: true, });
}
}
})
.catch(() => {});
}
return true;
} catch (err) { console.error("loadClientFastFromDrive error:", err);
return false;
} finally { isPullingNow = false;
}
}
async function loadFromGoogleDrive(notify = false, options = {}) { const targetClientId = options.clientLeaderId || activeClientLeaderId || null;
if (targetClientId) { return await loadClientFastFromDrive(targetClientId, { isBackground: !notify, });
}
if (!appState.gdriveUrl || isPullingNow) return false;
isPullingNow = true;
lastCloudPullAt = Date.now();
if (notify) { setSyncPillVisible(true, "Loading from Drive...");
loadedDatePages.clear();
}
try { const endpointAction = options.scanFolders ? "scanDriveFolders" : "getState";
const reqTimeout = options.scanFolders ? 25000 : DRIVE_FETCH_TIMEOUT_MS;
const metaSuffix = options.scanFolders ? "" : "&metaOnly=1";
const data = await fetchEndpointJsonWithRedirect(
(base) => `${base}?action=${endpointAction}${metaSuffix}&t=${Date.now()}`,
{ cache: "no-store" }, reqTimeout,);
if (!data || (!data.postersByDate && !data.leaders && !data.deletedLeaderIds && !data.purgedLeaderIds)
)
return false;
if (data.apiVersion) setRemoteApiVersion(data.apiVersion);
if (data.adminSecurityConfig && typeof data.adminSecurityConfig === "object") {
const remoteSec = normalizeAdminSecurityConfig(data.adminSecurityConfig);
const localSec = getAdminSecurityConfig();
if (remoteSec.updatedAt > localSec.updatedAt) {
appState.adminSecurityConfig = applyAdminSecurityConfigRuntime(remoteSec);
syncAdminSecurityLockUi();
}
}
if (data.availableDates && typeof data.availableDates === "object") { availableDateCounts = { ...data.availableDates };
}
let changed = false;
const deletedSet = new Set([...(appState.deletedAssetIds || []), ...(Array.isArray(data.deletedAssetIds) ? data.deletedAssetIds : []),]);
appState.deletedAssetIds = Array.from(deletedSet).slice(-1500);
const priorityLibDate = appState.selectedDate || (libraryFilterMode === "date" ? libraryFilterDate : liveTodayStr) || liveTodayStr;
const deletedLeaderSet = new Set();
appState.deletedLeaderIds = [];
appState.purgedLeaderIds = [];
try { localStorage.removeItem(PURGED_LEADERS_LS_KEY); } catch (_) {}
let todayFirstTask = null;
const todayRestTasks = [];
const otherDateTasks = [];
const priorityLeaderBundles = [];
const backgroundLeaderBundles = [];
if (data.postersByDate) { const normalizedRemotePosters = {};
Object.keys(data.postersByDate).forEach((rawKey) => { const nk = normalizeDateKey(rawKey);
if (!nk) return;
if (!normalizedRemotePosters[nk]) normalizedRemotePosters[nk] = [];
normalizedRemotePosters[nk].push(...(data.postersByDate[rawKey] || []));
});
const allDates = new Set([...Object.keys(appState.postersByDate), ...Object.keys(normalizedRemotePosters),]);
for (const dateKey of allDates) { const existingForDate = appState.postersByDate[dateKey] || [];
const remoteForDate = normalizedRemotePosters[dateKey] || [];
const mergedList = [];
const seenIds = new Set();
for (const item of remoteForDate) { if (!item || !item.id || seenIds.has(item.id) || deletedSet.has(item.id)
)
continue;
const itemOwnDate = item.dateKey ? normalizeDateKey(item.dateKey) : "";
if (item.dateKey && itemOwnDate !== dateKey) continue;
const itemIdDateMatch = String(item.id).match(/(\d{4}-\d{2}-\d{2})/);
if (!item.dateKey && itemIdDateMatch && normalizeDateKey(itemIdDateMatch[1]) !== dateKey) continue;
const cached = existingForDate.find((x) => x.id === item.id && x.dataUrl && !x.isAssetRef,);
if (cached) { mergedList.push(cached);
seenIds.add(item.id);
syncedAssetIds.add(item.id);
} else if (item.isAssetRef || !item.dataUrl) { const placeholder = { id: item.id, name: item.name, dateKey: item.dateKey || dateKey, thumbDataUrl: thumbMemoryCache.get(item.id) || item.thumbDataUrl || undefined, uploadedAt: item.uploadedAt || Date.now(), isAssetRef: true, };
mergedList.push(placeholder);
seenIds.add(item.id);
const task = { kind: "poster", dateKey, assetId: item.id, placeholder, };
if (dateKey === liveTodayStr && !todayFirstTask) { todayFirstTask = task;
} else if (dateKey === priorityLibDate && todayRestTasks.length < DATE_GALLERY_PAGE_SIZE) { todayRestTasks.push(task);
}
// Note: otherDateTasks are NOT fetched eagerly; they load lazily when user selects that date!
} else { mergedList.push(item);
seenIds.add(item.id);
changed = true;
}
}
for (const localItem of existingForDate) { if (localItem && localItem.id && !seenIds.has(localItem.id) && localItem.dataUrl && !deletedSet.has(localItem.id) && !syncedAssetIds.has(localItem.id)
) { mergedList.push(localItem);
seenIds.add(localItem.id);
}
}
if (mergedList.length !== existingForDate.length) { changed = true;
}
if (mergedList.length > 0) { appState.postersByDate[dateKey] = mergedList;
} else { delete appState.postersByDate[dateKey];
}
}
}
if (Array.isArray(data.leaders) && data.leaders.length > 0) { const existingByNum = new Map();
appState.leaders.forEach((l) => { const n = parseLeaderSlotNumber(l);
if (n) existingByNum.set(n, l);
});
const normalizedRemote = data.leaders
.map((item) => { const num = parseLeaderSlotNumber(item);
return num ? { ...item, id: String(num), number: num } : null;
})
.filter(Boolean)
.sort((a, b) => a.number - b.number);
const hydratedLeaders = [];
normalizedRemote.forEach((item, idx) => { const prev = existingByNum.get(item.number) || {};
const leaderKey = String(item.number);
const localDeletedAt = prev.isDeleted
? Math.max(Number(prev.deletedAt) || 0, Number(prev.updatedAt) || 0)
: 0;
const remoteDeletedAt = item.isDeleted
? Math.max(Number(item.deletedAt) || 0, Number(item.updatedAt) || 0)
: 0;
const effectiveDeletedAt = Math.max(localDeletedAt, remoteDeletedAt);
const localActiveUpdate = !prev.isDeleted
? Number(prev.updatedAt) || 0
: 0;
const remoteActiveUpdate = !item.isDeleted
? Number(item.updatedAt) || 0
: 0;
const newestActiveUpdate = Math.max(localActiveUpdate, remoteActiveUpdate,);
deletedLeaderSet.delete(leaderKey);
const localIsNewer = localActiveUpdate > remoteActiveUpdate;
const isPriorityLeader = idx < renderedLeaderLimit;
const leaderMissingAssets = [];
const mergeCloudLeaderPngSlot = (prop) => {
const idProp = `${prop}Id`;
const localWipedAt = Number(prev[`${prop}WipedAt`]) || 0;
const remoteWipedAt = Number(item[`${prop}WipedAt`]) || 0;
if (localWipedAt > remoteActiveUpdate && localWipedAt >= remoteWipedAt && !prev[prop] && !prev[idProp]) {
return { val: null, vid: null };
}
if (remoteWipedAt > localActiveUpdate && remoteWipedAt >= localWipedAt && !item[prop] && !item[idProp]) {
return { val: null, vid: null };
}
if (isLoadedAssetValue(prev[prop]) && prev[idProp] && !syncedAssetIds.has(prev[idProp]) && !deletedSet.has(prev[idProp])
) { return { val: prev[prop], vid: prev[idProp] };
}
let val = localIsNewer && isLoadedAssetValue(prev[prop])
? prev[prop]
: item[prop] || null;
let vid = localIsNewer && prev[idProp] ? prev[idProp] : item[idProp] || null;
if (!vid && prev[idProp] && !deletedSet.has(prev[idProp]) && !(remoteWipedAt > localActiveUpdate)) { vid = prev[idProp];
}
if (vid && deletedSet.has(vid)) { return { val: null, vid: null };
}
if (val === "__ASSET_REF__" || val === "__LOCAL_ASSET__" || (!isLoadedAssetValue(val) && vid)
) { if (isLoadedAssetValue(prev[prop]) && (!vid || prev[idProp] === vid)
) { if (vid) syncedAssetIds.add(vid);
return { val: prev[prop], vid: prev[idProp] || vid };
}
if (vid) { leaderMissingAssets.push({ slot: prop, assetId: vid });
return { val: "__ASSET_REF__", vid };
}
}
if (!val && isLoadedAssetValue(prev[prop]) && (!prev[idProp] || !deletedSet.has(prev[idProp])) && !(remoteWipedAt > localActiveUpdate)
) { return { val: prev[prop], vid: prev[idProp] || null };
}
return { val: val || null, vid: vid || null };
};
const png1Merged = mergeCloudLeaderPngSlot("png1");
const png2Merged = mergeCloudLeaderPngSlot("png2");
const png1 = png1Merged.val;
const png1Id = png1Merged.vid;
const png2 = png2Merged.val;
const png2Id = png2Merged.vid;
let bill = localIsNewer && prev.bill ? prev.bill : item.bill;
if (bill && bill.id && deletedSet.has(bill.id)) { bill = null;
} else if (bill && bill.isAssetRef) { if (prev.bill && prev.bill.id === bill.id && isLoadedAssetValue(prev.bill.dataUrl)
) { bill = prev.bill;
syncedAssetIds.add(bill.id);
} else { const billMeta = { id: bill.id, name: bill.name, type: bill.type, isAssetRef: true, };
bill = billMeta;
leaderMissingAssets.push({ slot: "bill", assetId: billMeta.id, billMeta, });
}
}
if (leaderMissingAssets.length > 0) { const bundle = { leaderId: item.id, number: item.number, items: leaderMissingAssets, };
(isPriorityLeader
? priorityLeaderBundles
: backgroundLeaderBundles
).push(bundle);
}
const prevRawName = isGenericPlaceholderLeaderName(prev.name, prev.number) ? "" : String(prev.name || "").trim();
const remRawName = isGenericPlaceholderLeaderName(item.name, item.number) ? "" : String(item.name || "").trim();
const prevLegacyDates = sanitizeNamesByDateMap(prev.namesByDate, true);
const remLegacyDates = sanitizeNamesByDateMap(item.namesByDate, true);
const pickLegacyDateBest = (mp) => {
const ents = Object.values(mp || {}).filter((e) => e && !isGenericPlaceholderLeaderName(e.name, item.number)).sort((a, b) => (Number(b.updatedAt) || 0) - (Number(a.updatedAt) || 0));
return ents.length ? String(ents[0].name).trim() : "";
};
const prevFinalName = prevRawName || pickLegacyDateBest(prevLegacyDates);
const remFinalName = remRawName || pickLegacyDateBest(remLegacyDates);
const chosenName = localIsNewer
? (prev.updatedAt > 0 ? prevFinalName : (prevFinalName || remFinalName))
: (remoteActiveUpdate > 0 ? remFinalName : (remFinalName || prevFinalName));
const chosenPhone = localIsNewer
? (prev.updatedAt > 0 ? (prev.phone || "") : (prev.phone || item.phone || ""))
: (remoteActiveUpdate > 0 ? (item.phone || "") : (item.phone || prev.phone || ""));
const chosenAddress = localIsNewer
? (prev.address !== undefined ? prev.address : (item.address || ""))
: (item.address !== undefined ? item.address : (prev.address || ""));
const chosenPassword = localIsNewer
? (prev.portalPassword !== undefined ? prev.portalPassword : (item.portalPassword || ""))
: (item.portalPassword !== undefined ? item.portalPassword : (prev.portalPassword || ""));
const chosenPasswordHash = localIsNewer
? (prev.updatedAt > 0 ? (prev.portalPasswordHash || (chosenPassword ? sha256Hex(chosenPassword) : "")) : (prev.portalPasswordHash || item.portalPasswordHash || ""))
: (remoteActiveUpdate > 0 ? (item.portalPasswordHash || (chosenPassword ? sha256Hex(chosenPassword) : "")) : (item.portalPasswordHash || prev.portalPasswordHash || ""));
const chosenBillMeta = localIsNewer
? (prev.updatedAt > 0 ? (prev.billMeta || null) : (prev.billMeta || item.billMeta || null))
: (remoteActiveUpdate > 0 ? (item.billMeta || null) : (item.billMeta || prev.billMeta || null));
const chosenLink = localIsNewer
? (prev.customShareLink || "")
: (item.customShareLink || prev.customShareLink || "");
const chosenShareSecret = localIsNewer
? prev.shareSecret || item.shareSecret || ""
: item.shareSecret || prev.shareSecret || "";
const chosenShareSalt = localIsNewer
? prev.shareSalt || item.shareSalt || ""
: item.shareSalt || prev.shareSalt || "";
const chosenLastLinkedName = localIsNewer
? (prev.lastLinkedName !== undefined ? prev.lastLinkedName : chosenName)
: (item.lastLinkedName !== undefined ? item.lastLinkedName : chosenName);
if (Boolean(prev.isDeleted) || chosenName !== prev.name || chosenPhone !== prev.phone || chosenAddress !== (prev.address || "") || chosenPasswordHash !== (prev.portalPasswordHash || "") || chosenLink !== prev.customShareLink || (png1 || null) !== (prev.png1 || null) || (png2 || null) !== (prev.png2 || null) || (bill ? bill.id : null) !== (prev.bill ? prev.bill.id : null)
) { changed = true;
}
const mergedCloudPngsByDate = {};
const cloudPngDates = new Set([...Object.keys((prev.pngsByDate && typeof prev.pngsByDate === "object") ? prev.pngsByDate : {}), ...Object.keys((item.pngsByDate && typeof item.pngsByDate === "object") ? item.pngsByDate : {}),]);
cloudPngDates.forEach((rawDk) => { const dk = normalizeDateKey(rawDk);
if (!dk) return;
const pb = (prev.pngsByDate && prev.pngsByDate[rawDk]) || (prev.pngsByDate && prev.pngsByDate[dk]) || {};
const rb = (item.pngsByDate && item.pngsByDate[rawDk]) || (item.pngsByDate && item.pngsByDate[dk]) || {};
const outB = {};
let hasB = false;
LEADER_PNG_SLOTS.forEach((pk) => {
const idK = `${pk}Id`;
const localWipedAt = Number(prev[`${pk}WipedAt`]) || 0;
const remoteWipedAt = Number(item[`${pk}WipedAt`]) || 0;
if ((localWipedAt > remoteActiveUpdate && !prev[pk] && !prev[idK]) || (remoteWipedAt > localActiveUpdate && !item[pk] && !item[idK])) {
return;
}
const pbCleared = pb[`${pk}Cleared`] === true;
const rbCleared = rb[`${pk}Cleared`] === true;
if ((localIsNewer && pbCleared) || (!localIsNewer && rbCleared)) {
outB[pk] = null;
outB[idK] = null;
outB[`${pk}Date`] = "";
outB[`${pk}Cleared`] = true;
hasB = true;
return;
}
if (isLoadedAssetValue(pb[pk]) && pb[idK] && !syncedAssetIds.has(pb[idK]) && !deletedSet.has(pb[idK])) { outB[pk] = pb[pk];
outB[idK] = pb[idK];
outB[`${pk}Date`] = dk;
hasB = true;
return;
}
let val = localIsNewer && isLoadedAssetValue(pb[pk]) ? pb[pk] : rb[pk] || null;
let vid = localIsNewer && pb[idK] ? pb[idK] : rb[idK] || null;
if (!vid && pb[idK] && !deletedSet.has(pb[idK]) && !(remoteWipedAt > localActiveUpdate)) vid = pb[idK];
if (vid && deletedSet.has(vid)) { outB[pk] = null;
outB[idK] = null;
outB[`${pk}Date`] = "";
return;
}
if (val === "__ASSET_REF__" || val === "__LOCAL_ASSET__" || (!isLoadedAssetValue(val) && vid)) { if (isLoadedAssetValue(pb[pk]) && (!vid || pb[idK] === vid)) { if (vid) syncedAssetIds.add(vid);
outB[pk] = pb[pk];
outB[idK] = pb[idK] || vid;
outB[`${pk}Date`] = dk;
hasB = true;
return;
}
if (vid) { leaderMissingAssets.push({ slot: pk, assetId: vid, billMeta: { dateKey: dk } });
outB[pk] = "__ASSET_REF__";
outB[idK] = vid;
outB[`${pk}Date`] = dk;
hasB = true;
return;
}
}
if (!val && isLoadedAssetValue(pb[pk]) && (!pb[idK] || !deletedSet.has(pb[idK])) && !(remoteWipedAt > localActiveUpdate)) { outB[pk] = pb[pk];
outB[idK] = pb[idK] || null;
outB[`${pk}Date`] = dk;
hasB = true;
return;
}
if (val || vid) { outB[pk] = val || null;
outB[idK] = vid || null;
outB[`${pk}Date`] = dk;
hasB = true;
}
});
if (hasB) mergedCloudPngsByDate[dk] = outB;
});
const chosenWatermark = localIsNewer
? normalizeLeaderWatermark(prev.watermark !== undefined ? prev.watermark : item.watermark)
: normalizeLeaderWatermark(item.watermark !== undefined ? item.watermark : prev.watermark);
hydratedLeaders.push(normalizeLeaderDateMaps({
id: item.id,
number: item.number,
name: chosenName,
nameDate: "",
namesByDate: {},
lastLinkedName: chosenLastLinkedName,
phone: chosenPhone,
address: chosenAddress,
portalPassword: chosenPassword,
portalPasswordHash: chosenPasswordHash, shareSecret: chosenShareSecret, shareSalt: chosenShareSalt, customShareLink: chosenLink, png1: png1 || null, png1Id: png1Id || null, png1Date: item.png1Date || prev.png1Date || "", png1WipedAt: Math.max(Number(item.png1WipedAt) || 0, Number(prev.png1WipedAt) || 0), png2: png2 || null, png2Id: png2Id || null, png2Date: item.png2Date || prev.png2Date || "", png2WipedAt: Math.max(Number(item.png2WipedAt) || 0, Number(prev.png2WipedAt) || 0), pngsByDate: mergedCloudPngsByDate, watermark: chosenWatermark || null, bill: bill || null, billMeta: chosenBillMeta, isDeleted: false, deletedAt: 0, updatedAt: Math.max(localActiveUpdate, remoteActiveUpdate), }));
});
appState.leaders = hydratedLeaders;
}
appState.purgedLeaderIds = [];
appState.deletedLeaderIds = [];
ensureLeaderSlots();
if (isAdminUnlocked() && ensureAllAdminShareSecrets()) { saveStateToDB();
}
const executePosterTask = async (task, thumbOnly = false) => { if (thumbOnly && remoteApiVersion >= 3) { const fetchedThumb = await fetchDriveAssetThumb(task.assetId);
if (!fetchedThumb) return false;
if (thumbMemoryCache.get(task.assetId) === fetchedThumb && !assetMemoryCache.has(task.assetId)) { task.placeholder.thumbDataUrl = fetchedThumb;
} else { task.placeholder.dataUrl = fetchedThumb;
delete task.placeholder.isAssetRef;
}
syncedAssetIds.add(task.assetId);
return true;
}
const fetchedUrl = await fetchDriveAsset(task.assetId);
if (!fetchedUrl) return false;
task.placeholder.dataUrl = fetchedUrl;
delete task.placeholder.isAssetRef;
syncedAssetIds.add(task.assetId);
return true;
};
const executeLeaderBundle = async (bundle, liveRefresh = false) => { const leaderObj = appState.leaders.find((l) => l.id === bundle.leaderId);
if (!leaderObj) return false;
const results = await Promise.all(bundle.items.map(async (entry) => { const url = await fetchDriveAsset(entry.assetId);
return applyLeaderAssetToMemory(leaderObj, entry.slot, entry.assetId, url, entry.billMeta,);
}),);
const anyUpdated = results.some(Boolean);
if (anyUpdated && liveRefresh && isAdminUnlocked()) { renderSingleLeaderCard(leaderObj.id);
}
return anyUpdated;
};
// 1) Load 1st today poster + first page thumbnails of active date FIRST (batched, no per-item flood)
const initTasks = [];
if (todayFirstTask) { initTasks.push(executePosterTask(todayFirstTask, false).then((ok) => { if (ok) changed = true;
}),);
}
if (remoteApiVersion >= 3 && priorityLibDate) { initTasks.push(loadDateStateFromDrive(priorityLibDate, 0, DATE_GALLERY_PAGE_SIZE).then((ok) => { if (ok) changed = true;
},),);
}
if (initTasks.length > 0) { await Promise.all(initTasks);
if (changed) updateAllLiveSlides();
}
if (changed && isAdminUnlocked()) { renderCalendar();
renderLeadersBatch(true);
}
// 2) Load visible leaders strictly in #1 -> #2 -> #3 order (PNG 1 + PNG 2 together per leader)
if (priorityLeaderBundles.length > 0) { const lResults = await runWithConcurrency(priorityLeaderBundles, 2, (b) => executeLeaderBundle(b, true),);
if (lResults.some(Boolean)) changed = true;
}
// 3) Legacy v1/v2 thumbnails fallback
if (remoteApiVersion < 3 && todayRestTasks.length > 0) { const legacyPosterTasks = todayRestTasks;
if (legacyPosterTasks.length > 0) { const rResults = await runWithConcurrency(legacyPosterTasks.slice(0, DATE_GALLERY_PAGE_SIZE), DOWNLOAD_CONCURRENCY, (t) => executePosterTask(t, true),);
if (rResults.some(Boolean)) { changed = true;
updateAllLiveSlides();
}
}
}
saveStateToDB();
if (changed || notify) { if (isAdminUnlocked()) { renderCalendar();
renderSavedLibrary();
}
}
let hasPendingLocalUploads = false;
try { hasPendingLocalUploads = buildCompactStatePayload(false).unsyncedAssets.length > 0;
} catch (err) {}
if (notify)
showToast("All posters & PNG frames refreshed from Google Drive!", "success",);
if (hasPendingLocalUploads && !isSyncingNow) { setTimeout(() => syncNowToCloud(true), 120);
} else if (!options.scanFolders && isAdminUnlocked() && !activeClientLeaderId) { const hasCustomizedLeaderMissingPng = (appState.leaders || []).some((l) => { if (!l || l.isDeleted) return false;
const customName = (l.name || "").trim();
const hasCustomDateName = Object.values((l && l.namesByDate && typeof l.namesByDate === "object") ? l.namesByDate : {}).some((entry) => {
const nm = typeof entry === "object" ? String(entry?.name ?? "") : String(entry ?? "");
return !isGenericPlaceholderLeaderName(nm, l.number);
});
const isCustomized = hasCustomDateName || !isGenericPlaceholderLeaderName(customName, l.number) || Boolean(l.phone) || Boolean(l.address) || Boolean(l.bill);
return (isCustomized && !isLoadedAssetValue(l.png1) && !isLoadedAssetValue(l.png2) && !l.png1Id && !l.png2Id);
},);
if (hasCustomizedLeaderMissingPng) { let alreadyScanned = false;
try { alreadyScanned = sessionStorage.getItem("osca_auto_drive_scan_v1") === "1";
if (!alreadyScanned)
sessionStorage.setItem("osca_auto_drive_scan_v1", "1");
} catch (_) {}
if (!alreadyScanned) { setTimeout(() => { if (!isPullingNow && !isSyncingNow && appState.gdriveUrl) { loadFromGoogleDrive(false, { scanFolders: true });
}
}, 300);
}
}
}
return true;
} catch (err) { if (notify) showToast("Could not refresh from Google Drive.", "error");
return false;
} finally { isPullingNow = false;
if (notify) setSyncPillVisible(false);
}
}
function startBackgroundCloudPolling() { if (autoPollInterval) clearInterval(autoPollInterval);
autoPollInterval = setInterval(() => { if (document.visibilityState === "visible" && appState.gdriveUrl && !isSyncingNow && !isPullingNow && !activeShareState) { if (activeClientLeaderId && activeClientLinkToken) { loadClientFastFromDrive(activeClientLinkToken, { isBackground: true });
} else if (!activeClientLeaderId) { loadFromGoogleDrive(false);
}
}
}, 25000);
}
/*************************************************************************
 * 14. MOBILE SHELL & INITIALIZATION
 *************************************************************************/
function scrollToMobileSection(sectionId, btnEl) { const el = document.getElementById(sectionId);
if (el) { el.scrollIntoView({ behavior: "smooth", block: "start" });
}
document.querySelectorAll(".mobile-nav-btn").forEach((b) => { b.classList.remove("text-cyan-400");
if (!b.classList.contains("text-cyan-300")) { b.classList.add("text-slate-300");
}
});
if (btnEl) { btnEl.classList.remove("text-slate-300");
btnEl.classList.add("text-cyan-400");
}
}
function toggleMobileSearchSheet(forceState) { const bar = document.getElementById("bottom-search-bar");
const input = document.getElementById("bottom-search-input");
const navBtn = document.getElementById("mobile-nav-search-btn");
if (!bar) return;
const isCurrentlyHidden = bar.classList.contains("hidden");
const shouldShow = typeof forceState === "boolean" ? forceState : isCurrentlyHidden;
bar.classList.toggle("hidden", !shouldShow);
if (navBtn) { navBtn.classList.toggle("text-cyan-400", shouldShow);
navBtn.classList.toggle("text-slate-300", !shouldShow);
}
if (shouldShow && input) { setTimeout(() => input.focus(), 60);
}
}
function escapeHtml(str) { return String(str || "")
.replace(/&/g, "&amp;")
.replace(/</g, "&lt;")
.replace(/>/g, "&gt;")
.replace(/"/g, "&quot;");
}
/*************************************************************************
 * 15. SELECTED-PHOTOS SHARING, LIGHTBOX & PURE-JS CRC-32 ZIP DOWNLOAD
 *************************************************************************/
function generateSecureShareId() { try { if (typeof crypto !== "undefined" && crypto.getRandomValues) { const buf = new Uint8Array(12);
crypto.getRandomValues(buf);
return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}
} catch (_) {}
return (Date.now().toString(36) + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 8)
);
}
function toggleDatePosterSelection(posterId) { if (!posterId) return;
if (selectedDatePosterIds.has(posterId)) { selectedDatePosterIds.delete(posterId);
} else { selectedDatePosterIds.add(posterId);
}
renderActiveDatePosters();
}
let activeCreatedShareContext = null;
function selectAllVisibleDatePosters() { const dateStr = appState.selectedDate;
const delSet = new Set(appState.deletedAssetIds || []);
const posters = (appState.postersByDate[dateStr] || []).filter((p) => p && p.id && !delSet.has(p.id),);
const visibleSlice = posters.slice(0, dateGalleryLimit);
visibleSlice.forEach((p) => selectedDatePosterIds.add(p.id));
renderActiveDatePosters();
}
function clearDatePosterSelection() { selectedDatePosterIds.clear();
renderActiveDatePosters();
}
function buildSelectedPhotoShareUrl(shareId) { const baseUrl = getBasePortalUrl();
const u = new URL(baseUrl);
u.search = "";
u.searchParams.set("share", shareId);
return u.toString();
}
async function createAndOpenSelectedPhotosShareModal() { const dateStr = appState.selectedDate || liveTodayStr;
const delSet = new Set(appState.deletedAssetIds || []);
const posters = (appState.postersByDate[dateStr] || []).filter((p) => p && p.id && selectedDatePosterIds.has(p.id) && !delSet.has(p.id),);
if (posters.length === 0) { showToast("Select at least 1 poster first to create a share link.", "error");
return;
}
const shareId = generateSecureShareId();
const titleInput = document.getElementById("photo-share-title-input");
const defaultHindiTitle = `चयनित पोस्टर — ${formatDisplayDate(dateStr)}`;
const shareTitle = (titleInput && titleInput.value.trim()) || defaultHindiTitle;
if (titleInput && !titleInput.value.trim()) { titleInput.value = defaultHindiTitle;
}
const shareItems = posters.map((p) => ({ id: p.id, kind: "poster", type: "image/jpeg", name: p.name || "Poster", dateKey: p.dateKey || dateStr, uploadedAt: p.uploadedAt || Date.now(), }));
const createdAt = Date.now();
activeCreatedShareContext = { shareId, title: shareTitle, dateKey: dateStr, createdAt, items: shareItems, };
saveLocalShareRecord({ shareId, title: shareTitle, dateKey: dateStr, createdAt, items: shareItems, });
if (appState.gdriveUrl) { try { const chunkedAssetsToUpload = [];
const lightShareItems = shareItems.map((rest) => { const copyIt = { ...rest };
const srcAsset = posters.find((p) => p.id === rest.id);
if (srcAsset && isLoadedAssetValue(srcAsset.dataUrl)) { if (isBlobRefValue(srcAsset.dataUrl) || srcAsset.dataUrl.length > 750000) { if (!syncedAssetIds.has(srcAsset.id)) chunkedAssetsToUpload.push({ asset: srcAsset, mime: srcAsset.type || "image/png", thumb: srcAsset.thumbDataUrl || thumbMemoryCache.get(srcAsset.id) || "" });
	} else if (srcAsset.dataUrl.startsWith("data:") && !syncedAssetIds.has(srcAsset.id)) { copyIt.assetDataUrl = srcAsset.dataUrl;
	if (srcAsset.thumbDataUrl) copyIt.thumbDataUrl = srcAsset.thumbDataUrl;
	} else if (/^https?:\/\//i.test(srcAsset.dataUrl)) {
	copyIt.directUrl = srcAsset.dataUrl;
	}
}
return copyIt;
});
for (const itemUp of chunkedAssetsToUpload) { showToast("Uploading selected poster to Drive for share link...", "info");
	try { await uploadLargeAssetToDriveChunks(itemUp.asset.id, itemUp.asset.dataUrl, { mime: itemUp.mime, thumbDataUrl: itemUp.thumb });
	syncedAssetIds.add(itemUp.asset.id);
	} catch (upErr) { console.warn("Chunk share asset upload skipped:", upErr); }
}
await postToDriveWithRetry({ action: "createShareLink", shareId, dateKey: dateStr, title: shareTitle, hasPosters: posters.length > 0, items: lightShareItems, });
} catch (err) { console.warn("Drive share link save fallback to local:", err);
}
}
const shareUrl = buildSelectedPhotoShareUrl(shareId);
const linkInput = document.getElementById("photo-share-link-input");
const subEl = document.getElementById("photo-share-modal-subtitle");
const waBtn = document.getElementById("photo-share-wa-btn");
if (linkInput) linkInput.value = shareUrl;
if (subEl) {
subEl.textContent = `${posters.length} poster(s) from ${formatDisplayDate(dateStr)} • Only selected files visible`;
}
if (waBtn) {
const hiCountText = `${posters.length} पोस्टर`;
const waText = encodeURIComponent(
`${shareTitle}\nदेखें और डाउनलोड करें (${hiCountText}):\n${shareUrl}`,
);
waBtn.href = `https://wa.me/?text=${waText}`;
}
const modal = document.getElementById("photo-share-modal");
if (modal) { modal.classList.remove("hidden");
modal.classList.add("flex");
}
showToast(
`Created secure share link for ${shareItems.length} selected poster(s)!`,
"success",);
}
function closePhotoShareModal() { activeCreatedShareContext = null;
const modal = document.getElementById("photo-share-modal");
if (modal) { modal.classList.add("hidden");
modal.classList.remove("flex");
}
}
async function copySelectedPhotoShareLink() { const input = document.getElementById("photo-share-link-input");
if (!input || !input.value) return;
try { await navigator.clipboard.writeText(input.value);
showToast("Selected share link copied!", "success");
} catch (_) { input.select();
document.execCommand("copy");
showToast("Selected share link copied!", "success");
}
}
function openSelectedPhotoSharePreview() { const input = document.getElementById("photo-share-link-input");
if (!input || !input.value) return;
window.open(input.value, "_blank", "noopener,noreferrer");
}
async function openPhotoLightbox(sourceType, dateOrShareKey, itemId) { const modal = document.getElementById("photo-lightbox-modal");
const imgEl = document.getElementById("photo-lightbox-img");
const loadingEl = document.getElementById("photo-lightbox-loading");
const titleEl = document.getElementById("photo-lightbox-title");
const dlBtn = document.getElementById("photo-lightbox-download-btn");
if (!modal || !imgEl) return;
let targetItem = null;
if (sourceType === "share" && activeShareState) { targetItem = (activeShareState.items || []).find((it) => it.id === itemId);
} else { targetItem = (appState.postersByDate[dateOrShareKey] || []).find((it) => it.id === itemId,);
}
if (!targetItem) return;
const isShareCtx = sourceType === "share" || Boolean(activeShareState);
activeLightboxAsset = { sourceType, dateOrShareKey, item: targetItem };
if (titleEl) { titleEl.textContent = targetItem.name || (isShareCtx ? "फुल क्वालिटी पोस्टर" : "Full Resolution Photo");
}
const thumbOrReady = getDisplayPosterSrc(targetItem);
if (thumbOrReady) { imgEl.src = thumbOrReady;
} else { imgEl.removeAttribute("src");
}
if (loadingEl) {
loadingEl.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-2"></i> ${
isShareCtx ? "ओरिजिनल क्वालिटी लोड हो रही है..." : "Loading original quality..."
}`;
}
if (dlBtn) {
dlBtn.innerHTML = `<i class="fa-solid fa-download"></i> ${
isShareCtx ? "ओरिजिनल डाउनलोड करें" : "Download Original"
}`;
dlBtn.onclick = () => downloadSinglePhotoFromLightbox();
}
const editLbBtn = document.getElementById("photo-lightbox-edit-btn");
if (editLbBtn) { const canEditLb = typeof canUseAdminStudioEditor === "function" && canUseAdminStudioEditor() && sourceType === "date" && !isShareCtx;
editLbBtn.classList.toggle("hidden", !canEditLb);
}
modal.classList.remove("hidden");
modal.classList.add("flex");
if (!targetItem.dataUrl || targetItem.isAssetRef) { if (loadingEl) loadingEl.classList.remove("hidden");
const fullUrl = sourceType === "share" ? await fetchShareAsset(dateOrShareKey, itemId, false)
: await ensurePosterOriginalLoaded(targetItem);
if (activeLightboxAsset && activeLightboxAsset.item && activeLightboxAsset.item.id === itemId && fullUrl) { targetItem.dataUrl = fullUrl;
delete targetItem.isAssetRef;
imgEl.src = getRenderSrc(fullUrl);
}
if (loadingEl) loadingEl.classList.add("hidden");
} else if (loadingEl) { loadingEl.classList.add("hidden");
}
}
function closePhotoLightbox() { const modal = document.getElementById("photo-lightbox-modal");
if (modal) { modal.classList.add("hidden");
modal.classList.remove("flex");
}
activeLightboxAsset = null;
}
async function downloadSinglePhotoFromLightbox() { if (!activeLightboxAsset || !activeLightboxAsset.item) return;
const { sourceType, item } = activeLightboxAsset;
if (sourceType === "share") { await downloadSingleSharedPhoto(item.id);
return;
}
const fullUrl = await ensurePosterOriginalLoaded(item);
if (!fullUrl) { showToast("Unable to download full original right now.", "error");
return;
}
const blob = await resolveAssetBlob(item.id, fullUrl);
if (blob) { triggerBlobDownload(blob, ensureUniqueDownloadFilename(normalizeShareDownloadFilename(item, 0), blob.type?.includes("png") ? "png" : "jpg"));
}
}
function normalizeShareDownloadFilename(item, index = 0) { const prefix = String(index + 1).padStart(3, "0");
const fallbackName = `photo_${index + 1}.jpg`;
const raw = String((item && item.name) || fallbackName)
.replace(/[\\/:*?"<>|]+/g, "_")
.trim();
if (/\.(png|jpg|jpeg|webp)$/i.test(raw)) return `${prefix}_${raw}`;
const isPng = item && typeof item.dataUrl === "string" && item.dataUrl.startsWith("data:image/png");
return `${prefix}_${raw}.${isPng ? "png" : "jpg"}`;
}
async function fetchShareAsset(shareId, assetId, thumbOnly = false) { if (!shareId || !assetId) return null;
if (!thumbOnly && assetMemoryCache.has(assetId)) { return assetMemoryCache.get(assetId);
}
if (thumbOnly) { if (assetMemoryCache.has(assetId)) return assetMemoryCache.get(assetId);
if (thumbMemoryCache.has(assetId)) return thumbMemoryCache.get(assetId);
}
const localKey = thumbOnly ? `thm_${assetId}` : assetId;
const rawCachedIDB = await readSingleAssetFromIDB(localKey);
const cachedIDB = thumbOnly ? rawCachedIDB : hydrateStoredAssetValue(assetId, rawCachedIDB);
if (cachedIDB) { if (thumbOnly) thumbMemoryCache.set(assetId, cachedIDB);
else assetMemoryCache.set(assetId, cachedIDB);
return cachedIDB;
}
if (thumbOnly) { const fullLocal = hydrateStoredAssetValue(assetId, await readSingleAssetFromIDB(assetId));
if (fullLocal) { assetMemoryCache.set(assetId, fullLocal);
return fullLocal;
}
}
if (!appState.gdriveUrl) return null;
const inflightKey = `share:${shareId}:${thumbOnly ? "thm" : "full"}:${assetId}`;
if (inFlightAssetPromises.has(inflightKey)) { return await inFlightAssetPromises.get(inflightKey);
}
const p = (async () => {
try {
const url = `${appState.gdriveUrl}?action=getShareAsset&shareId=${encodeURIComponent(shareId)}&id=${encodeURIComponent(assetId)}&thumb=${thumbOnly ? "1" : "0"}&t=${Date.now()}`;
const data = await fetchJsonWithTimeout(url, { cache: "no-store" }, 35000);
if (data && data.chunked && data.totalChunks > 0) {
const assembled = await assembleChunkedResponseToAsset(
assetId,
data.totalChunks,
data.totalLength || 0,
data.mime || "image/png",
async (ci) => {
const ch = await fetchJsonWithTimeout(
`${appState.gdriveUrl}?action=getShareAssetChunk&shareId=${encodeURIComponent(shareId)}&id=${encodeURIComponent(assetId)}&chunk=${ci}&t=${Date.now()}`,
{ cache: "no-store" }, 30000,);
return ch && ch.chunkData ? ch.chunkData : "";
},);
if (assembled) return assembled;
}
if (data && data.dataUrl) { if (data.isThumb) { thumbMemoryCache.set(assetId, data.dataUrl);
writeSingleAssetToIDB(`thm_${assetId}`, data.dataUrl);
} else { assetMemoryCache.set(assetId, data.dataUrl);
writeSingleAssetToIDB(assetId, data.dataUrl);
}
return data.dataUrl;
}
return null;
} finally { inFlightAssetPromises.delete(inflightKey);
}
})();
inFlightAssetPromises.set(inflightKey, p);
return await p;
}
function normalizeSharedGalleryItem(it) { if (!it || !it.id || it.kind === "reel" || String(it.type || "").startsWith("video/") || /\.(mp4|mov|webm|m4v)$/i.test(String(it.name || ""))) return null;
const thumbVal = it.thumbDataUrl || it.thumbUrl || thumbMemoryCache.get(it.id) || "";
if (thumbVal) thumbMemoryCache.set(it.id, thumbVal);
if (it.dataUrl) assetMemoryCache.set(it.id, it.dataUrl);
return { ...it, kind: "poster", type: it.type || "image/jpeg", thumbDataUrl: thumbVal, dataUrl: it.dataUrl || assetMemoryCache.get(it.id) || "", isAssetRef: !(it.dataUrl || assetMemoryCache.has(it.id)), };
}
async function enterSelectedPhotosShareView(shareId) { if (typeof closeStudioEditor === "function") closeStudioEditor(true);
document.documentElement.classList.add("is-client-link", "is-share-link");
document.documentElement.classList.remove("admin-locked");
document.getElementById("client-loading-screen")?.classList.add("hidden");
document.getElementById("admin-view")?.classList.add("hidden");
document.getElementById("client-view")?.classList.add("hidden");
document.getElementById("admin-header-controls")?.classList.add("hidden");
document.getElementById("bottom-search-bar")?.classList.add("hidden");
const shareMain = document.getElementById("shared-photos-view");
const errBanner = document.getElementById("share-error-banner");
const activeContent = document.getElementById("share-active-content");
if (shareMain) shareMain.classList.remove("hidden");
const modeBadge = document.getElementById("mode-badge");
if (modeBadge) {
modeBadge.innerHTML = `<i class="fa-solid fa-images text-[10px]"></i> शेयर की गई गैलरी`;
}
let initialBundle = null;
if (appState.gdriveUrl) {
try {
const res = await fetchEndpointJsonWithRedirect(
  (base) => `${base}?action=getShareBundle&shareId=${encodeURIComponent(shareId)}&offset=0&limit=${SHARE_PAGE_SIZE}&t=${Date.now()}`,
  { cache: "no-store" },
  12000,
);
if (res && (res.ok || res.validShare) && Array.isArray(res.items)) { initialBundle = res;
}
} catch (_) {}
}
if (!initialBundle) { const localRec = getLocalShareRecord(shareId);
if (localRec && Array.isArray(localRec.items)) {
initialBundle = { ok: true, validShare: true, shareId, title: localRec.title, dateKey: localRec.dateKey, hasPosters: localRec.hasPosters, totalCount: localRec.items.length, offset: 0, limit: SHARE_PAGE_SIZE, hasMore: localRec.items.length > SHARE_PAGE_SIZE, items: localRec.items.slice(0, SHARE_PAGE_SIZE).map((it) => ({ ...it, thumbDataUrl: thumbMemoryCache.get(it.id) || "", isAssetRef: true, })), };
}
}
if (!initialBundle || (!initialBundle.validShare && !initialBundle.ok)) { if (errBanner) errBanner.classList.remove("hidden");
if (activeContent) activeContent.classList.add("hidden");
return;
}
if (errBanner) errBanner.classList.add("hidden");
if (activeContent) activeContent.classList.remove("hidden");
const normalizedItems = (initialBundle.items || [])
.map(normalizeSharedGalleryItem)
.filter(Boolean);
const hasPosters = normalizedItems.length > 0 || Boolean(initialBundle.hasPosters);
const defaultHindiShareTitle = "चयनित पोस्टर";
const rawTitle = String(initialBundle.title || "").trim();
const displayHindiTitle = !rawTitle || /^Selected (Photos|Posters)/i.test(rawTitle)
? `${defaultHindiShareTitle}${initialBundle.dateKey ? ` — ${formatDisplayDate(initialBundle.dateKey)}` : ""}`
: rawTitle;
activeShareState = { shareId, title: displayHindiTitle, dateKey: initialBundle.dateKey || liveTodayStr, hasPosters, totalCount: Number(initialBundle.totalCount || normalizedItems.length || 0), offset: Number(normalizedItems.length || 0), hasMore: Boolean(initialBundle.hasMore), isLoadingMore: false, items: normalizedItems, failedZipItemIds: [], completedZipFiles: new Map(), };
const dateBadge = document.getElementById("share-view-date-badge");
const countPill = document.getElementById("share-view-count-pill");
const titleEl = document.getElementById("share-view-title");
if (dateBadge) { dateBadge.textContent = activeShareState.dateKey ? formatDisplayDate(activeShareState.dateKey)
: "चयनित तिथि";
}
if (countPill) { const tCount = activeShareState.totalCount;
countPill.textContent = `${tCount} पोस्टर`;
}
if (titleEl) { titleEl.textContent = activeShareState.title;
}
renderSharedPhotosGrid();
setupSharedPhotosObserver();
await hydrateMissingShareThumbnails(activeShareState.items);
}
function updateSharedGalleryProgressUI() { if (!activeShareState) return;
const total = Math.max(0, activeShareState.totalCount || 0);
const loaded = (activeShareState.items || []).filter((it) => Boolean(getDisplayPosterSrc(it)),).length;
const pct = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : 100;
const txtEl = document.getElementById("share-view-progress-text");
const pctEl = document.getElementById("share-view-progress-pct");
const barEl = document.getElementById("share-view-progress-bar");
if (txtEl) {
txtEl.textContent =
loaded >= total
? `सभी ${total} चयनित पोस्टर तैयार हैं`
: `लोड हो रहा है ${loaded} / ${total} चयनित पोस्टर...`;
}
if (pctEl) pctEl.textContent = `${pct}%`;
if (barEl) barEl.style.width = `${pct}%`;
}
function renderSharedPhotosGrid() { if (!activeShareState) return;
const grid = document.getElementById("shared-photos-grid");
const loadMoreWrap = document.getElementById("shared-photos-load-more-wrap");
if (!grid) return;
const visibleItems = activeShareState.items || [];
grid.innerHTML = visibleItems
.map((item, idx) => { const dispSrc = getDisplayPosterSrc(item);
return `
<div class="photo-grid-card group relative rounded-xl overflow-hidden bg-slate-900 border border-slate-700 hover:border-cyan-400/70 shadow-md flex flex-col transition"><button type="button" onclick="openPhotoLightbox('share', '${activeShareState.shareId}', '${item.id}')" class="relative w-full aspect-4-5 bg-slate-950 overflow-hidden block text-left"> ${
dispSrc
? `<img src="${dispSrc}" draggable="false" loading="lazy" decoding="async" referrerpolicy="no-referrer" alt="${escapeHtml(item.name || `पोस्टर ${idx + 1}`)}" class="w-full h-full object-cover group-hover:scale-105 transition duration-300" />`
: `<div class="w-full h-full flex flex-col items-center justify-center bg-slate-800/80 text-slate-400 text-[11px] font-bold animate-pulse gap-1.5 px-2 text-center">
<i class="fa-solid fa-image text-lg text-cyan-400"></i>
<span>लोड हो रहा है #${idx + 1}...</span>
</div>`
} <span class="osca-media-shield cursor-pointer" oncontextmenu="return false;" ondragstart="return false;"></span><span class="pointer-events-none z-20 absolute top-2 left-2 px-2 py-0.5 rounded-md bg-slate-950/85 border border-cyan-500/30 text-cyan-300 text-[10px] font-extrabold">
#${idx + 1} </span></button><div class="p-2 flex items-center justify-between gap-1.5 bg-slate-950/80 border-t border-slate-800">
<span class="text-[11px] font-semibold text-slate-300 truncate">${escapeHtml(item.name || `पोस्टर ${idx + 1}`)}</span>
<button type="button" onclick="downloadSingleSharedPhoto('${item.id}')" title="ओरिजिनल पोस्टर डाउनलोड करें" class="app-tap shrink-0 px-2.5 py-1.5 rounded-lg bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-[11px] font-extrabold flex items-center gap-1 transition"><i class="fa-solid fa-download"></i><span>सेव करें</span></button></div></div>
`;
})
.join("");
if (loadMoreWrap) { loadMoreWrap.classList.toggle("hidden", !activeShareState.hasMore);
}
updateSharedGalleryProgressUI();
}
async function hydrateMissingShareThumbnails(itemsList) { if (!activeShareState || !Array.isArray(itemsList) || itemsList.length === 0) { updateSharedGalleryProgressUI();
return;
}
const shareId = activeShareState.shareId;
const posterQueue = itemsList.filter((it) => it && it.id && !getDisplayPosterSrc(it));
if (posterQueue.length > 0) { await runWithConcurrency(posterQueue, DOWNLOAD_CONCURRENCY, async (item) => { const thumbOrFull = await fetchShareAsset(shareId, item.id, true);
if (thumbOrFull) { if (thumbMemoryCache.get(item.id) === thumbOrFull && !assetMemoryCache.has(item.id)) { item.thumbDataUrl = thumbOrFull;
} else { item.dataUrl = thumbOrFull;
item.isAssetRef = false;
}
renderSharedPhotosGrid();
return true;
}
return false;
});
}
updateSharedGalleryProgressUI();
}
async function loadMoreSharedPhotosBatch() { if (!activeShareState || !activeShareState.hasMore || activeShareState.isLoadingMore) { return;
}
activeShareState.isLoadingMore = true;
const shareId = activeShareState.shareId;
const nextOffset = activeShareState.items.length;
try { let nextItems = [];
let hasMore = false;
if (appState.gdriveUrl) {
const url = `${appState.gdriveUrl}?action=getShareBundle&shareId=${encodeURIComponent(shareId)}&offset=${nextOffset}&limit=${SHARE_PAGE_SIZE}&t=${Date.now()}`;
const res = await fetchJsonWithTimeout(url, { cache: "no-store" }, 12000);
if (res && (res.ok || res.validShare) && Array.isArray(res.items)) { nextItems = res.items;
hasMore = Boolean(res.hasMore);
}
} else { const localRec = getLocalShareRecord(shareId);
const slice = ((localRec && localRec.items) || []).slice(nextOffset, nextOffset + SHARE_PAGE_SIZE,);
nextItems = slice.map((it) => ({ ...it, thumbDataUrl: thumbMemoryCache.get(it.id) || "", isAssetRef: true, }));
hasMore = nextOffset + slice.length < ((localRec && localRec.items) || []).length;
}
const existingIds = new Set(activeShareState.items.map((x) => x.id));
const newlyAdded = [];
nextItems.forEach((raw) => { const normalized = normalizeSharedGalleryItem(raw);
if (!normalized || existingIds.has(normalized.id)) return;
activeShareState.items.push(normalized);
newlyAdded.push(normalized);
});
activeShareState.hasMore = hasMore;
renderSharedPhotosGrid();
await hydrateMissingShareThumbnails(newlyAdded);
} finally { if (activeShareState) activeShareState.isLoadingMore = false;
}
}
function setupSharedPhotosObserver() { if (typeof IntersectionObserver === "undefined") return;
const sentinel = document.getElementById("shared-photos-sentinel");
if (!sentinel) return;
if (sharedPhotosObserver) sharedPhotosObserver.disconnect();
sharedPhotosObserver = new IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) { loadMoreSharedPhotosBatch();
}
}, { rootMargin: "260px" },);
sharedPhotosObserver.observe(sentinel);
}
async function fetchShareAssetWithRetry(shareId, assetId, maxRetries = 2) { for (let attempt = 0; attempt <= maxRetries; attempt++) { const val = await fetchShareAsset(shareId, assetId, false);
if (val) return val;
if (attempt < maxRetries) { await new Promise((r) => setTimeout(r, 350 * (attempt + 1)));
}
}
return null;
}
async function downloadSingleSharedPhoto(itemId) { if (!activeShareState || !itemId) return;
const idx = activeShareState.items.findIndex((it) => it.id === itemId);
const item = idx >= 0 ? activeShareState.items[idx] : { id: itemId, name: "Selected_Photo.jpg" };
showToast("ओरिजिनल क्वालिटी डाउनलोड तैयार हो रहा है...", "info");
let dataUrl = item.dataUrl && !item.isAssetRef ? item.dataUrl : null;
if (!dataUrl) { dataUrl = await fetchShareAssetWithRetry(activeShareState.shareId, itemId, 2);
if (dataUrl && idx >= 0) { item.dataUrl = dataUrl;
item.isAssetRef = false;
}
}
if (!dataUrl) { showToast("डाउनलोड विफल रहा। कृपया नेटवर्क जांच कर पुनः प्रयास करें।", "error");
return;
}
const blob = await resolveAssetBlob(itemId, dataUrl);
if (!blob) { showToast("फ़ाइल डिकोड नहीं हो सकी।", "error");
return;
}
triggerBlobDownload(blob, ensureUniqueDownloadFilename(normalizeShareDownloadFilename(item, Math.max(0, idx)), blob.type?.includes("png") ? "png" : "jpg"));
showToast("ओरिजिनल पोस्टर डाउनलोड हो गया!", "success");
}
const CRC32_TABLE = (() => { const table = new Uint32Array(256);
for (let i = 0; i < 256; i++) { let c = i;
for (let k = 0; k < 8; k++) { c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
}
table[i] = c >>> 0;
}
return table;
})();
function crc32Uint8(bytes) { let crc = 0xffffffff;
for (let i = 0; i < bytes.length; i++) { crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
}
return (crc ^ 0xffffffff) >>> 0;
}
function buildZipBlob(entries) { const encoder = new TextEncoder();
const localParts = [];
const centralParts = [];
let offset = 0;
entries.forEach((entry) => { const nameBytes = encoder.encode(entry.name);
const dataBytes = entry.bytes;
const crc = crc32Uint8(dataBytes);
const size = dataBytes.length;
const lfh = new Uint8Array(30 + nameBytes.length);
const lfv = new DataView(lfh.buffer);
lfv.setUint32(0, 0x04034b50, true);
lfv.setUint16(4, 20, true);
lfv.setUint16(6, 0x0800, true); // UTF-8
lfv.setUint16(8, 0, true); // Store (method 0)
lfv.setUint16(10, 0, true);
lfv.setUint16(12, 0x5421, true);
lfv.setUint32(14, crc, true);
lfv.setUint32(18, size, true);
lfv.setUint32(22, size, true);
lfv.setUint16(26, nameBytes.length, true);
lfv.setUint16(28, 0, true);
lfh.set(nameBytes, 30);
localParts.push(lfh, dataBytes);
const cdh = new Uint8Array(46 + nameBytes.length);
const cdv = new DataView(cdh.buffer);
cdv.setUint32(0, 0x02014b50, true);
cdv.setUint16(4, 20, true);
cdv.setUint16(6, 20, true);
cdv.setUint16(8, 0x0800, true);
cdv.setUint16(10, 0, true);
cdv.setUint16(12, 0, true);
cdv.setUint16(14, 0x5421, true);
cdv.setUint32(16, crc, true);
cdv.setUint32(20, size, true);
cdv.setUint32(24, size, true);
cdv.setUint16(28, nameBytes.length, true);
cdv.setUint16(30, 0, true);
cdv.setUint16(32, 0, true);
cdv.setUint16(34, 0, true);
cdv.setUint16(36, 0, true);
cdv.setUint32(38, 0, true);
cdv.setUint32(42, offset, true);
cdh.set(nameBytes, 46);
centralParts.push(cdh);
offset += lfh.length + size;
});
const centralSize = centralParts.reduce((sum, part) => sum + part.length, 0);
const eocd = new Uint8Array(22);
const ev = new DataView(eocd.buffer);
ev.setUint32(0, 0x06054b50, true);
ev.setUint16(4, 0, true);
ev.setUint16(6, 0, true);
ev.setUint16(8, entries.length, true);
ev.setUint16(10, entries.length, true);
ev.setUint32(12, centralSize, true);
ev.setUint32(16, offset, true);
ev.setUint16(20, 0, true);
return new Blob([...localParts, ...centralParts, eocd], { type: "application/zip", });
}
async function fetchAllManifestItemsForShare(shareId) { if (!activeShareState) return [];
while (activeShareState.hasMore) { await loadMoreSharedPhotosBatch();
}
return activeShareState.items || [];
}
async function downloadAllSharedPhotosZip(onlyFailed = false) { if (!activeShareState) return;
const shareId = activeShareState.shareId;
const wrap = document.getElementById("share-zip-progress-wrap");
const statusEl = document.getElementById("share-zip-status");
const pctEl = document.getElementById("share-zip-pct");
const barEl = document.getElementById("share-zip-bar");
const retryBtn = document.getElementById("share-retry-failed-btn");
const dlAllBtn = document.getElementById("share-download-all-zip-btn");
if (wrap) wrap.classList.remove("hidden");
if (retryBtn) retryBtn.classList.add("hidden");
if (dlAllBtn) dlAllBtn.disabled = true;
try { const allItems = await fetchAllManifestItemsForShare(shareId);
if (!allItems.length) { showToast("ZIP में पैक करने के लिए कोई चयनित फ़ाइल नहीं है।", "error");
return;
}
const targets = onlyFailed
? allItems.filter((it) => activeShareState.failedZipItemIds.includes(it.id))
: allItems.filter((it) => !activeShareState.completedZipFiles.has(it.id));
let completedCount = activeShareState.completedZipFiles.size;
const totalCount = allItems.length;
const updateZipProgress = (msg) => { const pct = totalCount > 0 ? Math.round((completedCount / totalCount) * 100) : 100;
if (statusEl) statusEl.textContent = msg;
if (pctEl) pctEl.textContent = `${pct}%`;
if (barEl) barEl.style.width = `${pct}%`;
};
updateZipProgress(`डाउनलोड हो रहा है ${completedCount} / ${totalCount} फ़ाइलें...`);
const failedIds = [];
await runWithConcurrency(targets, ZIP_DOWNLOAD_CONCURRENCY, async (item) => { try { const idx = allItems.findIndex((x) => x.id === item.id);
let dataUrl = item.dataUrl && !item.isAssetRef ? item.dataUrl : null;
if (!dataUrl) { dataUrl = await fetchShareAssetWithRetry(shareId, item.id, 2);
}
if (!dataUrl) { failedIds.push(item.id);
return;
}
let blob = await resolveAssetBlob(item.id, dataUrl);
if (!blob) { failedIds.push(item.id);
return;
}
const bytes = new Uint8Array(await blob.arrayBuffer());
activeShareState.completedZipFiles.set(item.id, { name: normalizeShareDownloadFilename({ ...item, dataUrl }, Math.max(0, idx)), bytes, });
completedCount = activeShareState.completedZipFiles.size;
updateZipProgress(`तैयार: ${completedCount} / ${totalCount} फ़ाइलें...`);
} catch (_) { failedIds.push(item.id);
}
});
activeShareState.failedZipItemIds = failedIds;
if (failedIds.length > 0 && retryBtn) { retryBtn.classList.remove("hidden");
if (statusEl) {
statusEl.textContent = `${completedCount}/${totalCount} तैयार • ${failedIds.length} विफल (पुनः प्रयास करें)`;
}
showToast(
`${failedIds.length} फ़ाइलें डाउनलोड नहीं हो सकीं। कृपया पुनः प्रयास बटन दबाएं।`,
"error",);
return;
}
updateZipProgress(`ZIP फ़ाइल बन रही है (${completedCount} फ़ाइलें)...`);
const orderedEntries = [];
const usedZipNames = new Set();
allItems.forEach((it) => { const fileObj = activeShareState.completedZipFiles.get(it.id);
if (fileObj) { let finalName = fileObj.name;
	if (usedZipNames.has(finalName.toLowerCase())) { finalName = ensureUniqueDownloadFilename(finalName, /\.jpe?g$/i.test(finalName) ? "jpg" : "png");
	}
	usedZipNames.add(finalName.toLowerCase());
	orderedEntries.push({ name: finalName, bytes: fileObj.bytes });
}
});
const zipBlob = buildZipBlob(orderedEntries);
const zipFilename = `OSCA_Selected_${activeShareState.dateKey || liveTodayStr}_${orderedEntries.length}_Files.zip`;
triggerBlobDownload(zipBlob, zipFilename);
updateZipProgress(`ZIP तैयार है (${orderedEntries.length} चयनित फ़ाइलें)!`);
showToast(`${zipFilename} डाउनलोड हो गया!`, "success");
} finally { if (dlAllBtn) dlAllBtn.disabled = false;
}
}
function retryFailedSharedZip() { return downloadAllSharedPhotosZip(true);
}
/*************************************************************************
 * 16. ADMIN-ONLY POSTER & TRANSPARENT PNG STUDIO EDITOR
 *************************************************************************/
const STUDIO_CANVAS_SIZES = { "1080x1350": [1080, 1350], "1080x1080": [1080, 1080], "1080x1920": [1080, 1920], "1920x1080": [1920, 1080], "1080x1440": [1080, 1440], };
const studioRasterCache = new Map();
let studioRasterSeq = 0;
let studioLayerSeq = 0;
let studioState = null;
let studioBaseFilteredCache = { key: "", canvas: null };
const studioLayerFilteredCache = new Map();
let studioUnderlayCache = { idx: -1, dateKey: "", img: null, total: 0 };
let studioPointerDrag = null;
let studioPointerWired = false;
let studioViewportObserver = null;
let studioCompareHold = false;
let studioRenderRaf = 0;
let studioWatermarkImgCache = { src: "", img: null };
async function ensureStudioWatermarkImageLoaded() {
	if (!studioState) return null;
	const src = resolveLeaderWatermarkSrc(studioState.wm);
	if (studioWatermarkImgCache.src === src && studioWatermarkImgCache.img) {
		return studioWatermarkImgCache.img;
	}
	const img = await loadStudioUntaintedImage(src).catch(() => null);
	if (img && studioState) {
		studioWatermarkImgCache = { src, img };
		scheduleStudioRender();
	}
	return img;
}
function makeDefaultStudioAdj() { return { brightness: 0, contrast: 0, saturation: 0, vibrance: 0, warmth: 0, hue: 0, highlights: 0, shadows: 0, fade: 0, sharpness: 0, vignette: 0, blur: 0, opacity: 100 };
}
function canUseAdminStudioEditor() { const htmlEl = document.documentElement;
	if (htmlEl.classList.contains("is-client-link") || htmlEl.classList.contains("is-share-link") || htmlEl.classList.contains("admin-locked")
	) { return false;
	}
	return (isAdminUnlocked() && !isLeaderDirectoryReadOnly && !activeClientLeaderId && !(activeShareState && activeShareState.shareId)
	);
}
function makeStudioBlankCanvas(w, h) { const c = document.createElement("canvas");
	c.width = Math.max(1, Math.round(w));
	c.height = Math.max(1, Math.round(h));
	return c;
}
function cloneStudioCanvas(src) { if (!src) return null;
	const w = src.naturalWidth || src.width || 1;
	const h = src.naturalHeight || src.height || 1;
	const c = makeStudioBlankCanvas(w, h);
	c.getContext("2d").drawImage(src, 0, 0, w, h);
	return c;
}
function registerStudioRaster(imgOrCanvas, maxDim = 2400) { if (!imgOrCanvas) return "";
	const sw = imgOrCanvas.naturalWidth || imgOrCanvas.width || 0;
	const sh = imgOrCanvas.naturalHeight || imgOrCanvas.height || 0;
	if (!sw || !sh) return "";
	const scale = Math.min(1, maxDim / Math.max(sw, sh));
	const dw = Math.max(1, Math.round(sw * scale));
	const dh = Math.max(1, Math.round(sh * scale));
	const c = makeStudioBlankCanvas(dw, dh);
	const cx = c.getContext("2d");
	cx.imageSmoothingEnabled = true;
	cx.imageSmoothingQuality = "high";
	cx.drawImage(imgOrCanvas, 0, 0, dw, dh);
	const rid = `sr_${++studioRasterSeq}`;
	studioRasterCache.set(rid, c);
	return rid;
}
function scheduleStudioRender() { if (studioRenderRaf) return;
	studioRenderRaf = requestAnimationFrame(() => { studioRenderRaf = 0; renderStudioCanvas(); });
}
function cloneStudioSnapshot(st) { return JSON.parse(JSON.stringify({ canvasW: st.canvasW, canvasH: st.canvasH, bgMode: st.bgMode, bgValue: st.bgValue, bgEnd: st.bgEnd || "", baseRasterId: st.baseRasterId, baseOrigRasterId: st.baseOrigRasterId, baseFit: st.baseFit, baseLocked: Boolean(st.baseLocked), baseVisible: st.baseVisible !== false, baseScale: st.baseScale || 100, baseX: st.baseX || 0, baseY: st.baseY || 0, rot90: st.rot90, angle: st.angle, flipH: st.flipH, flipV: st.flipV, adj: st.adj, paintRasterId: st.paintRasterId, paintLocked: Boolean(st.paintLocked), paintVisible: st.paintVisible !== false, layers: st.layers, wm: st.wm ? normalizeLeaderWatermark(st.wm) : createDefaultLeaderWatermark(), }),);
}
function commitStudioHistory(label = "") { if (!studioState) return;
	const snap = cloneStudioSnapshot(studioState);
	const curEntry = studioState.history[studioState.historyIdx];
	if (curEntry && JSON.stringify(curEntry.snap) === JSON.stringify(snap)) { syncStudioToolbarStates();
	return;
	}
	studioState.history = studioState.history.slice(0, studioState.historyIdx + 1);
	studioState.history.push({ label: String(label || "edit"), snap });
	if (studioState.history.length > 50) { studioState.history.shift();
	}
	studioState.historyIdx = studioState.history.length - 1;
	syncStudioToolbarStates();
}
function restoreStudioSnapshot(entryOrSnap) { if (!studioState || !entryOrSnap) return;
	const snap = entryOrSnap.snap || entryOrSnap;
	Object.assign(studioState, { canvasW: snap.canvasW, canvasH: snap.canvasH, bgMode: snap.bgMode, bgValue: snap.bgValue, bgEnd: snap.bgEnd || "", baseRasterId: snap.baseRasterId, baseOrigRasterId: snap.baseOrigRasterId, baseFit: snap.baseFit, baseLocked: Boolean(snap.baseLocked), baseVisible: snap.baseVisible !== false, baseScale: snap.baseScale || 100, baseX: snap.baseX || 0, baseY: snap.baseY || 0, rot90: snap.rot90, angle: snap.angle, flipH: snap.flipH, flipV: snap.flipV, adj: { ...makeDefaultStudioAdj(), ...(snap.adj || {}) }, paintRasterId: snap.paintRasterId, paintLocked: Boolean(snap.paintLocked), paintVisible: snap.paintVisible !== false, layers: JSON.parse(JSON.stringify(snap.layers || [])), wm: snap.wm ? normalizeLeaderWatermark(snap.wm) : createDefaultLeaderWatermark(), });
	if (studioState.selectedLayerId && !studioState.layers.some((l) => l.id === studioState.selectedLayerId)
	) { studioState.selectedLayerId = null;
	if (studioState.targetRef !== "__WM__" && studioState.targetRef !== "__PAINT__") studioState.targetRef = "__BASE__";
	}
	studioBaseFilteredCache.key = "";
	studioLayerFilteredCache.clear();
	ensureStudioWatermarkImageLoaded();
	const szSel = document.getElementById("se-canvas-size");
	const curKey = `${studioState.canvasW}x${studioState.canvasH}`;
	if (szSel && STUDIO_CANVAS_SIZES[curKey]) szSel.value = curKey;
	resizeStudioStageElement();
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function studioUndo() { if (!studioState || studioState.historyIdx <= 0) return;
	studioState.historyIdx -= 1;
	const item = studioState.history[studioState.historyIdx];
	restoreStudioSnapshot(item);
	syncStudioToolbarStates();
}
function studioRedo() { if (!studioState || studioState.historyIdx >= studioState.history.length - 1) return;
	studioState.historyIdx += 1;
	const item = studioState.history[studioState.historyIdx];
	restoreStudioSnapshot(item);
	syncStudioToolbarStates();
}
function jumpStudioHistoryTo(idx) { if (!studioState || idx < 0 || idx >= studioState.history.length) return;
	studioState.historyIdx = idx;
	restoreStudioSnapshot(studioState.history[idx]);
	syncStudioToolbarStates();
	document.getElementById("se-history-popover")?.classList.add("hidden");
}
function toggleStudioHistoryPopover() { if (!studioState) return;
	const pop = document.getElementById("se-history-popover");
	if (!pop) return;
	const openNow = pop.classList.contains("hidden");
	pop.classList.toggle("hidden", !openNow);
	if (openNow) {
	pop.innerHTML = `<div class="flex items-center justify-between px-1 pb-1 border-b border-slate-800"><span class="text-[10px] font-extrabold text-indigo-300 uppercase">History (${studioState.historyIdx + 1}/${studioState.history.length})</span><button type="button" onclick="document.getElementById('se-history-popover')?.classList.add('hidden')" class="text-slate-400 hover:text-white text-[10px]">✕</button></div>` + studioState.history.map((h, i) => {
	const active = i === studioState.historyIdx;
	return `<button type="button" onclick="jumpStudioHistoryTo(${i})" class="w-full text-left px-2 py-1 rounded-lg flex items-center justify-between text-[11px] ${active ? "bg-indigo-600/40 text-white font-extrabold border border-indigo-400/50" : i > studioState.historyIdx ? "text-slate-500 hover:bg-slate-800/70" : "text-slate-200 hover:bg-slate-800"}"><span>#${i + 1} • ${escapeHtml(h.label || "edit")}</span>${active ? '<span class="text-[9px] text-cyan-300">NOW</span>' : ""}</button>`;
	}).reverse().join("");
	}
}
function resetStudioEdits() { if (!studioState || !studioState.history.length) return;
	studioState.selectedLayerId = null;
	studioState.targetRef = "__BASE__";
	studioState.cropState = null;
	restoreStudioSnapshot(studioState.history[0]);
	commitStudioHistory("reset");
	showToast("Studio edits reset to original.", "info");
}
function closeStudioEditor(force = false) { const modal = document.getElementById("studio-editor-modal");
	if (modal) { modal.classList.add("hidden");
	modal.classList.remove("flex");
	}
	if (studioRenderRaf) { cancelAnimationFrame(studioRenderRaf); studioRenderRaf = 0; }
	document.getElementById("se-history-popover")?.classList.add("hidden");
	if (!force && !studioState) return;
	studioState = null;
	studioBaseFilteredCache = { key: "", canvas: null };
	studioLayerFilteredCache.clear();
	studioUnderlayCache = { idx: -1, dateKey: "", img: null, total: 0 };
	studioPointerDrag = null;
	studioCompareHold = false;
	studioRasterCache.clear();
	studioRasterSeq = 0;
}
async function loadStudioUntaintedImage(rawSrc, assetId = "") { if (!rawSrc || rawSrc === "__ASSET_REF__" || rawSrc === "__LOCAL_ASSET__") return null;
	let objUrlToRevoke = "";
	try { if (isBlobRefValue(rawSrc)) { const bid = getBlobRefId(rawSrc) || assetId;
	const blob = await resolveAssetBlob(bid, rawSrc);
	if (!blob) return null;
	objUrlToRevoke = URL.createObjectURL(blob);
	return await loadImageElement(objUrlToRevoke);
	}
	if (rawSrc.startsWith("data:") || rawSrc.startsWith("blob:")) { return await loadImageElement(rawSrc);
	}
	if (/^https?:\/\//i.test(rawSrc)) {
	const drvId = extractDriveFileId(rawSrc);
	if (drvId && appState.gdriveUrl) { try { const fetched = await fetchDriveFileViaAppsScript(drvId);
	if (fetched) {
	if (isBlobRefValue(fetched)) {
	const b = await resolveAssetBlob(`drv_${drvId}`, fetched);
	if (b) { objUrlToRevoke = URL.createObjectURL(b);
	return await loadImageElement(objUrlToRevoke);
	}
	} else { return await loadImageElement(fetched);
	}
	}
	} catch (_) {}
	}
	const corsData = await loadExternalCorsDataUrl(rawSrc);
	return await loadImageElement(corsData || rawSrc);
	}
	} catch (err) { console.warn("Studio image resolve warning:", err);
	} finally { if (objUrlToRevoke) { setTimeout(() => { try { URL.revokeObjectURL(objUrlToRevoke); } catch (_) {} }, 1500);
	}
	}
	return null;
}
function populateStudioManageDropdown() { const sel = document.getElementById("se-manage-select");
	if (!sel || !studioState) return;
	const dKey = studioState.targetDate || liveTodayStr;
	if (studioState.mode === "png") {
	const activeLeaders = (appState.leaders || []).filter((l) => l && !isLeaderMarkedDeleted(l) && (!isGenericPlaceholderLeaderName(l.name, l.number) || Boolean(getLeaderNameForDateStrict(l, dKey)) || Boolean(getLeaderPngForDateStrict(l, "png1", dKey).data) || Boolean(getLeaderPngForDateStrict(l, "png2", dKey).data) || l.id === studioState.leaderId || l.number <= 10)).slice(0, 60);
	sel.innerHTML = activeLeaders.map((l) => `<option value="leader:${l.id}" ${l.id === studioState.leaderId ? "selected" : ""}>#${l.number} ${escapeHtml(getLeaderDisplayNameForDate(l, dKey).slice(0, 18))}</option>`).join("");
	} else {
	const posters = getStrictPostersForDate(dKey, false);
	sel.innerHTML = `<option value="new_poster">+ New Poster (${formatDisplayDate(dKey)})</option>` + posters.map((p, idx) => `<option value="poster:${p.id}" ${p.id === studioState.posterId ? "selected" : ""}>Poster #${idx + 1} (${escapeHtml((p.name || p.id).slice(0, 16))})</option>`).join("");
	if (studioState.posterId) sel.value = `poster:${studioState.posterId}`;
	else sel.value = "new_poster";
	}
}
async function switchStudioWorkspaceMode(targetMode) { if (!studioState || studioState.mode === targetMode) return;
	const dKey = studioState.targetDate || getContextTargetDate();
	if (targetMode === "png") {
	const targetLeader = appState.leaders.find((l) => l && !isLeaderMarkedDeleted(l) && (l.id === studioState.leaderId || !isGenericPlaceholderLeaderName(l.name, l.number) || Boolean(getLeaderPngForDateStrict(l, "png1", dKey).data))) || appState.leaders.find((l) => l && !isLeaderMarkedDeleted(l));
	if (!targetLeader) { showToast("No active leader slot available.", "error"); return; }
	await openLeaderPngStudioEditor(targetLeader.id, studioState.slotKey || "png1", dKey);
	} else {
	const posters = getStrictPostersForDate(dKey, false);
	if (posters.length > 0) await openPosterStudioEditor(dKey, posters[0].id);
	else await openNewPosterStudio();
	}
}
async function switchStudioManagedTarget(val) { if (!studioState || !val) return;
	const dKey = studioState.targetDate || getContextTargetDate();
	if (val === "new_poster") { await openStudioWithConfig({ mode: "poster", dateKey: dKey, size: [1080, 1350] });
	} else if (val.startsWith("poster:")) { await openPosterStudioEditor(dKey, val.slice(7));
	} else if (val.startsWith("leader:")) { await openLeaderPngStudioEditor(val.slice(7), studioState.slotKey || "png1", dKey);
	}
}
async function openStudioWithConfig(cfg) { if (!canUseAdminStudioEditor()) { showToast("Admin access required for Studio Editor.", "error");
	return;
	}
	const modal = document.getElementById("studio-editor-modal");
	if (!modal) return;
	closeStudioEditor(true);
	let baseRid = "";
	if (cfg.baseSrc) { const img = await loadStudioUntaintedImage(cfg.baseSrc, cfg.assetId || "");
	if (img) baseRid = registerStudioRaster(img, 2400);
	else if (cfg.requireBase) { showToast("Could not load image pixels into Studio (check connection/Drive link).", "error");
	return;
	}
	}
	const isPngMode = cfg.mode === "png";
	const [cw, ch] = cfg.size || [1080, 1350];
	const initialLayers = [];
	if (isPngMode && baseRid) { const srcC = studioRasterCache.get(baseRid);
	const sw = srcC?.width || cw;
	const sh = srcC?.height || ch;
	const sc = Math.min(cw / sw, ch / sh);
	initialLayers.push({
	id: `sl_${++studioLayerSeq}`,
	type: "image", name: cfg.slotKey === "png2" ? "PNG Frame 2" : "PNG Frame 1", visible: true, locked: false, x: Math.round(cw / 2), y: Math.round(ch / 2), w: Math.round(sw * sc), h: Math.round(sh * sc), rot: 0, flipH: false, flipV: false, opacity: 1, blendMode: "source-over", shadowEnabled: false, adj: makeDefaultStudioAdj(), rasterId: baseRid, origRasterId: baseRid, clip: "rect", borderWidth: 0, borderColor: "#facc15", });
	}
	const initialWmLeaderObj = (cfg.leaderId ? appState.leaders.find((l) => l && l.id === cfg.leaderId) : null)
		|| appState.leaders.find((l) => l && !isLeaderMarkedDeleted(l) && (!isGenericPlaceholderLeaderName(l.name, l.number) || l.watermark?.enabled || l.number === 1))
		|| appState.leaders[0];
	const initialWm = normalizeLeaderWatermark(initialWmLeaderObj?.watermark) || createDefaultLeaderWatermark();
	studioState = {
	mode: cfg.mode || "poster",
	targetDate: cfg.dateKey || normalizeDateKey(appState.selectedDate) || liveTodayStr,
	posterId: cfg.posterId || "",
	leaderId: cfg.leaderId || "",
	slotKey: cfg.slotKey || "png1",
	wmLeaderId: initialWmLeaderObj?.id || "1",
	wm: initialWm,
	canvasW: cw,
	canvasH: ch,
	bgMode: isPngMode ? "transparent" : baseRid ? "transparent" : "grad",
	bgValue: isPngMode ? "" : "#070a12,#0e2954",
	bgEnd: "#0e2954",
	baseRasterId: isPngMode ? "" : baseRid,
	baseOrigRasterId: baseRid,
	baseFit: isPngMode ? "contain" : "cover",
	baseLocked: false,
	baseVisible: true,
	baseScale: 100,
	baseX: 0,
	baseY: 0,
	moveStepPx: 10,
	rot90: 0,
	angle: 0,
	flipH: false,
	flipV: false,
	adj: makeDefaultStudioAdj(),
	paintRasterId: "",
	paintLocked: false,
	paintVisible: true,
	layers: initialLayers,
	selectedLayerId: initialLayers[0]?.id || null,
	targetRef: initialLayers[0]?.id || "__BASE__",
	layersDrawerOpen: false,
	activeTab: isPngMode ? (initialLayers.length ? "elements" : "text") : baseRid ? "adjust" : "elements",
	pointerMode: "select",
	brush: { color: "#22d3ee", size: 24, soft: 30, opacity: 1, smooth: true },
	showGrid: false,
	toolsCollapsed: false,
	zoomScale: 0,
	showUnderlay: isPngMode,
	underlayIdx: cfg.underlayIdx !== undefined ? cfg.underlayIdx : (slideIndex || 0),
	cropState: null,
	cropShape: "rect",
	eyedropperActive: false,
	detectedPalette: [],
	recommendedThemes: [],
	history: [],
	historyIdx: -1,
	};
	wireStudioCanvasPointer();
	modal.classList.remove("hidden");
	modal.classList.add("flex");
	const asideEl = document.getElementById("se-inspector-aside");
	if (asideEl) asideEl.classList.remove("hidden");
	const szSel = document.getElementById("se-canvas-size");
	if (szSel) szSel.value = `${cw}x${ch}`;
	const titleEl = document.getElementById("se-mode-title");
	const subEl = document.getElementById("se-mode-sub");
	const copyLbl = document.getElementById("se-save-copy-label");
	const primLbl = document.getElementById("se-save-primary-label");
	const underlayWrap = document.getElementById("se-underlay-wrap");
	const slotSwitch = document.getElementById("se-slot-switch");
	document.getElementById("se-mode-tab-poster")?.classList.toggle("bg-cyan-500", !isPngMode);
	document.getElementById("se-mode-tab-poster")?.classList.toggle("text-slate-950", !isPngMode);
	document.getElementById("se-mode-tab-png")?.classList.toggle("bg-cyan-500", isPngMode);
	document.getElementById("se-mode-tab-png")?.classList.toggle("text-slate-950", isPngMode);
	if (isPngMode) { const lObj = appState.leaders.find((l) => l.id === studioState.leaderId);
	const lName = lObj ? `#${lObj.number} ${getLeaderDisplayNameForDate(lObj, studioState.targetDate)}` : "Leader";
	const sLabel = studioState.slotKey === "png2" ? "PNG Frame 2" : "PNG Frame 1";
	const altSlot = studioState.slotKey === "png2" ? "Frame 1" : "Frame 2";
	if (titleEl) titleEl.textContent = `${sLabel} Studio`;
	if (subEl) subEl.textContent = `${lName} • ${formatDisplayDate(studioState.targetDate)}`;
	if (copyLbl) copyLbl.textContent = `Copy to ${altSlot}`;
	if (primLbl) primLbl.textContent = `Save ${studioState.slotKey === "png2" ? "Frame 2" : "Frame 1"}`;
	if (underlayWrap) underlayWrap.classList.remove("hidden");
	if (slotSwitch) slotSwitch.classList.remove("hidden");
	document.getElementById("se-slot-btn-png1")?.classList.toggle("bg-cyan-500", studioState.slotKey !== "png2");
	document.getElementById("se-slot-btn-png1")?.classList.toggle("text-slate-950", studioState.slotKey !== "png2");
	document.getElementById("se-slot-btn-png2")?.classList.toggle("bg-cyan-500", studioState.slotKey === "png2");
	document.getElementById("se-slot-btn-png2")?.classList.toggle("text-slate-950", studioState.slotKey === "png2");
	} else { const isUpdate = Boolean(studioState.posterId);
	if (titleEl) titleEl.textContent = isUpdate ? "Edit 4:5 Poster" : "Create 4:5 Poster";
	if (subEl) subEl.textContent = `${formatDisplayDate(studioState.targetDate)} • Poster Studio`;
	if (copyLbl) copyLbl.textContent = "Save New Poster";
	if (primLbl) primLbl.textContent = isUpdate ? "Update Poster" : "Save Poster";
	if (underlayWrap) underlayWrap.classList.add("hidden");
	if (slotSwitch) slotSwitch.classList.add("hidden");
	}
	populateStudioManageDropdown();
	populateStudioWatermarkLeaderDropdown();
	await ensureStudioWatermarkImageLoaded();
	commitStudioHistory("Init");
	switchStudioTab(studioState.activeTab);
	setStudioPointerMode("select");
	setTimeout(resizeStudioStageElement, 30);
	if (isPngMode) await loadStudioUnderlayPoster();
	refreshStudioSmartRecommendations(false);
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function switchStudioLeaderSlot(targetSlot) { if (!studioState || studioState.mode !== "png" || !studioState.leaderId) return;
	if (targetSlot === studioState.slotKey) return;
	openLeaderPngStudioEditor(studioState.leaderId, targetSlot, studioState.targetDate);
}
function toggleStudioToolsDrawer() { if (!studioState) return;
	studioState.toolsCollapsed = !studioState.toolsCollapsed;
	const aside = document.getElementById("se-inspector-aside");
	const btn = document.getElementById("se-toggle-tools-btn");
	if (aside) { aside.classList.toggle("hidden", studioState.toolsCollapsed);
	aside.classList.toggle("lg:flex", studioState.toolsCollapsed);
	}
	if (btn) {
	btn.innerHTML = studioState.toolsCollapsed
	? `<i class="fa-solid fa-chevron-up mr-1"></i>Tools`
	: `<i class="fa-solid fa-chevron-down mr-1"></i>Hide`;
	}
	setTimeout(resizeStudioStageElement, 30);
}
async function openNewPosterStudio() { await openStudioWithConfig({ mode: "poster", dateKey: normalizeDateKey(appState.selectedDate) || liveTodayStr, size: [1080, 1350], });
}
async function openPosterStudioEditor(dateKey, posterId) { if (!canUseAdminStudioEditor()) return;
	const dKey = normalizeDateKey(dateKey) || normalizeDateKey(appState.selectedDate) || liveTodayStr;
	const list = appState.postersByDate[dKey] || [];
	const poster = list.find((p) => p && p.id === posterId);
	if (!poster) { showToast("Poster not found for editing.", "error");
	return;
	}
	const src = await ensurePosterOriginalLoaded(poster);
	await openStudioWithConfig({ mode: "poster", dateKey: dKey, posterId: poster.id, assetId: poster.id, baseSrc: src || getDisplayPosterSrc(poster), requireBase: true, size: [1080, 1350], });
}
async function openLeaderPngStudioEditor(leaderId, slotKey = "png1", dateOverride = null) { if (!canUseAdminStudioEditor()) return;
	const leader = appState.leaders.find((l) => l.id === leaderId);
	if (!leader) return;
	const dKey = normalizeDateKey(dateOverride) || normalizeDateKey(appState.selectedDate) || liveTodayStr;
	const slot = getLeaderPngForDateStrict(leader, slotKey, dKey);
	let src = slot.data;
	if (src === "__ASSET_REF__" && slot.id && appState.gdriveUrl) { src = await fetchDriveAsset(slot.id);
	}
	const hasExisting = isLoadedAssetValue(src);
	const framePosters = getStrictlyCurrentDatePosters(dKey);
	const initialUnderlayIdx = getFrameSlideIndex(framePosters.length, slotKey);
	await openStudioWithConfig({ mode: "png", leaderId: leader.id, slotKey, dateKey: dKey, assetId: slot.id || "", baseSrc: hasExisting ? src : "", requireBase: false, size: [1080, 1350], underlayIdx: initialUnderlayIdx, });
}
function editCurrentLightboxPoster() { if (!canUseAdminStudioEditor() || !activeLightboxAsset || activeLightboxAsset.sourceType !== "date") return;
	const { dateOrShareKey, item } = activeLightboxAsset;
	closePhotoLightbox();
	if (item && item.id) { openPosterStudioEditor(dateOrShareKey, item.id);
	}
}
function resizeStudioStageElement() { if (!studioState) return;
	const vp = document.getElementById("se-viewport");
	const shell = document.getElementById("se-stage-shell");
	if (!vp || !shell) return;
	const rect = vp.getBoundingClientRect();
	const isSmall = window.innerWidth < 640;
	const maxW = Math.max(180, (rect.width || window.innerWidth - 20) - (isSmall ? 16 : 36));
	const maxH = Math.max(200, (rect.height || 360) - (isSmall ? 48 : 68));
	const fitScale = Math.min(maxW / studioState.canvasW, maxH / studioState.canvasH, 0.92);
	const scale = studioState.zoomScale > 0 ? studioState.zoomScale : fitScale;
	const dw = Math.max(140, Math.round(studioState.canvasW * scale));
	const dh = Math.max(140, Math.round(studioState.canvasH * scale));
	shell.style.width = `${dw}px`;
	shell.style.height = `${dh}px`;
	const zLbl = document.getElementById("se-zoom-label");
	if (zLbl) zLbl.textContent = studioState.zoomScale > 0 ? `${Math.round(scale * 100)}%` : "Fit";
}
function adjustStudioZoom(delta) { if (!studioState) return;
	if (delta === 0) { studioState.zoomScale = 0;
	} else { const base = studioState.zoomScale > 0 ? studioState.zoomScale : 0.45;
	studioState.zoomScale = Math.min(1.8, Math.max(0.2, Number((base + delta).toFixed(2))));
	}
	resizeStudioStageElement();
}
function changeStudioCanvasSize(val) { if (!studioState || !STUDIO_CANVAS_SIZES[val]) return;
	const [nw, nh] = STUDIO_CANVAS_SIZES[val];
	studioState.canvasW = nw;
	studioState.canvasH = nh;
	studioState.cropState = null;
	studioBaseFilteredCache.key = "";
	resizeStudioStageElement();
	commitStudioHistory("Canvas Size");
	renderStudioCanvas();
}
async function loadStudioUnderlayPoster() { if (!studioState) return;
	const posters = getStrictlyCurrentDatePosters(studioState.targetDate);
	if (!posters.length) { studioUnderlayCache = { idx: -1, dateKey: studioState.targetDate, img: null, total: 0 };
	return;
	}
	const idx = ((studioState.underlayIdx % posters.length) + posters.length) % posters.length;
	const p = posters[idx];
	const fullSrc = p && p.id && !String(p.id).startsWith("sample_") ? await ensurePosterOriginalLoaded(p) : "";
	const src = fullSrc || getDisplayPosterSrc(p) || p.dataUrl;
	const img = await loadStudioUntaintedImage(src, p.id);
	studioUnderlayCache = { idx, dateKey: studioState.targetDate, img, total: posters.length };
	const tog = document.getElementById("se-underlay-toggle-btn");
	if (tog) {
	tog.textContent = studioState.showUnderlay ? `Poster (${idx + 1}/${posters.length})` : "Checkerboard";
	}
	refreshStudioSmartRecommendations(false);
}
async function toggleStudioPosterUnderlay() { if (!studioState) return;
	studioState.showUnderlay = !studioState.showUnderlay;
	await loadStudioUnderlayPoster();
	renderStudioCanvas();
}
async function stepStudioPosterUnderlay(delta) { if (!studioState) return;
	studioState.showUnderlay = true;
	studioState.underlayIdx = (studioState.underlayIdx || 0) + delta;
	await loadStudioUnderlayPoster();
	renderStudioCanvas();
}
function toggleStudioGrid() { if (!studioState) return;
	studioState.showGrid = !studioState.showGrid;
	const btn = document.getElementById("se-grid-btn");
	if (btn) btn.classList.toggle("border-cyan-400", studioState.showGrid);
	renderStudioCanvas();
}
function setStudioCompareHold(on) { if (!studioState) return;
	studioCompareHold = Boolean(on);
	renderStudioCanvas();
}
function switchStudioTab(tabKey) { if (!studioState) return;
	studioState.activeTab = tabKey;
	document.querySelectorAll(".se-tab-panel").forEach((el) => el.classList.add("hidden"));
	const activePanel = document.getElementById(`se-panel-${tabKey}`);
	if (activePanel) activePanel.classList.remove("hidden");
	document.querySelectorAll(".se-tab-btn").forEach((b) => { b.classList.remove("border-cyan-400", "text-cyan-300", "bg-slate-900/80");
	b.classList.add("border-transparent", "text-slate-400");
	});
	const activeBtn = document.getElementById(`se-tab-btn-${tabKey}`);
	if (activeBtn) { activeBtn.classList.remove("border-transparent", "text-slate-400");
	activeBtn.classList.add("border-cyan-400", "text-cyan-300", "bg-slate-900/80");
	}
	if (tabKey === "text" || tabKey === "elements") refreshStudioSmartRecommendations(false);
	if (tabKey === "watermark") {
		syncStudioWatermarkControls();
		ensureStudioWatermarkImageLoaded();
	}
}
function selectStudioUniversalTarget(ref) { if (!studioState) return;
	if (ref === "__BASE__" || ref === "__PAINT__" || ref === "__WM__") { studioState.selectedLayerId = null; studioState.targetRef = ref; }
	else if (studioState.layers.some((l) => l.id === ref)) { studioState.selectedLayerId = ref; studioState.targetRef = ref; }
	if (ref === "__WM__") ensureStudioWatermarkImageLoaded();
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function toggleStudioLayersDrawer() { if (!studioState) return;
	studioState.layersDrawerOpen = !studioState.layersDrawerOpen;
	syncStudioControlsFromState();
}
function isStudioTargetLocked(targetOverride = null) { if (!studioState) return false;
	const sel = targetOverride || getSelectedStudioLayer();
	if (sel) return Boolean(sel.locked);
	if (studioState.targetRef === "__PAINT__") return Boolean(studioState.paintLocked);
	return Boolean(studioState.baseLocked);
}
function guardStudioTargetUnlocked() { if (!isStudioTargetLocked()) return true;
	showToast("Target is locked — click Unlock first to edit.", "info");
	return false;
}
function toggleStudioTargetLock() { if (!studioState) return;
	const sel = getSelectedStudioLayer();
	if (sel) { sel.locked = !sel.locked;
	commitStudioHistory(sel.locked ? `Lock ${sel.name}` : `Unlock ${sel.name}`);
	} else if (studioState.targetRef === "__PAINT__") { studioState.paintLocked = !studioState.paintLocked;
	commitStudioHistory(studioState.paintLocked ? "Lock Paint" : "Unlock Paint");
	} else { studioState.baseLocked = !studioState.baseLocked;
	commitStudioHistory(studioState.baseLocked ? "Lock Base" : "Unlock Base");
	}
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function toggleStudioPaintLock() { if (!studioState) return;
	studioState.paintLocked = !studioState.paintLocked;
	commitStudioHistory(studioState.paintLocked ? "Lock Paint" : "Unlock Paint");
	syncStudioControlsFromState();
}
function toggleStudioTargetVisibility() { if (!studioState) return;
	const sel = getSelectedStudioLayer();
	if (sel) { sel.visible = !sel.visible;
	} else if (studioState.targetRef === "__PAINT__") { studioState.paintVisible = !studioState.paintVisible;
	} else { studioState.baseVisible = !studioState.baseVisible;
	}
	commitStudioHistory("Toggle Visibility");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function toggleStudioLockAll() { if (!studioState) return;
	const anyUnlocked = !studioState.baseLocked || !studioState.paintLocked || studioState.layers.some((l) => !l.locked);
	const nextLock = anyUnlocked;
	studioState.baseLocked = nextLock;
	studioState.paintLocked = nextLock;
	studioState.layers.forEach((l) => { l.locked = nextLock; });
	commitStudioHistory(nextLock ? "Lock All" : "Unlock All");
	syncStudioControlsFromState();
	renderStudioCanvas();
	showToast(nextLock ? "All layers & base locked!" : "All layers & base unlocked!", "info");
}
function removeStudioTargetMedia() { if (!studioState || !guardStudioTargetUnlocked()) return;
	const sel = getSelectedStudioLayer();
	if (sel) { deleteStudioLayerById(sel.id);
	return;
	}
	if (studioState.targetRef === "__PAINT__") { clearStudioPaintLayer();
	return;
	}
	if (!studioState.baseRasterId && studioState.bgMode === "transparent") { showToast("Base is already empty.", "info"); return;
	}
	studioState.baseRasterId = "";
	studioState.bgMode = "transparent";
	studioBaseFilteredCache.key = "";
	commitStudioHistory("Remove Base Image");
	syncStudioControlsFromState();
	renderStudioCanvas();
	showToast("Base PNG/JPG removed!", "info");
}
function getActiveAdjustTargetObj() { if (!studioState) return null;
	const sel = getSelectedStudioLayer();
	if (sel && sel.type === "image") { if (!sel.adj) sel.adj = makeDefaultStudioAdj();
	return { isLayer: true, layer: sel, adj: sel.adj, label: sel.name || "Image Layer" };
	}
	return { isLayer: false, layer: null, adj: studioState.adj, label: studioState.baseRasterId ? "Base Image" : "Canvas" };
}
function onStudioAdjustInput() { if (!studioState) return;
	const tgt = getActiveAdjustTargetObj();
	if (!tgt) return;
	if (tgt.isLayer && tgt.layer.locked) return;
	if (!tgt.isLayer && studioState.baseLocked) return;
	const getVal = (id, def = 0) => Number(document.getElementById(id)?.value ?? def);
	const nextAdj = {
	brightness: getVal("se-adj-brightness"), contrast: getVal("se-adj-contrast"), highlights: getVal("se-adj-highlights"), shadows: getVal("se-adj-shadows"),
	saturation: getVal("se-adj-saturation"), vibrance: getVal("se-adj-vibrance"), warmth: getVal("se-adj-warmth"), hue: getVal("se-adj-hue"),
	sharpness: getVal("se-adj-sharpness"), fade: getVal("se-adj-fade"), vignette: getVal("se-adj-vignette"), blur: getVal("se-adj-blur"), opacity: getVal("se-adj-opacity", 100),
	};
	if (tgt.isLayer) { tgt.layer.adj = nextAdj;
	tgt.layer.opacity = Math.max(0.1, Math.min(1, nextAdj.opacity / 100));
	studioLayerFilteredCache.clear();
	} else { studioState.adj = nextAdj;
	studioBaseFilteredCache.key = "";
	}
	syncStudioAdjustLabels();
	scheduleStudioRender();
}
function applyStudioPreset(presetKey) { if (!studioState) return;
	const tgt = getActiveAdjustTargetObj();
	if (!tgt) return;
	if ((tgt.isLayer && tgt.layer.locked) || (!tgt.isLayer && studioState.baseLocked)) { guardStudioTargetUnlocked(); return; }
	const base = makeDefaultStudioAdj();
	const presets = {
	original: base,
	auto: { ...base, brightness: 6, contrast: 14, highlights: -8, shadows: 12, saturation: 14, vibrance: 22, sharpness: 38, vignette: 10 },
	vivid: { ...base, brightness: 8, contrast: 18, saturation: 36, vibrance: 28, warmth: 6, sharpness: 32 },
	saffron: { ...base, brightness: 6, contrast: 16, saturation: 22, warmth: 44, sharpness: 24, vignette: 15 },
	royal: { ...base, brightness: 4, contrast: 18, saturation: 14, warmth: -28, sharpness: 32, vignette: 20 },
	pop: { ...base, brightness: 5, contrast: 24, highlights: -10, shadows: 16, saturation: 28, sharpness: 52, vignette: 22 },
	punch: { ...base, brightness: 2, contrast: 32, saturation: 12, sharpness: 72, vignette: 14 },
	bw: { ...base, brightness: 4, contrast: 28, saturation: -100, sharpness: 36, vignette: 22 },
	};
	const chosen = { ...(presets[presetKey] || base) };
	if (tgt.isLayer) { tgt.layer.adj = chosen; studioLayerFilteredCache.clear(); }
	else { studioState.adj = chosen; studioBaseFilteredCache.key = ""; }
	syncStudioControlsFromState();
	commitStudioHistory(`Preset: ${presetKey}`);
	renderStudioCanvas();
}
function setStudioCanvasBg(mode, val = "") { if (!studioState) return;
	if (studioState.baseLocked) { guardStudioTargetUnlocked(); return; }
	studioState.bgMode = mode;
	if (val) studioState.bgValue = val;
	studioBaseFilteredCache.key = "";
	commitStudioHistory("Background");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function setStudioCanvasBgGradientCustom() { if (!studioState) return;
	const c1 = document.getElementById("se-bg-color-input")?.value || "#0a0f1c";
	const c2 = document.getElementById("se-bg-color-end")?.value || "#0e2954";
	studioState.bgEnd = c2;
	setStudioCanvasBg("grad", `${c1},${c2}`);
}
function setStudioBaseFit(fit) { if (!studioState || studioState.baseLocked) { guardStudioTargetUnlocked(); return; }
	studioState.baseFit = fit === "contain" ? "contain" : "cover";
	studioBaseFilteredCache.key = "";
	commitStudioHistory("Fit");
	renderStudioCanvas();
}
async function replaceStudioBaseImage(event) { const file = event?.target?.files?.[0];
	if (!file || !studioState) return;
	const sel = getSelectedStudioLayer();
	if (!guardStudioTargetUnlocked()) { event.target.value = ""; return; }
	try { const dataUrl = await blobToDataUrl(file);
	const img = await loadImageElement(dataUrl);
	const rid = registerStudioRaster(img, 2400);
	if (sel && sel.type === "image") { sel.rasterId = rid;
	sel.origRasterId = rid;
	const sc = Math.min((studioState.canvasW * 0.8) / Math.max(1, img.naturalWidth), (studioState.canvasH * 0.8) / Math.max(1, img.naturalHeight), 1);
	sel.w = Math.max(60, Math.round((img.naturalWidth || 400) * sc));
	sel.h = Math.max(60, Math.round((img.naturalHeight || 400) * sc));
	studioLayerFilteredCache.clear();
	} else { studioState.baseRasterId = rid;
	studioState.baseOrigRasterId = rid;
	studioState.baseRestoreRasterId = "";
	if (studioState.mode !== "png") studioState.bgMode = "transparent";
	studioBaseFilteredCache.key = "";
	}
	event.target.value = "";
	commitStudioHistory("Replace Image");
	refreshStudioSmartRecommendations(false);
	syncStudioControlsFromState();
	renderStudioCanvas();
	showToast("Image replaced in Studio!", "success");
	} catch (_) { showToast("Failed to load image.", "error");
	}
}
function transformStudioBase(op) { if (!studioState || !guardStudioTargetUnlocked()) return;
	const sel = getSelectedStudioLayer();
	if (sel && sel.type === "image") { if (op === "rotLeft") sel.rot = (sel.rot - 90 + 360) % 360;
	else if (op === "rotRight") sel.rot = (sel.rot + 90) % 360;
	else if (op === "flipH") sel.flipH = !sel.flipH;
	else if (op === "flipV") sel.flipV = !sel.flipV;
	} else if (sel) { if (op === "rotLeft") sel.rot = (sel.rot - 90 + 360) % 360;
	else if (op === "rotRight") sel.rot = (sel.rot + 90) % 360;
	} else { if (op === "rotLeft") studioState.rot90 = (studioState.rot90 + 270) % 360;
	else if (op === "rotRight") studioState.rot90 = (studioState.rot90 + 90) % 360;
	else if (op === "flipH") studioState.flipH = !studioState.flipH;
	else if (op === "flipV") studioState.flipV = !studioState.flipV;
	studioBaseFilteredCache.key = "";
	}
	commitStudioHistory(`Transform ${op}`);
	renderStudioCanvas();
}
function setStudioBaseAngle(deg) { if (!studioState || !guardStudioTargetUnlocked()) return;
	const sel = getSelectedStudioLayer();
	if (sel) { sel.rot = Number(deg || 0);
	} else { studioState.angle = Number(deg || 0);
	studioBaseFilteredCache.key = "";
	}
	const lbl = document.getElementById("se-val-angle");
	if (lbl) lbl.textContent = `${deg}°`;
	scheduleStudioRender();
}
function setStudioTargetScale(pctVal) { if (!studioState || !guardStudioTargetUnlocked()) return;
	const pct = Math.min(250, Math.max(30, Number(pctVal) || 100));
	const lbl = document.getElementById("se-val-base-scale");
	if (lbl) lbl.textContent = `${pct}%`;
	const sel = getSelectedStudioLayer();
	if (sel) { if (!sel._baseW) { sel._baseW = sel.w || 250; sel._baseH = sel.h || 250; sel._baseSz = sel.size || 56; }
	const fac = pct / 100;
	if (sel.type === "text") sel.size = Math.max(14, Math.min(220, Math.round(sel._baseSz * fac)));
	else { sel.w = Math.max(30, Math.round(sel._baseW * fac)); sel.h = Math.max(30, Math.round(sel._baseH * fac)); }
	} else { studioState.baseScale = pct;
	studioBaseFilteredCache.key = "";
	}
	scheduleStudioRender();
}
function startStudioCrop(ratioKey) { if (!studioState || !guardStudioTargetUnlocked()) return;
	const ratios = { "4:5": 0.8, "1:1": 1, "3:4": 0.75, "9:16": 9 / 16, "16:9": 16 / 9, free: null };
	const ratio = ratios[ratioKey] ?? null;
	let cw = studioState.canvasW * 0.82;
	let ch = studioState.canvasH * 0.82;
	if (ratio) { if (cw / ch > ratio) cw = ch * ratio;
	else ch = cw / ratio;
	}
	studioState.cropState = { ratioKey, ratio, x: Math.round((studioState.canvasW - cw) / 2), y: Math.round((studioState.canvasH - ch) / 2), w: Math.round(cw), h: Math.round(ch), };
	setStudioPointerMode("select");
	document.getElementById("se-crop-bar")?.classList.remove("hidden");
	syncStudioCropDimsLabel();
	renderStudioCanvas();
}
function toggleStudioCropShape() { if (!studioState) return;
	studioState.cropShape = studioState.cropShape === "circle" ? "rect" : "circle";
	const btn = document.getElementById("se-crop-shape-btn");
	if (btn) btn.textContent = studioState.cropShape === "circle" ? "Circle" : "Rect";
	syncStudioCropDimsLabel();
	renderStudioCanvas();
}
function syncStudioCropDimsLabel() { const lbl = document.getElementById("se-crop-dims");
	if (!lbl || !studioState?.cropState) return;
	const cr = studioState.cropState;
	lbl.innerHTML = `<i class="fa-solid fa-crop-simple mr-1"></i>${Math.round(cr.w)}×${Math.round(cr.h)} (${studioState.cropShape === "circle" ? "Circle" : cr.ratioKey})`;
}
function cancelStudioCrop() { if (!studioState) return;
	studioState.cropState = null;
	document.getElementById("se-crop-bar")?.classList.add("hidden");
	renderStudioCanvas();
}
function makeCircularCutoutCanvas(srcC) { const out = makeStudioBlankCanvas(srcC.width, srcC.height);
	const ctx = out.getContext("2d");
	ctx.beginPath();
	ctx.ellipse(srcC.width / 2, srcC.height / 2, srcC.width / 2, srcC.height / 2, 0, 0, Math.PI * 2);
	ctx.clip();
	ctx.drawImage(srcC, 0, 0);
	return out;
}
function applyStudioCrop() { if (!studioState || !studioState.cropState) return;
	if (!guardStudioTargetUnlocked()) return;
	const cr = studioState.cropState;
	if (cr.w < 20 || cr.h < 20) return;
	const isCirc = studioState.cropShape === "circle";
	if (studioState.baseRasterId) { const fullC = buildBaseFilteredCanvas(true);
	let out = makeStudioBlankCanvas(cr.w, cr.h);
	out.getContext("2d").drawImage(fullC, cr.x, cr.y, cr.w, cr.h, 0, 0, cr.w, cr.h);
	if (isCirc) out = makeCircularCutoutCanvas(out);
	const newRid = registerStudioRaster(out, 2400);
	studioState.baseRasterId = newRid;
	studioState.baseOrigRasterId = newRid;
	studioState.baseRestoreRasterId = "";
	studioState.rot90 = 0; studioState.angle = 0; studioState.flipH = false; studioState.flipV = false; studioState.baseScale = 100; studioState.baseX = 0; studioState.baseY = 0;
	studioState.baseFit = "contain";
	if (isCirc) studioState.bgMode = "transparent";
	studioState.layers.forEach((l) => { l.x -= cr.x; l.y -= cr.y; });
	} else { const compC = renderStudioExportCanvas(false);
	let out = makeStudioBlankCanvas(cr.w, cr.h);
	out.getContext("2d").drawImage(compC, cr.x, cr.y, cr.w, cr.h, 0, 0, cr.w, cr.h);
	if (isCirc) out = makeCircularCutoutCanvas(out);
	const newRid = registerStudioRaster(out, 2400);
	const sc = Math.min(studioState.canvasW / cr.w, studioState.canvasH / cr.h);
	const dw = Math.round(cr.w * sc);
	const dh = Math.round(cr.h * sc);
	studioState.layers = [{
	id: `sl_${++studioLayerSeq}`,
	type: "image", name: "Cropped Frame PNG", visible: true, locked: false, x: Math.round(studioState.canvasW / 2), y: Math.round(studioState.canvasH / 2), w: dw, h: dh, rot: 0, flipH: false, flipV: false, opacity: 1, blendMode: "source-over", shadowEnabled: false, adj: makeDefaultStudioAdj(), rasterId: newRid, origRasterId: newRid, clip: "rect", borderWidth: 0, borderColor: "#facc15", }];
	studioState.selectedLayerId = studioState.layers[0].id;
	studioState.targetRef = studioState.layers[0].id;
	}
	studioState.cropState = null;
	studioBaseFilteredCache.key = "";
	studioLayerFilteredCache.clear();
	document.getElementById("se-crop-bar")?.classList.add("hidden");
	commitStudioHistory("Crop");
	syncStudioControlsFromState();
	renderStudioCanvas();
	showToast("Crop applied!", "success");
}
function toggleStudioEyedropper() { if (!studioState) return;
	studioState.eyedropperActive = !studioState.eyedropperActive;
	const btn = document.getElementById("se-eyedrop-btn");
	if (btn) btn.classList.toggle("bg-cyan-500", studioState.eyedropperActive);
	if (studioState.eyedropperActive) { showToast("Click any background pixel on the canvas to pick its color.", "info");
	}
}
function setStudioBgRemoveColor(hex) { const inp = document.getElementById("se-bgrm-color");
	if (inp) inp.value = hex;
}
function rgbToHexStr(r, g, b) { const h = (v) => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, "0");
	return `#${h(r)}${h(g)}${h(b)}`;
}
function hexToRgbTuple(hex) { const clean = String(hex || "#ffffff").replace("#", "");
	const full = clean.length === 3 ? clean.split("").map((c) => c + c).join("") : clean.padEnd(6, "0");
	const n = parseInt(full, 16) || 0;
	return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}
function autoDetectStudioBgColor() { if (!studioState) return;
	const sel = getSelectedStudioLayer();
	const rid = sel && sel.type === "image" && sel.rasterId ? sel.rasterId : studioState.baseRasterId;
	const srcC = studioRasterCache.get(rid);
	if (!srcC) { showToast("No image loaded to sample background color.", "info"); return; }
	const ctx = srcC.getContext("2d", { willReadFrequently: true });
	const w = srcC.width; const h = srcC.height;
	const pts = [[1, 1], [w - 2, 1], [1, h - 2], [w - 2, h - 2], [Math.floor(w / 2), 1], [1, Math.floor(h / 2)], [w - 2, Math.floor(h / 2)]];
	let sr = 0, sg = 0, sb = 0, cnt = 0;
	pts.forEach(([x, y]) => { const p = ctx.getImageData(Math.max(0, x), Math.max(0, y), 1, 1).data;
	if (p[3] > 20) { sr += p[0]; sg += p[1]; sb += p[2]; cnt++; }
	});
	if (!cnt) { showToast("Edges are already transparent!", "info"); return; }
	const hex = rgbToHexStr(sr / cnt, sg / cnt, sb / cnt);
	setStudioBgRemoveColor(hex);
	showToast(`Auto-detected border color ${hex}. Click "Remove BG" to erase!`, "success");
}
function applyStudioMagicBgRemove() { if (!studioState || !guardStudioTargetUnlocked()) return;
	const sel = getSelectedStudioLayer();
	const isImgLayer = Boolean(sel && sel.type === "image" && sel.rasterId);
	const rid = isImgLayer ? sel.rasterId : studioState.baseRasterId;
	const srcCanvas = studioRasterCache.get(rid);
	if (!srcCanvas) { showToast("No image available to remove background from.", "error");
	return;
	}
	const c = cloneStudioCanvas(srcCanvas);
	const w = c.width; const h = c.height;
	const ctx = c.getContext("2d", { willReadFrequently: true });
	const imgData = ctx.getImageData(0, 0, w, h);
	const d = imgData.data;
	const [tr, tg, tb] = hexToRgbTuple(document.getElementById("se-bgrm-color")?.value || "#ffffff");
	const tol = Number(document.getElementById("se-bgrm-tol")?.value || 36);
	const feather = Number(document.getElementById("se-bgrm-feather")?.value || 18);
	const edgeOnly = Boolean(document.getElementById("se-bgrm-edge-only")?.checked);
	const defringe = document.getElementById("se-bgrm-defringe") ? Boolean(document.getElementById("se-bgrm-defringe").checked) : true;
	const tolSq = tol * tol * 3;
	const softSq = (tol + Math.max(8, feather)) * (tol + Math.max(8, feather)) * 3;
	const matches = (pi) => { const p = pi << 2;
	if (d[p + 3] === 0) return true;
	const dr = d[p] - tr; const dg = d[p + 1] - tg; const db = d[p + 2] - tb;
	return dr * dr + dg * dg + db * db <= tolSq;
	};
	let removed = 0;
	if (edgeOnly) { const total = w * h;
	const seen = new Uint8Array(total);
	const queue = new Int32Array(total);
	let head = 0, tail = 0;
	const pushIf = (pi) => { if (!seen[pi] && matches(pi)) { seen[pi] = 1; queue[tail++] = pi; } };
	for (let x = 0; x < w; x++) { pushIf(x); pushIf((h - 1) * w + x); }
	for (let y = 1; y < h - 1; y++) { pushIf(y * w); pushIf(y * w + (w - 1)); }
	while (head < tail) { const idx = queue[head++];
	const p = idx << 2;
	if (d[p + 3] > 0) { d[p + 3] = 0; removed++; }
	const x = idx % w; const y = (idx / w) | 0;
	if (x > 0) pushIf(idx - 1);
	if (x + 1 < w) pushIf(idx + 1);
	if (y > 0) pushIf(idx - w);
	if (y + 1 < h) pushIf(idx + w);
	}
	for (let i = 0; i < total; i++) { if (seen[i]) continue;
	const x = i % w; const y = (i / w) | 0;
	const nearErased = (x > 0 && seen[i - 1]) || (x + 1 < w && seen[i + 1]) || (y > 0 && seen[i - w]) || (y + 1 < h && seen[i + w]);
	if (nearErased) { const p = i << 2;
	const dr = d[p] - tr; const dg = d[p + 1] - tg; const db = d[p + 2] - tb;
	const distSq = dr * dr + dg * dg + db * db;
	if (distSq <= softSq) { const t = Math.max(0, Math.min(1, (Math.sqrt(distSq) - Math.sqrt(tolSq)) / Math.max(1, Math.sqrt(softSq) - Math.sqrt(tolSq))));
	d[p + 3] = Math.round(d[p + 3] * (0.18 + 0.82 * t));
	}
	if (defringe && d[p + 3] > 0 && d[p + 3] < 235) { d[p] = Math.round(d[p] * 0.72 + (d[p] - tr * 0.25) * 0.28);
	d[p + 1] = Math.round(d[p + 1] * 0.72 + (d[p + 1] - tg * 0.25) * 0.28);
	d[p + 2] = Math.round(d[p + 2] * 0.72 + (d[p + 2] - tb * 0.25) * 0.28);
	}
	}
	}
	} else { for (let i = 0; i < w * h; i++) { const p = i << 2;
	if (d[p + 3] === 0) continue;
	const dr = d[p] - tr; const dg = d[p + 1] - tg; const db = d[p + 2] - tb;
	const distSq = dr * dr + dg * dg + db * db;
	if (distSq <= tolSq) { d[p + 3] = 0; removed++; }
	else if (distSq <= softSq) { d[p + 3] = Math.round(d[p + 3] * ((distSq - tolSq) / Math.max(1, softSq - tolSq))); }
	}
	}
	ctx.putImageData(imgData, 0, 0);
	const newRid = registerStudioRaster(c, 2400);
	if (isImgLayer) { if (!sel.origRasterId) sel.origRasterId = sel.rasterId;
	sel.rasterId = newRid;
	studioLayerFilteredCache.clear();
	} else { studioState.baseRasterId = newRid;
	studioState.bgMode = "transparent";
	studioBaseFilteredCache.key = "";
	}
	commitStudioHistory("Magic BG Remove");
	renderStudioCanvas();
	showToast(removed > 0 ? "Background removed to transparent PNG!" : "Try 'Auto Edge' or raise Tolerance.", removed > 0 ? "success" : "info");
}
function restoreStudioBaseCutout() { if (!studioState || !guardStudioTargetUnlocked()) return;
	const sel = getSelectedStudioLayer();
	if (sel && sel.type === "image" && sel.origRasterId) { sel.rasterId = sel.origRasterId;
	studioLayerFilteredCache.clear();
	} else if (studioState.baseOrigRasterId) { studioState.baseRasterId = studioState.baseOrigRasterId;
	studioState.baseRestoreRasterId = "";
	studioBaseFilteredCache.key = "";
	}
	commitStudioHistory("Restore Cutout");
	renderStudioCanvas();
	showToast("Original pixels restored.", "info");
}
function analyzeStudioPaletteAndRecommend() { if (!studioState) return { swatches: [], themes: [] };
	const sampleC = makeStudioBlankCanvas(72, 90);
	const sCtx = sampleC.getContext("2d", { willReadFrequently: true });
	const uImg = studioState.mode === "png" && studioUnderlayCache.img ? studioUnderlayCache.img : null;
	const baseC = studioState.baseRasterId ? studioRasterCache.get(studioState.baseRasterId) : null;
	const firstImgL = studioState.layers.find((l) => l.type === "image" && l.rasterId);
	const imgLayerC = firstImgL ? studioRasterCache.get(firstImgL.rasterId) : null;
	const refSource = uImg || baseC || imgLayerC;
	if (refSource) { sCtx.drawImage(refSource, 0, 0, 72, 90);
	} else if (studioState.bgMode === "solid" && studioState.bgValue) { sCtx.fillStyle = studioState.bgValue; sCtx.fillRect(0, 0, 72, 90);
	} else { const g = sCtx.createLinearGradient(0, 0, 72, 90); const pts = String(studioState.bgValue || "#070a12,#0e2954").split(","); g.addColorStop(0, pts[0] || "#070a12"); g.addColorStop(1, pts[1] || "#0e2954"); sCtx.fillStyle = g; sCtx.fillRect(0, 0, 72, 90); }
	const data = sCtx.getImageData(0, 0, 72, 90).data;
	const buckets = new Map();
	let botLumSum = 0, botCnt = 0;
	for (let y = 0; y < 90; y++) {
	for (let x = 0; x < 72; x++) {
	const p = (y * 72 + x) << 2;
	if (data[p + 3] < 60) continue;
	const r = data[p], g = data[p + 1], b = data[p + 2];
	const lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
	if (y >= 62) { botLumSum += lum; botCnt++; }
	const qKey = `${(r >> 5) << 5},${(g >> 5) << 5},${(b >> 5) << 5}`;
	const sat = Math.max(r, g, b) - Math.min(r, g, b);
	const cur = buckets.get(qKey) || { score: 0, rSum: 0, gSum: 0, bSum: 0, n: 0 };
	cur.score += 1 + sat / 90;
	cur.rSum += r; cur.gSum += g; cur.bSum += b; cur.n += 1;
	buckets.set(qKey, cur);
	}
	}
	const sorted = [...buckets.values()].sort((a, b) => b.score - a.score);
	const swatches = [];
	const rgbDist = (a, b) => Math.hypot(a.r - b.r, a.g - b.g, a.b - b.b);
	for (const bk of sorted) {
	const col = { r: Math.round(bk.rSum / bk.n), g: Math.round(bk.gSum / bk.n), b: Math.round(bk.bSum / bk.n) };
	col.hex = rgbToHexStr(col.r, col.g, col.b);
	col.lum = (0.299 * col.r + 0.587 * col.g + 0.114 * col.b) / 255;
	col.sat = Math.max(col.r, col.g, col.b) - Math.min(col.r, col.g, col.b);
	if (swatches.every((s) => rgbDist(s, col) > 48)) { swatches.push(col);
	if (swatches.length >= 5) break;
	}
	}
	const avgBotLum = botCnt ? botLumSum / botCnt : 0.45;
	const bestSat = [...swatches].sort((a, b) => b.sat - a.sat)[0] || { r: 14, g: 41, b: 84, hex: "#0e2954", lum: 0.2 };
	const darkTone = swatches.find((s) => s.lum < 0.36) || { r: Math.max(8, Math.round(bestSat.r * 0.35)), g: Math.max(12, Math.round(bestSat.g * 0.35)), b: Math.max(24, Math.round(bestSat.b * 0.35)), hex: "" };
	darkTone.hex = darkTone.hex || rgbToHexStr(darkTone.r, darkTone.g, darkTone.b);
	const accentHex = bestSat.lum > 0.72 ? "#facc15" : bestSat.lum < 0.2 ? "#22d3ee" : bestSat.hex;
	const themes = [
	{ id: "match_contrast", label: avgBotLum > 0.5 ? "Poster Dark Fit" : "Poster Light Fit", boxColor: avgBotLum > 0.5 ? darkTone.hex : "#ffffff", boxColor2: avgBotLum > 0.5 ? accentHex : "#f1f5f9", textColor: avgBotLum > 0.5 ? "#ffffff" : "#070a12", strokeColor: avgBotLum > 0.5 ? "#000000" : "#ffffff", boxStyle: "grad" },
	{ id: "match_accent", label: "Poster Accent", boxColor: accentHex, boxColor2: darkTone.hex, textColor: bestSat.lum > 0.62 ? "#070a12" : "#ffffff", strokeColor: bestSat.lum > 0.62 ? "#ffffff" : "#070a12", boxStyle: "accent" },
	{ id: "navy_gold", label: "Royal Gold", boxColor: "#0a1938", boxColor2: "#1d4ed8", textColor: "#facc15", strokeColor: "#070a12", boxStyle: "grad" },
	{ id: "saffron_white", label: "Saffron Bold", boxColor: "#c2410c", boxColor2: "#ea580c", textColor: "#ffffff", strokeColor: "#431407", boxStyle: "grad" },
	];
	return { swatches: swatches.map((s) => s.hex), themes };
}
function refreshStudioSmartRecommendations(showNotice = false) { if (!studioState) return;
	const res = analyzeStudioPaletteAndRecommend();
	studioState.detectedPalette = res.swatches;
	studioState.recommendedThemes = res.themes;
	const swWrap = document.getElementById("se-detected-swatches");
	if (swWrap) {
	swWrap.innerHTML = `<span class="text-[10px] text-slate-400 mr-1">Poster Colors:</span>` + (res.swatches.length ? res.swatches.map((hex) => `<button type="button" onclick="applyStudioDetectedSwatch('${hex}')" title="Use ${hex} on active Text/Brush" class="se-swatch" style="background:${hex}"></button>`).join("") : `<span class="text-[10px] text-slate-500">Default OSCA</span>`);
	}
	const thWrap = document.getElementById("se-recommended-themes");
	if (thWrap) {
	thWrap.innerHTML = res.themes.map((t) => `<button type="button" onclick="applyStudioRecommendedTheme('${t.id}')" class="px-2 py-1.5 rounded-lg border border-white/20 text-[10px] font-extrabold truncate shadow-sm flex items-center justify-between gap-1" style="background:linear-gradient(135deg, ${t.boxColor}, ${t.boxColor2}); color:${t.textColor}"><span>${escapeHtml(t.label)}</span><span class="text-[9px] opacity-85">Apply</span></button>`).join("");
	}
	if (showNotice) showToast("Detected poster colors & updated banner themes!", "success");
}
function applyStudioDetectedSwatch(hex) { if (!studioState) return;
	const sel = getSelectedStudioLayer();
	if (sel && sel.type === "text" && !sel.locked) { updateSelectedStudioText({ color: hex }, true); return; }
	if (sel && sel.type === "shape" && !sel.locked) { updateSelectedStudioShape({ fill: hex }, true); return; }
	studioState.brush.color = hex;
	const bc = document.getElementById("se-brush-color");
	if (bc) bc.value = hex;
	showToast(`Selected swatch ${hex}`, "info");
}
function applyStudioRecommendedTheme(themeId) { if (!studioState) return;
	const t = (studioState.recommendedThemes || []).find((x) => x.id === themeId);
	if (!t) return;
	const sel = getSelectedStudioLayer();
	if (sel && sel.type === "text") {
	if (!guardStudioTargetUnlocked()) return;
	updateSelectedStudioText({ color: t.textColor, strokeColor: t.strokeColor, boxEnabled: true, boxStyle: t.boxStyle, boxColor: t.boxColor, boxColor2: t.boxColor2 }, true);
	syncStudioControlsFromState();
	return;
	}
	if (sel && sel.type === "shape") {
	if (!guardStudioTargetUnlocked()) return;
	updateSelectedStudioShape({ fill: t.boxColor, fill2: t.boxColor2, gradEnabled: true, stroke: t.textColor }, true);
	syncStudioControlsFromState();
	return;
	}
	const targetDt = studioState.targetDate || getContextTargetDate();
	const lObj = appState.leaders.find((l) => l.id === studioState.leaderId);
	const nm = (lObj && getLeaderNameForDateStrict(lObj, targetDt)) || "नेता जी का नाम • OSCA INDIA";
	addStudioTextLayer("pill", { name: t.label, text: nm, color: t.textColor, strokeColor: t.strokeColor, boxEnabled: true, boxStyle: t.boxStyle, boxColor: t.boxColor, boxColor2: t.boxColor2, y: studioState.canvasH - 125 });
	showToast(`Applied ${t.label} banner!`, "success");
}
function addStudioSmartRecommendedBanner() { if (!studioState) return;
	refreshStudioSmartRecommendations(false);
	const first = (studioState.recommendedThemes || [])[0];
	if (first) applyStudioRecommendedTheme(first.id);
}
function getSelectedStudioLayer() { if (!studioState || !studioState.selectedLayerId) return null;
	return studioState.layers.find((l) => l.id === studioState.selectedLayerId) || null;
}
function selectStudioLayerById(id) { if (!studioState) return;
	studioState.selectedLayerId = id || null;
	studioState.targetRef = id || "__BASE__";
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function addStudioTextLayer(preset = "heading", customOpts = {}) { if (!studioState) return;
	const isPill = preset === "pill" || preset === "badge";
	const defaultsMap = {
	heading: { name: "Heading", text: "मुख्य शीर्षक / Headline", size: 64, y: Math.round(studioState.canvasH * 0.2), color: "#ffffff", boxEnabled: false, boxColor: "#0a0f1c" },
	subtitle: { name: "Subtitle", text: "जनसंपर्क अभियान • शुभकामनाएं", size: 40, y: Math.round(studioState.canvasH * 0.31), color: "#e2e8f0", boxEnabled: false, boxColor: "#0a0f1c" },
	pill: { name: "Nameplate", text: "आपका नाम यहाँ लिखें", size: 46, y: studioState.canvasH - 135, color: "#facc15", boxEnabled: true, boxColor: "#0a0f1c" },
	date: { name: "Date Badge", text: formatDisplayDate(studioState.targetDate), size: 30, y: 85, color: "#ffffff", boxEnabled: true, boxColor: "#0e2954" },
	quote: { name: "Quote", text: "सेवा, समर्पण एवं विकास", size: 44, y: Math.round(studioState.canvasH * 0.45), color: "#fef08a", boxEnabled: true, boxColor: "#431407" },
	badge: { name: "Verified Pill", text: "★ OSCA INDIA VERIFIED ★", size: 30, y: 120, color: "#020617", boxEnabled: true, boxColor: "#22d3ee" },
	};
	const d = defaultsMap[preset] || defaultsMap.heading;
	const l = {
	id: `sl_${++studioLayerSeq}`,
	type: "text",
	name: customOpts.name || d.name,
	visible: true,
	locked: false,
	x: customOpts.x ?? studioState.canvasW / 2,
	y: customOpts.y ?? d.y,
	rot: customOpts.rot ?? 0,
	opacity: customOpts.opacity ?? 1,
	text: customOpts.text || d.text,
	font: customOpts.font || "'Plus Jakarta Sans', 'Noto Sans Devanagari', sans-serif",
	size: customOpts.size || d.size,
	bold: customOpts.bold !== undefined ? customOpts.bold : true,
	italic: Boolean(customOpts.italic),
	uppercase: Boolean(customOpts.uppercase),
	letterSpacing: customOpts.letterSpacing ?? 0,
	lineHeight: customOpts.lineHeight ?? 1.24,
	align: customOpts.align || "center",
	color: customOpts.color || d.color,
	gradEnabled: Boolean(customOpts.gradEnabled),
	gradColor: customOpts.gradColor || "#facc15",
	strokeColor: customOpts.strokeColor || "#070a12",
	strokeWidth: customOpts.strokeWidth ?? (isPill ? 2 : 5),
	shadowColor: customOpts.shadowColor || "#000000",
	shadowBlur: customOpts.shadowBlur ?? 10,
	boxEnabled: customOpts.boxEnabled !== undefined ? customOpts.boxEnabled : d.boxEnabled,
	boxStyle: customOpts.boxStyle || "solid",
	boxColor: customOpts.boxColor || d.boxColor,
	boxColor2: customOpts.boxColor2 || "#1e3a8a",
	boxRadius: customOpts.boxRadius ?? 18,
	boxPadX: customOpts.boxPadX ?? 34,
	boxPadY: customOpts.boxPadY ?? 18,
	};
	studioState.layers.push(l);
	studioState.selectedLayerId = l.id;
	studioState.targetRef = l.id;
	setStudioPointerMode("select");
	switchStudioTab("text");
	commitStudioHistory(`Add ${l.name}`);
	syncStudioControlsFromState();
	renderStudioCanvas();
	return l;
}
function insertStudioLeaderInfo() { if (!studioState) return;
	const targetDt = studioState.targetDate || getContextTargetDate();
	const lObj = appState.leaders.find((l) => l.id === studioState.leaderId) || appState.leaders.find((l) => l && getLeaderNameForDateStrict(l, targetDt) && !isLeaderMarkedDeleted(l)) || appState.leaders[0];
	const nm = (lObj && getLeaderNameForDateStrict(lObj, targetDt)) || "नेता जी का नाम";
	const ph = (lObj && lObj.phone) || "";
	const addr = (lObj && lObj.address) || "";
	const txt = [nm, [ph ? `📞 ${ph}` : "", addr].filter(Boolean).join(" • ")].filter(Boolean).join("\n");
	const rec = (studioState.recommendedThemes || [])[0];
	addStudioTextLayer("pill", {
	name: `Leader: ${nm.slice(0, 14)}`,
	text: txt, size: 42, y: studioState.canvasH - 125, boxStyle: rec?.boxStyle || "solid", boxColor: rec?.boxColor || "#0a0f1c", boxColor2: rec?.boxColor2 || "#1e3a8a", color: rec?.textColor || "#ffffff", });
}
function updateSelectedStudioText(patch, commit = false) { const l = getSelectedStudioLayer();
	if (!l || l.type !== "text") return;
	if (!guardStudioTargetUnlocked()) return;
	Object.assign(l, patch);
	const szLbl = document.getElementById("se-val-text-size");
	if (szLbl) szLbl.textContent = String(l.size || 56);
	const spLbl = document.getElementById("se-val-text-spacing");
	if (spLbl) spLbl.textContent = String(l.letterSpacing || 0);
	const lhLbl = document.getElementById("se-val-text-lh");
	if (lhLbl) lhLbl.textContent = Number(l.lineHeight || 1.24).toFixed(2);
	const rtLbl = document.getElementById("se-val-text-rot");
	if (rtLbl) rtLbl.textContent = `${Math.round(l.rot || 0)}°`;
	scheduleStudioRender();
	if (commit) commitStudioHistory("Text Edit");
}
function toggleSelectedStudioTextProp(prop) { const l = getSelectedStudioLayer();
	if (!l || l.type !== "text" || !guardStudioTargetUnlocked()) return;
	l[prop] = !l[prop];
	syncStudioControlsFromState();
	commitStudioHistory(`Text ${prop}`);
	renderStudioCanvas();
}
async function addStudioImageLayer(event) { const files = Array.from(event?.target?.files || []);
	if (!files.length || !studioState) return;
	for (const f of files) { try { const dataUrl = await blobToDataUrl(f);
	const img = await loadImageElement(dataUrl);
	const rid = registerStudioRaster(img, 1800);
	const maxDim = Math.round(Math.min(studioState.canvasW, studioState.canvasH) * 0.48);
	const sc = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
	const w = Math.max(80, Math.round((img.naturalWidth || 400) * sc));
	const h = Math.max(80, Math.round((img.naturalHeight || 400) * sc));
	const l = {
	id: `sl_${++studioLayerSeq}`,
	type: "image", name: String(f.name || "Image").slice(0, 18), visible: true, locked: false, x: studioState.canvasW / 2, y: studioState.canvasH / 2, w, h, rot: 0, flipH: false, flipV: false, opacity: 1, blendMode: "source-over", shadowEnabled: false, adj: makeDefaultStudioAdj(), rasterId: rid, origRasterId: rid, clip: "rect", borderWidth: 0, borderColor: "#facc15", };
	studioState.layers.push(l);
	studioState.selectedLayerId = l.id;
	studioState.targetRef = l.id;
	} catch (_) { showToast("Could not add image layer.", "error");
	}
	}
	event.target.value = "";
	setStudioPointerMode("select");
	commitStudioHistory("Add Image");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function updateSelectedStudioImage(patch, commit = false) { const l = getSelectedStudioLayer();
	if (!l || l.type !== "image" || !guardStudioTargetUnlocked()) return;
	Object.assign(l, patch);
	scheduleStudioRender();
	if (commit) commitStudioHistory("Image Style");
}
function toggleSelectedStudioImageShadow() { const l = getSelectedStudioLayer();
	if (!l || l.type !== "image" || !guardStudioTargetUnlocked()) return;
	l.shadowEnabled = !l.shadowEnabled;
	commitStudioHistory("Image Shadow");
	renderStudioCanvas();
	showToast(l.shadowEnabled ? "Drop shadow enabled!" : "Drop shadow removed.", "info");
}
function addStudioShapeLayer(shapeKind = "rect", customOpts = {}) { if (!studioState) return;
	const cw = studioState.canvasW;
	const ch = studioState.canvasH;
	const defaults = {
	rect: { w: Math.round(cw * 0.92), h: 190, x: cw / 2, y: ch - 115, fill: "#0a0f1c", fill2: "#1e3a8a", stroke: "#facc15", strokeWidth: 4, radius: 22, name: "Banner Bar" },
	tricolor: { w: cw, h: 24, x: cw / 2, y: ch - 210, fill: "#ff9933", fill2: "#138808", stroke: "#ffffff", strokeWidth: 0, radius: 0, name: "Tricolor Strip" },
	frame: { w: cw - 32, h: ch - 32, x: cw / 2, y: ch / 2, fill: "transparent", fill2: "transparent", stroke: "#facc15", strokeWidth: 16, radius: 28, name: "Gold Frame" },
	circle: { w: 280, h: 280, x: cw - 190, y: ch - 190, fill: "#0f172a", fill2: "#1e3a8a", stroke: "#22d3ee", strokeWidth: 8, radius: 999, name: "Circle Badge" },
	ribbon: { w: 340, h: 66, x: 200, y: 80, fill: "#dc2626", fill2: "#991b1b", stroke: "#facc15", strokeWidth: 3, radius: 14, name: "Corner Ribbon" },
	};
	const d = defaults[shapeKind] || defaults.rect;
	const l = {
	id: `sl_${++studioLayerSeq}`,
	type: "shape", shapeKind, name: customOpts.name || d.name, visible: true, locked: false, x: customOpts.x ?? d.x, y: customOpts.y ?? d.y, w: customOpts.w ?? d.w, h: customOpts.h ?? d.h, rot: customOpts.rot ?? 0, opacity: customOpts.opacity ?? 1, fill: customOpts.fill ?? d.fill, fill2: customOpts.fill2 ?? d.fill2, gradEnabled: Boolean(customOpts.gradEnabled), stroke: customOpts.stroke ?? d.stroke, strokeWidth: customOpts.strokeWidth ?? d.strokeWidth, radius: customOpts.radius ?? d.radius, };
	studioState.layers.push(l);
	studioState.selectedLayerId = l.id;
	studioState.targetRef = l.id;
	setStudioPointerMode("select");
	commitStudioHistory(`Add ${l.name}`);
	syncStudioControlsFromState();
	renderStudioCanvas();
	return l;
}
function updateSelectedStudioShape(patch, commit = false) { const l = getSelectedStudioLayer();
	if (!l || l.type !== "shape" || !guardStudioTargetUnlocked()) return;
	Object.assign(l, patch);
	scheduleStudioRender();
	if (commit) commitStudioHistory("Shape Edit");
}
function applyStudioTemplate(tplKey) { if (!studioState) return;
	const cw = studioState.canvasW;
	const ch = studioState.canvasH;
	const lObj = appState.leaders.find((l) => l.id === studioState.leaderId);
	const leaderName = (lObj && getLeaderNameForDateStrict(lObj, studioState.targetDate || getContextTargetDate())) || "आपका नाम यहाँ लिखें";
	const leaderMeta = [lObj?.phone ? `📞 ${lObj.phone}` : "", lObj?.address || "OSCA INDIA • जनसंपर्क"].filter(Boolean).join(" • ");
	if (tplKey === "poster-saffron") { studioState.bgMode = "grad";
	studioState.bgValue = "#ea580c,#431407";
	} else if (tplKey === "poster-cyber") { studioState.bgMode = "grad";
	studioState.bgValue = "#070a12,#0c2d48";
	}
	if (tplKey === "png-footer" || tplKey === "png-tricolor") { const strokeCol = tplKey === "png-tricolor" ? "#ff9933" : "#22d3ee";
	addStudioShapeLayer("rect", { name: "Footer Plate", x: cw / 2, y: ch - 115, w: cw - 36, h: 190, fill: "#070a12", fill2: "#0e2954", gradEnabled: true, stroke: strokeCol, strokeWidth: 6, radius: 24, opacity: 0.94, });
	if (tplKey === "png-tricolor") { addStudioShapeLayer("tricolor", { x: cw / 2, y: ch - 216, w: cw - 60, h: 18 });
	}
	addStudioTextLayer("pill", {
	name: "Leader Title",
	text: `${leaderName}\n${leaderMeta}`,
	x: cw / 2, y: ch - 112, size: 42, color: "#ffffff", boxEnabled: false, });
	} else { addStudioShapeLayer("frame", { stroke: tplKey === "poster-saffron" ? "#facc15" : "#22d3ee", strokeWidth: 12, radius: 24, });
	addStudioTextLayer("heading", { name: "Campaign Headline", text: tplKey === "poster-saffron" ? "जन सेवा ही संकल्प" : "डिजिटल जनसंपर्क अभियान", x: cw / 2, y: 170, size: 62, color: "#facc15", });
	addStudioTextLayer("pill", {
	name: "Bottom Callout",
	text: `${leaderName} • ${formatDisplayDate(studioState.targetDate)}`,
	x: cw / 2, y: ch - 120, size: 38, color: "#ffffff", boxColor: "#0a0f1c", });
	}
	studioBaseFilteredCache.key = "";
	commitStudioHistory(`Tpl: ${tplKey}`);
	syncStudioControlsFromState();
	renderStudioCanvas();
	showToast("Template added! Click any element to customize.", "success");
}
function moveSelectedStudioLayer(dir) { if (!studioState || !studioState.selectedLayerId) return;
	reorderStudioLayerById(studioState.selectedLayerId, dir);
}
function reorderStudioLayerById(id, dir) { if (!studioState) return;
	const idx = studioState.layers.findIndex((l) => l.id === id);
	if (idx === -1) return;
	const next = idx + dir;
	if (next < 0 || next >= studioState.layers.length) return;
	const [item] = studioState.layers.splice(idx, 1);
	studioState.layers.splice(next, 0, item);
	commitStudioHistory("Reorder Layer");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function setStudioMoveStep(val) {
	if (!studioState) return;
	studioState.moveStepPx = Math.max(1, Math.min(100, Number(val) || 10));
}
function getStudioActiveMoveTargetInfo() {
	if (!studioState) return { kind: "none", x: 0, y: 0, label: "" };
	const sel = getSelectedStudioLayer();
	if (sel) return { kind: "layer", layer: sel, x: Math.round(sel.x || 0), y: Math.round(sel.y || 0), label: sel.name || sel.type };
	if (studioState.targetRef === "__WM__") {
		const wm = studioState.wm || createDefaultLeaderWatermark();
		return { kind: "wm", wm, x: Math.round(wm.xPct || 86), y: Math.round(wm.yPct || 10), label: "Watermark" };
	}
	return { kind: "base", x: Math.round(studioState.baseX || 0), y: Math.round(studioState.baseY || 0), label: studioState.baseRasterId ? "Base Image" : "Canvas" };
}
function nudgeStudioActiveTarget(dirX, dirY, overridePx = null) {
	if (!studioState || !guardStudioTargetUnlocked()) return;
	const step = overridePx !== null ? overridePx : (studioState.moveStepPx || 10);
	const sel = getSelectedStudioLayer();
	if (sel) {
		sel.x = Math.round((sel.x || 0) + dirX * step);
		sel.y = Math.round((sel.y || 0) + dirY * step);
		commitStudioHistory("Nudge Layer");
		syncStudioControlsFromState();
		renderStudioCanvas();
		return;
	}
	if (studioState.targetRef === "__WM__") {
		const pctStep = Math.max(1, Math.round((step / 10) * 2));
		nudgeStudioWatermark(dirX * pctStep, dirY * pctStep);
		return;
	}
	if (!studioState.baseRasterId && !studioState.baseOrigRasterId) {
		showToast("Select a Layer, Watermark, or Base Image to move.", "info");
		return;
	}
	studioState.baseX = Math.round((studioState.baseX || 0) + dirX * step);
	studioState.baseY = Math.round((studioState.baseY || 0) + dirY * step);
	studioBaseFilteredCache.key = "";
	commitStudioHistory("Move Base");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function centerStudioActiveTarget() {
	if (!studioState || !guardStudioTargetUnlocked()) return;
	const sel = getSelectedStudioLayer();
	if (sel) {
		sel.x = Math.round(studioState.canvasW / 2);
		sel.y = Math.round(studioState.canvasH / 2);
		commitStudioHistory("Center Layer");
		syncStudioControlsFromState();
		renderStudioCanvas();
		return;
	}
	if (studioState.targetRef === "__WM__") {
		setStudioWatermarkPreset("center");
		return;
	}
	studioState.baseX = 0;
	studioState.baseY = 0;
	studioBaseFilteredCache.key = "";
	commitStudioHistory("Center Base");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function populateStudioWatermarkLeaderDropdown() {
	const sel = document.getElementById("se-wm-leader-select");
	if (!sel || !studioState) return;
	const dKey = studioState.targetDate || liveTodayStr;
	const curId = String(studioState.wmLeaderId || studioState.leaderId || "1");
	const candidates = (appState.leaders || []).filter((l) => l && !isLeaderMarkedDeleted(l) && (
		String(l.id) === curId || l.number <= 25 || !isGenericPlaceholderLeaderName(l.name, l.number) || Boolean(l.watermark?.enabled) || Boolean(getLeaderPngForDateStrict(l, "png1", dKey).data)
	)).slice(0, 100);
	sel.innerHTML = candidates.map((l) => {
		const nm = getLeaderDisplayNameForDate(l, dKey).slice(0, 22);
		const wmMark = l.watermark?.enabled ? " ★WM" : "";
		return `<option value="${l.id}" ${String(l.id) === curId ? "selected" : ""}>#${l.number} ${escapeHtml(nm)}${wmMark}</option>`;
	}).join("");
	sel.value = curId;
}
function syncStudioWatermarkControls() {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	const wm = studioState.wm;
	const lid = String(studioState.wmLeaderId || studioState.leaderId || "1");
	const lObj = appState.leaders.find((l) => String(l.id) === lid);
	const lNum = lObj?.number || lid;
	const badge = document.getElementById("se-wm-scope-badge");
	if (badge) badge.textContent = wm.enabled ? `Leader #${lNum} Active` : `Leader #${lNum} Only`;
	const lSel = document.getElementById("se-wm-leader-select");
	if (lSel && lSel.value !== lid) lSel.value = lid;
	const enChk = document.getElementById("se-wm-enabled");
	if (enChk) enChk.checked = Boolean(wm.enabled);
	const srcBadge = document.getElementById("se-wm-src-badge");
	if (srcBadge) srcBadge.textContent = wm.srcType === "custom" && isLoadedAssetValue(wm.dataUrl) ? "Custom Watermark PNG" : "OSCA Transparent PNG";
	const prevImg = document.getElementById("se-wm-preview-img");
	if (prevImg) prevImg.src = resolveLeaderWatermarkSrc(wm);
	const szInp = document.getElementById("se-wm-size");
	const opInp = document.getElementById("se-wm-opacity");
	const rotInp = document.getElementById("se-wm-rot");
	if (szInp) szInp.value = String(wm.scalePct);
	if (opInp) opInp.value = String(wm.opacity);
	if (rotInp) rotInp.value = String(wm.rot);
	const vSz = document.getElementById("se-val-wm-size");
	const vOp = document.getElementById("se-val-wm-opacity");
	const vRot = document.getElementById("se-val-wm-rot");
	if (vSz) vSz.textContent = `${wm.scalePct}%`;
	if (vOp) vOp.textContent = `${wm.opacity}%`;
	if (vRot) vRot.textContent = `${wm.rot}°`;
	const pBadge = document.getElementById("se-wm-pos-badge");
	if (pBadge) pBadge.textContent = `${Math.round(wm.xPct)}%, ${Math.round(wm.yPct)}%`;
	document.getElementById("se-wm-layout-single")?.classList.toggle("bg-cyan-500/20", wm.layout !== "tile");
	document.getElementById("se-wm-layout-single")?.classList.toggle("border-cyan-400", wm.layout !== "tile");
	document.getElementById("se-wm-layout-tile")?.classList.toggle("bg-cyan-500/20", wm.layout === "tile");
	document.getElementById("se-wm-layout-tile")?.classList.toggle("border-cyan-400", wm.layout === "tile");
	document.getElementById("se-wm-place-top")?.classList.toggle("bg-cyan-500/20", wm.placement !== "poster");
	document.getElementById("se-wm-place-top")?.classList.toggle("border-cyan-400", wm.placement !== "poster");
	document.getElementById("se-wm-place-poster")?.classList.toggle("bg-cyan-500/20", wm.placement === "poster");
	document.getElementById("se-wm-place-poster")?.classList.toggle("border-cyan-400", wm.placement === "poster");
	const saveBtn = document.getElementById("se-wm-save-leader-btn");
	if (saveBtn) saveBtn.innerHTML = `<i class="fa-solid fa-check-double mr-1"></i>Save Watermark for Leader #${lNum} Only`;
}
function onStudioWatermarkLeaderChange(leaderId) {
	if (!studioState) return;
	const cleanId = String(leaderId || "1").trim();
	const targetL = appState.leaders.find((l) => String(l.id) === cleanId);
	if (!targetL) return;
	studioState.wmLeaderId = targetL.id;
	studioState.wm = normalizeLeaderWatermark(targetL.watermark) || createDefaultLeaderWatermark();
	ensureStudioWatermarkImageLoaded();
	syncStudioWatermarkControls();
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function toggleStudioWatermarkEnabled(enabled) {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	studioState.wm.enabled = Boolean(enabled);
	studioState.wm.updatedAt = Date.now();
	if (studioState.wm.enabled) studioState.targetRef = "__WM__";
	ensureStudioWatermarkImageLoaded();
	commitStudioHistory(enabled ? "Enable Watermark" : "Disable Watermark");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function useOscaDefaultWatermark() {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	studioState.wm.srcType = "osca";
	studioState.wm.dataUrl = "";
	studioState.wm.enabled = true;
	studioState.wm.updatedAt = Date.now();
	studioState.targetRef = "__WM__";
	ensureStudioWatermarkImageLoaded();
	commitStudioHistory("OSCA Watermark Logo");
	syncStudioControlsFromState();
	renderStudioCanvas();
	showToast("OSCA INDIA transparent PNG logo loaded as watermark!", "success");
}
async function uploadCustomStudioWatermark(event) {
	const file = event?.target?.files?.[0];
	if (event?.target) event.target.value = "";
	if (!file || !studioState) return;
	try {
		const rawDataUrl = await new Promise((res, rej) => {
			const r = new FileReader();
			r.onload = () => res(String(r.result || ""));
			r.onerror = rej;
			r.readAsDataURL(file);
		});
		const img = await loadStudioUntaintedImage(rawDataUrl);
		if (!img) throw new Error("Invalid image");
		const scale = Math.min(1, 480 / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
		const dw = Math.max(32, Math.round((img.naturalWidth || 1) * scale));
		const dh = Math.max(32, Math.round((img.naturalHeight || 1) * scale));
		const c = makeStudioBlankCanvas(dw, dh);
		const cx = c.getContext("2d");
		cx.imageSmoothingEnabled = true;
		cx.imageSmoothingQuality = "high";
		cx.drawImage(img, 0, 0, dw, dh);
		const compactPng = c.toDataURL("image/png");
		if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
		studioState.wm.srcType = "custom";
		studioState.wm.dataUrl = compactPng;
		studioState.wm.enabled = true;
		studioState.wm.updatedAt = Date.now();
		studioState.targetRef = "__WM__";
		await ensureStudioWatermarkImageLoaded();
		commitStudioHistory("Upload Custom Watermark");
		syncStudioControlsFromState();
		renderStudioCanvas();
		showToast("Custom Watermark uploaded cleanly!", "success");
	} catch (err) {
		console.error(err);
		showToast("Could not load watermark image.", "error");
	}
}
async function cleanCustomWatermarkBg() {
	if (!studioState || !studioState.wm) return;
	if (studioState.wm.srcType !== "custom" || !isLoadedAssetValue(studioState.wm.dataUrl)) {
		showToast("OSCA logo is already a transparent PNG!", "info");
		return;
	}
	const img = await loadStudioUntaintedImage(studioState.wm.dataUrl).catch(() => null);
	if (!img) return;
	const c = cloneStudioCanvas(img);
	const cx = c.getContext("2d", { willReadFrequently: true });
	const imgD = cx.getImageData(0, 0, c.width, c.height);
	const d = imgD.data;
	const w = c.width; const h = c.height;
	const samples = [[1, 1], [w - 2, 1], [1, h - 2], [w - 2, h - 2]].map(([sx, sy]) => {
		const idx = (Math.max(0, sy) * w + Math.max(0, sx)) * 4;
		return [d[idx], d[idx + 1], d[idx + 2], d[idx + 3]];
	}).filter((s) => s[3] > 200);
	if (!samples.length) { showToast("Watermark already has transparent corners!", "info"); return; }
	const bgR = Math.round(samples.reduce((a, b) => a + b[0], 0) / samples.length);
	const bgG = Math.round(samples.reduce((a, b) => a + b[1], 0) / samples.length);
	const bgB = Math.round(samples.reduce((a, b) => a + b[2], 0) / samples.length);
	const tol = 46;
	for (let i = 0; i < d.length; i += 4) {
		if (d[i + 3] === 0) continue;
		const dist = Math.hypot(d[i] - bgR, d[i + 1] - bgG, d[i + 2] - bgB);
		if (dist < tol * 0.72) d[i + 3] = 0;
		else if (dist < tol) d[i + 3] = Math.round(d[i + 3] * ((dist - tol * 0.72) / (tol * 0.28)));
	}
	cx.putImageData(imgD, 0, 0);
	studioState.wm.dataUrl = c.toDataURL("image/png");
	studioState.wm.updatedAt = Date.now();
	await ensureStudioWatermarkImageLoaded();
	commitStudioHistory("Clean Watermark BG");
	syncStudioControlsFromState();
	renderStudioCanvas();
	showToast("Watermark background converted to transparent PNG!", "success");
}
function setStudioWatermarkSizePct(pct) {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	studioState.wm.scalePct = Math.min(45, Math.max(6, Number(pct) || 14));
	studioState.wm.enabled = true;
	studioState.wm.updatedAt = Date.now();
	ensureStudioWatermarkImageLoaded();
	commitStudioHistory("Watermark Size");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function onStudioWatermarkInput() {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	studioState.wm.scalePct = Math.min(45, Math.max(6, Number(document.getElementById("se-wm-size")?.value ?? 14)));
	studioState.wm.opacity = Math.min(100, Math.max(10, Number(document.getElementById("se-wm-opacity")?.value ?? 82)));
	studioState.wm.rot = Math.min(45, Math.max(-45, Number(document.getElementById("se-wm-rot")?.value ?? 0)));
	studioState.wm.enabled = true;
	studioState.wm.updatedAt = Date.now();
	syncStudioWatermarkControls();
	scheduleStudioRender();
}
function setStudioWatermarkLayout(layout) {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	studioState.wm.layout = layout === "tile" ? "tile" : "single";
	studioState.wm.enabled = true;
	studioState.wm.updatedAt = Date.now();
	ensureStudioWatermarkImageLoaded();
	commitStudioHistory("Watermark Layout");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function setStudioWatermarkPlacement(placement) {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	studioState.wm.placement = placement === "poster" ? "poster" : "top";
	studioState.wm.enabled = true;
	studioState.wm.updatedAt = Date.now();
	ensureStudioWatermarkImageLoaded();
	commitStudioHistory("Watermark Layer");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function setStudioWatermarkPreset(pos) {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	const presets = { tl: [14, 10], tr: [86, 10], center: [50, 50], bl: [14, 88], br: [86, 88] };
	const [xp, yp] = presets[pos] || [86, 10];
	studioState.wm.xPct = xp;
	studioState.wm.yPct = yp;
	studioState.wm.layout = "single";
	studioState.wm.enabled = true;
	studioState.wm.updatedAt = Date.now();
	ensureStudioWatermarkImageLoaded();
	commitStudioHistory(`Watermark ${pos.toUpperCase()}`);
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function nudgeStudioWatermark(dxPct, dyPct) {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	studioState.wm.enabled = true;
	studioState.wm.xPct = Math.min(96, Math.max(4, Math.round((studioState.wm.xPct + dxPct) * 10) / 10));
	studioState.wm.yPct = Math.min(96, Math.max(4, Math.round((studioState.wm.yPct + dyPct) * 10) / 10));
	studioState.wm.updatedAt = Date.now();
	ensureStudioWatermarkImageLoaded();
	commitStudioHistory("Move Watermark");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function clearStudioWatermark() {
	if (!studioState) return;
	studioState.wm = createDefaultLeaderWatermark();
	ensureStudioWatermarkImageLoaded();
	commitStudioHistory("Remove Watermark");
	persistStudioWatermarkToTargetLeader(true);
	syncStudioControlsFromState();
	renderStudioCanvas();
	showToast("Watermark removed from selected leader.", "info");
}
async function persistStudioWatermarkToTargetLeader(silent = false) {
	if (!studioState) return false;
	const lid = String(studioState.wmLeaderId || studioState.leaderId || "");
	const leader = appState.leaders.find((l) => l && String(l.id) === lid);
	if (!leader) return false;
	const norm = normalizeLeaderWatermark(studioState.wm);
	leader.watermark = norm && norm.enabled ? { ...norm, updatedAt: Date.now() } : null;
	leader.updatedAt = Date.now();
	rotateLeaderShareCredentials(leader);
	renderSingleLeaderCard(leader.id);
	populateStudioWatermarkLeaderDropdown();
	await saveStateToDB();
	if (appState.gdriveUrl) syncNowToCloud(false);
	if (!silent) {
		const msg = leader.watermark
			? `Watermark saved for Leader #${leader.number} only (other leaders unchanged)!`
			: `Watermark cleared for Leader #${leader.number}.`;
		showToast(msg, "success");
	}
	return true;
}
async function applyWatermarkToLeaderOnly() {
	if (!studioState) return;
	if (!studioState.wm) studioState.wm = createDefaultLeaderWatermark();
	studioState.wm.enabled = true;
	studioState.wm.updatedAt = Date.now();
	await ensureStudioWatermarkImageLoaded();
	await persistStudioWatermarkToTargetLeader(false);
	syncStudioControlsFromState();
	renderStudioCanvas();
}
async function stampStudioWatermarkAsLayer() {
	if (!studioState) return;
	const wm = normalizeLeaderWatermark(studioState.wm) || createDefaultLeaderWatermark();
	const src = resolveLeaderWatermarkSrc(wm);
	const img = await loadStudioUntaintedImage(src).catch(() => null);
	if (!img) { showToast("Could not stamp watermark image.", "error"); return; }
	const rid = registerStudioRaster(img, 1000);
	const cw = studioState.canvasW || 1080;
	const ch = studioState.canvasH || 1350;
	const dw = Math.max(40, Math.round(cw * ((wm.scalePct || 14) / 100)));
	const dh = Math.max(20, Math.round(dw * ((img.naturalHeight || 1) / Math.max(1, img.naturalWidth || 1))));
	const layerObj = {
		id: `sl_${++studioLayerSeq}`,
		type: "image",
		name: "Watermark Stamp",
		visible: true,
		locked: false,
		x: Math.round(cw * ((wm.xPct || 86) / 100)),
		y: Math.round(ch * ((wm.yPct || 10) / 100)),
		w: dw,
		h: dh,
		rot: wm.rot || 0,
		flipH: false,
		flipV: false,
		opacity: Math.max(0.1, Math.min(1, (wm.opacity || 82) / 100)),
		blendMode: "source-over",
		shadowEnabled: false,
		adj: makeDefaultStudioAdj(),
		rasterId: rid,
		origRasterId: rid,
		clip: "rect",
		borderWidth: 0,
		borderColor: "#facc15",
	};
	studioState.layers.push(layerObj);
	studioState.selectedLayerId = layerObj.id;
	studioState.targetRef = layerObj.id;
	commitStudioHistory("Stamp Watermark Layer");
	syncStudioControlsFromState();
	renderStudioCanvas();
	showToast("Watermark stamped as editable canvas layer!", "success");
}
function nudgeSelectedStudioLayer(dx, dy) { if (!studioState || !guardStudioTargetUnlocked()) return;
	const l = getSelectedStudioLayer();
	if (l) {
		l.x = Math.round((l.x || 0) + dx);
		l.y = Math.round((l.y || 0) + dy);
		commitStudioHistory("Nudge");
		syncStudioControlsFromState();
		renderStudioCanvas();
		return;
	}
	if (studioState.targetRef === "__WM__") {
		nudgeStudioWatermark(Math.round((dx / 10) * 2), Math.round((dy / 10) * 2));
		return;
	}
	studioState.baseX = Math.round((studioState.baseX || 0) + dx);
	studioState.baseY = Math.round((studioState.baseY || 0) + dy);
	studioBaseFilteredCache.key = "";
	commitStudioHistory("Move Base");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function centerSelectedStudioLayer() { const l = getSelectedStudioLayer();
	if (!l || !studioState || !guardStudioTargetUnlocked()) return;
	l.x = studioState.canvasW / 2;
	commitStudioHistory("Center Layer");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function duplicateSelectedStudioLayer() { if (!studioState || !studioState.selectedLayerId) return;
	duplicateStudioLayerById(studioState.selectedLayerId);
}
function duplicateStudioLayerById(id) { if (!studioState) return;
	const src = studioState.layers.find((l) => l.id === id);
	if (!src) return;
	const copy = JSON.parse(JSON.stringify(src));
	copy.id = `sl_${++studioLayerSeq}`;
	copy.name = `${src.name || src.type} Copy`;
	copy.locked = false;
	copy.x += 28;
	copy.y += 28;
	studioState.layers.push(copy);
	studioState.selectedLayerId = copy.id;
	studioState.targetRef = copy.id;
	commitStudioHistory("Duplicate");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function toggleStudioLayerProp(id, prop) { if (!studioState) return;
	const l = studioState.layers.find((x) => x.id === id);
	if (!l) return;
	l[prop] = !l[prop];
	commitStudioHistory(`Layer ${prop}`);
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function deleteSelectedStudioLayer() { if (!studioState || !studioState.selectedLayerId) return;
	const l = getSelectedStudioLayer();
	if (l && l.locked) { guardStudioTargetUnlocked(); return; }
	deleteStudioLayerById(studioState.selectedLayerId);
}
function deleteStudioLayerById(id) { if (!studioState) return;
	const l = studioState.layers.find((x) => x.id === id);
	if (l && l.locked) { guardStudioTargetUnlocked(); return; }
	studioState.layers = studioState.layers.filter((x) => x.id !== id);
	if (studioState.selectedLayerId === id) { studioState.selectedLayerId = studioState.layers[studioState.layers.length - 1]?.id || null;
	studioState.targetRef = studioState.selectedLayerId || "__BASE__";
	}
	commitStudioHistory("Delete Layer");
	syncStudioControlsFromState();
	renderStudioCanvas();
}
function setStudioPointerMode(mode) { if (!studioState) return;
	studioState.pointerMode = mode;
	["select", "draw", "erase", "line", "glow", "restore"].forEach((m) => {
	const b = document.getElementById(`se-mode-${m}-btn`);
	if (!b) return;
	b.classList.remove("bg-cyan-500", "text-slate-950", "font-extrabold");
	b.classList.add("bg-slate-800");
	if (m === mode) { b.classList.remove("bg-slate-800");
	b.classList.add("bg-cyan-500", "text-slate-950", "font-extrabold");
	}
	});
	const btLbl = document.getElementById("se-brush-target-lbl");
	if (btLbl) { const sel = getSelectedStudioLayer();
	if (mode === "erase" || mode === "restore") { btLbl.textContent = sel && sel.type === "image" ? `Target: ${sel.name}` : studioState.baseRasterId ? "Target: Base Image" : "Target: Paint Layer"; }
	else { btLbl.textContent = "Target: Paint Overlay"; }
	}
}
function setStudioBrushProp(key, val) { if (!studioState) return;
	studioState.brush[key] = val;
	if (key === "size") { const el = document.getElementById("se-val-brush-size");
	if (el) el.textContent = `${val} px`;
	} else if (key === "soft") { const el = document.getElementById("se-val-brush-soft");
	if (el) el.textContent = `${val}%`;
	} else if (key === "opacity") { const el = document.getElementById("se-val-brush-alpha");
	if (el) el.textContent = `${Math.round(val * 100)}%`;
	}
}
function clearStudioPaintLayer() { if (!studioState || studioState.paintLocked) { guardStudioTargetUnlocked(); return; }
	if (!studioState.paintRasterId) return;
	studioState.paintRasterId = "";
	commitStudioHistory("Clear Paint");
	renderStudioCanvas();
}
function syncStudioAdjustLabels() { if (!studioState) return;
	const tgt = getActiveAdjustTargetObj();
	const a = tgt?.adj || studioState.adj;
	const badge = document.getElementById("se-adj-target-badge");
	if (badge && tgt) badge.textContent = `Target: ${tgt.label}`;
	["brightness", "contrast", "highlights", "shadows", "saturation", "vibrance", "warmth", "hue", "sharpness", "fade", "vignette", "blur"].forEach((k) => {
	const inp = document.getElementById(`se-adj-${k}`);
	const lbl = document.getElementById(`se-val-${k}`);
	const v = a[k] ?? 0;
	if (inp && Number(inp.value) !== v) inp.value = String(v);
	if (lbl) lbl.textContent = k === "hue" ? `${v}°` : String(v);
	});
	const opInp = document.getElementById("se-adj-opacity");
	const opLbl = document.getElementById("se-val-adj-opacity");
	const opV = tgt?.isLayer ? Math.round((tgt.layer.opacity ?? 1) * 100) : (a.opacity ?? 100);
	if (opInp) opInp.value = String(opV);
	if (opLbl) opLbl.textContent = `${opV}%`;
	const sel = getSelectedStudioLayer();
	const rotEl = document.getElementById("se-tr-rotate");
	const rotLbl = document.getElementById("se-val-angle");
	const rotVal = sel ? Math.round(sel.rot || 0) : (studioState.angle || 0);
	if (rotEl) rotEl.value = String(Math.max(-45, Math.min(45, rotVal)));
	if (rotLbl) rotLbl.textContent = `${rotVal}°`;
	const scEl = document.getElementById("se-tr-scale");
	const scLbl = document.getElementById("se-val-base-scale");
	const scVal = sel ? 100 : (studioState.baseScale || 100);
	if (scEl) scEl.value = String(scVal);
	if (scLbl) scLbl.textContent = `${scVal}%`;
}
function syncStudioToolbarStates() { if (!studioState) return;
	const uBtn = document.getElementById("se-undo-btn");
	const rBtn = document.getElementById("se-redo-btn");
	const undoAvail = Math.max(0, studioState.historyIdx);
	const redoAvail = Math.max(0, studioState.history.length - 1 - studioState.historyIdx);
	if (uBtn) { uBtn.disabled = undoAvail <= 0; uBtn.title = undoAvail > 0 ? `Undo: ${studioState.history[studioState.historyIdx]?.label || "step"}` : "Nothing to Undo"; }
	if (rBtn) { rBtn.disabled = redoAvail <= 0; rBtn.title = redoAvail > 0 ? `Redo: ${studioState.history[studioState.historyIdx + 1]?.label || "step"}` : "Nothing to Redo"; }
	const uc = document.getElementById("se-undo-count");
	const rc = document.getElementById("se-redo-count");
	if (uc) uc.textContent = String(undoAvail);
	if (rc) rc.textContent = String(redoAvail);
	const allLocked = studioState.baseLocked && studioState.paintLocked && studioState.layers.every((l) => l.locked);
	const lAllBtn = document.getElementById("se-lock-all-btn");
	if (lAllBtn) { lAllBtn.innerHTML = allLocked ? `<i class="fa-solid fa-lock mr-1"></i>Unlock All` : `<i class="fa-solid fa-lock-open mr-1"></i>Lock All`; lAllBtn.classList.toggle("border-amber-400", allLocked); }
	const pLockBtn = document.getElementById("se-paint-lock-btn");
	if (pLockBtn) pLockBtn.innerHTML = studioState.paintLocked ? `<i class="fa-solid fa-lock mr-1"></i>Unlock Paint` : `<i class="fa-solid fa-lock-open mr-1"></i>Lock Paint`;
	const info = document.getElementById("se-canvas-info");
	if (info) {
	info.textContent = `${studioState.canvasW} × ${studioState.canvasH} px • ${studioState.layers.length} Layer(s) • ${studioState.bgMode === "transparent" ? "Transparent PNG" : "Poster BG"}`;
	}
}
function buildStudioLayersRowsHtml() { if (!studioState) return "";
	const rows = [];
	const pActive = !studioState.selectedLayerId && studioState.targetRef === "__PAINT__";
	rows.push(`<div onclick="selectStudioUniversalTarget('__PAINT__')" class="flex items-center justify-between gap-1.5 px-2 py-1 rounded-lg border cursor-pointer ${pActive ? "bg-slate-800 border-cyan-400" : "bg-slate-900/70 border-slate-800 hover:border-slate-700"}"><div class="flex items-center gap-1.5 min-w-0"><i class="fa-solid fa-paintbrush text-purple-400 text-[10px]"></i><span class="truncate text-[11px] font-bold ${studioState.paintVisible ? "text-slate-100" : "text-slate-500 line-through"}">Paint Overlay</span></div><div class="flex items-center gap-1 shrink-0 text-[10px]"><button type="button" onclick="event.stopPropagation(); selectStudioUniversalTarget('__PAINT__'); toggleStudioTargetVisibility();" class="px-1.5 py-0.5 rounded bg-slate-950 text-slate-300"><i class="fa-solid ${studioState.paintVisible ? "fa-eye" : "fa-eye-slash"}"></i></button><button type="button" onclick="event.stopPropagation(); selectStudioUniversalTarget('__PAINT__'); toggleStudioTargetLock();" class="px-1.5 py-0.5 rounded bg-slate-950 ${studioState.paintLocked ? "text-amber-400" : "text-slate-400"}"><i class="fa-solid ${studioState.paintLocked ? "fa-lock" : "fa-lock-open"}"></i></button></div></div>`);
	[...studioState.layers].reverse().forEach((l) => {
	const active = l.id === studioState.selectedLayerId;
	const icon = l.type === "text" ? "fa-font text-cyan-400" : l.type === "image" ? "fa-image text-emerald-400" : "fa-shapes text-amber-400";
	rows.push(`<div onclick="selectStudioLayerById('${l.id}')" class="flex items-center justify-between gap-1.5 px-2 py-1 rounded-lg border cursor-pointer ${active ? "bg-slate-800 border-cyan-400" : "bg-slate-900/80 border-slate-800 hover:border-slate-700"}"><div class="flex items-center gap-1.5 min-w-0"><i class="fa-solid ${icon} text-[10px]"></i><span class="truncate text-[11px] font-bold ${l.visible ? "text-slate-100" : "text-slate-500 line-through"}">${escapeHtml(l.name || l.type)}</span></div><div class="flex items-center gap-1 shrink-0 text-[10px]"><button type="button" onclick="event.stopPropagation(); toggleStudioLayerProp('${l.id}', 'visible')" title="Show/Hide" class="px-1.5 py-0.5 rounded bg-slate-950 text-slate-300"><i class="fa-solid ${l.visible ? "fa-eye" : "fa-eye-slash"}"></i></button><button type="button" onclick="event.stopPropagation(); toggleStudioLayerProp('${l.id}', 'locked')" title="Lock/Unlock" class="px-1.5 py-0.5 rounded bg-slate-950 ${l.locked ? "text-amber-400" : "text-slate-400"}"><i class="fa-solid ${l.locked ? "fa-lock" : "fa-lock-open"}"></i></button><button type="button" onclick="event.stopPropagation(); deleteStudioLayerById('${l.id}')" title="Delete" class="px-1.5 py-0.5 rounded bg-red-600/80 text-white"><i class="fa-solid fa-trash-can"></i></button></div></div>`);
	});
	const bActive = !studioState.selectedLayerId && studioState.targetRef !== "__PAINT__";
	rows.push(`<div onclick="selectStudioUniversalTarget('__BASE__')" class="flex items-center justify-between gap-1.5 px-2 py-1 rounded-lg border cursor-pointer ${bActive ? "bg-slate-800 border-cyan-400" : "bg-slate-900/70 border-slate-800 hover:border-slate-700"}"><div class="flex items-center gap-1.5 min-w-0"><i class="fa-solid fa-panorama text-sky-400 text-[10px]"></i><span class="truncate text-[11px] font-bold ${studioState.baseVisible ? "text-slate-100" : "text-slate-500 line-through"}">${studioState.baseRasterId ? "Base Poster / Image" : "Canvas Background"}</span></div><div class="flex items-center gap-1 shrink-0 text-[10px]"><button type="button" onclick="event.stopPropagation(); selectStudioUniversalTarget('__BASE__'); toggleStudioTargetVisibility();" class="px-1.5 py-0.5 rounded bg-slate-950 text-slate-300"><i class="fa-solid ${studioState.baseVisible ? "fa-eye" : "fa-eye-slash"}"></i></button><button type="button" onclick="event.stopPropagation(); selectStudioUniversalTarget('__BASE__'); toggleStudioTargetLock();" class="px-1.5 py-0.5 rounded bg-slate-950 ${studioState.baseLocked ? "text-amber-400" : "text-slate-400"}"><i class="fa-solid ${studioState.baseLocked ? "fa-lock" : "fa-lock-open"}"></i></button></div></div>`);
	return rows.join("");
}
function syncStudioControlsFromState() { if (!studioState) return;
	syncStudioAdjustLabels();
	syncStudioToolbarStates();
	const sel = getSelectedStudioLayer();
	const tLocked = isStudioTargetLocked();
	const tVisible = sel ? sel.visible : studioState.targetRef === "__PAINT__" ? studioState.paintVisible : studioState.baseVisible;
	const tgtSelEl = document.getElementById("se-target-select");
	if (tgtSelEl) {
	const opts = [`<option value="__BASE__">Base (${studioState.baseRasterId ? "Image/BG" : "Transparent/BG"}${studioState.baseLocked ? " • Locked" : ""})</option>`];
	studioState.layers.forEach((l) => opts.push(`<option value="${l.id}">${escapeHtml(l.name || l.type)} (${l.type}${l.locked ? " • Locked" : ""})</option>`));
	opts.push(`<option value="__WM__">Watermark (${studioState.wm?.enabled ? "Active" : "Off"})</option>`);
	opts.push(`<option value="__PAINT__">Paint Overlay${studioState.paintLocked ? " • Locked" : ""}</option>`);
	tgtSelEl.innerHTML = opts.join("");
	tgtSelEl.value = sel ? sel.id : (studioState.targetRef === "__PAINT__" ? "__PAINT__" : studioState.targetRef === "__WM__" ? "__WM__" : "__BASE__");
	}
	const stepSelEl = document.getElementById("se-move-step");
	if (stepSelEl) stepSelEl.value = String(studioState.moveStepPx || 10);
	const posBadgeEl = document.getElementById("se-tr-pos-badge");
	if (posBadgeEl) {
		const info = getStudioActiveMoveTargetInfo();
		const unit = info.kind === "wm" ? "%" : "";
		posBadgeEl.textContent = `X: ${info.x}${unit} • Y: ${info.y}${unit}`;
	}
	syncStudioWatermarkControls();
	const uLockBtn = document.getElementById("se-target-lock-btn");
	const fLockBtn = document.getElementById("se-float-lock-btn");
	[uLockBtn, fLockBtn].forEach((b) => { if (!b) return;
	b.innerHTML = `<i class="fa-solid ${tLocked ? "fa-lock" : "fa-lock-open"}"></i>`;
	b.classList.toggle("bg-amber-500/25", tLocked);
	b.title = tLocked ? "Locked (Tap to Unlock)" : "Unlocked (Tap to Lock)";
	});
	const uVisBtn = document.getElementById("se-target-vis-btn");
	const fVisBtn = document.getElementById("se-float-vis-btn");
	[uVisBtn, fVisBtn].forEach((b) => { if (b) b.innerHTML = `<i class="fa-solid ${tVisible ? "fa-eye" : "fa-eye-slash"}"></i>`; });
	const lDrwBtn = document.getElementById("se-layers-drawer-btn");
	if (lDrwBtn) lDrwBtn.innerHTML = `<i class="fa-solid fa-layer-group mr-1"></i>Layers (${studioState.layers.length})`;
	const lDrw = document.getElementById("se-layers-drawer");
	const rowsHtml = buildStudioLayersRowsHtml();
	if (lDrw) { lDrw.classList.toggle("hidden", !studioState.layersDrawerOpen); lDrw.innerHTML = rowsHtml; }
	const listEl = document.getElementById("se-layers-list");
	if (listEl) listEl.innerHTML = rowsHtml;
	const floatBar = document.getElementById("se-floating-bar");
	const selBadge = document.getElementById("se-sel-badge");
	if (floatBar) floatBar.classList.toggle("hidden", !sel);
	if (selBadge && sel) selBadge.textContent = `${sel.locked ? "🔒 " : ""}${sel.name || sel.type}`;
	const bgTarget = document.getElementById("se-bgrm-target-badge");
	const cropTarget = document.getElementById("se-crop-target-lbl");
	const targetLblStr = sel && sel.type === "image" ? `Layer: ${sel.name}` : "Base Image";
	if (bgTarget) bgTarget.textContent = targetLblStr;
	if (cropTarget) cropTarget.textContent = targetLblStr;
	const txtEmpty = document.getElementById("se-text-empty");
	const txtCtrl = document.getElementById("se-text-controls");
	if (txtEmpty && txtCtrl) { const isTxt = Boolean(sel && sel.type === "text");
	txtEmpty.classList.toggle("hidden", isTxt);
	txtCtrl.classList.toggle("hidden", !isTxt);
	if (isTxt) { document.getElementById("se-text-content").value = sel.text || "";
	document.getElementById("se-text-font").value = sel.font;
	document.getElementById("se-text-size").value = sel.size;
	document.getElementById("se-val-text-size").textContent = String(sel.size);
	document.getElementById("se-text-spacing").value = sel.letterSpacing ?? 0;
	document.getElementById("se-val-text-spacing").textContent = String(sel.letterSpacing ?? 0);
	document.getElementById("se-text-lh").value = Math.round((sel.lineHeight ?? 1.24) * 100);
	document.getElementById("se-val-text-lh").textContent = Number(sel.lineHeight ?? 1.24).toFixed(2);
	document.getElementById("se-text-rot").value = Math.round(sel.rot || 0);
	document.getElementById("se-val-text-rot").textContent = `${Math.round(sel.rot || 0)}°`;
	document.getElementById("se-text-color").value = sel.color || "#ffffff";
	document.getElementById("se-text-grad-on").checked = Boolean(sel.gradEnabled);
	document.getElementById("se-text-grad-color").value = sel.gradColor || "#facc15";
	document.getElementById("se-text-stroke-color").value = sel.strokeColor || "#000000";
	document.getElementById("se-text-stroke-width").value = sel.strokeWidth || 0;
	document.getElementById("se-text-shadow-color").value = sel.shadowColor || "#000000";
	document.getElementById("se-text-shadow-blur").value = sel.shadowBlur || 0;
	document.getElementById("se-text-box-on").checked = Boolean(sel.boxEnabled);
	document.getElementById("se-text-box-style").value = sel.boxStyle || "solid";
	document.getElementById("se-text-box-color").value = sel.boxColor || "#0a0f1c";
	document.getElementById("se-text-box-color2").value = sel.boxColor2 || "#1e3a8a";
	document.getElementById("se-text-box-radius").value = sel.boxRadius ?? 16;
	document.getElementById("se-text-box-padx").value = sel.boxPadX ?? 34;
	document.getElementById("se-text-opacity").value = Math.round((sel.opacity ?? 1) * 100);
	document.getElementById("se-txt-bold-btn")?.classList.toggle("bg-cyan-500", Boolean(sel.bold));
	document.getElementById("se-txt-italic-btn")?.classList.toggle("bg-cyan-500", Boolean(sel.italic));
	document.getElementById("se-txt-upper-btn")?.classList.toggle("bg-cyan-500", Boolean(sel.uppercase));
	}
	}
	const imgCtrl = document.getElementById("se-img-controls");
	if (imgCtrl) { const isImg = Boolean(sel && sel.type === "image");
	imgCtrl.classList.toggle("hidden", !isImg);
	if (isImg) { document.getElementById("se-img-border-color").value = sel.borderColor || "#facc15";
	document.getElementById("se-img-border-width").value = sel.borderWidth || 0;
	document.getElementById("se-img-opacity").value = Math.round((sel.opacity ?? 1) * 100);
	const blSel = document.getElementById("se-img-blend");
	if (blSel) blSel.value = sel.blendMode || "source-over";
	}
	}
	const shpCtrl = document.getElementById("se-shape-controls");
	if (shpCtrl) { const isShp = Boolean(sel && sel.type === "shape");
	shpCtrl.classList.toggle("hidden", !isShp);
	if (isShp) { document.getElementById("se-shape-fill").value = sel.fill === "transparent" ? "#0f172a" : sel.fill || "#0f172a";
	const shGr = document.getElementById("se-shape-grad-on"); if (shGr) shGr.checked = Boolean(sel.gradEnabled);
	const shF2 = document.getElementById("se-shape-fill2"); if (shF2) shF2.value = sel.fill2 || "#1e3a8a";
	document.getElementById("se-shape-stroke").value = sel.stroke || "#facc15";
	document.getElementById("se-shape-stroke-w").value = sel.strokeWidth || 0;
	document.getElementById("se-shape-radius").value = sel.radius || 0;
	document.getElementById("se-shape-opacity").value = Math.round((sel.opacity ?? 1) * 100);
	}
	}
}
function applyColorFilterPipelineToCanvas(srcCanvas, adj, outW, outH, transformOpts = null) { const c = makeStudioBlankCanvas(outW, outH);
	const ctx = c.getContext("2d", { willReadFrequently: true });
	ctx.save();
	if (transformOpts) { ctx.translate(outW / 2 + (transformOpts.offsetX || 0), outH / 2 + (transformOpts.offsetY || 0));
	ctx.rotate(((transformOpts.rotDeg || 0) * Math.PI) / 180);
	ctx.scale(transformOpts.flipH ? -1 : 1, transformOpts.flipV ? -1 : 1);
	}
	const fp = [];
	if (adj.brightness) fp.push(`brightness(${Math.max(10, 100 + adj.brightness)}%)`);
	if (adj.contrast) fp.push(`contrast(${Math.max(10, 100 + adj.contrast * 1.1)}%)`);
	if (adj.saturation) fp.push(`saturate(${Math.max(0, 100 + adj.saturation)}%)`);
	if (adj.hue) fp.push(`hue-rotate(${adj.hue}deg)`);
	if (adj.warmth > 0) fp.push(`sepia(${Math.min(60, Math.round(adj.warmth * 0.45))}%)`);
	if (adj.blur > 0) fp.push(`blur(${adj.blur}px)`);
	if (fp.length && typeof ctx.filter === "string") ctx.filter = fp.join(" ");
	if (transformOpts) ctx.drawImage(srcCanvas, -transformOpts.dw / 2, -transformOpts.dh / 2, transformOpts.dw, transformOpts.dh);
	else ctx.drawImage(srcCanvas, 0, 0, outW, outH);
	ctx.filter = "none";
	ctx.restore();
	const needPixelPass = adj.highlights || adj.shadows || adj.vibrance || adj.fade || adj.warmth;
	if (needPixelPass) { const imgData = ctx.getImageData(0, 0, outW, outH);
	const d = imgData.data;
	const hi = (adj.highlights || 0) * 0.45;
	const sh = (adj.shadows || 0) * 0.55;
	const vib = (adj.vibrance || 0) / 100;
	const fadeLift = (adj.fade || 0) * 0.45;
	const wAmt = (adj.warmth || 0) * 0.32;
	for (let i = 0; i < d.length; i += 4) { if (d[i + 3] === 0) continue;
	let r = d[i], g = d[i + 1], b = d[i + 2];
	const lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
	if (sh) { const sw = (1 - lum) * (1 - lum) * sh; r += sw; g += sw; b += sw; }
	if (hi) { const hw = lum * lum * hi; r += hw; g += hw; b += hw; }
	if (wAmt) { r += wAmt; b -= wAmt * 0.9; }
	if (vib) { const mx = Math.max(r, g, b); const avg = (r + g + b) / 3; const amt = ((1 - (mx - avg) / 255) * vib); r += (r - avg) * amt; g += (g - avg) * amt; b += (b - avg) * amt; }
	if (fadeLift) { r = r * (1 - fadeLift / 220) + fadeLift; g = g * (1 - fadeLift / 220) + fadeLift; b = b * (1 - fadeLift / 220) + fadeLift; }
	d[i] = r < 0 ? 0 : r > 255 ? 255 : r; d[i + 1] = g < 0 ? 0 : g > 255 ? 255 : g; d[i + 2] = b < 0 ? 0 : b > 255 ? 255 : b;
	}
	if (adj.sharpness > 0) enhancePixelBufferRGBA(d, outW, outH, { sharpness: 0.25 + (adj.sharpness / 100) * 1.1, contrast: 1 + (adj.sharpness / 100) * 0.06, vibrance: 1, threshold: 3, radius: 2, preserveAlpha: true });
	ctx.putImageData(imgData, 0, 0);
	} else if (adj.sharpness > 0) { const imgData = ctx.getImageData(0, 0, outW, outH);
	enhancePixelBufferRGBA(imgData.data, outW, outH, { sharpness: 0.25 + (adj.sharpness / 100) * 1.1, contrast: 1 + (adj.sharpness / 100) * 0.06, vibrance: 1 + (adj.sharpness / 100) * 0.05, threshold: 3, radius: 2, preserveAlpha: true });
	ctx.putImageData(imgData, 0, 0);
	}
	return c;
}
function buildBaseFilteredCanvas(rawCompare = false) { const st = studioState;
	const cw = st.canvasW; const ch = st.canvasH; const adj = st.adj;
	const key = rawCompare
	? `RAW_${cw}_${ch}_${st.baseOrigRasterId}_${st.bgMode}_${st.bgValue}_${st.baseFit}`
	: JSON.stringify([cw, ch, st.baseRasterId, st.bgMode, st.bgValue, st.baseFit, st.baseVisible, st.baseScale, st.baseX || 0, st.baseY || 0, st.rot90, st.angle, st.flipH, st.flipV, adj]);
	if (!rawCompare && studioBaseFilteredCache.key === key && studioBaseFilteredCache.canvas) { return studioBaseFilteredCache.canvas;
	}
	const c = makeStudioBlankCanvas(cw, ch);
	const ctx = c.getContext("2d", { willReadFrequently: true });
	if (st.bgMode === "solid" && st.bgValue) { ctx.fillStyle = st.bgValue; ctx.fillRect(0, 0, cw, ch); }
	else if (st.bgMode === "grad" && st.bgValue) { const parts = st.bgValue.split(",");
	const g = ctx.createLinearGradient(0, 0, cw, ch);
	g.addColorStop(0, parts[0] || "#070a12"); g.addColorStop(1, parts[1] || "#0e2954");
	ctx.fillStyle = g; ctx.fillRect(0, 0, cw, ch);
	}
	const rid = rawCompare ? st.baseOrigRasterId : st.baseRasterId;
	const baseSrc = (rawCompare || st.baseVisible !== false) ? studioRasterCache.get(rid) : null;
	if (baseSrc) { const sw = baseSrc.width; const sh = baseSrc.height;
	const swapDims = !rawCompare && (st.rot90 === 90 || st.rot90 === 270);
	const rw = swapDims ? ch : cw; const rh = swapDims ? cw : ch;
	const baseScFac = rawCompare ? 1 : ((st.baseScale || 100) / 100);
	const scale = (st.baseFit === "contain" ? Math.min(rw / sw, rh / sh) : Math.max(rw / sw, rh / sh)) * baseScFac;
	const dw = sw * scale; const dh = sh * scale;
	const filtered = rawCompare
	? (() => { const rc = makeStudioBlankCanvas(cw, ch); const rcx = rc.getContext("2d"); rcx.drawImage(baseSrc, (cw - dw) / 2, (ch - dh) / 2, dw, dh); return rc; })()
	: applyColorFilterPipelineToCanvas(baseSrc, adj, cw, ch, { rotDeg: st.rot90 + (st.angle || 0), flipH: st.flipH, flipV: st.flipV, dw, dh, offsetX: st.baseX || 0, offsetY: st.baseY || 0 });
	ctx.save();
	if (!rawCompare && (adj.opacity ?? 100) < 100) ctx.globalAlpha = Math.max(0.1, (adj.opacity ?? 100) / 100);
	ctx.drawImage(filtered, 0, 0);
	ctx.restore();
	}
	if (!rawCompare && adj.vignette > 0) { ctx.save();
	if (st.bgMode === "transparent") ctx.globalCompositeOperation = "source-atop";
	const rad = ctx.createRadialGradient(cw / 2, ch / 2, Math.min(cw, ch) * 0.25, cw / 2, ch / 2, Math.max(cw, ch) * 0.72);
	rad.addColorStop(0, "rgba(0,0,0,0)"); rad.addColorStop(1, `rgba(0,0,0,${Math.min(0.88, (adj.vignette / 100) * 0.88)})`);
	ctx.fillStyle = rad; ctx.fillRect(0, 0, cw, ch);
	ctx.restore();
	}
	if (!rawCompare) studioBaseFilteredCache = { key, canvas: c };
	return c;
}
function measureStudioTextBox(ctx, l) { const size = Math.max(12, Number(l.size || 56));
	const lhRatio = Number(l.lineHeight || 1.24);
	ctx.font = `${l.italic ? "italic " : ""}${l.bold ? "800 " : "500 "}${size}px ${l.font || "sans-serif"}`;
	const rawText = String(l.text || " ");
	const textVal = l.uppercase ? rawText.toUpperCase() : rawText;
	const lines = textVal.split("\n");
	const sp = Number(l.letterSpacing || 0);
	const measureSpacedLine = (str) => { if (!sp) return ctx.measureText(str || " ").width;
	const chars = Array.from(str || " ");
	return chars.reduce((acc, ch) => acc + ctx.measureText(ch).width + sp, Math.max(0, -sp));
	};
	let maxW = 60;
	lines.forEach((ln) => { const w = measureSpacedLine(ln); if (w > maxW) maxW = w; });
	const lh = size * lhRatio;
	const totalH = lines.length * lh;
	const px = l.boxEnabled ? (l.boxPadX ?? 34) : 12;
	const py = l.boxEnabled ? (l.boxPadY ?? 18) : 8;
	return { lines, lh, maxW, totalH, boxW: maxW + px * 2, boxH: totalH + py * 2, sp, measureSpacedLine };
}
function drawRoundedStudioRect(ctx, x, y, w, h, r) { const rr = Math.min(r || 0, Math.abs(w) / 2, Math.abs(h) / 2);
	ctx.beginPath();
	ctx.moveTo(x + rr, y);
	ctx.arcTo(x + w, y, x + w, y + h, rr);
	ctx.arcTo(x + w, y + h, x, y + h, rr);
	ctx.arcTo(x, y + h, x, y, rr);
	ctx.arcTo(x, y, x + w, y, rr);
	ctx.closePath();
}
function getStudioLayerBounds(ctx, l) { if (l.type === "text") { const m = measureStudioTextBox(ctx, l);
	l._lastW = m.boxW; l._lastH = m.boxH;
	return { w: m.boxW, h: m.boxH };
	}
	return { w: l.w || 200, h: l.h || 200 };
}
function drawStudioLayersToCtx(ctx, st) { st.layers.forEach((l) => { if (!l.visible) return;
	ctx.save();
	ctx.globalAlpha = l.opacity ?? 1;
	ctx.translate(l.x, l.y);
	ctx.rotate(((l.rot || 0) * Math.PI) / 180);
	if (l.type === "shape") { const w = l.w || 300; const h = l.h || 120;
	if (l.shapeKind === "tricolor") { drawRoundedStudioRect(ctx, -w / 2, -h / 2, w, h, l.radius || 0);
	ctx.clip();
	ctx.fillStyle = "#FF9933"; ctx.fillRect(-w / 2, -h / 2, w, h / 3);
	ctx.fillStyle = "#FFFFFF"; ctx.fillRect(-w / 2, -h / 2 + h / 3, w, h / 3);
	ctx.fillStyle = "#138808"; ctx.fillRect(-w / 2, -h / 2 + (2 * h) / 3, w, h / 3);
	} else { if (l.shapeKind === "circle") { ctx.beginPath(); ctx.ellipse(0, 0, w / 2, h / 2, 0, 0, Math.PI * 2); }
	else { drawRoundedStudioRect(ctx, -w / 2, -h / 2, w, h, l.radius || 0); }
	if (l.fill && l.fill !== "transparent") {
	if (l.gradEnabled && l.fill2) { const sg = ctx.createLinearGradient(-w / 2, -h / 2, w / 2, h / 2); sg.addColorStop(0, l.fill); sg.addColorStop(1, l.fill2); ctx.fillStyle = sg; }
	else ctx.fillStyle = l.fill;
	ctx.fill();
	}
	if (l.strokeWidth > 0) { ctx.lineWidth = l.strokeWidth; ctx.strokeStyle = l.stroke || "#facc15"; ctx.stroke(); }
	}
	} else if (l.type === "image") { const rawC = studioRasterCache.get(l.rasterId);
	const activeAdj = l.adj || st.adj;
	const hasImgAdj = Object.keys(makeDefaultStudioAdj()).some((k) => k !== "opacity" && (activeAdj[k] || 0) !== 0);
	let imgC = rawC;
	if (rawC && hasImgAdj) { const fKey = JSON.stringify([l.rasterId, activeAdj]);
	if (studioLayerFilteredCache.has(fKey)) { imgC = studioLayerFilteredCache.get(fKey); }
	else { const fc = applyColorFilterPipelineToCanvas(rawC, activeAdj, rawC.width, rawC.height, null);
	if (studioLayerFilteredCache.size > 20) studioLayerFilteredCache.clear();
	studioLayerFilteredCache.set(fKey, fc);
	imgC = fc;
	}
	}
	const w = l.w || 250; const h = l.h || 250;
	if (imgC) { ctx.save();
	if (l.blendMode && l.blendMode !== "source-over") ctx.globalCompositeOperation = l.blendMode;
	if (l.shadowEnabled) { ctx.shadowColor = "rgba(0,0,0,0.65)"; ctx.shadowBlur = 24; ctx.shadowOffsetY = 8; }
	if (l.clip === "circle") { ctx.beginPath(); ctx.ellipse(0, 0, w / 2, h / 2, 0, 0, Math.PI * 2); ctx.clip(); }
	else if (l.clip === "rounded") { drawRoundedStudioRect(ctx, -w / 2, -h / 2, w, h, Math.min(w, h) * 0.14); ctx.clip(); }
	ctx.scale(l.flipH ? -1 : 1, l.flipV ? -1 : 1);
	ctx.drawImage(imgC, -w / 2, -h / 2, w, h);
	ctx.restore();
	}
	if (l.borderWidth > 0) { ctx.lineWidth = l.borderWidth; ctx.strokeStyle = l.borderColor || "#facc15";
	if (l.clip === "circle") { ctx.beginPath(); ctx.ellipse(0, 0, w / 2, h / 2, 0, 0, Math.PI * 2); }
	else { drawRoundedStudioRect(ctx, -w / 2, -h / 2, w, h, l.clip === "rounded" ? Math.min(w, h) * 0.14 : 0); }
	ctx.stroke();
	}
	} else if (l.type === "text") { const m = measureStudioTextBox(ctx, l);
	l._lastW = m.boxW; l._lastH = m.boxH;
	if (l.boxEnabled) { const bx = -m.boxW / 2, by = -m.boxH / 2;
	if (l.boxStyle === "grad" && l.boxColor2) { const bg = ctx.createLinearGradient(bx, by, bx + m.boxW, by + m.boxH); bg.addColorStop(0, l.boxColor || "#0a0f1c"); bg.addColorStop(1, l.boxColor2); ctx.fillStyle = bg; }
	else ctx.fillStyle = l.boxColor || "#0a0f1c";
	drawRoundedStudioRect(ctx, bx, by, m.boxW, m.boxH, l.boxRadius ?? 16);
	ctx.fill();
	if (l.boxStyle === "accent") { ctx.save(); drawRoundedStudioRect(ctx, bx, by, m.boxW, m.boxH, l.boxRadius ?? 16); ctx.clip(); ctx.fillStyle = l.boxColor2 || "#facc15"; ctx.fillRect(bx, by, 14, m.boxH); ctx.restore(); }
	}
	ctx.textBaseline = "middle";
	ctx.textAlign = m.sp ? "left" : (l.align || "center");
	const txX = l.align === "left" ? -m.maxW / 2 : l.align === "right" ? m.maxW / 2 : 0;
	const startY = -((m.lines.length - 1) * m.lh) / 2;
	if (l.shadowBlur > 0) { ctx.shadowColor = l.shadowColor || "rgba(0,0,0,0.8)"; ctx.shadowBlur = l.shadowBlur; ctx.shadowOffsetY = 3; }
	let fillStyleVal = l.color || "#ffffff";
	if (l.gradEnabled && l.gradColor) { const tg = ctx.createLinearGradient(0, -m.boxH / 2, 0, m.boxH / 2); tg.addColorStop(0, l.color || "#ffffff"); tg.addColorStop(1, l.gradColor); fillStyleVal = tg; }
	m.lines.forEach((ln, li) => { const yy = startY + li * m.lh;
	const drawStr = (fn) => {
	if (!m.sp) { fn(ln, txX, yy); return; }
	const lw = m.measureSpacedLine(ln);
	let cx = l.align === "left" ? -m.maxW / 2 : l.align === "right" ? (m.maxW / 2 - lw) : (-lw / 2);
	Array.from(ln).forEach((ch) => { fn(ch, cx, yy); cx += ctx.measureText(ch).width + m.sp; });
	};
	if (l.strokeWidth > 0) { ctx.lineJoin = "round"; ctx.miterLimit = 2; ctx.lineWidth = l.strokeWidth * 2; ctx.strokeStyle = l.strokeColor || "#070a12"; drawStr((s, xx, yv) => ctx.strokeText(s, xx, yv)); }
	ctx.fillStyle = fillStyleVal; drawStr((s, xx, yv) => ctx.fillText(s, xx, yv));
	});
	}
	ctx.restore();
	});
}
function renderStudioExportCanvas(forPreview = false, includeWatermark = forPreview) { const st = studioState;
	const cw = st.canvasW; const ch = st.canvasH;
	const out = makeStudioBlankCanvas(cw, ch);
	const ctx = out.getContext("2d");
	ctx.imageSmoothingEnabled = true; ctx.imageSmoothingQuality = "high";
	if (forPreview && st.mode === "png" && st.showUnderlay && studioUnderlayCache.img) { const uImg = studioUnderlayCache.img;
	const uw = uImg.naturalWidth || uImg.width || cw; const uh = uImg.naturalHeight || uImg.height || ch;
	const sc = Math.max(cw / uw, ch / uh);
	ctx.save(); ctx.globalAlpha = 0.85; ctx.drawImage(uImg, (cw - uw * sc) / 2, (ch - uh * sc) / 2, uw * sc, uh * sc); ctx.restore();
	}
	if (forPreview && studioCompareHold && st.mode === "png" && st.baseOrigRasterId) { const origC = studioRasterCache.get(st.baseOrigRasterId);
	if (origC) { const sc = Math.min(cw / origC.width, ch / origC.height);
	const dw = origC.width * sc; const dh = origC.height * sc;
	ctx.drawImage(origC, (cw - dw) / 2, (ch - dh) / 2, dw, dh);
	return out;
	}
	}
	const baseC = buildBaseFilteredCanvas(forPreview && studioCompareHold);
	ctx.drawImage(baseC, 0, 0);
	const wmNorm = includeWatermark ? normalizeLeaderWatermark(st.wm) : null;
	const wmImg = (wmNorm && wmNorm.enabled && studioWatermarkImgCache.src === resolveLeaderWatermarkSrc(wmNorm)) ? studioWatermarkImgCache.img : null;
	if (!(forPreview && studioCompareHold)) {
		if (wmNorm && wmNorm.enabled && wmNorm.placement === "poster" && wmImg) {
			renderWatermarkImageToCtxSync(ctx, cw, ch, wmNorm, wmImg);
		}
		drawStudioLayersToCtx(ctx, st);
	const paintC = (st.paintVisible !== false && st.paintRasterId) ? studioRasterCache.get(st.paintRasterId) : null;
	if (paintC) ctx.drawImage(paintC, 0, 0, cw, ch);
		if (wmNorm && wmNorm.enabled && wmNorm.placement !== "poster" && wmImg) {
			renderWatermarkImageToCtxSync(ctx, cw, ch, wmNorm, wmImg);
		}
	if (forPreview && studioPointerDrag && studioPointerDrag.kind === "linePreview") { const d = studioPointerDrag;
	ctx.save(); ctx.strokeStyle = st.brush.color || "#22d3ee"; ctx.lineWidth = Math.max(2, st.brush.size); ctx.lineCap = "round"; ctx.globalAlpha = st.brush.opacity ?? 1;
	ctx.beginPath(); ctx.moveTo(d.startPt.x, d.startPt.y); ctx.lineTo(d.curPt.x, d.curPt.y); ctx.stroke(); ctx.restore();
	}
	}
	return out;
}
function renderStudioCanvas() { const canvas = document.getElementById("studio-editor-canvas");
	if (!canvas || !studioState) return;
	const st = studioState;
	if (canvas.width !== st.canvasW || canvas.height !== st.canvasH) { canvas.width = st.canvasW; canvas.height = st.canvasH; }
	const ctx = canvas.getContext("2d");
	ctx.clearRect(0, 0, st.canvasW, st.canvasH);
	ctx.drawImage(renderStudioExportCanvas(true), 0, 0);
	if (st.showGrid) { ctx.save();
	ctx.strokeStyle = "rgba(34,211,238,0.35)"; ctx.lineWidth = 2; ctx.setLineDash([8, 8]);
	[st.canvasW / 3, (st.canvasW * 2) / 3, st.canvasW / 2].forEach((gx) => { ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, st.canvasH); ctx.stroke(); });
	[st.canvasH / 3, (st.canvasH * 2) / 3, st.canvasH / 2].forEach((gy) => { ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(st.canvasW, gy); ctx.stroke(); });
	ctx.restore();
	}
	if (studioPointerDrag && studioPointerDrag.snapX) { ctx.save(); ctx.strokeStyle = "#facc15"; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(st.canvasW / 2, 0); ctx.lineTo(st.canvasW / 2, st.canvasH); ctx.stroke(); ctx.restore(); }
	if (studioPointerDrag && studioPointerDrag.snapY) { ctx.save(); ctx.strokeStyle = "#facc15"; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(0, st.canvasH / 2); ctx.lineTo(st.canvasW, st.canvasH / 2); ctx.stroke(); ctx.restore(); }
	const dispRect = canvas.getBoundingClientRect();
	const pxScale = st.canvasW / Math.max(120, dispRect.width || st.canvasW);
	const hHalf = Math.max(10, Math.round(7 * pxScale));
	const rotOff = Math.max(36, Math.round(28 * pxScale));
	const sel = getSelectedStudioLayer();
	if (sel && !st.cropState && st.pointerMode === "select") { const b = getStudioLayerBounds(ctx, sel);
	const hw = b.w / 2; const hh = b.h / 2;
	ctx.save();
	ctx.translate(sel.x, sel.y); ctx.rotate(((sel.rot || 0) * Math.PI) / 180);
	ctx.strokeStyle = sel.locked ? "#f59e0b" : "#22d3ee";
	ctx.lineWidth = Math.max(3, Math.round(2 * pxScale));
	if (sel.locked) ctx.setLineDash([10, 6]);
	ctx.strokeRect(-hw, -hh, b.w, b.h);
	if (!sel.locked) { ctx.setLineDash([]);
	ctx.beginPath(); ctx.moveTo(0, -hh); ctx.lineTo(0, -hh - rotOff); ctx.stroke();
	ctx.fillStyle = "#facc15"; ctx.beginPath(); ctx.arc(0, -hh - rotOff, Math.max(12, hHalf + 2), 0, Math.PI * 2); ctx.fill();
	ctx.strokeStyle = "#070a12"; ctx.lineWidth = 2; ctx.stroke();
	[[-hw, -hh], [hw, -hh], [-hw, hh], [hw, hh]].forEach(([cx, cy]) => { ctx.fillStyle = "#22d3ee"; ctx.fillRect(cx - hHalf, cy - hHalf, hHalf * 2, hHalf * 2); ctx.strokeRect(cx - hHalf, cy - hHalf, hHalf * 2, hHalf * 2); });
	}
	ctx.restore();
	}
	if (st.cropState) { const cr = st.cropState;
	ctx.save();
	ctx.fillStyle = "rgba(0,0,0,0.62)";
	ctx.fillRect(0, 0, st.canvasW, cr.y); ctx.fillRect(0, cr.y + cr.h, st.canvasW, st.canvasH - (cr.y + cr.h));
	ctx.fillRect(0, cr.y, cr.x, cr.h); ctx.fillRect(cr.x + cr.w, cr.y, st.canvasW - (cr.x + cr.w), cr.h);
	ctx.strokeStyle = "rgba(255,255,255,0.35)"; ctx.lineWidth = 1.5;
	[1 / 3, 2 / 3].forEach((f) => { ctx.beginPath(); ctx.moveTo(cr.x + cr.w * f, cr.y); ctx.lineTo(cr.x + cr.w * f, cr.y + cr.h); ctx.stroke(); ctx.beginPath(); ctx.moveTo(cr.x, cr.y + cr.h * f); ctx.lineTo(cr.x + cr.w, cr.y + cr.h * f); ctx.stroke(); });
	ctx.strokeStyle = "#facc15"; ctx.lineWidth = 4;
	if (st.cropShape === "circle") { ctx.beginPath(); ctx.ellipse(cr.x + cr.w / 2, cr.y + cr.h / 2, cr.w / 2, cr.h / 2, 0, 0, Math.PI * 2); ctx.stroke(); }
	ctx.strokeRect(cr.x, cr.y, cr.w, cr.h);
	[[cr.x, cr.y], [cr.x + cr.w, cr.y], [cr.x, cr.y + cr.h], [cr.x + cr.w, cr.y + cr.h], [cr.x + cr.w / 2, cr.y], [cr.x + cr.w / 2, cr.y + cr.h], [cr.x, cr.y + cr.h / 2], [cr.x + cr.w, cr.y + cr.h / 2]].forEach(([hx, hy]) => { ctx.fillStyle = "#facc15"; ctx.fillRect(hx - 12, hy - 12, 24, 24); });
	ctx.restore();
	}
}
function getStudioCanvasPt(ev) { const c = document.getElementById("studio-editor-canvas");
	const r = c.getBoundingClientRect();
	return { x: ((ev.clientX - r.left) / Math.max(1, r.width)) * studioState.canvasW, y: ((ev.clientY - r.top) / Math.max(1, r.height)) * studioState.canvasH, };
}
function worldToLayerLocal(px, py, l) { const rad = (-((l.rot || 0) * Math.PI)) / 180;
	const dx = px - l.x; const dy = py - l.y;
	const cos = Math.cos(rad); const sin = Math.sin(rad);
	return { x: dx * cos - dy * sin, y: dx * sin + dy * cos };
}
function getStudioAlignedBaseOrigCanvas() { const st = studioState;
	if (!st) return null;
	if (st.baseRestoreRasterId && studioRasterCache.has(st.baseRestoreRasterId)) return studioRasterCache.get(st.baseRestoreRasterId);
	const origSrc = studioRasterCache.get(st.baseOrigRasterId);
	if (!origSrc) return null;
	const cw = st.canvasW; const ch = st.canvasH;
	const swapDims = st.rot90 === 90 || st.rot90 === 270;
	const rw = swapDims ? ch : cw; const rh = swapDims ? cw : ch;
	const scFac = (st.baseScale || 100) / 100;
	const scale = (st.baseFit === "contain" ? Math.min(rw / origSrc.width, rh / origSrc.height) : Math.max(rw / origSrc.width, rh / origSrc.height)) * scFac;
	const aligned = applyColorFilterPipelineToCanvas(origSrc, makeDefaultStudioAdj(), cw, ch, { rotDeg: st.rot90 + (st.angle || 0), flipH: st.flipH, flipV: st.flipV, dw: origSrc.width * scale, dh: origSrc.height * scale, offsetX: st.baseX || 0, offsetY: st.baseY || 0 });
	st.baseRestoreRasterId = registerStudioRaster(aligned, 2400);
	return aligned;
}
function stampStudioBrushDot(ctx, x, y, mode, origSrcCanvas = null) { const br = studioState.brush;
	const r = Math.max(2, br.size);
	ctx.save();
	if (mode === "restore" && origSrcCanvas) { ctx.beginPath(); ctx.arc(x, y, r / 2, 0, Math.PI * 2); ctx.clip(); ctx.globalAlpha = br.opacity ?? 1; ctx.drawImage(origSrcCanvas, 0, 0, ctx.canvas.width, ctx.canvas.height); ctx.restore(); return; }
	ctx.globalCompositeOperation = mode === "erase" ? "destination-out" : "source-over";
	ctx.globalAlpha = br.opacity ?? 1;
	ctx.fillStyle = mode === "erase" ? "#000000" : (br.color || "#22d3ee");
	if (mode === "glow") { ctx.shadowColor = ctx.fillStyle; ctx.shadowBlur = Math.max(12, Math.round(r * 0.95)); }
	else if (br.soft > 0) { ctx.shadowColor = ctx.fillStyle; ctx.shadowBlur = Math.round((br.soft / 100) * r * 0.7); }
	ctx.beginPath(); ctx.arc(x, y, r / 2, 0, Math.PI * 2); ctx.fill();
	ctx.restore();
}
function wireStudioCanvasPointer() { if (studioPointerWired) return;
	const canvas = document.getElementById("studio-editor-canvas");
	if (!canvas) return;
	studioPointerWired = true;
	if (typeof ResizeObserver !== "undefined") { const vpEl = document.getElementById("se-viewport");
	if (vpEl) { studioViewportObserver = new ResizeObserver(() => resizeStudioStageElement());
	studioViewportObserver.observe(vpEl);
	}
	}
	window.addEventListener("resize", () => resizeStudioStageElement());
	window.addEventListener("orientationchange", () => setTimeout(resizeStudioStageElement, 120));
	canvas.addEventListener("pointerdown", (ev) => { if (!studioState) return;
	canvas.setPointerCapture(ev.pointerId);
	const pt = getStudioCanvasPt(ev);
	const st = studioState;
	if (st.eyedropperActive) { const ctx = renderStudioExportCanvas(false).getContext("2d", { willReadFrequently: true });
	const px = ctx.getImageData(Math.min(st.canvasW - 1, Math.max(0, Math.round(pt.x))), Math.min(st.canvasH - 1, Math.max(0, Math.round(pt.y))), 1, 1).data;
	const hex = rgbToHexStr(px[0], px[1], px[2]);
	setStudioBgRemoveColor(hex);
	st.eyedropperActive = false;
	document.getElementById("se-eyedrop-btn")?.classList.remove("bg-cyan-500");
	showToast(`Picked color ${hex}. Click "Remove BG"!`, "info");
	return;
	}
	if (st.cropState) { const cr = st.cropState;
	const handles = [["tl", cr.x, cr.y], ["tr", cr.x + cr.w, cr.y], ["bl", cr.x, cr.y + cr.h], ["br", cr.x + cr.w, cr.y + cr.h], ["tm", cr.x + cr.w / 2, cr.y], ["bm", cr.x + cr.w / 2, cr.y + cr.h], ["ml", cr.x, cr.y + cr.h / 2], ["mr", cr.x + cr.w, cr.y + cr.h / 2]];
	const hitH = handles.find(([, hx, hy]) => Math.hypot(pt.x - hx, pt.y - hy) < 36);
	if (hitH) { studioPointerDrag = { kind: `crop_${hitH[0]}`, startPt: pt, origCrop: { ...cr } }; return; }
	if (pt.x >= cr.x && pt.x <= cr.x + cr.w && pt.y >= cr.y && pt.y <= cr.y + cr.h) { studioPointerDrag = { kind: "crop_move", startPt: pt, origCrop: { ...cr } }; }
	return;
	}
	if (st.pointerMode === "line") { if (st.paintLocked) { guardStudioTargetUnlocked(); return; }
	studioPointerDrag = { kind: "linePreview", startPt: pt, curPt: pt };
	renderStudioCanvas();
	return;
	}
	if (st.pointerMode === "draw" || st.pointerMode === "glow") { if (st.paintLocked) { guardStudioTargetUnlocked(); return; }
	const prevC = st.paintRasterId ? studioRasterCache.get(st.paintRasterId) : null;
	const paintC = prevC ? cloneStudioCanvas(prevC) : makeStudioBlankCanvas(st.canvasW, st.canvasH);
	st.paintRasterId = registerStudioRaster(paintC, 2400);
	stampStudioBrushDot(paintC.getContext("2d"), pt.x, pt.y, st.pointerMode);
	studioPointerDrag = { kind: "paint", brushMode: st.pointerMode, lastPt: pt, midPt: pt, targetCanvas: paintC };
	scheduleStudioRender();
	return;
	}
	if (st.pointerMode === "erase" || st.pointerMode === "restore") { const sel = getSelectedStudioLayer();
	const isRestore = st.pointerMode === "restore";
	if (sel && sel.type === "image" && sel.rasterId) { if (sel.locked) { guardStudioTargetUnlocked(); return; }
	const imgC = cloneStudioCanvas(studioRasterCache.get(sel.rasterId));
	if (!sel.origRasterId) sel.origRasterId = sel.rasterId;
	const origC = isRestore ? studioRasterCache.get(sel.origRasterId) : null;
	sel.rasterId = registerStudioRaster(imgC, 2400);
	const loc = worldToLayerLocal(pt.x, pt.y, sel);
	const lx = ((loc.x + sel.w / 2) / sel.w) * imgC.width;
	const ly = ((loc.y + sel.h / 2) / sel.h) * imgC.height;
	stampStudioBrushDot(imgC.getContext("2d"), lx, ly, st.pointerMode, origC);
	studioPointerDrag = { kind: "eraseLayer", brushMode: st.pointerMode, lastPt: pt, targetCanvas: imgC, layer: sel, origCanvas: origC };
	scheduleStudioRender();
	return;
	}
	if (st.baseRasterId) { if (st.baseLocked) { guardStudioTargetUnlocked(); return; }
	const fullC = cloneStudioCanvas(buildBaseFilteredCanvas(false));
	const origC = isRestore ? getStudioAlignedBaseOrigCanvas() : null;
	st.baseRasterId = registerStudioRaster(fullC, 2400);
	st.rot90 = 0; st.angle = 0; st.flipH = false; st.flipV = false; st.baseScale = 100; st.baseX = 0; st.baseY = 0;
	st.bgMode = "transparent"; studioBaseFilteredCache.key = "";
	stampStudioBrushDot(fullC.getContext("2d"), pt.x, pt.y, st.pointerMode, origC);
	studioPointerDrag = { kind: "eraseBase", brushMode: st.pointerMode, lastPt: pt, targetCanvas: fullC, origCanvas: origC };
	scheduleStudioRender();
	return;
	}
	}
	const ctx = canvas.getContext("2d");
	const pxScale = st.canvasW / Math.max(120, canvas.getBoundingClientRect().width || st.canvasW);
	const hitTol = Math.max(28, Math.round(22 * pxScale));
	const rotOff = Math.max(36, Math.round(28 * pxScale));
	const sel = getSelectedStudioLayer();
	if (sel && !sel.locked) { const b = getStudioLayerBounds(ctx, sel);
	const loc = worldToLayerLocal(pt.x, pt.y, sel);
	if (Math.hypot(loc.x, loc.y - (-b.h / 2 - rotOff)) < hitTol) { studioPointerDrag = { kind: "rotate", layer: sel }; return; }
	const corners = [[-b.w / 2, -b.h / 2], [b.w / 2, -b.h / 2], [-b.w / 2, b.h / 2], [b.w / 2, b.h / 2]];
	if (corners.some(([hx, hy]) => Math.hypot(loc.x - hx, loc.y - hy) < hitTol)) { studioPointerDrag = { kind: "scale", layer: sel, startDist: Math.max(12, Math.hypot(pt.x - sel.x, pt.y - sel.y)), origSize: sel.size || 56, origW: sel.w || 200, origH: sel.h || 200, }; return; }
	}
	for (let i = st.layers.length - 1; i >= 0; i--) { const l = st.layers[i];
	if (!l.visible) continue;
	const b = getStudioLayerBounds(ctx, l);
	const loc = worldToLayerLocal(pt.x, pt.y, l);
	if (Math.abs(loc.x) <= b.w / 2 + 12 && Math.abs(loc.y) <= b.h / 2 + 12) { st.selectedLayerId = l.id;
	st.targetRef = l.id;
	syncStudioControlsFromState();
	if (!l.locked) { studioPointerDrag = { kind: "move", layer: l, startPt: pt, origX: l.x, origY: l.y, moved: false }; }
	else showToast(`"${l.name}" is locked — tap Unlock icon to move.`, "info");
	renderStudioCanvas();
	return;
	}
	}
	if (st.wm?.enabled && st.wm.layout !== "tile") {
		const wmCx = (st.wm.xPct / 100) * st.canvasW;
		const wmCy = (st.wm.yPct / 100) * st.canvasH;
		const wmR = Math.max(65, (st.canvasW * (st.wm.scalePct || 14)) / 180);
		if (Math.hypot(pt.x - wmCx, pt.y - wmCy) <= wmR) {
			st.selectedLayerId = null;
			st.targetRef = "__WM__";
			studioPointerDrag = { kind: "moveWm", startPt: pt, origX: st.wm.xPct, origY: st.wm.yPct, moved: false };
			syncStudioControlsFromState();
			renderStudioCanvas();
			return;
		}
	}
	st.selectedLayerId = null;
	st.targetRef = "__BASE__";
	if (st.baseRasterId && !st.baseLocked && st.pointerMode === "select") {
		studioPointerDrag = { kind: "moveBase", startPt: pt, origX: st.baseX || 0, origY: st.baseY || 0, moved: false };
	}
	syncStudioControlsFromState();
	renderStudioCanvas();
	});
	canvas.addEventListener("pointermove", (ev) => { if (!studioState || !studioPointerDrag) return;
	const pt = getStudioCanvasPt(ev);
	const st = studioState; const d = studioPointerDrag;
	if (d.kind === "linePreview") { d.curPt = pt; scheduleStudioRender(); return; }
	if (d.kind === "paint" || d.kind === "eraseBase") { const dist = Math.hypot(pt.x - d.lastPt.x, pt.y - d.lastPt.y);
	const steps = Math.max(1, Math.ceil(dist / 3));
	const tCtx = d.targetCanvas.getContext("2d");
	for (let s = 1; s <= steps; s++) { const ix = d.lastPt.x + ((pt.x - d.lastPt.x) * s) / steps; const iy = d.lastPt.y + ((pt.y - d.lastPt.y) * s) / steps; stampStudioBrushDot(tCtx, ix, iy, d.brushMode, d.origCanvas); }
	d.lastPt = pt;
	studioBaseFilteredCache.key = "";
	scheduleStudioRender();
	return;
	}
	if (d.kind === "eraseLayer") { const dist = Math.hypot(pt.x - (d.lastPt?.x ?? pt.x), pt.y - (d.lastPt?.y ?? pt.y));
	const steps = Math.max(1, Math.ceil(dist / 3));
	const sx = d.lastPt?.x ?? pt.x; const sy = d.lastPt?.y ?? pt.y;
	const eCtx = d.targetCanvas.getContext("2d");
	for (let s = 1; s <= steps; s++) { const ix = sx + ((pt.x - sx) * s) / steps; const iy = sy + ((pt.y - sy) * s) / steps;
	const loc = worldToLayerLocal(ix, iy, d.layer);
	const lx = ((loc.x + d.layer.w / 2) / d.layer.w) * d.targetCanvas.width;
	const ly = ((loc.y + d.layer.h / 2) / d.layer.h) * d.targetCanvas.height;
	stampStudioBrushDot(eCtx, lx, ly, d.brushMode, d.origCanvas);
	}
	d.lastPt = pt;
	studioLayerFilteredCache.clear();
	scheduleStudioRender();
	return;
	}
	if (d.kind === "crop_move") { const cr = st.cropState;
	cr.x = Math.min(st.canvasW - cr.w, Math.max(0, Math.round(d.origCrop.x + (pt.x - d.startPt.x))));
	cr.y = Math.min(st.canvasH - cr.h, Math.max(0, Math.round(d.origCrop.y + (pt.y - d.startPt.y))));
	syncStudioCropDimsLabel(); scheduleStudioRender(); return;
	}
	if (d.kind.startsWith("crop_")) { const cr = st.cropState; const o = d.origCrop;
	let nx = o.x; let ny = o.y; let nw = o.w; let nh = o.h;
	if (d.kind === "crop_br") { nw = Math.max(60, Math.round(pt.x - o.x)); nh = cr.ratio ? Math.round(nw / cr.ratio) : Math.max(60, Math.round(pt.y - o.y)); }
	else if (d.kind === "crop_tl") { nw = Math.max(60, Math.round(o.x + o.w - pt.x)); nh = cr.ratio ? Math.round(nw / cr.ratio) : Math.max(60, Math.round(o.y + o.h - pt.y)); nx = o.x + o.w - nw; ny = o.y + o.h - nh; }
	else if (d.kind === "crop_tr") { nw = Math.max(60, Math.round(pt.x - o.x)); nh = cr.ratio ? Math.round(nw / cr.ratio) : Math.max(60, Math.round(o.y + o.h - pt.y)); ny = o.y + o.h - nh; }
	else if (d.kind === "crop_bl") { nw = Math.max(60, Math.round(o.x + o.w - pt.x)); nh = cr.ratio ? Math.round(nw / cr.ratio) : Math.max(60, Math.round(pt.y - o.y)); nx = o.x + o.w - nw; }
	else if (d.kind === "crop_tm") { nh = Math.max(60, Math.round(o.y + o.h - pt.y)); if (cr.ratio) nw = Math.round(nh * cr.ratio); ny = o.y + o.h - nh; }
	else if (d.kind === "crop_bm") { nh = Math.max(60, Math.round(pt.y - o.y)); if (cr.ratio) nw = Math.round(nh * cr.ratio); }
	else if (d.kind === "crop_ml") { nw = Math.max(60, Math.round(o.x + o.w - pt.x)); if (cr.ratio) nh = Math.round(nw / cr.ratio); nx = o.x + o.w - nw; }
	else if (d.kind === "crop_mr") { nw = Math.max(60, Math.round(pt.x - o.x)); if (cr.ratio) nh = Math.round(nw / cr.ratio); }
	cr.x = Math.max(0, nx); cr.y = Math.max(0, ny);
	cr.w = Math.min(st.canvasW - cr.x, nw); cr.h = Math.min(st.canvasH - cr.y, nh);
	syncStudioCropDimsLabel(); scheduleStudioRender(); return;
	}
	if (d.kind === "moveBase") {
		const dx = pt.x - d.startPt.x;
		const dy = pt.y - d.startPt.y;
		if (!d.moved && Math.hypot(dx, dy) < 4) return;
		let nx = Math.round(d.origX + dx);
		let ny = Math.round(d.origY + dy);
		if (Math.abs(nx) < 12) nx = 0;
		if (Math.abs(ny) < 12) ny = 0;
		st.baseX = nx; st.baseY = ny;
		studioBaseFilteredCache.key = "";
		d.snapX = nx === 0; d.snapY = ny === 0; d.moved = true;
		scheduleStudioRender();
		return;
	}
	if (d.kind === "moveWm" && st.wm) {
		const dx = pt.x - d.startPt.x;
		const dy = pt.y - d.startPt.y;
		if (!d.moved && Math.hypot(dx, dy) < 4) return;
		st.wm.xPct = Math.min(96, Math.max(4, Math.round((d.origX + (dx / Math.max(1, st.canvasW)) * 100) * 10) / 10));
		st.wm.yPct = Math.min(96, Math.max(4, Math.round((d.origY + (dy / Math.max(1, st.canvasH)) * 100) * 10) / 10));
		st.wm.updatedAt = Date.now();
		d.moved = true;
		scheduleStudioRender();
		return;
	}
	if (d.kind === "move") { let nx = d.origX + (pt.x - d.startPt.x); let ny = d.origY + (pt.y - d.startPt.y);
	d.snapX = Math.abs(nx - st.canvasW / 2) < 12; d.snapY = Math.abs(ny - st.canvasH / 2) < 12;
	if (d.snapX) nx = st.canvasW / 2; if (d.snapY) ny = st.canvasH / 2;
	d.layer.x = Math.round(nx); d.layer.y = Math.round(ny); d.moved = true;
	scheduleStudioRender();
	} else if (d.kind === "scale") { const dist = Math.max(12, Math.hypot(pt.x - d.layer.x, pt.y - d.layer.y));
	const fac = dist / d.startDist;
	if (d.layer.type === "text") d.layer.size = Math.min(220, Math.max(14, Math.round(d.origSize * fac)));
	else { d.layer.w = Math.max(30, Math.round(d.origW * fac)); d.layer.h = Math.max(30, Math.round(d.origH * fac)); }
	d.moved = true; scheduleStudioRender();
	} else if (d.kind === "rotate") { const ang = (Math.atan2(pt.y - d.layer.y, pt.x - d.layer.x) * 180) / Math.PI + 90;
	const snap = Math.round(ang);
	d.layer.rot = Math.abs(snap % 90) < 4 ? Math.round(snap / 90) * 90 : snap;
	d.moved = true; scheduleStudioRender();
	}
	});
	const endDrag = () => { if (!studioPointerDrag) return;
	const d = studioPointerDrag; studioPointerDrag = null;
	if (d.kind === "linePreview") { const st = studioState;
	const prevC = st.paintRasterId ? studioRasterCache.get(st.paintRasterId) : null;
	const paintC = prevC ? cloneStudioCanvas(prevC) : makeStudioBlankCanvas(st.canvasW, st.canvasH);
	const lCtx = paintC.getContext("2d");
	lCtx.save(); lCtx.strokeStyle = st.brush.color || "#22d3ee"; lCtx.lineWidth = Math.max(2, st.brush.size); lCtx.lineCap = "round"; lCtx.globalAlpha = st.brush.opacity ?? 1;
	lCtx.beginPath(); lCtx.moveTo(d.startPt.x, d.startPt.y); lCtx.lineTo(d.curPt.x, d.curPt.y); lCtx.stroke(); lCtx.restore();
	st.paintRasterId = registerStudioRaster(paintC, 2400);
	commitStudioHistory("Line"); syncStudioControlsFromState(); renderStudioCanvas();
	return;
	}
	if (d.moved || d.kind === "paint" || d.kind === "eraseBase" || d.kind === "eraseLayer") { commitStudioHistory(d.kind === "move" ? "Move" : d.kind === "moveBase" ? "Move Base" : d.kind === "moveWm" ? "Move Watermark" : d.kind === "scale" ? "Resize" : d.kind === "rotate" ? "Rotate" : "Brush");
	syncStudioControlsFromState();
	}
	renderStudioCanvas();
	};
	canvas.addEventListener("pointerup", endDrag);
	canvas.addEventListener("pointercancel", endDrag);
	canvas.addEventListener("dblclick", () => { const sel = getSelectedStudioLayer();
	if (sel && sel.type === "text") { switchStudioTab("text"); document.getElementById("se-text-content")?.focus(); }
	});
}
async function buildStudioExportPngBlob(maxBytes = MAX_EXPORT_PNG_DOWNLOAD_BYTES, format = "png", includeWatermark = false) {
	if (typeof maxBytes === "string") { format = maxBytes; maxBytes = MAX_EXPORT_PNG_DOWNLOAD_BYTES; }
	const fullCanvas = renderStudioExportCanvas(false, includeWatermark);
	const isJpg = format === "jpg";
	let exportCanvas = fullCanvas;
	if (isJpg) { exportCanvas = makeStudioBlankCanvas(fullCanvas.width, fullCanvas.height); const eCtx = exportCanvas.getContext("2d"); eCtx.fillStyle = "#ffffff"; eCtx.fillRect(0, 0, fullCanvas.width, fullCanvas.height); eCtx.drawImage(fullCanvas, 0, 0); }
	const mime = isJpg ? "image/jpeg" : "image/png";
	let blob = isJpg ? await canvasToBlobAsync(exportCanvas, mime, 0.94) : await canvasToBlobAsync(exportCanvas, mime);
	let curCanvas = exportCanvas;
	const safeLimit = maxBytes - 2048;
	for (let i = 0; i < 4 && blob.size > safeLimit; i++) { const ratio = Math.min(0.86, Math.sqrt((safeLimit * 0.86) / blob.size));
	const nw = Math.max(540, Math.floor((curCanvas.width * ratio) / 8) * 8);
	const nh = Math.max(540, Math.round((curCanvas.height * nw) / curCanvas.width));
	const scaled = makeStudioBlankCanvas(nw, nh);
	const sCtx = scaled.getContext("2d");
	sCtx.imageSmoothingEnabled = true; sCtx.imageSmoothingQuality = "high";
	sCtx.drawImage(exportCanvas, 0, 0, nw, nh);
	curCanvas = scaled;
	blob = isJpg ? await canvasToBlobAsync(scaled, mime, 0.9) : await canvasToBlobAsync(scaled, mime);
	}
	return blob;
}
async function downloadStudioCanvasPng(format = "png") { if (!canUseAdminStudioEditor() || !studioState) return;
	const fmt = format === "jpg" ? "jpg" : "png";
	try { const blob = await buildStudioExportPngBlob(MAX_EXPORT_PNG_DOWNLOAD_BYTES, fmt, true);
	const base = studioState.mode === "png" ? `OSCA_PNG_${studioState.slotKey}` : "OSCA_Edited_Poster";
	const fname = ensureUniqueDownloadFilename(`${base}_${studioState.targetDate}`, fmt);
	triggerBlobDownload(blob, fname);
	showToast(`Downloaded ${(blob.size / (1024 * 1024)).toFixed(2)} MB ${fmt.toUpperCase()} (${fname})`, "success");
	} catch (err) { console.error(err);
	showToast("Failed to export Studio image.", "error");
	}
}
async function saveStudioEditedResult(saveAsCopy = false) { if (!canUseAdminStudioEditor() || !studioState) return;
	try { const blob = await buildStudioExportPngBlob(MAX_EXPORT_PNG_DOWNLOAD_BYTES, "png");
	const nowTs = Date.now();
	if (studioState.mode === "png") { const leader = appState.leaders.find((l) => l.id === studioState.leaderId);
	if (!leader) return;
	const targetSlot = saveAsCopy ? (studioState.slotKey === "png1" ? "png2" : "png1") : studioState.slotKey;
	const dKey = studioState.targetDate;
	const newPngId = `${targetSlot}_${leader.id}_${dKey}_${nowTs}`;
	const pngFile = new File([blob], `studio_${targetSlot}.png`, { type: "image/png" });
	const dataUrl = await readMediaInputAsset(pngFile, newPngId);
	const uniquePngName = buildUniqueMediaFilename(`Studio_${targetSlot}`, `L${leader.number}_${targetSlot}_${dKey}`, "png");
	const oldIds = getLeaderAssetIdsForSlot(leader, targetSlot, newPngId);
	setLeaderPngSlotForDate(leader, targetSlot, dKey, dataUrl, newPngId, uniquePngName);
	if (String(studioState.wmLeaderId || leader.id) === String(leader.id)) {
		const wmNorm = normalizeLeaderWatermark(studioState.wm);
		leader.watermark = wmNorm && wmNorm.enabled ? { ...wmNorm, updatedAt: nowTs } : null;
	}
	leader.updatedAt = nowTs;
	rotateLeaderShareCredentials(leader);
	renderSingleLeaderCard(leader.id);
	renderSavedLibrary();
	if (oldIds.length) { await permanentlyDeleteAssetsFromCloudAndLocal(oldIds);
	} else { await saveStateToDB(); }
	if (appState.gdriveUrl) syncNowToCloud(false);
	showToast(`Saved ${targetSlot === "png1" ? "PNG Frame 1" : "PNG Frame 2"} (All Dates) for #${leader.number}!`, "success");
	closeStudioEditor();
	} else { const dKey = studioState.targetDate;
	if (!appState.postersByDate[dKey]) appState.postersByDate[dKey] = [];
	const oldPosterId = !saveAsCopy && studioState.posterId ? studioState.posterId : "";
	const newPid = `poster_${dKey}_${nowTs}_st_${Math.random().toString(36).slice(2, 6)}`;
	const pFile = new File([blob], `studio_poster.png`, { type: "image/png" });
	const dataUrl = await readMediaInputAsset(pFile, newPid);
	const thumbDataUrl = await createPosterThumbnailDataUrl(dataUrl, 360);
	assetMemoryCache.set(newPid, dataUrl);
	if (thumbDataUrl) thumbMemoryCache.set(newPid, thumbDataUrl);
	const cnt = appState.postersByDate[dKey].length;
	const uniqueName = buildUniqueMediaFilename("StudioPoster", `${dKey}_P${cnt + 1}`, "png");
	const posterObj = { id: newPid, dataUrl, thumbDataUrl: thumbDataUrl || undefined, dateKey: dKey, name: uniqueName, uploadedAt: nowTs };
	const existingIdx = oldPosterId ? appState.postersByDate[dKey].findIndex((p) => p && p.id === oldPosterId) : -1;
	if (existingIdx !== -1) appState.postersByDate[dKey][existingIdx] = posterObj;
	else appState.postersByDate[dKey].push(posterObj);
	await applyPosterUpdateImmediately(dKey);
	if (oldPosterId && oldPosterId !== newPid) await permanentlyDeleteAssetsFromCloudAndLocal([oldPosterId]);
	if (appState.gdriveUrl) syncNowToCloud(false);
	showToast(existingIdx !== -1 ? "Poster updated & synced!" : `New Studio Poster saved for ${formatDisplayDate(dKey)}!`, "success");
	closeStudioEditor();
	}
	} catch (err) { console.error("Studio save error:", err);
	showToast("Failed to save Studio edit. Please try again.", "error");
	}
}
document.addEventListener("keydown", (e) => { if (!studioState) return;
	const tag = String(document.activeElement?.tagName || "").toUpperCase();
	if (e.key === "Escape") { closeStudioEditor(); return; }
	if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
	if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z") { e.preventDefault();
	if (e.shiftKey) studioRedo(); else studioUndo();
	} else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "y") { e.preventDefault();
	studioRedo();
	} else if (e.key.toLowerCase() === "l") { e.preventDefault();
	toggleStudioTargetLock();
	} else if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key) && (studioState.selectedLayerId || studioState.targetRef === "__BASE__" || studioState.targetRef === "__WM__")) { e.preventDefault();
	const step = e.shiftKey ? 10 : 2;
	nudgeSelectedStudioLayer(e.key === "ArrowLeft" ? -step : e.key === "ArrowRight" ? step : 0, e.key === "ArrowUp" ? -step : e.key === "ArrowDown" ? step : 0);
	} else if ((e.key === "Delete" || e.key === "Backspace") && studioState.selectedLayerId) { e.preventDefault();
	deleteSelectedStudioLayer();
	}
});
window.addEventListener("DOMContentLoaded", async () => { window.__oscaStartupDone = false;
try {
if ("serviceWorker" in navigator && window.location.protocol !== "file:") { navigator.serviceWorker.register("./sw.js").catch(() => {});
}
syncDownloadQualityControlsUI();
syncClientPwaInstallUi();
refreshLiveDateIfChanged();
document.getElementById("header-today-date").textContent =
`Today: ${formatDisplayDate(liveTodayStr)}`;
const params = new URLSearchParams(window.location.search);
const shareParam = params.get("share");
const sharedLeaderParam = params.get("l") || params.get("leader");
const viewModeParam = params.get("view");
document.documentElement.classList.remove("admin-route-blocked");
if (!shareParam && !sharedLeaderParam) { syncAdminSecurityLockUi(); }
const urlGShort = params.get("g");
const urlGdrive = (urlGShort && isTrustedSyncParam("g", urlGShort))
  ? `https://script.google.com/macros/s/${urlGShort.trim()}/exec`
  : (params.get("gdrive") && isTrustedSyncParam("gdrive", params.get("gdrive")) ? params.get("gdrive") : null);
if (urlGdrive) {
__oscaExplicitUrlGdriveThisBoot = true;
const cleanUrlParam = urlGdrive.trim();
appState.gdriveUrl = cleanUrlParam;
localStorage.setItem("osca_gdrive_url", cleanUrlParam);
try { localStorage.setItem(BUILTIN_GDRIVE_REV_LS_KEY, BUILTIN_GDRIVE_REV); } catch (_) {}
if (!isLocalDevHost && isValidGDriveEndpointUrl(cleanUrlParam)) {
const defProd = String(DEFAULT_GDRIVE_URL || "").trim();
if (defProd && cleanUrlParam === defProd) writeCustomGDriveOverride("");
else writeCustomGDriveOverride(cleanUrlParam);
}
}
await loadStateFromDB();
applyAdminSecurityConfigRuntime();
if (!shareParam && !sharedLeaderParam) ensureLeaderSlots();
updateGDriveStatus();
if (!shareParam && !sharedLeaderParam && appState.gdriveUrl && !isAdminUnlocked()) {
window.__oscaDriveMetaSyncPromise = (async () => {
try {
const metaCfgRes = await fetchEndpointJsonWithRedirect(
(base) => `${base}?action=getState&metaOnly=1&t=${Date.now()}`,
{ cache: "no-store" },
6000,
);
if (metaCfgRes && metaCfgRes.adminSecurityConfig && typeof metaCfgRes.adminSecurityConfig === "object") {
const remSec = normalizeAdminSecurityConfig(metaCfgRes.adminSecurityConfig);
const locSec = getAdminSecurityConfig();
if (remSec.updatedAt > locSec.updatedAt) {
appState.adminSecurityConfig = applyAdminSecurityConfigRuntime(remSec);
}
}
} catch (_) {}
})();
await window.__oscaDriveMetaSyncPromise;
}
window.__oscaDriveMetaHydrated = true;
if (!shareParam && !sharedLeaderParam) { syncAdminSecurityLockUi(); }
if (urlGdrive || params.has("a")) { const cleanUrl = new URL(window.location.href);
cleanUrl.searchParams.delete("gdrive");
cleanUrl.searchParams.delete("g");
cleanUrl.searchParams.delete("a");
window.history.replaceState({}, "", cleanUrl.toString());
}
if (!shareParam && !sharedLeaderParam) {
await hydrateAdminSecurityGuardDeep();
await probeDuplicateAdminWindow();
syncAdminSecurityLockUi();
if (getPasswordCooldownRemainingMs("admin") > 0) startAdminLockCountdownTicker();
}
if (shareParam) { await enterSelectedPhotosShareView(shareParam.trim());
return;
}
if (sharedLeaderParam) { isPreviewingFromAdmin = false;
const cleanSharedTok = String(sharedLeaderParam || "").trim();
const prevClientTok = (() => { try { return localStorage.getItem(CLIENT_LAST_TOKEN_LS_KEY) || ""; } catch (_) { return ""; } })();
const prevClientDate = (() => { try { return localStorage.getItem(CLIENT_LAST_DATE_LS_KEY) || ""; } catch (_) { return ""; } })();
const decodedTok = decryptEncryptedLeaderToken(cleanSharedTok);
if (!decodedTok) {
if (appState.gdriveUrl) await wipeAllClientDeviceCacheStorage();
enterInvalidLeaderLinkView();
return;
}
const tokenChanged = Boolean(prevClientTok && prevClientTok !== cleanSharedTok);
const dateRolledOver = Boolean(prevClientDate && prevClientDate !== liveTodayStr);
let matchedByNum = appState.leaders.find((l) => l.id === decodedTok.id || String(l.number) === String(decodedTok.number));
let localSecretMatches = Boolean(matchedByNum && leaderSecretMatchesDecoded(matchedByNum.shareSecret, decodedTok));
if (appState.gdriveUrl && (tokenChanged || (matchedByNum && !localSecretMatches))) {
await wipeAllClientDeviceCacheStorage();
matchedByNum = null;
localSecretMatches = false;
} else if (dateRolledOver) {
purgeNonTodayClientPosters();
}
updateClientLoadingWelcome(localSecretMatches ? matchedByNum : null, cleanSharedTok);
const isDeletedLocal = isLeaderMarkedDeleted(matchedByNum, decodedTok.id);
const hasCachedTodayFirst = Boolean((appState.postersByDate[liveTodayStr] || []).some((p) => p && p.dataUrl && !p.isAssetRef,),);
const hasCachedFrames = Boolean(matchedByNum && (isLoadedAssetValue(matchedByNum.png1) || isLoadedAssetValue(matchedByNum.png2)),);
if (isDeletedLocal) { activeClientLeaderId = decodedTok.id;
activeClientLinkToken = cleanSharedTok;
enterClientSharedView(cleanSharedTok);
startLivePosterSlider();
startBackgroundCloudPolling();
if (appState.gdriveUrl) { loadClientFastFromDrive(cleanSharedTok, { isBackground: true });
}
} else if (localSecretMatches && (!appState.gdriveUrl || (!tokenChanged && !dateRolledOver)) && (hasCachedTodayFirst || hasCachedFrames || !appState.gdriveUrl)) { activeClientLeaderId = matchedByNum.id;
activeClientLinkToken = cleanSharedTok;
activeClientVerified = true;
enterClientSharedView(cleanSharedTok);
startLivePosterSlider();
startBackgroundCloudPolling();
if (appState.gdriveUrl) { loadClientFastFromDrive(cleanSharedTok, { isBackground: true });
}
} else if (appState.gdriveUrl) { const driveOk = await loadClientFastFromDrive(cleanSharedTok, { isBackground: false });
if (driveOk && activeClientLeaderId) { enterClientSharedView(cleanSharedTok);
startLivePosterSlider();
startBackgroundCloudPolling();
}
} else { enterInvalidLeaderLinkView();
}
} else if (!isAdminUnlocked()) { document.documentElement.classList.add("admin-locked");
syncAdminSecurityLockUi();
setTimeout(() => { const pwdInput = document.getElementById("admin-password-input");
if (pwdInput && !pwdInput.disabled) pwdInput.focus();
}, 80);
} else if (viewModeParam === "leaders") { renderCalendar();
renderLeadersBatch();
startLivePosterSlider();
activateAllLeadersDirectoryTab();
startBackgroundCloudPolling();
if (appState.gdriveUrl) { loadFromGoogleDrive(false);
}
} else { registerActiveAdminWindowHeartbeat();
renderCalendar();
renderLeadersBatch();
startLivePosterSlider();
activateManagerView();
startBackgroundCloudPolling();
if (appState.gdriveUrl) { loadFromGoogleDrive(false);
}
}
} finally { window.__oscaStartupDone = true; }
});
function triggerVisibilityRefresh() { flushPendingStateSave();
refreshLiveDateIfChanged();
if (document.visibilityState === "visible" && appState.gdriveUrl && !isSyncingNow && !isPullingNow && !activeShareState && Date.now() - lastCloudPullAt > 4000 && ((activeClientLeaderId && activeClientLinkToken) || isAdminUnlocked())
) { if (activeClientLeaderId && activeClientLinkToken) { loadClientFastFromDrive(activeClientLinkToken, { isBackground: true });
} else if (isAdminUnlocked()) { loadFromGoogleDrive(false);
}
}
}
document.addEventListener("visibilitychange", triggerVisibilityRefresh);
window.addEventListener("focus", triggerVisibilityRefresh);
window.addEventListener("beforeunload", (e) => { flushPendingStateSave();
if (isSyncingNow) { e.preventDefault();
e.returnValue = "";
}
});
