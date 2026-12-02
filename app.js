/*************************************************************************
 * 0. HIGH-SECURITY CRYPTO & PASSWORD GATES (ADMIN + LEADER PORTAL)
 *************************************************************************/
const ADMIN_ACCESS_PASSWORD_CUSTOM = "";
// SHA-256 digest of default Admin passcode (no plaintext default stored)
const ADMIN_ACCESS_PASSWORD_HASH =
  "5ee778fd946d6229016677835e5670e26a5b4e3a3c22d710c306731fdbe380b0";
const ADMIN_SESSION_IDLE_MS = 30 * 60 * 1000;
const AUTH_MAX_FAILED_ATTEMPTS = 5;

function sha256Hex(str) {
  const bytes = new TextEncoder().encode(String(str || ""));
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const H = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
    0x1f83d9ab, 0x5be0cd19,
  ];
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
  for (let i = 0; i < paddedLen; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 =
        ((w[t - 15] >>> 7) | (w[t - 15] << 25)) ^
        ((w[t - 15] >>> 18) | (w[t - 15] << 14)) ^
        (w[t - 15] >>> 3);
      const s1 =
        ((w[t - 2] >>> 17) | (w[t - 2] << 15)) ^
        ((w[t - 2] >>> 19) | (w[t - 2] << 13)) ^
        (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 =
        ((e >>> 6) | (e << 26)) ^
        ((e >>> 11) | (e << 21)) ^
        ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
      const S0 =
        ((a >>> 2) | (a << 30)) ^
        ((a >>> 13) | (a << 19)) ^
        ((a >>> 22) | (a << 10));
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

function getExpectedAdminPasswordHash() {
  const custom = String(ADMIN_ACCESS_PASSWORD_CUSTOM || "").trim();
  return custom ? sha256Hex(custom) : ADMIN_ACCESS_PASSWORD_HASH;
}

function getAuthGuardState(scope) {
  try {
    return (
      JSON.parse(localStorage.getItem(`osca_sec_guard_${scope}`) || "null") || {
        fails: 0,
        lockUntil: 0,
        strikes: 0,
      }
    );
  } catch (_) {
    return { fails: 0, lockUntil: 0, strikes: 0 };
  }
}

function getPasswordCooldownRemainingMs(scope) {
  const st = getAuthGuardState(scope);
  return Math.max(0, (Number(st.lockUntil) || 0) - Date.now());
}

function recordFailedPasswordAttempt(scope) {
  const st = getAuthGuardState(scope);
  const fails = (Number(st.fails) || 0) + 1;
  let strikes = Number(st.strikes) || 0;
  let lockUntil = Number(st.lockUntil) || 0;
  if (fails >= AUTH_MAX_FAILED_ATTEMPTS) {
    strikes = Math.min(4, strikes + 1);
    const waitMs = 30000 * Math.pow(2, strikes - 1);
    lockUntil = Date.now() + waitMs;
    try {
      localStorage.setItem(
        `osca_sec_guard_${scope}`,
        JSON.stringify({ fails: 0, lockUntil, strikes }),
      );
    } catch (_) {}
    return { lockedMs: waitMs, remainingAttempts: 0 };
  }
  try {
    localStorage.setItem(
      `osca_sec_guard_${scope}`,
      JSON.stringify({ fails, lockUntil, strikes }),
    );
  } catch (_) {}
  return {
    lockedMs: 0,
    remainingAttempts: Math.max(0, AUTH_MAX_FAILED_ATTEMPTS - fails),
  };
}

function clearFailedPasswordAttempts(scope) {
  try {
    localStorage.removeItem(`osca_sec_guard_${scope}`);
  } catch (_) {}
}

function touchAdminSessionActivity() {
  if (sessionStorage.getItem("osca_admin_unlocked") === "true") {
    sessionStorage.setItem("osca_admin_last_active", String(Date.now()));
  }
}

function isAdminUnlocked() {
  if (sessionStorage.getItem("osca_admin_unlocked") !== "true") return false;
  const tok = sessionStorage.getItem("osca_admin_token");
  if (!tok || tok !== getExpectedAdminPasswordHash()) return false;
  const lastAct = Number(sessionStorage.getItem("osca_admin_last_active") || "0");
  if (lastAct && Date.now() - lastAct > ADMIN_SESSION_IDLE_MS) {
    sessionStorage.removeItem("osca_admin_unlocked");
    sessionStorage.removeItem("osca_admin_token");
    sessionStorage.removeItem("osca_admin_last_active");
    return false;
  }
  return true;
}

function toggleAdminPasswordVisibility() {
  const input = document.getElementById("admin-password-input");
  const icon = document.getElementById("admin-pass-eye-icon");
  if (!input || !icon) return;
  if (input.type === "password") {
    input.type = "text";
    icon.className = "fa-regular fa-eye-slash";
  } else {
    input.type = "password";
    icon.className = "fa-regular fa-eye";
  }
}

async function submitAdminPassword(event) {
  if (event) event.preventDefault();
  const input = document.getElementById("admin-password-input");
  const errorEl = document.getElementById("admin-password-error");
  const card = document.getElementById("admin-lock-card");
  const cooldownMs = getPasswordCooldownRemainingMs("admin");
  if (cooldownMs > 0) {
    const secs = Math.ceil(cooldownMs / 1000);
    if (errorEl) {
      errorEl.innerHTML = `<i class="fa-solid fa-clock mr-1"></i> Too many failed attempts. Locked for ${secs}s.`;
      errorEl.classList.remove("hidden");
    }
    if (input) input.value = "";
    return;
  }

  const entered = String(input ? input.value : "").trim();
  const expectedHash = getExpectedAdminPasswordHash();

  if (entered && sha256Hex(entered) === expectedHash) {
    clearFailedPasswordAttempts("admin");
    sessionStorage.setItem("osca_admin_unlocked", "true");
    sessionStorage.setItem("osca_admin_token", expectedHash);
    sessionStorage.setItem("osca_admin_last_active", String(Date.now()));
    document.documentElement.classList.remove("admin-locked");
    if (errorEl) errorEl.classList.add("hidden");
    if (input) input.value = "";

    const params = new URLSearchParams(window.location.search);
    const viewModeParam = params.get("view");
    renderCalendar();
    renderLeadersBatch();
    startLivePosterSlider();
    if (viewModeParam === "leaders") {
      activateAllLeadersDirectoryTab();
    } else {
      activateManagerView();
    }
    startBackgroundCloudPolling();
    showToast("Admin Panel unlocked!", "success");
    if (appState.gdriveUrl) {
      await loadFromGoogleDrive(false);
    }
  } else {
    const failRes = recordFailedPasswordAttempt("admin");
    if (errorEl) {
      errorEl.innerHTML =
        failRes.lockedMs > 0
          ? `<i class="fa-solid fa-shield-halved mr-1"></i> Too many wrong passwords. Security lock active for ${Math.ceil(failRes.lockedMs / 1000)}s.`
          : `<i class="fa-solid fa-circle-exclamation mr-1"></i> Incorrect password (${failRes.remainingAttempts} attempt(s) left before cooldown).`;
      errorEl.classList.remove("hidden");
    }
    if (card) {
      card.classList.remove("shake-error");
      void card.offsetWidth;
      card.classList.add("shake-error");
    }
    if (input) {
      input.value = "";
      input.focus();
    }
  }
}

function lockAdminPanel() {
  sessionStorage.removeItem("osca_admin_unlocked");
  sessionStorage.removeItem("osca_admin_token");
  sessionStorage.removeItem("osca_admin_last_active");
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
  showToast("Admin Panel locked.", "info");
  setTimeout(() => {
    const input = document.getElementById("admin-password-input");
    if (input) input.focus();
  }, 60);
}

["click", "keydown"].forEach((evtName) => {
  window.addEventListener(evtName, touchAdminSessionActivity, { passive: true });
});

setInterval(() => {
  if (
    typeof activeClientLeaderId !== "undefined" &&
    !activeClientLeaderId &&
    sessionStorage.getItem("osca_admin_unlocked") === "true" &&
    !isAdminUnlocked()
  ) {
    lockAdminPanel();
  }
}, 30000);

/*************************************************************************
 * 1. CONSTANTS, PROMO DATA & LIVE SYSTEM DATE ENGINE
 *************************************************************************/
const MONTHS = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
];

const PROMO_OFFERS = {
  1: {
    title: "Social Media Growth Offer",
    text: "WhatsApp us to grow followers, views, and subscribers on Facebook, Instagram, and YouTube:\n\n📞 7321066208",
    waText:
      "Hello, I would like to grow followers, views, and subscribers on Facebook, Instagram, and YouTube",
  },
  2: {
    title: "Custom Graphic Design & Reel Service",
    text: "WhatsApp us for any kind of custom graphic design and reel creation:\n\n📞 7321066208",
    waText:
      "Hello, I would like to order custom graphic design and reel services",
  },
};

const DB_NAME = "OscaIndiaPoliticalDB_Final";
const DB_VERSION = 3;
const STORE_NAME = "politicalStore";
const CONFIG_STORE = "configStore";
const ASSETS_STORE = "assetsStore";
const DEFAULT_LEADER_SLOTS = 500;
const INITIAL_LEADER_LIMIT = 20;
const BATCH_SIZE = 50;
const CHUNK_RENDER_SIZE = 30;
const UPLOAD_CONCURRENCY = 5;
const DOWNLOAD_CONCURRENCY = 6;
const DRIVE_FETCH_TIMEOUT_MS = 12000;
const MAX_EXPORT_IMAGE_BYTES = 10 * 1024 * 1024; // 10 MB Highest Quality ceiling
const PUBLIC_PORTAL_ORIGIN = "https://studio.oscaindia.com";
const OSCA_OFFICIAL_WEBSITE = "https://oscaindia.com/";
const OSCA_OFFICIAL_LOGO_URL =
  "https://lh3.googleusercontent.com/d/1bLOFSbhyMDfQRoz8k_ujPbw_pZ3gLuT-";
const OSCA_OFFICIAL_SIGNATURE_LIGHT_URL =
  "https://lh3.googleusercontent.com/d/1hmNzn7C8DwCDjv2vwdjAwHPaubtIHFuj";
const OSCA_OFFICIAL_SIGNATURE_DARK_URL =
  "https://lh3.googleusercontent.com/d/1SY3_N1qIZfB44wEv1Q3i1a9k0ZHx9TgL";

// PASTE YOUR GOOGLE APPS SCRIPT /exec URL INSIDE THE QUOTES BELOW ONCE
// Example: "https://script.google.com/macros/s/AKfycbxxxxxxxxxxxx/exec"
// Once pasted here, Phone, Laptop, PC & all Leader Links sync automatically with zero setup!
const DEFAULT_GDRIVE_URL = "";

function sanitizeSafeUrl(rawUrl, allowMediaData = false) {
  const s = String(rawUrl || "").trim();
  if (!s) return "";
  const lower = s.toLowerCase();
  if (/^(javascript|vbscript|file):/.test(lower)) return "";
  if (lower.startsWith("data:")) {
    if (allowMediaData && /^data:(image|video|application\/pdf)\//i.test(lower)) {
      return s;
    }
    return "";
  }
  if (lower.startsWith("blob:") && allowMediaData) return s;
  if (/^https?:\/\//i.test(lower)) return s;
  return "";
}

function resolveInitialGDriveUrl() {
  const saved = (localStorage.getItem("osca_gdrive_url") || "").trim();
  if (saved && /^https:\/\/script\.google\.com\/macros\//i.test(saved)) return saved;
  if (DEFAULT_GDRIVE_URL && DEFAULT_GDRIVE_URL.trim()) {
    localStorage.setItem("osca_gdrive_url", DEFAULT_GDRIVE_URL.trim());
    return DEFAULT_GDRIVE_URL.trim();
  }
  return "";
}

function getLiveTodayString() {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

const HINDI_MONTHS = [
  "जनवरी",
  "फरवरी",
  "मार्च",
  "अप्रैल",
  "मई",
  "जून",
  "जुलाई",
  "अगस्त",
  "सितंबर",
  "अक्टूबर",
  "नवंबर",
  "दिसंबर",
];

function formatDisplayDate(dateStr) {
  const [y, m, d] = dateStr.split("-").map(Number);
  return `${d} ${MONTHS[m - 1].slice(0, 3)} ${y}`;
}

function formatHindiDisplayDate(dateStr) {
  const [y, m, d] = String(dateStr || liveTodayStr)
    .split("-")
    .map(Number);
  const monthName = HINDI_MONTHS[(m || 1) - 1] || MONTHS[(m || 1) - 1];
  return `${d} ${monthName} ${y}`;
}

function normalizeDateKey(rawKey) {
  const s = String(rawKey || "").trim();
  if (!s) return "";
  const m1 = s.match(/^(\d{4})[-_/](\d{1,2})[-_/](\d{1,2})$/);
  if (m1) {
    const mo = parseInt(m1[2], 10),
      dy = parseInt(m1[3], 10);
    if (mo >= 1 && mo <= 12 && dy >= 1 && dy <= 31) {
      return `${m1[1]}-${String(mo).padStart(2, "0")}-${String(dy).padStart(2, "0")}`;
    }
  }
  const m2 = s.match(/^(\d{1,2})[-_/](\d{1,2})[-_/](\d{4})$/);
  if (m2) {
    const dy = parseInt(m2[1], 10),
      mo = parseInt(m2[2], 10);
    if (mo >= 1 && mo <= 12 && dy >= 1 && dy <= 31) {
      return `${m2[3]}-${String(mo).padStart(2, "0")}-${String(dy).padStart(2, "0")}`;
    }
  }
  return s;
}

function parseLeaderSlotNumber(item) {
  if (!item) return null;
  const raw =
    item.number !== undefined && item.number !== null && item.number !== ""
      ? item.number
      : item.id;
  const num = parseInt(String(raw || "").replace(/^leader_/i, ""), 10);
  return Number.isFinite(num) && num >= 1 ? num : null;
}

function isLoadedAssetValue(val) {
  return Boolean(
    val &&
    typeof val === "string" &&
    val !== "__ASSET_REF__" &&
    val !== "__LOCAL_ASSET__",
  );
}

let liveTodayStr = getLiveTodayString();
let liveTodayParts = liveTodayStr.split("-").map(Number);

let appState = {
  selectedYear: liveTodayParts[0],
  selectedMonth: liveTodayParts[1] - 1,
  selectedDate: liveTodayStr,
  postersByDate: {},
  reelsByDate: {},
  leaders: [],
  deletedAssetIds: [],
  deletedLeaderIds: [],
  gdriveUrl: resolveInitialGDriveUrl(),
};

let libraryFilterMode = "date"; // "date" | "all"
let libraryFilterDate = liveTodayStr;
let libraryTypeFilter = "all"; // "all" | "posters" | "reels" | "pngs"

let renderedLeaderLimit = INITIAL_LEADER_LIMIT;
let slideIndex = 0;
let slideInterval = null;
let autoSlideEnabled = true;
let dbInstance = null;
let isPreviewingFromAdmin = false;
let activeClientLeaderId = null;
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
let remoteApiVersion = Number(
  localStorage.getItem("osca_gdrive_api_version") || "1",
);
function normalizeQualityMode(val) {
  const s = String(val || "").trim().toLowerCase();
  if (s === "1" || s === "normal") return 1;
  return "hq";
}
let downloadQualityScale = normalizeQualityMode(
  localStorage.getItem("osca_download_quality_scale") || "hq",
);
let downloadEnhanceEnabled = downloadQualityScale === "hq";

const syncedAssetIds = new Set();
const dbCachedAssetIds = new Set();
const renderUrlCache = new Map();

function setRemoteApiVersion(v) {
  const num = Number(v || 1);
  if (num > 0 && num !== remoteApiVersion) {
    remoteApiVersion = num;
    localStorage.setItem("osca_gdrive_api_version", String(num));
  }
}

function dataUrlToBlob(dataUrl) {
  const commaIdx = dataUrl.indexOf(",");
  if (commaIdx === -1) return null;
  const header = dataUrl.slice(0, commaIdx);
  const body = dataUrl.slice(commaIdx + 1);
  const mimeMatch = header.match(/data:([^;]+)/i);
  const mime = mimeMatch ? mimeMatch[1] : "application/octet-stream";

  if (header.includes(";base64")) {
    const binStr = atob(body);
    const bytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) {
      bytes[i] = binStr.charCodeAt(i);
    }
    return new Blob([bytes], { type: mime });
  }
  return new Blob([decodeURIComponent(body)], { type: mime });
}

/**
 * Converts large data: URLs once into short blob: object URLs so
 * 500 leader cards reuse one decoded image without duplicating MBs of base64 text.
 */
function getRenderSrc(rawSrc) {
  if (!rawSrc || typeof rawSrc !== "string") return "";
  if (!rawSrc.startsWith("data:") || rawSrc.length < 2048) return rawSrc;
  const cached = renderUrlCache.get(rawSrc);
  if (cached) return cached;
  try {
    const blob = dataUrlToBlob(rawSrc);
    if (!blob) return rawSrc;
    const objUrl = URL.createObjectURL(blob);
    renderUrlCache.set(rawSrc, objUrl);
    return objUrl;
  } catch (e) {
    return rawSrc;
  }
}

async function runWithConcurrency(items, limit, worker) {
  if (!items || items.length === 0) return [];
  const results = new Array(items.length);
  let nextIdx = 0;
  const workerCount = Math.min(limit, items.length);
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (nextIdx < items.length) {
        const current = nextIdx++;
        results[current] = await worker(items[current], current);
      }
    }),
  );
  return results;
}

function setSyncPillVisible(visible, label = "Syncing...") {
  const pill = document.getElementById("header-sync-pill");
  if (!pill) return;
  if (visible) {
    pill.innerHTML = `<i class="fa-solid fa-rotate fa-spin mr-1"></i> ${escapeHtml(label)}`;
    pill.classList.remove("hidden");
  } else {
    pill.classList.add("hidden");
  }
}

function reloadClientOscaWebsite() {
  const frame = document.getElementById("client-osca-website-frame");
  if (!frame) return;
  frame.src = OSCA_OFFICIAL_WEBSITE;
  showToast("Reloading oscaindia.com...", "info");
}

function scheduleDeferredOscaWebsiteLoad() {
  const frame = document.getElementById("client-osca-website-frame");
  if (!frame || frame.getAttribute("src")) return;

  const loadNow = () => {
    if (!frame.getAttribute("src")) {
      frame.src = frame.getAttribute("data-src") || OSCA_OFFICIAL_WEBSITE;
    }
    if (oscaWebsiteObserver) {
      oscaWebsiteObserver.disconnect();
      oscaWebsiteObserver = null;
    }
    if (oscaWebsiteDeferredTimer) {
      clearTimeout(oscaWebsiteDeferredTimer);
      oscaWebsiteDeferredTimer = null;
    }
  };

  if ("IntersectionObserver" in window && !oscaWebsiteObserver) {
    oscaWebsiteObserver = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) loadNow();
      },
      { rootMargin: "300px" },
    );
    oscaWebsiteObserver.observe(frame);
  }
  if (!oscaWebsiteDeferredTimer) {
    oscaWebsiteDeferredTimer = setTimeout(loadNow, 1500);
  }
}

/*************************************************************************
 * 2. DIRECT GOOGLE DRIVE IMAGE URL CONVERTER
 *************************************************************************/
function extractDriveFileId(rawUrl) {
  const url = String(rawUrl || "").trim();
  if (!url) return null;
  const fileMatch = url.match(/drive\.google\.com\/file\/d\/([a-zA-Z0-9_-]+)/);
  if (fileMatch && fileMatch[1]) return fileMatch[1];
  const openMatch = url.match(/drive\.google\.com\/open\?id=([a-zA-Z0-9_-]+)/);
  if (openMatch && openMatch[1]) return openMatch[1];
  const ucMatch = url.match(
    /drive\.google\.com\/(?:uc|thumbnail)\?.*id=([a-zA-Z0-9_-]+)/,
  );
  if (ucMatch && ucMatch[1]) return ucMatch[1];
  return null;
}

function normalizeImageUrl(rawUrl) {
  const url = String(rawUrl || "").trim();
  if (!url) return "";
  const fileId = extractDriveFileId(url);
  if (fileId) {
    return `https://drive.google.com/thumbnail?id=${fileId}&sz=w1600`;
  }
  return sanitizeSafeUrl(url, true);
}

function normalizeReelVideoUrl(rawUrl) {
  const url = String(rawUrl || "").trim();
  if (!url) return "";
  const fileId = extractDriveFileId(url);
  if (fileId) {
    return `https://drive.google.com/uc?export=download&id=${fileId}`;
  }
  return sanitizeSafeUrl(url, true);
}

/*************************************************************************
 * 3. MULTI-LAYER PERSISTENCE (IndexedDB v3 Split Asset Store + localStorage)
 *************************************************************************/
function initDB() {
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = (e) => {
        const db = e.target.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME);
        }
        if (!db.objectStoreNames.contains(CONFIG_STORE)) {
          db.createObjectStore(CONFIG_STORE);
        }
        if (!db.objectStoreNames.contains(ASSETS_STORE)) {
          db.createObjectStore(ASSETS_STORE);
        }
      };
      req.onsuccess = (e) => {
        dbInstance = e.target.result;
        resolve(dbInstance);
      };
      req.onerror = () => resolve(null);
    } catch (err) {
      resolve(null);
    }
  });
}

function restoreStateMetaBackup() {
  try {
    const rawMeta = localStorage.getItem("osca_state_meta_backup");
    if (!rawMeta) return;
    const meta = JSON.parse(rawMeta);
    if (!meta) return;
    const delSet = new Set(Array.isArray(meta.deletedAssetIds) ? meta.deletedAssetIds : []);
    const canRecoverFromDrive = Boolean(appState.gdriveUrl || resolveInitialGDriveUrl());
    if (meta.postersByDate) {
      const cleanedPosters = {};
      Object.keys(meta.postersByDate).forEach((dk) => {
        const list = (meta.postersByDate[dk] || [])
          .map((p) => {
            if (!p || !p.id || delSet.has(p.id)) return null;
            if (p.isLocalAsset && !p.dataUrl) {
              return canRecoverFromDrive ? { ...p, isLocalAsset: undefined, isAssetRef: true } : null;
            }
            return p;
          })
          .filter(Boolean);
        if (list.length > 0) cleanedPosters[dk] = list;
      });
      appState.postersByDate = cleanedPosters;
    }
    if (meta.reelsByDate) {
      const cleanedReels = {};
      Object.keys(meta.reelsByDate).forEach((dk) => {
        const list = (meta.reelsByDate[dk] || [])
          .map((r) => {
            if (!r || !r.id || delSet.has(r.id)) return null;
            if (r.isLocalAsset && !r.dataUrl) {
              return canRecoverFromDrive ? { ...r, isLocalAsset: undefined, isAssetRef: true } : null;
            }
            return r;
          })
          .filter(Boolean);
        if (list.length > 0) cleanedReels[dk] = list;
      });
      appState.reelsByDate = cleanedReels;
    }
    if (Array.isArray(meta.leaders)) {
      appState.leaders = meta.leaders.map((l) => {
        if (!l) return l;
        const copy = { ...l };
        ["png1", "png2", "reel1Png", "reel2Png"].forEach((pk) => {
          const idKey = `${pk}Id`;
          if (copy[idKey] && delSet.has(copy[idKey])) {
            copy[pk] = null;
            copy[idKey] = null;
          } else if (copy[pk] === "__LOCAL_ASSET__" || (!copy[pk] && copy[idKey])) {
            copy[pk] = canRecoverFromDrive && copy[idKey] ? "__ASSET_REF__" : null;
          }
        });
        if (copy.bill && copy.bill.id && delSet.has(copy.bill.id)) {
          copy.bill = null;
        } else if (copy.bill && copy.bill.isLocalAsset && !copy.bill.dataUrl) {
          copy.bill = canRecoverFromDrive && copy.bill.id ? { ...copy.bill, isLocalAsset: undefined, isAssetRef: true } : null;
        }
        ["reel", "reel1", "reel2"].forEach((rk) => {
          if (copy[rk] && copy[rk].id && delSet.has(copy[rk].id)) {
            copy[rk] = null;
          } else if (copy[rk] && copy[rk].isLocalAsset && !copy[rk].dataUrl) {
            copy[rk] = canRecoverFromDrive && copy[rk].id ? { ...copy[rk], isLocalAsset: undefined, isAssetRef: true } : null;
          }
        });
        return copy;
      });
    }
    if (Array.isArray(meta.deletedAssetIds)) {
      appState.deletedAssetIds = meta.deletedAssetIds.slice(-1500);
    }
    if (Array.isArray(meta.deletedLeaderIds)) {
      appState.deletedLeaderIds = meta.deletedLeaderIds.slice(-500);
    }
  } catch (err) {}
}

function resolveDefaultGDriveUrl(cfgUrl) {
  if (!appState.gdriveUrl && cfgUrl) {
    appState.gdriveUrl = cfgUrl;
    localStorage.setItem("osca_gdrive_url", cfgUrl);
  }
  if (!appState.gdriveUrl && DEFAULT_GDRIVE_URL.trim()) {
    appState.gdriveUrl = DEFAULT_GDRIVE_URL.trim();
    localStorage.setItem("osca_gdrive_url", appState.gdriveUrl);
  }
}

async function loadStateFromDB() {
  await initDB();
  if (!dbInstance) {
    restoreStateMetaBackup();
    resolveDefaultGDriveUrl("");
    return;
  }
  return new Promise((resolve) => {
    try {
      const tx = dbInstance.transaction(
        [STORE_NAME, CONFIG_STORE, ASSETS_STORE],
        "readonly",
      );
      const store = tx.objectStore(STORE_NAME);
      const cfgStore = tx.objectStore(CONFIG_STORE);
      const assetsStore = tx.objectStore(ASSETS_STORE);

      const stateReq = store.get("fullState");
      const cfgReq = cfgStore.get("gdriveUrl");
      const syncedReq = cfgStore.get("syncedAssetIds");
      const assetsMap = new Map();

      assetsStore.openCursor().onsuccess = (ev) => {
        const cursor = ev.target.result;
        if (cursor) {
          assetsMap.set(cursor.key, cursor.value);
          dbCachedAssetIds.add(cursor.key);
          cursor.continue();
        }
      };

      tx.oncomplete = () => {
        if (Array.isArray(syncedReq.result)) {
          syncedReq.result.forEach((id) => syncedAssetIds.add(id));
        }
        if (stateReq.result) {
          const dbDelSet = new Set(
            Array.isArray(stateReq.result.deletedAssetIds)
              ? stateReq.result.deletedAssetIds
              : [],
          );
          const canDriveRecover = Boolean(
            cfgReq.result || appState.gdriveUrl || DEFAULT_GDRIVE_URL.trim(),
          );
          const rawPosters = stateReq.result.postersByDate || {};
          const hydratedPosters = {};
          Object.keys(rawPosters).forEach((dateKey) => {
            const list = (rawPosters[dateKey] || [])
              .map((p) => {
                if (!p || !p.id || dbDelSet.has(p.id)) return null;
                if (p.isLocalAsset && !p.dataUrl) {
                  const cachedData = assetsMap.get(p.id);
                  if (cachedData) return { ...p, dataUrl: cachedData, isLocalAsset: undefined };
                  return canDriveRecover ? { ...p, isLocalAsset: undefined, isAssetRef: true } : null;
                }
                return p;
              })
              .filter(Boolean);
            if (list.length > 0) hydratedPosters[dateKey] = list;
          });
          appState.postersByDate = hydratedPosters;

          const rawReels = stateReq.result.reelsByDate || {};
          const hydratedReels = {};
          Object.keys(rawReels).forEach((dateKey) => {
            const rList = (rawReels[dateKey] || [])
              .map((r) => {
                if (!r || !r.id || dbDelSet.has(r.id)) return null;
                if (r.isLocalAsset && !r.dataUrl) {
                  const cachedData = assetsMap.get(r.id);
                  if (cachedData) return { ...r, dataUrl: cachedData, isLocalAsset: undefined };
                  return canDriveRecover ? { ...r, isLocalAsset: undefined, isAssetRef: true } : null;
                }
                return r;
              })
              .filter(Boolean);
            if (rList.length > 0) hydratedReels[dateKey] = rList;
          });
          appState.reelsByDate = hydratedReels;

          appState.leaders = (stateReq.result.leaders || []).map((l) => {
            if (!l) return l;
            const copy = { ...l };
            ["png1", "png2", "reel1Png", "reel2Png"].forEach((pk) => {
              const idKey = `${pk}Id`;
              if (copy[idKey] && dbDelSet.has(copy[idKey])) {
                copy[pk] = null;
                copy[idKey] = null;
              } else if (copy[pk] === "__LOCAL_ASSET__" && copy[idKey]) {
                copy[pk] = assetsMap.get(copy[idKey]) || (canDriveRecover ? "__ASSET_REF__" : null);
              } else if (!copy[pk] && copy[idKey]) {
                copy[pk] = assetsMap.get(copy[idKey]) || (canDriveRecover ? "__ASSET_REF__" : null);
              }
            });
            if (copy.bill && copy.bill.id && dbDelSet.has(copy.bill.id)) {
              copy.bill = null;
            } else if (copy.bill && copy.bill.isLocalAsset && !copy.bill.dataUrl) {
              const billData = assetsMap.get(copy.bill.id);
              copy.bill = billData
                ? { ...copy.bill, dataUrl: billData, isLocalAsset: undefined }
                : canDriveRecover && copy.bill.id
                  ? { ...copy.bill, isLocalAsset: undefined, isAssetRef: true }
                  : null;
            }
            if (copy.reel && copy.reel.id && dbDelSet.has(copy.reel.id)) {
              copy.reel = null;
            } else if (copy.reel && copy.reel.isLocalAsset && !copy.reel.dataUrl) {
              const reelData = assetsMap.get(copy.reel.id);
              copy.reel = reelData
                ? { ...copy.reel, dataUrl: reelData, isLocalAsset: undefined }
                : canDriveRecover && copy.reel.id
                  ? { ...copy.reel, isLocalAsset: undefined, isAssetRef: true }
                  : null;
            }
            if (copy.reel1 && copy.reel1.id && dbDelSet.has(copy.reel1.id)) {
              copy.reel1 = null;
            } else if (copy.reel1 && copy.reel1.isLocalAsset && !copy.reel1.dataUrl) {
              const r1Data = assetsMap.get(copy.reel1.id);
              copy.reel1 = r1Data
                ? { ...copy.reel1, dataUrl: r1Data, isLocalAsset: undefined }
                : canDriveRecover && copy.reel1.id
                  ? { ...copy.reel1, isLocalAsset: undefined, isAssetRef: true }
                  : null;
            }
            if (!copy.reel1 && copy.reel) copy.reel1 = copy.reel;
            if (copy.reel2 && copy.reel2.id && dbDelSet.has(copy.reel2.id)) {
              copy.reel2 = null;
            } else if (copy.reel2 && copy.reel2.isLocalAsset && !copy.reel2.dataUrl) {
              const r2Data = assetsMap.get(copy.reel2.id);
              copy.reel2 = r2Data
                ? { ...copy.reel2, dataUrl: r2Data, isLocalAsset: undefined }
                : canDriveRecover && copy.reel2.id
                  ? { ...copy.reel2, isLocalAsset: undefined, isAssetRef: true }
                  : null;
            }
            return copy;
          });

          if (Array.isArray(stateReq.result.deletedAssetIds)) {
            appState.deletedAssetIds =
              stateReq.result.deletedAssetIds.slice(-1500);
          }
          if (Array.isArray(stateReq.result.deletedLeaderIds)) {
            appState.deletedLeaderIds =
              stateReq.result.deletedLeaderIds.slice(-500);
          }
        } else {
          restoreStateMetaBackup();
        }
        resolveDefaultGDriveUrl(cfgReq.result);
        resolve();
      };
      tx.onerror = () => {
        restoreStateMetaBackup();
        resolveDefaultGDriveUrl("");
        resolve();
      };
    } catch (err) {
      restoreStateMetaBackup();
      resolveDefaultGDriveUrl("");
      resolve();
    }
  });
}

function saveStateToDB() {
  if (appState.gdriveUrl) {
    localStorage.setItem("osca_gdrive_url", appState.gdriveUrl);
  }

  const pendingAssetEntries = [];
  const compactPosters = {};
  const delSet = new Set(appState.deletedAssetIds || []);
  Object.keys(appState.postersByDate || {}).forEach((dateKey) => {
    const items = (appState.postersByDate[dateKey] || [])
      .filter((p) => p && p.id && !delSet.has(p.id))
      .map((p) => {
        if (p && p.dataUrl && p.dataUrl.startsWith("data:")) {
          pendingAssetEntries.push([p.id, p.dataUrl]);
          return {
            id: p.id,
            name: p.name,
            uploadedAt: p.uploadedAt || Date.now(),
            isLocalAsset: true,
          };
        }
        return p;
      });
    if (items.length > 0) compactPosters[dateKey] = items;
  });

  const compactReels = {};
  Object.keys(appState.reelsByDate || {}).forEach((dateKey) => {
    const items = (appState.reelsByDate[dateKey] || [])
      .filter((r) => r && r.id && !delSet.has(r.id))
      .map((r) => {
        if (r && r.dataUrl && r.dataUrl.startsWith("data:")) {
          pendingAssetEntries.push([r.id, r.dataUrl]);
          return {
            id: r.id,
            name: r.name,
            type: r.type || "video/mp4",
            width: r.width || 1080,
            height: r.height || 1350,
            size: r.size || 0,
            dateKey: r.dateKey || dateKey,
            uploadedAt: r.uploadedAt || Date.now(),
            isLocalAsset: true,
          };
        }
        return r;
      });
    if (items.length > 0) compactReels[dateKey] = items;
  });

  const compactLeaders = (appState.leaders || []).map((l) => {
    const copy = {
      id: l.id,
      number: l.number,
      name: l.name,
      phone: l.phone,
      address: l.address || "",
      portalPassword: l.portalPassword || "",
      portalPasswordHash:
        l.portalPasswordHash ||
        (l.portalPassword ? sha256Hex(l.portalPassword) : ""),
      customShareLink: l.customShareLink || "",
      png1: l.png1,
      png1Id: l.png1Id,
      png1Date: l.png1Date || "",
      png2: l.png2,
      png2Id: l.png2Id,
      png2Date: l.png2Date || "",
      reel1Png: l.reel1Png || null,
      reel1PngId: l.reel1PngId || null,
      reel1PngDate: l.reel1PngDate || "",
      reel2Png: l.reel2Png || null,
      reel2PngId: l.reel2PngId || null,
      reel2PngDate: l.reel2PngDate || "",
      reel: l.reel1 || l.reel || null,
      reel1: l.reel1 || l.reel || null,
      reel2: l.reel2 || null,
      bill: l.bill,
      billMeta: l.billMeta || null,
      isDeleted: Boolean(l.isDeleted),
      deletedAt: l.deletedAt || 0,
      updatedAt: l.updatedAt || 0,
    };
    if (copy.png1 && copy.png1.startsWith("data:")) {
      const aid = copy.png1Id || `png1_${copy.id}`;
      copy.png1Id = aid;
      pendingAssetEntries.push([aid, copy.png1]);
      copy.png1 = "__LOCAL_ASSET__";
    }
    if (copy.png2 && copy.png2.startsWith("data:")) {
      const aid = copy.png2Id || `png2_${copy.id}`;
      copy.png2Id = aid;
      pendingAssetEntries.push([aid, copy.png2]);
      copy.png2 = "__LOCAL_ASSET__";
    }
    if (copy.reel1Png && copy.reel1Png.startsWith("data:")) {
      const aid = copy.reel1PngId || `reel1Png_${copy.id}`;
      copy.reel1PngId = aid;
      pendingAssetEntries.push([aid, copy.reel1Png]);
      copy.reel1Png = "__LOCAL_ASSET__";
    }
    if (copy.reel2Png && copy.reel2Png.startsWith("data:")) {
      const aid = copy.reel2PngId || `reel2Png_${copy.id}`;
      copy.reel2PngId = aid;
      pendingAssetEntries.push([aid, copy.reel2Png]);
      copy.reel2Png = "__LOCAL_ASSET__";
    }
    ["reel1", "reel2"].forEach((rk) => {
      if (copy[rk] && copy[rk].dataUrl && copy[rk].dataUrl.startsWith("data:")) {
        const aid = copy[rk].id || `${rk}_${copy.id}`;
        pendingAssetEntries.push([aid, copy[rk].dataUrl]);
        copy[rk] = {
          id: aid,
          name: copy[rk].name,
          type: copy[rk].type || "video/mp4",
          width: copy[rk].width || 1080,
          height: copy[rk].height || 1350,
          size: copy[rk].size || 0,
          dateKey: copy[rk].dateKey || "",
          uploadedAt: copy[rk].uploadedAt || 0,
          isLocalAsset: true,
        };
      }
    });
    copy.reel = copy.reel1;
    if (
      copy.bill &&
      copy.bill.dataUrl &&
      copy.bill.dataUrl.startsWith("data:")
    ) {
      const aid = copy.bill.id || `bill_${copy.id}`;
      pendingAssetEntries.push([aid, copy.bill.dataUrl]);
      copy.bill = {
        id: aid,
        name: copy.bill.name,
        type: copy.bill.type,
        isLocalAsset: true,
      };
    }
    return copy;
  });

  const isClientCtx = Boolean(activeClientLeaderId) && !isAdminUnlocked();
  const compactSnapshot = {
    postersByDate: compactPosters,
    reelsByDate: compactReels,
    leaders: isClientCtx
      ? compactLeaders
          .filter((l) => l && (l.id === activeClientLeaderId || String(l.number) === String(activeClientLeaderId)))
          .map((l) => ({ ...l, phone: "", portalPassword: "", customShareLink: "" }))
      : compactLeaders,
    deletedAssetIds: (appState.deletedAssetIds || []).slice(-1500),
    deletedLeaderIds: (appState.deletedLeaderIds || []).slice(-500),
    updatedAt: Date.now(),
  };

  // Never store plaintext passwords or personal phone/address numbers in unencrypted localStorage backups
  const redactedMetaBackup = {
    ...compactSnapshot,
    leaders: (compactSnapshot.leaders || []).map((l) =>
      l
        ? {
            ...l,
            phone: "",
            address: "",
            portalPassword: "",
          }
        : l,
    ),
  };

  try {
    localStorage.setItem(
      "osca_state_meta_backup",
      JSON.stringify(redactedMetaBackup),
    );
  } catch (err) {}

  if (!dbInstance) return Promise.resolve(false);
  return new Promise((resolve) => {
    try {
      const tx = dbInstance.transaction(
        [STORE_NAME, CONFIG_STORE, ASSETS_STORE],
        "readwrite",
      );
      const store = tx.objectStore(STORE_NAME);
      const cfgStore = tx.objectStore(CONFIG_STORE);
      const assetsStore = tx.objectStore(ASSETS_STORE);
      const pendingDbIds = [];

      pendingAssetEntries.forEach(([aid, dataUrl]) => {
        if (!dbCachedAssetIds.has(aid)) {
          assetsStore.put(dataUrl, aid);
          pendingDbIds.push(aid);
        }
      });

      store.put(compactSnapshot, "fullState");
      cfgStore.put(appState.gdriveUrl || "", "gdriveUrl");
      cfgStore.put(Array.from(syncedAssetIds), "syncedAssetIds");

      tx.oncomplete = () => {
        pendingDbIds.forEach((id) => dbCachedAssetIds.add(id));
        resolve(true);
      };
      tx.onerror = (ev) => {
        console.error("IndexedDB tx error:", ev?.target?.error || ev);
        resolve(false);
      };
      tx.onabort = (ev) => {
        console.error("IndexedDB tx aborted:", ev?.target?.error || ev);
        resolve(false);
      };
    } catch (err) {
      console.error("IndexedDB save error:", err);
      resolve(false);
    }
  });
}

function markAssetsDeleted(assetIds) {
  const ids = (assetIds || []).filter(Boolean);
  if (!ids.length) return;
  const delSet = new Set(appState.deletedAssetIds || []);
  ids.forEach((id) => {
    delSet.add(id);
    dbCachedAssetIds.delete(id);
    syncedAssetIds.delete(id);
  });
  appState.deletedAssetIds = Array.from(delSet).slice(-1500);

  if (dbInstance) {
    try {
      const tx = dbInstance.transaction([ASSETS_STORE], "readwrite");
      const assetsStore = tx.objectStore(ASSETS_STORE);
      ids.forEach((id) => assetsStore.delete(id));
    } catch (err) {}
  }
}

async function permanentlyDeleteAssetsFromCloudAndLocal(assetIds) {
  const ids = Array.from(new Set((assetIds || []).filter(Boolean)));
  if (!ids.length) return;
  markAssetsDeleted(ids);
  await saveStateToDB();
  if (appState.gdriveUrl) {
    try {
      if (remoteApiVersion >= 2) {
        await postToDriveWithRetry({
          action: "deleteAssetsBatch",
          assetIds: ids,
        });
      } else {
        await Promise.all(
          ids.map((aid) =>
            postToDriveWithRetry({
              action: "deleteAsset",
              assetId: aid,
            }).catch(() => {}),
          ),
        );
      }
    } catch (_) {
      await Promise.all(
        ids.map((aid) =>
          postToDriveWithRetry({
            action: "deleteAsset",
            assetId: aid,
          }).catch(() => {}),
        ),
      );
    }
    await syncNowToCloud(true);
  }
}

function markLeaderDeleted(leaderNum) {
  const key = String(leaderNum || "").replace(/^leader_/i, "");
  if (!key) return;
  const set = new Set(appState.deletedLeaderIds || []);
  set.add(key);
  appState.deletedLeaderIds = Array.from(set).slice(-500);
}

function unmarkLeaderDeleted(leaderNum) {
  const key = String(leaderNum || "").replace(/^leader_/i, "");
  if (!key) return;
  appState.deletedLeaderIds = (appState.deletedLeaderIds || []).filter(
    (x) => x !== key,
  );
}

function isLeaderMarkedDeleted(leader, rawParam = "") {
  const key = String(
    (leader && (leader.number || leader.id)) || rawParam || "",
  ).replace(/^leader_/i, "");
  if (leader && leader.isDeleted) return true;
  if (key && (appState.deletedLeaderIds || []).includes(key)) return true;
  return false;
}

/*************************************************************************
 * 4. TOAST, CONFIRMATION & PROMO POPUP/POPDOWN CONTROLS
 *************************************************************************/
function showToast(message, type = "success") {
  const container = document.getElementById("toast-container");
  const toast = document.createElement("div");
  const styles = {
    success: "bg-slate-900/95 text-white border-emerald-400 border border-emerald-500/30",
    error: "bg-red-950/95 text-white border-red-400 border border-red-500/30",
    info: "bg-slate-900/95 text-white border-cyan-400 border border-cyan-500/30",
  };
  const icons = {
    success: "fa-circle-check text-emerald-400",
    error: "fa-circle-exclamation text-red-400",
    info: "fa-circle-info text-cyan-400",
  };
  toast.className = `pointer-events-auto flex items-center gap-3 px-4 py-3 rounded-xl shadow-xl border-l-4 ${styles[type] || styles.info} text-xs sm:text-sm font-medium transition-all duration-300`;
  toast.innerHTML = `<i class="fa-solid ${icons[type] || icons.info} text-base shrink-0"></i><span>${message}</span>`;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = "0";
    setTimeout(() => toast.remove(), 300);
  }, 3200);
}

function showConfirm(title, message, onConfirm) {
  const modal = document.getElementById("confirm-modal");
  document.getElementById("confirm-title").textContent = title;
  document.getElementById("confirm-message").textContent = message;
  modal.classList.remove("hidden");
  modal.classList.add("flex");

  const close = () => {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  };

  document.getElementById("confirm-ok-btn").onclick = () => {
    close();
    onConfirm();
  };
  document.getElementById("confirm-cancel-btn").onclick = close;
}

function togglePromoPopdown(boxNum) {
  const body = document.getElementById(`promo-body-${boxNum}`);
  const icon = document.getElementById(`promo-chevron-${boxNum}`);
  if (!body) return;
  const isHidden = body.classList.toggle("hidden");
  if (icon) {
    icon.className = isHidden
      ? "fa-solid fa-chevron-down"
      : "fa-solid fa-chevron-up";
  }
}

function openPromoPopupModal(boxNum) {
  const offer = PROMO_OFFERS[boxNum];
  if (!offer) return;
  document.getElementById("promo-modal-title").textContent = offer.title;
  document.getElementById("promo-modal-body").textContent = offer.text;
  document.getElementById("promo-modal-wa-link").href =
    `https://wa.me/917321066208?text=${encodeURIComponent(offer.waText)}`;

  const modal = document.getElementById("promo-popup-modal");
  modal.classList.remove("hidden");
  modal.classList.add("flex");
}

function closePromoPopupModal() {
  const modal = document.getElementById("promo-popup-modal");
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

/*************************************************************************
 * 5. LEADER SLOTS (#1 TO #500) & SAVED LIBRARY
 *************************************************************************/
function createSample4x5Poster(labelText = "TODAY'S 4:5 POSTER") {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="1000" viewBox="0 0 800 1000">
    <defs>
      <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#070a12"/>
        <stop offset="50%" stop-color="#0e1526"/>
        <stop offset="100%" stop-color="#0a1628"/>
      </linearGradient>
    </defs>
    <rect width="800" height="1000" fill="url(#g)"/>
    <rect x="55" y="55" width="690" height="630" rx="28" fill="none" stroke="#00f0ff" stroke-opacity="0.55" stroke-width="4" stroke-dasharray="14 10"/>
    <text x="400" y="295" font-family="Arial, sans-serif" font-size="38" font-weight="bold" fill="#00f0ff" text-anchor="middle">OSCA INDIA STUDIO</text>
    <text x="400" y="350" font-family="Arial, sans-serif" font-size="28" font-weight="bold" fill="#ffffff" text-anchor="middle">${labelText}</text>
    <text x="400" y="405" font-family="Arial, sans-serif" font-size="21" fill="#94a3b8" text-anchor="middle">4:5 Aspect Ratio Campaign Poster Stage</text>
  </svg>`;
  return "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
}

function ensureLeaderSlots() {
  const existingByNum = new Map();
  let maxSeenNum = 0;
  appState.leaders.forEach((l) => {
    const num = parseLeaderSlotNumber(l);
    if (num) {
      maxSeenNum = Math.max(maxSeenNum, num);
      const prev = existingByNum.get(num);
      if (!prev || (l.updatedAt || 0) >= (prev.updatedAt || 0)) {
        const deletedFlag = Boolean(
          l.isDeleted ||
          (appState.deletedLeaderIds || []).includes(String(num)),
        );
        existingByNum.set(num, {
          ...l,
          id: String(num),
          number: num,
          name: deletedFlag ? "" : l.name || `Leader #${num}`,
          phone: deletedFlag ? "" : l.phone || "",
          address: deletedFlag ? "" : l.address || "",
          portalPassword: deletedFlag ? "" : l.portalPassword || "",
          portalPasswordHash: deletedFlag
            ? ""
            : l.portalPasswordHash ||
              (l.portalPassword ? sha256Hex(l.portalPassword) : ""),
          customShareLink: deletedFlag ? "" : l.customShareLink || "",
          png1: deletedFlag ? null : l.png1,
          png1Id: deletedFlag ? null : l.png1Id,
          png2: deletedFlag ? null : l.png2,
          png2Id: deletedFlag ? null : l.png2Id,
          reel1Png: deletedFlag ? null : l.reel1Png || null,
          reel1PngId: deletedFlag ? null : l.reel1PngId || null,
          reel1PngDate: deletedFlag ? "" : l.reel1PngDate || "",
          reel2Png: deletedFlag ? null : l.reel2Png || null,
          reel2PngId: deletedFlag ? null : l.reel2PngId || null,
          reel2PngDate: deletedFlag ? "" : l.reel2PngDate || "",
          reel: deletedFlag ? null : l.reel1 || l.reel || null,
          reel1: deletedFlag ? null : l.reel1 || l.reel || null,
          reel2: deletedFlag ? null : l.reel2 || null,
          bill: deletedFlag ? null : l.bill,
          billMeta: deletedFlag ? null : l.billMeta || null,
          isDeleted: deletedFlag,
          deletedAt: deletedFlag ? l.deletedAt || l.updatedAt || Date.now() : 0,
        });
      }
    }
  });

  const targetCount = Math.max(
    DEFAULT_LEADER_SLOTS,
    appState.leaders.length,
    maxSeenNum,
  );
  const normalized = [];
  for (let num = 1; num <= targetCount; num++) {
    if (existingByNum.has(num)) {
      normalized.push(existingByNum.get(num));
    } else {
      const slotDeleted = (appState.deletedLeaderIds || []).includes(
        String(num),
      );
      normalized.push({
        id: String(num),
        number: num,
        name: slotDeleted ? "" : `Leader #${num}`,
        phone: "",
        address: "",
        portalPassword: "",
        portalPasswordHash: "",
        customShareLink: "",
        png1: null,
        png1Id: null,
        png2: null,
        png2Id: null,
        reel1Png: null,
        reel1PngId: null,
        reel2Png: null,
        reel2PngId: null,
        reel: null,
        reel1: null,
        reel2: null,
        bill: null,
        billMeta: null,
        isDeleted: slotDeleted,
        deletedAt: slotDeleted ? Date.now() : 0,
      });
    }
  }
  appState.leaders = normalized;
  saveStateToDB();
}

function addNewLeaderSlot() {
  const nextNum = appState.leaders.length + 1;
  const newLeader = {
    id: String(nextNum),
    number: nextNum,
    name: `Leader #${nextNum}`,
    phone: "",
    address: "",
    portalPassword: "",
    portalPasswordHash: "",
    customShareLink: "",
    png1: null,
    png1Id: null,
    png2: null,
    png2Id: null,
    reel1Png: null,
    reel1PngId: null,
    reel2Png: null,
    reel2PngId: null,
    reel: null,
    reel1: null,
    reel2: null,
    bill: null,
    billMeta: null,
  };
  appState.leaders.push(newLeader);
  renderedLeaderLimit = appState.leaders.length;
  saveStateToDB();
  renderLeadersBatch(false);
  jumpToLeaderSection(newLeader.id);
  if (appState.gdriveUrl) syncNowToCloud(true);
  showToast(`Added Leader #${nextNum}!`, "success");
}

function extractDateStrFromAssetOrTs(rawId, tsVal) {
  const m = String(rawId || "").match(/(\d{4}-\d{2}-\d{2})/);
  if (m) return m[1];
  const num = Number(tsVal) || 0;
  if (num > 0) {
    const dt = new Date(num);
    if (!Number.isNaN(dt.getTime())) {
      const y = dt.getFullYear();
      const mo = String(dt.getMonth() + 1).padStart(2, "0");
      const da = String(dt.getDate()).padStart(2, "0");
      return `${y}-${mo}-${da}`;
    }
  }
  const tsMatch = String(rawId || "").match(/_(\d{12,14})(?:_|$)/);
  if (tsMatch) {
    const dt = new Date(Number(tsMatch[1]));
    if (!Number.isNaN(dt.getTime())) {
      const y = dt.getFullYear();
      const mo = String(dt.getMonth() + 1).padStart(2, "0");
      const da = String(dt.getDate()).padStart(2, "0");
      return `${y}-${mo}-${da}`;
    }
  }
  return "";
}

function getLeaderAssetDate(leader, slotKey) {
  if (!leader) return "";
  if (slotKey === "reel" || slotKey === "reel1") {
    const rObj = getLeaderReelSlotData(leader, "reel1");
    return rObj
      ? rObj.dateKey || extractDateStrFromAssetOrTs(rObj.id, rObj.uploadedAt)
      : "";
  }
  if (slotKey === "reel2" && leader.reel2) {
    return (
      leader.reel2.dateKey ||
      extractDateStrFromAssetOrTs(leader.reel2.id, leader.reel2.uploadedAt)
    );
  }
  if (slotKey === "reel1Png") {
    return (
      leader.reel1PngDate ||
      extractDateStrFromAssetOrTs(leader.reel1PngId, 0)
    );
  }
  if (slotKey === "reel2Png") {
    return (
      leader.reel2PngDate ||
      extractDateStrFromAssetOrTs(leader.reel2PngId, 0)
    );
  }
  if (slotKey === "png1") {
    return (
      leader.png1Date ||
      extractDateStrFromAssetOrTs(leader.png1Id, 0)
    );
  }
  if (slotKey === "png2") {
    return (
      leader.png2Date ||
      extractDateStrFromAssetOrTs(leader.png2Id, 0)
    );
  }
  return "";
}

function syncLibraryFilterButtonsUI() {
  const dateInput = document.getElementById("library-date-filter");
  if (dateInput && libraryFilterDate) {
    dateInput.value = libraryFilterDate;
  }
  const dateBtn = document.getElementById("lib-mode-date-btn");
  const allBtn = document.getElementById("lib-mode-all-btn");
  const subtitleEl = document.getElementById("library-subtitle");
  const delDateBtn = document.getElementById("lib-delete-date-btn");
  const activeTarget = libraryFilterDate || appState.selectedDate || liveTodayStr;

  if (dateBtn && allBtn) {
    if (libraryFilterMode === "date") {
      dateBtn.className =
        "app-tap px-3 py-1.5 rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 text-slate-950 text-xs font-extrabold transition";
      allBtn.className =
        "app-tap px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs font-bold transition";
    } else {
      dateBtn.className =
        "app-tap px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs font-bold transition";
      allBtn.className =
        "app-tap px-3 py-1.5 rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 text-slate-950 text-xs font-extrabold transition";
    }
  }
  if (subtitleEl) {
    subtitleEl.textContent =
      libraryFilterMode === "date"
        ? `Showing all photos, posters, MP4 reels & PNGs for ${formatDisplayDate(activeTarget)}`
        : "Showing all saved dates archive across posters, MP4 reels & leader PNGs";
  }
  if (delDateBtn) {
    delDateBtn.innerHTML = `<i class="fa-solid fa-trash-can"></i><span>Delete ${libraryFilterMode === "date" ? formatDisplayDate(activeTarget) : "Selected Date"}</span>`;
  }

  document.querySelectorAll(".lib-cat-btn").forEach((btn) => {
    const cat = btn.getAttribute("data-lib-cat");
    const isAct = cat === libraryTypeFilter;
    btn.className = `lib-cat-btn app-tap px-2.5 py-1 rounded-lg text-[11px] font-bold transition border ${
      isAct
        ? "bg-cyan-500/20 border-cyan-400/50 text-cyan-200"
        : "bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-300"
    }`;
  });
}

function setLibraryFilterDate(dateVal) {
  if (!dateVal) return;
  libraryFilterDate = dateVal;
  libraryFilterMode = "date";
  const [y, m] = dateVal.split("-").map(Number);
  if (y && m) {
    appState.selectedYear = y;
    appState.selectedMonth = m - 1;
    appState.selectedDate = dateVal;
    renderCalendar();
  } else {
    renderSavedLibrary();
  }
}

function setLibraryFilterMode(mode) {
  libraryFilterMode = mode === "all" ? "all" : "date";
  if (libraryFilterMode === "date" && !libraryFilterDate) {
    libraryFilterDate = appState.selectedDate || liveTodayStr;
  }
  renderSavedLibrary();
}

function setLibraryToday() {
  refreshLiveDateIfChanged();
  libraryFilterDate = liveTodayStr;
  libraryFilterMode = "date";
  appState.selectedYear = liveTodayParts[0];
  appState.selectedMonth = liveTodayParts[1] - 1;
  appState.selectedDate = liveTodayStr;
  renderCalendar();
}

function setLibraryTypeFilter(cat) {
  libraryTypeFilter = ["all", "posters", "reels", "pngs"].includes(cat)
    ? cat
    : "all";
  renderSavedLibrary();
}

function confirmDeleteLeaderAssetFromLibrary(slot, leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const labelMap = {
    reel: "MP4 Reel 1 (4:5)",
    reel1: "MP4 Reel 1 (4:5)",
    reel2: "MP4 Reel 2 (4:5)",
    png1: "PNG Frame 1",
    png2: "PNG Frame 2",
    reel1Png: "Reel 1 PNG Overlay",
    reel2Png: "Reel 2 PNG Overlay",
  };
  const label = labelMap[slot] || "Asset";
  showConfirm(
    `Delete ${label}?`,
    `Permanently delete ${label} for #${leader.number} (${leader.name || "Leader"}) from this device & Google Drive?`,
    () => {
      if (slot === "reel" || slot === "reel1" || slot === "reel2") {
        removeLeaderReelSlot(leader.id, slot === "reel" ? "reel1" : slot);
      } else if (slot === "reel1Png" || slot === "reel2Png") {
        removeLeaderReelPng(leader.id, slot === "reel1Png" ? "reel1" : "reel2");
      } else {
        removeLeaderPng(leader.id, slot);
      }
    },
  );
}

function deleteAllLibraryItemsForSelectedDate() {
  const targetDate = libraryFilterDate || appState.selectedDate || liveTodayStr;
  const delSet = new Set(appState.deletedAssetIds || []);
  const posterList = (appState.postersByDate[targetDate] || []).filter(
    (p) => p && p.id && !delSet.has(p.id),
  );
  const dateReelList = (appState.reelsByDate[targetDate] || []).filter(
    (r) => r && r.id && !delSet.has(r.id),
  );
  const matchingLeaderOps = [];
  appState.leaders.forEach((l) => {
    if (!l || l.isDeleted) return;
    const r1 = getLeaderReelSlotData(l, "reel1");
    if (r1 && getLeaderAssetDate(l, "reel1") === targetDate) {
      matchingLeaderOps.push({ leader: l, slot: "reel1", id: r1.id });
    }
    if (l.reel2 && getLeaderAssetDate(l, "reel2") === targetDate) {
      matchingLeaderOps.push({ leader: l, slot: "reel2", id: l.reel2.id });
    }
    // Note: Permanent Leader PNG Frames (png1/png2/reel1Png/reel2Png) are NEVER wiped by deleting a calendar date's posters/reels!
  });

  const totalCount =
    posterList.length + dateReelList.length + matchingLeaderOps.length;
  if (totalCount === 0) {
    showToast(
      `No saved photos, reels, or PNGs found for ${formatDisplayDate(targetDate)}.`,
      "info",
    );
    return;
  }

  showConfirm(
    `Delete ALL Data for ${formatDisplayDate(targetDate)}?`,
    `Permanently delete ${posterList.length} poster(s), ${dateReelList.length} date reel(s), and ${matchingLeaderOps.length} leader item(s) for ${formatDisplayDate(targetDate)} across IndexedDB & Google Drive?`,
    async () => {
      const idsToDelete = [
        ...posterList.map((p) => p.id),
        ...dateReelList.map((r) => r.id),
        ...matchingLeaderOps.map((op) => op.id).filter(Boolean),
      ];
      delete appState.postersByDate[targetDate];
      delete appState.reelsByDate[targetDate];
      matchingLeaderOps.forEach((op) => {
        if (op.slot === "reel1") {
          op.leader.reel1 = null;
          op.leader.reel = null;
        } else if (op.slot === "reel2") {
          op.leader.reel2 = null;
        } else if (op.slot === "png1") {
          op.leader.png1 = null;
          op.leader.png1Id = null;
          op.leader.png1Date = "";
        } else if (op.slot === "png2") {
          op.leader.png2 = null;
          op.leader.png2Id = null;
          op.leader.png2Date = "";
        } else if (op.slot === "reel1Png") {
          op.leader.reel1Png = null;
          op.leader.reel1PngId = null;
          op.leader.reel1PngDate = "";
        } else if (op.slot === "reel2Png") {
          op.leader.reel2Png = null;
          op.leader.reel2PngId = null;
          op.leader.reel2PngDate = "";
        }
        op.leader.updatedAt = Date.now();
        renderSingleLeaderCard(op.leader.id);
      });
      slideIndex = 0;
      updateAllLiveSlides();
      if (activeClientLeaderId) {
        enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
      }
      await permanentlyDeleteAssetsFromCloudAndLocal(idsToDelete);
      renderCalendar();
      renderSavedLibrary();
      showToast(
        `Deleted ${totalCount} item(s) completely for ${formatDisplayDate(targetDate)}!`,
        "info",
      );
    },
  );
}

function renderSavedLibrary() {
  const grid = document.getElementById("saved-library-grid");
  const badge = document.getElementById("library-summary-badge");
  if (!grid || !badge) return;

  syncLibraryFilterButtonsUI();
  const targetDate = libraryFilterDate || appState.selectedDate || liveTodayStr;
  const delSet = new Set(appState.deletedAssetIds || []);

  const dateItems = [];
  let totalPosterRefs = 0;
  Object.keys(appState.postersByDate || {})
    .sort((a, b) => b.localeCompare(a))
    .forEach((dateKey) => {
      if (libraryFilterMode === "date" && dateKey !== targetDate) return;
      (appState.postersByDate[dateKey] || []).forEach((p, idx) => {
        if (!p || !p.id || delSet.has(p.id)) return;
        totalPosterRefs++;
        dateItems.push({ dateKey, poster: p, idx });
      });
    });

  const reelItems = [];
  let totalReelRefs = 0;
  Object.keys(appState.reelsByDate || {})
    .sort((a, b) => b.localeCompare(a))
    .forEach((dateKey) => {
      if (libraryFilterMode === "date" && dateKey !== targetDate) return;
      (appState.reelsByDate[dateKey] || []).forEach((r) => {
        if (!r || !r.id || delSet.has(r.id)) return;
        totalReelRefs++;
        reelItems.push({ kind: "date_reel", dateKey, reel: r });
      });
    });

  const pngItems = [];
  let totalPngRefs = 0;
  appState.leaders.forEach((l) => {
    if (!l || l.isDeleted) return;
    [
      { key: "reel1", label: "Reel 1" },
      { key: "reel2", label: "Reel 2" },
    ].forEach(({ key, label }) => {
      const rObj = getLeaderReelSlotData(l, key);
      if (rObj && rObj.id && !delSet.has(rObj.id)) {
        const rDate = getLeaderAssetDate(l, key);
        if (libraryFilterMode === "all" || rDate === targetDate) {
          totalReelRefs++;
          reelItems.push({
            kind: "leader_reel",
            slotKey: key,
            slotLabel: label,
            dateKey: rDate || targetDate,
            leader: l,
            reel: rObj,
          });
        }
      }
    });
    [
      { prop: "png1", idProp: "png1Id", slot: "PNG 1" },
      { prop: "png2", idProp: "png2Id", slot: "PNG 2" },
      { prop: "reel1Png", idProp: "reel1PngId", slot: "Reel 1 PNG" },
      { prop: "reel2Png", idProp: "reel2PngId", slot: "Reel 2 PNG" },
    ].forEach(({ prop, idProp, slot }) => {
      if (l[prop] && (!l[idProp] || !delSet.has(l[idProp]))) {
        const pDate = getLeaderAssetDate(l, prop);
        if (
          libraryFilterMode === "all" ||
          libraryTypeFilter === "pngs" ||
          pDate === targetDate
        ) {
          totalPngRefs++;
          if (isLoadedAssetValue(l[prop])) {
            pngItems.push({
              leader: l,
              slot,
              slotKey: prop,
              dateKey: pDate,
              src: l[prop],
            });
          }
        }
      }
    });
  });

  const showPosters =
    libraryTypeFilter === "all" || libraryTypeFilter === "posters";
  const showReels =
    libraryTypeFilter === "all" || libraryTypeFilter === "reels";
  const showPngs =
    libraryTypeFilter === "all" || libraryTypeFilter === "pngs";

  const readyPosters = showPosters ? dateItems : [];
  const readyReels = showReels ? reelItems : [];
  const readyPngs = showPngs ? pngItems : [];

  badge.textContent = `${dateItems.length} Posters • ${reelItems.length} Reels • ${pngItems.length} PNGs${libraryFilterMode === "date" ? ` (${formatDisplayDate(targetDate)})` : ""}`;

  if (
    readyPosters.length === 0 &&
    readyReels.length === 0 &&
    readyPngs.length === 0
  ) {
    grid.innerHTML = `
      <div class="col-span-full py-6 text-center text-xs text-slate-400">
        ${
          libraryFilterMode === "date"
            ? `No photos, posters, MP4 reels, or PNGs found for <strong class="text-cyan-300">${formatDisplayDate(targetDate)}</strong>. Upload above or switch to <button type="button" onclick="setLibraryFilterMode('all')" class="text-cyan-400 underline font-bold">All Dates</button>.`
            : "No saved posters, MP4 reels, or leader PNG frames yet."
        }
      </div>
    `;
    return;
  }

  const cards = [];
  readyPosters.forEach(({ dateKey, poster }) => {
    const isReady = isLoadedAssetValue(poster.dataUrl) && !poster.isAssetRef;
    cards.push(`
      <div onclick="jumpToSavedDate('${dateKey}')" role="button" tabindex="0"
        class="group relative aspect-4-5 rounded-xl overflow-hidden bg-slate-900 border border-slate-700 hover:border-cyan-400/60 shadow-sm text-left transition cursor-pointer">
        ${
          isReady
            ? `<img src="${getRenderSrc(poster.dataUrl)}" loading="lazy" decoding="async" alt="${dateKey}" class="w-full h-full object-cover group-hover:scale-105 transition" />`
            : `<div class="w-full h-full flex items-center justify-center bg-slate-800 text-slate-400 text-[10px] font-bold animate-pulse px-2 text-center">Loading from Drive...</div>`
        }
        <span class="pointer-events-none absolute top-1.5 left-1.5 px-1.5 py-0.5 rounded bg-slate-950/85 border border-cyan-500/30 text-cyan-300 text-[9px] font-bold uppercase">
          Poster
        </span>
        <button type="button" onclick="event.stopPropagation(); removeDatePoster('${dateKey}', '${poster.id}')"
          title="Delete Permanently"
          class="absolute top-1.5 right-1.5 z-20 w-7 h-7 rounded-lg bg-red-600/95 hover:bg-red-500 text-white flex items-center justify-center text-xs shadow-md transition">
          <i class="fa-solid fa-trash-can"></i>
        </button>
        <span class="pointer-events-none absolute bottom-1 inset-x-1 px-1.5 py-0.5 rounded bg-slate-950/90 border border-cyan-500/20 text-white text-[10px] font-bold truncate">
          <i class="fa-regular fa-calendar mr-1 text-cyan-400"></i>${formatDisplayDate(dateKey)}
        </span>
      </div>
    `);
  });

  readyReels.forEach((item) => {
    const r = item.reel;
    const isReady = isLoadedAssetValue(r.dataUrl) && !r.isAssetRef;
    const isLeaderReel = item.kind === "leader_reel";
    const jumpFn = isLeaderReel
      ? `jumpToLeaderSection('${item.leader.id}')`
      : `jumpToSavedDate('${item.dateKey}')`;
    const delFn = isLeaderReel
      ? `confirmDeleteLeaderAssetFromLibrary('${item.slotKey || "reel1"}', '${item.leader.id}')`
      : `removeDateReel('${item.dateKey}', '${r.id}')`;
    const caption = isLeaderReel
      ? `#${item.leader.number} ${escapeHtml(item.leader.name || "")} • ${item.slotLabel || "Reel"}`
      : `${formatDisplayDate(item.dateKey)} • Daily Reel`;
    cards.push(`
      <div onclick="${jumpFn}" role="button" tabindex="0"
        class="group relative aspect-4-5 rounded-xl overflow-hidden bg-slate-900 border border-cyan-500/40 hover:border-emerald-400/70 shadow-sm text-left transition cursor-pointer">
        ${
          isReady
            ? `<video src="${getRenderSrc(r.dataUrl)}" muted playsinline loop preload="metadata" class="w-full h-full object-cover"></video>`
            : `<div class="w-full h-full flex items-center justify-center bg-slate-800 text-cyan-300 text-[10px] font-bold animate-pulse px-2 text-center">Loading MP4...</div>`
        }
        <span class="pointer-events-none absolute top-1.5 left-1.5 px-1.5 py-0.5 rounded bg-emerald-500/90 text-slate-950 text-[9px] font-extrabold uppercase">
          MP4 Reel
        </span>
        <button type="button" onclick="event.stopPropagation(); ${delFn}"
          title="Delete MP4 Reel Permanently"
          class="absolute top-1.5 right-1.5 z-20 w-7 h-7 rounded-lg bg-red-600/95 hover:bg-red-500 text-white flex items-center justify-center text-xs shadow-md transition">
          <i class="fa-solid fa-trash-can"></i>
        </button>
        <span class="pointer-events-none absolute bottom-1 inset-x-1 px-1.5 py-0.5 rounded bg-slate-950/90 border border-emerald-500/30 text-emerald-200 text-[10px] font-bold truncate">
          <i class="fa-solid fa-film mr-1 text-emerald-400"></i>${caption}
        </span>
      </div>
    `);
  });

  readyPngs.forEach(({ leader, slot, slotKey, dateKey, src }) => {
    const dateTag = dateKey ? ` • ${formatDisplayDate(dateKey)}` : "";
    cards.push(`
      <div onclick="jumpToLeaderSection('${leader.id}')" role="button" tabindex="0"
        class="group relative aspect-4-5 rounded-xl overflow-hidden bg-slate-900 border border-slate-700 hover:border-emerald-400/60 shadow-sm text-left transition cursor-pointer">
        <img src="${getRenderSrc(src)}" loading="lazy" decoding="async" alt="${escapeHtml(leader.name)}" class="w-full h-full object-contain group-hover:scale-105 transition" />
        <span class="pointer-events-none absolute top-1.5 left-1.5 px-1.5 py-0.5 rounded bg-slate-950/85 border border-emerald-500/30 text-emerald-300 text-[9px] font-bold uppercase">
          ${slot}
        </span>
        <button type="button" onclick="event.stopPropagation(); confirmDeleteLeaderAssetFromLibrary('${slotKey}', '${leader.id}')"
          title="Delete ${slot} Permanently"
          class="absolute top-1.5 right-1.5 z-20 w-7 h-7 rounded-lg bg-red-600/95 hover:bg-red-500 text-white flex items-center justify-center text-xs shadow-md transition">
          <i class="fa-solid fa-trash-can"></i>
        </button>
        <span class="pointer-events-none absolute bottom-1 inset-x-1 px-1.5 py-0.5 rounded bg-emerald-950/90 border border-emerald-500/30 text-emerald-200 text-[10px] font-bold truncate">
          #${leader.number} ${escapeHtml(leader.name || "Leader")}${escapeHtml(dateTag)}
        </span>
      </div>
    `);
  });

  grid.innerHTML = cards.join("");
}

function jumpToSavedDate(dateStr) {
  const [y, m] = dateStr.split("-").map(Number);
  appState.selectedYear = y;
  appState.selectedMonth = m - 1;
  appState.selectedDate = dateStr;
  libraryFilterDate = dateStr;
  libraryFilterMode = "date";
  renderCalendar();
  document
    .getElementById("calendar-section")
    .scrollIntoView({ behavior: "smooth" });
}

/*************************************************************************
 * 6. 12-MONTH CALENDAR & DAILY 4:5 POSTER MANAGEMENT
 *************************************************************************/
function populateYearDropdown() {
  const select = document.getElementById("year-select");
  if (!select) return;
  const currentYear = liveTodayParts[0];
  const years = new Set([
    2025,
    2026,
    2027,
    2028,
    currentYear,
    currentYear + 1,
    appState.selectedYear,
  ]);
  select.innerHTML = Array.from(years)
    .sort((a, b) => a - b)
    .map(
      (yr) =>
        `<option value="${yr}" ${yr === appState.selectedYear ? "selected" : ""}>${yr}</option>`,
    )
    .join("");
}

function renderCalendar() {
  populateYearDropdown();

  const monthsGrid = document.getElementById("months-grid");
  monthsGrid.innerHTML = MONTHS.map((mName, idx) => {
    const isSelected = idx === appState.selectedMonth;
    const isTodayMonth =
      appState.selectedYear === liveTodayParts[0] &&
      idx === liveTodayParts[1] - 1;
    const monthPrefix = `${appState.selectedYear}-${String(idx + 1).padStart(2, "0")}-`;
    const hasAnyPosterInMonth = Object.keys(appState.postersByDate).some(
      (k) =>
        k.startsWith(monthPrefix) &&
        (appState.postersByDate[k] || []).length > 0,
    );

    return `
      <button onclick="selectMonth(${idx})"
        class="relative py-2 px-2 rounded-xl text-xs font-bold transition text-center border
        ${
          isSelected
            ? "bg-gradient-to-r from-cyan-400 to-sky-500 text-slate-950 border-cyan-300 shadow-md shadow-cyan-500/20 font-extrabold"
            : "bg-slate-900/90 text-slate-200 border-slate-800 hover:border-cyan-500/50 hover:bg-slate-800"
        }">
        ${mName.slice(0, 3)}
        ${hasAnyPosterInMonth ? `<span class="absolute top-1 right-1 w-1.5 h-1.5 rounded-full ${isSelected ? "bg-emerald-950" : "bg-emerald-400"}"></span>` : ""}
        ${isTodayMonth && !hasAnyPosterInMonth ? `<span class="absolute top-1 right-1 w-1.5 h-1.5 rounded-full ${isSelected ? "bg-slate-950" : "bg-cyan-400"}"></span>` : ""}
      </button>
    `;
  }).join("");

  const daysInMonth = new Date(
    appState.selectedYear,
    appState.selectedMonth + 1,
    0,
  ).getDate();
  document.getElementById("selected-month-heading").textContent =
    `${MONTHS[appState.selectedMonth]} ${appState.selectedYear} — Select Date`;

  const datesGrid = document.getElementById("dates-grid");
  let html = "";
  for (let d = 1; d <= daysInMonth; d++) {
    const dateStr = `${appState.selectedYear}-${String(appState.selectedMonth + 1).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
    const isSelected = dateStr === appState.selectedDate;
    const isToday = dateStr === liveTodayStr;
    const count = (appState.postersByDate[dateStr] || []).length;

    html += `
      <button onclick="selectDate('${dateStr}')"
        class="relative flex flex-col items-center justify-center py-2 rounded-xl text-xs font-bold border transition
        ${
          isSelected
            ? "bg-gradient-to-br from-cyan-400 to-sky-500 text-slate-950 border-cyan-300 shadow-md scale-105 font-extrabold"
            : isToday
              ? "bg-cyan-500/15 text-cyan-300 border-cyan-400/60"
              : "bg-slate-900/80 text-slate-200 border-slate-800 hover:border-slate-600"
        }">
        <span>${d}</span>
        <div class="flex items-center gap-0.5 mt-0.5 h-1.5">
          ${isToday ? `<span class="w-1.5 h-1.5 rounded-full ${isSelected ? "bg-slate-950" : "bg-cyan-400"}"></span>` : ""}
          ${count > 0 ? `<span class="w-1.5 h-1.5 rounded-full ${isSelected ? "bg-emerald-950" : "bg-emerald-400"}"></span>` : ""}
        </div>
      </button>
    `;
  }
  datesGrid.innerHTML = html;

  renderActiveDatePosters();
  renderSavedLibrary();
}

function changeYear(year) {
  appState.selectedYear = parseInt(year, 10);
  const m = String(appState.selectedMonth + 1).padStart(2, "0");
  appState.selectedDate = `${appState.selectedYear}-${m}-01`;
  libraryFilterDate = appState.selectedDate;
  renderCalendar();
}

function selectMonth(monthIdx) {
  appState.selectedMonth = monthIdx;
  const m = String(monthIdx + 1).padStart(2, "0");
  if (
    appState.selectedYear === liveTodayParts[0] &&
    monthIdx === liveTodayParts[1] - 1
  ) {
    appState.selectedDate = liveTodayStr;
  } else {
    appState.selectedDate = `${appState.selectedYear}-${m}-01`;
  }
  libraryFilterDate = appState.selectedDate;
  renderCalendar();
}

function selectDate(dateStr) {
  appState.selectedDate = dateStr;
  libraryFilterDate = dateStr;
  libraryFilterMode = "date";
  renderCalendar();
}

function jumpToToday() {
  refreshLiveDateIfChanged();
  appState.selectedYear = liveTodayParts[0];
  appState.selectedMonth = liveTodayParts[1] - 1;
  appState.selectedDate = liveTodayStr;
  libraryFilterDate = liveTodayStr;
  libraryFilterMode = "date";
  renderCalendar();
  showToast(`Jumped to Today: ${formatDisplayDate(liveTodayStr)}`, "info");
}

function renderActiveDatePosters() {
  const dateStr = appState.selectedDate;
  document.getElementById("active-date-badge").textContent =
    formatDisplayDate(dateStr);

  const todayPill = document.getElementById("active-date-today-pill");
  if (dateStr === liveTodayStr) {
    todayPill.classList.remove("hidden");
  } else {
    todayPill.classList.add("hidden");
  }

  const posters = appState.postersByDate[dateStr] || [];
  const container = document.getElementById("date-posters-container");

  if (posters.length === 0) {
    container.innerHTML = `
      <div class="col-span-full py-8 px-4 rounded-2xl border-2 border-dashed border-slate-700 bg-slate-900/60 text-center">
        <i class="fa-regular fa-image text-3xl text-slate-600 mb-2"></i>
        <p class="text-xs sm:text-sm font-semibold text-slate-300">No 4:5 posters uploaded for ${formatDisplayDate(dateStr)} yet.</p>
        <p class="text-[11px] text-slate-400 mt-0.5">Click "Upload 4:5 Poster(s)" or paste a Google Drive link above.</p>
      </div>
    `;
  } else {
    container.innerHTML = posters
      .map(
        (poster, idx) => `
      <div class="group relative bg-slate-900 rounded-xl overflow-hidden border border-slate-700 shadow-sm aspect-4-5">
        ${
          poster.dataUrl && !poster.isAssetRef
            ? `<img src="${getRenderSrc(poster.dataUrl)}" loading="lazy" decoding="async" alt="Poster ${idx + 1}" class="w-full h-full object-cover" />`
            : `<div class="w-full h-full flex items-center justify-center bg-slate-800 text-slate-400 text-xs font-semibold animate-pulse">Loading...</div>`
        }
        <div class="absolute top-2 left-2 px-2 py-0.5 rounded-md bg-slate-950/75 text-white text-[10px] font-bold">
          #${idx + 1} (4:5)
        </div>
        <button onclick="removeDatePoster('${dateStr}', '${poster.id}')"
          title="Remove Poster"
          class="absolute top-2 right-2 w-7 h-7 rounded-lg bg-red-600 hover:bg-red-700 text-white flex items-center justify-center text-xs shadow-md transition">
          <i class="fa-solid fa-trash-can"></i>
        </button>
      </div>
    `,
      )
      .join("");
  }

  renderActiveDateReels(dateStr);
}

function renderActiveDateReels(dateStr) {
  const wrap = document.getElementById("date-reels-wrapper");
  const container = document.getElementById("date-reels-container");
  const countEl = document.getElementById("date-reels-count");
  if (!wrap || !container) return;

  const reels = (appState.reelsByDate && appState.reelsByDate[dateStr]) || [];
  if (reels.length === 0) {
    wrap.classList.add("hidden");
    container.innerHTML = "";
    return;
  }
  wrap.classList.remove("hidden");
  if (countEl) countEl.textContent = `${reels.length} MP4 Reel(s)`;

  container.innerHTML = reels
    .map(
      (reel, idx) => `
    <div class="group relative bg-slate-900 rounded-xl overflow-hidden border border-cyan-500/40 shadow-sm aspect-4-5">
      ${
        reel.dataUrl && !reel.isAssetRef
          ? `<video src="${getRenderSrc(reel.dataUrl)}" controls playsinline loop preload="metadata" class="w-full h-full object-cover"></video>`
          : `<div class="w-full h-full flex items-center justify-center bg-slate-800 text-cyan-300 text-xs font-semibold animate-pulse">Loading MP4...</div>`
      }
      <div class="pointer-events-none absolute top-2 left-2 px-2 py-0.5 rounded-md bg-emerald-500/90 text-slate-950 text-[10px] font-extrabold">
        #${idx + 1} MP4 (4:5)
      </div>
      <button onclick="removeDateReel('${dateStr}', '${reel.id}')"
        title="Delete MP4 Reel"
        class="absolute top-2 right-2 z-20 w-7 h-7 rounded-lg bg-red-600 hover:bg-red-700 text-white flex items-center justify-center text-xs shadow-md transition">
        <i class="fa-solid fa-trash-can"></i>
      </button>
    </div>
  `,
    )
    .join("");
}

function readFileAsDataURL(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });
}

async function applyPosterUpdateImmediately(dateStr) {
  await saveStateToDB();
  renderCalendar();
  renderSavedLibrary();
  if (dateStr === liveTodayStr) {
    const posters = getStrictlyCurrentDatePosters();
    slideIndex = Math.max(0, posters.length - 1);
    updateAllLiveSlides();
    if (activeClientLeaderId) {
      enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
    }
  }
}

async function handleDateReelUpload(event) {
  const files = Array.from(event.target.files || []);
  if (!files.length) return;
  const dateStr = appState.selectedDate || liveTodayStr;
  if (!appState.reelsByDate[dateStr]) appState.reelsByDate[dateStr] = [];
  try {
    const dataUrls = await Promise.all(files.map(readFileAsDataURL));
    const baseTs = Date.now();
    dataUrls.forEach((dataUrl, idx) => {
      const rawName = String(files[idx].name || "Daily_Reel_4x5.mp4");
      const safeName = rawName.toLowerCase().endsWith(".mp4")
        ? rawName
        : `${rawName.replace(/\.[^.]+$/, "")}.mp4`;
      appState.reelsByDate[dateStr].push({
        id: `date_reel_${dateStr}_${baseTs + idx}_${Math.random().toString(36).slice(2, 6)}`,
        name: safeName,
        type: files[idx].type || "video/mp4",
        size: files[idx].size || 0,
        width: 1080,
        height: 1350,
        dateKey: dateStr,
        dataUrl,
        uploadedAt: baseTs + idx,
      });
    });
    event.target.value = "";
    await saveStateToDB();
    renderCalendar();
    renderSavedLibrary();
    if (dateStr === liveTodayStr && activeClientLeaderId) {
      enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
    }
    if (appState.gdriveUrl) syncNowToCloud(false);
    showToast(
      `${files.length} 4:5 MP4 Reel(s) saved for ${formatDisplayDate(dateStr)}!`,
      "success",
    );
  } catch (err) {
    console.error(err);
    event.target.value = "";
    showToast("Failed to save 4:5 MP4 Reel.", "error");
  }
}

function removeDateReel(dateStr, reelId) {
  showConfirm(
    "Delete MP4 Reel Permanently?",
    "This 4:5 MP4 Reel will be completely removed from this date across IndexedDB & Google Drive.",
    async () => {
      const remaining = (appState.reelsByDate[dateStr] || []).filter(
        (r) => r && r.id !== reelId,
      );
      if (remaining.length > 0) appState.reelsByDate[dateStr] = remaining;
      else delete appState.reelsByDate[dateStr];
      renderCalendar();
      renderSavedLibrary();
      if (dateStr === liveTodayStr && activeClientLeaderId) {
        enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
      }
      await permanentlyDeleteAssetsFromCloudAndLocal([reelId]);
      showToast("MP4 Reel deleted completely.", "info");
    },
  );
}

async function handleDatePosterUpload(event) {
  const files = Array.from(event.target.files || []);
  if (!files.length) return;

  const dateStr = appState.selectedDate;
  if (!appState.postersByDate[dateStr]) {
    appState.postersByDate[dateStr] = [];
  }

  try {
    const dataUrls = await Promise.all(files.map(readFileAsDataURL));
    const baseTs = Date.now();
    dataUrls.forEach((dataUrl, idx) => {
      appState.postersByDate[dateStr].push({
        id: `poster_${baseTs}_${idx}_${Math.random().toString(36).slice(2, 7)}`,
        dataUrl,
        name: files[idx].name,
        uploadedAt: baseTs + idx,
      });
    });

    event.target.value = "";
    await applyPosterUpdateImmediately(dateStr);
    if (appState.gdriveUrl) syncNowToCloud(false);
    showToast(
      `${files.length} 4:5 poster(s) saved for ${formatDisplayDate(dateStr)}!`,
      "success",
    );
  } catch (err) {
    console.error(err);
    event.target.value = "";
    showToast("Failed to read/save poster file. Please try again.", "error");
  }
}

function addDatePosterFromDriveLink() {
  const input = document.getElementById("date-gdrive-link-input");
  const converted = normalizeImageUrl(input.value);
  if (!converted) {
    showToast("Please paste a valid Google Drive or image URL.", "error");
    return;
  }

  const dateStr = appState.selectedDate;
  if (!appState.postersByDate[dateStr]) {
    appState.postersByDate[dateStr] = [];
  }

  appState.postersByDate[dateStr].push({
    id: `poster_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    dataUrl: converted,
    name: "Google Drive Poster",
    uploadedAt: Date.now(),
  });

  input.value = "";
  applyPosterUpdateImmediately(dateStr);
  if (appState.gdriveUrl) syncNowToCloud(false);
  showToast(
    `Google Drive poster added for ${formatDisplayDate(dateStr)}!`,
    "success",
  );
}

function removeDatePoster(dateStr, posterId) {
  showConfirm(
    "Remove Poster Permanently?",
    "This 4:5 poster will be completely deleted from this date across all devices & Google Drive.",
    async () => {
      const remaining = (appState.postersByDate[dateStr] || []).filter(
        (p) => p && p.id !== posterId,
      );
      if (remaining.length > 0) appState.postersByDate[dateStr] = remaining;
      else delete appState.postersByDate[dateStr];
      slideIndex = 0;
      renderCalendar();
      renderSavedLibrary();
      if (dateStr === liveTodayStr) {
        updateAllLiveSlides();
        if (activeClientLeaderId) {
          enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
        }
      }
      await permanentlyDeleteAssetsFromCloudAndLocal([posterId]);
      showToast("Poster permanently deleted.", "info");
    },
  );
}

/*************************************************************************
 * 7. STRICT LIVE SYSTEM DATE POSTER ENGINE & MIDNIGHT ROLLOVER
 *************************************************************************/
function getStrictlyCurrentDatePosters() {
  refreshLiveDateIfChanged();
  const delSet = new Set(appState.deletedAssetIds || []);
  const list = appState.postersByDate[liveTodayStr];
  const ready = Array.isArray(list)
    ? list.filter((p) => p && p.id && !delSet.has(p.id) && p.dataUrl && !p.isAssetRef)
    : [];
  if (ready.length > 0) {
    return ready;
  }
  return [
    {
      id: "sample_today",
      dataUrl: createSample4x5Poster(
        `TODAY (${formatDisplayDate(liveTodayStr)}) 4:5 POSTER`,
      ),
      name: "Today Placeholder Poster",
    },
  ];
}

function getStrictlyCurrentDateReels() {
  refreshLiveDateIfChanged();
  const delSet = new Set(appState.deletedAssetIds || []);
  const list = appState.reelsByDate && appState.reelsByDate[liveTodayStr];
  return Array.isArray(list)
    ? list.filter((r) => r && r.id && !delSet.has(r.id) && isLoadedAssetValue(r.dataUrl))
    : [];
}

function refreshLiveDateIfChanged() {
  const nowStr = getLiveTodayString();
  if (nowStr !== liveTodayStr) {
    liveTodayStr = nowStr;
    liveTodayParts = nowStr.split("-").map(Number);
    slideIndex = 0;
    document.getElementById("header-today-date").textContent =
      `Today: ${formatDisplayDate(liveTodayStr)}`;
    if (activeClientLeaderId) {
      enterClientSharedView(activeClientLeaderId);
    } else if (isAdminUnlocked()) {
      renderCalendar();
      renderLeadersBatch();
    }
  }
}

function startLivePosterSlider() {
  if (slideInterval) clearInterval(slideInterval);
  slideInterval = setInterval(() => {
    refreshLiveDateIfChanged();
    if (!autoSlideEnabled) return;
    const posters = getStrictlyCurrentDatePosters();
    if (posters.length > 1) {
      slideIndex = (slideIndex + 1) % posters.length;
      updateAllLiveSlides();
    }
  }, 3200);
}

function syncAutoSlideButtonsUI() {
  const labelHtml = autoSlideEnabled
    ? `<i class="fa-solid fa-play text-emerald-400 mr-1"></i> Auto-Slide: ON`
    : `<i class="fa-solid fa-pause text-cyan-400 mr-1"></i> Auto-Slide: OFF`;
  document.querySelectorAll(".autoslide-toggle-btn").forEach((btn) => {
    btn.innerHTML = labelHtml;
  });
}

function toggleAutoSlide() {
  autoSlideEnabled = !autoSlideEnabled;
  syncAutoSlideButtonsUI();
  showToast(
    autoSlideEnabled ? "Auto-slide resumed." : "Auto-slide paused.",
    "info",
  );
}

function manualSlidePoster(dir) {
  const posters = getStrictlyCurrentDatePosters();
  if (posters.length <= 1) return;
  slideIndex = (slideIndex + dir + posters.length) % posters.length;
  updateAllLiveSlides();
}

function updateAllLiveSlides() {
  const posters = getStrictlyCurrentDatePosters();
  const active = posters[slideIndex % posters.length];
  const renderSrc = getRenderSrc(active.dataUrl);
  document.querySelectorAll(".live-today-poster-img").forEach((img) => {
    if (img.getAttribute("src") !== renderSrc) {
      img.src = renderSrc;
    }
  });
  document.querySelectorAll(".slide-counter-badge").forEach((badge) => {
    badge.textContent = `${(slideIndex % posters.length) + 1}/${posters.length}`;
  });
  const showNav = posters.length > 1;
  document.querySelectorAll(".slide-nav-btn").forEach((btn) => {
    btn.classList.toggle("hidden", !showNav);
  });
}

/*************************************************************************
 * 8. LEADERS DIRECTORY (#1 TO #500) — INCREMENTAL + CHUNKED FAST RENDER
 *************************************************************************/
function cancelChunkedLeaderRender() {
  if (chunkRenderFrameId !== null) {
    cancelAnimationFrame(chunkRenderFrameId);
    chunkRenderFrameId = null;
  }
}

function updateLeaderBatchControls(limit, total) {
  document.getElementById("leader-count-badge").textContent = `${total} Slots`;
  document.getElementById("rendered-count-text").textContent = String(limit);
  document.getElementById("total-leaders-text").textContent = String(total);

  const loadMoreBtn = document.getElementById("load-more-leaders-btn");
  const bottomFooter = document.getElementById("bottom-batch-footer");
  if (limit >= total) {
    loadMoreBtn.classList.add("hidden");
    bottomFooter.classList.add("hidden");
  } else {
    loadMoreBtn.classList.remove("hidden");
    bottomFooter.classList.remove("hidden");
  }
}

function loadNextLeaderBatch() {
  renderedLeaderLimit = Math.min(
    appState.leaders.length,
    renderedLeaderLimit + BATCH_SIZE,
  );
  renderLeadersBatch(false);
}

function renderAllLeadersImmediately() {
  renderedLeaderLimit = appState.leaders.length;
  renderLeadersBatch(false);
  showToast(
    `Loading all ${appState.leaders.length} leader sections smoothly...`,
    "success",
  );
}

function jumpToLeaderNumber(num) {
  const leader = appState.leaders.find((l) => l.number === num);
  if (leader) jumpToLeaderSection(leader.id);
}

let isLeaderDirectoryReadOnly = false;

function buildReadOnlyLeaderCardHtml(leader, activePosterSrc, totalSlides) {
  const isDeleted = isLeaderMarkedDeleted(leader);
  const billGenerated = hasGeneratedBillPdf(leader);
  const bMeta = leader.billMeta || {};
  const todayStrDisplay = formatDisplayDate(liveTodayStr);

  if (isDeleted) {
    return `
      <article id="card-${leader.id}" data-leader-number="${leader.number}"
        class="leader-card glass-card rounded-2xl shadow-lg border border-red-500/35 bg-red-950/20 overflow-hidden transition-all">
        <div class="p-4 flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-2.5 min-w-0">
            <span class="w-10 h-10 rounded-xl bg-red-600 text-white font-display font-extrabold text-xs sm:text-sm flex items-center justify-center shrink-0">#${leader.number}</span>
            <div class="min-w-0">
              <h3 class="font-display font-bold text-sm sm:text-base text-slate-300">Leader #${leader.number}</h3>
              <span class="px-2 py-0.5 rounded-full bg-red-500/15 border border-red-500/30 text-red-300 text-[10px] font-extrabold uppercase">Link Disabled • Removed</span>
            </div>
          </div>
        </div>
      </article>
    `;
  }

  const slotsReady = ["png1", "png2"]
    .map((slotKey, idx) => {
      const frameLabel = `PNG Frame ${idx + 1}`;
      const pngData = leader[slotKey];
      const pngReady = isLoadedAssetValue(pngData);
      const pngPending =
        pngData === "__ASSET_REF__" || pngData === "__LOCAL_ASSET__";
      const pngSrc = pngReady ? getRenderSrc(pngData) : "";
      const navHiddenClass = totalSlides > 1 ? "" : "hidden";
      return `
        <div class="rounded-2xl border border-slate-800 bg-slate-900/70 p-3 flex flex-col">
          <div class="flex items-center justify-between mb-2.5">
            <span class="text-xs font-extrabold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
              <span class="w-2 h-2 rounded-full ${pngReady ? "bg-emerald-400" : pngPending ? "bg-sky-400 animate-pulse" : "bg-amber-400"}"></span>
              ${frameLabel}
            </span>
            <span class="slide-counter-badge px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-cyan-300 text-[10px] font-bold">
              ${(slideIndex % totalSlides) + 1}/${totalSlides}
            </span>
          </div>

          <div class="relative w-full max-w-[320px] mx-auto aspect-4-5 rounded-xl overflow-hidden bg-slate-950 shadow-inner border border-slate-700 select-none">
            <img src="${activePosterSrc}" loading="lazy" decoding="async" alt="Today's Poster" class="live-today-poster-img absolute inset-0 w-full h-full object-cover transition-opacity duration-500" />
            ${
              pngReady
                ? `<img src="${pngSrc}" loading="lazy" decoding="async" alt="${frameLabel}" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
                : pngPending
                  ? `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-sky-950/90 text-white p-2 text-center border border-sky-400/30">
                       <p class="text-[11px] font-bold text-sky-200"><i class="fa-solid fa-rotate fa-spin mr-1"></i> Loading ${frameLabel}...</p>
                     </div>`
                  : `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-slate-950/85 text-white p-2 text-center border border-slate-700">
                       <p class="text-[11px] font-bold text-slate-300">${frameLabel} Pending</p>
                     </div>`
            }
            <button onclick="manualSlidePoster(-1)" title="Previous Poster" class="slide-nav-btn ${navHiddenClass} absolute left-2 top-1/2 -translate-y-1/2 z-20 w-7 h-7 rounded-full bg-black/60 hover:bg-black/80 text-white flex items-center justify-center text-xs">
              <i class="fa-solid fa-chevron-left"></i>
            </button>
            <button onclick="manualSlidePoster(1)" title="Next Poster" class="slide-nav-btn ${navHiddenClass} absolute right-2 top-1/2 -translate-y-1/2 z-20 w-7 h-7 rounded-full bg-black/60 hover:bg-black/80 text-white flex items-center justify-center text-xs">
              <i class="fa-solid fa-chevron-right"></i>
            </button>
          </div>

          <div class="mt-3 grid grid-cols-2 gap-2">
            <button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 1, enhance: false })"
              class="app-tap py-2 px-3 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-bold transition flex items-center justify-center gap-1.5">
              <i class="fa-solid fa-download text-cyan-400"></i> Download Normal
            </button>
            <button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 'hq', enhance: true })"
              class="app-tap py-2 px-3 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs font-extrabold transition flex items-center justify-center gap-1.5 shadow-xs">
              <i class="fa-solid fa-gem"></i> Download Highest
            </button>
          </div>
        </div>
      `;
    })
    .join("");

  const reelCards = [
    { key: "reel1", label: "MP4 Reel 1 (4:5 Size)" },
    { key: "reel2", label: "MP4 Reel 2 (4:5 Size)" },
  ]
    .map(({ key, label }) => {
      const pngProp = getLeaderReelPngKey(key);
      const eff = getEffectiveReelVideoForSlot(leader, key, true);
      const activeVideo = eff.reel;
      const videoReady = Boolean(activeVideo && isLoadedAssetValue(activeVideo.dataUrl));
      const videoSrc = videoReady ? getRenderSrc(activeVideo.dataUrl) : "";
      const pngData = leader[pngProp];
      const pngReady = isLoadedAssetValue(pngData);
      const pngSrc = pngReady ? getRenderSrc(pngData) : "";

      return `
        <div class="rounded-2xl border border-slate-800 bg-slate-900/70 p-3 flex flex-col">
          <div class="flex items-center justify-between mb-2.5 gap-2">
            <span class="text-xs font-extrabold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
              <span class="w-2 h-2 rounded-full ${videoReady ? "bg-emerald-400" : "bg-cyan-400"}"></span>
              ${label}
            </span>
            <span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-cyan-300 text-[10px] font-bold">
              ${videoReady ? "4:5 MP4 READY" : "NO VIDEO TODAY"}
            </span>
          </div>

          <div class="relative w-full max-w-[320px] mx-auto aspect-4-5 rounded-xl overflow-hidden bg-slate-950 shadow-inner border border-slate-700 select-none">
            ${
              videoReady
                ? `<video id="leader-reel-video-${leader.id}-${key}" src="${videoSrc}" controls playsinline loop preload="metadata" class="absolute inset-0 w-full h-full object-cover z-0"></video>`
                : `<div class="absolute inset-0 flex flex-col items-center justify-center p-4 text-center bg-slate-950/95">
                     <i class="fa-solid fa-film text-3xl text-cyan-400/40 mb-2"></i>
                     <p class="text-xs font-bold text-slate-300">${label}</p>
                     <p class="text-[10px] text-slate-500 mt-1">No MP4 Reel for ${todayStrDisplay}</p>
                   </div>`
            }
            ${
              pngReady
                ? `<img src="${pngSrc}" loading="lazy" decoding="async" alt="${label} PNG" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
                : ""
            }
          </div>

          <div class="mt-3 grid grid-cols-2 gap-2">
            <button type="button" onclick="downloadLeaderReelSlotNormal('${leader.id}', '${key}')"
              class="app-tap py-2 px-3 rounded-xl ${videoReady ? "bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white font-bold" : "bg-slate-900 text-slate-500 border border-slate-800 font-semibold"} text-xs transition flex items-center justify-center gap-1.5">
              <i class="fa-solid fa-download text-cyan-400"></i> Normal MP4
            </button>
            <button type="button" onclick="downloadLeaderReelSlotHQ('${leader.id}', '${key}')"
              class="app-tap py-2 px-3 rounded-xl ${videoReady ? "bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-extrabold shadow-xs" : "bg-slate-900 text-slate-500 border border-slate-800 font-semibold"} text-xs transition flex items-center justify-center gap-1.5">
              <i class="fa-solid fa-gem"></i> ${pngReady && videoReady ? "Highest (Video+PNG)" : "Highest MP4"}
            </button>
          </div>
          <p id="reel-dl-status-${leader.id}-${key}" class="text-[10px] text-slate-400 text-center mt-1 truncate min-h-[14px]">
            ${videoReady ? escapeHtml(activeVideo.name || "4:5 High Quality MP4") : `Only ${todayStrDisplay} videos appear`}
          </p>
        </div>
      `;
    })
    .join("");

  const anyTodayReel = Boolean(
    getEffectiveReelVideoForSlot(leader, "reel1", true).reel ||
      getEffectiveReelVideoForSlot(leader, "reel2", true).reel,
  );

  return `
    <article id="card-${leader.id}" data-leader-number="${leader.number}"
      class="leader-card glass-card rounded-2xl shadow-lg border border-slate-800 overflow-hidden transition-all">

      <!-- TOP HEADER: Read-Only Slot Badge + Name Only (NO Phone Number, NO Delete, NO Edit) -->
      <div class="p-3.5 sm:p-5 bg-gradient-to-r from-slate-900/90 to-navy-900/80 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-2.5 min-w-0">
          <span class="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/35 text-cyan-300 font-display font-extrabold text-xs sm:text-sm flex items-center justify-center shrink-0 shadow-sm">
            #${leader.number}
          </span>
          <div class="min-w-0">
            <p class="text-[10px] font-bold uppercase tracking-wider text-slate-400">Authorized Leader (View Only)</p>
            <h3 class="font-display font-bold text-sm sm:text-base text-white truncate">
              ${escapeHtml(leader.name || `Leader #${leader.number}`)}
            </h3>
          </div>
        </div>
        <div class="flex flex-wrap items-center gap-1.5 shrink-0">
          <span class="px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[10px] font-extrabold uppercase">
            <i class="fa-solid fa-calendar-day mr-1"></i> ${todayStrDisplay} Only
          </span>
          <span class="px-2.5 py-1 rounded-full bg-slate-800 border border-slate-700 text-slate-300 text-[10px] font-bold uppercase">
            <i class="fa-solid fa-eye text-cyan-400 mr-1"></i> Read-Only
          </span>
        </div>
      </div>

      <!-- OFFICIAL BILL DOWNLOAD BOX (Replaces Upload Bill Box) -->
      <div class="px-4 sm:px-5 py-3 bg-slate-900/70 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-2.5 min-w-0">
          <div class="w-8 h-8 rounded-lg ${billGenerated ? "bg-emerald-500/15 border border-emerald-500/30 text-emerald-300" : "bg-amber-500/15 border border-amber-500/30 text-amber-300"} flex items-center justify-center shrink-0">
            <i class="fa-solid fa-file-pdf"></i>
          </div>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-1.5">
              <span class="text-xs font-bold text-slate-100">Official Bill / Invoice (PDF)</span>
              ${
                billGenerated
                  ? `<span class="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px] font-bold">PDF READY</span>
                     <span class="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 text-[10px] font-mono font-bold">Rs. ${escapeHtml(String(bMeta.total || 0))} • ${escapeHtml(bMeta.status || "PAID")}</span>`
                  : `<span class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300 text-[10px] font-mono font-bold">Rs. 0 • NOT GENERATED</span>`
              }
            </div>
            <span class="text-[11px] text-slate-400 block truncate max-w-md">
              ${
                billGenerated
                  ? escapeHtml(`${bMeta.service ? bMeta.service + " • " : ""}${leader.bill.name}`)
                  : "Official PDF bill will be available for download once generated"
              }
            </span>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-2 shrink-0">
          ${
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
          }
        </div>
      </div>

      <!-- CURRENT DAY POSTERS BAR (ONLY 2 OPTIONS: Normal & Highest) -->
      <div class="px-3.5 sm:px-5 pt-3.5 pb-1 bg-navy-900/40 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <span class="text-xs font-bold text-slate-200 flex items-center gap-1.5">
          <i class="fa-solid fa-images text-cyan-400"></i> Today's 4:5 Posters (${todayStrDisplay} Only)
        </span>
        <div class="grid grid-cols-2 sm:flex items-center gap-2">
          <button type="button" onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 1, enhance: false })"
            class="app-tap px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-bold transition">
            <i class="fa-solid fa-download text-cyan-400 mr-1"></i> Normal Both
          </button>
          <button type="button" onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 'hq', enhance: true })"
            class="app-tap px-3 py-1.5 rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs font-extrabold transition shadow-xs">
            <i class="fa-solid fa-gem mr-1"></i> Highest Both
          </button>
        </div>
      </div>

      <div class="p-3.5 sm:p-5 grid grid-cols-1 sm:grid-cols-2 gap-4 sm:gap-6 bg-navy-950/40">
        ${slotsReady}
      </div>

      <!-- CURRENT DAY 4:5 MP4 REELS (View & Download Only) -->
      <div class="px-3.5 sm:px-5 pt-3.5 pb-1 border-t border-slate-800 bg-navy-900/40 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div class="flex flex-wrap items-center gap-2">
          <span class="text-xs font-bold text-slate-200 flex items-center gap-1.5">
            <i class="fa-solid fa-film text-cyan-400"></i> MP4 Reel 1 &amp; Reel 2 (4:5 Size • ${todayStrDisplay} Only)
          </span>
        </div>
        ${
          anyTodayReel
            ? `<div class="grid grid-cols-2 sm:flex items-center gap-2">
                 <button type="button" onclick="downloadBothLeaderReelsNormal('${leader.id}')"
                   class="app-tap inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-bold transition">
                   <i class="fa-solid fa-download text-cyan-400"></i> Normal Both MP4
                 </button>
                 <button type="button" onclick="downloadBothLeaderReelsHQ('${leader.id}')"
                   class="app-tap inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs font-extrabold transition shadow-xs">
                   <i class="fa-solid fa-gem"></i> Highest Both MP4
                 </button>
               </div>`
            : ""
        }
      </div>

      <div class="p-3.5 sm:p-5 grid grid-cols-1 sm:grid-cols-2 gap-4 sm:gap-6 bg-navy-950/40">
        ${reelCards}
      </div>

      <div class="px-4 sm:px-5 py-2.5 bg-slate-900/80 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
        <span><i class="fa-solid fa-lock text-emerald-400 mr-1"></i> Current Day (${todayStrDisplay}) Read-Only Leader View — Downloads Only</span>
        <span class="text-cyan-300 font-semibold">OSCA INDIA Verified</span>
      </div>
    </article>
  `;
}

function buildLeaderCardHtml(leader, activePosterSrc, totalSlides) {
  if (isLeaderDirectoryReadOnly) {
    return buildReadOnlyLeaderCardHtml(leader, activePosterSrc, totalSlides);
  }
  const isDeleted = isLeaderMarkedDeleted(leader);
  const billReady = Boolean(
    leader.bill && isLoadedAssetValue(leader.bill.dataUrl),
  );
  const billIsPdf = Boolean(
    leader.bill &&
      ((leader.bill.type || "").includes("pdf") ||
        (leader.bill.name || "").toLowerCase().endsWith(".pdf") ||
        (leader.bill.dataUrl || "").startsWith("data:application/pdf")),
  );
  const billHref = billReady ? getRenderSrc(leader.bill.dataUrl) : "";
  return `
    <article id="card-${leader.id}" data-leader-number="${leader.number}"
      class="leader-card glass-card rounded-2xl shadow-lg border ${isDeleted ? "border-red-500/40 bg-red-950/20" : "border-slate-800"} overflow-hidden transition-all">

      <!-- TOP ROW: Number Badge + Leader Name (LEFT) & Phone Number + Delete (RIGHT) -->
      <div class="p-3.5 sm:p-5 bg-gradient-to-r ${isDeleted ? "from-red-950/40 to-slate-900/80" : "from-slate-900/90 to-navy-900/80"} border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div class="flex items-center gap-2.5 flex-1 min-w-0">
          <span class="w-10 h-10 rounded-xl ${isDeleted ? "bg-red-600 text-white" : "bg-cyan-500/15 border border-cyan-500/35 text-cyan-300"} font-display font-extrabold text-xs sm:text-sm flex items-center justify-center shrink-0 shadow-sm">
            #${leader.number}
          </span>
          <div class="flex-1 min-w-0">
            <div class="flex items-center gap-2">
              <label class="block text-[10px] font-bold uppercase tracking-wider text-slate-400">Leader Name (Left)</label>
              ${isDeleted ? `<span class="px-2 py-0.5 rounded-full bg-red-500/15 border border-red-500/30 text-red-300 text-[10px] font-extrabold uppercase">Deleted • Link Disabled</span>` : ""}
            </div>
            <input type="text"
              data-leader-sync="${leader.id}:name"
              value="${escapeHtml(leader.name)}"
              ${isDeleted ? "disabled" : ""}
              oninput="updateLeaderPersonalField('${leader.id}', 'name', this.value, this)"
              onchange="updateLeaderField('${leader.id}', 'name', this.value)"
              placeholder="Enter Leader Name..."
              class="w-full font-display font-bold text-sm sm:text-base ${isDeleted ? "text-slate-500 cursor-not-allowed" : "text-white"} bg-transparent border-b border-transparent hover:border-slate-700 focus:border-cyan-400 focus:outline-none py-0.5 truncate" />
          </div>
        </div>

        <div class="flex items-center justify-between sm:justify-end gap-2.5 w-full sm:w-auto shrink-0">
          <div class="text-left sm:text-right flex-1 sm:flex-initial">
            <label class="block text-[10px] font-bold uppercase tracking-wider text-slate-400">Phone Number (Right)</label>
            <div class="flex items-center gap-1.5">
              <i class="fa-solid fa-phone ${isDeleted ? "text-slate-500" : "text-cyan-400"} text-xs"></i>
              <input type="tel"
                data-leader-sync="${leader.id}:phone"
                value="${escapeHtml(leader.phone)}"
                ${isDeleted ? "disabled" : ""}
                oninput="updateLeaderPersonalField('${leader.id}', 'phone', this.value, this)"
                onchange="updateLeaderField('${leader.id}', 'phone', this.value)"
                placeholder="Enter Phone No..."
                class="w-full sm:w-40 font-mono font-bold text-xs sm:text-sm ${isDeleted ? "text-slate-500 cursor-not-allowed" : "text-slate-100"} bg-slate-900 sm:bg-transparent px-2.5 sm:px-0 py-1.5 sm:py-0.5 rounded-lg border border-slate-700 sm:border-transparent sm:border-b hover:border-slate-700 focus:border-cyan-400 focus:outline-none sm:text-right" />
            </div>
          </div>

          <button onclick="deleteLeader('${leader.id}')"
            title="Permanently Delete Leader Data &amp; Close Link"
            class="app-tap w-10 h-10 rounded-xl bg-red-500/10 hover:bg-red-600 text-red-400 hover:text-white border border-red-500/30 flex items-center justify-center transition shrink-0">
            <i class="fa-solid fa-trash-can text-sm"></i>
          </button>
        </div>
      </div>

      ${
        isDeleted
          ? `
        <div class="px-4 sm:px-5 py-4 bg-red-950/30 flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-2.5 text-xs text-red-200">
            <i class="fa-solid fa-link-slash text-red-400 text-base"></i>
            <span><strong>Deleted:</strong> All data (PNG Frames, Bill, Name, Phone, Address) for this leader has been removed from Drive and the <code class="font-mono text-cyan-300">?leader=${escapeHtml(leader.id)}</code> link is disabled.</span>
          </div>
          <button onclick="reactivateLeaderSlot('${leader.id}')"
            class="px-3.5 py-2 rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-xs font-extrabold transition shadow-xs shrink-0">
            <i class="fa-solid fa-rotate-left mr-1"></i> Reuse Slot #${leader.number}
          </button>
        </div>
      `
          : `
      <!-- BASIC PERSONAL DETAILS FORM (Name, Phone No., Address, Portal Password) -->
      <div class="px-4 sm:px-5 py-3 bg-slate-900/50 border-b border-slate-800 space-y-2.5">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-wrap items-center gap-2">
            <span class="text-[11px] font-bold uppercase tracking-wider text-cyan-300 flex items-center gap-1.5">
              <i class="fa-solid fa-address-card"></i>
              <span>Personal Details Form</span>
            </span>
            <span data-leader-lock-badge="${leader.id}" class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${leader.portalPassword || leader.portalPasswordHash ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-300" : "bg-amber-500/15 border-amber-500/30 text-amber-300"}">
              ${leader.portalPassword || leader.portalPasswordHash ? '<i class="fa-solid fa-shield-halved mr-1"></i>Password Locked' : '<i class="fa-solid fa-unlock mr-1"></i>No Password Set'}
            </span>
          </div>
          <button type="button" onclick="saveLeaderDetails('${leader.id}')"
            class="app-tap px-3 py-1 rounded-lg bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-[11px] font-extrabold transition shadow-xs shrink-0">
            <i class="fa-solid fa-floppy-disk mr-1"></i> Save Details &amp; Password
          </button>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
          <div>
            <label class="block text-[10px] font-semibold text-slate-400 mb-0.5">Full Name</label>
            <input type="text"
              data-leader-sync="${leader.id}:name"
              value="${escapeHtml(leader.name)}"
              oninput="updateLeaderPersonalField('${leader.id}', 'name', this.value, this)"
              onchange="updateLeaderField('${leader.id}', 'name', this.value)"
              placeholder="Leader Full Name"
              class="w-full px-2.5 py-1.5 rounded-lg bg-slate-950/90 border border-slate-700 focus:border-cyan-400 text-xs text-white placeholder-slate-500 outline-none" />
          </div>
          <div>
            <label class="block text-[10px] font-semibold text-slate-400 mb-0.5">Phone No.</label>
            <input type="tel"
              data-leader-sync="${leader.id}:phone"
              value="${escapeHtml(leader.phone)}"
              oninput="updateLeaderPersonalField('${leader.id}', 'phone', this.value, this)"
              onchange="updateLeaderField('${leader.id}', 'phone', this.value)"
              placeholder="Mobile / WhatsApp No."
              class="w-full px-2.5 py-1.5 rounded-lg bg-slate-950/90 border border-slate-700 focus:border-cyan-400 text-xs font-mono text-white placeholder-slate-500 outline-none" />
          </div>
          <div>
            <label class="block text-[10px] font-semibold text-slate-400 mb-0.5">Address</label>
            <input type="text"
              data-leader-sync="${leader.id}:address"
              value="${escapeHtml(leader.address || "")}"
              oninput="updateLeaderPersonalField('${leader.id}', 'address', this.value, this)"
              onchange="updateLeaderField('${leader.id}', 'address', this.value)"
              placeholder="Village / Ward, City, District..."
              class="w-full px-2.5 py-1.5 rounded-lg bg-slate-950/90 border border-slate-700 focus:border-cyan-400 text-xs text-white placeholder-slate-500 outline-none" />
          </div>
          <div>
            <label class="block text-[10px] font-semibold text-slate-400 mb-0.5">Portal Password (Link Lock)</label>
            <div class="flex items-center gap-1">
              <div class="relative flex-1 min-w-0">
                <input type="password"
                  id="leader-pw-${leader.id}"
                  data-leader-sync="${leader.id}:portalPassword"
                  value="${escapeHtml(leader.portalPassword || "")}"
                  oninput="updateLeaderPersonalField('${leader.id}', 'portalPassword', this.value, this)"
                  placeholder="Set link password..."
                  autocomplete="new-password"
                  class="w-full pl-2.5 pr-7 py-1.5 rounded-lg bg-slate-950/90 border border-slate-700 focus:border-cyan-400 text-xs font-mono text-emerald-300 placeholder-slate-500 outline-none" />
                <button type="button" onclick="toggleLeaderCardPassword('${leader.id}')" title="Show/Hide Password"
                  class="absolute right-1.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-cyan-300 text-xs p-0.5">
                  <i id="leader-pw-eye-${leader.id}" class="fa-regular fa-eye"></i>
                </button>
              </div>
              <button type="button" onclick="generateLeaderPortalPassword('${leader.id}')" title="Generate Secure 6-Digit PIN"
                class="app-tap px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[10px] font-bold text-cyan-300 shrink-0">
                Auto
              </button>
            </div>
          </div>
        </div>
      </div>

      <!-- DEDICATED BILL UPLOAD & PDF CUSTOMIZER BOX -->
      <div class="px-4 sm:px-5 py-3 bg-slate-900/70 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-2.5 min-w-0">
          <div class="w-8 h-8 rounded-lg ${hasGeneratedBillPdf(leader) ? "bg-emerald-500/15 border border-emerald-500/30 text-emerald-300" : "bg-amber-500/15 border border-amber-500/30 text-amber-300"} flex items-center justify-center shrink-0">
            <i class="fa-solid ${hasGeneratedBillPdf(leader) ? "fa-file-pdf" : "fa-file-invoice-dollar"}"></i>
          </div>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-1.5">
              <span class="text-xs font-bold text-slate-100">Leader Bill Box</span>
              ${hasGeneratedBillPdf(leader) ? `<span class="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px] font-bold">PDF READY</span>` : ""}
              ${
                hasGeneratedBillPdf(leader)
                  ? `<span class="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 text-[10px] font-mono font-bold">Rs. ${escapeHtml(String(leader.billMeta.total))} • ${escapeHtml(leader.billMeta.status || "PAID")}</span>`
                  : `<span class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300 text-[10px] font-mono font-bold">Rs. 0 • NOT GENERATED</span>`
              }
            </div>
            <span class="text-[11px] text-slate-400 block truncate max-w-[260px] sm:max-w-xs">
              ${
                hasGeneratedBillPdf(leader)
                  ? escapeHtml(
                      `${leader.billMeta.service ? leader.billMeta.service + " • " : ""}${leader.bill.name}`,
                    )
                  : leader.bill
                    ? escapeHtml(`${leader.bill.name} (Not generated — Bill: Rs. 0)`)
                    : "Bill: Rs. 0 — Fill package & generate official PDF bill"
              }
            </span>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          ${
            leader.bill
              ? billReady
                ? `
              <a href="${billHref}" download="${escapeHtml(leader.bill.name)}"
                class="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-extrabold transition">
                <i class="fa-solid fa-download mr-1"></i> ${billIsPdf ? "Download PDF" : "View Bill"}
              </a>
              <button onclick="removeLeaderBill('${leader.id}')"
                class="px-2.5 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-600 text-red-300 hover:text-white border border-red-500/30 text-xs font-semibold transition">
                <i class="fa-solid fa-xmark"></i> Remove
              </button>
            `
                : `
              <span class="px-2.5 py-1 rounded-lg bg-sky-500/15 border border-sky-500/30 text-sky-300 text-xs font-semibold">
                <i class="fa-solid fa-rotate fa-spin mr-1"></i> Loading Bill...
              </span>
            `
              : ""
          }
          <button onclick="openBillCustomizerModal('${leader.id}')"
            class="app-tap px-3 py-1.5 rounded-lg bg-gradient-to-r from-amber-400 to-cyan-400 hover:from-amber-300 hover:to-cyan-300 text-slate-950 text-xs font-extrabold transition shadow-xs">
            <i class="fa-solid fa-file-pdf mr-1"></i> Customize &amp; Send PDF
          </button>
          <label class="cursor-pointer px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-semibold transition shadow-xs">
            <i class="fa-solid fa-upload mr-1 text-cyan-400"></i> ${leader.bill ? "Replace" : "Upload Bill"}
            <input type="file" accept="image/*,.pdf" class="hidden" onchange="handleLeaderBillUpload(event, '${leader.id}')" />
          </label>
        </div>
      </div>

      <!-- BOTH PNG FRAMES QUICK ACTION BAR (Upload & Download Both Together) -->
      <div class="px-3.5 sm:px-5 pt-3.5 pb-1 bg-navy-900/40 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <span class="text-xs font-bold text-slate-200 flex items-center gap-1.5">
          <i class="fa-solid fa-images text-cyan-400"></i> PNG Frame 1 &amp; Frame 2
        </span>
        <div class="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2 w-full sm:w-auto">
          <label class="col-span-2 sm:col-span-1 app-tap cursor-pointer inline-flex items-center justify-center gap-1.5 px-3 py-2 sm:py-1.5 rounded-xl sm:rounded-lg bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-xs font-extrabold transition shadow-xs">
            <i class="fa-solid fa-cloud-arrow-up"></i>
            <span>Upload Both (1 &amp; 2)</span>
            <input type="file" accept="image/png,image/*" multiple class="hidden" onchange="handleLeaderBothPngUpload(event, '${leader.id}')" />
          </label>
          <button type="button" onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 1, enhance: false })"
            class="app-tap inline-flex items-center justify-center gap-1.5 px-3 py-2 sm:py-1.5 rounded-xl sm:rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-bold transition">
            <i class="fa-solid fa-download text-cyan-400"></i>
            <span>Normal Both</span>
          </button>
          <button type="button" onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 'hq', enhance: true })"
            class="app-tap inline-flex items-center justify-center gap-1.5 px-3 py-2 sm:py-1.5 rounded-xl sm:rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs font-extrabold transition shadow-xs">
            <i class="fa-solid fa-gem"></i>
            <span>Highest Both</span>
          </button>
        </div>
      </div>

      <!-- 2 PNG FRAME SECTIONS (PNG Frame 1 & PNG Frame 2) -->
      <div class="p-3.5 sm:p-5 grid grid-cols-1 sm:grid-cols-2 gap-4 sm:gap-6 bg-navy-950/40">
        ${renderPngFrameCard(leader, "png1", "PNG Frame 1", activePosterSrc, totalSlides)}
        ${renderPngFrameCard(leader, "png2", "PNG Frame 2", activePosterSrc, totalSlides)}
      </div>

      <!-- LEADER DAILY REELS STUDIO (MP4 • SAME 4:5 SIZE) -->
      ${renderLeaderReelSection(leader, activePosterSrc)}

      <!-- PERMANENT DAILY SHARE LINK FOOTER -->
      <div class="px-4 sm:px-5 py-3 bg-slate-900/80 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div class="text-[11px] text-slate-400 flex items-center gap-1.5">
          <i class="fa-solid fa-lock text-emerald-400"></i>
          <span>Permanent daily-locked link (<code class="font-mono text-cyan-300">?leader=${escapeHtml(leader.id)}</code>) — shows current live date only</span>
        </div>

        <button onclick="openShareModal('${leader.id}')"
          class="w-full sm:w-auto flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-xs sm:text-sm font-extrabold shadow-md shadow-cyan-500/15 transition">
          <i class="fa-solid fa-share-nodes"></i>
          <span>Share Link</span>
        </button>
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
  const posters = getStrictlyCurrentDatePosters();
  const activePoster = posters[slideIndex % posters.length];
  const activePosterSrc = getRenderSrc(activePoster.dataUrl);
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

  const posters = getStrictlyCurrentDatePosters();
  const activePoster = posters[slideIndex % posters.length];
  const activePosterSrc = getRenderSrc(activePoster.dataUrl);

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
    const firstHtml = appState.leaders
      .slice(startIdx, firstEnd)
      .map((l) => buildLeaderCardHtml(l, activePosterSrc, posters.length))
      .join("");
    if (startIdx === 0) {
      container.innerHTML = firstHtml;
    } else {
      container.insertAdjacentHTML("beforeend", firstHtml);
    }
  }
  updateLeaderBatchControls(firstEnd, total);

  if (firstEnd < limit) {
    let cursor = firstEnd;
    const renderNextChunk = () => {
      const latestPosters = getStrictlyCurrentDatePosters();
      const latestSrc = getRenderSrc(
        latestPosters[slideIndex % latestPosters.length].dataUrl,
      );
      const nextEnd = Math.min(limit, cursor + CHUNK_RENDER_SIZE);
      const chunkHtml = appState.leaders
        .slice(cursor, nextEnd)
        .map((l) => buildLeaderCardHtml(l, latestSrc, latestPosters.length))
        .join("");
      container.insertAdjacentHTML("beforeend", chunkHtml);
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
) {
  const pngData = leader[slotKey];
  const pngReady = isLoadedAssetValue(pngData);
  const pngPending =
    pngData === "__ASSET_REF__" || pngData === "__LOCAL_ASSET__";
  const pngSrc = pngReady ? getRenderSrc(pngData) : "";
  const navHiddenClass = totalSlides > 1 ? "" : "hidden";
  return `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/70 p-3 flex flex-col">
      <div class="flex items-center justify-between mb-2.5">
        <span class="text-xs font-extrabold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
          <span class="w-2 h-2 rounded-full ${pngReady ? "bg-emerald-400" : pngPending ? "bg-sky-400 animate-pulse" : "bg-cyan-400"}"></span>
          ${frameLabel}
        </span>
        <div class="flex items-center gap-1.5">
          <span class="slide-counter-badge px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-cyan-300 text-[10px] font-bold">
            ${(slideIndex % totalSlides) + 1}/${totalSlides}
          </span>
          ${
            pngReady || pngPending
              ? `
            <button onclick="removeLeaderPng('${leader.id}', '${slotKey}')"
              title="Remove PNG"
              class="px-2 py-1 rounded-lg bg-red-500/15 hover:bg-red-600 border border-red-500/30 text-red-300 hover:text-white text-[11px] font-bold transition">
              <i class="fa-solid fa-trash-can mr-0.5"></i> Remove PNG
            </button>
          `
              : ""
          }
        </div>
      </div>

      <div class="relative w-full max-w-[320px] mx-auto aspect-4-5 rounded-xl overflow-hidden bg-slate-950 shadow-inner border border-slate-700 select-none">
        <img src="${activePosterSrc}" loading="lazy" decoding="async" alt="Today's Poster" class="live-today-poster-img absolute inset-0 w-full h-full object-cover transition-opacity duration-500" />
        ${
          pngReady
            ? `<img src="${pngSrc}" loading="lazy" decoding="async" alt="${frameLabel}" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
            : pngPending
              ? `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-sky-950/90 text-white p-2.5 text-center border border-sky-400/30">
                 <p class="text-[11px] font-bold text-sky-200"><i class="fa-solid fa-rotate fa-spin mr-1"></i> Loading ${frameLabel} from Drive...</p>
               </div>`
              : `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-slate-950/85 text-white p-2.5 text-center border border-cyan-500/30">
                 <p class="text-[11px] font-bold text-cyan-300">${frameLabel} Empty</p>
                 <p class="text-[10px] text-slate-300">Upload PNG or paste Drive link below</p>
               </div>`
        }
        <button onclick="manualSlidePoster(-1)" title="Previous Poster" class="slide-nav-btn ${navHiddenClass} absolute left-2 top-1/2 -translate-y-1/2 z-20 w-7 h-7 rounded-full bg-black/60 hover:bg-black/80 text-white flex items-center justify-center text-xs">
          <i class="fa-solid fa-chevron-left"></i>
        </button>
        <button onclick="manualSlidePoster(1)" title="Next Poster" class="slide-nav-btn ${navHiddenClass} absolute right-2 top-1/2 -translate-y-1/2 z-20 w-7 h-7 rounded-full bg-black/60 hover:bg-black/80 text-white flex items-center justify-center text-xs">
          <i class="fa-solid fa-chevron-right"></i>
        </button>
      </div>

      <div class="mt-3 space-y-2">
        <label class="app-tap w-full cursor-pointer flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-semibold transition text-center">
          <i class="fa-solid fa-image text-cyan-400"></i>
          <span>${pngData ? "Change PNG" : "Upload PNG"}</span>
          <input type="file" accept="image/png,image/*" class="hidden" onchange="handleLeaderPngUpload(event, '${leader.id}', '${slotKey}')" />
        </label>

        <div class="grid grid-cols-2 gap-2">
          <button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 1, enhance: false })"
            class="app-tap py-2 px-3 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-bold transition flex items-center justify-center gap-1.5">
            <i class="fa-solid fa-download text-cyan-400"></i> Download Normal
          </button>
          <button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 'hq', enhance: true })"
            class="app-tap py-2 px-3 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs font-extrabold transition flex items-center justify-center gap-1.5 shadow-xs">
            <i class="fa-solid fa-gem"></i> Download Highest
          </button>
        </div>
      </div>

      <div class="mt-2 flex items-center gap-1.5">
        <input id="png-link-${leader.id}-${slotKey}" type="url" placeholder="Or paste Google Drive PNG link..." class="flex-1 px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 text-slate-100 placeholder-slate-500 text-[11px] outline-none focus:border-cyan-400" />
        <button onclick="setLeaderPngFromDriveLink('${leader.id}', '${slotKey}')" class="px-2.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-bold shrink-0">
          Link PNG
        </button>
      </div>
    </div>
  `;
}

function getLeaderReelSlotData(leader, slotKey = "reel1") {
  if (!leader) return null;
  if (slotKey === "reel1") return leader.reel1 || leader.reel || null;
  return leader[slotKey] || null;
}

function getLeaderReelPngKey(slotKey = "reel1") {
  return slotKey === "reel2" ? "reel2Png" : "reel1Png";
}

function getEffectiveReelVideoForSlot(
  leader,
  slotKey = "reel1",
  strictCurrentDateOnly = false,
) {
  const dedicated = getLeaderReelSlotData(leader, slotKey);
  if (dedicated && isLoadedAssetValue(dedicated.dataUrl)) {
    const dedicatedDate = strictCurrentDateOnly
      ? getLeaderAssetDate(leader, slotKey) || String(dedicated.dateKey || "")
      : "";
    if (!strictCurrentDateOnly || !dedicatedDate || dedicatedDate === liveTodayStr) {
      return { reel: dedicated, source: "leader" };
    }
  }
  const dateReels = getStrictlyCurrentDateReels();
  if (dateReels.length > 0) {
    const idx = slotKey === "reel2" && dateReels.length > 1 ? 1 : 0;
    return { reel: dateReels[idx] || dateReels[0], source: "date" };
  }
  return { reel: null, source: "none" };
}

function hasPlayableReel(leader, strictCurrentDateOnly = false) {
  return Boolean(
    getEffectiveReelVideoForSlot(leader, "reel1", strictCurrentDateOnly).reel ||
      getEffectiveReelVideoForSlot(leader, "reel2", strictCurrentDateOnly).reel ||
      getStrictlyCurrentDateReels().length > 0,
  );
}

function getSupportedMp4MimeType() {
  if (typeof MediaRecorder === "undefined" || !MediaRecorder.isTypeSupported) {
    return "";
  }
  const mp4Candidates = [
    "video/mp4;codecs=avc1.42E01E",
    "video/mp4;codecs=avc1",
    "video/mp4;codecs=h264",
    "video/mp4",
  ];
  return mp4Candidates.find((m) => MediaRecorder.isTypeSupported(m)) || "";
}

function renderReelFrameCard(leader, slotKey, frameLabel) {
  const pngProp = getLeaderReelPngKey(slotKey);
  const dedicatedReel = getLeaderReelSlotData(leader, slotKey);
  const eff = getEffectiveReelVideoForSlot(leader, slotKey);
  const activeVideo = eff.reel;
  const videoPending = Boolean(
    dedicatedReel &&
      (dedicatedReel.isAssetRef ||
        dedicatedReel.isLocalAsset ||
        dedicatedReel.dataUrl === "__ASSET_REF__"),
  );
  const videoReady = Boolean(activeVideo && isLoadedAssetValue(activeVideo.dataUrl));
  const videoSrc = videoReady ? getRenderSrc(activeVideo.dataUrl) : "";

  const pngData = leader[pngProp];
  const pngReady = isLoadedAssetValue(pngData);
  const pngPending =
    pngData === "__ASSET_REF__" || pngData === "__LOCAL_ASSET__";
  const pngSrc = pngReady ? getRenderSrc(pngData) : "";
  const isDedicatedVideo = Boolean(
    dedicatedReel && isLoadedAssetValue(dedicatedReel.dataUrl),
  );

  return `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/70 p-3 flex flex-col">
      <div class="flex items-center justify-between mb-2.5 gap-2">
        <span class="text-xs font-extrabold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
          <span class="w-2 h-2 rounded-full ${videoReady ? "bg-emerald-400" : videoPending ? "bg-sky-400 animate-pulse" : "bg-cyan-400"}"></span>
          ${frameLabel}
        </span>
        <div class="flex flex-wrap items-center gap-1">
          <span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-cyan-300 text-[10px] font-bold">
            4:5 MP4
          </span>
          ${
            isDedicatedVideo || videoPending
              ? `<button onclick="removeLeaderReelSlot('${leader.id}', '${slotKey}')" title="Remove MP4 Video"
                   class="px-2 py-0.5 rounded-lg bg-red-500/15 hover:bg-red-600 border border-red-500/30 text-red-300 hover:text-white text-[10px] font-bold transition">
                   <i class="fa-solid fa-trash-can mr-0.5"></i>MP4
                 </button>`
              : ""
          }
          ${
            pngReady || pngPending
              ? `<button onclick="removeLeaderReelPng('${leader.id}', '${slotKey}')" title="Remove Reel PNG Overlay"
                   class="px-2 py-0.5 rounded-lg bg-red-500/15 hover:bg-red-600 border border-red-500/30 text-red-300 hover:text-white text-[10px] font-bold transition">
                   <i class="fa-solid fa-trash-can mr-0.5"></i>PNG
                 </button>`
              : ""
          }
        </div>
      </div>

      <div class="relative w-full max-w-[320px] mx-auto aspect-4-5 rounded-xl overflow-hidden bg-slate-950 shadow-inner border border-slate-700 select-none">
        ${
          videoReady
            ? `<video id="leader-reel-video-${leader.id}-${slotKey}" src="${videoSrc}" controls playsinline loop preload="metadata" class="absolute inset-0 w-full h-full object-cover z-0"></video>
               <span class="pointer-events-none absolute top-2 left-2 px-2 py-0.5 rounded-md bg-slate-950/80 border border-emerald-500/35 text-emerald-300 text-[10px] font-bold uppercase z-20">
                 ${eff.source === "date" ? "Today 4:5 MP4" : "4:5 MP4"}${pngReady ? " + PNG" : ""}
               </span>`
            : `<div class="absolute inset-0 flex flex-col items-center justify-center p-4 text-center bg-slate-950/95">
                 <i class="fa-solid fa-film text-3xl text-cyan-400/50 mb-2"></i>
                 <p class="text-xs font-extrabold text-cyan-300 uppercase tracking-wide">${frameLabel}</p>
                 <p class="text-[11px] text-slate-400 mt-1">${videoPending ? "Loading MP4 Reel from Drive..." : "Upload 4:5 MP4 Video & PNG Overlay below"}</p>
               </div>`
        }
        ${
          pngReady
            ? `<img src="${pngSrc}" loading="lazy" decoding="async" alt="${frameLabel} PNG" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
            : pngPending
              ? `<div class="absolute inset-x-3 top-9 z-20 rounded-xl bg-sky-950/90 text-white p-2 text-center border border-sky-400/30 pointer-events-none">
                   <p class="text-[10px] font-bold text-sky-200"><i class="fa-solid fa-rotate fa-spin mr-1"></i> Loading Reel PNG...</p>
                 </div>`
              : ""
        }
      </div>

      <div class="mt-3 grid grid-cols-2 gap-2">
        <label class="app-tap cursor-pointer flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-semibold transition text-center">
          <i class="fa-solid fa-video text-cyan-400"></i>
          <span>${isDedicatedVideo ? "Change MP4" : "Upload MP4"}</span>
          <input type="file" accept="video/mp4,video/quicktime,video/*" class="hidden" onchange="handleLeaderReelSlotUpload(event, '${leader.id}', '${slotKey}')" />
        </label>

        <label class="app-tap cursor-pointer flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-cyan-500/40 text-cyan-200 text-xs font-semibold transition text-center">
          <i class="fa-solid fa-image text-emerald-400"></i>
          <span>${pngReady || pngPending ? "Change PNG" : "Upload PNG"}</span>
          <input type="file" accept="image/png,image/*" class="hidden" onchange="handleLeaderReelPngUpload(event, '${leader.id}', '${slotKey}')" />
        </label>
      </div>

      <div class="mt-2 grid grid-cols-2 gap-2">
        <button type="button" onclick="downloadLeaderReelSlotNormal('${leader.id}', '${slotKey}')"
          class="app-tap py-2 px-3 rounded-xl ${videoReady ? "bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white font-bold" : "bg-slate-900 text-slate-500 border border-slate-800 font-semibold"} text-xs transition flex items-center justify-center gap-1.5">
          <i class="fa-solid fa-download text-cyan-400"></i> Normal MP4
        </button>
        <button type="button" onclick="downloadLeaderReelSlotHQ('${leader.id}', '${slotKey}')"
          class="app-tap py-2 px-3 rounded-xl ${videoReady ? "bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-extrabold shadow-xs" : "bg-slate-900 text-slate-500 border border-slate-800 font-semibold"} text-xs transition flex items-center justify-center gap-1.5">
          <i class="fa-solid fa-gem"></i>
          <span>${pngReady && videoReady ? "Highest (Video+PNG)" : "Highest MP4"}</span>
        </button>
      </div>
      <p id="reel-dl-status-${leader.id}-${slotKey}" class="text-[10px] text-slate-400 text-center mt-1 truncate min-h-[14px]">
        ${
          videoReady
            ? `${escapeHtml(activeVideo.name || "Reel_4x5.mp4")}${pngReady ? " + PNG Overlay Ready" : ""}`
            : pngReady
              ? "PNG Overlay ready — upload MP4 video above"
              : "1080×1350 (4:5 Size) • Normal &amp; Highest MP4"
        }
      </p>

      <div class="mt-1.5 flex items-center gap-1.5">
        <input id="reel-link-${leader.id}-${slotKey}" type="url" placeholder="Or paste Google Drive / MP4 link..." class="flex-1 px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 text-slate-100 placeholder-slate-500 text-[11px] outline-none focus:border-cyan-400" />
        <button type="button" onclick="setLeaderReelSlotFromDriveLink('${leader.id}', '${slotKey}')" class="px-2.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-bold shrink-0">
          Link MP4
        </button>
      </div>
    </div>
  `;
}

function renderLeaderReelSection(leader) {
  const r1Ready = Boolean(getEffectiveReelVideoForSlot(leader, "reel1").reel);
  const r2Ready = Boolean(getEffectiveReelVideoForSlot(leader, "reel2").reel);
  const anyReady = r1Ready || r2Ready;

  return `
    <div class="px-3.5 sm:px-5 pt-3.5 pb-1 border-t border-slate-800 bg-navy-900/40 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs font-bold text-slate-200 flex items-center gap-1.5">
          <i class="fa-solid fa-film text-cyan-400"></i> MP4 Reel 1 &amp; Reel 2 (4:5 Size)
        </span>
        ${
          anyReady
            ? `<span class="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[10px] font-bold uppercase">MP4 READY • 1080×1350</span>`
            : `<span class="px-2 py-0.5 rounded-full bg-slate-800 border border-slate-700 text-slate-300 text-[10px] font-bold uppercase">4:5 REEL EMPTY</span>`
        }
      </div>
      <div class="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-1.5 w-full sm:w-auto">
        <label class="col-span-2 sm:col-span-1 app-tap cursor-pointer inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-xs font-extrabold transition shadow-xs">
          <i class="fa-solid fa-cloud-arrow-up"></i>
          <span>Upload Both MP4s (1 &amp; 2)</span>
          <input type="file" accept="video/mp4,video/quicktime,video/*" multiple class="hidden" onchange="handleLeaderBothReelUpload(event, '${leader.id}')" />
        </label>
        <button type="button" onclick="downloadBothLeaderReelsNormal('${leader.id}')"
          class="app-tap inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-bold transition">
          <i class="fa-solid fa-download text-cyan-400"></i>
          <span>Normal Both MP4</span>
        </button>
        <button type="button" onclick="downloadBothLeaderReelsHQ('${leader.id}')"
          class="app-tap inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs font-extrabold transition shadow-xs">
          <i class="fa-solid fa-gem"></i>
          <span>Highest Both MP4</span>
        </button>
      </div>
    </div>

    <div class="p-3.5 sm:p-5 grid grid-cols-1 sm:grid-cols-2 gap-4 sm:gap-6 bg-navy-950/40">
      ${renderReelFrameCard(leader, "reel1", "MP4 Reel 1 (4:5 Size)")}
      ${renderReelFrameCard(leader, "reel2", "MP4 Reel 2 (4:5 Size)")}
    </div>
  `;
}

async function handleLeaderReelSlotUpload(event, leaderId, slotKey = "reel1") {
  const file = event.target.files?.[0];
  if (!file) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  try {
    const dataUrl = await readFileAsDataURL(file);
    const nowTs = Date.now();
    const prevReel = getLeaderReelSlotData(leader, slotKey);
    const oldId = prevReel && prevReel.id;
    const rawName = String(file.name || `${slotKey}_4x5.mp4`);
    const safeFileName = rawName.toLowerCase().endsWith(".mp4")
      ? rawName
      : `${rawName.replace(/\.[^.]+$/, "")}.mp4`;

    const reelObj = {
      id: `${slotKey}_${leader.id}_${nowTs}`,
      name: safeFileName,
      type: file.type || "video/mp4",
      size: file.size || 0,
      width: 1080,
      height: 1350,
      dateKey: liveTodayStr,
      uploadedAt: nowTs,
      dataUrl,
    };
    leader[slotKey] = reelObj;
    if (slotKey === "reel1") leader.reel = reelObj;
    leader.updatedAt = nowTs;
    event.target.value = "";
    renderSingleLeaderCard(leader.id);
    renderSavedLibrary();
    if (activeClientLeaderId === leader.id) {
      enterClientSharedView(leader.id, { preserveScroll: true });
    }
    if (oldId) {
      await permanentlyDeleteAssetsFromCloudAndLocal([oldId]);
    } else {
      await saveStateToDB();
    }
    if (appState.gdriveUrl) {
      if (dataUrl.length <= 20000000) {
        syncNowToCloud(false);
      } else {
        showToast(
          "MP4 saved locally (> 20 MB; paste Google Drive MP4 link for cloud sync).",
          "info",
        );
      }
    }
    showToast(
      `Saved ${slotKey === "reel1" ? "MP4 Reel 1" : "MP4 Reel 2"} (${formatExportByteSize(file.size || 0)}) for #${leader.number}!`,
      "success",
    );
  } catch (err) {
    console.error("MP4 Reel upload failed:", err);
    event.target.value = "";
    showToast("Failed to read MP4 reel file. Please try again.", "error");
  }
}

async function handleLeaderBothReelUpload(event, leaderId) {
  const files = Array.from(event.target.files || []).slice(0, 2);
  if (!files.length) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  try {
    const dataUrls = await Promise.all(files.map(readFileAsDataURL));
    const nowTs = Date.now();
    const oldIds = [];
    const buildObj = (file, dataUrl, slot, idx) => {
      const prev = getLeaderReelSlotData(leader, slot);
      if (prev && prev.id) oldIds.push(prev.id);
      const rawName = String(file.name || `${slot}_4x5.mp4`);
      const safeName = rawName.toLowerCase().endsWith(".mp4")
        ? rawName
        : `${rawName.replace(/\.[^.]+$/, "")}.mp4`;
      return {
        id: `${slot}_${leader.id}_${nowTs + idx}`,
        name: safeName,
        type: file.type || "video/mp4",
        size: file.size || 0,
        width: 1080,
        height: 1350,
        dateKey: liveTodayStr,
        uploadedAt: nowTs + idx,
        dataUrl,
      };
    };
    if (dataUrls[0]) {
      const r1 = buildObj(files[0], dataUrls[0], "reel1", 0);
      leader.reel1 = r1;
      leader.reel = r1;
    }
    if (dataUrls[1]) {
      leader.reel2 = buildObj(files[1], dataUrls[1], "reel2", 1);
    }
    leader.updatedAt = nowTs;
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
    }
    if (appState.gdriveUrl) syncNowToCloud(false);
    showToast(
      files.length === 2
        ? `Saved MP4 Reel 1 & 2 together for #${leader.number}!`
        : `Saved MP4 Reel 1 for #${leader.number}!`,
      "success",
    );
  } catch (err) {
    console.error("Both MP4 upload failed:", err);
    event.target.value = "";
    showToast("Failed to save MP4 files.", "error");
  }
}

async function handleLeaderReelPngUpload(event, leaderId, slotKey = "reel1") {
  const file = event.target.files?.[0];
  if (!file) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const pngProp = getLeaderReelPngKey(slotKey);
  const pngIdProp = `${pngProp}Id`;
  const pngDateProp = `${pngProp}Date`;

  try {
    const oldId = leader[pngIdProp];
    const nowTs = Date.now();
    leader[pngProp] = await readFileAsDataURL(file);
    leader[pngIdProp] = `${pngProp}_${leader.id}_${nowTs}`;
    leader[pngDateProp] = liveTodayStr;
    leader.updatedAt = nowTs;
    event.target.value = "";
    renderSingleLeaderCard(leader.id);
    renderSavedLibrary();
    if (activeClientLeaderId === leader.id) {
      enterClientSharedView(leader.id, { preserveScroll: true });
    }
    if (oldId) {
      await permanentlyDeleteAssetsFromCloudAndLocal([oldId]);
    } else {
      await saveStateToDB();
      if (appState.gdriveUrl) syncNowToCloud(false);
    }
    showToast(
      `PNG Overlay added to ${slotKey === "reel1" ? "MP4 Reel 1" : "MP4 Reel 2"}!`,
      "success",
    );
  } catch (err) {
    console.error("Reel PNG upload failed:", err);
    event.target.value = "";
    showToast("Failed to read/save PNG overlay.", "error");
  }
}

function handleLeaderReelUpload(event, leaderId) {
  return handleLeaderReelSlotUpload(event, leaderId, "reel1");
}

function setLeaderReelSlotFromDriveLink(leaderId, slotKey = "reel1") {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  const input =
    document.getElementById(`reel-link-${leaderId}-${slotKey}`) ||
    document.getElementById(`reel-link-${leaderId}`);
  if (!leader || !input) return;
  const converted = normalizeReelVideoUrl(input.value);
  if (!converted) {
    showToast("Please paste a valid Google Drive or MP4 video link.", "error");
    return;
  }
  const nowTs = Date.now();
  const prev = getLeaderReelSlotData(leader, slotKey);
  const oldId = prev && prev.id;
  const safeLeaderName = String(leader.name || `Leader_${leader.number}`).replace(
    /[^a-z0-9]/gi,
    "_",
  );
  const reelObj = {
    id: `${slotKey}_${leader.id}_${nowTs}`,
    name: `OSCA_Reel_${safeLeaderName}_${slotKey}_${liveTodayStr}_4x5.mp4`,
    type: "video/mp4",
    width: 1080,
    height: 1350,
    dateKey: liveTodayStr,
    uploadedAt: nowTs,
    dataUrl: converted,
  };
  leader[slotKey] = reelObj;
  if (slotKey === "reel1") leader.reel = reelObj;
  leader.updatedAt = nowTs;
  input.value = "";
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (activeClientLeaderId === leader.id) {
    enterClientSharedView(leader.id, { preserveScroll: true });
  }
  if (oldId) {
    permanentlyDeleteAssetsFromCloudAndLocal([oldId]);
  } else {
    saveStateToDB();
    if (appState.gdriveUrl) syncNowToCloud(false);
  }
  showToast(
    `${slotKey === "reel1" ? "MP4 Reel 1" : "MP4 Reel 2"} link saved for #${leader.number}!`,
    "success",
  );
}

function setLeaderReelFromDriveLink(leaderId) {
  return setLeaderReelSlotFromDriveLink(leaderId, "reel1");
}

function removeLeaderReelSlot(leaderId, slotKey = "reel1") {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const prev = getLeaderReelSlotData(leader, slotKey);
  const oldId = prev && prev.id;
  leader[slotKey] = null;
  if (slotKey === "reel1") leader.reel = null;
  leader.updatedAt = Date.now();
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (activeClientLeaderId === leader.id) {
    enterClientSharedView(leader.id, { preserveScroll: true });
  }
  if (oldId) {
    permanentlyDeleteAssetsFromCloudAndLocal([oldId]);
  } else {
    saveStateToDB();
  }
  showToast(
    `${slotKey === "reel1" ? "MP4 Reel 1" : "MP4 Reel 2"} permanently deleted.`,
    "info",
  );
}

function removeLeaderReelPng(leaderId, slotKey = "reel1") {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const pngProp = getLeaderReelPngKey(slotKey);
  const pngIdProp = `${pngProp}Id`;
  const pngDateProp = `${pngProp}Date`;
  const oldId = leader[pngIdProp];
  leader[pngProp] = null;
  leader[pngIdProp] = null;
  leader[pngDateProp] = "";
  leader.updatedAt = Date.now();
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (activeClientLeaderId === leader.id) {
    enterClientSharedView(leader.id, { preserveScroll: true });
  }
  if (oldId) {
    permanentlyDeleteAssetsFromCloudAndLocal([oldId]);
  } else {
    saveStateToDB();
  }
  showToast("Reel PNG overlay deleted permanently.", "info");
}

function removeLeaderReel(leaderId) {
  return removeLeaderReelSlot(leaderId, "reel1");
}

async function exportBrandedReelMp4Blob(videoSrc, pngSrc, onProgress = null) {
  const mp4Mime = getSupportedMp4MimeType();
  const chosenMime =
    mp4Mime ||
    (typeof MediaRecorder !== "undefined" &&
    MediaRecorder.isTypeSupported("video/webm")
      ? "video/webm"
      : "");
  if (!chosenMime) {
    throw new Error("MP4 MediaRecorder not supported in this browser");
  }

  const REEL_W = 1080;
  const REEL_H = 1350;
  const canvas = document.createElement("canvas");
  canvas.width = REEL_W;
  canvas.height = REEL_H;
  const ctx = canvas.getContext("2d");

  const vid = document.createElement("video");
  vid.playsInline = true;
  vid.loop = false;
  if (videoSrc && /^https?:\/\//i.test(videoSrc)) {
    vid.crossOrigin = "anonymous";
  }
  vid.src = videoSrc;

  let pngImg = null;
  let audioCtx = null;
  let stream = null;
  let timerId = null;

  try {
    const [loadedPng] = await Promise.all([
      pngSrc ? loadImageElement(pngSrc).catch(() => null) : Promise.resolve(null),
      new Promise((resolve, reject) => {
        if (vid.readyState >= 2) return resolve();
        vid.addEventListener("canplay", resolve, { once: true });
        vid.addEventListener("loadeddata", resolve, { once: true });
        vid.addEventListener("error", () => reject(new Error("Video load failed")), { once: true });
        setTimeout(resolve, 4000);
      }),
    ]);
    pngImg = loadedPng;

    const canvasStream = canvas.captureStream(30);
    const tracks = [...canvasStream.getVideoTracks()];

    // Preserve audio track cleanly when possible without blasting device speakers
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (AudioCtx && (!/^https?:\/\//i.test(videoSrc))) {
        audioCtx = new AudioCtx();
        const srcNode = audioCtx.createMediaElementSource(vid);
        const dest = audioCtx.createMediaStreamDestination();
        srcNode.connect(dest);
        dest.stream.getAudioTracks().forEach((t) => tracks.push(t));
      }
    } catch (_) {}

    stream = new MediaStream(tracks);
    const recorder = new MediaRecorder(stream, {
      mimeType: chosenMime,
      videoBitsPerSecond: 8000000,
    });
    const chunks = [];
    recorder.ondataavailable = (ev) => {
      if (ev.data && ev.data.size > 0) chunks.push(ev.data);
    };

    const drawCompositeFrame = () => {
      ctx.fillStyle = "#070a12";
      ctx.fillRect(0, 0, REEL_W, REEL_H);
      const vw = vid.videoWidth || REEL_W;
      const vh = vid.videoHeight || REEL_H;
      const scale = Math.max(REEL_W / vw, REEL_H / vh);
      const dw = vw * scale;
      const dh = vh * scale;
      ctx.drawImage(vid, (REEL_W - dw) / 2, (REEL_H - dh) / 2, dw, dh);
      if (pngImg && pngImg.naturalWidth > 0) {
        const ps = Math.min(
          REEL_W / pngImg.naturalWidth,
          REEL_H / pngImg.naturalHeight,
        );
        const pw = pngImg.naturalWidth * ps;
        const ph = pngImg.naturalHeight * ps;
        ctx.drawImage(pngImg, (REEL_W - pw) / 2, (REEL_H - ph) / 2, pw, ph);
      }
    };

    vid.currentTime = 0;
    try {
      vid.muted = false;
      await vid.play();
    } catch (_) {
      vid.muted = true;
      await vid.play();
    }

    const dur =
      Number.isFinite(vid.duration) && vid.duration > 0
        ? Math.min(90, vid.duration)
        : 6;

    const blob = await new Promise((resolve, reject) => {
      const startMs = performance.now();
      const finishRecording = () => {
        if (timerId) {
          clearInterval(timerId);
          timerId = null;
        }
        try {
          vid.pause();
        } catch (_) {}
        if (recorder.state !== "inactive") recorder.stop();
      };
      recorder.onstop = () => {
        resolve(new Blob(chunks, { type: mp4Mime ? "video/mp4" : chosenMime }));
      };
      recorder.onerror = (err) => reject(err?.error || err);
      vid.onended = finishRecording;

      drawCompositeFrame();
      recorder.start(200);
      timerId = setInterval(() => {
        drawCompositeFrame();
        const cur = vid.currentTime || (performance.now() - startMs) / 1000;
        const pct = Math.min(100, Math.round((cur / dur) * 100));
        if (onProgress) onProgress(pct);
        if (vid.ended || cur >= dur - 0.04 || performance.now() - startMs > dur * 1000 + 2500) {
          finishRecording();
        }
      }, 33);
    });

    return blob;
  } finally {
    if (timerId) clearInterval(timerId);
    try {
      vid.pause();
      vid.removeAttribute("src");
    } catch (_) {}
    if (stream) {
      stream.getTracks().forEach((t) => t.stop());
    }
    if (audioCtx && audioCtx.close) {
      audioCtx.close().catch(() => {});
    }
    canvas.width = 0;
    canvas.height = 0;
  }
}

async function downloadClientDailyDateReelHQ(reelId, pngSlotKey = "reel1") {
  if (!activeClientLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeClientLeaderId);
  if (!leader) return;
  const reel = getStrictlyCurrentDateReels().find((r) => r.id === reelId);
  if (!reel || !isLoadedAssetValue(reel.dataUrl)) {
    showToast("MP4 Video is still loading. Please try again in a moment.", "info");
    return;
  }
  const pngProp = getLeaderReelPngKey(pngSlotKey);
  let rawPng = pngSlotKey === "raw" ? null : leader[pngProp];
  if (rawPng === "__ASSET_REF__" && leader[`${pngProp}Id`] && appState.gdriveUrl) {
    const fetched = await fetchDriveAsset(leader[`${pngProp}Id`]);
    if (fetched) {
      leader[pngProp] = fetched;
      rawPng = fetched;
    }
  }
  const hasOverlay = pngSlotKey !== "raw" && isLoadedAssetValue(rawPng);
  const safeName = String(leader.name || `Leader_${leader.number}`).replace(/[^a-z0-9]/gi, "_");
  const outName = `OSCA_HQ_${safeName}_Video_${liveTodayStr}_4x5.mp4`;
  const statusEl = document.getElementById(`client-daily-vid-status-${reelId}`);

  if (!hasOverlay) {
    const rawUrl = reel.dataUrl;
    if (typeof rawUrl === "string" && rawUrl.startsWith("data:")) {
      const bytes = dataUrlToUint8Array(rawUrl);
      triggerBlobDownload(new Blob([bytes], { type: reel.type || "video/mp4" }), reel.name || outName);
    } else {
      const a = document.createElement("a");
      a.href = rawUrl;
      a.download = reel.name || outName;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      document.body.appendChild(a);
      a.click();
      a.remove();
    }
    showToast(`Downloading High Quality MP4 Video: ${reel.name || outName}`, "success");
    return;
  }

  try {
    if (statusEl) statusEl.textContent = "Rendering HQ 4:5 MP4 + PNG... 0%";
    showToast("Exporting High Quality MP4 Video + PNG overlay...", "info");
    const outBlob = await exportBrandedReelMp4Blob(
      getRenderSrc(reel.dataUrl),
      getRenderSrc(rawPng),
      (pct) => {
        if (statusEl) statusEl.textContent = `Rendering HQ 4:5 MP4 + PNG... ${pct}%`;
      },
    );
    triggerBlobDownload(outBlob, outName);
    if (statusEl) statusEl.textContent = `Exported HQ MP4 (${formatExportByteSize(outBlob.size)})`;
    showToast(`High Quality MP4 Video + PNG downloaded (${formatExportByteSize(outBlob.size)})!`, "success");
  } catch (err) {
    console.error("Client daily video export failed:", err);
    if (statusEl) statusEl.textContent = "Downloading raw HQ MP4 video...";
    downloadClientDailyDateReelHQ(reelId, "raw");
  }
}

async function downloadLeaderReelSlotNormal(leaderId, slotKey = "reel1") {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const isClientCtx = activeClientLeaderId === leader.id || isLeaderDirectoryReadOnly;
  const eff = getEffectiveReelVideoForSlot(leader, slotKey, isClientCtx);
  const activeVideo = eff.reel;
  if (!activeVideo || !isLoadedAssetValue(activeVideo.dataUrl)) {
    showToast("No MP4 video uploaded for today yet.", "info");
    return;
  }
  const safeName = String(leader.name || `Leader_${leader.number}`).replace(/[^a-z0-9]/gi, "_");
  const outName = `OSCA_Normal_${safeName}_${slotKey}_${liveTodayStr}_4x5.mp4`;
  const rawUrl = activeVideo.dataUrl;
  if (typeof rawUrl === "string" && rawUrl.startsWith("data:")) {
    const bytes = dataUrlToUint8Array(rawUrl);
    triggerBlobDownload(new Blob([bytes], { type: activeVideo.type || "video/mp4" }), activeVideo.name || outName);
  } else {
    const link = document.createElement("a");
    link.href = rawUrl;
    link.download = activeVideo.name || outName;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    document.body.appendChild(link);
    link.click();
    link.remove();
  }
  showToast(`Downloading Normal MP4: ${activeVideo.name || outName}`, "success");
}

async function downloadLeaderReelSlotHQ(leaderId, slotKey = "reel1") {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const isClientCtx = activeClientLeaderId === leader.id || isLeaderDirectoryReadOnly;
  const eff = getEffectiveReelVideoForSlot(leader, slotKey, isClientCtx);
  const activeVideo = eff.reel;
  if (!activeVideo || !isLoadedAssetValue(activeVideo.dataUrl)) {
    const ded = getLeaderReelSlotData(leader, slotKey);
    showToast(
      ded && !isLoadedAssetValue(ded.dataUrl)
        ? "MP4 Reel is still loading from Google Drive. Please wait."
        : "Upload an MP4 video first in this Reel frame.",
      "info",
    );
    return;
  }

  const pngProp = getLeaderReelPngKey(slotKey);
  let rawPng = leader[pngProp];
  if (rawPng === "__ASSET_REF__" && leader[`${pngProp}Id`] && appState.gdriveUrl) {
    const fetched = await fetchDriveAsset(leader[`${pngProp}Id`]);
    if (fetched) {
      leader[pngProp] = fetched;
      rawPng = fetched;
    }
  }
  const hasPngOverlay = isLoadedAssetValue(rawPng);
  const safeName = String(leader.name || `Leader_${leader.number}`).replace(
    /[^a-z0-9]/gi,
    "_",
  );
  const outName = `OSCA_HQ_${safeName}_${slotKey}_${liveTodayStr}_4x5.mp4`;
  const statusEl =
    document.getElementById(`reel-dl-status-${leader.id}-${slotKey}`) ||
    document.getElementById(`client-reel-dl-status-${slotKey}`);

  // If no PNG overlay attached, download the native uploaded High Quality MP4 file directly
  if (!hasPngOverlay) {
    const rawUrl = activeVideo.dataUrl;
    if (typeof rawUrl === "string" && rawUrl.startsWith("data:")) {
      const bytes = dataUrlToUint8Array(rawUrl);
      const blob = new Blob([bytes], { type: activeVideo.type || "video/mp4" });
      triggerBlobDownload(blob, activeVideo.name || outName);
    } else {
      const link = document.createElement("a");
      link.href = rawUrl;
      link.download = activeVideo.name || outName;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      document.body.appendChild(link);
      link.click();
      link.remove();
    }
    showToast(`Downloading High Quality MP4: ${activeVideo.name || outName}`, "success");
    return;
  }

  // Video + PNG Overlay present: Composite into High Quality 1080x1350 MP4 (8 Mbps)
  try {
    if (statusEl) statusEl.textContent = "Rendering HQ 4:5 MP4 + PNG... 0%";
    showToast("Exporting High Quality MP4 + PNG overlay (1080×1350)...", "info");
    const vidSrc = getRenderSrc(activeVideo.dataUrl);
    const pngSrc = getRenderSrc(rawPng);
    const outBlob = await exportBrandedReelMp4Blob(vidSrc, pngSrc, (pct) => {
      if (statusEl) statusEl.textContent = `Rendering HQ 4:5 MP4 + PNG... ${pct}%`;
    });
    triggerBlobDownload(outBlob, outName);
    if (statusEl) {
      statusEl.textContent = `Exported HQ MP4 (${formatExportByteSize(outBlob.size)})`;
    }
    showToast(
      `High Quality MP4 + PNG downloaded (${formatExportByteSize(outBlob.size)})!`,
      "success",
    );
  } catch (err) {
    console.error("HQ MP4+PNG export error:", err);
    if (statusEl) statusEl.textContent = "Could not composite external video; downloading raw MP4.";
    const rawUrl = activeVideo.dataUrl;
    if (typeof rawUrl === "string" && rawUrl.startsWith("data:")) {
      const bytes = dataUrlToUint8Array(rawUrl);
      triggerBlobDownload(
        new Blob([bytes], { type: activeVideo.type || "video/mp4" }),
        outName,
      );
    } else {
      window.open(rawUrl, "_blank", "noopener,noreferrer");
    }
  }
}

async function downloadBothLeaderReelsNormal(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const slots = [];
  if (getEffectiveReelVideoForSlot(leader, "reel1").reel) slots.push("reel1");
  if (getEffectiveReelVideoForSlot(leader, "reel2").reel) slots.push("reel2");
  if (!slots.length) {
    showToast("Upload MP4 video in Reel 1 or Reel 2 first.", "info");
    return;
  }
  for (const s of slots) {
    await downloadLeaderReelSlotNormal(leaderId, s);
  }
}

async function downloadBothLeaderReelsHQ(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const slots = [];
  if (getEffectiveReelVideoForSlot(leader, "reel1").reel) slots.push("reel1");
  if (getEffectiveReelVideoForSlot(leader, "reel2").reel) slots.push("reel2");
  if (!slots.length) {
    showToast("Upload MP4 video in Reel 1 or Reel 2 first.", "info");
    return;
  }
  for (const s of slots) {
    await downloadLeaderReelSlotHQ(leaderId, s);
  }
}

function downloadLeaderReelMp4(leaderId) {
  return downloadLeaderReelSlotHQ(leaderId, "reel1");
}

function downloadClientReelMp4() {
  if (!activeClientLeaderId) return;
  return downloadLeaderReelSlotHQ(activeClientLeaderId, "reel1");
}

function downloadBothClientReelsNormal() {
  if (!activeClientLeaderId) return;
  return downloadBothLeaderReelsNormal(activeClientLeaderId);
}

function downloadBothClientReelsHQ() {
  if (!activeClientLeaderId) return;
  return downloadBothLeaderReelsHQ(activeClientLeaderId);
}

function scheduleCloudSync(silent = true, delayMs = 450) {
  if (!appState.gdriveUrl) return;
  if (fieldSyncDebounceTimer) clearTimeout(fieldSyncDebounceTimer);
  fieldSyncDebounceTimer = setTimeout(() => {
    fieldSyncDebounceTimer = null;
    syncNowToCloud(silent);
  }, delayMs);
}

function updateLeaderField(leaderId, field, value) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  leader[field] = value;
  leader.updatedAt = Date.now();
  saveStateToDB();
  scheduleCloudSync(true, 450);
}

function updateLeaderPersonalField(leaderId, field, value, sourceEl = null) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  if (field === "portalPassword") {
    const cleanPw = String(value || "").trim();
    leader.portalPassword = cleanPw;
    leader.portalPasswordHash = cleanPw ? sha256Hex(cleanPw) : "";
    const badge = document.querySelector(`[data-leader-lock-badge="${leaderId}"]`);
    if (badge) {
      badge.className = `px-2 py-0.5 rounded-full text-[10px] font-bold border ${
        leader.portalPasswordHash
          ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-300"
          : "bg-amber-500/15 border-amber-500/30 text-amber-300"
      }`;
      badge.innerHTML = leader.portalPasswordHash
        ? '<i class="fa-solid fa-shield-halved mr-1"></i>Password Locked'
        : '<i class="fa-solid fa-unlock mr-1"></i>No Password Set';
    }
  } else {
    leader[field] = value;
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
      if (nEl) nEl.textContent = value || `Leader #${leader.number}`;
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
  saveStateToDB();
  scheduleCloudSync(true, 450);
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
  const card = document.getElementById(`card-${leaderId}`);
  if (card) {
    const nameIn = card.querySelectorAll(`[data-leader-sync="${leaderId}:name"]`);
    const nameVal = String((nameIn[1] || nameIn[0])?.value || "").trim();
    const phoneIn = card.querySelectorAll(`[data-leader-sync="${leaderId}:phone"]`);
    const phoneVal = String((phoneIn[1] || phoneIn[0])?.value || "").trim();
    const addrIn = card.querySelector(`[data-leader-sync="${leaderId}:address"]`);
    const addrVal = String(addrIn?.value || "").trim();
    const pwIn = document.getElementById(`leader-pw-${leaderId}`);
    let pwVal = String(pwIn?.value || "").trim();
    if (!pwVal && !leader.portalPasswordHash) {
      pwVal = String(Math.floor(100000 + Math.random() * 900000));
      if (pwIn) pwIn.value = pwVal;
    }
    leader.name = nameVal || `Leader #${leader.number}`;
    leader.phone = phoneVal;
    leader.address = addrVal;
    if (pwVal) {
      leader.portalPassword = pwVal;
      leader.portalPasswordHash = sha256Hex(pwVal);
    }
  }
  leader.updatedAt = Date.now();
  await saveStateToDB();
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (appState.gdriveUrl) syncNowToCloud(false);
  showToast(
    `Saved #${leader.number} (${leader.name})${leader.portalPasswordHash ? " • Password Protected" : ""}!`,
    "success",
  );
}

function deleteLeader(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  showConfirm(
    `Delete Leader #${leader.number} Completely?`,
    `Delete ALL data for Leader #${leader.number} (${leader.name})? Name, phone, address, PNG Frame 1 & 2, bill, and Google Drive files will be permanently removed and link (?leader=${leader.id}) will be closed!`,
    async () => {
      const oldName = leader.name;
      const oldIds = [
        leader.png1Id,
        leader.png2Id,
        leader.reel1PngId,
        leader.reel2PngId,
        leader.bill && leader.bill.id,
        leader.reel && leader.reel.id,
        leader.reel1 && leader.reel1.id,
        leader.reel2 && leader.reel2.id,
      ].filter(Boolean);
      const nowTs = Date.now();
      wipeLeaderSlotAsDeleted(leader, nowTs);
      saveStateToDB();
      renderSingleLeaderCard(leader.id);
      renderSavedLibrary();
      if (activeClientLeaderId === leader.id) {
        enterClientSharedView(leader.id);
      }
      if (appState.gdriveUrl) {
        setSyncPillVisible(true, `Deleting #${leader.number} from Drive...`);
        try {
          if (remoteApiVersion >= 2) {
            await postToDriveWithRetry({
              action: "deleteLeaderCompletely",
              leaderId: leader.id,
              leaderNumber: leader.number,
              leaderName: oldName,
              assetIds: oldIds,
            });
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
              await postToDriveWithRetry({
                action: "deleteLeaderCompletely",
                leaderId: leader.id,
                leaderNumber: leader.number,
                leaderName: oldName,
                assetIds: oldIds,
              }).catch(() => {});
            }
          }
        } catch (err) {
          console.error(err);
        } finally {
          setSyncPillVisible(false);
        }
      }
      showToast(
        `Leader #${leader.number} deleted completely from Drive & link closed!`,
        "info",
      );
    },
  );
}

function reactivateLeaderSlot(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  if (!leader.name) leader.name = `Leader #${leader.number}`;
  leader.isDeleted = false;
  leader.deletedAt = 0;
  leader.updatedAt = Date.now();
  unmarkLeaderDeleted(leader.number);
  saveStateToDB();
  renderSingleLeaderCard(leader.id);
  if (appState.gdriveUrl) syncNowToCloud(true);
  showToast(
    `Slot #${leader.number} is now active for a new leader!`,
    "success",
  );
}

async function handleLeaderPngUpload(event, leaderId, slotKey) {
  const file = event.target.files?.[0];
  if (!file) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;

  try {
    const oldId = leader[`${slotKey}Id`];
    const nowTs = Date.now();
    leader[slotKey] = await readFileAsDataURL(file);
    leader[`${slotKey}Id`] = `${slotKey}_${leader.id}_${nowTs}`;
    leader[`${slotKey}Date`] = liveTodayStr;
    leader.updatedAt = nowTs;
    event.target.value = "";
    renderSingleLeaderCard(leader.id);
    renderSavedLibrary();
    if (activeClientLeaderId === leader.id) {
      enterClientSharedView(leader.id, { preserveScroll: true });
    }
    if (oldId) {
      await permanentlyDeleteAssetsFromCloudAndLocal([oldId]);
    } else {
      await saveStateToDB();
      if (appState.gdriveUrl) syncNowToCloud(false);
    }
    showToast(
      `Saved ${slotKey === "png1" ? "PNG Frame 1" : "PNG Frame 2"} for #${leader.number}!`,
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

  try {
    const dataUrls = await Promise.all(files.map(readFileAsDataURL));
    const nowTs = Date.now();
    const oldIds = [];

    if (dataUrls[0]) {
      if (leader.png1Id) oldIds.push(leader.png1Id);
      leader.png1 = dataUrls[0];
      leader.png1Id = `png1_${leader.id}_${nowTs}`;
      leader.png1Date = liveTodayStr;
    }
    if (dataUrls[1]) {
      if (leader.png2Id) oldIds.push(leader.png2Id);
      leader.png2 = dataUrls[1];
      leader.png2Id = `png2_${leader.id}_${nowTs + 1}`;
      leader.png2Date = liveTodayStr;
    }
    leader.updatedAt = nowTs;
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
    }
    if (appState.gdriveUrl) syncNowToCloud(false);
    showToast(
      files.length === 2
        ? `Saved PNG Frame 1 & 2 together for #${leader.number}!`
        : `Saved PNG Frame 1 for #${leader.number}!`,
      "success",
    );
  } catch (err) {
    console.error(err);
    event.target.value = "";
    showToast("Failed to read/save PNG files. Please try again.", "error");
  }
}

function setLeaderPngFromDriveLink(leaderId, slotKey) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  const input = document.getElementById(`png-link-${leaderId}-${slotKey}`);
  if (!leader || !input) return;
  const converted = normalizeImageUrl(input.value);
  if (!converted) {
    showToast("Please paste a valid Google Drive PNG link.", "error");
    return;
  }
  const oldId = leader[`${slotKey}Id`];
  const nowTs = Date.now();
  leader[slotKey] = converted;
  leader[`${slotKey}Id`] = `${slotKey}_${leader.id}_${nowTs}`;
  leader[`${slotKey}Date`] = liveTodayStr;
  leader.updatedAt = nowTs;
  input.value = "";
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (activeClientLeaderId === leader.id) {
    enterClientSharedView(leader.id, { preserveScroll: true });
  }
  if (oldId) {
    permanentlyDeleteAssetsFromCloudAndLocal([oldId]);
  } else {
    saveStateToDB();
    if (appState.gdriveUrl) syncNowToCloud(false);
  }
  showToast(`Google Drive PNG linked for #${leader.number}!`, "success");
}

function removeLeaderPng(leaderId, slotKey) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const oldId = leader[`${slotKey}Id`];
  leader[slotKey] = null;
  leader[`${slotKey}Id`] = null;
  leader[`${slotKey}Date`] = "";
  leader.updatedAt = Date.now();
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (activeClientLeaderId === leader.id) {
    enterClientSharedView(leader.id, { preserveScroll: true });
  }
  if (oldId) {
    permanentlyDeleteAssetsFromCloudAndLocal([oldId]);
  } else {
    saveStateToDB();
  }
  showToast(
    `Removed ${slotKey === "png1" ? "PNG Frame 1" : "PNG Frame 2"} permanently.`,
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
  const binStr = atob(b64);
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) {
    bytes[i] = binStr.charCodeAt(i);
  }
  return bytes;
}

function drawCanvasTextWrapped(ctx, text, x, y, maxW, lineHeight, maxLines = 4) {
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
  if (s.includes("single") && s.includes("poster") && s.includes("reel")) {
    return "Single Poster & Reel";
  }
  if (s.includes("single") && s.includes("poster")) {
    return "Single 4:5 Poster";
  }
  if (s.includes("single") && s.includes("reel")) {
    return "Single 4:5 MP4 Reel";
  }
  if (s.includes("poster only")) {
    return "Monthly Posters Only";
  }
  if (s.includes("reel only")) {
    return "Monthly Reels Only";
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
    logoDataUrl ? loadImageElement(logoDataUrl).catch(() => null) : Promise.resolve(null),
    sigDataUrl ? loadImageElement(sigDataUrl).catch(() => null) : Promise.resolve(null),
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
    "Premier Graphic Studio • oscaindia.com • IG: @political_social_media_advisor",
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
  ctx.fillText(`Client: ${details.name || `Leader #${details.leaderNumber}`}`, 706, 316);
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
    "Political Social Media Daily Poster & Reel Monthly Package";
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
  ctx.fillText(balDue > 0 ? "Balance Due:" : "Net Total Paid:", 706, midY + 164);
  ctx.textAlign = "right";
  ctx.fillStyle = "#0096d6";
  ctx.fillText(
    balDue > 0 ? formatBillRs(balDue) : formatBillRs(details.paid || details.total),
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
    "1. High-Res 4:5 campaign posters & HQ MP4 reels delivered via OSCA Studio Portal.",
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
    "Thank you for choosing OSCA INDIA! Owner: Tanishq Sunil • Studio: Bhairo Kothi, Sitamarhi • IG: @political_social_media_advisor • WA: +91 6200177076",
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
    loadExternalCorsDataUrl(OSCA_OFFICIAL_SIGNATURE_LIGHT_URL).catch(() => null),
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
      "Political Social Media Daily Poster & Reel Monthly Package";
    const serviceDesc =
      details.desc ||
      "Monthly Political Social Media package with Daily 4:5 campaign posters, reels & dual PNG frame branding.";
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
        const logoFmt = logoDataUrl.startsWith("data:image/png") ? "PNG" : "JPEG";
        doc.addImage(logoDataUrl, logoFmt, 14, 5, 42, 24.6);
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
      "Premier Graphic Studio • oscaindia.com • IG: @political_social_media_advisor",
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
    doc.text(
      `Payment: ${payStatus} • Online UPI (6200177076@ptsbi)`,
      14,
      69,
    );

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
    doc.text("• Hotline & WhatsApp: +91 6200177076 / 7321066208", 18, yBase + 22);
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
      "1. High-Res 4:5 campaign posters & HQ MP4 reels delivered via OSCA Studio Portal.",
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
      "Thank you for choosing OSCA INDIA! Owner: Tanishq Sunil • Studio: Bhairo Kothi, Sitamarhi • IG: @political_social_media_advisor • WA: +91 6200177076",
      105,
      293,
      { align: "center" },
    );

    // 7. Optional Page 2: Attached Reference Bill Image
    if (details.photoDataUrl && details.photoDataUrl.startsWith("data:image/")) {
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
          doc.text(
            `ATTACHED BILL REFERENCE — Invoice #${invoiceNo}`,
            14,
            11,
          );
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
  "Political Social Media Daily Poster & Reel Monthly Package";
const BILL_PACKAGE_PRESETS = {
  "Political Social Media Daily Poster & Reel Monthly Package":
    "Monthly Political Social Media package with Daily 4:5 campaign posters, custom reels editing, dual PNG frame branding & WhatsApp delivery support.",
  "Political Social Media & Daily Poster Package":
    "Daily 4:5 campaign posters, dual PNG frame branding & permanent link access.",
  "Political Social Media & Daily Reel Monthly Package":
    "Monthly political video reels creation, branding overlays, thumbnail graphics & social distribution support.",
  "Poster Only Monthly Package":
    "Monthly campaign package for Daily 4:5 Posters only with dual PNG frame branding & permanent portal link access.",
  "Reel Only Monthly Package":
    "Monthly campaign package for Daily 4:5 MP4 Reels only with PNG frame overlay & High Quality MP4 download access.",
  "Single Poster & Reel Package":
    "Single 4:5 custom political poster + single 4:5 MP4 reel video together with PNG branding & High Quality download delivery.",
  "Single Poster":
    "Single custom 4:5 political campaign poster (1080×1350) with PNG frame branding & High Quality delivery.",
  "Single Reel":
    "Single custom 4:5 political MP4 reel video (1080×1350) with PNG frame overlay & High Quality MP4 export.",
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
    String(leader.bill.name || "").toLowerCase().endsWith(".pdf") ||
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
  document.getElementById("bill-modal-title").textContent =
    `Customize PDF Bill — #${leader.number} ${leader.name || ""}`;
  document.getElementById("bill-cust-name").value =
    leader.name || `Leader #${leader.number}`;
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
    meta.notes ||
    "Thank you for trusting OSCA INDIA. Support: +91 7321066208";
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
      const waBillMsg = buildLeaderShareMessage(leader, leaderLink, false, true);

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
          showToast("PDF Bill & Share Message sent directly to Leader!", "success");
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
      applyLeaderAssetToMemory(leader, "bill", leader.bill.id, fetched, leader.bill);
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
    triggerBlobDownload(new Blob([bytes], { type: mime }), leader.bill.name || "OSCA_Bill.pdf");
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
function loadImageElement(src) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    if (src && /^https?:\/\//i.test(src)) {
      img.crossOrigin = "anonymous";
    }
    img.onload = () => resolve(img);
    img.onerror = reject;
    img.src = src;
  });
}

async function loadExternalCorsDataUrl(url) {
  if (!url) return null;
  if (/^https?:\/\//i.test(url)) {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 6000);
    try {
      const res = await fetch(url, {
        mode: "cors",
        cache: "force-cache",
        signal: controller.signal,
      });
      clearTimeout(t);
      if (res.ok) {
        const blob = await res.blob();
        return await blobToDataUrl(blob);
      }
    } catch (_) {
      clearTimeout(t);
    }
  }
  return url;
}

async function loadExternalCorsImage(url) {
  if (!url) return null;
  const resolved = await loadExternalCorsDataUrl(url);
  return await loadImageElement(resolved || url);
}

function canvasToBlobAsync(canvas, mime = "image/png") {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error("Canvas toBlob failed"));
    }, mime);
  });
}

function triggerBlobDownload(blob, filename) {
  const blobUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.download = filename;
  link.href = blobUrl;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 10000);
}

function formatExportByteSize(bytes) {
  const mb = (Number(bytes) || 0) / (1024 * 1024);
  return mb >= 1
    ? `${mb.toFixed(2)} MB`
    : `${Math.max(1, Math.round((bytes || 0) / 1024))} KB`;
}

function getDownloadQualityLabel(scale = downloadQualityScale) {
  const mode = normalizeQualityMode(scale);
  return mode === "hq"
    ? "Highest Quality (Max 10 MB • 3240×4050)"
    : "Normal Quality (1080×1350 Standard HD)";
}

function syncDownloadQualityControlsUI() {
  const activeMode = normalizeQualityMode(downloadQualityScale);
  const specText = getDownloadQualityLabel(activeMode);
  document.querySelectorAll(".admin-quality-spec").forEach((el) => {
    el.textContent = specText;
  });
  document.querySelectorAll(".quality-scale-btn").forEach((btn) => {
    const btnMode = normalizeQualityMode(btn.getAttribute("data-quality-btn"));
    const active = btnMode === activeMode;
    btn.className = `quality-scale-btn app-tap px-3 py-1.5 rounded-xl sm:rounded-lg text-[11px] sm:text-xs font-bold border transition ${
      active
        ? "bg-emerald-500 text-slate-950 border-emerald-400 shadow-xs font-extrabold"
        : "bg-slate-900 text-slate-300 border-slate-700 hover:bg-slate-800"
    }`;
  });
}

function setDownloadQualityScale(scale) {
  const normalized = normalizeQualityMode(scale);
  downloadQualityScale = normalized;
  downloadEnhanceEnabled = normalized === "hq";
  localStorage.setItem("osca_download_quality_scale", String(normalized));
  localStorage.setItem("osca_download_enhance", downloadEnhanceEnabled ? "1" : "0");
  syncDownloadQualityControlsUI();
  showToast(`Download quality set to ${getDownloadQualityLabel()}`, "info");
}

function toggleDownloadEnhance() {
  setDownloadQualityScale(downloadQualityScale === "hq" ? 1 : "hq");
}

function computeSafeExportDimensions(
  baseImg,
  overlayImg,
  scaleMode = 2,
  maxWidthOverride = null,
) {
  const mode = normalizeQualityMode(scaleMode);
  const srcBaseW = (baseImg && (baseImg.naturalWidth || baseImg.width)) || 1080;
  const srcOverlayW =
    (overlayImg && (overlayImg.naturalWidth || overlayImg.width)) || 0;
  const maxNativeW = Math.max(srcBaseW, srcOverlayW, 1080);

  let targetW = mode === "hq" ? 3240 : 1080 * mode;
  if (mode === 1 && maxNativeW > targetW) {
    targetW = Math.min(maxNativeW, 1440);
  } else if (mode === 2 && maxNativeW > targetW) {
    targetW = Math.min(maxNativeW, 2700);
  }
  if (maxWidthOverride && maxWidthOverride > 0) {
    targetW = Math.min(targetW, maxWidthOverride);
  }

  // Keep within safe canvas memory limits across iOS WebKit (16.2 MP) and desktop browsers
  const ua = typeof navigator !== "undefined" ? navigator.userAgent || "" : "";
  const isAppleMobile = /iPhone|iPad|iPod/i.test(ua);
  const maxPixelArea = isAppleMobile ? 16200000 : 25000000;
  let targetH = Math.round(targetW * 1.25);
  if (targetW * targetH > maxPixelArea) {
    targetW = Math.floor(Math.sqrt(maxPixelArea / 1.25) / 4) * 4;
    targetH = Math.round(targetW * 1.25);
  }
  return { targetW, targetH, effectiveMode: mode };
}

function drawProgressiveUpscale(source, srcW, srcH, targetW, targetH) {
  let curW = Math.max(1, Math.round(srcW || targetW));
  let curH = Math.max(1, Math.round(srcH || targetH));
  let current = source;
  let currentIsTemp = false;

  // Step-up in <=1.75x increments to avoid single-pass bilinear blur
  while (curW * 1.75 < targetW || curH * 1.75 < targetH) {
    const nextW = Math.min(targetW, Math.round(curW * 1.75));
    const nextH = Math.min(targetH, Math.round(nextW * (targetH / targetW)));
    const stepCanvas = document.createElement("canvas");
    stepCanvas.width = nextW;
    stepCanvas.height = nextH;
    const stepCtx = stepCanvas.getContext("2d");
    stepCtx.imageSmoothingEnabled = true;
    stepCtx.imageSmoothingQuality = "high";
    stepCtx.drawImage(current, 0, 0, nextW, nextH);

    if (currentIsTemp) {
      current.width = 0;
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

  if (currentIsTemp) {
    current.width = 0;
    current.height = 0;
  }
  return outCanvas;
}

/**
 * Pure pixel-level Clarity, Luma Unsharp Mask & Vibrance enhancer.
 * Uses luminance-only edge sharpening + alpha masking so transparent PNG overlays
 * gain crisp typography & edges without dark halos or chroma noise.
 */
function enhancePixelBufferRGBA(data, width, height, options = {}) {
  const sharpness = options.sharpness !== undefined ? options.sharpness : 0.65;
  const contrast = options.contrast !== undefined ? options.contrast : 1.06;
  const vibrance = options.vibrance !== undefined ? options.vibrance : 1.06;
  const threshold = options.threshold !== undefined ? options.threshold : 3;
  const radius = Math.max(1, Math.min(4, Number(options.radius) || 2));
  const preserveAlpha = Boolean(options.preserveAlpha);

  const totalPixels = width * height;
  if (totalPixels < 9) return data;

  // 256-entry Contrast LUT centered at 128
  const lut = new Uint8ClampedArray(256);
  for (let i = 0; i < 256; i++) {
    const v = 128 + (i - 128) * contrast;
    lut[i] = v < 0 ? 0 : v > 255 ? 255 : (v + 0.5) | 0;
  }

  // Single-channel Luminance snapshot (4x less RAM than RGBA copy)
  const lum = new Uint8ClampedArray(totalPixels);
  for (let i = 0, p = 0; i < totalPixels; i++, p += 4) {
    const a = data[p + 3];
    if (preserveAlpha && a < 16) {
      lum[i] = 0;
      continue;
    }
    const r = lut[data[p]];
    const g = lut[data[p + 1]];
    const b = lut[data[p + 2]];
    let outR = r;
    let outG = g;
    let outB = b;

    const lVal = (77 * r + 150 * g + 29 * b) >> 8;
    if (vibrance > 1.001) {
      const maxC = r > g ? (r > b ? r : b) : g > b ? g : b;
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
    for (let y = 0; y < height; y++) {
      const row = y * width;
      let sum = lum[row] * radius;
      for (let k = 0; k <= radius; k++) {
        sum += lum[row + Math.min(width - 1, k)];
      }
      for (let x = 0; x < width; x++) {
        hBlur[row + x] = (sum * invWin + 0.5) | 0;
        const addX = Math.min(width - 1, x + radius + 1);
        const subX = Math.max(0, x - radius);
        sum += lum[row + addX] - lum[row + subX];
      }
    }
    // O(1) sliding window vertical pass + Luma Unsharp Mask composite
    for (let x = 0; x < width; x++) {
      let sum = hBlur[x] * radius;
      for (let k = 0; k <= radius; k++) {
        sum += hBlur[Math.min(height - 1, k) * width + x];
      }
      for (let y = 0; y < height; y++) {
        const idx = y * width + x;
        const blurL = (sum * invWin + 0.5) | 0;
        const diff = lum[idx] - blurL;
        if (diff > threshold || diff < -threshold) {
          let boost = Math.round(diff * sharpness);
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
    for (let y = 0; y < height; y++) {
      const row = y * width;
      for (let x = 0; x < width; x++) {
        const idx = row + x;
        const c = lum[idx];
        if (data[(idx << 2) + 3] < 24) {
          hBlur[idx] = c;
          continue;
        }
        let s = 0;
        for (let dx = -radius; dx <= radius; dx++) {
          const sx = x + dx < 0 ? 0 : x + dx >= width ? width - 1 : x + dx;
          const si = row + sx;
          s += data[(si << 2) + 3] < 24 ? c : lum[si];
        }
        hBlur[idx] = (s * invWin + 0.5) | 0;
      }
    }
    for (let y = 0; y < height; y++) {
      const row = y * width;
      for (let x = 0; x < width; x++) {
        const idx = row + x;
        const p = idx << 2;
        if (data[p + 3] < 24) continue;
        const mid = hBlur[idx];
        let s = 0;
        for (let dy = -radius; dy <= radius; dy++) {
          const sy = y + dy < 0 ? 0 : y + dy >= height ? height - 1 : y + dy;
          const si = sy * width + x;
          s += data[(si << 2) + 3] < 24 ? mid : hBlur[si];
        }
        const diff = lum[idx] - ((s * invWin + 0.5) | 0);
        if (diff > threshold || diff < -threshold) {
          let boost = Math.round(diff * sharpness);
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

function applyCanvasClarityEnhance(canvas, scaleMode = 2, isOverlayPng = false) {
  const w = canvas.width;
  const h = canvas.height;
  if (!w || !h) return;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return;

  const isHq = scaleMode === "hq" || Number(scaleMode) >= 3;
  const is2x = !isHq && Number(scaleMode) >= 2;
  const preset = isOverlayPng
    ? isHq
      ? { sharpness: 0.62, contrast: 1.04, vibrance: 1.03, threshold: 4, radius: 3, preserveAlpha: true }
      : is2x
        ? { sharpness: 0.52, contrast: 1.03, vibrance: 1.03, threshold: 4, radius: 2, preserveAlpha: true }
        : { sharpness: 0.35, contrast: 1.02, vibrance: 1.02, threshold: 5, radius: 1, preserveAlpha: true }
    : isHq
      ? { sharpness: 0.76, contrast: 1.07, vibrance: 1.08, threshold: 3, radius: 3, preserveAlpha: false }
      : is2x
        ? { sharpness: 0.65, contrast: 1.06, vibrance: 1.07, threshold: 3, radius: 2, preserveAlpha: false }
        : { sharpness: 0.42, contrast: 1.05, vibrance: 1.05, threshold: 4, radius: 1, preserveAlpha: false };

  const imgData = ctx.getImageData(0, 0, w, h);
  enhancePixelBufferRGBA(imgData.data, w, h, preset);
  ctx.putImageData(imgData, 0, 0);
}

async function renderCompositeExport(leader, slotKey, chosenPoster, opts = {}) {
  let rawOverlay = leader[slotKey];
  if (
    rawOverlay === "__ASSET_REF__" &&
    leader[`${slotKey}Id`] &&
    appState.gdriveUrl
  ) {
    const fetched = await fetchDriveAsset(leader[`${slotKey}Id`]);
    if (fetched) {
      leader[slotKey] = fetched;
      syncedAssetIds.add(leader[`${slotKey}Id`]);
      rawOverlay = fetched;
      saveStateToDB();
      renderSingleLeaderCard(leader.id);
    }
  }
  const baseSrc = getRenderSrc(chosenPoster.dataUrl);
  const overlaySrc = isLoadedAssetValue(rawOverlay)
    ? getRenderSrc(rawOverlay)
    : null;

  const [baseImg, overlayImg] = await Promise.all([
    loadImageElement(baseSrc),
    overlaySrc ? loadImageElement(overlaySrc) : Promise.resolve(null),
  ]);

  const requestedMode =
    opts.scale !== undefined
      ? normalizeQualityMode(opts.scale)
      : normalizeQualityMode(downloadQualityScale);
  const useEnhance =
    opts.enhance !== undefined ? Boolean(opts.enhance) : downloadEnhanceEnabled;

  const runRenderPass = async (modePass, maxWidthOverride = null) => {
    const { targetW, targetH } = computeSafeExportDimensions(
      baseImg,
      overlayImg,
      modePass,
      maxWidthOverride,
    );

    const baseCanvas = drawProgressiveUpscale(
      baseImg,
      baseImg.naturalWidth || 1080,
      baseImg.naturalHeight || 1350,
      targetW,
      targetH,
    );
    if (useEnhance) {
      applyCanvasClarityEnhance(baseCanvas, modePass, false);
    }

    let overlayCanvas = null;
    if (overlayImg) {
      overlayCanvas = drawProgressiveUpscale(
        overlayImg,
        overlayImg.naturalWidth || 1080,
        overlayImg.naturalHeight || 1350,
        targetW,
        targetH,
      );
      if (useEnhance) {
        applyCanvasClarityEnhance(overlayCanvas, modePass, true);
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

    if (overlayCanvas) {
      outCtx.drawImage(overlayCanvas, 0, 0, targetW, targetH);
      overlayCanvas.width = 0;
      overlayCanvas.height = 0;
    }

    try {
      const blob = await canvasToBlobAsync(outCanvas, "image/png");
      return {
        blob,
        width: targetW,
        height: targetH,
        scale: modePass,
        enhanced: useEnhance,
      };
    } finally {
      outCanvas.width = 0;
      outCanvas.height = 0;
    }
  };

  let result = null;
  try {
    result = await runRenderPass(requestedMode);
  } catch (err) {
    if (requestedMode === "hq") {
      result = await runRenderPass(2);
    } else {
      throw err;
    }
  }

  // Enforce strict 10 MB maximum file size ceiling while retaining highest possible crisp pixels
  if (result && result.blob && result.blob.size > MAX_EXPORT_IMAGE_BYTES) {
    const stepWidths = [2880, 2520, 2160, 1800, 1440, 1080].filter(
      (w) => w < result.width,
    );
    for (const w of stepWidths) {
      const candidate = await runRenderPass(requestedMode, w);
      result = candidate;
      if (candidate.blob.size <= MAX_EXPORT_IMAGE_BYTES) {
        break;
      }
    }
  }
  return result;
}

async function renderCompositeBlob(leader, slotKey, chosenPoster, opts = {}) {
  const res = await renderCompositeExport(leader, slotKey, chosenPoster, opts);
  return res.blob;
}

function buildExportFilename(leader, slotKey, posterIdx, exp) {
  const safeName = (leader.name || `Leader_${leader.number}`).replace(
    /[^a-z0-9]/gi,
    "_",
  );
  const modeTag = exp.scale === "hq" ? "HQ_10MB" : `${exp.scale}x`;
  const tag = `${modeTag}_${exp.height}p${exp.enhanced ? "_Enhanced" : ""}`;
  return `${safeName}_${liveTodayStr}_${slotKey}_p${posterIdx + 1}_${tag}.png`;
}

async function downloadCompositeHD(
  leaderId,
  slotKey,
  specificPosterIdx = null,
  options = {},
) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const posters = getStrictlyCurrentDatePosters();
  const idx =
    specificPosterIdx !== null
      ? specificPosterIdx
      : slideIndex % posters.length;
  const chosenPoster = posters[idx] || posters[0];
  const mode =
    options.scale !== undefined
      ? normalizeQualityMode(options.scale)
      : normalizeQualityMode(downloadQualityScale);
  const enhance =
    options.enhance !== undefined ? Boolean(options.enhance) : mode === "hq";

  try {
    showToast(
      `Preparing ${mode === "hq" ? "Highest Quality (Max 10 MB)" : "Normal Quality (1080×1350)"} PNG poster...`,
      "info",
    );
    const exp = await renderCompositeExport(leader, slotKey, chosenPoster, {
      scale: mode,
      enhance,
    });
    triggerBlobDownload(exp.blob, buildExportFilename(leader, slotKey, idx, exp));
    const sizeLabel = formatExportByteSize(exp.blob.size);
    showToast(
      `Downloaded ${exp.scale === "hq" ? "Highest Quality" : "Normal Quality"} (${exp.width}×${exp.height} • ${sizeLabel}) PNG!`,
      "success",
    );
  } catch (err) {
    console.error(err);
    showToast(
      "Cross-origin Drive image prevented canvas merge; opening direct image.",
      "info",
    );
    window.open(chosenPoster.dataUrl, "_blank");
  }
}

async function downloadBothLeaderFramesHD(
  leaderId,
  specificPosterIdx = null,
  options = {},
) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const posters = getStrictlyCurrentDatePosters();
  const idx =
    specificPosterIdx !== null
      ? specificPosterIdx
      : slideIndex % posters.length;
  const chosenPoster = posters[idx] || posters[0];
  const mode =
    options.scale !== undefined
      ? normalizeQualityMode(options.scale)
      : normalizeQualityMode(downloadQualityScale);
  const enhance =
    options.enhance !== undefined ? Boolean(options.enhance) : mode === "hq";

  const slots = [];
  if (leader.png1) slots.push("png1");
  if (leader.png2) slots.push("png2");
  if (slots.length === 0) slots.push("png1");

  try {
    showToast(
      `Preparing ${slots.length === 2 ? "Frame 1 & 2" : "Frame 1"} in ${mode === "hq" ? "Highest Quality (Max 10 MB)" : "Normal Quality (1080×1350)"}...`,
      "info",
    );
    const exportsList = await Promise.all(
      slots.map((slot) =>
        renderCompositeExport(leader, slot, chosenPoster, {
          scale: mode,
          enhance,
        }),
      ),
    );
    exportsList.forEach((exp, bIdx) => {
      const slot = slots[bIdx];
      const fname = buildExportFilename(leader, slot, idx, exp);
      if (bIdx === 0) {
        triggerBlobDownload(exp.blob, fname);
      } else {
        setTimeout(() => triggerBlobDownload(exp.blob, fname), 350 * bIdx);
      }
    });
    const firstExp = exportsList[0];
    const sizeLabel = formatExportByteSize(firstExp.blob.size);
    const modePrefix = firstExp.scale === "hq" ? "Highest Quality" : "Normal Quality";
    showToast(
      slots.length === 2
        ? `Downloaded both frames in ${modePrefix} (${firstExp.width}×${firstExp.height} • ${sizeLabel})!`
        : `Downloaded ${modePrefix} (${firstExp.width}×${firstExp.height} • ${sizeLabel}) PNG!`,
      "success",
    );
  } catch (err) {
    console.error(err);
    showToast(
      "Cross-origin Drive image prevented canvas merge; opening direct image.",
      "info",
    );
    window.open(chosenPoster.dataUrl, "_blank");
  }
}

function downloadBothClientFramesHD(options = {}) {
  if (!activeClientLeaderId) return;
  downloadBothLeaderFramesHD(activeClientLeaderId, null, options);
}

/*************************************************************************
 * 10. STICKY BOTTOM SEARCH BAR (AUTO-JUMP & HIGHLIGHT)
 *************************************************************************/
let searchMatches = [];

function handleBottomSearch(rawQuery) {
  const query = rawQuery.trim().toLowerCase();
  const dropdown = document.getElementById("search-results-dropdown");
  const clearBtn = document.getElementById("clear-search-btn");

  if (!query) {
    dropdown.classList.add("hidden");
    clearBtn.classList.add("hidden");
    searchMatches = [];
    return;
  }

  clearBtn.classList.remove("hidden");

  const numQuery = query.replace(/^#/, "");
  searchMatches = appState.leaders.filter((l) => {
    const nameMatch = (l.name || "").toLowerCase().includes(query);
    const phoneMatch = isLeaderDirectoryReadOnly
      ? false
      : (l.phone || "").toLowerCase().includes(query);
    const numberMatch =
      String(l.number) === numQuery || String(l.number).startsWith(numQuery);
    return nameMatch || phoneMatch || numberMatch;
  });

  if (searchMatches.length === 0) {
    dropdown.innerHTML = `<div class="p-3.5 text-xs text-slate-500 text-center">No leader found for "${escapeHtml(rawQuery)}"</div>`;
    dropdown.classList.remove("hidden");
    return;
  }

  if (!isLeaderDirectoryReadOnly) {
    const digitsOnly = query.replace(/\D/g, "");
    if (digitsOnly.length >= 10) {
      const phoneHit = searchMatches.find((l) =>
        (l.phone || "").replace(/\D/g, "").includes(digitsOnly),
      );
      if (phoneHit) {
        jumpToLeaderSection(phoneHit.id);
        return;
      }
    }
  }
  if (/^#?\d+$/.test(query)) {
    const exactNum = parseInt(numQuery, 10);
    const exactHit = searchMatches.find((l) => l.number === exactNum);
    if (exactHit && searchMatches.length === 1) {
      jumpToLeaderSection(exactHit.id);
      return;
    }
  }

  dropdown.innerHTML = searchMatches
    .slice(0, 15)
    .map(
      (l) => `
    <button onclick="jumpToLeaderSection('${l.id}')"
      class="w-full px-4 py-2.5 text-left hover:bg-cyan-500/15 flex items-center justify-between gap-3 transition">
      <div class="flex items-center gap-2.5 min-w-0">
        <span class="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-xs font-bold shrink-0">#${l.number}</span>
        <span class="font-bold text-xs sm:text-sm text-white truncate">${escapeHtml(l.name)}</span>
      </div>
      ${
        isLeaderDirectoryReadOnly
          ? `<span class="text-[11px] font-bold text-cyan-400 shrink-0">View</span>`
          : `<span class="text-xs font-mono text-slate-400 shrink-0">${escapeHtml(l.phone || "No Phone")}</span>`
      }
    </button>
  `,
    )
    .join("");
  dropdown.classList.remove("hidden");
}

function jumpToFirstSearchResult() {
  if (searchMatches.length > 0) {
    jumpToLeaderSection(searchMatches[0].id);
  } else {
    showToast("Enter a leader name, phone number, or #1..#500.", "info");
  }
}

function hydrateSingleLeaderOnDemand(leaderId) {
  if (!appState.gdriveUrl) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader || isLeaderMarkedDeleted(leader)) return;
  const delSet = new Set(appState.deletedAssetIds || []);
  const tasks = [];
  ["png1", "png2", "reel1Png", "reel2Png"].forEach((pk) => {
    const vid = leader[`${pk}Id`];
    if (vid && !delSet.has(vid) && !isLoadedAssetValue(leader[pk])) {
      tasks.push({ slot: pk, assetId: vid });
    }
  });
  ["reel1", "reel2"].forEach((rk) => {
    const rObj = getLeaderReelSlotData(leader, rk);
    if (rObj && rObj.id && !delSet.has(rObj.id) && !isLoadedAssetValue(rObj.dataUrl)) {
      tasks.push({ slot: rk, assetId: rObj.id, billMeta: rObj });
    }
  });
  if (
    leader.bill &&
    leader.bill.id &&
    !delSet.has(leader.bill.id) &&
    !isLoadedAssetValue(leader.bill.dataUrl)
  ) {
    tasks.push({
      slot: "bill",
      assetId: leader.bill.id,
      billMeta: leader.bill,
    });
  }
  if (!tasks.length) return;
  Promise.all(
    tasks.map(async (t) => {
      const url = await fetchDriveAsset(t.assetId);
      return applyLeaderAssetToMemory(
        leader,
        t.slot,
        t.assetId,
        url,
        t.billMeta,
      );
    }),
  )
    .then((res) => {
      if (res.some(Boolean)) {
        saveStateToDB();
        renderSingleLeaderCard(leader.id);
        renderSavedLibrary();
        if (activeClientLeaderId === leader.id) {
          enterClientSharedView(leader.id, { preserveScroll: true });
        }
      }
    })
    .catch(() => {});
}

function jumpToLeaderSection(leaderId) {
  const idx = appState.leaders.findIndex((l) => l.id === leaderId);
  if (idx === -1) return;

  if (idx + 1 > renderedLeaderLimit) {
    renderedLeaderLimit = Math.min(
      appState.leaders.length,
      Math.ceil((idx + 1) / BATCH_SIZE) * BATCH_SIZE,
    );
    renderLeadersBatch(false, true);
  } else if (!document.getElementById(`card-${leaderId}`)) {
    renderLeadersBatch(false, true);
  }

  hydrateSingleLeaderOnDemand(leaderId);
  document.getElementById("search-results-dropdown").classList.add("hidden");
  if (window.innerWidth < 768) {
    toggleMobileSearchSheet(false);
  }

  setTimeout(() => {
    const el = document.getElementById(`card-${leaderId}`);
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "center" });
      el.classList.remove("leader-highlight");
      void el.offsetWidth;
      el.classList.add("leader-highlight");
    }
  }, 40);
}

function clearBottomSearch() {
  document.getElementById("bottom-search-input").value = "";
  handleBottomSearch("");
}

/*************************************************************************
 * 11. PERMANENT DYNAMIC DATE-LOCKED CLIENT LINK (?leader=<id>) + EDITABLE LINK
 *************************************************************************/
function getBasePortalUrl() {
  const loc = window.location;
  if (loc.protocol === "http:" || loc.protocol === "https:") {
    if (
      loc.hostname &&
      (loc.hostname.includes("netlify.app") ||
        loc.hostname.includes("oscaindia.com"))
    ) {
      return `${loc.origin}${loc.pathname}`;
    }
  }
  return `${PUBLIC_PORTAL_ORIGIN}/`;
}

function slugifyLeaderName(name) {
  return String(name || "")
    .trim()
    .toLowerCase()
    .replace(/[\s_]+/g, "-")
    .replace(/[^\p{L}\p{N}-]+/gu, "")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}

function buildDefaultLeaderLink(leaderId) {
  const url = new URL(getBasePortalUrl());
  url.search = "";
  url.hash = "";
  const leader = appState.leaders.find((l) => l.id === leaderId);
  const rawName = String((leader && leader.name) || "").trim();
  const isDefaultName =
    !rawName ||
    rawName.toLowerCase() === `leader #${(leader && leader.number) || leaderId}`;
  const slug = !isDefaultName ? slugifyLeaderName(rawName) : "";
  if (slug) {
    url.searchParams.set("leader", slug);
    url.searchParams.set("id", String(leader.id));
  } else {
    url.searchParams.set("leader", String(leaderId));
  }
  if (appState.gdriveUrl && !DEFAULT_GDRIVE_URL.trim()) {
    url.searchParams.set("gdrive", appState.gdriveUrl);
  }
  return url.toString();
}

function getPermanentLeaderLink(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (leader && leader.customShareLink && leader.customShareLink.trim()) {
    return leader.customShareLink.trim();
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
    String((leader && leader.name) || "").trim() ||
    `नेता #${(leader && leader.number) || ""}`;
  const hindiDate = formatHindiDisplayDate(liveTodayStr);
  const finalLink =
    String(linkValue || "").trim() ||
    (leader ? getPermanentLeaderLink(leader.id) : getBasePortalUrl());
  const passwordLine =
    includePassword && leader && leader.portalPassword
      ? `\n\u{1F510} Portal Password: ${leader.portalPassword}`
      : "";

  const billReady = hasGeneratedBillPdf(leader);
  const shouldIncludeBill =
    billReady && (includeBill === null ? true : Boolean(includeBill));
  let billSectionBlock = "";
  if (shouldIncludeBill) {
    const bm = leader.billMeta || {};
    billSectionBlock = [
      "",
      "\u{1F4C4} आधिकारिक बिल / इनवॉइस (Official PDF Bill):",
      `\u2022 पैकेज: ${bm.service || DEFAULT_BILL_PACKAGE}`,
      `\u2022 बिल नं.: ${bm.invoiceNo || `OSCA-${leader.number}`} | दिनांक: ${bm.billDate || liveTodayStr}`,
      `\u2022 कुल राशि: Rs. ${bm.total || 0} | जमा: Rs. ${bm.paid || 0} | बकाया: Rs. ${bm.balance || 0} (${bm.status || "PAID"})`,
      `\u2022 PDF फ़ाइल: ${(leader.bill && leader.bill.name) || "OSCA_Official_Bill.pdf"}`,
      "\u{1F449} ऊपर दिए गए लिंक से लॉगिन करके आप अपना Official Bill PDF भी डाउनलोड कर सकते हैं।",
    ].join("\n");
  }

  const reelNoteBlock = hasPlayableReel(leader)
    ? "\n\n\u{1F3AC} आज का 4:5 (1080\u00D71350) MP4 Reel वीडियो भी आपके पोर्टल लिंक पर डाउनलोड के लिए तैयार है।"
    : "";

  return [
    `नमस्कार नेता जी, ${leaderName} \u{1F64F}`,
    "",
    `आज दिनांक ${hindiDate} का आपका आधिकारिक राजनीतिक पोस्टर देखने एवं डाउनलोड करने के लिए नीचे दिए गए लिंक पर क्लिक करें।`,
    "",
    "\u{1F517} पोस्टर देखने एवं डाउनलोड करने का लिंक:",
    finalLink + passwordLine + billSectionBlock + reelNoteBlock,
    "",
    "\u{1F4CC} विशेष जानकारी:",
    "यह एक स्थायी लिंक है। इस लिंक को खोलने पर आपको प्रतिदिन की तारीख का नया आधिकारिक पोस्टर अपने आप दिखाई देगा। ",
    "",
    "सादर,",
    "Osca India",
    "",
    "\u{1F449} Social Media Manager & Advisor",
    "\u{1F449} Political Social Media Consultant",
    "\u{1F449} Digital Marketing Expert in Advertisement",
    "(Google Ads & Meta Ads)",
    "",
    "\u{1F4DE} Call & WhatsApp For Technical Support",
    "7321066208.",
    "",
    "\u{1F310} Official Websites & Studio Details:",
    "\u2022 Main Website: https://oscaindia.com/",
    "\u2022 Poster Studio: https://studio.oscaindia.com/",
    "\u2022 Studio Support Helpline: +91 6200177076",
    "\u2022 HQ: Bhairo Kothi, Sitamarhi, Bihar 843302",
    "\u2022 Instagram: https://www.instagram.com/political_social_media_advisor",
    "",
    "\u26A0\uFE0F कॉपीराइट एवं कानूनी अस्वीकरण (COPYRIGHT & LEGAL DISCLAIMER)",
    "",
    "\u00A9 Osca India. All Rights Reserved.",
    "",
    "इस प्लेटफॉर्म के माध्यम से उपलब्ध कराए जाने वाले सभी पोस्टर, ग्राफिक्स, डिज़ाइन, टेम्पलेट, डिजिटल सामग्री एवं अन्य क्रिएटिव संसाधनों पर Osca India के अधिकार सुरक्षित हैं, जहाँ तक उनका स्वामित्व या उपयोग-अधिकार Osca India के पास है।",
    "",
    "प्रतिबंधित गतिविधियाँ:-",
    "",
    "1. बिना अनुमति पोस्टर या डिज़ाइन की कॉपी करना।",
    "2. पोस्टर में एडिटिंग, छेड़छाड़ या अनधिकृत बदलाव करना।",
    "3. Osca India की पहचान हटाकर अपने नाम से प्रकाशित करना।",
    "4. किसी अन्य व्यक्ति या संस्था को पोस्टर का अनधिकृत वितरण करना।",
    "5. सामग्री का अनधिकृत व्यावसायिक उपयोग या पुनर्विक्रय करना।",
    "6. लिंक, डिजिटल सिस्टम या पोस्टर का दुरुपयोग करना।",
    "",
    "अधिकृत उपयोग:-",
    "यह लिंक केवल संबंधित अधिकृत नेता जी के लिए निर्धारित पोस्टर देखने और डाउनलोड करने हेतु उपलब्ध कराया गया है। पोस्टर का उपयोग निर्धारित उद्देश्य एवं लागू शर्तों के अनुसार ही किया जाना चाहिए।",
    "",
    "कानूनी कार्रवाई:-",
    "",
    "कॉपीराइट उल्लंघन, अनधिकृत वितरण, डिजिटल सामग्री के दुरुपयोग या सिस्टम के साथ छेड़छाड़ की स्थिति में Osca India उपलब्ध कानूनी अधिकारों के अंतर्गत उचित कार्रवाई करने का अधिकार सुरक्षित रखता है।",
    "",
    "महत्वपूर्ण सूचना: इस सामग्री को प्राप्त करना या डाउनलोड करना इसके स्वामित्व का हस्तांतरण नहीं माना जाएगा।",
    "",
    "\u00A9 All Rights Reserved \u2013 Osca India",
  ].join("\n");
}

function getShareToggleFlags() {
  return {
    includePw: Boolean(
      document.getElementById("share-include-password")?.checked,
    ),
    includeBill: Boolean(
      document.getElementById("share-include-bill")?.checked,
    ),
  };
}

function syncShareMessageLinkLine(leader, newLink) {
  const msgEl = document.getElementById("share-message-input");
  const effectiveLink =
    String(newLink || "").trim() || buildDefaultLeaderLink(leader.id);
  const flags = getShareToggleFlags();
  if (!msgEl) {
    return buildLeaderShareMessage(
      leader,
      effectiveLink,
      flags.includePw,
      flags.includeBill,
    );
  }

  const currentVal = String(msgEl.value || "");
  if (!currentVal.trim()) {
    const built = buildLeaderShareMessage(
      leader,
      effectiveLink,
      flags.includePw,
      flags.includeBill,
    );
    msgEl.value = built;
    activeShareLastLink = effectiveLink;
    return built;
  }

  const marker = "\u{1F517} पोस्टर देखने एवं डाउनलोड करने का लिंक:\n";
  const markerIdx = currentVal.indexOf(marker);
  if (markerIdx !== -1) {
    const afterMarker = currentVal.slice(markerIdx + marker.length);
    const lineEnd = afterMarker.indexOf("\n");
    const updated =
      currentVal.slice(0, markerIdx + marker.length) +
      effectiveLink +
      (lineEnd === -1 ? "" : afterMarker.slice(lineEnd));
    msgEl.value = updated;
    activeShareLastLink = effectiveLink;
    return updated;
  }

  if (activeShareLastLink && currentVal.includes(activeShareLastLink)) {
    const updated = currentVal.split(activeShareLastLink).join(effectiveLink);
    msgEl.value = updated;
    activeShareLastLink = effectiveLink;
    return updated;
  }

  activeShareLastLink = effectiveLink;
  return currentVal;
}

function handleWhatsAppDirectClick() {
  const msgEl = document.getElementById("share-message-input");
  if (!msgEl) return;
  const text = String(msgEl.value || "");
  if (!text) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
  } catch (_) {}
  showToast("Full emoji message copied & opening WhatsApp!", "success");
}

function updateShareWhatsAppHref(leader, linkValue, customMessage = null) {
  const cleanPhone = ((leader && leader.phone) || "").replace(/\D/g, "");
  const waNum = cleanPhone.length === 10 ? `91${cleanPhone}` : cleanPhone;
  const finalLink =
    String(linkValue || "").trim() || getPermanentLeaderLink(leader.id);
  const msgEl = document.getElementById("share-message-input");
  const rawMessage =
    typeof customMessage === "string"
      ? customMessage
      : msgEl && msgEl.value.trim()
        ? msgEl.value
        : buildLeaderShareMessage(leader, finalLink);
  const encodedMessage = encodeURIComponent(rawMessage);
  const phonePrefix = waNum ? `phone=${encodeURIComponent(waNum)}&` : "";
  const directAppUrl = `whatsapp://send/?${phonePrefix}text=${encodedMessage}`;
  const isMobileDevice = /Android|iPhone|iPad|iPod|Mobile/i.test(
    navigator.userAgent || "",
  );
  const directWebUrl = isMobileDevice
    ? directAppUrl
    : `https://web.whatsapp.com/send/?${phonePrefix}text=${encodedMessage}`;

  const appBtn = document.getElementById("share-whatsapp-app-btn");
  if (appBtn) {
    appBtn.href = directAppUrl;
  }

  const webBtn = document.getElementById("share-whatsapp-btn");
  if (webBtn) {
    webBtn.href = directWebUrl;
    if (isMobileDevice) {
      webBtn.removeAttribute("target");
    } else {
      webBtn.setAttribute("target", "_blank");
    }
  }
}

function openShareModal(leaderId, options = {}) {
  refreshLiveDateIfChanged();
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  if (isLeaderMarkedDeleted(leader)) {
    showToast(
      `Leader #${leader.number} is deleted and its link is disabled. Click Reuse Slot to reactivate.`,
      "error",
    );
    return;
  }

  activeShareLeaderId = leaderId;
  const link = getPermanentLeaderLink(leaderId);
  activeShareLastLink = link;
  document.getElementById("share-modal-title").textContent =
    `Permanent Link: ${leader.name} (#${leader.number})`;
  document.getElementById("share-today-label").textContent =
    formatDisplayDate(liveTodayStr);
  document.getElementById("share-link-input").value = link;

  const pwPill = document.getElementById("share-password-pill");
  const pwPrev = document.getElementById("share-password-value-preview");
  const incCheck = document.getElementById("share-include-password");
  const incWrap = document.getElementById("share-include-password-wrap");
  const copyPinBtn = document.getElementById("share-copy-password-btn");
  const hasPw = Boolean(leader.portalPassword || leader.portalPasswordHash);

  if (incCheck) incCheck.checked = false;
  if (pwPill) {
    if (hasPw) {
      pwPill.className =
        "px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[11px] font-bold";
      pwPill.innerHTML =
        '<i class="fa-solid fa-shield-halved mr-1"></i> Password Protected';
    } else {
      pwPill.className =
        "px-2.5 py-1 rounded-full bg-amber-500/15 border border-amber-500/30 text-amber-300 text-[11px] font-bold";
      pwPill.innerHTML =
        '<i class="fa-solid fa-unlock mr-1"></i> No Password Set';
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

  const shouldCheckBill =
    billReady && (options.includeBill !== undefined ? Boolean(options.includeBill) : true);
  if (incBillCheck) incBillCheck.checked = shouldCheckBill;
  if (incBillWrap) {
    incBillWrap.classList.toggle("hidden", !billReady);
    incBillWrap.classList.toggle("flex", billReady);
  }
  if (shareBillPdfBtn) shareBillPdfBtn.classList.toggle("hidden", !billReady);
  if (billPill) {
    if (billReady) {
      const bm = leader.billMeta || {};
      billPill.className =
        "px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[11px] font-bold";
      billPill.innerHTML = `<i class="fa-solid fa-file-pdf mr-1"></i> PDF Bill Ready • Rs. ${escapeHtml(String(bm.total || 0))}`;
    } else {
      billPill.className =
        "px-2.5 py-1 rounded-full bg-slate-800 border border-slate-700 text-slate-300 text-[11px] font-bold";
      billPill.innerHTML =
        '<i class="fa-solid fa-file-invoice mr-1"></i> Bill: Rs. 0 (Not Generated)';
    }
  }
  if (billMetaPrev) {
    if (billReady) {
      const bm = leader.billMeta || {};
      billMetaPrev.textContent = `${bm.service || DEFAULT_BILL_PACKAGE} • ${leader.bill.name}`;
    } else {
      billMetaPrev.textContent =
        "Fill bill amount (> Rs. 0) to generate & attach PDF";
    }
  }
  if (openBillCustBtn) {
    openBillCustBtn.innerHTML = billReady
      ? '<i class="fa-solid fa-pen-to-square mr-1"></i> Edit Bill PDF'
      : '<i class="fa-solid fa-file-invoice-dollar mr-1"></i> Generate Bill PDF';
  }

  const fullMessage = buildLeaderShareMessage(
    leader,
    link,
    false,
    shouldCheckBill,
  );
  const msgEl = document.getElementById("share-message-input");
  if (msgEl) msgEl.value = fullMessage;
  updateShareWhatsAppHref(leader, link, fullMessage);

  document.getElementById("preview-client-btn").onclick = () => {
    closeShareModal();
    isPreviewingFromAdmin = true;
    enterClientSharedView(leaderId);
  };

  const modal = document.getElementById("share-modal");
  modal.classList.remove("hidden");
  modal.classList.add("flex");
}

function onShareOptionToggled() {
  if (!activeShareLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
  if (!leader) return;
  const flags = getShareToggleFlags();
  const linkVal =
    document.getElementById("share-link-input")?.value ||
    getPermanentLeaderLink(leader.id);
  const rebuilt = buildLeaderShareMessage(
    leader,
    linkVal,
    flags.includePw,
    flags.includeBill,
  );
  const msgEl = document.getElementById("share-message-input");
  if (msgEl) msgEl.value = rebuilt;
  activeShareLastLink = linkVal;
  updateShareWhatsAppHref(leader, linkVal, rebuilt);
}

function onShareIncludePasswordToggled() {
  onShareOptionToggled();
}

function openBillFromShareModal() {
  const targetLeaderId = activeShareLeaderId;
  closeShareModal();
  if (targetLeaderId) {
    openBillCustomizerModal(targetLeaderId);
  }
}

async function shareLeaderBillPdfFromModal() {
  if (!activeShareLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
  if (!hasGeneratedBillPdf(leader)) {
    showToast("Bill is Rs. 0 (not generated yet). Generate PDF bill first.", "info");
    return;
  }
  const rawUrl = getRenderSrc(leader.bill.dataUrl);
  const filename =
    leader.bill.name ||
    `OSCA_Bill_${(leader.name || "Leader").replace(/[^a-z0-9]/gi, "_")}.pdf`;
  try {
    let blob = null;
    if (rawUrl.startsWith("data:")) {
      const bytes = dataUrlToUint8Array(rawUrl);
      blob = new Blob([bytes], { type: leader.bill.type || "application/pdf" });
    } else {
      const resp = await fetch(rawUrl);
      blob = await resp.blob();
    }
    const pdfFile = new File([blob], filename, { type: "application/pdf" });
    const msgEl = document.getElementById("share-message-input");
    const shareText = msgEl ? msgEl.value : "";
    if (navigator.canShare && navigator.canShare({ files: [pdfFile] })) {
      try {
        await navigator.share({
          files: [pdfFile],
          title: filename,
          text: shareText,
        });
        showToast("Official PDF Bill shared!", "success");
        return;
      } catch (err) {
        if (err && err.name === "AbortError") return;
      }
    }
    triggerBlobDownload(blob, filename);
    showToast(
      `Downloaded ${filename}! Attach this PDF directly in WhatsApp chat.`,
      "success",
    );
  } catch (err) {
    console.error("Share bill PDF error:", err);
    showToast("Could not prepare PDF file for sharing.", "error");
  }
}

function copyLeaderPortalPassword() {
  if (!activeShareLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
  const pw = String((leader && leader.portalPassword) || "").trim();
  if (!pw) {
    showToast("No password set for this leader yet.", "info");
    return;
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard
      .writeText(pw)
      .then(() => showToast(`Portal password copied: ${pw}`, "success"))
      .catch(() => showToast(`Portal Password: ${pw}`, "info"));
  } else {
    showToast(`Portal Password: ${pw}`, "info");
  }
}

function onShareLinkEdited(newVal) {
  if (!activeShareLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
  if (!leader) return;
  leader.customShareLink = String(newVal || "").trim();
  saveStateToDB();
  const syncedMsg = syncShareMessageLinkLine(leader, leader.customShareLink);
  updateShareWhatsAppHref(leader, leader.customShareLink, syncedMsg);
}

function onShareMessageEdited(newMsg) {
  if (!activeShareLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
  if (!leader) return;
  const linkVal =
    document.getElementById("share-link-input")?.value ||
    getPermanentLeaderLink(leader.id);
  updateShareWhatsAppHref(leader, linkVal, String(newMsg || ""));
}

function resetShareMessage() {
  if (!activeShareLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
  if (!leader) return;
  const linkInput = document.getElementById("share-link-input");
  const currentLink =
    String((linkInput && linkInput.value) || "").trim() ||
    getPermanentLeaderLink(leader.id);
  const flags = getShareToggleFlags();
  const freshMsg = buildLeaderShareMessage(
    leader,
    currentLink,
    flags.includePw,
    flags.includeBill,
  );
  const msgEl = document.getElementById("share-message-input");
  if (msgEl) msgEl.value = freshMsg;
  activeShareLastLink = currentLink;
  updateShareWhatsAppHref(leader, currentLink, freshMsg);
  showToast("Custom share message restored!", "info");
}

function copyShareMessage() {
  const msgEl = document.getElementById("share-message-input");
  if (!msgEl) return;
  const text = String(msgEl.value || "");
  if (!text) return;
  const fallbackCopy = () => {
    msgEl.focus();
    msgEl.select();
    msgEl.setSelectionRange(0, text.length);
    document.execCommand("copy");
    showToast("Full custom share message copied!", "success");
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard
      .writeText(text)
      .then(() => showToast("Full custom share message copied!", "success"))
      .catch(fallbackCopy);
  } else {
    fallbackCopy();
  }
}

function saveCustomShareLink() {
  if (!activeShareLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
  if (!leader) return;
  const input = document.getElementById("share-link-input");
  const val = String(input.value || "").trim();
  leader.customShareLink = val;
  leader.updatedAt = Date.now();
  saveStateToDB();
  const syncedMsg = syncShareMessageLinkLine(leader, val);
  updateShareWhatsAppHref(leader, val, syncedMsg);
  if (appState.gdriveUrl) syncNowToCloud(true);
  showToast("Custom share link saved!", "success");
}

function resetCustomShareLink() {
  if (!activeShareLeaderId) return;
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
  showToast("Reset to default link!", "info");
}

function closeShareModal() {
  const modal = document.getElementById("share-modal");
  modal.classList.add("hidden");
  modal.classList.remove("flex");
  activeShareLeaderId = null;
  const linkInp = document.getElementById("share-link-input");
  const msgInp = document.getElementById("share-message-input");
  if (linkInp) linkInp.value = "";
  if (msgInp) msgInp.value = "";
}

function copyShareLink() {
  const input = document.getElementById("share-link-input");
  if (activeShareLeaderId) {
    const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
    if (leader) {
      leader.customShareLink = String(input.value || "").trim();
      saveStateToDB();
      const syncedMsg = syncShareMessageLinkLine(leader, leader.customShareLink);
      updateShareWhatsAppHref(leader, leader.customShareLink, syncedMsg);
    }
  }
  input.select();
  input.setSelectionRange(0, 99999);
  document.execCommand("copy");
  showToast("Link copied!", "success");
}

function resolveLeaderByParam(paramVal, idHintOverride = null) {
  const params =
    typeof window !== "undefined"
      ? new URLSearchParams(window.location.search)
      : new URLSearchParams();
  const explicitId = String(idHintOverride || params.get("id") || "")
    .replace(/^leader_/i, "")
    .trim();

  if (explicitId) {
    const byExplicit = appState.leaders.find(
      (l) => l.id === explicitId || String(l.number) === explicitId,
    );
    if (byExplicit) return byExplicit;
    if (/^\d+$/.test(explicitId)) {
      return {
        id: explicitId,
        number: parseInt(explicitId, 10),
        name: paramVal ? String(paramVal) : `Leader #${explicitId}`,
        isDeleted: isLeaderMarkedDeleted(null, explicitId),
      };
    }
  }

  if (!paramVal) return null;
  const cleaned = String(paramVal).replace(/^leader_/i, "").trim();
  const byIdOrNum = appState.leaders.find(
    (l) =>
      l.id === paramVal || l.id === cleaned || String(l.number) === cleaned,
  );
  if (byIdOrNum) return byIdOrNum;

  const targetSlug = slugifyLeaderName(paramVal);
  if (targetSlug) {
    const bySlug = appState.leaders.find(
      (l) => slugifyLeaderName(l.name) === targetSlug,
    );
    if (bySlug) return bySlug;
  }

  const numMatch = cleaned.match(/^(\d+)(?:-|$)/);
  if (numMatch) {
    const numStr = numMatch[1];
    const byPrefix = appState.leaders.find(
      (l) => l.id === numStr || String(l.number) === numStr,
    );
    if (byPrefix) return byPrefix;
    return {
      id: numStr,
      number: parseInt(numStr, 10),
      name: `Leader #${numStr}`,
      isDeleted: isLeaderMarkedDeleted(null, numStr),
    };
  }
  return appState.leaders[0] || null;
}

function getExpectedLeaderPasswordHash(leader) {
  if (!leader) return "";
  if (leader.portalPasswordHash) return String(leader.portalPasswordHash);
  if (leader.portalPassword) return sha256Hex(String(leader.portalPassword));
  return "";
}

function isClientPortalUnlocked(leader) {
  if (!leader) return false;
  if (isPreviewingFromAdmin && isAdminUnlocked()) return true;
  const expectedHash = getExpectedLeaderPasswordHash(leader);
  if (!expectedHash) return true;
  return (
    sessionStorage.getItem(`osca_client_auth_${leader.id}`) === expectedHash
  );
}

function toggleClientPasswordVisibility() {
  const input = document.getElementById("client-password-input");
  const icon = document.getElementById("client-pass-eye-icon");
  if (!input || !icon) return;
  if (input.type === "password") {
    input.type = "text";
    icon.className = "fa-regular fa-eye-slash";
  } else {
    input.type = "password";
    icon.className = "fa-regular fa-eye";
  }
}

function submitClientPortalPassword(event) {
  if (event) event.preventDefault();
  const params = new URLSearchParams(window.location.search);
  const paramLeader = params.get("leader") || activeClientLeaderId;
  const leader = resolveLeaderByParam(paramLeader, activeClientLeaderId);
  if (!leader) return;

  const scope = `client_${leader.id}`;
  const input = document.getElementById("client-password-input");
  const errorEl = document.getElementById("client-password-error");
  const lockCard = document.getElementById("client-lock-screen");
  const cooldownMs = getPasswordCooldownRemainingMs(scope);
  if (cooldownMs > 0) {
    const secs = Math.ceil(cooldownMs / 1000);
    if (errorEl) {
      errorEl.innerHTML = `<i class="fa-solid fa-clock mr-1"></i> Too many failed attempts. Locked for ${secs}s.`;
      errorEl.classList.remove("hidden");
    }
    if (input) input.value = "";
    return;
  }

  const entered = String(input ? input.value : "").trim();
  const expectedHash = getExpectedLeaderPasswordHash(leader);
  if (entered && expectedHash && sha256Hex(entered) === expectedHash) {
    clearFailedPasswordAttempts(scope);
    sessionStorage.setItem(`osca_client_auth_${leader.id}`, expectedHash);
    if (errorEl) errorEl.classList.add("hidden");
    if (input) input.value = "";
    if (appState.gdriveUrl) {
      loadClientFastFromDrive(paramLeader, {
        isBackground: true,
        pwHash: expectedHash,
      });
    }
    enterClientSharedView(paramLeader);
    showToast("Leader Portal unlocked!", "success");
  } else {
    const failRes = recordFailedPasswordAttempt(scope);
    if (errorEl) {
      errorEl.innerHTML =
        failRes.lockedMs > 0
          ? `<i class="fa-solid fa-shield-halved mr-1"></i> Too many wrong attempts. Portal locked for ${Math.ceil(failRes.lockedMs / 1000)}s.`
          : `<i class="fa-solid fa-circle-exclamation mr-1"></i> Incorrect portal password (${failRes.remainingAttempts} attempt(s) remaining).`;
      errorEl.classList.remove("hidden");
    }
    if (lockCard) {
      lockCard.classList.remove("shake-error");
      void lockCard.offsetWidth;
      lockCard.classList.add("shake-error");
    }
    if (input) {
      input.value = "";
      input.focus();
    }
  }
}

function scrubLockedClientDomContainers() {
  ["client-frames-container", "client-all-today-grid", "client-reels-container", "client-daily-videos-container"].forEach((elId) => {
    const el = document.getElementById(elId);
    if (el) el.innerHTML = "";
  });
  const billMetaEl = document.getElementById("client-bill-meta-text");
  const addrEl = document.getElementById("client-leader-address");
  const phoneEl = document.getElementById("client-leader-phone");
  if (billMetaEl) billMetaEl.textContent = "";
  if (addrEl) {
    addrEl.textContent = "";
    addrEl.classList.add("hidden");
  }
  if (phoneEl) {
    phoneEl.textContent = "";
    phoneEl.classList.add("hidden");
  }
}

function lockClientPortal() {
  if (!activeClientLeaderId) return;
  sessionStorage.removeItem(`osca_client_auth_${activeClientLeaderId}`);
  isPreviewingFromAdmin = false;
  scrubLockedClientDomContainers();
  const params = new URLSearchParams(window.location.search);
  const leaderParam = params.get("leader") || activeClientLeaderId;
  enterClientSharedView(leaderParam);
  showToast("Leader Portal locked cleanly.", "info");
}

const CLIENT_FRONT_POSTER_LIMIT = 10;
let clientPosterShowAll = false;
let lastClientLeaderRenderedId = null;

function selectClientTodayPoster(posterIdx) {
  const posters = getStrictlyCurrentDatePosters();
  if (!posters.length) return;
  slideIndex = Math.max(0, Math.min(posters.length - 1, Number(posterIdx) || 0));
  updateAllLiveSlides();
  if (activeClientLeaderId) {
    enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
  }
  document.getElementById("client-frames-container")?.scrollIntoView({
    behavior: "smooth",
    block: "nearest",
  });
}

function toggleClientPostersViewMore() {
  clientPosterShowAll = !clientPosterShowAll;
  if (activeClientLeaderId) {
    enterClientSharedView(activeClientLeaderId, { preserveScroll: true });
  }
}

function enterClientSharedView(leaderParam, options = {}) {
  refreshLiveDateIfChanged();
  const leader = resolveLeaderByParam(leaderParam);
  if (!leader) return;

  if (lastClientLeaderRenderedId !== leader.id) {
    clientPosterShowAll = false;
    lastClientLeaderRenderedId = leader.id;
  }
  activeClientLeaderId = leader.id;

  document.documentElement.classList.remove("admin-locked");
  document.getElementById("admin-lock-screen").classList.add("hidden");
  document.getElementById("admin-view").classList.add("hidden");
  document.getElementById("admin-header-controls").classList.add("hidden");
  document.getElementById("bottom-search-bar").classList.add("hidden");
  document.getElementById("client-view").classList.remove("hidden");
  document.documentElement.classList.add("is-client-link", "client-ready");

  const exitBtn = document.getElementById("client-preview-exit");
  if (isPreviewingFromAdmin) {
    exitBtn.classList.remove("hidden");
  } else {
    exitBtn.classList.add("hidden");
  }

  const deletedBanner = document.getElementById("client-deleted-banner");
  const lockScreen = document.getElementById("client-lock-screen");
  const activeContent = document.getElementById("client-active-content");
  const framesEl = document.getElementById("client-frames-container");
  const gridEl = document.getElementById("client-all-today-grid");
  const clientBillSection = document.getElementById("client-bill-section");

  if (isLeaderMarkedDeleted(leader, leaderParam)) {
    if (deletedBanner) deletedBanner.classList.remove("hidden");
    if (lockScreen) lockScreen.classList.add("hidden");
    if (activeContent) activeContent.classList.add("hidden");
    if (framesEl) framesEl.innerHTML = "";
    if (gridEl) gridEl.innerHTML = "";
    if (clientBillSection) clientBillSection.classList.add("hidden");
    document.getElementById("mode-badge").innerHTML =
      `<i class="fa-solid fa-link-slash text-[10px]"></i> Link Disabled`;
    return;
  }

  if (deletedBanner) deletedBanner.classList.add("hidden");

  if (!isClientPortalUnlocked(leader)) {
    if (activeContent) activeContent.classList.add("hidden");
    scrubLockedClientDomContainers();
    if (clientBillSection) clientBillSection.classList.add("hidden");
    if (lockScreen) lockScreen.classList.remove("hidden");
    const lockNameEl = document.getElementById("client-lock-leader-name");
    const lockSubEl = document.getElementById("client-lock-date-subtitle");
    if (lockNameEl) {
      lockNameEl.textContent = leader.name || `Leader #${leader.number}`;
    }
    if (lockSubEl) {
      lockSubEl.textContent = `Enter password to unlock today's poster (${formatDisplayDate(liveTodayStr)}) & downloads.`;
    }
    document.getElementById("mode-badge").innerHTML =
      `<i class="fa-solid fa-user-lock text-[10px]"></i> Password Locked`;
    setTimeout(() => {
      const inp = document.getElementById("client-password-input");
      if (inp) inp.focus();
    }, 60);
    return;
  }

  if (lockScreen) lockScreen.classList.add("hidden");
  if (activeContent) activeContent.classList.remove("hidden");

  const lockPortalBtn = document.getElementById("client-lock-portal-btn");
  if (lockPortalBtn) {
    lockPortalBtn.classList.toggle(
      "hidden",
      !getExpectedLeaderPasswordHash(leader),
    );
  }

  document.getElementById("mode-badge").innerHTML =
    `<i class="fa-solid fa-calendar-day text-[10px]"></i> Daily Poster Portal`;
  const slotBadgeEl = document.getElementById("client-slot-badge");
  if (slotBadgeEl) slotBadgeEl.textContent = `#${leader.number}`;
  const securityPillEl = document.getElementById("client-security-pill");
  if (securityPillEl) {
    const hasPw = Boolean(getExpectedLeaderPasswordHash(leader));
    securityPillEl.innerHTML = hasPw
      ? `<i class="fa-solid fa-shield-halved text-emerald-400 mr-1"></i> Password Protected`
      : `<i class="fa-solid fa-link text-cyan-400 mr-1"></i> Daily Portal`;
  }
  const pkgPillEl = document.getElementById("client-leader-package-pill");
  if (pkgPillEl) {
    const pkgTitle =
      (leader.billMeta && leader.billMeta.service) || DEFAULT_BILL_PACKAGE;
    pkgPillEl.innerHTML = `<i class="fa-solid fa-crown text-amber-400"></i> <span>${escapeHtml(pkgTitle)}</span>`;
  }

  document.getElementById("client-leader-name").textContent = leader.name;
  const clientPhoneEl = document.getElementById("client-leader-phone");
  if (clientPhoneEl) {
    clientPhoneEl.textContent = "";
    clientPhoneEl.classList.add("hidden");
  }
  const addrEl = document.getElementById("client-leader-address");
  if (addrEl) {
    if (String(leader.address || "").trim()) {
      addrEl.innerHTML = `<i class="fa-solid fa-location-dot mr-1.5 text-cyan-400"></i>${escapeHtml(leader.address)}`;
      addrEl.classList.remove("hidden");
    } else {
      addrEl.classList.add("hidden");
    }
  }
  document.getElementById("client-today-date-box").textContent =
    formatDisplayDate(liveTodayStr);

  if (clientBillSection) {
    const statusPill = document.getElementById("client-bill-status-pill");
    const signedPill = document.getElementById("client-bill-signed-pill");
    const sigBadgeImg = document.getElementById("client-bill-sig-badge");
    const metaText = document.getElementById("client-bill-meta-text");
    const lockedBadge = document.getElementById("client-bill-locked-badge");
    const viewBtn = document.getElementById("client-bill-view-btn");
    const dlBtn = document.getElementById("client-bill-download-btn");
    const billGenerated = hasGeneratedBillPdf(leader);

    if (billGenerated) {
      const bMeta = leader.billMeta || {};
      if (statusPill) {
        statusPill.textContent = bMeta.status || "PAID";
        statusPill.className =
          "px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[10px] font-extrabold uppercase";
      }
      if (signedPill) {
        signedPill.classList.remove("hidden");
        signedPill.classList.add("inline-flex");
      }
      if (sigBadgeImg) sigBadgeImg.classList.remove("hidden");
      if (metaText) {
        const parts = [];
        if (bMeta.service) parts.push(bMeta.service);
        if (bMeta.invoiceNo) parts.push(`Invoice #${bMeta.invoiceNo}`);
        if (bMeta.billDate) parts.push(bMeta.billDate);
        parts.push(`Total: Rs. ${bMeta.total || 0}`);
        parts.push(`Paid: Rs. ${bMeta.paid || 0}`);
        parts.push(`Balance: Rs. ${bMeta.balance || 0}`);
        metaText.textContent = parts.join(" • ");
      }
      if (lockedBadge) lockedBadge.classList.add("hidden");
      if (viewBtn) {
        viewBtn.classList.remove("hidden");
        viewBtn.classList.add("flex");
      }
      if (dlBtn) {
        dlBtn.classList.remove("hidden");
        dlBtn.classList.add("flex");
      }
    } else {
      if (statusPill) {
        statusPill.textContent = "NOT GENERATED";
        statusPill.className =
          "px-2 py-0.5 rounded-full bg-slate-800 border border-slate-700 text-slate-300 text-[10px] font-extrabold uppercase";
      }
      if (signedPill) {
        signedPill.classList.add("hidden");
        signedPill.classList.remove("inline-flex");
      }
      if (sigBadgeImg) sigBadgeImg.classList.add("hidden");
      if (metaText) {
        metaText.textContent =
          "Bill Amount: Rs. 0 • Bill will unlock once filled & generated by OSCA INDIA";
      }
      if (lockedBadge) lockedBadge.classList.remove("hidden");
      if (viewBtn) {
        viewBtn.classList.add("hidden");
        viewBtn.classList.remove("flex");
      }
      if (dlBtn) {
        dlBtn.classList.add("hidden");
        dlBtn.classList.remove("flex");
      }
    }
    clientBillSection.classList.remove("hidden");
  }

  const clientReelSection = document.getElementById("client-reel-section");
  const clientReelsContainer = document.getElementById("client-reels-container");
  const clientReelMeta = document.getElementById("client-reel-meta");
  const clientReelDownloadBothBtn = document.getElementById("client-reel-download-both-btn");
  const dailyVideosBlock = document.getElementById("client-daily-videos-block");
  const dailyVideosContainer = document.getElementById("client-daily-videos-container");
  const dailyVideosCountEl = document.getElementById("client-daily-videos-count");

  if (clientReelSection && clientReelsContainer) {
    const slotDefs = [
      { key: "reel1", label: "MP4 Reel 1 (4:5 Size)" },
      { key: "reel2", label: "MP4 Reel 2 (4:5 Size)" },
    ];
    const availableSlots = slotDefs.filter((s) => {
      const eff = getEffectiveReelVideoForSlot(leader, s.key, true);
      const pngReady = isLoadedAssetValue(leader[getLeaderReelPngKey(s.key)]);
      return Boolean(eff.reel || pngReady);
    });
    const hasPlayableSlotVideos = slotDefs.some(
      (s) => Boolean(getEffectiveReelVideoForSlot(leader, s.key, true).reel),
    );
    const todayDailyReels = getStrictlyCurrentDateReels();

    if (availableSlots.length > 0 || todayDailyReels.length > 0) {
      if (clientReelDownloadBothBtn) {
        clientReelDownloadBothBtn.classList.toggle("hidden", !hasPlayableSlotVideos);
      }
      if (availableSlots.length > 0) {
        clientReelsContainer.classList.remove("hidden");
        clientReelsContainer.innerHTML = slotDefs
          .map(({ key, label }) => {
            const eff = getEffectiveReelVideoForSlot(leader, key, true);
            const vObj = eff.reel;
            const vReady = Boolean(vObj && isLoadedAssetValue(vObj.dataUrl));
            const vSrc = vReady ? getRenderSrc(vObj.dataUrl) : "";
            const pngProp = getLeaderReelPngKey(key);
            const pngReady = isLoadedAssetValue(leader[pngProp]);
            const pngSrc = pngReady ? getRenderSrc(leader[pngProp]) : "";

            return `
              <div class="glass-card rounded-2xl shadow-xl border border-cyan-500/25 p-4 flex flex-col">
                <div class="flex items-center justify-between mb-3 gap-2">
                  <span class="font-display font-bold text-sm text-white">${label}</span>
                  <span class="px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-xs font-bold">
                    ${vReady && pngReady ? "MP4 + PNG" : vReady ? "4:5 MP4" : "PNG Ready"}
                  </span>
                </div>
                <div class="relative w-full aspect-4-5 rounded-xl overflow-hidden bg-slate-950 border border-slate-800 shadow-inner">
                  ${
                    vReady
                      ? `<video id="client-reel-video-${key}" src="${vSrc}" controls playsinline loop preload="metadata" class="w-full h-full object-cover z-0"></video>`
                      : `<div class="w-full h-full flex flex-col items-center justify-center p-4 text-center text-slate-400">
                           <i class="fa-solid fa-film text-2xl mb-2 text-cyan-400/50"></i>
                           <span class="text-xs font-bold">${label} Empty</span>
                         </div>`
                  }
                  ${
                    pngReady
                      ? `<img src="${pngSrc}" decoding="async" alt="${label} PNG" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
                      : ""
                  }
                </div>
                <div class="mt-4 grid grid-cols-2 gap-2">
                  <button type="button" onclick="downloadLeaderReelSlotNormal('${leader.id}', '${key}')"
                    class="app-tap py-2.5 px-3 rounded-xl ${vReady ? "bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white font-bold" : "bg-slate-900 text-slate-500 border border-slate-800 font-semibold"} text-xs transition flex items-center justify-center gap-1.5">
                    <i class="fa-solid fa-download text-cyan-400"></i> Normal MP4
                  </button>
                  <button type="button" onclick="downloadLeaderReelSlotHQ('${leader.id}', '${key}')"
                    class="app-tap py-2.5 px-3 rounded-xl ${vReady ? "bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-extrabold shadow-xs" : "bg-slate-900 text-slate-500 border border-slate-800 font-semibold"} text-xs transition flex items-center justify-center gap-1.5">
                    <i class="fa-solid fa-gem"></i>
                    <span>${pngReady && vReady ? "Highest (Video+PNG)" : "Highest MP4"}</span>
                  </button>
                </div>
                <p id="client-reel-dl-status-${key}" class="text-[11px] text-slate-400 text-center mt-1.5 truncate">
                  ${vReady ? escapeHtml(vObj.name || "4:5 High Quality MP4") : "Upload pending by Studio"}
                </p>
              </div>
            `;
          })
          .join("");
      } else {
        clientReelsContainer.innerHTML = "";
        clientReelsContainer.classList.add("hidden");
      }

      if (dailyVideosBlock && dailyVideosContainer) {
        if (todayDailyReels.length > 0) {
          dailyVideosBlock.classList.remove("hidden");
          if (dailyVideosCountEl) {
            dailyVideosCountEl.textContent = `${todayDailyReels.length} Video(s) for ${formatDisplayDate(liveTodayStr)}`;
          }
          const hasR1Png = isLoadedAssetValue(leader.reel1Png);
          const r1PngSrc = hasR1Png ? getRenderSrc(leader.reel1Png) : "";
          dailyVideosContainer.innerHTML = todayDailyReels
            .map(
              (vr, vIdx) => `
                <div class="rounded-xl border border-slate-800 bg-slate-900/80 p-3 flex flex-col gap-2">
                  <div class="flex items-center justify-between text-xs font-bold text-slate-200">
                    <span>Video #${vIdx + 1} (4:5 MP4)</span>
                    <span class="text-emerald-300">${formatDisplayDate(liveTodayStr)}</span>
                  </div>
                  <div class="relative w-full aspect-4-5 rounded-lg overflow-hidden bg-slate-950 border border-slate-800">
                    <video src="${getRenderSrc(vr.dataUrl)}" controls playsinline loop preload="metadata" class="w-full h-full object-cover z-0"></video>
                    ${hasR1Png ? `<img src="${r1PngSrc}" decoding="async" alt="Video PNG Overlay" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />` : ""}
                  </div>
                  <div class="grid ${hasR1Png ? "grid-cols-2" : "grid-cols-1"} gap-1.5">
                    <button type="button" onclick="downloadClientDailyDateReelHQ('${vr.id}', 'raw')" class="app-tap py-2 px-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-[11px] font-bold transition flex items-center justify-center gap-1">
                      <i class="fa-solid fa-download text-cyan-400"></i> Normal MP4
                    </button>
                    ${
                      hasR1Png
                        ? `<button type="button" onclick="downloadClientDailyDateReelHQ('${vr.id}', 'reel1')" class="app-tap py-2 px-2 rounded-lg bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-[11px] font-extrabold transition flex items-center justify-center gap-1">
                             <i class="fa-solid fa-gem"></i> Highest (Video+PNG)
                           </button>`
                        : ""
                    }
                  </div>
                  <p id="client-daily-vid-status-${vr.id}" class="text-[10px] text-slate-400 truncate text-center">
                    ${escapeHtml(vr.name || "Today_4x5_Reel.mp4")}
                  </p>
                </div>
              `,
            )
            .join("");
        } else {
          dailyVideosBlock.classList.add("hidden");
          dailyVideosContainer.innerHTML = "";
        }
      }

      if (clientReelMeta) {
        clientReelMeta.textContent = `${availableSlots.length} reel frame(s) & ${todayDailyReels.length} daily video(s) ready for ${formatDisplayDate(liveTodayStr)} (1080×1350 MP4)`;
      }
      clientReelSection.classList.remove("hidden");
    } else {
      clientReelsContainer.innerHTML = "";
      if (dailyVideosBlock && dailyVideosContainer) {
        dailyVideosBlock.classList.add("hidden");
        dailyVideosContainer.innerHTML = "";
      }
      clientReelSection.classList.add("hidden");
    }
  }

  const todaysPosters = getStrictlyCurrentDatePosters();
  const activePoster = todaysPosters[slideIndex % todaysPosters.length];
  const activePosterSrc = getRenderSrc(activePoster.dataUrl);
  const navHiddenClass = todaysPosters.length > 1 ? "" : "hidden";

  document.getElementById("client-frames-container").innerHTML = [
    "png1",
    "png2",
  ]
    .map((slotKey, idx) => {
      const pngData = leader[slotKey];
      const pngId = leader[`${slotKey}Id`];
      const pngReady = isLoadedAssetValue(pngData);
      const pngPending =
        !pngReady &&
        (pngData === "__ASSET_REF__" ||
          pngData === "__LOCAL_ASSET__" ||
          Boolean(pngId && !(appState.deletedAssetIds || []).includes(pngId)));
      const pngSrc = pngReady ? getRenderSrc(pngData) : "";
      return `
      <div class="glass-card rounded-2xl shadow-xl border border-cyan-500/25 p-4 flex flex-col">
        <div class="flex items-center justify-between mb-3 gap-2">
          <span class="font-display font-bold text-sm text-white flex items-center gap-1.5">
            <span class="w-2 h-2 rounded-full ${pngReady ? "bg-emerald-400" : pngPending ? "bg-sky-400 animate-pulse" : "bg-amber-400"}"></span>
            PNG Frame ${idx + 1}
          </span>
          <div class="flex items-center gap-1.5">
            <span class="px-2 py-0.5 rounded-full ${pngReady ? "bg-emerald-500/15 border border-emerald-500/30 text-emerald-300" : pngPending ? "bg-sky-500/15 border border-sky-500/30 text-sky-300" : "bg-amber-500/15 border border-amber-500/30 text-amber-300"} text-[10px] font-bold">
              ${pngReady ? "Frame Ready" : pngPending ? "Loading PNG..." : "No Frame"}
            </span>
            <span class="slide-counter-badge px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-xs font-bold">
              ${(slideIndex % todaysPosters.length) + 1}/${todaysPosters.length}
            </span>
          </div>
        </div>

        <div class="relative w-full aspect-4-5 rounded-xl overflow-hidden bg-slate-950 border border-slate-800 shadow-inner">
          <img src="${activePosterSrc}" decoding="async" alt="Today's Poster" class="live-today-poster-img absolute inset-0 w-full h-full object-cover" />
          ${
            pngReady
              ? `<img src="${pngSrc}" decoding="async" alt="Leader Frame" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
              : pngPending
                ? `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-sky-950/90 text-white p-2 text-center border border-sky-400/30">
                     <p class="text-[11px] font-bold text-sky-200"><i class="fa-solid fa-rotate fa-spin mr-1"></i> Loading PNG Frame ${idx + 1} from Drive...</p>
                   </div>`
                : ""
          }
          <button onclick="manualSlidePoster(-1)" class="slide-nav-btn ${navHiddenClass} absolute left-2 top-1/2 -translate-y-1/2 z-20 w-8 h-8 rounded-full bg-black/60 text-white flex items-center justify-center">
            <i class="fa-solid fa-chevron-left"></i>
          </button>
          <button onclick="manualSlidePoster(1)" class="slide-nav-btn ${navHiddenClass} absolute right-2 top-1/2 -translate-y-1/2 z-20 w-8 h-8 rounded-full bg-black/60 text-white flex items-center justify-center">
            <i class="fa-solid fa-chevron-right"></i>
          </button>
        </div>

        <div class="mt-3 grid grid-cols-2 gap-2">
          <button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 1, enhance: false })"
            class="app-tap py-2.5 px-3 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs sm:text-sm font-bold transition flex items-center justify-center gap-1.5">
            <i class="fa-solid fa-download text-cyan-400"></i> Download Normal
          </button>
          <button type="button" onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 'hq', enhance: true })"
            class="app-tap py-2.5 px-3 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 text-xs sm:text-sm font-extrabold transition flex items-center justify-center gap-1.5 shadow">
            <i class="fa-solid fa-gem"></i> Download Highest
          </button>
        </div>
      </div>
    `;
    })
    .join("");

  const allSection = document.getElementById("client-all-today-section");
  const allGrid = document.getElementById("client-all-today-grid");
  const viewMoreWrap = document.getElementById("client-posters-view-more-wrap");
  const viewMoreBtn = document.getElementById("client-posters-view-more-btn");
  const subTextEl = document.getElementById("client-posters-subtext");
  const readyPosters = todaysPosters.filter(
    (p) => p && p.id !== "sample_today" && p.dataUrl && !p.isAssetRef,
  );
  if (readyPosters.length > 0) {
    allSection.classList.remove("hidden");
    const activeIdx = slideIndex % todaysPosters.length;
    const totalCount = readyPosters.length;
    const hasMore = totalCount > CLIENT_FRONT_POSTER_LIMIT;
    const visiblePosters = clientPosterShowAll
      ? readyPosters
      : readyPosters.slice(0, CLIENT_FRONT_POSTER_LIMIT);
    document.getElementById("client-today-count-pill").textContent = hasMore && !clientPosterShowAll
      ? `Showing ${visiblePosters.length} of ${totalCount} Today`
      : `${totalCount} Poster(s) Today`;
    if (subTextEl) {
      subTextEl.textContent = hasMore && !clientPosterShowAll
        ? `Showing 10 posters for ${formatDisplayDate(liveTodayStr)}. Click "View More" to see all ${totalCount} posters.`
        : `Strictly ${formatDisplayDate(liveTodayStr)} posters. Tap any poster to preview on Frame 1 & Frame 2 above or download.`;
    }
    if (viewMoreWrap && viewMoreBtn) {
      if (hasMore) {
        const remaining = totalCount - CLIENT_FRONT_POSTER_LIMIT;
        viewMoreWrap.classList.remove("hidden");
        viewMoreBtn.innerHTML = clientPosterShowAll
          ? `<i class="fa-solid fa-chevron-up"></i> <span>Show Less (Top 10 Posters)</span>`
          : `<i class="fa-solid fa-images"></i> <span>View More Posters (+${remaining} More)</span>`;
      } else {
        viewMoreWrap.classList.add("hidden");
      }
    }
    const frame1Src = isLoadedAssetValue(leader.png1)
      ? getRenderSrc(leader.png1)
      : "";
    allGrid.innerHTML = visiblePosters
      .map(
        (p, pIdx) => `
      <div class="rounded-xl border ${pIdx === activeIdx ? "border-cyan-400 ring-1 ring-cyan-400/50 bg-slate-900" : "border-slate-800 bg-slate-900/75"} p-2 flex flex-col gap-2 transition">
        <div class="flex items-center justify-between text-[11px] font-bold text-slate-200">
          <span>#${pIdx + 1}</span>
          <span class="text-cyan-300 text-[10px]">${formatDisplayDate(liveTodayStr)}</span>
        </div>
        <button type="button" onclick="selectClientTodayPoster(${pIdx})" title="Preview Poster #${pIdx + 1} on Frames"
          class="relative w-full aspect-4-5 rounded-lg overflow-hidden bg-slate-950 border border-slate-700 hover:border-cyan-400 transition block text-left">
          <img src="${getRenderSrc(p.dataUrl)}" loading="lazy" decoding="async" alt="Poster ${pIdx + 1}" class="w-full h-full object-cover" />
          ${frame1Src ? `<img src="${frame1Src}" loading="lazy" decoding="async" alt="Frame 1" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />` : ""}
        </button>
        <div class="grid grid-cols-3 gap-1">
          <button type="button" onclick="downloadCompositeHD('${leader.id}', 'png1', ${pIdx})"
            class="app-tap py-1.5 px-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-[10px] font-bold transition">
            F1
          </button>
          <button type="button" onclick="downloadCompositeHD('${leader.id}', 'png2', ${pIdx})"
            class="app-tap py-1.5 px-1 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-[10px] font-extrabold transition">
            F2
          </button>
          <button type="button" onclick="downloadBothLeaderFramesHD('${leader.id}', ${pIdx})"
            class="app-tap py-1.5 px-1 rounded-lg bg-gradient-to-r from-cyan-400 to-sky-500 hover:from-cyan-300 hover:to-sky-400 text-slate-950 text-[10px] font-extrabold transition">
            Both
          </button>
        </div>
      </div>
    `,
      )
      .join("");
  } else {
    allSection.classList.add("hidden");
    if (viewMoreWrap) viewMoreWrap.classList.add("hidden");
  }

  const oscaStatusEl = document.getElementById("client-extra-posters-status");
  if (oscaStatusEl) {
    const rawToday = appState.postersByDate[liveTodayStr] || [];
    const pendingCount = rawToday.filter((p) => p && p.isAssetRef).length;
    oscaStatusEl.textContent =
      pendingCount > 0
        ? `1st poster ready • Loading ${pendingCount} more poster(s) in background...`
        : "Download Frame 1 + Frame 2 HD PNG together";
  }

  // Update Top Live Content Stats Strip
  const statPostersEl = document.getElementById("client-stat-posters");
  if (statPostersEl) {
    statPostersEl.textContent = `${readyPosters.length} Ready`;
  }
  const statVideosEl = document.getElementById("client-stat-videos");
  if (statVideosEl) {
    const dedicatedCount = ["reel1", "reel2"].filter(
      (k) => getEffectiveReelVideoForSlot(leader, k, true).source === "leader",
    ).length;
    const sVideoCount = dedicatedCount + getStrictlyCurrentDateReels().length;
    statVideosEl.textContent = `${sVideoCount} Ready`;
  }
  const statFramesEl = document.getElementById("client-stat-frames");
  if (statFramesEl) {
    const readyFrameCount =
      (isLoadedAssetValue(leader.png1) ? 1 : 0) +
      (isLoadedAssetValue(leader.png2) ? 1 : 0);
    statFramesEl.textContent =
      readyFrameCount === 2
        ? "2/2 Ready"
        : readyFrameCount === 1
          ? "1/2 Ready"
          : "Pending";
  }
  const statBillEl = document.getElementById("client-stat-bill");
  if (statBillEl) {
    statBillEl.textContent = hasGeneratedBillPdf(leader)
      ? `${leader.billMeta?.status || "PAID"} • Rs. ${leader.billMeta?.total || 0}`
      : "Rs. 0 • Pending";
  }

  syncAutoSlideButtonsUI();
  syncDownloadQualityControlsUI();
  if (appState.gdriveUrl) {
    hydrateSingleLeaderOnDemand(leader.id);
  }
  scheduleDeferredOscaWebsiteLoad();

  if (!options.preserveScroll) {
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
}

function applyAdminDirectoryToolbarMode(readOnlyFlag) {
  isLeaderDirectoryReadOnly = Boolean(readOnlyFlag);
  const calendarSec = document.getElementById("calendar-section");
  if (calendarSec) calendarSec.classList.toggle("hidden", isLeaderDirectoryReadOnly);

  const addBtn = document.getElementById("add-leader-slot-btn");
  if (addBtn) addBtn.classList.toggle("hidden", isLeaderDirectoryReadOnly);
  const loadBtn = document.getElementById("load-all-leaders-btn");
  if (loadBtn) loadBtn.classList.toggle("hidden", isLeaderDirectoryReadOnly);

  document.querySelectorAll(".admin-only-quality-btn").forEach((el) => {
    el.classList.toggle("hidden", isLeaderDirectoryReadOnly);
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
      ? `View & download today's (${formatDisplayDate(liveTodayStr)}) Posters (Normal / Highest), MP4 Reels & Official Bill PDF. Editing is disabled.`
      : "Numbered #1 to #500. Left: Leader Name | Right: Phone + Delete | Below: Bill Box + 2 PNG Frame Sliders (HD Export) + Permanent Daily Share Link.";
  }

  const searchInp = document.getElementById("bottom-search-input");
  if (searchInp) {
    searchInp.placeholder = isLeaderDirectoryReadOnly
      ? "Search Leader Name or #1..#500 to jump automatically..."
      : "Search Leader Name, Phone Number, or #1..#500 to jump automatically...";
  }
  syncDownloadQualityControlsUI();
}

function activateManagerView() {
  activeClientLeaderId = null;
  document.documentElement.classList.remove("is-client-link", "client-ready");
  const url = new URL(window.location.href);
  url.searchParams.delete("leader");
  url.searchParams.delete("view");
  window.history.replaceState({}, "", url.toString());

  document.getElementById("client-view").classList.add("hidden");
  document.getElementById("client-preview-exit").classList.add("hidden");

  if (!isAdminUnlocked()) {
    document.documentElement.classList.add("admin-locked");
    return;
  }

  document.documentElement.classList.remove("admin-locked");
  document.getElementById("admin-view").classList.remove("hidden");
  document.getElementById("admin-header-controls").classList.remove("hidden");
  document.getElementById("bottom-search-bar").classList.remove("hidden");
  applyAdminDirectoryToolbarMode(false);
  document.getElementById("mode-badge").innerHTML =
    `<i class="fa-solid fa-shield-halved text-[10px]"></i> Admin Control Panel`;

  const lvBtn = document.getElementById("leader-view-btn");
  if (lvBtn) {
    lvBtn.innerHTML = `<i class="fa-solid fa-users-viewfinder"></i><span>Leader View</span><i class="fa-solid fa-arrow-up-right-from-square text-[10px] opacity-90"></i>`;
    lvBtn.onclick = openAllLeadersNewTab;
  }
  renderLeadersBatch(true, true);
}

function exitClientPreview() {
  isPreviewingFromAdmin = false;
  activateManagerView();
}

/*************************************************************************
 * 12. READ-ONLY LEADER VIEW DIRECTORY (?view=leaders)
 *************************************************************************/
function openAllLeadersNewTab() {
  saveStateToDB();
  const url = new URL(getBasePortalUrl());
  url.search = "";
  url.hash = "";
  url.searchParams.set("view", "leaders");
  if (appState.gdriveUrl && !DEFAULT_GDRIVE_URL.trim()) {
    url.searchParams.set("gdrive", appState.gdriveUrl);
  }
  const newWin = window.open(url.toString(), "_blank");
  if (!newWin) {
    window.history.pushState({}, "", url.toString());
    activateAllLeadersDirectoryTab();
    showToast("Opened Read-Only Leader View!", "info");
  }
}

function activateAllLeadersDirectoryTab() {
  if (!isAdminUnlocked()) {
    document.documentElement.classList.add("admin-locked");
    return;
  }
  activeClientLeaderId = null;
  document.documentElement.classList.remove(
    "is-client-link",
    "client-ready",
    "admin-locked",
  );
  document.getElementById("client-view").classList.add("hidden");
  document.getElementById("client-preview-exit").classList.add("hidden");
  document.getElementById("admin-view").classList.remove("hidden");
  document.getElementById("admin-header-controls").classList.remove("hidden");
  document.getElementById("bottom-search-bar").classList.remove("hidden");

  applyAdminDirectoryToolbarMode(true);

  document.getElementById("mode-badge").innerHTML =
    `<i class="fa-solid fa-eye text-[10px]"></i> Read-Only Leader View (${formatDisplayDate(liveTodayStr)})`;

  const lvBtn = document.getElementById("leader-view-btn");
  if (lvBtn) {
    lvBtn.innerHTML = `<i class="fa-regular fa-calendar-days"></i><span>Back to Admin</span>`;
    lvBtn.onclick = activateManagerView;
  }

  renderLeadersBatch(true, true);
  window.scrollTo({ top: 0, behavior: "smooth" });
}

/*************************************************************************
 * 13. GOOGLE DRIVE MULTI-FILE CLOUD SYNC & CROSS-DEVICE MERGE ENGINE
 *************************************************************************/
function openGDriveModal() {
  document.getElementById("gdrive-url-input").value = appState.gdriveUrl;
  updateGDriveStatus();
  const modal = document.getElementById("gdrive-modal");
  modal.classList.remove("hidden");
  modal.classList.add("flex");
}

function closeGDriveModal() {
  const modal = document.getElementById("gdrive-modal");
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

function updateGDriveStatus() {
  const dot = document.getElementById("gdrive-dot");
  const statusEl = document.getElementById("gdrive-status-text");
  if (appState.gdriveUrl) {
    dot.className = "w-2 h-2 rounded-full bg-emerald-400";
    if (statusEl)
      statusEl.textContent =
        "Status: Connected to Google Drive (Phone + Laptop Auto-Sync Active)";
  } else {
    dot.className = "w-2 h-2 rounded-full bg-amber-400";
    if (statusEl)
      statusEl.textContent =
        "Status: Not connected (Paste your Google Apps Script /exec URL above)";
  }
}

async function saveGDriveUrl() {
  const val = document.getElementById("gdrive-url-input").value.trim();
  if (val && !val.includes("script.google.com/macros/")) {
    showToast(
      "Please paste a valid Google Apps Script Web App URL ending with /exec.",
      "error",
    );
    return;
  }
  appState.gdriveUrl = val;
  localStorage.setItem("osca_gdrive_url", val);
  await saveStateToDB();
  updateGDriveStatus();
  if (val) {
    await manualFullCloudRefreshAndSync();
  } else {
    showToast("Google Drive URL cleared.", "info");
  }
}

function copyCrossDeviceAdminLink() {
  if (!appState.gdriveUrl) {
    showToast("Please connect your Google Apps Script URL first.", "error");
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
  showToast(
    "Cross-Device Link copied! Open once on your other device.",
    "success",
  );
}

function copyAppsScriptCode() {
  const el = document.getElementById("apps-script-code");
  el.select();
  document.execCommand("copy");
  showToast("Google Apps Script code copied!", "success");
}

let lastCloudPullAt = 0;

async function fetchJsonWithTimeout(
  url,
  options = {},
  timeoutMs = DRIVE_FETCH_TIMEOUT_MS,
) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    if (!res.ok) return null;
    return await res.json();
  } catch (err) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function postToDriveWithRetry(payloadObj, retries = 3) {
  const bodyStr = JSON.stringify(payloadObj);
  const timeoutMs = Math.min(
    65000,
    Math.max(25000, Math.round((bodyStr.length / 100000) * 1500)),
  );
  for (let attempt = 1; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      await fetch(appState.gdriveUrl, {
        method: "POST",
        mode: "no-cors",
        headers: { "Content-Type": "text/plain;charset=utf-8" },
        body: bodyStr,
        signal: controller.signal,
      });
      return true;
    } catch (err) {
      if (attempt === retries) throw err;
      await new Promise((r) => setTimeout(r, 500 * attempt));
    } finally {
      clearTimeout(timer);
    }
  }
  return false;
}

function buildCompactStatePayload(forceUploadAll = false) {
  const todayUnsynced = [];
  const leaderUnsynced = [];
  const otherDateUnsynced = [];
  const seenUploadIds = new Set();
  const compactPostersByDate = {};
  const compactReelsByDate = {};
  const delSet = new Set(appState.deletedAssetIds || []);

  const sortedDateKeys = Object.keys(appState.postersByDate).sort((a, b) => {
    if (a === liveTodayStr) return -1;
    if (b === liveTodayStr) return 1;
    return a.localeCompare(b);
  });

  sortedDateKeys.forEach((dateKey) => {
    const targetQueue =
      dateKey === liveTodayStr ? todayUnsynced : otherDateUnsynced;
    const list = (appState.postersByDate[dateKey] || [])
      .filter((p) => p && p.id && !delSet.has(p.id))
      .map((p) => {
        if (p && p.dataUrl && p.dataUrl.startsWith("data:")) {
          if (
            (forceUploadAll || !syncedAssetIds.has(p.id)) &&
            !seenUploadIds.has(p.id)
          ) {
            targetQueue.push({ assetId: p.id, dataUrl: p.dataUrl });
            seenUploadIds.add(p.id);
          }
          return {
            id: p.id,
            name: p.name,
            uploadedAt: p.uploadedAt || Date.now(),
            isAssetRef: true,
          };
        }
        return p;
      });
    if (list.length > 0) compactPostersByDate[dateKey] = list;
  });

  Object.keys(appState.reelsByDate || {}).forEach((dateKey) => {
    const targetQueue =
      dateKey === liveTodayStr ? todayUnsynced : otherDateUnsynced;
    const rList = (appState.reelsByDate[dateKey] || [])
      .filter((r) => r && r.id && !delSet.has(r.id))
      .map((r) => {
        if (
          r &&
          r.dataUrl &&
          r.dataUrl.startsWith("data:") &&
          r.dataUrl.length <= 20000000
        ) {
          if (
            (forceUploadAll || !syncedAssetIds.has(r.id)) &&
            !seenUploadIds.has(r.id)
          ) {
            targetQueue.push({ assetId: r.id, dataUrl: r.dataUrl });
            seenUploadIds.add(r.id);
          }
          return {
            id: r.id,
            name: r.name,
            type: r.type || "video/mp4",
            width: r.width || 1080,
            height: r.height || 1350,
            size: r.size || 0,
            dateKey: r.dateKey || dateKey,
            uploadedAt: r.uploadedAt || Date.now(),
            isAssetRef: true,
          };
        }
        return r;
      });
    if (rList.length > 0) compactReelsByDate[dateKey] = rList;
  });

  // Sort strictly by leader number (#1, #2, #3...) and queue PNG 1 + PNG 2 together per leader
  const orderedLeaders = [...appState.leaders].sort(
    (a, b) => (a.number || 0) - (b.number || 0),
  );
  const compactLeaders = orderedLeaders.map((l) => {
    const copy = {
      id: l.id,
      number: l.number,
      name: l.name,
      phone: l.phone,
      address: l.address || "",
      portalPassword: l.portalPassword || "",
      portalPasswordHash:
        l.portalPasswordHash ||
        (l.portalPassword ? sha256Hex(l.portalPassword) : ""),
      customShareLink: l.customShareLink || "",
      png1: l.png1,
      png1Id: l.png1Id,
      png1Date: l.png1Date || "",
      png2: l.png2,
      png2Id: l.png2Id,
      png2Date: l.png2Date || "",
      reel1Png: l.reel1Png || null,
      reel1PngId: l.reel1PngId || null,
      reel1PngDate: l.reel1PngDate || "",
      reel2Png: l.reel2Png || null,
      reel2PngId: l.reel2PngId || null,
      reel2PngDate: l.reel2PngDate || "",
      reel: l.reel1 || l.reel || null,
      reel1: l.reel1 || l.reel || null,
      reel2: l.reel2 || null,
      bill: l.bill,
      billMeta: l.billMeta || null,
      isDeleted: Boolean(l.isDeleted),
      deletedAt: Number(l.deletedAt) || 0,
      updatedAt: l.updatedAt || 0,
    };
    ["png1", "png2", "reel1Png", "reel2Png"].forEach((pk) => {
      if (copy[pk] && copy[pk].startsWith("data:")) {
        const aid = copy[`${pk}Id`] || `${pk}_${copy.id}`;
        copy[`${pk}Id`] = aid;
        if (
          (forceUploadAll || !syncedAssetIds.has(aid)) &&
          !seenUploadIds.has(aid)
        ) {
          leaderUnsynced.push({ assetId: aid, dataUrl: copy[pk] });
          seenUploadIds.add(aid);
        }
        copy[pk] = "__ASSET_REF__";
      }
    });
    ["reel1", "reel2"].forEach((rk) => {
      if (copy[rk] && copy[rk].dataUrl && copy[rk].dataUrl.startsWith("data:")) {
        const aid = copy[rk].id || `${rk}_${copy.id}`;
        if (copy[rk].dataUrl.length <= 20000000) {
          if (
            (forceUploadAll || !syncedAssetIds.has(aid)) &&
            !seenUploadIds.has(aid)
          ) {
            leaderUnsynced.push({ assetId: aid, dataUrl: copy[rk].dataUrl });
            seenUploadIds.add(aid);
          }
          copy[rk] = {
            id: aid,
            name: copy[rk].name,
            type: copy[rk].type || "video/mp4",
            width: copy[rk].width || 1080,
            height: copy[rk].height || 1350,
            size: copy[rk].size || 0,
            dateKey: copy[rk].dateKey || "",
            uploadedAt: copy[rk].uploadedAt || 0,
            isAssetRef: true,
          };
        } else {
          copy[rk] = null;
        }
      }
    });
    copy.reel = copy.reel1;
    if (
      copy.bill &&
      copy.bill.dataUrl &&
      copy.bill.dataUrl.startsWith("data:")
    ) {
      const aid = copy.bill.id || `bill_${copy.id}`;
      if (
        (forceUploadAll || !syncedAssetIds.has(aid)) &&
        !seenUploadIds.has(aid)
      ) {
        leaderUnsynced.push({ assetId: aid, dataUrl: copy.bill.dataUrl });
        seenUploadIds.add(aid);
      }
      copy.bill = {
        id: aid,
        name: copy.bill.name,
        type: copy.bill.type,
        isAssetRef: true,
      };
    }
    return copy;
  });

  const unsyncedAssets = [
    ...todayUnsynced,
    ...leaderUnsynced,
    ...otherDateUnsynced,
  ];
  return {
    compactPostersByDate,
    compactReelsByDate,
    compactLeaders,
    unsyncedAssets,
  };
}

function buildAssetUploadBatches(
  assets,
  maxAssetsPerBatch = 3,
  maxBytesPerBatch = 3500000,
) {
  const batches = [];
  let current = [];
  let currentBytes = 0;

  for (const asset of assets) {
    const size = (asset.dataUrl || "").length;
    if (
      current.length > 0 &&
      (current.length >= maxAssetsPerBatch ||
        currentBytes + size > maxBytesPerBatch)
    ) {
      batches.push(current);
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
async function manualFullCloudRefreshAndSync() {
  if (!appState.gdriveUrl) {
    openGDriveModal();
    showToast(
      "Paste your Google Apps Script /exec URL to connect Phone & Laptop.",
      "info",
    );
    return;
  }
  showToast("Syncing between Phone, Laptop & Google Drive...", "info");
  await loadFromGoogleDrive(false);
  await syncNowToCloud(false);
}

async function syncNowToCloud(silent = false, forceUploadAll = false) {
  await saveStateToDB();
  if (!appState.gdriveUrl) {
    if (!silent)
      showToast(
        "Saved locally! Connect Google Drive URL to sync across devices.",
        "info",
      );
    return;
  }
  if (isSyncingNow) {
    pendingSyncAfterCurrent = true;
    return;
  }
  isSyncingNow = true;
  setSyncPillVisible(true, "Syncing to Drive...");

  const progressEl = document.getElementById("sync-progress-text");
  let needsBackgroundPull = false;

  try {
    const {
      compactPostersByDate,
      compactReelsByDate,
      compactLeaders,
      unsyncedAssets,
    } = buildCompactStatePayload(forceUploadAll);

    // Fast metadata-only merge first so saveBatch can combine state cleanly
    const remoteState = await fetchJsonWithTimeout(
      `${appState.gdriveUrl}?action=getState&t=${Date.now()}`,
      { cache: "no-store" },
      12000,
    );
    if (remoteState && remoteState.apiVersion) {
      setRemoteApiVersion(remoteState.apiVersion);
    }

    const deletedSet = new Set([
      ...(appState.deletedAssetIds || []),
      ...(remoteState && Array.isArray(remoteState.deletedAssetIds)
        ? remoteState.deletedAssetIds
        : []),
    ]);
    appState.deletedAssetIds = Array.from(deletedSet).slice(-1500);

    const deletedLeaderSet = new Set(
      [
        ...(appState.deletedLeaderIds || []),
        ...(remoteState && Array.isArray(remoteState.deletedLeaderIds)
          ? remoteState.deletedLeaderIds
          : []),
      ]
        .map((id) =>
          String(id)
            .replace(/^leader_/i, "")
            .trim(),
        )
        .filter(Boolean),
    );

    if (remoteState && remoteState.postersByDate) {
      Object.keys(remoteState.postersByDate).forEach((dateKey) => {
        const localList = (compactPostersByDate[dateKey] || []).filter(
          (p) => p && !deletedSet.has(p.id),
        );
        const seen = new Set(localList.map((p) => p.id));
        (remoteState.postersByDate[dateKey] || []).forEach((rItem) => {
          if (
            rItem &&
            rItem.id &&
            !seen.has(rItem.id) &&
            !deletedSet.has(rItem.id)
          ) {
            localList.push(rItem);
            seen.add(rItem.id);
            needsBackgroundPull = true;
          }
        });
        if (localList.length > 0) compactPostersByDate[dateKey] = localList;
        else delete compactPostersByDate[dateKey];
      });
    }

    if (remoteState && remoteState.reelsByDate) {
      Object.keys(remoteState.reelsByDate).forEach((dateKey) => {
        const localList = (compactReelsByDate[dateKey] || []).filter(
          (r) => r && !deletedSet.has(r.id),
        );
        const seen = new Set(localList.map((r) => r.id));
        (remoteState.reelsByDate[dateKey] || []).forEach((rItem) => {
          if (
            rItem &&
            rItem.id &&
            !seen.has(rItem.id) &&
            !deletedSet.has(rItem.id)
          ) {
            localList.push(rItem);
            seen.add(rItem.id);
            needsBackgroundPull = true;
          }
        });
        if (localList.length > 0) compactReelsByDate[dateKey] = localList;
        else delete compactReelsByDate[dateKey];
      });
    }

    if (remoteState && Array.isArray(remoteState.leaders)) {
      const remoteMap = new Map(remoteState.leaders.map((l) => [l.id, l]));
      compactLeaders.forEach((localL, i) => {
        const remoteL = remoteMap.get(localL.id);
        const leaderKey = String(localL.number);
        const localDeletedAt = Number(localL.deletedAt) || 0;
        const remoteDeletedAt = Number(remoteL?.deletedAt) || 0;
        const localUpdated = Number(localL.updatedAt) || 0;
        const remoteUpdated = Number(remoteL?.updatedAt) || 0;

        // If either side deleted more recently than the newest active edit, keep deleted
        const newestDelete = Math.max(
          localL.isDeleted ? Math.max(localDeletedAt, localUpdated) : 0,
          remoteL?.isDeleted ? Math.max(remoteDeletedAt, remoteUpdated) : 0,
        );
        const newestActive = Math.max(
          !localL.isDeleted ? localUpdated : 0,
          remoteL && !remoteL.isDeleted ? remoteUpdated : 0,
        );

        if (newestDelete > 0 && newestDelete >= newestActive) {
          deletedLeaderSet.add(leaderKey);
          compactLeaders[i] = {
            id: localL.id,
            number: localL.number,
            name: "",
            phone: "",
            address: "",
            portalPassword: "",
            portalPasswordHash: "",
            customShareLink: "",
            png1: null,
            png1Id: null,
            png2: null,
            png2Id: null,
            reel: null,
            bill: null,
            billMeta: null,
            isDeleted: true,
            deletedAt: newestDelete,
            updatedAt: newestDelete,
          };
          return;
        }

        if (newestActive > newestDelete) {
          deletedLeaderSet.delete(leaderKey);
        }

        if (remoteL && !remoteL.isDeleted && remoteUpdated > localUpdated) {
          const merged = { ...remoteL, isDeleted: false, deletedAt: 0 };
          if (merged.png1Id && deletedSet.has(merged.png1Id)) {
            merged.png1 = null;
            merged.png1Id = null;
          }
          if (merged.png2Id && deletedSet.has(merged.png2Id)) {
            merged.png2 = null;
            merged.png2Id = null;
          }
          if (merged.bill && merged.bill.id && deletedSet.has(merged.bill.id)) {
            merged.bill = null;
          }
          if (merged.reel1PngId && deletedSet.has(merged.reel1PngId)) {
            merged.reel1Png = null;
            merged.reel1PngId = null;
          }
          if (merged.reel2PngId && deletedSet.has(merged.reel2PngId)) {
            merged.reel2Png = null;
            merged.reel2PngId = null;
          }
          if (merged.reel && merged.reel.id && deletedSet.has(merged.reel.id)) {
            merged.reel = null;
          }
          if (merged.reel1 && merged.reel1.id && deletedSet.has(merged.reel1.id)) {
            merged.reel1 = null;
          }
          if (merged.reel2 && merged.reel2.id && deletedSet.has(merged.reel2.id)) {
            merged.reel2 = null;
          }
          // Never drop local non-deleted PNG/Media slots that aren't present in stale remote state
          ["png1", "png2", "reel1Png", "reel2Png"].forEach((pk) => {
            const idKey = `${pk}Id`;
            if (!merged[pk] && localL[pk] && (!localL[idKey] || !deletedSet.has(localL[idKey]))) {
              merged[pk] = localL[pk];
              merged[idKey] = localL[idKey] || merged[idKey] || null;
              if (localL[`${pk}Date`]) merged[`${pk}Date`] = localL[`${pk}Date`];
            }
          });
          compactLeaders[i] = merged;
          needsBackgroundPull = true;
        } else if (remoteL && !remoteL.isDeleted) {
          // Local is newer (e.g. edited name/phone/bill), but rescue any non-deleted remote PNG/Reel/Bill missing locally
          ["png1", "png2", "reel1Png", "reel2Png"].forEach((pk) => {
            const idKey = `${pk}Id`;
            if (!localL[pk] && !localL[idKey] && remoteL[pk] && (!remoteL[idKey] || !deletedSet.has(remoteL[idKey]))) {
              localL[pk] = remoteL[pk];
              localL[idKey] = remoteL[idKey] || null;
              if (remoteL[`${pk}Date`]) localL[`${pk}Date`] = remoteL[`${pk}Date`];
              needsBackgroundPull = true;
            }
          });
          if (!localL.bill && remoteL.bill && (!remoteL.bill.id || !deletedSet.has(remoteL.bill.id))) {
            localL.bill = remoteL.bill;
            needsBackgroundPull = true;
          }
          if (!localL.reel1 && remoteL.reel1 && (!remoteL.reel1.id || !deletedSet.has(remoteL.reel1.id))) {
            localL.reel1 = remoteL.reel1;
            localL.reel = remoteL.reel1;
            needsBackgroundPull = true;
          }
          if (!localL.reel2 && remoteL.reel2 && (!remoteL.reel2.id || !deletedSet.has(remoteL.reel2.id))) {
            localL.reel2 = remoteL.reel2;
            needsBackgroundPull = true;
          }
        }
      });
    }

    appState.deletedLeaderIds = Array.from(deletedLeaderSet).slice(-500);

    const finalStatePayload = {
      postersByDate: compactPostersByDate,
      reelsByDate: compactReelsByDate,
      leaders: compactLeaders,
      deletedAssetIds: appState.deletedAssetIds,
      deletedLeaderIds: appState.deletedLeaderIds,
      savedAt: Date.now(),
    };

    if (remoteApiVersion >= 2 && unsyncedAssets.length > 0) {
      const batches = buildAssetUploadBatches(unsyncedAssets, 3, 3500000);
      let completed = 0;
      for (let bIdx = 0; bIdx < batches.length; bIdx++) {
        const batch = batches[bIdx];
        const isLastBatch = bIdx === batches.length - 1;
        await postToDriveWithRetry({
          action: "saveBatch",
          assets: batch,
          payload: isLastBatch ? finalStatePayload : null,
        });
        batch.forEach((a) => syncedAssetIds.add(a.assetId));
        completed += batch.length;
        const statusMsg = `Batch Uploading ${completed}/${unsyncedAssets.length} file(s)...`;
        if (progressEl) {
          progressEl.classList.remove("hidden");
          progressEl.textContent = statusMsg;
        }
        setSyncPillVisible(true, statusMsg);
      }
      await saveStateToDB();
    } else {
      if (unsyncedAssets.length > 0) {
        let completed = 0;
        await runWithConcurrency(
          unsyncedAssets,
          UPLOAD_CONCURRENCY,
          async (asset) => {
            await postToDriveWithRetry({
              action: "saveAsset",
              assetId: asset.assetId,
              dataUrl: asset.dataUrl,
            });
            syncedAssetIds.add(asset.assetId);
            completed++;
            const statusMsg = `Uploading ${completed}/${unsyncedAssets.length} new file(s)...`;
            if (progressEl) {
              progressEl.classList.remove("hidden");
              progressEl.textContent = statusMsg;
            }
            setSyncPillVisible(true, statusMsg);
          },
        );
        await saveStateToDB();
      }

      await postToDriveWithRetry({
        action: "saveState",
        payload: finalStatePayload,
      });
      await saveStateToDB();
    }

    if (progressEl) progressEl.classList.add("hidden");
    if (!silent) {
      showToast(
        unsyncedAssets.length > 0
          ? `Synced ${unsyncedAssets.length} new file(s) to Drive!`
          : "Synced across devices!",
        "success",
      );
    }
  } catch (err) {
    console.error(err);
    if (progressEl) progressEl.classList.add("hidden");
    if (!silent)
      showToast(
        "Drive sync failed. Check Apps Script URL & deployment.",
        "error",
      );
  } finally {
    isSyncingNow = false;
    setSyncPillVisible(false);
    if (pendingSyncAfterCurrent) {
      pendingSyncAfterCurrent = false;
      syncNowToCloud(true);
    } else if (needsBackgroundPull) {
      loadFromGoogleDrive(false);
    }
  }
}

async function fetchDriveAsset(assetId) {
  if (!appState.gdriveUrl || !assetId) return null;
  const data = await fetchJsonWithTimeout(
    `${appState.gdriveUrl}?action=getAsset&id=${encodeURIComponent(assetId)}&t=${Date.now()}`,
    { cache: "no-store" },
    15000,
  );
  return data && data.dataUrl ? data.dataUrl : null;
}

async function restoreFromDriveManual() {
  if (!appState.gdriveUrl) {
    showToast("Enter and connect your Google Apps Script URL first.", "error");
    return;
  }
  showToast("Fetching latest posters & PNGs from Google Drive...", "info");
  await loadFromGoogleDrive(true);
}

async function scanDriveByDateAndName() {
  if (!appState.gdriveUrl) {
    showToast("Enter and connect your Google Apps Script URL first.", "error");
    return;
  }
  showToast("Scanning Google Drive folders by Date & Leader Name...", "info");
  await loadFromGoogleDrive(true, { scanFolders: true });
}

function applyLeaderAssetToMemory(leader, slot, assetId, dataUrl, meta) {
  if (!dataUrl || !leader) return false;
  if (
    slot === "png1" ||
    slot === "png2" ||
    slot === "reel1Png" ||
    slot === "reel2Png"
  ) {
    leader[slot] = dataUrl;
    leader[`${slot}Id`] = assetId;
  } else if ((slot === "reel" || slot === "reel1" || slot === "reel2") && meta) {
    const rObj = {
      id: assetId,
      name: meta.name || `${slot}_4x5.mp4`,
      type: meta.type || "video/mp4",
      width: meta.width || 1080,
      height: meta.height || 1350,
      size: meta.size || 0,
      dateKey: meta.dateKey || "",
      uploadedAt: meta.uploadedAt || 0,
      dataUrl,
    };
    const targetSlot = slot === "reel" ? "reel1" : slot;
    leader[targetSlot] = rObj;
    if (targetSlot === "reel1") leader.reel = rObj;
  } else if (slot === "bill" && meta) {
    leader.bill = {
      id: assetId,
      name: meta.name,
      type: meta.type,
      dataUrl,
    };
  }
  syncedAssetIds.add(assetId);
  return true;
}

function setClientLoadingStatus(msg) {
  const el = document.getElementById("client-loading-status");
  if (el) el.textContent = msg;
}

function wipeLeaderSlotAsDeleted(target, deletedAtTs = Date.now()) {
  const key = String(
    (target && typeof target === "object"
      ? target.number || target.id
      : target) || "",
  )
    .replace(/^leader_/i, "")
    .trim();
  if (!key) return null;

  markLeaderDeleted(key);
  const ts = Number(deletedAtTs) || Date.now();
  const idx = appState.leaders.findIndex(
    (l) => l.id === key || String(l.number) === key,
  );
  if (idx !== -1) {
    const prev = appState.leaders[idx];
    const oldIds = [
      prev.png1Id,
      prev.png2Id,
      prev.reel1PngId,
      prev.reel2PngId,
      prev.bill && prev.bill.id,
      prev.reel && prev.reel.id,
      prev.reel1 && prev.reel1.id,
      prev.reel2 && prev.reel2.id,
    ].filter(Boolean);
    if (oldIds.length) markAssetsDeleted(oldIds);
    appState.leaders[idx] = {
      id: key,
      number: Number(key) || prev.number,
      name: "",
      phone: "",
      address: "",
      portalPassword: "",
      portalPasswordHash: "",
      customShareLink: "",
      png1: null,
      png1Id: null,
      png2: null,
      png2Id: null,
      reel1Png: null,
      reel1PngId: null,
      reel2Png: null,
      reel2PngId: null,
      reel: null,
      reel1: null,
      reel2: null,
      bill: null,
      billMeta: null,
      isDeleted: true,
      deletedAt: ts,
      updatedAt: ts,
    };
    return appState.leaders[idx];
  }
  return null;
}

function upsertClientLeaderInState(remoteLeader) {
  if (!remoteLeader) return null;
  if (remoteLeader.isDeleted) {
    return wipeLeaderSlotAsDeleted(
      remoteLeader,
      remoteLeader.deletedAt || remoteLeader.updatedAt || Date.now(),
    );
  }
  const idx = appState.leaders.findIndex(
    (l) =>
      l.id === remoteLeader.id ||
      String(l.number) === String(remoteLeader.number),
  );
  const prev = idx !== -1 ? appState.leaders[idx] : {};
  const delSet = new Set(appState.deletedAssetIds || []);
  const pickLeaderSlotAsset = (slotProp) => {
    const idProp = `${slotProp}Id`;
    const rVal = remoteLeader[slotProp];
    const rId = remoteLeader[idProp];
    const pVal = prev[slotProp];
    const pId = prev[idProp];
    if (rId && delSet.has(rId)) return { val: null, id: null };
    if (isLoadedAssetValue(rVal)) return { val: rVal, id: rId || pId || null };
    if (rId && !delSet.has(rId)) {
      if (isLoadedAssetValue(pVal) && pId === rId) return { val: pVal, id: pId };
      return { val: "__ASSET_REF__", id: rId };
    }
    if (isLoadedAssetValue(pVal) && (!pId || !delSet.has(pId))) {
      return { val: pVal, id: pId || null };
    }
    if (pId && !delSet.has(pId)) {
      return { val: pVal || "__ASSET_REF__", id: pId };
    }
    return { val: null, id: null };
  };
  const mPng1 = pickLeaderSlotAsset("png1");
  const mPng2 = pickLeaderSlotAsset("png2");
  const mR1Png = pickLeaderSlotAsset("reel1Png");
  const mR2Png = pickLeaderSlotAsset("reel2Png");
  const merged = {
    id: remoteLeader.id || prev.id || String(remoteLeader.number),
    number: remoteLeader.number || prev.number,
    name: remoteLeader.name || prev.name || `Leader #${remoteLeader.number}`,
    phone:
      remoteLeader.phone !== undefined ? remoteLeader.phone : prev.phone || "",
    address:
      remoteLeader.address !== undefined
        ? remoteLeader.address
        : prev.address || "",
    portalPassword:
      remoteLeader.portalPassword !== undefined
        ? remoteLeader.portalPassword
        : prev.portalPassword || "",
    portalPasswordHash:
      remoteLeader.portalPasswordHash !== undefined
        ? remoteLeader.portalPasswordHash
        : prev.portalPasswordHash ||
          (remoteLeader.portalPassword
            ? sha256Hex(remoteLeader.portalPassword)
            : ""),
    customShareLink: remoteLeader.customShareLink || prev.customShareLink || "",
    png1: mPng1.val,
    png1Id: mPng1.id,
    png1Date: remoteLeader.png1Date || prev.png1Date || "",
    png2: mPng2.val,
    png2Id: mPng2.id,
    png2Date: remoteLeader.png2Date || prev.png2Date || "",
    reel1Png: mR1Png.val,
    reel1PngId: mR1Png.id,
    reel1PngDate: remoteLeader.reel1PngDate || prev.reel1PngDate || "",
    reel2Png: mR2Png.val,
    reel2PngId: mR2Png.id,
    reel2PngDate: remoteLeader.reel2PngDate || prev.reel2PngDate || "",
    reel:
      (remoteLeader.reel1 && remoteLeader.reel1.dataUrl && remoteLeader.reel1) ||
      (remoteLeader.reel && remoteLeader.reel.dataUrl && remoteLeader.reel) ||
      prev.reel1 ||
      prev.reel ||
      null,
    reel1:
      (remoteLeader.reel1 && remoteLeader.reel1.dataUrl && remoteLeader.reel1) ||
      (remoteLeader.reel && remoteLeader.reel.dataUrl && remoteLeader.reel) ||
      prev.reel1 ||
      prev.reel ||
      null,
    reel2:
      remoteLeader.reel2 && remoteLeader.reel2.dataUrl
        ? remoteLeader.reel2
        : prev.reel2 || null,
    bill:
      remoteLeader.bill && remoteLeader.bill.dataUrl
        ? remoteLeader.bill
        : prev.bill || null,
    billMeta:
      remoteLeader.billMeta !== undefined
        ? remoteLeader.billMeta
        : prev.billMeta || null,
    isDeleted: false,
    deletedAt: 0,
    updatedAt: Math.max(prev.updatedAt || 0, remoteLeader.updatedAt || 0),
  };
  if (merged.png1 && merged.png1Id) syncedAssetIds.add(merged.png1Id);
  if (merged.png2 && merged.png2Id) syncedAssetIds.add(merged.png2Id);
  if (idx !== -1) {
    appState.leaders[idx] = merged;
  } else {
    appState.leaders.push(merged);
  }
  return merged;
}

/**
 * Ultra-fast Client Link (?leader=<id>) loader:
 * 1) Fetches 1st today poster + Leader's PNG 1 & PNG 2 FIRST in 1 fast call (or 3 parallel calls on v1).
 * 2) Immediately opens the client view without waiting for remaining today posters.
 * 3) Hydrates remaining today posters (#2, #3...) silently in the background.
 */
async function loadClientFastFromDrive(leaderParam, options = {}) {
  if (!appState.gdriveUrl || isPullingNow) return false;
  isPullingNow = true;
  lastCloudPullAt = Date.now();
  const isBg = Boolean(options.isBackground);
  if (!isBg) {
    setClientLoadingStatus("Loading 1st Poster & Your PNG Frames...");
  }

  try {
    const urlParams = new URLSearchParams(window.location.search);
    const matchedLocal = resolveLeaderByParam(leaderParam);
    const driveLookupId =
      options.idHint ||
      urlParams.get("id") ||
      (matchedLocal && matchedLocal.id) ||
      leaderParam;
    const authPwHash =
      options.pwHash ||
      sessionStorage.getItem(`osca_client_auth_${driveLookupId}`) ||
      (matchedLocal ? sessionStorage.getItem(`osca_client_auth_${matchedLocal.id}`) : "") ||
      "";
    const fastUrl = `${appState.gdriveUrl}?action=getLeaderFast&id=${encodeURIComponent(driveLookupId)}&date=${encodeURIComponent(liveTodayStr)}&firstOnly=1${authPwHash ? `&pwHash=${encodeURIComponent(authPwHash)}` : ""}&t=${Date.now()}`;
    const data = await fetchJsonWithTimeout(
      fastUrl,
      { cache: "no-store" },
      9000,
    );
    if (!data) return false;

    if (data.apiVersion) setRemoteApiVersion(data.apiVersion);

    const deletedSet = new Set([
      ...(appState.deletedAssetIds || []),
      ...(Array.isArray(data.deletedAssetIds) ? data.deletedAssetIds : []),
    ]);
    appState.deletedAssetIds = Array.from(deletedSet).slice(-500);

    const deletedLeaderSet = new Set(
      [
        ...(appState.deletedLeaderIds || []),
        ...(Array.isArray(data.deletedLeaderIds) ? data.deletedLeaderIds : []),
      ]
        .map((id) =>
          String(id)
            .replace(/^leader_/i, "")
            .trim(),
        )
        .filter(Boolean),
    );
    appState.deletedLeaderIds = Array.from(deletedLeaderSet).slice(-500);

    const cleanedParam = String(leaderParam)
      .replace(/^leader_/i, "")
      .trim();
    const existingLocalLeader = appState.leaders.find(
      (l) =>
        l.id === leaderParam ||
        l.id === cleanedParam ||
        String(l.number) === cleanedParam,
    );

    const existingToday = appState.postersByDate[liveTodayStr] || [];
    const existingById = new Map(
      existingToday.filter((p) => p && p.id).map((p) => [p.id, p]),
    );
    let extraPosterRefs = [];

    if (data.fastBundle) {
      if (data.lockedByServer && data.leader) {
        unmarkLeaderDeleted(data.leader.number || data.leader.id);
        upsertClientLeaderInState(data.leader);
        ensureLeaderSlots();
        saveStateToDB();
        enterClientSharedView(leaderParam, { preserveScroll: isBg });
        return true;
      }
      if (data.leaderDeleted || (data.leader && data.leader.isDeleted)) {
        wipeLeaderSlotAsDeleted(
          leaderParam,
          data.leader?.deletedAt || Date.now(),
        );
        ensureLeaderSlots();
        saveStateToDB();
        enterClientSharedView(leaderParam, { preserveScroll: isBg });
        return true;
      }

      if (data.leader) {
        const localDeletedAt = existingLocalLeader?.isDeleted
          ? Math.max(
              Number(existingLocalLeader.deletedAt) || 0,
              Number(existingLocalLeader.updatedAt) || 0,
            )
          : 0;
        const remoteUpdated = Number(data.leader.updatedAt) || 0;
        const serverSaysDeleted =
          deletedLeaderSet.has(String(data.leader.number || cleanedParam)) &&
          remoteUpdated <= localDeletedAt;

        if (
          (localDeletedAt > 0 && localDeletedAt >= remoteUpdated) ||
          serverSaysDeleted
        ) {
          wipeLeaderSlotAsDeleted(data.leader, localDeletedAt || Date.now());
          ensureLeaderSlots();
          saveStateToDB();
          enterClientSharedView(leaderParam, { preserveScroll: isBg });
          return true;
        }

        unmarkLeaderDeleted(data.leader.number || data.leader.id);
        const fastMerged = upsertClientLeaderInState(data.leader);
        if (fastMerged) {
          const fastAssetFetches = [];
          ["png1", "png2", "reel1Png", "reel2Png"].forEach((pk) => {
            const vid = data.leader[`${pk}Id`] || fastMerged[`${pk}Id`];
            if (
              vid &&
              !deletedSet.has(vid) &&
              (!isLoadedAssetValue(fastMerged[pk]) || fastMerged[`${pk}Id`] !== vid)
            ) {
              fastAssetFetches.push(
                fetchDriveAsset(vid).then((url) => {
                  if (url) applyLeaderAssetToMemory(fastMerged, pk, vid, url);
                }),
              );
            }
          });
          if (fastAssetFetches.length > 0) {
            await Promise.all(fastAssetFetches);
          }
        }
      } else if (deletedLeaderSet.has(cleanedParam)) {
        wipeLeaderSlotAsDeleted(cleanedParam, Date.now());
        ensureLeaderSlots();
        saveStateToDB();
        enterClientSharedView(leaderParam, { preserveScroll: isBg });
        return true;
      }

      const refs = (
        Array.isArray(data.todayPosterRefs) ? data.todayPosterRefs : []
      ).filter((r) => r && r.id && !deletedSet.has(r.id));
      const firstHydrated =
        Array.isArray(data.todayPosters) && data.todayPosters[0]
          ? data.todayPosters[0]
          : null;
      const mergedToday = [];

      refs.forEach((ref, idx) => {
        if (
          idx === 0 &&
          firstHydrated &&
          firstHydrated.id === ref.id &&
          firstHydrated.dataUrl
        ) {
          syncedAssetIds.add(ref.id);
          mergedToday.push({
            id: ref.id,
            name: firstHydrated.name || ref.name,
            dataUrl: firstHydrated.dataUrl,
            uploadedAt: ref.uploadedAt || Date.now(),
          });
        } else {
          const cached = existingById.get(ref.id);
          if (cached && cached.dataUrl && !cached.isAssetRef) {
            syncedAssetIds.add(ref.id);
            mergedToday.push(cached);
          } else {
            const placeholder = {
              id: ref.id,
              name: ref.name,
              uploadedAt: ref.uploadedAt || Date.now(),
              isAssetRef: true,
            };
            mergedToday.push(placeholder);
            extraPosterRefs.push(placeholder);
          }
        }
      });

      if (refs.length > 0 || existingToday.length > 0) {
        if (mergedToday.length > 0) appState.postersByDate[liveTodayStr] = mergedToday;
        else delete appState.postersByDate[liveTodayStr];
      }

      const reelRefs = (
        Array.isArray(data.todayReelRefs) ? data.todayReelRefs : []
      ).filter((r) => r && r.id && !deletedSet.has(r.id));
      const hydratedReels = Array.isArray(data.todayReels) ? data.todayReels : [];
      const existingTodayReels = appState.reelsByDate[liveTodayStr] || [];
      const existingReelById = new Map(
        existingTodayReels.filter((x) => x && x.id).map((x) => [x.id, x]),
      );
      if (reelRefs.length > 0 || hydratedReels.length > 0) {
        const mergedReels = [];
        reelRefs.forEach((ref) => {
          const matchH = hydratedReels.find((x) => x && x.id === ref.id && x.dataUrl);
          const cachedR = existingReelById.get(ref.id);
          if (matchH) {
            syncedAssetIds.add(ref.id);
            mergedReels.push({ ...ref, dataUrl: matchH.dataUrl, isAssetRef: undefined });
          } else if (cachedR && cachedR.dataUrl && !cachedR.isAssetRef) {
            syncedAssetIds.add(ref.id);
            mergedReels.push(cachedR);
          } else {
            const rPlaceholder = { ...ref, isAssetRef: true };
            mergedReels.push(rPlaceholder);
            extraPosterRefs.push(rPlaceholder);
          }
        });
        if (mergedReels.length > 0) appState.reelsByDate[liveTodayStr] = mergedReels;
        else delete appState.reelsByDate[liveTodayStr];
      } else if (existingTodayReels.length > 0 && Array.isArray(data.todayReelRefs)) {
        delete appState.reelsByDate[liveTodayStr];
      }
    } else if (data.postersByDate || data.leaders) {
      // Backward-compatible v1 Apps Script fast client path:
      // fetch ONLY 1st today poster + leader PNG 1 & PNG 2 in parallel first!
      const isNumericReq = /^\d+$/.test(cleanedParam);
      const matchedLeader = (data.leaders || []).find(
        (l) =>
          l.id === leaderParam ||
          l.id === cleanedParam ||
          String(l.number) === cleanedParam,
      );
      const remoteLeader =
        matchedLeader || (!isNumericReq ? (data.leaders || [])[0] : null);

      const remoteDeletedAt = remoteLeader?.isDeleted
        ? Math.max(
            Number(remoteLeader.deletedAt) || 0,
            Number(remoteLeader.updatedAt) || 0,
          )
        : 0;
      const localDeletedAt = existingLocalLeader?.isDeleted
        ? Math.max(
            Number(existingLocalLeader.deletedAt) || 0,
            Number(existingLocalLeader.updatedAt) || 0,
          )
        : 0;
      const effectiveDeletedAt = Math.max(remoteDeletedAt, localDeletedAt);
      const remoteActiveUpdate =
        remoteLeader && !remoteLeader.isDeleted
          ? Number(remoteLeader.updatedAt) || 0
          : 0;

      if (
        (remoteLeader && remoteLeader.isDeleted) ||
        (!remoteLeader && deletedLeaderSet.has(cleanedParam)) ||
        (effectiveDeletedAt > 0 && effectiveDeletedAt >= remoteActiveUpdate) ||
        (deletedLeaderSet.has(cleanedParam) &&
          remoteActiveUpdate <= effectiveDeletedAt)
      ) {
        wipeLeaderSlotAsDeleted(leaderParam, effectiveDeletedAt || Date.now());
        ensureLeaderSlots();
        saveStateToDB();
        enterClientSharedView(leaderParam, { preserveScroll: isBg });
        return true;
      }

      if (
        remoteLeader &&
        !remoteLeader.isDeleted &&
        remoteActiveUpdate > effectiveDeletedAt
      ) {
        unmarkLeaderDeleted(remoteLeader.number || cleanedParam);
      }

      const remoteToday = (
        (data.postersByDate && data.postersByDate[liveTodayStr]) ||
        []
      ).filter((p) => p && p.id && !deletedSet.has(p.id));

      const initialFetches = [];
      let mergedLeader = remoteLeader
        ? upsertClientLeaderInState({
            ...remoteLeader,
            png1:
              remoteLeader.png1 === "__ASSET_REF__"
                ? undefined
                : remoteLeader.png1,
            png2:
              remoteLeader.png2 === "__ASSET_REF__"
                ? undefined
                : remoteLeader.png2,
          })
        : null;

      if (remoteLeader && mergedLeader) {
        ["png1", "png2", "reel1Png", "reel2Png"].forEach((pk) => {
          const vid = remoteLeader[`${pk}Id`] || mergedLeader[`${pk}Id`];
          if (
            vid &&
            !deletedSet.has(vid) &&
            (!isLoadedAssetValue(mergedLeader[pk]) ||
              mergedLeader[`${pk}Id`] !== vid)
          ) {
            initialFetches.push(
              fetchDriveAsset(vid).then((url) => {
                if (url) applyLeaderAssetToMemory(mergedLeader, pk, vid, url);
              }),
            );
          }
        });
        ["reel1", "reel2"].forEach((rk) => {
          const remR =
            rk === "reel1" ? remoteLeader.reel1 || remoteLeader.reel : remoteLeader.reel2;
          const locR = getLeaderReelSlotData(mergedLeader, rk);
          if (
            remR &&
            remR.id &&
            remR.isAssetRef &&
            !deletedSet.has(remR.id) &&
            (!locR || locR.id !== remR.id || !isLoadedAssetValue(locR.dataUrl))
          ) {
            initialFetches.push(
              fetchDriveAsset(remR.id).then((url) => {
                if (url)
                  applyLeaderAssetToMemory(mergedLeader, rk, remR.id, url, remR);
              }),
            );
          }
        });
        if (
          remoteLeader.bill &&
          remoteLeader.bill.id &&
          remoteLeader.bill.isAssetRef &&
          !deletedSet.has(remoteLeader.bill.id) &&
          (!mergedLeader.bill ||
            mergedLeader.bill.id !== remoteLeader.bill.id ||
            !isLoadedAssetValue(mergedLeader.bill.dataUrl))
        ) {
          initialFetches.push(
            fetchDriveAsset(remoteLeader.bill.id).then((url) => {
              if (url) {
                applyLeaderAssetToMemory(
                  mergedLeader,
                  "bill",
                  remoteLeader.bill.id,
                  url,
                  remoteLeader.bill,
                );
              }
            }),
          );
        }
      }

      const remoteTodayReels = (
        (data.reelsByDate && data.reelsByDate[liveTodayStr]) ||
        []
      ).filter((r) => r && r.id && !deletedSet.has(r.id));
      const mergedTodayReels = [];
      remoteTodayReels.forEach((rItem, rIdx) => {
        if (rItem.isAssetRef || !rItem.dataUrl) {
          const rPlaceholder = {
            ...rItem,
            id: rItem.id,
            name: rItem.name,
            isAssetRef: true,
          };
          mergedTodayReels.push(rPlaceholder);
          if (rIdx === 0) {
            initialFetches.push(
              fetchDriveAsset(rItem.id).then((url) => {
                if (url) {
                  rPlaceholder.dataUrl = url;
                  delete rPlaceholder.isAssetRef;
                  syncedAssetIds.add(rItem.id);
                }
              }),
            );
          } else {
            extraPosterRefs.push(rPlaceholder);
          }
        } else {
          syncedAssetIds.add(rItem.id);
          mergedTodayReels.push(rItem);
        }
      });
      if (mergedTodayReels.length > 0) appState.reelsByDate[liveTodayStr] = mergedTodayReels;
      else if (data.reelsByDate) delete appState.reelsByDate[liveTodayStr];

      const mergedToday = [];
      remoteToday.forEach((item, idx) => {
        const cached = existingById.get(item.id);
        if (cached && cached.dataUrl && !cached.isAssetRef) {
          syncedAssetIds.add(item.id);
          mergedToday.push(cached);
        } else if (item.isAssetRef || !item.dataUrl) {
          const placeholder = {
            id: item.id,
            name: item.name,
            uploadedAt: item.uploadedAt || Date.now(),
            isAssetRef: true,
          };
          mergedToday.push(placeholder);
          if (idx === 0) {
            initialFetches.push(
              fetchDriveAsset(item.id).then((url) => {
                if (url) {
                  placeholder.dataUrl = url;
                  delete placeholder.isAssetRef;
                  syncedAssetIds.add(item.id);
                }
              }),
            );
          } else {
            extraPosterRefs.push(placeholder);
          }
        } else {
          mergedToday.push(item);
        }
      });
      appState.postersByDate[liveTodayStr] = mergedToday;

      if (initialFetches.length > 0) {
        await Promise.all(initialFetches);
      }
    }

    ensureLeaderSlots();
    saveStateToDB();
    enterClientSharedView(leaderParam, { preserveScroll: isBg });

    // Background fetch for any extra today posters (#2, #3...) AFTER 1st poster is already visible
    if (extraPosterRefs.length > 0) {
      runWithConcurrency(
        extraPosterRefs,
        DOWNLOAD_CONCURRENCY,
        async (placeholder) => {
          const url = await fetchDriveAsset(placeholder.id);
          if (url) {
            placeholder.dataUrl = url;
            delete placeholder.isAssetRef;
            syncedAssetIds.add(placeholder.id);
            return true;
          }
          return false;
        },
      )
        .then((bgRes) => {
          if (bgRes.some(Boolean)) {
            saveStateToDB();
            if (activeClientLeaderId) {
              enterClientSharedView(activeClientLeaderId, {
                preserveScroll: true,
              });
            }
          }
        })
        .catch(() => {});
    }

    return true;
  } catch (err) {
    return false;
  } finally {
    isPullingNow = false;
  }
}

async function loadFromGoogleDrive(notify = false, options = {}) {
  const targetClientId = options.clientLeaderId || activeClientLeaderId || null;
  if (targetClientId) {
    return await loadClientFastFromDrive(targetClientId, {
      isBackground: !notify,
    });
  }
  if (!appState.gdriveUrl || isPullingNow) return false;
  isPullingNow = true;
  lastCloudPullAt = Date.now();
  if (notify) setSyncPillVisible(true, "Loading from Drive...");

  try {
    const endpointAction = options.scanFolders
      ? "scanDriveFolders"
      : "getState";
    const reqTimeout = options.scanFolders ? 25000 : DRIVE_FETCH_TIMEOUT_MS;
    const data = await fetchJsonWithTimeout(
      `${appState.gdriveUrl}?action=${endpointAction}&t=${Date.now()}`,
      { cache: "no-store" },
      reqTimeout,
    );
    if (
      !data ||
      (!data.postersByDate &&
        !data.reelsByDate &&
        !data.leaders &&
        !data.deletedLeaderIds)
    )
      return false;
    if (data.apiVersion) setRemoteApiVersion(data.apiVersion);

    let changed = false;
    const deletedSet = new Set([
      ...(appState.deletedAssetIds || []),
      ...(Array.isArray(data.deletedAssetIds) ? data.deletedAssetIds : []),
    ]);
    appState.deletedAssetIds = Array.from(deletedSet).slice(-1500);

    const priorityLibDate =
      libraryFilterMode === "date"
        ? libraryFilterDate || appState.selectedDate || liveTodayStr
        : liveTodayStr;

    const deletedLeaderSet = new Set(
      [
        ...(appState.deletedLeaderIds || []),
        ...(Array.isArray(data.deletedLeaderIds) ? data.deletedLeaderIds : []),
      ]
        .map((id) =>
          String(id)
            .replace(/^leader_/i, "")
            .trim(),
        )
        .filter(Boolean),
    );
    appState.deletedLeaderIds = Array.from(deletedLeaderSet).slice(-500);

    let todayFirstTask = null;
    const todayRestTasks = [];
    const otherDateTasks = [];
    const priorityLeaderBundles = [];
    const backgroundLeaderBundles = [];

    if (data.postersByDate) {
      const normalizedRemotePosters = {};
      Object.keys(data.postersByDate).forEach((rawKey) => {
        const nk = normalizeDateKey(rawKey);
        if (!nk) return;
        if (!normalizedRemotePosters[nk]) normalizedRemotePosters[nk] = [];
        normalizedRemotePosters[nk].push(...(data.postersByDate[rawKey] || []));
      });

      const allDates = new Set([
        ...Object.keys(appState.postersByDate),
        ...Object.keys(normalizedRemotePosters),
      ]);

      for (const dateKey of allDates) {
        const existingForDate = appState.postersByDate[dateKey] || [];
        const remoteForDate = normalizedRemotePosters[dateKey] || [];
        const mergedList = [];
        const seenIds = new Set();

        for (const item of remoteForDate) {
          if (
            !item ||
            !item.id ||
            seenIds.has(item.id) ||
            deletedSet.has(item.id)
          )
            continue;
          const cached = existingForDate.find(
            (x) => x.id === item.id && x.dataUrl && !x.isAssetRef,
          );
          if (cached) {
            mergedList.push(cached);
            seenIds.add(item.id);
            syncedAssetIds.add(item.id);
          } else if (item.isAssetRef || !item.dataUrl) {
            const placeholder = {
              id: item.id,
              name: item.name,
              uploadedAt: item.uploadedAt || Date.now(),
              isAssetRef: true,
            };
            mergedList.push(placeholder);
            seenIds.add(item.id);

            const task = {
              kind: "poster",
              dateKey,
              assetId: item.id,
              placeholder,
            };
            if (dateKey === liveTodayStr) {
              if (!todayFirstTask) todayFirstTask = task;
              else todayRestTasks.push(task);
            } else if (dateKey === priorityLibDate) {
              todayRestTasks.push(task);
            } else {
              otherDateTasks.push(task);
            }
          } else {
            mergedList.push(item);
            seenIds.add(item.id);
            changed = true;
          }
        }

        for (const localItem of existingForDate) {
          if (
            localItem &&
            localItem.id &&
            !seenIds.has(localItem.id) &&
            localItem.dataUrl &&
            !deletedSet.has(localItem.id) &&
            !syncedAssetIds.has(localItem.id)
          ) {
            mergedList.push(localItem);
            seenIds.add(localItem.id);
          }
        }

        if (mergedList.length !== existingForDate.length) {
          changed = true;
        }
        if (mergedList.length > 0) {
          appState.postersByDate[dateKey] = mergedList;
        } else {
          delete appState.postersByDate[dateKey];
        }
      }
    }

    if (data.reelsByDate) {
      const normalizedRemoteReels = {};
      Object.keys(data.reelsByDate).forEach((rawKey) => {
        const nk = normalizeDateKey(rawKey);
        if (!nk) return;
        if (!normalizedRemoteReels[nk]) normalizedRemoteReels[nk] = [];
        normalizedRemoteReels[nk].push(...(data.reelsByDate[rawKey] || []));
      });

      const allReelDates = new Set([
        ...Object.keys(appState.reelsByDate || {}),
        ...Object.keys(normalizedRemoteReels),
      ]);

      for (const dateKey of allReelDates) {
        const existingReels = (appState.reelsByDate && appState.reelsByDate[dateKey]) || [];
        const remoteReels = normalizedRemoteReels[dateKey] || [];
        const mergedReels = [];
        const seenR = new Set();

        for (const item of remoteReels) {
          if (!item || !item.id || seenR.has(item.id) || deletedSet.has(item.id))
            continue;
          const cached = existingReels.find(
            (x) => x.id === item.id && x.dataUrl && !x.isAssetRef,
          );
          if (cached) {
            mergedReels.push(cached);
            seenR.add(item.id);
            syncedAssetIds.add(item.id);
          } else if (item.isAssetRef || !item.dataUrl) {
            const placeholder = {
              id: item.id,
              name: item.name,
              type: item.type || "video/mp4",
              width: item.width || 1080,
              height: item.height || 1350,
              size: item.size || 0,
              dateKey: item.dateKey || dateKey,
              uploadedAt: item.uploadedAt || Date.now(),
              isAssetRef: true,
            };
            mergedReels.push(placeholder);
            seenR.add(item.id);
            const rTask = {
              kind: "reel",
              dateKey,
              assetId: item.id,
              placeholder,
            };
            if (dateKey === liveTodayStr || dateKey === priorityLibDate) {
              todayRestTasks.push(rTask);
            } else {
              otherDateTasks.push(rTask);
            }
          } else {
            mergedReels.push(item);
            seenR.add(item.id);
            changed = true;
          }
        }

        for (const localR of existingReels) {
          if (
            localR &&
            localR.id &&
            !seenR.has(localR.id) &&
            localR.dataUrl &&
            !deletedSet.has(localR.id) &&
            !syncedAssetIds.has(localR.id)
          ) {
            mergedReels.push(localR);
            seenR.add(localR.id);
          }
        }

        if (mergedReels.length !== existingReels.length) changed = true;
        if (mergedReels.length > 0) {
          appState.reelsByDate[dateKey] = mergedReels;
        } else {
          delete appState.reelsByDate[dateKey];
        }
      }
    }

    if (Array.isArray(data.leaders) && data.leaders.length > 0) {
      const existingByNum = new Map();
      appState.leaders.forEach((l) => {
        const n = parseLeaderSlotNumber(l);
        if (n) existingByNum.set(n, l);
      });

      const normalizedRemote = data.leaders
        .map((item) => {
          const num = parseLeaderSlotNumber(item);
          return num ? { ...item, id: String(num), number: num } : null;
        })
        .filter(Boolean)
        .sort((a, b) => a.number - b.number);

      const hydratedLeaders = [];

      normalizedRemote.forEach((item, idx) => {
        const prev = existingByNum.get(item.number) || {};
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
        const newestActiveUpdate = Math.max(
          localActiveUpdate,
          remoteActiveUpdate,
        );

        const isTombstoned =
          (effectiveDeletedAt > 0 &&
            effectiveDeletedAt >= newestActiveUpdate) ||
          (deletedLeaderSet.has(leaderKey) &&
            newestActiveUpdate <= effectiveDeletedAt);

        if (isTombstoned) {
          deletedLeaderSet.add(leaderKey);
          const staleIds = [
            prev.png1Id,
            prev.png2Id,
            prev.reel1PngId,
            prev.reel2PngId,
            prev.bill && prev.bill.id,
            prev.reel && prev.reel.id,
            prev.reel1 && prev.reel1.id,
            prev.reel2 && prev.reel2.id,
          ].filter(Boolean);
          if (staleIds.length > 0) markAssetsDeleted(staleIds);
          if (
            !prev.isDeleted ||
            prev.name ||
            prev.phone ||
            prev.address ||
            prev.portalPassword ||
            prev.portalPasswordHash ||
            prev.customShareLink ||
            prev.png1 ||
            prev.png2 ||
            prev.reel1Png ||
            prev.reel2Png ||
            prev.bill ||
            prev.reel ||
            prev.reel1 ||
            prev.reel2
          ) {
            changed = true;
          }
          hydratedLeaders.push({
            id: item.id,
            number: item.number,
            name: "",
            phone: "",
            address: "",
            portalPassword: "",
            portalPasswordHash: "",
            customShareLink: "",
            png1: null,
            png1Id: null,
            png2: null,
            png2Id: null,
            reel1Png: null,
            reel1PngId: null,
            reel2Png: null,
            reel2PngId: null,
            reel: null,
            reel1: null,
            reel2: null,
            bill: null,
            billMeta: null,
            isDeleted: true,
            deletedAt: effectiveDeletedAt || Date.now(),
            updatedAt: effectiveDeletedAt || Date.now(),
          });
          return;
        }

        if (newestActiveUpdate > effectiveDeletedAt) {
          deletedLeaderSet.delete(leaderKey);
        }

        const localIsNewer = localActiveUpdate > remoteActiveUpdate;
        const isPriorityLeader = idx < renderedLeaderLimit;
        const leaderMissingAssets = [];

        const mergeCloudLeaderPngSlot = (prop) => {
          const idProp = `${prop}Id`;
          let val = localIsNewer && isLoadedAssetValue(prev[prop]) ? prev[prop] : item[prop] || null;
          let vid = localIsNewer && prev[idProp] ? prev[idProp] : item[idProp] || null;
          if (!vid && prev[idProp] && !deletedSet.has(prev[idProp])) {
            vid = prev[idProp];
          }
          if (vid && deletedSet.has(vid)) {
            return { val: null, vid: null };
          }
          if (val === "__ASSET_REF__" || val === "__LOCAL_ASSET__" || (!isLoadedAssetValue(val) && vid)) {
            if (isLoadedAssetValue(prev[prop]) && (!vid || prev[idProp] === vid)) {
              if (vid) syncedAssetIds.add(vid);
              return { val: prev[prop], vid: prev[idProp] || vid };
            }
            if (vid) {
              leaderMissingAssets.push({ slot: prop, assetId: vid });
              return { val: "__ASSET_REF__", vid };
            }
          }
          if (!val && isLoadedAssetValue(prev[prop]) && (!prev[idProp] || !deletedSet.has(prev[idProp]))) {
            return { val: prev[prop], vid: prev[idProp] || null };
          }
          return { val: val || null, vid: vid || null };
        };
        const png1Merged = mergeCloudLeaderPngSlot("png1");
        const png2Merged = mergeCloudLeaderPngSlot("png2");
        const png1 = png1Merged.val;
        const png1Id = png1Merged.vid;
        const png2 = png2Merged.val;
        const png2Id = png2Merged.vid;
        const r1pMerged = mergeCloudLeaderPngSlot("reel1Png");
        const r2pMerged = mergeCloudLeaderPngSlot("reel2Png");

        const mergeReelSlot = (rk) => {
          const prevSlot = rk === "reel1" ? prev.reel1 || prev.reel : prev.reel2;
          const itemSlot = rk === "reel1" ? item.reel1 || item.reel : item.reel2;
          let r = localIsNewer && prevSlot ? prevSlot : itemSlot || null;
          if (r && r.id && deletedSet.has(r.id)) return null;
          if (r && r.isAssetRef) {
            if (prevSlot && prevSlot.id === r.id && isLoadedAssetValue(prevSlot.dataUrl)) {
              syncedAssetIds.add(r.id);
              return prevSlot;
            }
            const meta = {
              id: r.id,
              name: r.name,
              type: r.type || "video/mp4",
              width: r.width || 1080,
              height: r.height || 1350,
              size: r.size || 0,
              dateKey: r.dateKey || "",
              uploadedAt: r.uploadedAt || 0,
              isAssetRef: true,
            };
            leaderMissingAssets.push({ slot: rk, assetId: meta.id, billMeta: meta });
            return meta;
          }
          if (!r && prevSlot && prevSlot.id && isLoadedAssetValue(prevSlot.dataUrl) && !deletedSet.has(prevSlot.id) && !syncedAssetIds.has(prevSlot.id)) {
            return prevSlot;
          }
          return r;
        };
        const reel1 = mergeReelSlot("reel1");
        const reel2 = mergeReelSlot("reel2");
        const reel = reel1;

        let bill = localIsNewer && prev.bill ? prev.bill : item.bill;
        if (bill && bill.id && deletedSet.has(bill.id)) {
          bill = null;
        } else if (bill && bill.isAssetRef) {
          if (
            prev.bill &&
            prev.bill.id === bill.id &&
            isLoadedAssetValue(prev.bill.dataUrl)
          ) {
            bill = prev.bill;
            syncedAssetIds.add(bill.id);
          } else {
            const billMeta = {
              id: bill.id,
              name: bill.name,
              type: bill.type,
              isAssetRef: true,
            };
            bill = billMeta;
            leaderMissingAssets.push({
              slot: "bill",
              assetId: billMeta.id,
              billMeta,
            });
          }
        }

        if (leaderMissingAssets.length > 0) {
          const bundle = {
            leaderId: item.id,
            number: item.number,
            items: leaderMissingAssets,
          };
          (isPriorityLeader
            ? priorityLeaderBundles
            : backgroundLeaderBundles
          ).push(bundle);
        }

        const chosenName = localIsNewer
          ? prev.name || item.name
          : item.name || prev.name;
        const chosenPhone = localIsNewer
          ? prev.phone || item.phone
          : item.phone || prev.phone;
        const chosenAddress = localIsNewer
          ? prev.address !== undefined
            ? prev.address
            : item.address || ""
          : item.address !== undefined
            ? item.address
            : prev.address || "";
        const chosenPassword = localIsNewer
          ? prev.portalPassword !== undefined
            ? prev.portalPassword
            : item.portalPassword || ""
          : item.portalPassword !== undefined
            ? item.portalPassword
            : prev.portalPassword || "";
        const chosenPasswordHash = localIsNewer
          ? prev.portalPasswordHash ||
            (chosenPassword ? sha256Hex(chosenPassword) : "") ||
            item.portalPasswordHash ||
            ""
          : item.portalPasswordHash ||
            (chosenPassword ? sha256Hex(chosenPassword) : "") ||
            prev.portalPasswordHash ||
            "";
        const chosenBillMeta = localIsNewer
          ? prev.billMeta || item.billMeta || null
          : item.billMeta || prev.billMeta || null;
        const chosenLink = localIsNewer
          ? prev.customShareLink || item.customShareLink || ""
          : item.customShareLink || prev.customShareLink || "";

        if (
          Boolean(prev.isDeleted) ||
          chosenName !== prev.name ||
          chosenPhone !== prev.phone ||
          chosenAddress !== (prev.address || "") ||
          chosenPasswordHash !== (prev.portalPasswordHash || "") ||
          chosenLink !== prev.customShareLink ||
          (png1 || null) !== (prev.png1 || null) ||
          (png2 || null) !== (prev.png2 || null) ||
          (r1pMerged.val || null) !== (prev.reel1Png || null) ||
          (r2pMerged.val || null) !== (prev.reel2Png || null) ||
          (bill ? bill.id : null) !== (prev.bill ? prev.bill.id : null) ||
          (reel1 ? reel1.id : null) !== ((prev.reel1 || prev.reel) ? (prev.reel1 || prev.reel).id : null) ||
          (reel2 ? reel2.id : null) !== (prev.reel2 ? prev.reel2.id : null)
        ) {
          changed = true;
        }

        hydratedLeaders.push({
          id: item.id,
          number: item.number,
          name: chosenName,
          phone: chosenPhone,
          address: chosenAddress,
          portalPassword: chosenPassword,
          portalPasswordHash: chosenPasswordHash,
          customShareLink: chosenLink,
          png1: png1 || null,
          png1Id: png1Id || null,
          png1Date: item.png1Date || prev.png1Date || "",
          png2: png2 || null,
          png2Id: png2Id || null,
          png2Date: item.png2Date || prev.png2Date || "",
          reel1Png: r1pMerged.val || null,
          reel1PngId: r1pMerged.vid || null,
          reel1PngDate: item.reel1PngDate || prev.reel1PngDate || "",
          reel2Png: r2pMerged.val || null,
          reel2PngId: r2pMerged.vid || null,
          reel2PngDate: item.reel2PngDate || prev.reel2PngDate || "",
          reel: reel || null,
          reel1: reel1 || null,
          reel2: reel2 || null,
          bill: bill || null,
          billMeta: chosenBillMeta,
          isDeleted: false,
          deletedAt: 0,
          updatedAt: Math.max(localActiveUpdate, remoteActiveUpdate),
        });
      });
      appState.leaders = hydratedLeaders;
    }

    appState.deletedLeaderIds = Array.from(deletedLeaderSet).slice(-500);
    deletedLeaderSet.forEach((key) => {
      const slot = appState.leaders.find(
        (l) => l.id === key || String(l.number) === key,
      );
      if (
        slot &&
        !slot.isDeleted &&
        !(
          slot.updatedAt > 0 &&
          Array.isArray(data.leaders) &&
          data.leaders.length > 0
        )
      ) {
        wipeLeaderSlotAsDeleted(slot, Date.now());
        changed = true;
      }
    });

    ensureLeaderSlots();

    const executePosterTask = async (task) => {
      const fetchedUrl = await fetchDriveAsset(task.assetId);
      if (!fetchedUrl) return false;
      task.placeholder.dataUrl = fetchedUrl;
      delete task.placeholder.isAssetRef;
      syncedAssetIds.add(task.assetId);
      return true;
    };

    const executeLeaderBundle = async (bundle, liveRefresh = false) => {
      const leaderObj = appState.leaders.find((l) => l.id === bundle.leaderId);
      if (!leaderObj) return false;
      const results = await Promise.all(
        bundle.items.map(async (entry) => {
          const url = await fetchDriveAsset(entry.assetId);
          return applyLeaderAssetToMemory(
            leaderObj,
            entry.slot,
            entry.assetId,
            url,
            entry.billMeta,
          );
        }),
      );
      const anyUpdated = results.some(Boolean);
      if (anyUpdated && liveRefresh && isAdminUnlocked()) {
        renderSingleLeaderCard(leaderObj.id);
      }
      return anyUpdated;
    };

    // 1) Load 1st today poster FIRST for instant live display
    if (todayFirstTask) {
      const ok = await executePosterTask(todayFirstTask);
      if (ok) {
        changed = true;
        updateAllLiveSlides();
        if (isAdminUnlocked()) renderCalendar();
      }
    }

    if (changed && isAdminUnlocked()) {
      renderCalendar();
      renderLeadersBatch(true);
    }

    // 2) Load visible leaders strictly in #1 -> #2 -> #3 order (PNG 1 + PNG 2 together per leader)
    if (priorityLeaderBundles.length > 0) {
      const lResults = await runWithConcurrency(priorityLeaderBundles, 2, (b) =>
        executeLeaderBundle(b, true),
      );
      if (lResults.some(Boolean)) changed = true;
    }

    // 3) Load remaining today posters (#2, #3...)
    if (todayRestTasks.length > 0) {
      const rResults = await runWithConcurrency(
        todayRestTasks,
        DOWNLOAD_CONCURRENCY,
        executePosterTask,
      );
      if (rResults.some(Boolean)) {
        changed = true;
        updateAllLiveSlides();
      }
    }

    saveStateToDB();
    if (changed || notify) {
      if (isAdminUnlocked()) {
        renderCalendar();
        renderSavedLibrary();
      }
    }

    // 4) Background load remaining leaders (#21..#500) in number order + other dates
    if (backgroundLeaderBundles.length > 0 || otherDateTasks.length > 0) {
      (async () => {
        let bgUpdated = false;
        if (backgroundLeaderBundles.length > 0) {
          const bRes = await runWithConcurrency(
            backgroundLeaderBundles,
            2,
            (b) => executeLeaderBundle(b, true),
          );
          if (bRes.some(Boolean)) bgUpdated = true;
        }
        if (otherDateTasks.length > 0) {
          const oRes = await runWithConcurrency(
            otherDateTasks,
            DOWNLOAD_CONCURRENCY,
            executePosterTask,
          );
          if (oRes.some(Boolean)) bgUpdated = true;
        }
        if (bgUpdated) {
          saveStateToDB();
          if (isAdminUnlocked() && !activeClientLeaderId) {
            renderCalendar();
            renderSavedLibrary();
          }
        }
      })().catch(() => {});
    }

    let hasPendingLocalUploads = false;
    try {
      hasPendingLocalUploads = buildCompactStatePayload(false).unsyncedAssets.length > 0;
    } catch (err) {}

    if (notify)
      showToast(
        "All posters & PNG frames refreshed from Google Drive!",
        "success",
      );
    if (hasPendingLocalUploads && !isSyncingNow) {
      setTimeout(() => syncNowToCloud(true), 120);
    }
    return true;
  } catch (err) {
    if (notify) showToast("Could not refresh from Google Drive.", "error");
    return false;
  } finally {
    isPullingNow = false;
    if (notify) setSyncPillVisible(false);
  }
}

function startBackgroundCloudPolling() {
  if (autoPollInterval) clearInterval(autoPollInterval);
  autoPollInterval = setInterval(() => {
    if (
      document.visibilityState === "visible" &&
      appState.gdriveUrl &&
      !isSyncingNow &&
      !isPullingNow
    ) {
      if (activeClientLeaderId) {
        loadClientFastFromDrive(activeClientLeaderId, { isBackground: true });
      } else {
        loadFromGoogleDrive(false);
      }
    }
  }, 25000);
}

/*************************************************************************
 * 14. PWA APP INSTALL, MOBILE SHELL & INITIALIZATION
 *************************************************************************/
let deferredInstallPrompt = null;

function isRunningStandaloneApp() {
  return Boolean(
    (window.matchMedia &&
      window.matchMedia("(display-mode: standalone)").matches) ||
      window.navigator?.standalone === true,
  );
}

function updatePwaInstallUI() {
  const installed = isRunningStandaloneApp();
  const headerBtn = document.getElementById("install-app-header-btn");
  const clientBanner = document.getElementById("client-install-banner");
  const statusPill = document.getElementById("pwa-install-status-pill");
  const nativeBtn = document.getElementById("pwa-native-install-btn");

  if (headerBtn) {
    headerBtn.classList.toggle("hidden", installed);
  }
  if (clientBanner) {
    const dismissed =
      localStorage.getItem("osca_hide_client_install_banner") === "1";
    clientBanner.classList.toggle("hidden", installed || dismissed);
  }
  if (statusPill) {
    if (installed) {
      statusPill.textContent = "App Installed & Active";
      statusPill.className =
        "px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[11px] font-bold";
    } else if (deferredInstallPrompt) {
      statusPill.textContent = "1-Tap Install Ready";
      statusPill.className =
        "px-2.5 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-[11px] font-bold";
    } else {
      statusPill.textContent = "Browser Install / Home Screen";
      statusPill.className =
        "px-2.5 py-1 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[11px] font-bold";
    }
  }
  if (nativeBtn) {
    nativeBtn.disabled = installed;
    nativeBtn.innerHTML = installed
      ? `<i class="fa-solid fa-circle-check text-lg"></i><span>App Already Installed</span>`
      : `<i class="fa-solid fa-mobile-screen-button text-lg"></i><span>Download &amp; Install App</span>`;
  }
}

window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  deferredInstallPrompt = e;
  updatePwaInstallUI();
});

window.addEventListener("appinstalled", () => {
  deferredInstallPrompt = null;
  updatePwaInstallUI();
  closeInstallAppModal();
  showToast("OSCA Studio App installed cleanly!", "success");
});

function openInstallAppModal() {
  updatePwaInstallUI();
  const modal = document.getElementById("install-app-modal");
  if (!modal) return;
  modal.classList.remove("hidden");
  modal.classList.add("flex");
}

function closeInstallAppModal() {
  const modal = document.getElementById("install-app-modal");
  if (!modal) return;
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

async function triggerPwaInstall() {
  if (isRunningStandaloneApp()) {
    showToast("You are already using the installed OSCA Studio App!", "info");
    return;
  }
  if (deferredInstallPrompt) {
    try {
      deferredInstallPrompt.prompt();
      const choice = await deferredInstallPrompt.userChoice;
      deferredInstallPrompt = null;
      updatePwaInstallUI();
      if (choice && choice.outcome === "accepted") {
        closeInstallAppModal();
        showToast("Installing OSCA Studio App on your device...", "success");
      }
      return;
    } catch (err) {
      console.error("PWA install prompt failed:", err);
    }
  }
  showToast(
    "Tap browser menu (Install App / Add to Home Screen) to add to your phone!",
    "info",
  );
}

function copyLiveAppInstallLink() {
  const targetUrl =
    window.location.protocol === "file:"
      ? PUBLIC_PORTAL_ORIGIN
      : window.location.href;
  const finishCopy = () =>
    showToast("App link copied! Open in Chrome or Safari to install.", "success");
  const legacyCopy = () => {
    const tmp = document.createElement("input");
    tmp.value = targetUrl;
    document.body.appendChild(tmp);
    tmp.select();
    document.execCommand("copy");
    tmp.remove();
    finishCopy();
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(targetUrl).then(finishCopy).catch(legacyCopy);
  } else {
    legacyCopy();
  }
}

function dismissClientInstallBanner() {
  localStorage.setItem("osca_hide_client_install_banner", "1");
  const banner = document.getElementById("client-install-banner");
  if (banner) banner.classList.add("hidden");
}

function scrollToMobileSection(sectionId, btnEl) {
  const el = document.getElementById(sectionId);
  if (el) {
    el.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  document.querySelectorAll(".mobile-nav-btn").forEach((b) => {
    b.classList.remove("text-cyan-400");
    if (!b.classList.contains("text-cyan-300")) {
      b.classList.add("text-slate-300");
    }
  });
  if (btnEl) {
    btnEl.classList.remove("text-slate-300");
    btnEl.classList.add("text-cyan-400");
  }
}

function toggleMobileSearchSheet(forceState) {
  const bar = document.getElementById("bottom-search-bar");
  const input = document.getElementById("bottom-search-input");
  const navBtn = document.getElementById("mobile-nav-search-btn");
  if (!bar) return;

  const isCurrentlyHidden = bar.classList.contains("hidden");
  const shouldShow =
    typeof forceState === "boolean" ? forceState : isCurrentlyHidden;

  bar.classList.toggle("hidden", !shouldShow);
  if (navBtn) {
    navBtn.classList.toggle("text-cyan-400", shouldShow);
    navBtn.classList.toggle("text-slate-300", !shouldShow);
  }
  if (shouldShow && input) {
    setTimeout(() => input.focus(), 60);
  }
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

window.addEventListener("DOMContentLoaded", async () => {
  if ("serviceWorker" in navigator && window.location.protocol !== "file:") {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  }
  updatePwaInstallUI();
  syncDownloadQualityControlsUI();
  refreshLiveDateIfChanged();
  document.getElementById("header-today-date").textContent =
    `Today: ${formatDisplayDate(liveTodayStr)}`;

  const params = new URLSearchParams(window.location.search);
  const urlGdrive = params.get("gdrive");
  if (urlGdrive) {
    appState.gdriveUrl = urlGdrive.trim();
    localStorage.setItem("osca_gdrive_url", appState.gdriveUrl);
  }

  await loadStateFromDB();
  ensureLeaderSlots();
  updateGDriveStatus();

  const sharedLeaderParam = params.get("leader");
  const viewModeParam = params.get("view");

  if (urlGdrive) {
    const cleanUrl = new URL(window.location.href);
    cleanUrl.searchParams.delete("gdrive");
    window.history.replaceState({}, "", cleanUrl.toString());
  }

  if (sharedLeaderParam) {
    isPreviewingFromAdmin = false;
    const resolved = resolveLeaderByParam(sharedLeaderParam);
    activeClientLeaderId = resolved?.id || sharedLeaderParam;

    const isDeletedLocal = isLeaderMarkedDeleted(resolved, sharedLeaderParam);
    const hasCachedTodayFirst = Boolean(
      (appState.postersByDate[liveTodayStr] || []).some(
        (p) => p && p.dataUrl && !p.isAssetRef,
      ),
    );
    const hasCachedFrames = Boolean(
      resolved &&
        (isLoadedAssetValue(resolved.png1) || isLoadedAssetValue(resolved.png2)),
    );

    if (
      isDeletedLocal ||
      hasCachedTodayFirst ||
      hasCachedFrames ||
      !appState.gdriveUrl
    ) {
      enterClientSharedView(sharedLeaderParam);
      startLivePosterSlider();
      startBackgroundCloudPolling();
      if (appState.gdriveUrl) {
        loadClientFastFromDrive(sharedLeaderParam, { isBackground: true });
      }
    } else {
      await loadClientFastFromDrive(sharedLeaderParam, { isBackground: false });
      enterClientSharedView(sharedLeaderParam);
      startLivePosterSlider();
      startBackgroundCloudPolling();
    }
  } else if (!isAdminUnlocked()) {
    document.documentElement.classList.add("admin-locked");
    setTimeout(() => {
      const pwdInput = document.getElementById("admin-password-input");
      if (pwdInput) pwdInput.focus();
    }, 80);
  } else if (viewModeParam === "leaders") {
    renderCalendar();
    renderLeadersBatch();
    startLivePosterSlider();
    activateAllLeadersDirectoryTab();
    startBackgroundCloudPolling();
    if (appState.gdriveUrl) {
      loadFromGoogleDrive(false);
    }
  } else {
    renderCalendar();
    renderLeadersBatch();
    startLivePosterSlider();
    activateManagerView();
    startBackgroundCloudPolling();
    if (appState.gdriveUrl) {
      loadFromGoogleDrive(false);
    }
  }
});

function triggerVisibilityRefresh() {
  refreshLiveDateIfChanged();
  if (
    document.visibilityState === "visible" &&
    appState.gdriveUrl &&
    !isSyncingNow &&
    !isPullingNow &&
    Date.now() - lastCloudPullAt > 4000 &&
    (activeClientLeaderId || isAdminUnlocked())
  ) {
    if (activeClientLeaderId) {
      loadClientFastFromDrive(activeClientLeaderId, { isBackground: true });
    } else {
      loadFromGoogleDrive(false);
    }
  }
}

document.addEventListener("visibilitychange", triggerVisibilityRefresh);
window.addEventListener("focus", triggerVisibilityRefresh);
window.addEventListener("beforeunload", (e) => {
  if (isSyncingNow) {
    e.preventDefault();
    e.returnValue = "";
  }
});
