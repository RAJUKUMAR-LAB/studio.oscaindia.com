/*************************************************************************
 * 0. ADMIN PASSWORD SECURITY GATE
 *************************************************************************/
const ADMIN_ACCESS_PASSWORD = "185921";

function isAdminUnlocked() {
  return sessionStorage.getItem("osca_admin_unlocked") === "true";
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
  const entered = String(input ? input.value : "").trim();

  if (entered === ADMIN_ACCESS_PASSWORD) {
    sessionStorage.setItem("osca_admin_unlocked", "true");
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
    if (errorEl) errorEl.classList.remove("hidden");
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
  document.documentElement.classList.add("admin-locked");
  const errorEl = document.getElementById("admin-password-error");
  if (errorEl) errorEl.classList.add("hidden");
  showToast("Admin Panel locked.", "info");
  setTimeout(() => {
    const input = document.getElementById("admin-password-input");
    if (input) input.focus();
  }, 60);
}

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
const PUBLIC_PORTAL_ORIGIN = "https://kaleidoscopic-sherbet-2548e6.netlify.app";
const OSCA_OFFICIAL_WEBSITE = "https://oscaindia.com/";

// PASTE YOUR GOOGLE APPS SCRIPT /exec URL INSIDE THE QUOTES BELOW ONCE
// Example: "https://script.google.com/macros/s/AKfycbxxxxxxxxxxxx/exec"
// Once pasted here, Phone, Laptop, PC & all Leader Links sync automatically with zero setup!
const DEFAULT_GDRIVE_URL = "";

function resolveInitialGDriveUrl() {
  const saved = (localStorage.getItem("osca_gdrive_url") || "").trim();
  if (saved) return saved;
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

function formatDisplayDate(dateStr) {
  const [y, m, d] = dateStr.split("-").map(Number);
  return `${d} ${MONTHS[m - 1].slice(0, 3)} ${y}`;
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
  leaders: [],
  deletedAssetIds: [],
  deletedLeaderIds: [],
  gdriveUrl: resolveInitialGDriveUrl(),
};

let renderedLeaderLimit = INITIAL_LEADER_LIMIT;
let slideIndex = 0;
let slideInterval = null;
let autoSlideEnabled = true;
let dbInstance = null;
let isPreviewingFromAdmin = false;
let activeClientLeaderId = null;
let activeShareLeaderId = null;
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
let downloadQualityScale = Number(
  localStorage.getItem("osca_download_quality_scale") || "2",
);
if (![1, 2, 4].includes(downloadQualityScale)) downloadQualityScale = 2;
let downloadEnhanceEnabled =
  localStorage.getItem("osca_download_enhance") !== "0";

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
  return url;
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
    if (meta.postersByDate) {
      const cleanedPosters = {};
      Object.keys(meta.postersByDate).forEach((dk) => {
        cleanedPosters[dk] = (meta.postersByDate[dk] || []).filter(
          (p) => p && (!p.isLocalAsset || p.dataUrl),
        );
      });
      appState.postersByDate = cleanedPosters;
    }
    if (Array.isArray(meta.leaders)) {
      appState.leaders = meta.leaders.map((l) => {
        if (!l) return l;
        const copy = { ...l };
        if (copy.png1 === "__LOCAL_ASSET__") copy.png1 = null;
        if (copy.png2 === "__LOCAL_ASSET__") copy.png2 = null;
        if (copy.bill && copy.bill.isLocalAsset && !copy.bill.dataUrl) {
          copy.bill = null;
        }
        return copy;
      });
    }
    if (Array.isArray(meta.deletedAssetIds)) {
      appState.deletedAssetIds = meta.deletedAssetIds.slice(-500);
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
          const rawPosters = stateReq.result.postersByDate || {};
          const hydratedPosters = {};
          Object.keys(rawPosters).forEach((dateKey) => {
            hydratedPosters[dateKey] = (rawPosters[dateKey] || [])
              .map((p) => {
                if (!p) return p;
                if (p.isLocalAsset && !p.dataUrl) {
                  const cachedData = assetsMap.get(p.id);
                  return cachedData
                    ? { ...p, dataUrl: cachedData, isLocalAsset: undefined }
                    : null;
                }
                return p;
              })
              .filter(Boolean);
          });
          appState.postersByDate = hydratedPosters;

          appState.leaders = (stateReq.result.leaders || []).map((l) => {
            if (!l) return l;
            const copy = { ...l };
            if (copy.png1 === "__LOCAL_ASSET__" && copy.png1Id) {
              copy.png1 = assetsMap.get(copy.png1Id) || null;
            }
            if (copy.png2 === "__LOCAL_ASSET__" && copy.png2Id) {
              copy.png2 = assetsMap.get(copy.png2Id) || null;
            }
            if (copy.bill && copy.bill.isLocalAsset && !copy.bill.dataUrl) {
              const billData = assetsMap.get(copy.bill.id);
              copy.bill = billData
                ? { ...copy.bill, dataUrl: billData, isLocalAsset: undefined }
                : null;
            }
            return copy;
          });

          if (Array.isArray(stateReq.result.deletedAssetIds)) {
            appState.deletedAssetIds =
              stateReq.result.deletedAssetIds.slice(-500);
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
  Object.keys(appState.postersByDate || {}).forEach((dateKey) => {
    compactPosters[dateKey] = (appState.postersByDate[dateKey] || []).map(
      (p) => {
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
      },
    );
  });

  const compactLeaders = (appState.leaders || []).map((l) => {
    const copy = {
      id: l.id,
      number: l.number,
      name: l.name,
      phone: l.phone,
      customShareLink: l.customShareLink || "",
      png1: l.png1,
      png1Id: l.png1Id,
      png2: l.png2,
      png2Id: l.png2Id,
      bill: l.bill,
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

  const compactSnapshot = {
    postersByDate: compactPosters,
    leaders: compactLeaders,
    deletedAssetIds: (appState.deletedAssetIds || []).slice(-500),
    deletedLeaderIds: (appState.deletedLeaderIds || []).slice(-500),
    updatedAt: Date.now(),
  };

  try {
    localStorage.setItem(
      "osca_state_meta_backup",
      JSON.stringify(compactSnapshot),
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
  appState.deletedAssetIds = Array.from(delSet).slice(-500);

  if (dbInstance) {
    try {
      const tx = dbInstance.transaction([ASSETS_STORE], "readwrite");
      const assetsStore = tx.objectStore(ASSETS_STORE);
      ids.forEach((id) => assetsStore.delete(id));
    } catch (err) {}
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
    success: "bg-[#0e1526] text-white border-emerald-400",
    error: "bg-red-950 text-white border-red-500",
    info: "bg-[#0e1526] text-white border-cyan-400",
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
        <stop offset="100%" stop-color="#0a192f"/>
      </linearGradient>
    </defs>
    <rect width="800" height="1000" fill="url(#g)"/>
    <rect x="55" y="55" width="690" height="630" rx="28" fill="none" stroke="#00f0ff" stroke-opacity="0.7" stroke-width="4" stroke-dasharray="14 10"/>
    <text x="400" y="295" font-family="Arial, sans-serif" font-size="38" font-weight="bold" fill="#00f0ff" text-anchor="middle">OSCA INDIA POLITICAL</text>
    <text x="400" y="350" font-family="Arial, sans-serif" font-size="28" font-weight="bold" fill="#f8fafc" text-anchor="middle">${labelText}</text>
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
          customShareLink: deletedFlag ? "" : l.customShareLink || "",
          png1: deletedFlag ? null : l.png1,
          png1Id: deletedFlag ? null : l.png1Id,
          png2: deletedFlag ? null : l.png2,
          png2Id: deletedFlag ? null : l.png2Id,
          bill: deletedFlag ? null : l.bill,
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
        customShareLink: "",
        png1: null,
        png1Id: null,
        png2: null,
        png2Id: null,
        bill: null,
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
    customShareLink: "",
    png1: null,
    png1Id: null,
    png2: null,
    png2Id: null,
    bill: null,
  };
  appState.leaders.push(newLeader);
  renderedLeaderLimit = appState.leaders.length;
  saveStateToDB();
  renderLeadersBatch(false);
  jumpToLeaderSection(newLeader.id);
  if (appState.gdriveUrl) syncNowToCloud(true);
  showToast(`Added Leader #${nextNum}!`, "success");
}

function renderSavedLibrary() {
  const grid = document.getElementById("saved-library-grid");
  const badge = document.getElementById("library-summary-badge");
  if (!grid || !badge) return;

  const dateItems = [];
  let totalPosterRefs = 0;
  Object.keys(appState.postersByDate)
    .sort()
    .forEach((dateKey) => {
      (appState.postersByDate[dateKey] || []).forEach((p, idx) => {
        if (!p) return;
        totalPosterRefs++;
        if (isLoadedAssetValue(p.dataUrl) && !p.isAssetRef) {
          dateItems.push({ dateKey, poster: p, idx });
        }
      });
    });

  const pngItems = [];
  let totalPngRefs = 0;
  appState.leaders.forEach((l) => {
    if (l.png1) {
      totalPngRefs++;
      if (isLoadedAssetValue(l.png1))
        pngItems.push({ leader: l, slot: "PNG 1", src: l.png1 });
    }
    if (l.png2) {
      totalPngRefs++;
      if (isLoadedAssetValue(l.png2))
        pngItems.push({ leader: l, slot: "PNG 2", src: l.png2 });
    }
  });

  const posterLabel =
    totalPosterRefs > dateItems.length
      ? `${dateItems.length}/${totalPosterRefs} Posters`
      : `${dateItems.length} Posters`;
  const pngLabel =
    totalPngRefs > pngItems.length
      ? `${pngItems.length}/${totalPngRefs} Leader PNGs`
      : `${pngItems.length} Leader PNGs`;
  badge.textContent = `${posterLabel} • ${pngLabel}`;

  if (dateItems.length === 0 && pngItems.length === 0) {
    grid.innerHTML = `
      <div class="col-span-full py-4 text-center text-xs text-slate-400">
        ${
          totalPosterRefs > 0 || totalPngRefs > 0
            ? "Loading posters and PNG frames from Google Drive..."
            : "No saved posters or leader PNG frames yet. Upload above or connect Google Drive to restore."
        }
      </div>
    `;
    return;
  }

  const cards = [];
  dateItems.forEach(({ dateKey, poster }) => {
    cards.push(`
      <button onclick="jumpToSavedDate('${dateKey}')" class="group relative aspect-4-5 rounded-xl overflow-hidden bg-[#070a12] border border-slate-800 hover:border-cyan-400/50 shadow-xs text-left transition">
        <img src="${getRenderSrc(poster.dataUrl)}" loading="lazy" decoding="async" alt="${dateKey}" class="w-full h-full object-cover group-hover:scale-105 transition" />
        <span class="absolute bottom-1 inset-x-1 px-1.5 py-0.5 rounded bg-[#070a12]/90 border border-white/10 text-cyan-300 text-[10px] font-bold truncate">
          <i class="fa-regular fa-calendar mr-1 text-cyan-400"></i>${formatDisplayDate(dateKey)}
        </span>
      </button>
    `);
  });

  pngItems.forEach(({ leader, slot, src }) => {
    cards.push(`
      <button onclick="jumpToLeaderSection('${leader.id}')" class="group relative aspect-4-5 rounded-xl overflow-hidden bg-[#0e1526] border border-slate-700 hover:border-emerald-400/50 shadow-xs text-left transition">
        <img src="${getRenderSrc(src)}" loading="lazy" decoding="async" alt="${escapeHtml(leader.name)}" class="w-full h-full object-contain group-hover:scale-105 transition" />
        <span class="absolute bottom-1 inset-x-1 px-1.5 py-0.5 rounded bg-emerald-950/90 border border-emerald-500/30 text-emerald-300 text-[10px] font-bold truncate">
          #${leader.number} ${escapeHtml(leader.name)} • ${slot}
        </span>
      </button>
    `);
  });

  grid.innerHTML = cards.join("");
}

function jumpToSavedDate(dateStr) {
  const [y, m] = dateStr.split("-").map(Number);
  appState.selectedYear = y;
  appState.selectedMonth = m - 1;
  appState.selectedDate = dateStr;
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
            ? "bg-gradient-to-r from-cyan-400 to-sky-400 text-slate-950 border-cyan-300 shadow-sm font-extrabold"
            : "bg-[#070a12] text-slate-300 border-slate-800 hover:border-cyan-500/40 hover:bg-slate-800"
        }">
        ${mName.slice(0, 3)}
        ${hasAnyPosterInMonth ? '<span class="absolute top-1 right-1 w-1.5 h-1.5 rounded-full bg-emerald-400"></span>' : ""}
        ${isTodayMonth && !hasAnyPosterInMonth ? '<span class="absolute top-1 right-1 w-1.5 h-1.5 rounded-full bg-cyan-400"></span>' : ""}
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
            ? "bg-cyan-500 text-slate-950 border-cyan-300 shadow-md scale-105 font-extrabold"
            : isToday
              ? "bg-cyan-500/15 text-cyan-300 border-cyan-400"
              : "bg-[#0e1526] text-slate-200 border-slate-800 hover:border-cyan-500/40"
        }">
        <span>${d}</span>
        <div class="flex items-center gap-0.5 mt-0.5 h-1.5">
          ${isToday ? '<span class="w-1.5 h-1.5 rounded-full bg-cyan-400"></span>' : ""}
          ${count > 0 ? '<span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>' : ""}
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
  renderCalendar();
}

function selectDate(dateStr) {
  appState.selectedDate = dateStr;
  renderCalendar();
}

function jumpToToday() {
  refreshLiveDateIfChanged();
  appState.selectedYear = liveTodayParts[0];
  appState.selectedMonth = liveTodayParts[1] - 1;
  appState.selectedDate = liveTodayStr;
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
      <div class="col-span-full py-8 px-4 rounded-2xl border-2 border-dashed border-slate-700 bg-[#070a12]/60 text-center">
        <i class="fa-regular fa-image text-3xl text-slate-600 mb-2"></i>
        <p class="text-xs sm:text-sm font-semibold text-slate-300">No 4:5 posters uploaded for ${formatDisplayDate(dateStr)} yet.</p>
        <p class="text-[11px] text-slate-500 mt-0.5">Click "Upload 4:5 Poster(s)" or paste a Google Drive link above.</p>
      </div>
    `;
    return;
  }

  container.innerHTML = posters
    .map(
      (poster, idx) => `
    <div class="group relative bg-[#070a12] rounded-xl overflow-hidden border border-slate-800 shadow-sm aspect-4-5">
      ${
        poster.dataUrl && !poster.isAssetRef
          ? `<img src="${getRenderSrc(poster.dataUrl)}" loading="lazy" decoding="async" alt="Poster ${idx + 1}" class="w-full h-full object-cover" />`
          : `<div class="w-full h-full flex items-center justify-center bg-slate-900 text-cyan-300 text-xs font-semibold animate-pulse">Loading...</div>`
      }
      <div class="absolute top-2 left-2 px-2 py-0.5 rounded-md bg-slate-950/85 border border-white/10 text-cyan-300 text-[10px] font-bold">
        #${idx + 1} (4:5)
      </div>
      <button onclick="removeDatePoster('${dateStr}', '${poster.id}')"
        title="Remove Poster"
        class="absolute top-2 right-2 w-7 h-7 rounded-lg bg-red-600 hover:bg-red-500 text-white flex items-center justify-center text-xs shadow-md transition">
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
  if (dateStr === liveTodayStr) {
    const posters = getStrictlyCurrentDatePosters();
    slideIndex = Math.max(0, posters.length - 1);
    updateAllLiveSlides();
    if (activeClientLeaderId) {
      enterClientSharedView(activeClientLeaderId);
    }
  }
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
    "Remove Poster?",
    "This 4:5 poster will be removed from this date across all devices.",
    () => {
      appState.postersByDate[dateStr] = (
        appState.postersByDate[dateStr] || []
      ).filter((p) => p.id !== posterId);
      markAssetsDeleted([posterId]);
      slideIndex = 0;
      applyPosterUpdateImmediately(dateStr);
      if (appState.gdriveUrl) {
        postToDriveWithRetry({
          action: "deleteAsset",
          assetId: posterId,
        }).catch(() => {});
        syncNowToCloud(true);
      }
      showToast("Poster removed.", "info");
    },
  );
}

/*************************************************************************
 * 7. STRICT LIVE SYSTEM DATE POSTER ENGINE & MIDNIGHT ROLLOVER
 *************************************************************************/
function getStrictlyCurrentDatePosters() {
  refreshLiveDateIfChanged();
  const list = appState.postersByDate[liveTodayStr];
  const ready = Array.isArray(list)
    ? list.filter((p) => p && p.dataUrl && !p.isAssetRef)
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

function toggleAutoSlide() {
  autoSlideEnabled = !autoSlideEnabled;
  const btn = document.getElementById("autoslide-toggle-btn");
  btn.innerHTML = autoSlideEnabled
    ? `<i class="fa-solid fa-play text-emerald-400 mr-1"></i> Auto-Slide: ON`
    : `<i class="fa-solid fa-pause text-amber-400 mr-1"></i> Auto-Slide: OFF`;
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

function buildLeaderCardHtml(leader, activePosterSrc, totalSlides) {
  const isDeleted = isLeaderMarkedDeleted(leader);
  const billReady = Boolean(
    leader.bill && isLoadedAssetValue(leader.bill.dataUrl),
  );
  const billHref = billReady ? getRenderSrc(leader.bill.dataUrl) : "";
  return `
    <article id="card-${leader.id}" data-leader-number="${leader.number}"
      class="leader-card studio-surface rounded-2xl shadow-md border ${isDeleted ? "border-red-500/40 bg-red-950/15" : "border-white/10"} overflow-hidden transition-all">

      <!-- TOP ROW: Number Badge + Leader Name (LEFT) & Phone Number + Delete (RIGHT) -->
      <div class="p-3.5 sm:p-5 bg-gradient-to-r ${isDeleted ? "from-red-950/40 to-[#0e1526]" : "from-[#0a0f1c] to-[#0e1526]"} border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div class="flex items-center gap-2.5 flex-1 min-w-0">
          <span class="w-10 h-10 rounded-xl ${isDeleted ? "bg-red-600 text-white" : "bg-cyan-500/15 border border-cyan-500/30 text-cyan-300"} font-display font-extrabold text-xs sm:text-sm flex items-center justify-center shrink-0 shadow-sm">
            #${leader.number}
          </span>
          <div class="flex-1 min-w-0">
            <div class="flex items-center gap-2">
              <label class="block text-[10px] font-bold uppercase tracking-wider text-slate-400">Leader Name (Left)</label>
              ${isDeleted ? `<span class="px-2 py-0.5 rounded-full bg-red-500/20 border border-red-500/30 text-red-300 text-[10px] font-extrabold uppercase">Deleted • Link Disabled</span>` : ""}
            </div>
            <input type="text"
              value="${escapeHtml(leader.name)}"
              ${isDeleted ? "disabled" : ""}
              onchange="updateLeaderField('${leader.id}', 'name', this.value)"
              placeholder="Enter Leader Name..."
              class="w-full font-display font-bold text-sm sm:text-base ${isDeleted ? "text-slate-500 cursor-not-allowed" : "text-white placeholder-slate-500"} bg-transparent border-b border-transparent hover:border-slate-700 focus:border-cyan-400 focus:outline-none py-0.5 truncate" />
          </div>
        </div>

        <div class="flex items-center justify-between sm:justify-end gap-2.5 w-full sm:w-auto shrink-0">
          <div class="text-left sm:text-right flex-1 sm:flex-initial">
            <label class="block text-[10px] font-bold uppercase tracking-wider text-slate-400">Phone Number (Right)</label>
            <div class="flex items-center gap-1.5">
              <i class="fa-solid fa-phone ${isDeleted ? "text-slate-500" : "text-cyan-400"} text-xs"></i>
              <input type="tel"
                value="${escapeHtml(leader.phone)}"
                ${isDeleted ? "disabled" : ""}
                onchange="updateLeaderField('${leader.id}', 'phone', this.value)"
                placeholder="Enter Phone No..."
                class="w-full sm:w-40 font-mono font-bold text-xs sm:text-sm ${isDeleted ? "text-slate-500 cursor-not-allowed" : "text-slate-100 placeholder-slate-500"} bg-[#070a12] sm:bg-transparent px-2.5 sm:px-0 py-1.5 sm:py-0.5 rounded-lg border border-slate-800 sm:border-transparent sm:border-b hover:border-slate-700 focus:border-cyan-400 focus:outline-none sm:text-right" />
            </div>
          </div>

          <button onclick="deleteLeader('${leader.id}')"
            title="Permanently Delete Leader Data &amp; Close Link"
            class="app-tap w-10 h-10 rounded-xl bg-red-500/15 hover:bg-red-600 text-red-400 hover:text-white border border-red-500/30 flex items-center justify-center transition shrink-0">
            <i class="fa-solid fa-trash-can text-sm"></i>
          </button>
        </div>
      </div>

      ${
        isDeleted
          ? `
        <div class="px-4 sm:px-5 py-4 bg-red-950/20 flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-2.5 text-xs text-red-200">
            <i class="fa-solid fa-link-slash text-red-400 text-base"></i>
            <span><strong>Deleted:</strong> All data (PNG Frames, Bill, Name, Phone) for this leader has been removed from Drive and the <code class="font-mono text-red-300">?leader=${escapeHtml(leader.id)}</code> link is disabled.</span>
          </div>
          <button onclick="reactivateLeaderSlot('${leader.id}')"
            class="px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-extrabold transition shadow-xs shrink-0">
            <i class="fa-solid fa-rotate-left mr-1"></i> Reuse Slot #${leader.number}
          </button>
        </div>
      `
          : `
      <!-- DEDICATED BILL UPLOAD BOX -->
      <div class="px-4 sm:px-5 py-3 bg-[#070a12]/60 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-2.5">
          <div class="w-8 h-8 rounded-lg bg-amber-500/15 border border-amber-500/30 text-amber-400 flex items-center justify-center shrink-0">
            <i class="fa-solid fa-file-invoice-dollar"></i>
          </div>
          <div>
            <span class="text-xs font-bold text-slate-200 block">Leader Bill Upload Box</span>
            <span class="text-[11px] text-slate-400">
              ${leader.bill ? escapeHtml(leader.bill.name) : "No bill uploaded yet (Image or PDF)"}
            </span>
          </div>
        </div>

        <div class="flex items-center gap-2">
          ${
            leader.bill
              ? billReady
                ? `
              <a href="${billHref}" download="${escapeHtml(leader.bill.name)}"
                class="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-bold transition">
                <i class="fa-solid fa-download mr-1"></i> View Bill
              </a>
              <button onclick="removeLeaderBill('${leader.id}')"
                class="px-2.5 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 text-red-300 text-xs font-semibold transition">
                <i class="fa-solid fa-xmark"></i> Remove
              </button>
            `
                : `
              <span class="px-2.5 py-1 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-xs font-semibold">
                <i class="fa-solid fa-rotate fa-spin mr-1"></i> Loading Bill...
              </span>
            `
              : ""
          }
          <label class="cursor-pointer px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold transition shadow-xs">
            <i class="fa-solid fa-upload mr-1 text-cyan-400"></i> ${leader.bill ? "Replace Bill" : "Upload Bill"}
            <input type="file" accept="image/*,.pdf" class="hidden" onchange="handleLeaderBillUpload(event, '${leader.id}')" />
          </label>
        </div>
      </div>

      <!-- BOTH PNG FRAMES QUICK ACTION BAR (Upload & Download Both Together) -->
      <div class="px-3.5 sm:px-5 pt-3.5 pb-1 bg-[#0e1526]/70 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <span class="text-xs font-bold text-slate-200 flex items-center gap-1.5">
          <i class="fa-solid fa-images text-cyan-400"></i> PNG Frame 1 &amp; Frame 2
        </span>
        <div class="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2 w-full sm:w-auto">
          <label class="app-tap cursor-pointer inline-flex items-center justify-center gap-1.5 px-3 py-2 sm:py-1.5 rounded-xl sm:rounded-lg bg-gradient-to-r from-cyan-400 to-sky-400 hover:from-cyan-300 hover:to-sky-300 text-slate-950 text-xs font-extrabold transition shadow-xs">
            <i class="fa-solid fa-cloud-arrow-up"></i>
            <span>Upload Both (1 &amp; 2)</span>
            <input type="file" accept="image/png,image/*" multiple class="hidden" onchange="handleLeaderBothPngUpload(event, '${leader.id}')" />
          </label>
          <button onclick="downloadBothLeaderFramesHD('${leader.id}')"
            class="app-tap inline-flex items-center justify-center gap-1.5 px-3 py-2 sm:py-1.5 rounded-xl sm:rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-extrabold transition shadow-xs">
            <i class="fa-solid fa-download"></i>
            <span class="dynamic-dl-both-label">${downloadQualityScale}x Both${downloadEnhanceEnabled ? " ✨" : ""}</span>
          </button>
          <div class="col-span-2 sm:col-span-1 flex items-center justify-end gap-1">
            <button onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 2, enhance: true })"
              title="Download Both Frames in Enhanced 2x Ultra HD"
              class="app-tap flex-1 sm:flex-initial px-2.5 py-1.5 rounded-lg bg-[#070a12] hover:bg-slate-800 border border-slate-700 text-cyan-300 text-[11px] font-bold transition">2x Both</button>
            <button onclick="downloadBothLeaderFramesHD('${leader.id}', null, { scale: 4, enhance: true })"
              title="Download Both Frames in Enhanced 4x 4K Super HD"
              class="app-tap flex-1 sm:flex-initial px-2.5 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-500 text-white text-[11px] font-bold transition">4x 4K Both</button>
          </div>
        </div>
      </div>

      <!-- 2 PNG FRAME SECTIONS (PNG Frame 1 & PNG Frame 2) -->
      <div class="p-3.5 sm:p-5 grid grid-cols-1 sm:grid-cols-2 gap-4 sm:gap-6 bg-[#0e1526]/50">
        ${renderPngFrameCard(leader, "png1", "PNG Frame 1", activePosterSrc, totalSlides)}
        ${renderPngFrameCard(leader, "png2", "PNG Frame 2", activePosterSrc, totalSlides)}
      </div>

      <!-- PERMANENT DAILY SHARE LINK FOOTER -->
      <div class="px-4 sm:px-5 py-3 bg-[#070a12]/80 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div class="text-[11px] text-slate-400 flex items-center gap-1.5">
          <i class="fa-solid fa-lock text-emerald-400"></i>
          <span>Permanent daily-locked link (<code class="font-mono text-cyan-300">?leader=${escapeHtml(leader.id)}</code>) — shows current live date only</span>
        </div>

        <button onclick="openShareModal('${leader.id}')"
          class="w-full sm:w-auto flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-cyan-400 to-sky-400 hover:from-cyan-300 hover:to-sky-300 text-slate-950 text-xs sm:text-sm font-extrabold shadow-sm transition">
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
    <div class="rounded-2xl border border-slate-800 bg-[#070a12]/90 p-3 flex flex-col">
      <div class="flex items-center justify-between mb-2.5">
        <span class="text-xs font-extrabold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
          <span class="w-2 h-2 rounded-full ${pngReady ? "bg-emerald-400" : pngPending ? "bg-cyan-400 animate-pulse" : "bg-amber-400"}"></span>
          ${frameLabel}
        </span>
        <div class="flex items-center gap-1.5">
          <span class="slide-counter-badge px-2 py-0.5 rounded bg-slate-800 text-cyan-300 text-[10px] font-bold">
            ${(slideIndex % totalSlides) + 1}/${totalSlides}
          </span>
          ${
            pngReady || pngPending
              ? `
            <button onclick="removeLeaderPng('${leader.id}', '${slotKey}')"
              title="Remove PNG"
              class="px-2 py-1 rounded-lg bg-red-500/15 hover:bg-red-600 text-red-400 hover:text-white border border-red-500/30 text-[11px] font-bold transition">
              <i class="fa-solid fa-trash-can mr-0.5"></i> Remove PNG
            </button>
          `
              : ""
          }
        </div>
      </div>

      <div class="relative w-full max-w-[320px] mx-auto aspect-4-5 rounded-xl overflow-hidden bg-[#05080f] shadow-inner border border-slate-700 select-none">
        <img src="${activePosterSrc}" loading="lazy" decoding="async" alt="Today's Poster" class="live-today-poster-img absolute inset-0 w-full h-full object-cover transition-opacity duration-500" />
        ${
          pngReady
            ? `<img src="${pngSrc}" loading="lazy" decoding="async" alt="${frameLabel}" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
            : pngPending
              ? `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-[#070a12]/90 text-white p-2.5 text-center border border-cyan-500/30">
                 <p class="text-[11px] font-bold text-cyan-300"><i class="fa-solid fa-rotate fa-spin mr-1"></i> Loading ${frameLabel} from Drive...</p>
               </div>`
              : `<div class="absolute inset-x-3 bottom-3 z-10 rounded-xl bg-slate-950/85 text-white p-2.5 text-center border border-white/15">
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

      <div class="mt-3 grid grid-cols-2 gap-2">
        <label class="cursor-pointer flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-white text-xs font-semibold transition text-center">
          <i class="fa-solid fa-image text-cyan-400"></i>
          <span>${pngData ? "Change PNG" : "Upload PNG"}</span>
          <input type="file" accept="image/png,image/*" class="hidden" onchange="handleLeaderPngUpload(event, '${leader.id}', '${slotKey}')" />
        </label>

        <button onclick="downloadCompositeHD('${leader.id}', '${slotKey}')"
          class="app-tap flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-extrabold transition">
          <i class="fa-solid fa-download"></i>
          <span class="dynamic-dl-label">Download ${downloadQualityScale}x${downloadEnhanceEnabled ? " ✨" : ""}</span>
        </button>
      </div>

      <div class="mt-1.5 grid grid-cols-2 gap-1.5">
        <button onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 2, enhance: true })"
          class="app-tap py-1.5 px-2 rounded-lg bg-[#0e1526] hover:bg-slate-800 border border-slate-700 hover:border-cyan-500/40 text-cyan-300 text-[11px] font-bold transition">
          <i class="fa-solid fa-wand-magic-sparkles text-emerald-400 mr-1"></i> 2x Ultra HD
        </button>
        <button onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 4, enhance: true })"
          class="app-tap py-1.5 px-2 rounded-lg bg-violet-500/15 hover:bg-violet-500/25 border border-violet-500/30 text-violet-300 text-[11px] font-bold transition">
          <i class="fa-solid fa-bolt text-cyan-400 mr-1"></i> 4x 4K Super HD
        </button>
      </div>

      <div class="mt-2 flex items-center gap-1.5">
        <input id="png-link-${leader.id}-${slotKey}" type="url" placeholder="Or paste Google Drive PNG link..." class="flex-1 px-2.5 py-1.5 rounded-lg border border-slate-700 bg-[#0e1526] text-white placeholder-slate-500 text-[11px] outline-none focus:border-cyan-400" />
        <button onclick="setLeaderPngFromDriveLink('${leader.id}', '${slotKey}')" class="px-2.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-[11px] font-bold shrink-0">
          Link PNG
        </button>
      </div>
    </div>
  `;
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

function deleteLeader(leaderId) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  showConfirm(
    `Delete Leader #${leader.number} Completely?`,
    `Delete ALL data for Leader #${leader.number} (${leader.name})? Name, phone, PNG Frame 1 & 2, bill, and Google Drive files will be permanently removed and link (?leader=${leader.id}) will be closed!`,
    async () => {
      const oldName = leader.name;
      const oldIds = [
        leader.png1Id,
        leader.png2Id,
        leader.bill && leader.bill.id,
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
    leader[slotKey] = await readFileAsDataURL(file);
    leader[`${slotKey}Id`] = `${slotKey}_${leader.id}_${Date.now()}`;
    leader.updatedAt = Date.now();
    if (oldId) markAssetsDeleted([oldId]);
    event.target.value = "";
    await saveStateToDB();
    renderSingleLeaderCard(leader.id);
    renderSavedLibrary();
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
    }
    if (dataUrls[1]) {
      if (leader.png2Id) oldIds.push(leader.png2Id);
      leader.png2 = dataUrls[1];
      leader.png2Id = `png2_${leader.id}_${nowTs + 1}`;
    }
    leader.updatedAt = nowTs;
    if (oldIds.length) markAssetsDeleted(oldIds);
    event.target.value = "";
    await saveStateToDB();
    renderSingleLeaderCard(leader.id);
    renderSavedLibrary();
    if (activeClientLeaderId === leader.id) {
      enterClientSharedView(leader.id, { preserveScroll: true });
    }
    if (appState.gdriveUrl) {
      oldIds.forEach((aid) =>
        postToDriveWithRetry({ action: "deleteAsset", assetId: aid }).catch(
          () => {},
        ),
      );
      syncNowToCloud(false);
    }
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
  leader[slotKey] = converted;
  leader[`${slotKey}Id`] = `${slotKey}_${leader.id}_${Date.now()}`;
  leader.updatedAt = Date.now();
  input.value = "";
  saveStateToDB();
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
  if (activeClientLeaderId === leader.id) {
    enterClientSharedView(leader.id, { preserveScroll: true });
  }
  if (appState.gdriveUrl) syncNowToCloud(false);
  showToast(`Google Drive PNG linked for #${leader.number}!`, "success");
}

function removeLeaderPng(leaderId, slotKey) {
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;
  const oldId = leader[`${slotKey}Id`];
  leader[slotKey] = null;
  leader[`${slotKey}Id`] = null;
  leader.updatedAt = Date.now();
  if (oldId) markAssetsDeleted([oldId]);
  saveStateToDB();
  renderSingleLeaderCard(leader.id);
  renderSavedLibrary();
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
  showToast(
    `Removed ${slotKey === "png1" ? "PNG Frame 1" : "PNG Frame 2"}.`,
    "info",
  );
}

async function handleLeaderBillUpload(event, leaderId) {
  const file = event.target.files?.[0];
  if (!file) return;
  const leader = appState.leaders.find((l) => l.id === leaderId);
  if (!leader) return;

  try {
    const oldId = leader.bill && leader.bill.id;
    leader.bill = {
      id: `bill_${leader.id}_${Date.now()}`,
      dataUrl: await readFileAsDataURL(file),
      name: file.name,
      type: file.type,
    };
    leader.updatedAt = Date.now();
    if (oldId) markAssetsDeleted([oldId]);
    event.target.value = "";
    await saveStateToDB();
    renderSingleLeaderCard(leader.id);
    if (appState.gdriveUrl) {
      if (oldId)
        postToDriveWithRetry({ action: "deleteAsset", assetId: oldId }).catch(
          () => {},
        );
      syncNowToCloud(false);
    }
    showToast(`Bill saved for Leader #${leader.number}!`, "success");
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
  leader.updatedAt = Date.now();
  if (oldId) markAssetsDeleted([oldId]);
  saveStateToDB();
  renderSingleLeaderCard(leader.id);
  if (appState.gdriveUrl) {
    if (oldId)
      postToDriveWithRetry({ action: "deleteAsset", assetId: oldId }).catch(
        () => {},
      );
    syncNowToCloud(true);
  }
  showToast("Bill removed.", "info");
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

function getDownloadQualityLabel(
  scale = downloadQualityScale,
  enhance = downloadEnhanceEnabled,
) {
  const s = scale === 4 ? 4 : scale === 2 ? 2 : 1;
  const dims =
    s === 4
      ? "4x 4K Super HD (4320×5400)"
      : s === 2
        ? "2x Ultra HD (2160×2700)"
        : "1x Standard HD (1080×1350)";
  return `${dims} • ${enhance ? "Clarity Enhance ON" : "Standard Smooth"}`;
}

function syncDownloadQualityControlsUI() {
  const specText = getDownloadQualityLabel(
    downloadQualityScale,
    downloadEnhanceEnabled,
  );
  document.querySelectorAll(".admin-quality-spec").forEach((el) => {
    el.textContent = specText;
  });
  document.querySelectorAll(".quality-scale-btn").forEach((btn) => {
    const val = Number(btn.getAttribute("data-quality-btn") || "1");
    const active = val === downloadQualityScale;
    btn.className = `quality-scale-btn app-tap px-2.5 py-2 sm:py-1.5 rounded-xl sm:rounded-lg text-[11px] sm:text-xs font-bold border transition ${
      active
        ? "bg-emerald-500 text-slate-950 border-emerald-400 shadow-xs font-extrabold"
        : "bg-[#070a12] text-slate-300 border-slate-700 hover:border-cyan-500/40 hover:text-cyan-300"
    }`;
  });
  document.querySelectorAll(".enhance-toggle-btn").forEach((btn) => {
    btn.className = `enhance-toggle-btn app-tap px-3 py-2 sm:py-1.5 rounded-xl sm:rounded-lg text-[11px] sm:text-xs font-bold border transition ${
      downloadEnhanceEnabled
        ? "bg-cyan-500 text-slate-950 border-cyan-400 shadow-xs font-extrabold"
        : "bg-[#070a12] text-slate-300 border-slate-700 hover:border-slate-500"
    }`;
    const isClientBtn = btn.closest("#client-quality-bar");
    btn.innerHTML = isClientBtn
      ? `<i class="fa-solid fa-wand-magic-sparkles mr-0.5"></i> ${downloadEnhanceEnabled ? "Enhance ON" : "Enhance"}`
      : `<i class="fa-solid fa-wand-magic-sparkles mr-1"></i> Enhance: ${downloadEnhanceEnabled ? "ON" : "OFF"}`;
  });

  const sparkle = downloadEnhanceEnabled ? " ✨" : "";
  document.querySelectorAll(".dynamic-dl-label").forEach((el) => {
    el.textContent = `Download ${downloadQualityScale}x${sparkle}`;
  });
  document.querySelectorAll(".dynamic-dl-both-label").forEach((el) => {
    el.textContent = `${downloadQualityScale}x Both${sparkle}`;
  });
  const clientBothText = document.getElementById("client-download-both-label");
  if (clientBothText) {
    clientBothText.textContent = `Download Both ${downloadQualityScale}x${sparkle} (Frame 1 + 2)`;
  }
  const clientSingleLabels = document.querySelectorAll(".client-single-dl-label");
  clientSingleLabels.forEach((el) => {
    el.textContent = `Download ${downloadQualityScale}x ${downloadQualityScale === 4 ? "4K" : downloadQualityScale === 2 ? "Ultra HD" : "HD"}${sparkle}`;
  });
}

function setDownloadQualityScale(scale) {
  const num = Number(scale);
  if (![1, 2, 4].includes(num)) return;
  downloadQualityScale = num;
  localStorage.setItem("osca_download_quality_scale", String(num));
  syncDownloadQualityControlsUI();
  showToast(`Download quality set to ${getDownloadQualityLabel()}`, "info");
}

function toggleDownloadEnhance() {
  downloadEnhanceEnabled = !downloadEnhanceEnabled;
  localStorage.setItem(
    "osca_download_enhance",
    downloadEnhanceEnabled ? "1" : "0",
  );
  syncDownloadQualityControlsUI();
  showToast(
    downloadEnhanceEnabled
      ? "Clarity & Edge Enhance ON for downloads!"
      : "Clarity & Edge Enhance turned OFF.",
    "info",
  );
}

function computeSafeExportDimensions(baseImg, overlayImg, scaleFactor = 2) {
  const s = scaleFactor === 4 ? 4 : scaleFactor === 2 ? 2 : 1;
  const srcBaseW = (baseImg && (baseImg.naturalWidth || baseImg.width)) || 1080;
  const srcOverlayW =
    (overlayImg && (overlayImg.naturalWidth || overlayImg.width)) || 0;
  const maxNativeW = Math.max(srcBaseW, srcOverlayW, 1080);

  let targetW = 1080 * s;
  if (s === 1 && maxNativeW > targetW) {
    targetW = Math.min(maxNativeW, 1440);
  } else if (s === 2 && maxNativeW > targetW) {
    targetW = Math.min(maxNativeW, 2700);
  }

  // Keep within safe canvas memory limits across iOS WebKit (16.7 MP) and desktop browsers
  const ua = typeof navigator !== "undefined" ? navigator.userAgent || "" : "";
  const isAppleMobile = /iPhone|iPad|iPod/i.test(ua);
  const maxPixelArea = isAppleMobile ? 16200000 : 25000000;
  let targetH = Math.round(targetW * 1.25);
  if (targetW * targetH > maxPixelArea) {
    targetW = Math.floor(Math.sqrt(maxPixelArea / 1.25) / 4) * 4;
    targetH = Math.round(targetW * 1.25);
  }
  return { targetW, targetH, effectiveScale: s };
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

function applyCanvasClarityEnhance(canvas, scaleFactor = 2, isOverlayPng = false) {
  const w = canvas.width;
  const h = canvas.height;
  if (!w || !h) return;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return;

  const preset = isOverlayPng
    ? scaleFactor >= 4
      ? { sharpness: 0.65, contrast: 1.04, vibrance: 1.03, threshold: 4, radius: 3, preserveAlpha: true }
      : scaleFactor >= 2
        ? { sharpness: 0.52, contrast: 1.03, vibrance: 1.03, threshold: 4, radius: 2, preserveAlpha: true }
        : { sharpness: 0.35, contrast: 1.02, vibrance: 1.02, threshold: 5, radius: 1, preserveAlpha: true }
    : scaleFactor >= 4
      ? { sharpness: 0.80, contrast: 1.07, vibrance: 1.08, threshold: 3, radius: 3, preserveAlpha: false }
      : scaleFactor >= 2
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

  const requestedScale = [1, 2, 4].includes(Number(opts.scale))
    ? Number(opts.scale)
    : downloadQualityScale;
  const useEnhance =
    opts.enhance !== undefined ? Boolean(opts.enhance) : downloadEnhanceEnabled;

  const runRenderPass = async (scalePass) => {
    const { targetW, targetH } = computeSafeExportDimensions(
      baseImg,
      overlayImg,
      scalePass,
    );

    const baseCanvas = drawProgressiveUpscale(
      baseImg,
      baseImg.naturalWidth || 1080,
      baseImg.naturalHeight || 1350,
      targetW,
      targetH,
    );
    if (useEnhance) {
      applyCanvasClarityEnhance(baseCanvas, scalePass, false);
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
        applyCanvasClarityEnhance(overlayCanvas, scalePass, true);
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
      return { blob, width: targetW, height: targetH, scale: scalePass, enhanced: useEnhance };
    } finally {
      outCanvas.width = 0;
      outCanvas.height = 0;
    }
  };

  try {
    return await runRenderPass(requestedScale);
  } catch (err) {
    if (requestedScale === 4) {
      return await runRenderPass(2);
    }
    throw err;
  }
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
  const tag = `${exp.scale}x_${exp.height}p${exp.enhanced ? "_Enhanced" : ""}`;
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
  const scale = [1, 2, 4].includes(Number(options.scale))
    ? Number(options.scale)
    : downloadQualityScale;
  const enhance =
    options.enhance !== undefined ? Boolean(options.enhance) : downloadEnhanceEnabled;

  try {
    showToast(
      `Enhancing & preparing ${scale}x ${enhance ? "Clarity " : ""}HD poster...`,
      "info",
    );
    const exp = await renderCompositeExport(leader, slotKey, chosenPoster, {
      scale,
      enhance,
    });
    triggerBlobDownload(exp.blob, buildExportFilename(leader, slotKey, idx, exp));
    showToast(
      `Downloaded ${exp.scale}x (${exp.width}×${exp.height}) ${exp.enhanced ? "Enhanced " : ""}PNG!`,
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
  const scale = [1, 2, 4].includes(Number(options.scale))
    ? Number(options.scale)
    : downloadQualityScale;
  const enhance =
    options.enhance !== undefined ? Boolean(options.enhance) : downloadEnhanceEnabled;

  const slots = [];
  if (leader.png1) slots.push("png1");
  if (leader.png2) slots.push("png2");
  if (slots.length === 0) slots.push("png1");

  try {
    showToast(
      `Enhancing & preparing ${slots.length === 2 ? "Frame 1 & 2" : "Frame 1"} in ${scale}x HD...`,
      "info",
    );
    const exportsList = await Promise.all(
      slots.map((slot) =>
        renderCompositeExport(leader, slot, chosenPoster, { scale, enhance }),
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
    showToast(
      slots.length === 2
        ? `Downloaded both frames in ${firstExp.scale}x (${firstExp.width}×${firstExp.height})!`
        : `Downloaded ${firstExp.scale}x (${firstExp.width}×${firstExp.height}) HD PNG!`,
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
    const phoneMatch = (l.phone || "").toLowerCase().includes(query);
    const numberMatch =
      String(l.number) === numQuery || String(l.number).startsWith(numQuery);
    return nameMatch || phoneMatch || numberMatch;
  });

  if (searchMatches.length === 0) {
    dropdown.innerHTML = `<div class="p-3.5 text-xs text-slate-500 text-center">No leader found for "${escapeHtml(rawQuery)}"</div>`;
    dropdown.classList.remove("hidden");
    return;
  }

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
      class="w-full px-4 py-2.5 text-left hover:bg-saffron-50 flex items-center justify-between gap-3 transition">
      <div class="flex items-center gap-2.5 min-w-0">
        <span class="px-2 py-0.5 rounded bg-navy-900 text-white text-xs font-bold shrink-0">#${l.number}</span>
        <span class="font-bold text-xs sm:text-sm text-slate-900 truncate">${escapeHtml(l.name)}</span>
      </div>
      <span class="text-xs font-mono text-slate-500 shrink-0">${escapeHtml(l.phone || "No Phone")}</span>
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
  if (!leader) return;
  const tasks = [];
  if (leader.png1 === "__ASSET_REF__" && leader.png1Id)
    tasks.push({ slot: "png1", assetId: leader.png1Id });
  if (leader.png2 === "__ASSET_REF__" && leader.png2Id)
    tasks.push({ slot: "png2", assetId: leader.png2Id });
  if (leader.bill && leader.bill.isAssetRef && leader.bill.id) {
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

function buildDefaultLeaderLink(leaderId) {
  const url = new URL(getBasePortalUrl());
  url.search = "";
  url.hash = "";
  url.searchParams.set("leader", leaderId);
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

function updateShareWhatsAppHref(leader, linkValue) {
  const cleanPhone = (leader.phone || "").replace(/\D/g, "");
  const waNum = cleanPhone.length === 10 ? `91${cleanPhone}` : cleanPhone;
  const finalLink =
    String(linkValue || "").trim() || getPermanentLeaderLink(leader.id);
  const message = encodeURIComponent(
    `Hello ${leader.name},\nView and download today's (${formatDisplayDate(liveTodayStr)}) official political poster here:\n${finalLink}\n\n(This permanent link automatically opens today's date poster daily while other dates stay locked.)\n- Osca India Political Social Media Manager And Advisor`,
  );
  document.getElementById("share-whatsapp-btn").href = waNum
    ? `https://wa.me/${waNum}?text=${message}`
    : `https://wa.me/?text=${message}`;
}

function openShareModal(leaderId) {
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
  document.getElementById("share-modal-title").textContent =
    `Permanent Link: ${leader.name} (#${leader.number})`;
  document.getElementById("share-today-label").textContent =
    formatDisplayDate(liveTodayStr);
  document.getElementById("share-link-input").value = link;

  updateShareWhatsAppHref(leader, link);

  document.getElementById("preview-client-btn").onclick = () => {
    closeShareModal();
    isPreviewingFromAdmin = true;
    enterClientSharedView(leaderId);
  };

  const modal = document.getElementById("share-modal");
  modal.classList.remove("hidden");
  modal.classList.add("flex");
}

function onShareLinkEdited(newVal) {
  if (!activeShareLeaderId) return;
  const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
  if (!leader) return;
  leader.customShareLink = String(newVal || "").trim();
  saveStateToDB();
  updateShareWhatsAppHref(leader, leader.customShareLink);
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
  updateShareWhatsAppHref(leader, val);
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
  updateShareWhatsAppHref(leader, defaultLink);
  if (appState.gdriveUrl) syncNowToCloud(true);
  showToast("Reset to default link!", "info");
}

function closeShareModal() {
  const modal = document.getElementById("share-modal");
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

function copyShareLink() {
  const input = document.getElementById("share-link-input");
  if (activeShareLeaderId) {
    const leader = appState.leaders.find((l) => l.id === activeShareLeaderId);
    if (leader) {
      leader.customShareLink = String(input.value || "").trim();
      saveStateToDB();
      updateShareWhatsAppHref(leader, leader.customShareLink);
    }
  }
  input.select();
  input.setSelectionRange(0, 99999);
  document.execCommand("copy");
  showToast("Link copied!", "success");
}

function resolveLeaderByParam(paramVal) {
  if (!paramVal) return null;
  const cleaned = String(paramVal).replace(/^leader_/i, "");
  const matched = appState.leaders.find(
    (l) =>
      l.id === paramVal || l.id === cleaned || String(l.number) === cleaned,
  );
  if (matched) return matched;
  if (/^\d+$/.test(cleaned)) {
    return {
      id: cleaned,
      number: parseInt(cleaned, 10),
      name: `Leader #${cleaned}`,
      isDeleted: isLeaderMarkedDeleted(null, cleaned),
    };
  }
  return appState.leaders[0] || null;
}

function enterClientSharedView(leaderParam, options = {}) {
  refreshLiveDateIfChanged();
  const leader = resolveLeaderByParam(leaderParam);
  if (!leader) return;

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
  const activeContent = document.getElementById("client-active-content");
  if (isLeaderMarkedDeleted(leader, leaderParam)) {
    if (deletedBanner) deletedBanner.classList.remove("hidden");
    if (activeContent) activeContent.classList.add("hidden");
    const framesEl = document.getElementById("client-frames-container");
    const gridEl = document.getElementById("client-all-today-grid");
    if (framesEl) framesEl.innerHTML = "";
    if (gridEl) gridEl.innerHTML = "";
    document.getElementById("mode-badge").innerHTML =
      `<i class="fa-solid fa-link-slash text-[10px]"></i> Link Disabled`;
    return;
  }

  if (deletedBanner) deletedBanner.classList.add("hidden");
  if (activeContent) activeContent.classList.remove("hidden");

  document.getElementById("mode-badge").innerHTML =
    `<i class="fa-solid fa-calendar-day text-[10px]"></i> Daily Poster Portal`;
  document.getElementById("client-leader-name").textContent = leader.name;
  document.getElementById("client-leader-phone").innerHTML =
    `<i class="fa-solid fa-phone mr-1.5 text-saffron-600"></i>${escapeHtml(leader.phone || "Verified Leader")}`;
  document.getElementById("client-today-date-box").textContent =
    formatDisplayDate(liveTodayStr);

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
      const pngReady = isLoadedAssetValue(pngData);
      const pngSrc = pngReady ? getRenderSrc(pngData) : "";
      return `
      <div class="bg-white rounded-2xl shadow-md border border-slate-200 p-4 flex flex-col">
        <div class="flex items-center justify-between mb-3">
          <span class="font-display font-bold text-sm text-slate-800">PNG Frame ${idx + 1}</span>
          <span class="slide-counter-badge px-2.5 py-0.5 rounded-full bg-saffron-100 text-saffron-800 text-xs font-bold">
            ${(slideIndex % todaysPosters.length) + 1}/${todaysPosters.length}
          </span>
        </div>

        <div class="relative w-full aspect-4-5 rounded-xl overflow-hidden bg-slate-100 border border-slate-200 shadow-inner">
          <img src="${activePosterSrc}" decoding="async" alt="Today's Poster" class="live-today-poster-img absolute inset-0 w-full h-full object-cover" />
          ${
            pngReady
              ? `<img src="${pngSrc}" decoding="async" alt="Leader Frame" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />`
              : ""
          }
          <button onclick="manualSlidePoster(-1)" class="slide-nav-btn ${navHiddenClass} absolute left-2 top-1/2 -translate-y-1/2 z-20 w-8 h-8 rounded-full bg-black/50 text-white flex items-center justify-center">
            <i class="fa-solid fa-chevron-left"></i>
          </button>
          <button onclick="manualSlidePoster(1)" class="slide-nav-btn ${navHiddenClass} absolute right-2 top-1/2 -translate-y-1/2 z-20 w-8 h-8 rounded-full bg-black/50 text-white flex items-center justify-center">
            <i class="fa-solid fa-chevron-right"></i>
          </button>
        </div>

        <button onclick="downloadCompositeHD('${leader.id}', '${slotKey}')"
          class="app-tap mt-4 w-full py-3 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-sm shadow transition flex items-center justify-center gap-2">
          <i class="fa-solid fa-download"></i>
          <span class="client-single-dl-label">Download ${downloadQualityScale}x ${downloadQualityScale === 4 ? "4K" : downloadQualityScale === 2 ? "Ultra HD" : "HD"}${downloadEnhanceEnabled ? " ✨" : ""}</span>
        </button>

        <div class="mt-2 grid grid-cols-2 gap-2">
          <button onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 2, enhance: true })"
            class="app-tap py-2 px-3 rounded-xl bg-slate-100 hover:bg-emerald-50 border border-slate-200 hover:border-emerald-300 text-slate-800 text-xs font-bold transition flex items-center justify-center gap-1.5">
            <i class="fa-solid fa-wand-magic-sparkles text-emerald-600"></i> 2x Ultra HD
          </button>
          <button onclick="downloadCompositeHD('${leader.id}', '${slotKey}', null, { scale: 4, enhance: true })"
            class="app-tap py-2 px-3 rounded-xl bg-amber-50 hover:bg-amber-100 border border-amber-200 text-amber-900 text-xs font-bold transition flex items-center justify-center gap-1.5">
            <i class="fa-solid fa-bolt text-saffron-600"></i> 4x 4K Super HD
          </button>
        </div>
      </div>
    `;
    })
    .join("");

  const allSection = document.getElementById("client-all-today-section");
  const allGrid = document.getElementById("client-all-today-grid");
  const readyPosters = todaysPosters.filter(
    (p) => p && p.dataUrl && !p.isAssetRef,
  );
  if (readyPosters.length > 1) {
    allSection.classList.remove("hidden");
    document.getElementById("client-today-count-pill").textContent =
      `${readyPosters.length} Posters Today`;
    const frame1Src = isLoadedAssetValue(leader.png1)
      ? getRenderSrc(leader.png1)
      : "";
    allGrid.innerHTML = readyPosters
      .map(
        (p, pIdx) => `
      <div class="rounded-xl border border-slate-200 bg-slate-50 p-3 flex flex-col gap-2.5">
        <div class="flex items-center justify-between text-xs font-bold text-slate-700">
          <span>Today's Poster #${pIdx + 1}</span>
          <span class="text-slate-400">${formatDisplayDate(liveTodayStr)}</span>
        </div>
        <div class="relative w-full aspect-4-5 rounded-lg overflow-hidden bg-slate-200 border border-slate-300">
          <img src="${getRenderSrc(p.dataUrl)}" loading="lazy" decoding="async" alt="Poster ${pIdx + 1}" class="w-full h-full object-cover" />
          ${frame1Src ? `<img src="${frame1Src}" loading="lazy" decoding="async" alt="Frame 1" class="absolute inset-0 w-full h-full object-contain pointer-events-none z-10" />` : ""}
        </div>
        <div class="grid grid-cols-3 gap-1.5">
          <button onclick="downloadCompositeHD('${leader.id}', 'png1', ${pIdx})"
            class="py-2 px-2 rounded-lg bg-navy-900 hover:bg-navy-800 text-white text-[11px] font-semibold transition">
            <i class="fa-solid fa-download mr-0.5"></i> Frame 1
          </button>
          <button onclick="downloadCompositeHD('${leader.id}', 'png2', ${pIdx})"
            class="py-2 px-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold transition">
            <i class="fa-solid fa-download mr-0.5"></i> Frame 2
          </button>
          <button onclick="downloadBothLeaderFramesHD('${leader.id}', ${pIdx})"
            class="py-2 px-2 rounded-lg bg-saffron-600 hover:bg-saffron-700 text-white text-[11px] font-bold transition">
            <i class="fa-solid fa-layer-group mr-0.5"></i> Both
          </button>
        </div>
      </div>
    `,
      )
      .join("");
  } else {
    allSection.classList.add("hidden");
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

  syncDownloadQualityControlsUI();
  scheduleDeferredOscaWebsiteLoad();

  if (!options.preserveScroll) {
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
}

function activateManagerView() {
  activeClientLeaderId = null;
  document.documentElement.classList.remove("is-client-link", "client-ready");
  const url = new URL(window.location.href);
  url.searchParams.delete("leader");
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
  document.getElementById("mode-badge").innerHTML =
    `<i class="fa-solid fa-shield-halved text-[10px]"></i> Admin Control Panel`;
}

function exitClientPreview() {
  isPreviewingFromAdmin = false;
  activateManagerView();
}

/*************************************************************************
 * 12. ALL-LEADERS NEW TAB VIEW (?view=leaders)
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
    showToast("Opened Leader View directory!", "info");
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

  const calendarSec = document.getElementById("calendar-section");
  if (calendarSec) calendarSec.classList.add("hidden");

  document.getElementById("mode-badge").innerHTML =
    `<i class="fa-solid fa-users-viewfinder text-[10px]"></i> All Leaders View (#1–#${appState.leaders.length})`;

  const lvBtn = document.getElementById("leader-view-btn");
  if (lvBtn) {
    lvBtn.innerHTML = `<i class="fa-regular fa-calendar-days"></i><span>Back to Calendar</span>`;
    lvBtn.onclick = () => {
      const url = new URL(getBasePortalUrl());
      url.search = "";
      window.history.replaceState({}, "", url.toString());
      if (calendarSec) calendarSec.classList.remove("hidden");
      lvBtn.innerHTML = `<i class="fa-solid fa-users-viewfinder"></i><span>Leader View</span><i class="fa-solid fa-arrow-up-right-from-square text-[10px] opacity-90"></i>`;
      lvBtn.onclick = openAllLeadersNewTab;
      activateManagerView();
    };
  }

  renderLeadersBatch();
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

  const sortedDateKeys = Object.keys(appState.postersByDate).sort((a, b) => {
    if (a === liveTodayStr) return -1;
    if (b === liveTodayStr) return 1;
    return a.localeCompare(b);
  });

  sortedDateKeys.forEach((dateKey) => {
    const targetQueue =
      dateKey === liveTodayStr ? todayUnsynced : otherDateUnsynced;
    compactPostersByDate[dateKey] = (appState.postersByDate[dateKey] || []).map(
      (p) => {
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
      },
    );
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
      customShareLink: l.customShareLink || "",
      png1: l.png1,
      png1Id: l.png1Id,
      png2: l.png2,
      png2Id: l.png2Id,
      bill: l.bill,
      isDeleted: Boolean(l.isDeleted),
      deletedAt: Number(l.deletedAt) || 0,
      updatedAt: l.updatedAt || 0,
    };
    if (copy.png1 && copy.png1.startsWith("data:")) {
      const aid = copy.png1Id || `png1_${copy.id}`;
      copy.png1Id = aid;
      if (
        (forceUploadAll || !syncedAssetIds.has(aid)) &&
        !seenUploadIds.has(aid)
      ) {
        leaderUnsynced.push({ assetId: aid, dataUrl: copy.png1 });
        seenUploadIds.add(aid);
      }
      copy.png1 = "__ASSET_REF__";
    }
    if (copy.png2 && copy.png2.startsWith("data:")) {
      const aid = copy.png2Id || `png2_${copy.id}`;
      copy.png2Id = aid;
      if (
        (forceUploadAll || !syncedAssetIds.has(aid)) &&
        !seenUploadIds.has(aid)
      ) {
        leaderUnsynced.push({ assetId: aid, dataUrl: copy.png2 });
        seenUploadIds.add(aid);
      }
      copy.png2 = "__ASSET_REF__";
    }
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
  return { compactPostersByDate, compactLeaders, unsyncedAssets };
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
    const { compactPostersByDate, compactLeaders, unsyncedAssets } =
      buildCompactStatePayload(forceUploadAll);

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
    appState.deletedAssetIds = Array.from(deletedSet).slice(-500);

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
        compactPostersByDate[dateKey] = localList;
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
            customShareLink: "",
            png1: null,
            png1Id: null,
            png2: null,
            png2Id: null,
            bill: null,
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
          compactLeaders[i] = merged;
          needsBackgroundPull = true;
        }
      });
    }

    appState.deletedLeaderIds = Array.from(deletedLeaderSet).slice(-500);

    const finalStatePayload = {
      postersByDate: compactPostersByDate,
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

function applyLeaderAssetToMemory(leader, slot, assetId, dataUrl, billMeta) {
  if (!dataUrl || !leader) return false;
  if (slot === "png1") {
    leader.png1 = dataUrl;
    leader.png1Id = assetId;
  } else if (slot === "png2") {
    leader.png2 = dataUrl;
    leader.png2Id = assetId;
  } else if (slot === "bill" && billMeta) {
    leader.bill = {
      id: assetId,
      name: billMeta.name,
      type: billMeta.type,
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
    const oldIds = [prev.png1Id, prev.png2Id, prev.bill && prev.bill.id].filter(
      Boolean,
    );
    if (oldIds.length) markAssetsDeleted(oldIds);
    appState.leaders[idx] = {
      id: key,
      number: Number(key) || prev.number,
      name: "",
      phone: "",
      customShareLink: "",
      png1: null,
      png1Id: null,
      png2: null,
      png2Id: null,
      bill: null,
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
  const merged = {
    id: remoteLeader.id || prev.id || String(remoteLeader.number),
    number: remoteLeader.number || prev.number,
    name: remoteLeader.name || prev.name || `Leader #${remoteLeader.number}`,
    phone:
      remoteLeader.phone !== undefined ? remoteLeader.phone : prev.phone || "",
    customShareLink: remoteLeader.customShareLink || prev.customShareLink || "",
    png1:
      remoteLeader.png1 !== undefined ? remoteLeader.png1 : prev.png1 || null,
    png1Id:
      remoteLeader.png1Id !== undefined
        ? remoteLeader.png1Id
        : prev.png1Id || null,
    png2:
      remoteLeader.png2 !== undefined ? remoteLeader.png2 : prev.png2 || null,
    png2Id:
      remoteLeader.png2Id !== undefined
        ? remoteLeader.png2Id
        : prev.png2Id || null,
    bill: prev.bill || null,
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
    const fastUrl = `${appState.gdriveUrl}?action=getLeaderFast&id=${encodeURIComponent(leaderParam)}&date=${encodeURIComponent(liveTodayStr)}&firstOnly=1&t=${Date.now()}`;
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
        upsertClientLeaderInState(data.leader);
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
        appState.postersByDate[liveTodayStr] = mergedToday;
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
        if (
          remoteLeader.png1 === "__ASSET_REF__" &&
          remoteLeader.png1Id &&
          !deletedSet.has(remoteLeader.png1Id)
        ) {
          if (
            !mergedLeader.png1 ||
            mergedLeader.png1Id !== remoteLeader.png1Id
          ) {
            initialFetches.push(
              fetchDriveAsset(remoteLeader.png1Id).then((url) => {
                if (url)
                  applyLeaderAssetToMemory(
                    mergedLeader,
                    "png1",
                    remoteLeader.png1Id,
                    url,
                  );
              }),
            );
          }
        }
        if (
          remoteLeader.png2 === "__ASSET_REF__" &&
          remoteLeader.png2Id &&
          !deletedSet.has(remoteLeader.png2Id)
        ) {
          if (
            !mergedLeader.png2 ||
            mergedLeader.png2Id !== remoteLeader.png2Id
          ) {
            initialFetches.push(
              fetchDriveAsset(remoteLeader.png2Id).then((url) => {
                if (url)
                  applyLeaderAssetToMemory(
                    mergedLeader,
                    "png2",
                    remoteLeader.png2Id,
                    url,
                  );
              }),
            );
          }
        }
      }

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
      (!data.postersByDate && !data.leaders && !data.deletedLeaderIds)
    )
      return false;
    if (data.apiVersion) setRemoteApiVersion(data.apiVersion);

    let changed = false;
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
        appState.postersByDate[dateKey] = mergedList;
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
            prev.bill && prev.bill.id,
          ].filter(Boolean);
          if (staleIds.length > 0) markAssetsDeleted(staleIds);
          if (
            !prev.isDeleted ||
            prev.name ||
            prev.phone ||
            prev.customShareLink ||
            prev.png1 ||
            prev.png2 ||
            prev.bill
          ) {
            changed = true;
          }
          hydratedLeaders.push({
            id: item.id,
            number: item.number,
            name: "",
            phone: "",
            customShareLink: "",
            png1: null,
            png1Id: null,
            png2: null,
            png2Id: null,
            bill: null,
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

        let png1 = localIsNewer && prev.png1 ? prev.png1 : item.png1;
        let png1Id = localIsNewer && prev.png1Id ? prev.png1Id : item.png1Id;
        if (png1Id && deletedSet.has(png1Id)) {
          png1 = null;
          png1Id = null;
        } else if (png1 === "__ASSET_REF__") {
          if (prev.png1Id === png1Id && isLoadedAssetValue(prev.png1)) {
            png1 = prev.png1;
            syncedAssetIds.add(png1Id);
          } else {
            // Keep "__ASSET_REF__" until downloaded so syncNowToCloud never overwrites it with null
            png1 = "__ASSET_REF__";
            leaderMissingAssets.push({ slot: "png1", assetId: png1Id });
          }
        } else if (
          !png1 &&
          isLoadedAssetValue(prev.png1) &&
          prev.png1Id &&
          !deletedSet.has(prev.png1Id) &&
          !syncedAssetIds.has(prev.png1Id)
        ) {
          png1 = prev.png1;
          png1Id = prev.png1Id;
        }

        let png2 = localIsNewer && prev.png2 ? prev.png2 : item.png2;
        let png2Id = localIsNewer && prev.png2Id ? prev.png2Id : item.png2Id;
        if (png2Id && deletedSet.has(png2Id)) {
          png2 = null;
          png2Id = null;
        } else if (png2 === "__ASSET_REF__") {
          if (prev.png2Id === png2Id && isLoadedAssetValue(prev.png2)) {
            png2 = prev.png2;
            syncedAssetIds.add(png2Id);
          } else {
            png2 = "__ASSET_REF__";
            leaderMissingAssets.push({ slot: "png2", assetId: png2Id });
          }
        } else if (
          !png2 &&
          isLoadedAssetValue(prev.png2) &&
          prev.png2Id &&
          !deletedSet.has(prev.png2Id) &&
          !syncedAssetIds.has(prev.png2Id)
        ) {
          png2 = prev.png2;
          png2Id = prev.png2Id;
        }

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
        const chosenLink = localIsNewer
          ? prev.customShareLink || item.customShareLink || ""
          : item.customShareLink || prev.customShareLink || "";

        if (
          Boolean(prev.isDeleted) ||
          chosenName !== prev.name ||
          chosenPhone !== prev.phone ||
          chosenLink !== prev.customShareLink ||
          (png1 || null) !== (prev.png1 || null) ||
          (png2 || null) !== (prev.png2 || null) ||
          (bill ? bill.id : null) !== (prev.bill ? prev.bill.id : null)
        ) {
          changed = true;
        }

        hydratedLeaders.push({
          id: item.id,
          number: item.number,
          name: chosenName,
          phone: chosenPhone,
          customShareLink: chosenLink,
          png1: png1 || null,
          png1Id: png1Id || null,
          png2: png2 || null,
          png2Id: png2Id || null,
          bill: bill || null,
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
            (b) => executeLeaderBundle(b, false),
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
        "px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 text-[11px] font-bold";
    } else if (deferredInstallPrompt) {
      statusPill.textContent = "1-Tap Install Ready";
      statusPill.className =
        "px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 text-[11px] font-bold";
    } else {
      statusPill.textContent = "Browser Install / Home Screen";
      statusPill.className =
        "px-2.5 py-1 rounded-full bg-saffron-100 text-saffron-800 text-[11px] font-bold";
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
    b.classList.remove("text-saffron-400");
    if (!b.classList.contains("text-amber-400")) {
      b.classList.add("text-slate-300");
    }
  });
  if (btnEl) {
    btnEl.classList.remove("text-slate-300");
    btnEl.classList.add("text-saffron-400");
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
    navBtn.classList.toggle("text-saffron-400", shouldShow);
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

  if (urlGdrive && !sharedLeaderParam && viewModeParam !== "leaders") {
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
      resolved && (resolved.png1 || resolved.png2),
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
