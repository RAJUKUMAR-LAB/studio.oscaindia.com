(function () {
  var docEl = document.documentElement;
  var secCfg = {};
  try {
    secCfg = JSON.parse(localStorage.getItem("osca_admin_sec_cfg_v1") || "{}") || {};
  } catch (_) { secCfg = {}; }
  if (secCfg.mediaCopyShieldEnabled === false) {
    docEl.classList.add("osca-media-shield-off");
  } else {
    docEl.classList.remove("osca-media-shield-off");
  }
  function wipeOscaSessionUnlocks(forceWipeAdmin) {
    try {
      if (forceWipeAdmin !== false) {
        sessionStorage.removeItem("osca_admin_unlocked");
        sessionStorage.removeItem("osca_admin_token");
        sessionStorage.removeItem("osca_admin_last_active");
      }
      for (var si = sessionStorage.length - 1; si >= 0; si--) {
        var sk = sessionStorage.key(si);
        if (sk && sk.indexOf("osca_client_auth_") === 0) sessionStorage.removeItem(sk);
      }
    } catch (_) {}
  }
  wipeOscaSessionUnlocks(secCfg.strictReauthOnRefresh !== false);
  window.addEventListener("pageshow", function (ev) {
    var nav = (typeof performance !== "undefined" && performance.getEntriesByType) ? performance.getEntriesByType("navigation")[0] : null;
    if ((ev && ev.persisted) || (nav && nav.type === "back_forward")) {
      var curCfg = {};
      try { curCfg = JSON.parse(localStorage.getItem("osca_admin_sec_cfg_v1") || "{}") || {}; } catch (_) {}
      wipeOscaSessionUnlocks(curCfg.strictReauthOnRefresh !== false);
      var pNow = new URLSearchParams(window.location.search);
      if (!pNow.get("share") && !pNow.get("l") && !pNow.get("leader")) {
        if (curCfg.strictReauthOnRefresh !== false) docEl.classList.add("admin-locked");
      }
    }
  });
  try {
    if (
      (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) ||
      window.navigator.standalone === true ||
      localStorage.getItem("osca_pwa_installed_v1") === "1"
    ) {
      docEl.classList.add("is-pwa-installed");
    }
  } catch (_) {}
  var params = new URLSearchParams(window.location.search);
  var hash = window.location.hash || "";
  var pName = window.location.pathname || "/";
  var isLocalDev = /^(127\.0\.0\.1|localhost)$/i.test(window.location.hostname || "");
  var validPath = /^\/(?:index\.html)?$/i.test(pName) && hash.length === 0;
  function isValidGDriveParam(key, val) {
    if (key === "gdrive") return /^(?:https:\/\/script\.google\.com\/(?:a\/[^\/]+\/)?macros\/s\/[A-Za-z0-9_-]+\/exec|http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/[^\s]*)$/i.test(val);
    if (key === "g") return /^[A-Za-z0-9_-]{20,128}$/.test(val);
    return false;
  }
  if (params.get("share")) {
    var sBad = !validPath;
    params.forEach(function (val, key) {
      if (key === "share" || key === "fbclid" || key === "igsh" || key === "igshid") return;
      if ((key === "g" || key === "gdrive") && isValidGDriveParam(key, val)) return;
      sBad = true;
    });
    docEl.classList.remove("admin-locked", "admin-route-blocked");
    docEl.classList.add("is-client-link", "is-share-link");
    if (sBad) docEl.classList.add("admin-route-blocked");
    return;
  }
  if (params.get("l") || params.get("leader")) {
    var lBad = !validPath;
    params.forEach(function (val, key) {
      if (key === "l" || key === "leader" || key === "fbclid" || key === "igsh" || key === "igshid") return;
      if ((key === "g" || key === "gdrive") && isValidGDriveParam(key, val)) return;
      lBad = true;
    });
    docEl.classList.remove("admin-locked", "admin-route-blocked");
    docEl.classList.add("is-client-link");
    if (lBad) {
      docEl.classList.add("admin-route-blocked");
      return;
    }
    if (typeof fetch === "function") {
      var rawTok = String(params.get("l") || params.get("leader") || "").trim();
      if (/^(?:4[A-Za-z0-9_-]{14}|3[A-Za-z0-9_-]{22}|E2[A-Za-z0-9_-]{24,128})$/.test(rawTok)) {
        var urlG = params.get("g");
        var urlGdrive = params.get("gdrive");
        var earlyGUrl = "";
        if (urlGdrive && isValidGDriveParam("gdrive", urlGdrive)) earlyGUrl = urlGdrive.trim();
        else if (urlG && isValidGDriveParam("g", urlG)) earlyGUrl = "https://script.google.com/macros/s/" + urlG.trim() + "/exec";
        if (!earlyGUrl) {
          try {
            var customLsG = String(localStorage.getItem("osca_custom_gdrive_url_v1") || "").trim();
            if (customLsG && isValidGDriveParam("gdrive", customLsG)) {
              earlyGUrl = customLsG;
            }
          } catch (_) {}
        }
        if (!earlyGUrl && document.cookie) {
          try {
            var gcm = document.cookie.match(/(?:^|;\s*)osca_custom_gd=([^;]+)/);
            if (gcm) {
              var decGd = decodeURIComponent(gcm[1] || "").trim();
              if (decGd && isValidGDriveParam("gdrive", decGd)) earlyGUrl = decGd;
            }
          } catch (_) {}
        }
        if (!earlyGUrl) {
          try {
            var savedG = String(localStorage.getItem("osca_gdrive_url") || "").trim();
            if (savedG && isValidGDriveParam("gdrive", savedG)) {
              earlyGUrl = savedG;
            }
          } catch (_) {}
        }
        if (!earlyGUrl && !isLocalDev) {
          earlyGUrl = "https://script.google.com/macros/s/AKfycbyihDM74t2DktZ-rxjmFCYVjrjhaq60QIGd0YGaWA64V-GggZobpngE1CHMXEYuQSpUlw/exec";
        }
        if (earlyGUrl) {
          var nowDt = new Date();
          var mNum = nowDt.getMonth() + 1;
          var dNum = nowDt.getDate();
          var todayKey = nowDt.getFullYear() + "-" + (mNum < 10 ? "0" : "") + mNum + "-" + (dNum < 10 ? "0" : "") + dNum;
          var fastUrl = earlyGUrl + "?action=getLeaderFast&token=" + encodeURIComponent(rawTok) + "&date=" + encodeURIComponent(todayKey) + "&firstOnly=1&t=" + Date.now();
          var ctrl = typeof AbortController === "function" ? new AbortController() : null;
          var tHandle = ctrl ? setTimeout(function () { try { ctrl.abort(); } catch (_) {} }, 12000) : null;
          window.__oscaEarlyLeaderFastFetch = {
            token: rawTok,
            gUrl: earlyGUrl,
            date: todayKey,
            startedAt: Date.now(),
            promise: fetch(fastUrl, ctrl ? { cache: "no-store", redirect: "follow", signal: ctrl.signal } : { cache: "no-store", redirect: "follow" })
              .then(function (r) {
                if (tHandle) clearTimeout(tHandle);
                return r && r.ok ? r.json().catch(function () { return null; }) : null;
              })
              .catch(function () {
                if (tHandle) clearTimeout(tHandle);
                return null;
              })
          };
        }
      }
    }
    return;
  }
  docEl.classList.add("admin-locked");
  var allowedKeys = { view: true, gdrive: true, g: true, a: true };
  var tampered = !validPath;
  params.forEach(function (val, key) {
    if (!allowedKeys[key]) tampered = true;
    else if (key === "view" && val !== "leaders") tampered = true;
    else if (key === "gdrive" && !isValidGDriveParam("gdrive", val)) tampered = true;
    else if (key === "g" && !isValidGDriveParam("g", val)) tampered = true;
    else if (key === "a" && !/^(?:A2[A-Za-z0-9_-]{36}|A1[A-Za-z0-9_-]{24,64})$/.test(val)) tampered = true;
  });
  var requireEncAdmin = (typeof secCfg.requireEncryptedAdminLink === "boolean")
    ? secCfg.requireEncryptedAdminLink
    : !isLocalDev;
  if (requireEncAdmin && !params.get("a")) tampered = true;
  if (secCfg.urlTamperGuardEnabled === false && !(requireEncAdmin && !params.get("a"))) tampered = false;
  var activeLockUntil = 0;
  try {
    var rawGuard = localStorage.getItem("osca_admin_sec_v2") || "";
    if (rawGuard) {
      var pg = JSON.parse(rawGuard);
      if (pg && Number(pg.lockUntil) > Date.now()) activeLockUntil = Number(pg.lockUntil);
    }
  } catch (_) {}
  if (!activeLockUntil && document.cookie) {
    var cm = document.cookie.match(/(?:^|;\s*)osca_adm_lk=([^;]+)/);
    if (cm) {
      try {
        var cp = JSON.parse(decodeURIComponent(cm[1]));
        if (cp && Number(cp.lockUntil) > Date.now()) activeLockUntil = Number(cp.lockUntil);
      } catch (_) {}
    }
  }
  if (tampered || activeLockUntil > Date.now()) {
    wipeOscaSessionUnlocks(secCfg.strictReauthOnRefresh !== false);
  }
  if (tampered) docEl.classList.add("admin-route-blocked");
})();
