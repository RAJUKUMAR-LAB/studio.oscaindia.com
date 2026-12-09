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
  if (params.get("share")) {
    docEl.classList.remove("admin-locked", "admin-route-blocked");
    docEl.classList.add("is-client-link", "is-share-link");
    return;
  }
  if (params.get("l") || params.get("leader")) {
    docEl.classList.remove("admin-locked", "admin-route-blocked");
    docEl.classList.add("is-client-link");
    return;
  }
  docEl.classList.add("admin-locked");
  var allowedKeys = { view: true, gdrive: true, g: true, a: true };
  var tampered = false;
  if (!/^\/(?:index\.html)?$/i.test(pName) || hash.length > 0) tampered = true;
  params.forEach(function (val, key) {
    if (!allowedKeys[key]) tampered = true;
    else if (key === "view" && val !== "leaders") tampered = true;
    else if (key === "gdrive" && !/^(?:https:\/\/script\.google\.com\/(?:a\/[^\/]+\/)?macros\/s\/[A-Za-z0-9_-]+\/exec|http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/[^\s]*)$/i.test(val)) tampered = true;
    else if (key === "g" && !/^[A-Za-z0-9_-]{20,128}$/.test(val)) tampered = true;
    else if (key === "a" && !/^A1[A-Za-z0-9_-]{24,64}$/.test(val)) tampered = true;
  });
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
  if (secCfg.urlTamperGuardEnabled === false) tampered = false;
  if (tampered || activeLockUntil > Date.now()) {
    wipeOscaSessionUnlocks(secCfg.strictReauthOnRefresh !== false);
  }
  if (tampered) docEl.classList.add("admin-route-blocked");
})();
