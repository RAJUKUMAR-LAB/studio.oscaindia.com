(function () {
  var docEl = document.documentElement;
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
  var allowedKeys = { view: true, gdrive: true, a: true };
  var tampered = false;
  if (!/^\/(?:index\.html)?$/i.test(pName) || hash.length > 0) tampered = true;
  params.forEach(function (val, key) {
    if (!allowedKeys[key]) tampered = true;
    else if (key === "view" && val !== "leaders") tampered = true;
    else if (key === "gdrive" && !/^(?:https:\/\/script\.google\.com\/(?:a\/[^\/]+\/)?macros\/s\/[A-Za-z0-9_-]+\/exec|http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/[^\s]*)$/i.test(val)) tampered = true;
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
  if (tampered || activeLockUntil > Date.now()) {
    try {
      sessionStorage.removeItem("osca_admin_unlocked");
      sessionStorage.removeItem("osca_admin_token");
      sessionStorage.removeItem("osca_admin_last_active");
    } catch (_) {}
  }
  if (tampered) docEl.classList.add("admin-route-blocked");
})();
