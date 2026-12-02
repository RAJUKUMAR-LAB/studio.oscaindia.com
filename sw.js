const OSCA_SW_CACHE = "osca-studio-app-v2";
const OSCA_CORE_ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./app.js",
  "./route-guard.js",
  "./tailwind-config.js",
  "./manifest.webmanifest",
  "./logo-oscaindia.png",
  "./icon-192.png",
  "./icon-512.png",
  "./apple-touch-icon.png"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(OSCA_SW_CACHE).then((cache) => cache.addAll(OSCA_CORE_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== OSCA_SW_CACHE).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  let url;
  try {
    url = new URL(req.url);
  } catch (err) {
    return;
  }

  // Never intercept Google Apps Script sync, external oscaindia.com embed, or GSC verification files
  if (
    url.hostname.includes("script.google.com") ||
    url.hostname.includes("script.googleusercontent.com") ||
    url.hostname === "oscaindia.com" ||
    url.hostname === "www.oscaindia.com" ||
    /^\/google[a-f0-9]+\.html$/i.test(url.pathname) ||
    url.protocol === "blob:" ||
    url.protocol === "data:"
  ) {
    return;
  }

  const isSameOrigin = url.origin === self.location.origin;

  if (req.mode === "navigate" || isSameOrigin) {
    // Network-first so code updates arrive immediately while still working offline
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (res && res.ok) {
            const copy = res.clone();
            caches.open(OSCA_SW_CACHE).then((cache) => cache.put(req, copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => caches.match(req).then((hit) => hit || caches.match("./index.html")))
    );
    return;
  }

  // Stale-while-revalidate for CDN UI frameworks & icons
  event.respondWith(
    caches.match(req).then((cached) => {
      const netPromise = fetch(req)
        .then((res) => {
          if (res && res.ok) {
            const copy = res.clone();
            caches.open(OSCA_SW_CACHE).then((cache) => cache.put(req, copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => cached);
      return cached || netPromise;
    })
  );
});
