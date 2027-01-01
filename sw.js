// sw.js — Offline-friendly Service Worker for ErRoR7/ip-lists dashboard
// Strategy:
//   - Network-first for HTML documents, lists/, and manifest.json so index.html
//     stays in sync with manifest data when online and falls back to cache offline.
//   - Stale-while-revalidate for static shell assets (icons, webmanifest).
const CACHE_NAME = "ip-lists-shell-v11";
const DATA_CACHE = "ip-lists-data-v11";
const MAX_DATA_CACHE_ENTRIES = 24;

async function trimDataCache(cache) {
  const keys = await cache.keys();
  const evictable = keys.filter(req => {
    try {
      return !new URL(req.url).pathname.endsWith("/manifest.json");
    } catch {
      return true;
    }
  });
  const extra = evictable.length - MAX_DATA_CACHE_ENTRIES;
  for (let i = 0; i < extra; i++) {
    await cache.delete(evictable[i]);
  }
}

const SHELL_ASSETS = [
  "./",
  "./index.html",
  "./assets/css/styles.css",
  "./assets/js/core.js",
  "./assets/js/builder.js",
  "./assets/js/catalog.js",
  "./assets/js/lookup.js",
  "./assets/js/analysis_geo.js",
  "./site.webmanifest",
  "./favicon.ico",
  "./mask-icon.svg",
];
const CRITICAL_SHELL_ASSETS = [
  "./",
  "./index.html",
  "./assets/css/styles.css",
  "./assets/js/core.js",
  "./assets/js/builder.js",
  "./assets/js/catalog.js",
  "./assets/js/lookup.js",
  "./assets/js/analysis_geo.js",
];
const OPTIONAL_SHELL_ASSETS = SHELL_ASSETS.filter(a => !CRITICAL_SHELL_ASSETS.includes(a));

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(async cache => {
        // Critical shell must succeed or install aborts (preserving prior working SW/cache).
        await cache.addAll(CRITICAL_SHELL_ASSETS);
        await Promise.allSettled(OPTIONAL_SHELL_ASSETS.map(asset => cache.add(asset)));
      })
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(
        keys
          .filter(k => k !== CACHE_NAME && k !== DATA_CACHE)
          .map(k => caches.delete(k))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", event => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  const isData = url.pathname.includes("/lists/") || url.pathname.endsWith("manifest.json");
  const isProvenance = url.pathname.includes("/lists/provenance/");
  const isLargeCsv = url.pathname.endsWith(".csv");
  const isHtml = req.mode === "navigate" || url.pathname.endsWith("/") || url.pathname.endsWith(".html");
  if (isData && (url.searchParams.has("_") || isProvenance || isLargeCsv)) return;
  if (isData || isHtml) {
    const cacheName = isData ? DATA_CACHE : CACHE_NAME;
    // Normalize HTML requests (including deep links like ?ip=... or ?asn=...) to one shell key
    const cacheKey = isHtml ? "./index.html" : req;
    event.respondWith(
      fetch(req)
        .then(resp => {
          if (resp.ok) {
            const copy = resp.clone();
            event.waitUntil(
              caches.open(cacheName)
                .then(c => c.put(cacheKey, copy).then(() => (isData ? trimDataCache(c) : undefined)))
                .catch(() => {})
            );
          }
          return resp;
        })
        .catch(async () => {
          const hit = await caches.match(cacheKey);
          return hit || new Response("Offline", { status: 503, statusText: "Service Unavailable" });
        })
    );
    return;
  }

  event.respondWith(
    caches.match(req).then(cached => {
      const fetchPromise = fetch(req)
        .then(resp => {
          if (resp.ok) {
            const copy = resp.clone();
            event.waitUntil(caches.open(CACHE_NAME).then(c => c.put(req, copy)).catch(() => {}));
          }
          return resp;
        })
        .catch(() => cached || new Response("Offline", { status: 503, statusText: "Service Unavailable" }));
      if (cached) {
        event.waitUntil(fetchPromise);
        return cached;
      }
      return fetchPromise;
    })
  );
});
