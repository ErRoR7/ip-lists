// sw.js — Offline-friendly Service Worker for ErRoR7/ip-lists dashboard
// Strategy:
//   - Network-first for HTML documents, lists/, and manifest.json so index.html
//     stays in sync with manifest data when online and falls back to cache offline.
//   - Stale-while-revalidate for static shell assets (icons, webmanifest).
const CACHE_NAME = "ip-lists-shell-v5";
const DATA_CACHE = "ip-lists-data-v5";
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
  "./site.webmanifest",
  "./favicon.ico",
  "./mask-icon.svg",
];

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => cache.addAll(SHELL_ASSETS).catch(() => {}))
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
  const isHtml = req.mode === "navigate" || url.pathname.endsWith("/") || url.pathname.endsWith(".html");
  if (isData && (url.searchParams.has("_") || isProvenance)) return;
  if (isData || isHtml) {
    const cacheName = isData ? DATA_CACHE : CACHE_NAME;
    event.respondWith(
      fetch(req)
        .then(resp => {
          if (resp.ok) {
            const copy = resp.clone();
            caches.open(cacheName)
              .then(c => c.put(req, copy).then(() => (isData ? trimDataCache(c) : undefined)))
              .catch(() => {});
          }
          return resp;
        })
        .catch(() => caches.match(req))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then(cached => {
      const fetchPromise = fetch(req)
        .then(resp => {
          if (resp.ok) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then(c => c.put(req, copy)).catch(() => {});
          }
          return resp;
        })
        .catch(() => cached);
      return cached || fetchPromise;
    })
  );
});
