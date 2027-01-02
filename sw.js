// sw.js — Offline-friendly Service Worker for ErRoR7/ip-lists dashboard
// Strategy:
//   - Network-first for index.html, CSS/JS shell assets, lists/, and manifest.json
//     so HTML/JS/CSS stay strictly in sync when online and fall back cleanly offline.
//   - Stale-while-revalidate for static icons and webmanifest.
const CACHE_NAME = "ip-lists-shell-v18";
const DATA_CACHE = "ip-lists-data-v18";
const MAX_DATA_CACHE_ENTRIES = 24;
const MAX_DATA_CACHE_BYTES = 2_000_000;
const SKIP_LARGE_LISTS = new Set([
  "residential_proxies_ipv4.txt",
  "dc_tier2_medium_questionable_ipv6.txt",
]);

let trimInFlight = null;
function trimDataCache(cache) {
  if (trimInFlight) return trimInFlight;
  trimInFlight = (async () => {
    try {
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
    } finally {
      trimInFlight = null;
    }
  })();
  return trimInFlight;
}

const SHELL_ASSETS = [
  "./index.html",
  "./assets/css/styles.css",
  "./assets/js/theme-init.js",
  "./assets/js/core.js",
  "./assets/js/builder.js",
  "./assets/js/catalog.js",
  "./assets/js/lookup.js",
  "./assets/js/analysis_geo.js",
  "./site.webmanifest",
  "./favicon.ico",
  "./favicon-16x16.png",
  "./favicon-32x32.png",
  "./apple-touch-icon.png",
  "./android-chrome-192x192.png",
  "./android-chrome-512x512.png",
  "./mask-icon.svg",
];
const CRITICAL_SHELL_ASSETS = [
  "./index.html",
  "./assets/css/styles.css",
  "./assets/js/theme-init.js",
  "./assets/js/core.js",
  "./assets/js/builder.js",
  "./assets/js/catalog.js",
  "./assets/js/lookup.js",
  "./assets/js/analysis_geo.js",
];
const OPTIONAL_SHELL_ASSETS = SHELL_ASSETS.filter(a => !CRITICAL_SHELL_ASSETS.includes(a));

function offlineResponse() {
  return new Response("Offline", {
    status: 503,
    statusText: "Service Unavailable",
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
}

function isCacheable(resp) {
  return Boolean(resp && resp.status === 200 && resp.type === "basic");
}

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
  if (url.pathname.endsWith("/sw.js")) return;

  const scopePath = new URL("./", self.location.href).pathname;
  const isData = url.pathname.includes("/lists/") || url.pathname.endsWith("/manifest.json");
  const isProvenance = url.pathname.includes("/lists/provenance/");
  const isLargeCsv = url.pathname.endsWith(".csv");
  const baseName = url.pathname.split("/").pop() || "";
  const isSkippedLarge = SKIP_LARGE_LISTS.has(baseName);
  const isAppShellNav = !isData && (
    url.pathname === scopePath ||
    url.pathname === `${scopePath}index.html` ||
    (req.mode === "navigate" && !url.pathname.slice(scopePath.length).includes("/"))
  );
  const isCodeAsset = !isData && (
    url.pathname.includes("/assets/js/") ||
    url.pathname.includes("/assets/css/")
  );

  // Never cache huge CSVs, provenance JSONs, cache-busted requests, or huge flat lists
  if (isData && (url.searchParams.has("_") || isProvenance || isLargeCsv || isSkippedLarge)) return;

  if (isData || isAppShellNav || isCodeAsset) {
    const cacheName = isData ? DATA_CACHE : CACHE_NAME;
    // Normalize dashboard entry navigations (including deep links like ?ip=... or ?asn=...) to one shell key
    const cacheKey = isAppShellNav ? "./index.html" : req;
    event.respondWith(
      fetch(req)
        .then(resp => {
          if (isCacheable(resp)) {
            const cl = Number(resp.headers.get("Content-Length") || 0);
            if (!isData || cl <= MAX_DATA_CACHE_BYTES) {
              const copy = resp.clone();
              event.waitUntil(
                caches.open(cacheName)
                  .then(c => c.put(cacheKey, copy).then(() => (isData ? trimDataCache(c) : undefined)))
                  .catch(() => {})
              );
            }
          }
          return resp;
        })
        .catch(async () => {
          const cache = await caches.open(cacheName);
          const hit = await cache.match(cacheKey);
          return hit || offlineResponse();
        })
    );
    return;
  }

  // Static icons and webmanifest: stale-while-revalidate
  event.respondWith(
    caches.open(CACHE_NAME).then(cache =>
      cache.match(req).then(cached => {
        const fetchPromise = fetch(req)
          .then(resp => {
            if (isCacheable(resp)) {
              const copy = resp.clone();
              event.waitUntil(cache.put(req, copy).catch(() => {}));
            }
            return resp;
          })
          .catch(() => cached || offlineResponse());
        if (cached) {
          event.waitUntil(fetchPromise);
          return cached;
        }
        return fetchPromise;
      })
    )
  );
});
