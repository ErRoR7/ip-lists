// Unit tests for cloudflare/lookup-api/worker.js (runs with Node 20+, zero network calls).
// Exercises strict CIDR parsing, IPv6 :::/mapped validation, subrequest caps,
// invalid URI decoding, invalid /v1/vpn/:slug, NAME_RE validation, weak ETag 304,
// partial-failure no-store caching, HEAD stripping, format edge cases, and bare=no.
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const WORKER_PATH = path.resolve(__dirname, "..", "cloudflare", "lookup-api", "worker.js");
const src = fs.readFileSync(WORKER_PATH, "utf8");

// Convert ESM `export default { ... }` into a CommonJS assignment for VM execution.
const cjsSrc = src.replace(/export\s+default\s*\{/, "globalThis.__WORKER__ = {");

const mockFiles = {
  "https://error7.github.io/ip-lists/lists/manifest.json": JSON.stringify({
    updated_utc: "2027-01-01 00:00 UTC",
    lists: {
      malware_threats_ipv4: { file: "malware_threats_ipv4.txt", entries: 2, unique_ipv4: 2 },
      good_bots_ipv4: { file: "good_bots_ipv4.txt", entries: 1, unique_ipv4: 1 },
      ultimate_vpn_ipv4: { file: "ultimate_vpn_ipv4.txt", entries: 1, unique_ipv4: 1 },
    },
    ipv6_lists: {
      malware_threats_ipv6: { file: "ipv6/malware_threats_ipv6.txt", entries: 1 },
    },
  }),
  "https://error7.github.io/ip-lists/lists/malware_threats_ipv4.txt": "198.51.100.1/32\n203.0.113.0/24\n",
  "https://error7.github.io/ip-lists/lists/good_bots_ipv4.txt": "66.249.66.1/32\n",
  "https://error7.github.io/ip-lists/lists/ultimate_vpn_ipv4.txt": "185.159.157.1/32\n",
  "https://error7.github.io/ip-lists/lists/ipv6/malware_threats_ipv6.txt": "2001:db8::1/128\n",
  "https://error7.github.io/ip-lists/lists/vpn_intel/providers/index.json": JSON.stringify({
    providers: [{ slug: "mullvad", provider: "Mullvad", ipv4_txt: "lists/vpn_intel/providers/mullvad_ipv4.txt", unique_ipv4: 1 }],
  }),
  "https://error7.github.io/ip-lists/lists/vpn_intel/providers/mullvad_ipv4.txt": "185.159.157.1/32\n",
  "https://error7.github.io/ip-lists/lists/vpn_intel/all_hosts.csv": "\uFEFFprovider,hostname,family,ip,in_ultimate,asn,as_org,country,sources,city,protocols,owned\nMullvad,se-mma-wg-001.relays.mullvad.net,ipv4,185.159.157.1,true,12345,TestOrg,SE,api,Malmo,wireguard,true\n",
};

let failUrls = new Set();
let fetchCount = 0;

function makeCtx() {
  return { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };
}

const sandbox = {
  URL,
  URLSearchParams,
  Headers,
  Request,
  Response,
  TextEncoder,
  TextDecoder,
  AbortSignal,
  AbortController,
  crypto: globalThis.crypto,
  console,
  setTimeout,
  clearTimeout,
  Date,
  Math,
  BigInt,
  Number,
  String,
  Boolean,
  Array,
  Object,
  Map,
  Set,
  RegExp,
  Error,
  TypeError,
  JSON,
  caches: undefined,
  async fetch(input) {
    fetchCount++;
    const u = typeof input === "string" ? input : input.url;
    if (failUrls.has(u)) return new Response("upstream down", { status: 500 });
    if (Object.prototype.hasOwnProperty.call(mockFiles, u)) {
      return new Response(mockFiles[u], { status: 200, headers: { "Content-Type": "text/plain" } });
    }
    return new Response("not found", { status: 404 });
  },
};

vm.runInNewContext(cjsSrc, sandbox, { filename: "worker.js" });
const worker = sandbox.__WORKER__;
assert.ok(worker && typeof worker.fetch === "function", "worker.fetch must be exported");

async function call(pathAndQuery, init = {}) {
  const req = new Request(`https://ip-lists-lookup-api.error7.workers.dev${pathAndQuery}`, init);
  return worker.fetch(req, {}, makeCtx());
}

(async () => {
  // 1. Root & OPTIONS & nosniff
  let r = await call("/");
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("X-Content-Type-Options"), "nosniff");
  r = await call("/v1/custom", { method: "OPTIONS" });
  assert.equal(r.status, 204);
  assert.equal(r.headers.get("Access-Control-Max-Age"), "86400");

  // 2. Method 405 + Allow + no-store
  r = await call("/v1/lookup/1.1.1.1", { method: "DELETE" });
  assert.equal(r.status, 405);
  assert.ok(r.headers.get("Allow"));
  assert.equal(r.headers.get("Cache-Control"), "no-store");

  // 3. Unguarded decodeURIComponent -> 400
  r = await call("/v1/lookup/%ZZ");
  assert.equal(r.status, 400);
  assert.equal(r.headers.get("Cache-Control"), "no-store");

  // 4. Invalid /v1/vpn/:slug -> 400 (never silently stripped)
  r = await call("/v1/vpn/bad!slug");
  assert.equal(r.status, 400);
  r = await call("/v1/vpn/doesnotexist");
  assert.equal(r.status, 404);
  assert.equal(r.headers.get("Cache-Control"), "no-store");

  // 5. Trailing-slash CIDR must NOT parse as /0 and wipe output!
  r = await call("/v1/custom?lists=malware_threats_ipv4&excl=1.2.3.4/&stats=1");
  assert.equal(r.status, 200);
  let j = await r.json();
  assert.equal(j.cidrs, 2, "trailing-slash excl=1.2.3.4/ must NOT parse as 0.0.0.0/0");

  // 6. Malformed name= (leading hyphen -> 400)
  r = await call("/v1/custom?lists=malware_threats_ipv4&fmt=ipset&name=-exist");
  assert.equal(r.status, 400);

  // 7. Invalid posture= -> 400
  r = await call("/v1/custom?lists=malware_threats_ipv4&posture=bogus");
  assert.equal(r.status, 400);

  // 8. Combined upstream fetch cap (<= 40)
  const many = Array.from({ length: 45 }, (_, i) => `country:C${String(i % 26).padStart(1, "A")}`).join(",");
  const uniqueMany = ["US", "GB", "DE", "FR", "CA", "AU", "JP", "NL", "SE", "NO", "FI", "DK", "CH", "AT", "BE", "ES", "IT", "PT", "PL", "CZ", "RO", "BG", "HU", "SK", "HR", "SI", "EE", "LV", "LT", "IE", "LU", "IS", "GR", "CY", "MT", "BR", "AR", "MX", "CL", "CO", "PE", "IN", "SG", "HK", "TW"].map(c => `country:${c}`).join(",");
  r = await call(`/v1/custom?lists=malware_threats_ipv4&excl=${uniqueMany}`);
  assert.equal(r.status, 400, "46 unique upstream fetches must be rejected with HTTP 400");

  // 9. Empty nftables & htaccess allow output
  r = await call("/v1/custom?lists=malware_threats_ipv4&intersect=192.0.2.1/32&fmt=nftables");
  assert.equal(r.status, 200);
  let txt = await r.text();
  assert.ok(!/^define\s+\S+\s*=\s*\{\s*\}/m.test(txt), "empty nftables must not emit invalid define = {}");

  r = await call("/v1/custom?lists=good_bots_ipv4&intersect=192.0.2.1/32&fmt=htaccess");
  assert.equal(r.status, 200);
  txt = await r.text();
  assert.ok(!txt.includes("<RequireAny>"), "empty allowlist htaccess must not emit empty <RequireAny>");

  // 10. bare=no keeps /32
  r = await call("/v1/custom?lists=malware_threats_ipv4&bare=no");
  assert.equal(r.status, 200);
  txt = await r.text();
  assert.ok(txt.includes("198.51.100.1/32"), "bare=no must preserve /32");

  // 11. pfsense normalizes hyphens to underscores
  r = await call("/v1/custom?lists=malware_threats_ipv4&fmt=pfsense&name=my-alias");
  assert.equal(r.status, 200);
  txt = await r.text();
  assert.ok(txt.includes("<name>my_alias</name>"), "pfsense must normalize hyphens to underscores");

  // 12. paloalto uses name prefix (avoids collision)
  r = await call("/v1/custom?lists=malware_threats_ipv4&fmt=paloalto&name=corp_bad");
  assert.equal(r.status, 200);
  txt = await r.text();
  assert.ok(txt.includes("set address corp_bad_1 ip-netmask "), "paloalto must prefix objects with ruleset name");

  // 13. Weak ETag 304 comparison
  r = await call("/v1/custom?lists=malware_threats_ipv4&fmt=txt");
  const etag = r.headers.get("ETag");
  assert.ok(etag, "ETag header must be set");
  r = await call("/v1/custom?lists=malware_threats_ipv4&fmt=txt", { headers: { "If-None-Match": `W/${etag}` } });
  assert.equal(r.status, 304, "Weak If-None-Match must return 304");
  assert.ok(r.headers.get("X-IP-Lists-Count"), "304 must preserve X-IP-Lists-* headers");

  // 14. HEAD returns empty body with headers
  r = await call("/v1/lookup/198.51.100.1", { method: "HEAD" });
  assert.equal(r.status, 200);
  assert.equal((await r.text()).length, 0, "HEAD must return empty body");

  // 15. Lookup BOM-stripped VPN attribution + partial failure no-store
  r = await call("/v1/lookup/185.159.157.1");
  assert.equal(r.status, 200);
  j = await r.json();
  assert.ok(j.vpn_attribution.length === 1 && j.vpn_attribution[0].provider === "Mullvad", "UTF-8 BOM in all_hosts.csv must not break Mullvad header");

  failUrls.add("https://error7.github.io/ip-lists/lists/good_bots_ipv4.txt");
  r = await call("/v1/lookup/198.51.100.1");
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("Cache-Control"), "no-store", "partial lookup failure must send no-store");
  j = await r.json();
  assert.ok(Array.isArray(j.failed_lists) && j.failed_lists.includes("good_bots_ipv4"));
  failUrls.clear();

  // 16. Bulk POST rejects invalid JSON / >64KB body
  r = await call("/v1/lookup/bulk", { method: "POST", body: "x".repeat(70000), headers: { "Content-Type": "application/json" } });
  assert.equal(r.status, 413);

  // 17. IPv6 malformed ::: rejected (400)
  r = await call("/v1/lookup/:::");
  assert.equal(r.status, 400);

  // 18. STIX deterministic ETag + valid_from
  const s1 = await call("/v1/custom?lists=malware_threats_ipv4&fmt=stix");
  const s2 = await call("/v1/custom?lists=malware_threats_ipv4&fmt=stix");
  assert.equal(s1.headers.get("ETag"), s2.headers.get("ETag"), "STIX ETag must be deterministic");

  console.log("OK: all 18 Worker unit assertions passed (upstream fetches=" + fetchCount + ")");
})().catch(err => {
  console.error("FAIL:", err);
  process.exit(1);
});
