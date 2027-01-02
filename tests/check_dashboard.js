#!/usr/bin/env node
/**
 * CI smoke checks for index.html:
 *   1. Compiles every inline <script> block.
 *   2. Verifies every target="_blank" link has rel="noopener noreferrer".
 *   3. Verifies every literal getElementById("...") ID exists in index.html.
 *   4. Verifies every source in lists/manifest.json is mapped in SOURCE_TO_LISTS.
 *   5. Verifies core export, query-parsing, CSV formula escaping, and profile validation helpers.
 */
"use strict";

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "lists", "manifest.json"), "utf8"));

// 1. Compile every inline <script> block AND local <script src="./assets/js/..."> file
const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
const scripts = [];
const appScripts = [];
let match;
while ((match = scriptRe.exec(html)) !== null) {
  const attrs = match[1] || "";
  const srcM = attrs.match(/\bsrc=["']([^"']+)["']/i);
  if (srcM) {
    const rel = srcM[1].replace(/^\.\//, "");
    const fullPath = path.join(ROOT, rel);
    assert(fs.existsSync(fullPath), `Missing external script referenced in index.html: ${srcM[1]}`);
    const code = fs.readFileSync(fullPath, "utf8");
    new vm.Script(code, { filename: rel });
    scripts.push(code);
    appScripts.push(code);
  } else {
    new vm.Script(match[2], { filename: `index.html#script${scripts.length + 1}` });
    scripts.push(match[2]);
  }
}
assert(scripts.length >= 2, `Expected >=2 script blocks/files, got ${scripts.length}`);
const allSourcesText = html + "\n" + appScripts.join("\n");

// 2. target="_blank" must include rel="noopener noreferrer" across HTML and JS templates
const blankLinks = [...allSourcesText.matchAll(/<a\b[^>]*target="_blank"[^>]*>/gi)].map(m => m[0]);
const missingRel = blankLinks.filter(tag => !/rel="noopener noreferrer"/.test(tag));
assert.strictEqual(missingRel.length, 0, `Links missing rel="noopener noreferrer": ${missingRel.join(", ")}`);

// 3. Literal getElementById(...) targets must exist in HTML/templates
const ids = [...new Set([...scripts.join("\n").matchAll(/getElementById\(["']([^"']+)["']\)/g)].map(m => m[1]))];
const missingIds = ids.filter(id => !allSourcesText.includes(`id="${id}"`) && !allSourcesText.includes(`id='${id}'`));
assert.strictEqual(missingIds.length, 0, `Missing getElementById targets: ${missingIds.join(", ")}`);

// 4. Load main script in isolated VM sandbox
const allFormats = [
  "txt", "mikrotik", "nftables", "ipset", "nginx", "htaccess",
  "cisco", "juniper", "cloudflare", "paloalto", "pfsense", "stix", "misp",
];
const noopEl = () => ({
  innerHTML: "",
  textContent: "",
  value: "",
  checked: false,
  disabled: false,
  style: {},
  classList: { toggle() {}, add() {}, remove() {}, contains: () => false },
  setAttribute() {},
  getAttribute: () => null,
  addEventListener() {},
  focus() {},
  scrollIntoView() {},
  options: allFormats.map(v => ({ value: v })),
});
const sandbox = {
  console,
  URL,
  URLSearchParams,
  Date,
  Math,
  Number,
  BigInt,
  String,
  Boolean,
  Array,
  Object,
  Set,
  Map,
  RegExp,
  JSON,
  Error,
  crypto: { randomUUID: () => "11111111-2222-4333-8444-555555555555" },
  document: {
    documentElement: { getAttribute: () => "light", setAttribute() {} },
    body: { style: {} },
    getElementById: () => noopEl(),
    querySelectorAll: () => [],
    addEventListener() {},
  },
  window: {
    location: { href: "https://error7.github.io/ip-lists/", origin: "https://error7.github.io", pathname: "/ip-lists/" },
    matchMedia: () => ({ matches: false, addEventListener() {} }),
  },
  localStorage: { getItem: () => null, setItem() {} },
  navigator: {},
  fetch: () => Promise.reject(new Error("disabled in CI check")),
  setTimeout: () => 0,
  clearTimeout() {},
  history: { replaceState() {} },
  performance: { now: () => 0 },
};
const mainScript = (appScripts.length ? appScripts.join("\n") : scripts[scripts.length - 1]).replace(/^initDashboard\(\);/m, "");
vm.createContext(sandbox);
vm.runInContext(mainScript, sandbox);

// Every source in lists/manifest.json must map to at least one list in SOURCE_TO_LISTS
const srcMap = vm.runInContext("SOURCE_TO_LISTS", sandbox);
const unmapped = (manifest.sources || [])
  .filter(s => !srcMap[s.name] || srcMap[s.name].length === 0)
  .map(s => s.name);
assert.strictEqual(unmapped.length, 0, `Unmapped manifest sources in LIST_SOURCE_MAP: ${unmapped.join(", ")}`);

// 5. Core helper checks
for (const fmt of allFormats) {
  const res = sandbox.formatExportedList(["1.2.3.4/32", "198.51.100.0/24"], false, fmt, "block");
  assert(res && res.ext && res.mime && typeof res.text === "string", `Invalid output for format ${fmt}`);
  if (fmt === "stix") {
    const bundle = JSON.parse(res.text);
    assert.strictEqual(bundle.type, "bundle");
    assert.strictEqual(bundle.objects.length, 3);
  }
}
assert.strictEqual(sandbox.escXml(`<a&b>"'`), "&lt;a&amp;b&gt;&quot;&apos;");
assert(sandbox.validateAndParseQuery("1.1.1.1"));
assert.strictEqual(sandbox.validateAndParseQuery("https://1.2.3.4:8443/24").query, "1.2.3.4");
assert.strictEqual(sandbox.validateAndParseQuery("01.2.3.4"), null);
assert(sandbox.validateProfileObj({ name: "Test", family: "ipv4", lists: ["tor_exit_nodes_ipv4"], fmt: "txt", bare: false }));
assert.strictEqual(sandbox.validateProfileObj({ name: "", family: "ipv4", lists: ["a"], fmt: "txt", bare: false }), null);

// 5b. Export & preset parity regression guards
const cfRes = sandbox.formatExportedList(["1.2.3.4/32", "198.51.100.0/24"], false, "cloudflare", "block");
assert(!cfRes.text.includes("#"), "Cloudflare Wirefilter export must not contain # comment lines");
assert(cfRes.text.startsWith("ip.src in {"), "Cloudflare export must start with bare Wirefilter expression");
const pfRes = sandbox.formatExportedList(["1.2.3.4/32"], false, "pfsense", "block");
assert(pfRes.text.includes("<aliases>") && pfRes.text.includes("</aliases>"), "pfSense XML export must wrap <alias> in <aliases>");
const presetsV6 = vm.runInContext("PRESET_BUNDLES.ipv6", sandbox);
assert(presetsV6.find(b => b.key === "block_perimeter_plus_vpn_ipv6").members.includes("bad_bots_ipv6"));
assert(presetsV6.find(b => b.key === "block_perimeter_plus_scanners_ipv6").members.includes("bad_bots_ipv6"));
assert(presetsV6.find(b => b.key === "challenge_tag_all_ipv6").members.includes("ai_bots_ipv6"));
// Prototype-property lookup must not crash getSourcesForKeys
assert.strictEqual(sandbox.getSourcesForKeys(["constructor", "toString"]).length, 0);
// IPv6 Broadest sort: /0 > /24 > /128
const addrCol = vm.runInContext("CATALOG_SORT_COLS", sandbox).find(c => c.key === "addr");
assert(addrCol.get(["a", { broadest_cidr: "/0" }], false) > addrCol.get(["b", { broadest_cidr: "/24" }], false));
assert(addrCol.get(["b", { broadest_cidr: "/24" }], false) > addrCol.get(["c", { broadest_cidr: "/128" }], false));

// 6. Compile sw.js and verify every SHELL_ASSETS entry exists on disk
const swSrc = fs.readFileSync(path.join(ROOT, "sw.js"), "utf8");
new vm.Script(swSrc, { filename: "sw.js" });
const swMatch = swSrc.match(/SHELL_ASSETS\s*=\s*\[([\s\S]*?)\]/);
assert(swMatch, "SHELL_ASSETS array not found in sw.js");
const swAssets = [...swMatch[1].matchAll(/["']([^"']+)["']/g)].map(m => m[1]);
for (const asset of swAssets) {
  const rel = asset === "./" ? "index.html" : asset.replace(/^\.\//, "");
  assert(fs.existsSync(path.join(ROOT, rel)), `sw.js SHELL_ASSETS entry missing on disk: ${asset}`);
}

// 7. Guard against stale 6h cadence strings sneaking back into docs/UI
for (const rel of ["index.html", "assets/js/core.js", "assets/js/catalog.js", "README.md", "CONTRIBUTING.md"]) {
  const txt = fs.readFileSync(path.join(ROOT, rel), "utf8");
  const bad = txt.match(/every 6 hours|Every 6 Hours|Refresh Rate: <code>360<\/code> minutes|Refresh: <code>0\.25<\/code> days/g);
  assert.strictEqual(bad, null, `Stale 6h cadence text found in ${rel}: ${bad && bad.join(", ")}`);
}

// 8. Automatic #z= compression thresholds & binary delta-varint round-trip
assert.strictEqual(vm.runInContext("URL_PLAIN_MAX_ITEMS", sandbox), 10);
assert.strictEqual(vm.runInContext("HASH_Z_MAX_CHARS", sandbox), 16000);
const mixedIps = ["198.51.100.1", "10.0.0.0/8", "1.1.1.1", "2606:4700:4700::1111", "2001:db8::/32"];
const packed = sandbox._packIpTokensBinary(mixedIps);
assert(ArrayBuffer.isView(packed) && packed.length > 5, "Binary IP packing failed");
const unpacked = sandbox._unpackIpTokensBinary(packed);
assert.strictEqual(JSON.stringify([...unpacked].sort()), JSON.stringify([...mixedIps].sort()));
assert.strictEqual(sandbox._packIpTokensBinary(["1.1.1.1", "example.com"]), null);

// 9. VPN spot-check Show More slot limits (IPv4: top 23 + slot 24; IPv6: all <=12, else top 11 + row 12)
const mkMap = (n) => {
  const o = {};
  for (let i = 1; i <= n; i++) o[`P${i}`] = { hits: 1, resolved: 1, recall_pct: 100 };
  return o;
};
const v4Html24 = sandbox.renderVpnProbeRows(mkMap(24), "ultimate_vpn_ipv4", 24);
assert.strictEqual((v4Html24.match(/class="vpn-row /g) || []).length, 23, "IPv4 with 24 providers must show 23 rows");
assert(v4Html24.includes("Show more (+1)"), "IPv4 24th slot must be Show more (+1)");
const v4Html30 = sandbox.renderVpnProbeRows(mkMap(30), "ultimate_vpn_ipv4", 24);
assert.strictEqual((v4Html30.match(/class="vpn-row /g) || []).length, 23, "IPv4 with 30 providers must show 23 rows");
assert(v4Html30.includes("Show more (+7)"), "IPv4 24th slot must be Show more (+7)");
const v4Html23 = sandbox.renderVpnProbeRows(mkMap(23), "ultimate_vpn_ipv4", 24);
assert.strictEqual((v4Html23.match(/class="vpn-row /g) || []).length, 23, "IPv4 with 23 providers must show all 23");
assert(!v4Html23.includes("vpn-show-more"), "IPv4 with 23 providers must not show Show more");

const v6Html12 = sandbox.renderVpnProbeRows(mkMap(12), "ultimate_vpn_ipv6", 12);
assert.strictEqual((v6Html12.match(/class="vpn-row /g) || []).length, 12, "IPv6 with 12 providers must show all 12");
assert(!v6Html12.includes("vpn-show-more"), "IPv6 with 12 providers must not show Show more");
const v6Html15 = sandbox.renderVpnProbeRows(mkMap(15), "ultimate_vpn_ipv6", 12);
assert.strictEqual((v6Html15.match(/class="vpn-row /g) || []).length, 11, "IPv6 with 15 providers must show 11 rows");
assert(v6Html15.includes("Show more (+4)"), "IPv6 12th row must be Show more (+4)");

// 10. Builder Country/VPN add & subtract helpers + Live Custom API URL generation
assert.strictEqual(sandbox.normalizeExtraBuilderKey("country:us"), "country:US");
assert.strictEqual(sandbox.normalizeExtraBuilderKey("vpn:AirVPN"), "vpn:airvpn");
assert.strictEqual(sandbox.normalizeExtraBuilderKey("invalid:foo"), null);
vm.runInContext("MANIFEST = " + JSON.stringify({ lists: manifest.lists, ipv6_lists: manifest.ipv6_lists }), sandbox);
const firstBundle = vm.runInContext("PRESET_BUNDLES.ipv4[0]", sandbox);
const apiBundleExcl = sandbox.buildCustomApiUrl({
  family: "ipv4",
  lists: firstBundle.members,
  fmt: "txt",
  bare: true,
  excl: "country:US\nvpn:airvpn\n1.2.3.4/32",
});
assert(apiBundleExcl.url.includes("/v1/custom?"), "Expected /v1/custom URL");
assert(apiBundleExcl.url.includes(`lists=${firstBundle.key}`), `Expected bundle collapse in URL, got: ${apiBundleExcl.url}`);
assert(apiBundleExcl.url.includes("excl=country%3AUS%2Cvpn%3Aairvpn%2C1.2.3.4%2F32"), `Expected exclusions in URL, got: ${apiBundleExcl.url}`);

// 11. Fast IPv4 interval math edge cases (including 0.0.0.0/0, 255.255.255.255, overlap & subtraction)
assert.strictEqual(JSON.stringify(sandbox.parseCidrV4Fast("0.0.0.0/0")), "[0,4294967295]");
assert.strictEqual(JSON.stringify(sandbox.parseCidrV4Fast("255.255.255.255")), "[4294967295,4294967295]");
assert.strictEqual(sandbox.parseCidrV4Fast("01.2.3.4"), null);
assert.strictEqual(JSON.stringify(sandbox.summarizeStatsV4Fast([[0, 4294967295]])), JSON.stringify({ cidrs: 1, ips: 4294967296, broadestPrefix: "/0" }));
const collapsed = sandbox.collapseV4Fast([[10, 20], [15, 25], [26, 30]]);
assert.strictEqual(JSON.stringify(collapsed), "[[10,30]]");
const carved = sandbox.subtractV4Fast(collapsed, [[15, 19]]);
assert.strictEqual(JSON.stringify(carved), "[[10,14],[20,30]]");

// 12. Intersection, ASN normalization, ruleset name, prefix/size guardrails, and EDL badge formatting
assert.strictEqual(sandbox.normalizeExtraBuilderKey("asn:AS13335"), "asn:13335");
assert.strictEqual(sandbox.normalizeExtraBuilderKey("asn:13335"), "asn:13335");
assert.strictEqual(sandbox.normalizeExtraBuilderKey("asn:bad"), null);
assert.strictEqual(JSON.stringify(sandbox.intersectV4Fast([[0, 100], [200, 300]], [[50, 220]])), "[[50,100],[200,220]]");
const grRes = sandbox.applyGuardrailsToPlens([8, 16, 24, 32], { minPrefix: 16, maxPrefix: 24, limit: 1, limitSort: "broadest" }, false, ["10.0.0.0/8", "10.1.0.0/16", "10.2.0.0/24", "10.3.0.1/32"]);
assert.strictEqual(JSON.stringify(grRes.cidrs), '["10.1.0.0/16"]');
assert.strictEqual(grRes.truncated, true);
assert.strictEqual(grRes.broadestPrefix, "/16");
assert.strictEqual(sandbox.formatExportedList(["1.2.3.4/32"], false, "mikrotik", "block", "blocked_vpns").text.includes("list=blocked_vpns"), true);
assert.strictEqual(sandbox.formatEdlBadgeLabel(42000), "≤50k");
assert.strictEqual(sandbox.formatEdlBadgeLabel(75000), "≤100k");
assert.strictEqual(sandbox.formatEdlBadgeLabel(120000), ">100k");
const apiFull = sandbox.buildCustomApiUrl({
  family: "ipv4",
  lists: ["ultimate_vpn_ipv4"],
  intersect: "country:US",
  excl: "vpn:airvpn\nasn:13335",
  name: "my_us_vpns",
  minPrefix: 16,
  maxPrefix: 24,
  limit: 10000,
  limitSort: "broadest",
  fmt: "mikrotik",
  bare: true,
});
assert(apiFull.url.includes("intersect=country%3AUS"), apiFull.url);
assert(apiFull.url.includes("name=my_us_vpns"), apiFull.url);
assert(apiFull.url.includes("min_prefix=16"), apiFull.url);
assert(apiFull.url.includes("max_prefix=24"), apiFull.url);
assert(apiFull.url.includes("limit=10000"), apiFull.url);
assert(apiFull.url.includes("limit_sort=broadest"), apiFull.url);

// 13. Verify IPv6 export formats work across all 13 formatters
for (const fmt of allFormats) {
  const out = sandbox.formatExportedList(["2001:db8::/32"], true, fmt, "block", "v6_test");
  assert(out && typeof out.text === "string" && out.text.length > 0, `Empty IPv6 output for format ${fmt}`);
}
// Verify empty nftables/htaccess don't emit invalid syntax
assert(!/^define\s+\S+\s*=\s*\{\s*\}/m.test(sandbox.formatExportedList([], false, "nftables", "block", "empty_set").text));
assert(!sandbox.formatExportedList([], false, "htaccess", "allow", "empty_set").text.includes("<RequireAny>"));
assert(sandbox.formatExportedList(["0.0.0.0/0"], false, "ipset", "block", "all_v4").text.includes("0.0.0.0/1"));

// 14. Ensure docs/*.md don't claim stale 6-hour schedule
for (const md of fs.readdirSync(path.join(ROOT, "docs")).filter(f => f.endsWith(".md"))) {
  const txt = fs.readFileSync(path.join(ROOT, "docs", md), "utf8");
  assert(!/\b6[- ]hours?\b/i.test(txt), `Stale 6-hour schedule reference found in docs/${md}`);
}

// 15. Verify delegated submit/change/input/paste listener IDs in core.js exist in index.html
const coreSrc = fs.readFileSync(path.join(ROOT, "assets", "js", "core.js"), "utf8");
const dStart = coreSrc.indexOf("Delegated submit/change/input bindings");
const dEnd = coreSrc.indexOf("Debounced search inside", dStart);
assert(dStart >= 0 && dEnd > dStart, "Could not locate delegated listener block in core.js");
const dynamicListenerIds = new Set(["cidr-collapse-check-input"]);
const listenerIds = [...new Set([...coreSrc.slice(dStart, dEnd).matchAll(/id === "([^"]+)"/g)].map(m => m[1]))];
const badListenerIds = listenerIds.filter(id => !dynamicListenerIds.has(id) && !html.includes(`id="${id}"`));
assert(badListenerIds.length === 0, `Delegated listener IDs missing from index.html: ${badListenerIds.join(", ")}`);

// 16. Verify CIDR Collapser Load from Link URL resolution, allowlist & rewrites
const rEmpty = sandbox.resolveCidrCollapseLinkUrl("   ");
assert.strictEqual(rEmpty.ok, false);
const rRel = sandbox.resolveCidrCollapseLinkUrl("./lists/ultimate_vpn_ipv4.txt");
assert.strictEqual(rRel.ok, true);
assert.strictEqual(rRel.fetchUrl, "https://error7.github.io/ip-lists/lists/ultimate_vpn_ipv4.txt");
assert.strictEqual(rRel.label, "ultimate_vpn_ipv4.txt");
const rRelBare = sandbox.resolveCidrCollapseLinkUrl("lists/tor_exit_nodes_ipv4.txt");
assert.strictEqual(rRelBare.ok, true);
assert.strictEqual(rRelBare.fetchUrl, "https://error7.github.io/ip-lists/lists/tor_exit_nodes_ipv4.txt");
const rPages = sandbox.resolveCidrCollapseLinkUrl("https://error7.github.io/ip-lists/lists/ultimate_vpn_ipv4.txt");
assert.strictEqual(rPages.ok, true);
assert.strictEqual(rPages.fetchUrl, "https://error7.github.io/ip-lists/lists/ultimate_vpn_ipv4.txt");
const rApi = sandbox.resolveCidrCollapseLinkUrl("https://ip-lists-lookup-api.error7.workers.dev/v1/custom?lists=tor_exit_nodes_ipv4&fmt=txt");
assert.strictEqual(rApi.ok, true);
assert.strictEqual(rApi.label, "ip-lists-lookup-api.error7.workers.dev/v1/custom");
const rRaw = sandbox.resolveCidrCollapseLinkUrl("https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/tor_exit_nodes_ipv4.txt");
assert.strictEqual(rRaw.ok, true);
assert.strictEqual(rRaw.rewritten, false);
const rBlob = sandbox.resolveCidrCollapseLinkUrl("https://github.com/ErRoR7/ip-lists/blob/main/lists/tor_exit_nodes_ipv4.txt#L1-L10");
assert.strictEqual(rBlob.ok, true);
assert.strictEqual(rBlob.fetchUrl, "https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/tor_exit_nodes_ipv4.txt");
assert.strictEqual(rBlob.rewritten, true);
assert.strictEqual(sandbox.resolveCidrCollapseLinkUrl("javascript:alert(1)").ok, false);
assert.strictEqual(sandbox.resolveCidrCollapseLinkUrl("data:text/plain,1.1.1.1").ok, false);
assert.strictEqual(sandbox.resolveCidrCollapseLinkUrl("http://raw.githubusercontent.com/a/b/c/d.txt").ok, false);
assert.strictEqual(sandbox.resolveCidrCollapseLinkUrl("https://evil.example/list.txt").ok, false);
assert.strictEqual(sandbox.resolveCidrCollapseLinkUrl("./lists/../secret.txt").ok, false);
assert.strictEqual(sandbox.resolveCidrCollapseLinkUrl("https://github.com/ErRoR7/ip-lists/blob/main/lists/%2e%2e/secret.txt").ok, false);
assert.strictEqual(sandbox.resolveCidrCollapseLinkUrl("https://error7.github.io/ip-lists/lists/..%2fsecret.txt").ok, false);
assert.strictEqual(sandbox.resolveCidrCollapseLinkUrl("https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/a..b.txt").ok, true);

// 17. Verify every help toggletip trigger's interestfor/popovertarget ID exists with popover="hint" and an accessible aria-label
const tipRefs = [...allSourcesText.matchAll(/\b(?:interestfor|popovertarget)=["']([a-zA-Z0-9_-]+)["']/g)].map(m => m[1]);
assert(tipRefs.length >= 10, `Expected >=10 help toggletip triggers, got ${tipRefs.length}`);
for (const tid of new Set(tipRefs)) {
  assert(
    allSourcesText.includes(`id="${tid}"`) && allSourcesText.includes(`popover="hint"`),
    `Missing popover="hint" target for tooltip trigger: ${tid}`
  );
}
const tipBtns = [...allSourcesText.matchAll(/<button\b[^>]*class="[^"]*\bhelp-tip-btn\b[^"]*"[^>]*>/g)].map(m => m[0]);
const unlabeledTips = tipBtns.filter(tag => !/\baria-label="[^"]+"/.test(tag));
assert.strictEqual(unlabeledTips.length, 0, `Help tooltip buttons missing aria-label: ${unlabeledTips.join(", ")}`);

console.log(
  `Dashboard CI check OK: ${scripts.length} scripts, ${blankLinks.length} external links, ` +
  `${ids.length} DOM IDs, ${(manifest.sources || []).length} mapped sources, ${allFormats.length} export formats, ${swAssets.length} SW assets.`
);
