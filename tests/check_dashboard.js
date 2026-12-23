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

// 1. Compile every inline <script> block
const scriptRe = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
const scripts = [];
let match;
while ((match = scriptRe.exec(html)) !== null) {
  new vm.Script(match[1], { filename: `index.html#script${scripts.length + 1}` });
  scripts.push(match[1]);
}
assert(scripts.length >= 2, `Expected >=2 inline script blocks, got ${scripts.length}`);

// 2. target="_blank" must include rel="noopener noreferrer"
const blankLinks = [...html.matchAll(/<a\b[^>]*target="_blank"[^>]*>/gi)].map(m => m[0]);
const missingRel = blankLinks.filter(tag => !/rel="noopener noreferrer"/.test(tag));
assert.strictEqual(missingRel.length, 0, `Links missing rel="noopener noreferrer": ${missingRel.join(", ")}`);

// 3. Literal getElementById(...) targets must exist in HTML/templates
const ids = [...new Set([...scripts.join("\n").matchAll(/getElementById\(["']([^"']+)["']\)/g)].map(m => m[1]))];
const missingIds = ids.filter(id => !html.includes(`id="${id}"`) && !html.includes(`id='${id}'`));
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
const mainScript = scripts[scripts.length - 1].replace(/initDashboard\(\);\s*$/, "");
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

// 6. Verify every SHELL_ASSETS entry in sw.js exists on disk (prevents atomic addAll failure)
const swSrc = fs.readFileSync(path.join(ROOT, "sw.js"), "utf8");
const swMatch = swSrc.match(/SHELL_ASSETS\s*=\s*\[([\s\S]*?)\]/);
assert(swMatch, "SHELL_ASSETS array not found in sw.js");
const swAssets = [...swMatch[1].matchAll(/["']([^"']+)["']/g)].map(m => m[1]);
for (const asset of swAssets) {
  const rel = asset === "./" ? "index.html" : asset.replace(/^\.\//, "");
  assert(fs.existsSync(path.join(ROOT, rel)), `sw.js SHELL_ASSETS entry missing on disk: ${asset}`);
}

// 7. Guard against stale 6h cadence strings sneaking back into docs/UI
for (const rel of ["index.html", "README.md", "CONTRIBUTING.md"]) {
  const txt = fs.readFileSync(path.join(ROOT, rel), "utf8");
  const bad = txt.match(/every 6 hours|Every 6 Hours|Refresh Rate: <code>360<\/code> minutes|Refresh: <code>0\.25<\/code> days/g);
  assert.strictEqual(bad, null, `Stale 6h cadence text found in ${rel}: ${bad && bad.join(", ")}`);
}

// 8. CIDR Collapser share URL respects safe 50-item cap & Gist/Raw URL allowlist rejects unsafe hosts
assert.strictEqual(vm.runInContext("CIDR_LINK_MAX_ITEMS", sandbox), 50);
assert.strictEqual(sandbox.validateAllowedListSourceUrl("https://gist.github.com/octocat/0123456789abcdef").ok, true);
assert.strictEqual(sandbox.validateAllowedListSourceUrl("https://gist.githubusercontent.com/octocat/id/raw/list.txt").ok, true);
assert.strictEqual(sandbox.validateAllowedListSourceUrl("https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/tor_exit_nodes_ipv4.txt").ok, true);
assert.strictEqual(sandbox.validateAllowedListSourceUrl("http://raw.githubusercontent.com/a/b/c").ok, false);
assert.strictEqual(sandbox.validateAllowedListSourceUrl("https://evil.example/list.txt").ok, false);
assert.strictEqual(sandbox.validateAllowedListSourceUrl("https://user:pass@raw.githubusercontent.com/a/b/c").ok, false);

console.log(
  `Dashboard CI check OK: ${scripts.length} scripts, ${blankLinks.length} external links, ` +
  `${ids.length} DOM IDs, ${(manifest.sources || []).length} mapped sources, ${allFormats.length} export formats, ${swAssets.length} SW assets.`
);
