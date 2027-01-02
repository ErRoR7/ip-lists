/**
 * cloudflare/lookup-api/worker.js
 * Zero-cost Cloudflare Worker API backed by ErRoR7/ip-lists GitHub Pages.
 *
 * Endpoints:
 *   GET /                       — API index & usage
 *   GET /v1/custom              — Dynamic auto-updating custom merged/intersected/collapsed/carved-out list
 *                                 (?family=ipv4|ipv6&lists=a,b,country:CN,vpn:mullvad,asn:13335&intersect=...&excl=...
 *                                  &min_prefix=16&max_prefix=24&limit=50000&limit_sort=broadest&stats=1
 *                                  &fmt=txt&bare=1&posture=block&name=...)
 *   GET /v1/lookup/bulk         — Batch IP lookup (?ips=1.1.1.1,23.130.104.129[&vpn=1&res=1])
 *   POST /v1/lookup/bulk        — Batch IP lookup ({ ips: [...], vpn?: true, res?: true })
 *   GET /v1/lookup/:ip          — Check an IPv4/IPv6 against published lists + VPN attribution ([?vpn=1&res=1])
 *   GET /v1/vpn                 — Per-provider VPN manifest (providers/index.json)
 *   GET /v1/vpn/:slug           — Per-provider IPv4/IPv6 list (?family=ipv6)
 *   GET /v1/country             — Country GeoIP manifest (countries/index.json)
 *   GET /v1/country/:cc         — Per-country CIDR list (?family=ipv6)
 */

const DEFAULT_UPSTREAM = "https://error7.github.io/ip-lists";
const EDGE_TTL_SECONDS = 900; // 15 min cache (lists refresh every 3h)
const ASN_TTL_SECONDS = 21600; // 6h cache for RIPEstat announced prefixes
const MAX_CUSTOM_LISTS = 20;
const MAX_CUSTOM_INTERSECT = 20;
const MAX_CUSTOM_EXCL = 100;
const MAX_TOTAL_FETCHES = 40; // Stay safely under Cloudflare Free tier 50 subrequests/invocation
const MAX_BULK_IPS = 100;
const MAX_BULK_BODY_BYTES = 65536;
const MAX_BULK_RAW_ITEMS = 200;
const MAX_STIX_ENTRIES = 50000;
const MAX_PALOALTO_ENTRIES = 50000;
const MAX_ASN = 4294967295;
const FETCH_TIMEOUT_MS = 8000;

const VALID_FORMATS = new Set([
  "txt", "mikrotik", "nftables", "ipset", "nginx", "htaccess",
  "cisco", "juniper", "cloudflare", "paloalto", "pfsense", "stix", "misp",
]);
const FORMATS_WITH_NAME = new Set(["mikrotik", "nftables", "ipset", "cisco", "juniper", "paloalto", "pfsense"]);
const FORMATS_WITH_POSTURE = new Set(["nginx", "htaccess", "pfsense", "stix", "misp"]);
const ALLOW_LIST_KEYS = new Set([
  "allow_trusted_all_ipv4",
  "allow_trusted_all_ipv6",
  "dc_tier1_high_credibility",
  "dc_tier1_high_credibility_ipv6",
  "good_bots_ipv4",
  "good_bots_ipv6",
]);
const NAME_RE = /^[a-zA-Z_][a-zA-Z0-9_-]{0,30}$/;

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
};

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, HEAD, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, If-None-Match",
  "Access-Control-Expose-Headers": "ETag, X-IP-Lists-Count, X-IP-Lists-Unique-IPs, X-IP-Lists-Broadest-Prefix, X-IP-Lists-Family, X-IP-Lists-Sources, X-Cache",
};

function jsonResp(data, status = 200, maxAge = null, extraHeaders = {}) {
  const effectiveMaxAge = maxAge !== null ? maxAge : (status >= 400 ? 0 : 300);
  const cc = effectiveMaxAge > 0 ? `public, max-age=${effectiveMaxAge}` : "no-store";
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cc,
      ...SECURITY_HEADERS,
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function safeDecode(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function trimTrailingSlashes(pathname) {
  let end = pathname.length;
  while (end > 1 && pathname.charCodeAt(end - 1) === 47) end--;
  return pathname.slice(0, end) || "/";
}

function matchesIfNoneMatch(headerVal, etag) {
  if (!headerVal || !etag) return false;
  const target = etag.startsWith("W/") ? etag.slice(2) : etag;
  for (const part of headerVal.split(",")) {
    const tok = part.trim();
    if (!tok) continue;
    if (tok === "*") return true;
    const norm = tok.startsWith("W/") ? tok.slice(2) : tok;
    if (norm === target) return true;
  }
  return false;
}

class UpstreamNotFoundError extends Error {
  constructor(label = "Requested resource") {
    super(`${label} not found`);
    this.name = "UpstreamNotFoundError";
    this.status = 404;
  }
}

async function fetchCachedText(base, rel, label = "Requested resource") {
  const url = `${base.replace(/\/+$/, "")}/${rel.replace(/^\/+/, "")}`;
  const resp = await fetch(url, {
    cf: { cacheTtl: EDGE_TTL_SECONDS, cacheEverything: true },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (resp.status === 404) throw new UpstreamNotFoundError(label);
  if (!resp.ok) throw new Error(`Upstream HTTP ${resp.status}`);
  return resp.text();
}

// --- Fast IPv4 (unsigned 32-bit exact Number) & IPv6 (BigInt) helpers ---

function ipv4ToInt(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(p)) return null;
    const v = Number(p);
    if (v < 0 || v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

function intToIpv4(n) {
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
}

function parseCidrV4(raw) {
  const slash = raw.indexOf("/");
  if (slash >= 0 && raw.indexOf("/", slash + 1) >= 0) return null;
  const ipStr = slash >= 0 ? raw.slice(0, slash) : raw;
  const base = ipv4ToInt(ipStr);
  if (base === null) return null;
  let plen = 32;
  if (slash >= 0) {
    const plenStr = raw.slice(slash + 1);
    if (!/^(?:0|[1-9]\d?)$/.test(plenStr)) return null;
    plen = Number(plenStr);
    if (plen < 0 || plen > 32) return null;
  }
  if (plen === 0) return [0, 4294967295];
  const size = Math.pow(2, 32 - plen);
  const start = Math.floor(base / size) * size;
  return [start, start + size - 1];
}

function collapseV4(intervals) {
  if (intervals.length <= 1) return intervals;
  intervals.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = [intervals[0]];
  for (let i = 1; i < intervals.length; i++) {
    const cur = intervals[i];
    const last = out[out.length - 1];
    if (cur[0] <= last[1] + 1) {
      if (cur[1] > last[1]) last[1] = cur[1];
    } else {
      out.push(cur);
    }
  }
  return out;
}

function subtractV4(src, excl) {
  if (!excl.length || !src.length) return src;
  const out = [];
  let j = 0;
  for (let i = 0; i < src.length; i++) {
    let cur = src[i][0];
    const end = src[i][1];
    while (j < excl.length && excl[j][1] < cur) j++;
    let k = j;
    while (k < excl.length && excl[k][0] <= end) {
      const es = excl[k][0], ee = excl[k][1];
      if (es > cur) out.push([cur, es - 1]);
      cur = ee + 1;
      if (cur > end) break;
      k++;
    }
    if (cur <= end) out.push([cur, end]);
  }
  return out;
}

function intersectV4(a, b) {
  const out = [];
  let i = 0, j = 0;
  while (i < a.length && j < b.length) {
    const s = a[i][0] > b[j][0] ? a[i][0] : b[j][0];
    const e = a[i][1] < b[j][1] ? a[i][1] : b[j][1];
    if (s <= e) out.push([s, e]);
    if (a[i][1] < b[j][1]) i++;
    else j++;
  }
  return out;
}

function summarizeRangeV4(start, end, bareSingle, out, metaOut) {
  let cur = start;
  while (cur <= end) {
    let size = cur === 0 ? 4294967296 : ((cur >>> 0) & (-(cur >>> 0))) >>> 0;
    const rem = end - cur + 1;
    while (size > rem) size /= 2;
    const plen = 32 - Math.round(Math.log2(size));
    const ip = intToIpv4(cur);
    out.push(bareSingle && plen === 32 ? ip : `${ip}/${plen}`);
    if (metaOut) metaOut.push(plen);
    cur += size;
  }
}

function ipv6ToBigInt(ip) {
  let s = ip.toLowerCase();
  if (!s) return null;
  // Support RFC 4291 dotted-quad IPv4 suffix (e.g. ::ffff:192.0.2.128)
  if (s.includes(".")) {
    const lastColon = s.lastIndexOf(":");
    if (lastColon < 0) return null;
    const v4 = ipv4ToInt(s.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    s = s.slice(0, lastColon + 1) + `${hi}:${lo}`;
  }
  const parts = s.split("::");
  if (parts.length > 2) return null;
  const left = parts[0] === "" ? [] : parts[0].split(":");
  const right = parts.length === 2 && parts[1] !== "" ? parts[1].split(":") : [];
  if (parts.length === 1 && left.length !== 8) return null;
  if (parts.length === 2 && left.length + right.length > 7) return null;
  const zeros = parts.length === 2 ? new Array(8 - left.length - right.length).fill("0") : [];
  const full = [...left, ...zeros, ...right];
  if (full.length !== 8) return null;
  let val = 0n;
  for (const h of full) {
    if (!/^[0-9a-f]{1,4}$/.test(h)) return null;
    val = (val << 16n) | BigInt(parseInt(h, 16));
  }
  return val;
}

function bigIntToIpv6(n) {
  const words = [];
  for (let i = 7; i >= 0; i--) words.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16));
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (words[i] === "0") {
      if (curStart === -1) { curStart = i; curLen = 1; } else curLen++;
      if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
    } else { curStart = -1; curLen = 0; }
  }
  if (bestLen > 1) return words.slice(0, bestStart).join(":") + "::" + words.slice(bestStart + bestLen).join(":");
  return words.join(":");
}

function parseCidrV6(raw) {
  const slash = raw.indexOf("/");
  if (slash >= 0 && raw.indexOf("/", slash + 1) >= 0) return null;
  const ipStr = slash >= 0 ? raw.slice(0, slash) : raw;
  const base = ipv6ToBigInt(ipStr);
  if (base === null) return null;
  let plen = 128;
  if (slash >= 0) {
    const plenStr = raw.slice(slash + 1);
    if (!/^(?:0|[1-9]\d{0,2})$/.test(plenStr)) return null;
    plen = Number(plenStr);
    if (plen < 0 || plen > 128) return null;
  }
  const hostBits = BigInt(128 - plen);
  const start = (base >> hostBits) << hostBits;
  const end = start + ((1n << hostBits) - 1n);
  return [start, end];
}

function collapseV6(intervals) {
  if (intervals.length <= 1) return intervals;
  intervals.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)));
  const out = [intervals[0]];
  for (let i = 1; i < intervals.length; i++) {
    const [s, e] = intervals[i];
    const last = out[out.length - 1];
    if (s <= last[1] + 1n) {
      if (e > last[1]) last[1] = e;
    } else {
      out.push([s, e]);
    }
  }
  return out;
}

function subtractV6(src, excl) {
  if (!excl.length || !src.length) return src;
  const out = [];
  let j = 0;
  for (const [s0, e0] of src) {
    let cur = s0;
    while (j < excl.length && excl[j][1] < cur) j++;
    let k = j;
    while (k < excl.length && excl[k][0] <= e0) {
      const [es, ee] = excl[k];
      if (es > cur) out.push([cur, es - 1n]);
      cur = ee + 1n;
      if (cur > e0) break;
      k++;
    }
    if (cur <= e0) out.push([cur, e0]);
  }
  return out;
}

function intersectV6(a, b) {
  const out = [];
  let i = 0, j = 0;
  while (i < a.length && j < b.length) {
    const s = a[i][0] > b[j][0] ? a[i][0] : b[j][0];
    const e = a[i][1] < b[j][1] ? a[i][1] : b[j][1];
    if (s <= e) out.push([s, e]);
    if (a[i][1] < b[j][1]) i++;
    else j++;
  }
  return out;
}

function summarizeRangeV6(start, end, bareSingle, out, metaOut) {
  let cur = start;
  while (cur <= end) {
    let shift = 0n;
    while (shift < 128n && ((cur & (1n << shift)) === 0n) && (cur + (1n << (shift + 1n)) - 1n <= end)) {
      shift++;
    }
    const plen = 128 - Number(shift);
    const ip = bigIntToIpv6(cur);
    out.push(bareSingle && plen === 128 ? ip : `${ip}/${plen}`);
    if (metaOut) metaOut.push(plen);
    cur += (1n << shift);
  }
}

function parseListIntervals(text, isV6) {
  const out = [];
  if (!text) return out;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const s = lines[i].trim();
    if (!s || s.charCodeAt(0) === 35) continue;
    const p = isV6 ? parseCidrV6(s) : parseCidrV4(s);
    if (p) out.push(p);
  }
  return out;
}

function intervalContainsTarget(intervals, isV6, target) {
  // Single pass linear check over parsed intervals (fast for unsorted or sorted lists)
  if (!isV6) {
    for (let i = 0; i < intervals.length; i++) {
      const iv = intervals[i];
      if (target >= iv[0] && target <= iv[1]) return true;
    }
    return false;
  }
  for (let i = 0; i < intervals.length; i++) {
    const iv = intervals[i];
    if (target >= iv[0] && target <= iv[1]) return true;
  }
  return false;
}

function parseCsvRow(line) {
  const out = [];
  let cur = "", inQ = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQ) {
      if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (ch === '"') inQ = false;
      else cur += ch;
    } else if (ch === '"') inQ = true;
    else if (ch === ",") { out.push(cur); cur = ""; }
    else cur += ch;
  }
  out.push(cur);
  return out;
}

function escXml(s) {
  return String(s ?? "").replace(/[&<>"']/g, ch => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;",
  }[ch]));
}

function deterministicUuidFromHex(hex) {
  const h = hex.padEnd(32, "0").slice(0, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${((parseInt(h[16], 16) & 0x3) | 0x8).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

async function formatCustomOutput(cidrs, isV6, fmt, postureMode = "block", customName = "", listHashHex = "") {
  const fam = isV6 ? "v6" : "v4";
  const listName = (customName && NAME_RE.test(customName)) ? customName : `ip_lists_${fam}`;
  const isAllow = postureMode === "allow";
  if (fmt === "mikrotik") {
    const prefix = isV6 ? "/ipv6 firewall address-list" : "/ip firewall address-list";
    return { mime: "text/plain; charset=utf-8", text: `${prefix}\n` + (cidrs.length ? cidrs.map(c => `add list=${listName} address=${c}`).join("\n") + "\n" : "") };
  }
  if (fmt === "nftables") {
    const t = isV6 ? "ipv6_addr" : "ipv4_addr";
    if (!cidrs.length) {
      return { mime: "text/plain; charset=utf-8", text: `# Empty nftables set (${listName})\n` };
    }
    const body = `\n  ${cidrs.join(",\n  ")}\n`;
    return { mime: "text/plain; charset=utf-8", text: `define ${listName} = {${body}}\n# Usage: set ${listName} { type ${t}; flags interval; elements = $${listName}; }\n` };
  }
  if (fmt === "ipset") {
    const inetFam = isV6 ? "inet6" : "inet";
    const expanded = [];
    for (const c of cidrs) {
      if (c === "0.0.0.0/0") expanded.push("0.0.0.0/1", "128.0.0.0/1");
      else if (c === "::/0") expanded.push("::/1", "8000::/1");
      else expanded.push(c);
    }
    return {
      mime: "text/plain; charset=utf-8",
      text: `create ${listName} hash:net family ${inetFam} maxelem ${Math.max(65536, expanded.length + 1024)} -exist\n` +
        (expanded.length ? expanded.map(c => `add ${listName} ${c} -exist`).join("\n") + "\n" : ""),
    };
  }
  if (fmt === "nginx") {
    const dir = isAllow ? "allow" : "deny";
    const hdr = isAllow ? "# Posture: ALLOWLIST — include inside http/server/location block\n" : "# Posture: BLOCKLIST — include inside http/server/location block\n";
    return { mime: "text/plain; charset=utf-8", text: hdr + (cidrs.length ? cidrs.map(c => `${dir} ${c};`).join("\n") + "\n" : "") };
  }
  if (fmt === "htaccess") {
    if (!cidrs.length) {
      return { mime: "text/plain; charset=utf-8", text: `# Posture: ${isAllow ? "ALLOWLIST" : "BLOCKLIST"} (empty — no rules emitted)\n` };
    }
    if (isAllow) {
      return { mime: "text/plain; charset=utf-8", text: `# Posture: ALLOWLIST\n<RequireAny>\n` + cidrs.map(c => `  Require ip ${c}`).join("\n") + `\n</RequireAny>\n` };
    }
    return { mime: "text/plain; charset=utf-8", text: `# Posture: BLOCKLIST\n<RequireAll>\n  Require all granted\n` + cidrs.map(c => `  Require not ip ${c}`).join("\n") + `\n</RequireAll>\n` };
  }
  if (fmt === "cisco") {
    const cmd = isV6 ? "ipv6 prefix-list" : "ip prefix-list";
    return { mime: "text/plain; charset=utf-8", text: cidrs.length ? cidrs.map((c, i) => `${cmd} ${listName} seq ${(i + 1) * 5} permit ${c}`).join("\n") + "\n" : "" };
  }
  if (fmt === "juniper") {
    return { mime: "text/plain; charset=utf-8", text: cidrs.length ? cidrs.map(c => `set policy-options prefix-list ${listName} ${c}`).join("\n") + "\n" : "" };
  }
  if (fmt === "cloudflare") {
    return { mime: "text/plain; charset=utf-8", text: cidrs.length ? `ip.src in { ${cidrs.join(" ")} }\n` : "" };
  }
  if (fmt === "paloalto") {
    const hdr = `# Palo Alto PAN-OS CLI address objects (${cidrs.length} entries)\n# Tip: for dynamic 3h updates, prefer External Dynamic Lists (EDL) pointing at a plain .txt URL.\n`;
    if (!cidrs.length) return { mime: "text/plain; charset=utf-8", text: hdr };
    const safePrefix = listName.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 48);
    const names = cidrs.map((_, i) => `${safePrefix}_${i + 1}`.slice(0, 63));
    const lines = cidrs.map((c, i) => `set address ${names[i]} ip-netmask ${c}`);
    for (let i = 0; i < names.length; i += 250) {
      lines.push(`set address-group ${listName} static [ ${names.slice(i, i + 250).join(" ")} ]`);
    }
    return { mime: "text/plain; charset=utf-8", text: hdr + lines.join("\n") + "\n" };
  }
  if (fmt === "pfsense") {
    const pfName = listName.replace(/-/g, "_").slice(0, 31);
    const xml = [
      `<?xml version="1.0" encoding="UTF-8"?>`,
      `<!-- pfSense Aliases XML: paste the <alias> node into config.xml (restoring Aliases area replaces existing aliases) -->`,
      `<aliases>`,
      `  <alias>`,
      `    <name>${escXml(pfName)}</name>`,
      `    <type>network</type>`,
      `    <address>${escXml(cidrs.join(" "))}</address>`,
      `    <descr>${escXml(`ErRoR7/ip-lists (${postureMode}, ${cidrs.length} entries)`)}</descr>`,
      `    <detail></detail>`,
      `  </alias>`,
      `</aliases>`,
      "",
    ].join("\n");
    return { mime: "application/xml; charset=utf-8", text: xml };
  }
  if (fmt === "stix") {
    const seed = listHashHex || await computeSha256Hex(`${fam}|${postureMode}|${cidrs.join(",")}`);
    const bucketMs = Math.floor(Date.now() / (EDGE_TTL_SECONDS * 1000)) * (EDGE_TTL_SECONDS * 1000);
    const validFrom = new Date(bucketMs).toISOString();
    const identityId = `identity--${deterministicUuidFromHex("1d" + seed)}`;
    const bundleId = `bundle--${deterministicUuidFromHex(seed)}`;
    const obsKey = isV6 ? "ipv6-addr" : "ipv4-addr";
    const indType = isAllow ? "benign" : "malicious-activity";
    const famLabel = isV6 ? "ipv6" : "ipv4";
    const objs = [
      JSON.stringify({ type: "identity", spec_version: "2.1", id: identityId, created: validFrom, modified: validFrom, name: "ErRoR7/ip-lists", identity_class: "organization" }),
    ];
    for (let i = 0; i < cidrs.length; i++) {
      const c = cidrs[i];
      const idxHex = (i + 1).toString(16).padStart(12, "0");
      const indId = `indicator--${seed.slice(0, 8)}-${seed.slice(8, 12)}-5${seed.slice(13, 16)}-a${seed.slice(17, 20)}-${idxHex}`;
      objs.push(JSON.stringify({
        type: "indicator", spec_version: "2.1", id: indId,
        created: validFrom, modified: validFrom, created_by_ref: identityId,
        name: `${famLabel.toUpperCase()} ${postureMode}: ${c}`,
        pattern: `[${obsKey}:value = '${c}']`, pattern_type: "stix", valid_from: validFrom,
        indicator_types: [indType], labels: [postureMode, famLabel],
      }));
    }
    return { mime: "application/json; charset=utf-8", text: `{"type":"bundle","id":"${bundleId}","objects":[${objs.join(",")}]}\n` };
  }
  if (fmt === "misp") {
    const toIds = isAllow ? "false" : "true";
    const comment = `ErRoR7/ip-lists (${postureMode})`;
    const lines = ["type,category,value,to_ids,comment"];
    for (const c of cidrs) lines.push(`ip-dst,Network activity,"${c}",${toIds},"${comment}"`);
    return { mime: "text/csv; charset=utf-8", text: lines.join("\n") + "\n" };
  }
  return { mime: "text/plain; charset=utf-8", text: cidrs.length ? cidrs.join("\n") + "\n" : "" };
}

function resolveSourceSpec(token, family) {
  const s = String(token || "").trim();
  if (!s) return null;
  const lower = s.toLowerCase();
  if (lower.startsWith("country:")) {
    const cc = lower.slice(8).trim();
    if (!/^[a-z]{2}$/.test(cc)) return null;
    return { kind: "file", key: `file:countries/${cc}_${family}.txt`, token: `country:${cc.toUpperCase()}`, rel: `lists/countries/${cc}_${family}.txt` };
  }
  if (lower.startsWith("vpn:")) {
    const slug = lower.slice(4).trim();
    if (!/^[a-z0-9_]{1,48}$/.test(slug)) return null;
    return { kind: "file", key: `file:vpn_intel/providers/${slug}_${family}.txt`, token: `vpn:${slug}`, rel: `lists/vpn_intel/providers/${slug}_${family}.txt` };
  }
  if (lower.startsWith("asn:")) {
    const m = lower.slice(4).trim().match(/^(?:as)?([1-9]\d{0,9})$/);
    if (!m) return null;
    const n = Number(m[1]);
    if (!Number.isInteger(n) || n < 1 || n > MAX_ASN) return null;
    return { kind: "asn", key: `asn:${m[1]}`, token: `asn:${m[1]}`, asn: m[1] };
  }
  if (/^[a-z0-9_]{2,64}$/.test(lower)) {
    const rel = family === "ipv6" ? `lists/ipv6/${lower}.txt` : `lists/${lower}.txt`;
    return { kind: "file", key: `file:${rel}`, token: lower, rel };
  }
  return null;
}

async function fetchAsnPrefixesText(asnNum, family) {
  const isV6 = family === "ipv6";
  const url = `https://stat.ripe.net/data/announced-prefixes/data.json?sourceapp=error7-ip-lists&resource=AS${encodeURIComponent(asnNum)}`;
  const resp = await fetch(url, {
    cf: { cacheTtl: ASN_TTL_SECONDS, cacheEverything: true },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!resp.ok) throw new Error(`RIPEstat AS${asnNum} returned HTTP ${resp.status}`);
  const data = await resp.json();
  if (!data || data.status !== "ok" || !Array.isArray(data?.data?.prefixes)) {
    throw new Error(`RIPEstat AS${asnNum} returned an error payload`);
  }
  return data.data.prefixes
    .map(p => String(p?.prefix || "").trim())
    .filter(p => p && (isV6 ? p.includes(":") : !p.includes(":")))
    .join("\n");
}

function parseOptionalIntParam(raw, min, max, label) {
  if (raw === null || raw === "") return { value: null, error: null };
  if (!/^\d+$/.test(String(raw).trim())) return { value: null, error: `Invalid ${label} '${raw}' (expected integer ${min}..${max})` };
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    return { value: null, error: `Invalid ${label} '${raw}' (expected integer ${min}..${max})` };
  }
  return { value: n, error: null };
}

async function computeSha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function canonicalCidrToken(pair, isV6) {
  if (isV6) {
    const out = [];
    summarizeRangeV6(pair[0], pair[1], false, out, null);
    return out.length === 1 ? out[0] : `${bigIntToIpv6(pair[0])}-${bigIntToIpv6(pair[1])}`;
  }
  const out = [];
  summarizeRangeV4(pair[0], pair[1], false, out, null);
  return out.length === 1 ? out[0] : `${intToIpv4(pair[0])}-${intToIpv4(pair[1])}`;
}

const DEFAULT_LOOKUP_V4 = [
  "block_strict_perimeter_ipv4",
  "malware_threats_ipv4",
  "malware_consensus_ipv4",
  "internet_scanners_ipv4",
  "ultimate_vpn_ipv4",
  "tor_exit_nodes_ipv4",
  "bad_bots_ipv4",
  "icloud_private_relay_ipv4",
  "cloudflare_warp_egress_ipv4",
  "unannounced_ranges_ipv4",
  "good_bots_ipv4",
  "ai_bots_ipv4",
  "allow_trusted_all_ipv4",
  "dc_tier1_high_credibility",
  "dc_tier2_medium_questionable",
  "dc_tier3_low_reputability",
];

const DEFAULT_LOOKUP_V6 = [
  "block_strict_perimeter_ipv6",
  "malware_threats_ipv6",
  "internet_scanners_ipv6",
  "ultimate_vpn_ipv6",
  "tor_exit_nodes_ipv6",
  "bad_bots_ipv6",
  "icloud_private_relay_ipv6",
  "cloudflare_warp_egress_ipv6",
  "unannounced_ranges_ipv6",
  "good_bots_ipv6",
  "ai_bots_ipv6",
  "allow_trusted_all_ipv6",
  "dc_tier1_high_credibility_ipv6",
  "dc_tier2_medium_questionable_ipv6",
  "dc_tier3_low_reputability_ipv6",
];

async function handleCustomList(request, url, upstream, ctx) {
  const family = url.searchParams.get("family") === "ipv6" ? "ipv6" : "ipv4";
  const isV6 = family === "ipv6";
  const maxBits = isV6 ? 128 : 32;

  const rawLists = (url.searchParams.get("lists") || "").split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
  if (!rawLists.length) {
    return jsonResp({ error: "Missing required 'lists' query parameter (e.g. ?lists=malware_threats_ipv4,country:CN,vpn:mullvad,asn:13335)" }, 400);
  }
  const listSpecMap = new Map();
  for (const tok of rawLists) {
    const spec = resolveSourceSpec(tok, family);
    if (!spec) return jsonResp({ error: `Invalid list token: '${tok}'` }, 400);
    if (!listSpecMap.has(spec.key)) listSpecMap.set(spec.key, spec);
  }
  const listSpecs = [...listSpecMap.values()].sort((a, b) => a.token.localeCompare(b.token));
  if (listSpecs.length > MAX_CUSTOM_LISTS) {
    return jsonResp({ error: `Too many lists (${listSpecs.length}); maximum is ${MAX_CUSTOM_LISTS}` }, 400);
  }

  const fmtRaw = (url.searchParams.get("fmt") || "txt").toLowerCase();
  if (!VALID_FORMATS.has(fmtRaw)) {
    return jsonResp({ error: `Invalid fmt '${fmtRaw}'. Valid: ${[...VALID_FORMATS].join(", ")}` }, 400);
  }
  const bareParam = (url.searchParams.get("bare") || "1").toLowerCase();
  const bareSingle = fmtRaw === "txt" && !(bareParam === "0" || bareParam === "false" || bareParam === "no");

  const postureRaw = url.searchParams.get("posture");
  let posture;
  if (postureRaw === null || postureRaw === "") {
    posture = listSpecs.every(s => ALLOW_LIST_KEYS.has(s.token)) ? "allow" : "block";
  } else {
    const pl = postureRaw.toLowerCase();
    if (pl !== "block" && pl !== "allow") {
      return jsonResp({ error: `Invalid posture '${postureRaw}'. Valid: block, allow` }, 400);
    }
    posture = pl;
  }

  const rawName = (url.searchParams.get("name") || "").trim();
  if (rawName && !NAME_RE.test(rawName)) {
    return jsonResp({ error: `Invalid name '${rawName}' (must match /^[a-zA-Z_][a-zA-Z0-9_-]{0,30}$/)` }, 400);
  }
  const customName = FORMATS_WITH_NAME.has(fmtRaw) ? rawName : "";
  const statsMode = ["1", "true", "yes"].includes((url.searchParams.get("stats") || "").toLowerCase());
  const limitSort = (url.searchParams.get("limit_sort") || "").toLowerCase() === "broadest" ? "broadest" : "asc";

  const minP = parseOptionalIntParam(url.searchParams.get("min_prefix"), 0, maxBits, "min_prefix");
  if (minP.error) return jsonResp({ error: minP.error }, 400);
  const maxP = parseOptionalIntParam(url.searchParams.get("max_prefix"), 0, maxBits, "max_prefix");
  if (maxP.error) return jsonResp({ error: maxP.error }, 400);
  if (minP.value !== null && maxP.value !== null && minP.value > maxP.value) {
    return jsonResp({ error: `min_prefix (${minP.value}) cannot exceed max_prefix (${maxP.value})` }, 400);
  }
  const limitP = parseOptionalIntParam(url.searchParams.get("limit"), 1, 500000, "limit");
  if (limitP.error) return jsonResp({ error: limitP.error }, 400);

  // Parse, normalize, and deduplicate intersect & excl BEFORE building canonUrl or fetching
  const rawIntersect = (url.searchParams.get("intersect") || "").split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
  const intersectCidrs = [];
  const intersectSpecMap = new Map();
  const intersectNormTokens = new Set();
  for (const tok of rawIntersect) {
    const cidrPair = isV6 ? parseCidrV6(tok) : parseCidrV4(tok);
    if (cidrPair) {
      intersectCidrs.push(cidrPair);
      intersectNormTokens.add(canonicalCidrToken(cidrPair, isV6));
    } else {
      const spec = resolveSourceSpec(tok, family);
      if (!spec) return jsonResp({ error: `Invalid intersect token: '${tok}'` }, 400);
      intersectSpecMap.set(spec.key, spec);
      intersectNormTokens.add(spec.token);
    }
  }
  if (intersectNormTokens.size > MAX_CUSTOM_INTERSECT) {
    return jsonResp({ error: `Too many intersect tokens (${intersectNormTokens.size}); maximum is ${MAX_CUSTOM_INTERSECT}` }, 400);
  }
  const intersectSpecs = [...intersectSpecMap.values()];
  const intersectTokens = [...intersectNormTokens].sort();

  const rawExcl = (url.searchParams.get("excl") || "").split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
  const exclCidrs = [];
  const exclSpecMap = new Map();
  const exclNormTokens = new Set();
  for (const tok of rawExcl) {
    const cidrPair = isV6 ? parseCidrV6(tok) : parseCidrV4(tok);
    if (cidrPair) {
      exclCidrs.push(cidrPair);
      exclNormTokens.add(canonicalCidrToken(cidrPair, isV6));
    } else {
      const spec = resolveSourceSpec(tok, family);
      if (spec) {
        exclSpecMap.set(spec.key, spec);
        exclNormTokens.add(spec.token);
      }
      // Wrong-family IPs are ignored to match dashboard behavior
    }
  }
  if (exclNormTokens.size > MAX_CUSTOM_EXCL) {
    return jsonResp({ error: `Too many exclusions (${exclNormTokens.size}); maximum is ${MAX_CUSTOM_EXCL}` }, 400);
  }
  const exclSpecs = [...exclSpecMap.values()];
  const exclTokens = [...exclNormTokens].sort();

  // Enforce combined unique upstream fetch cap safely under Cloudflare Free 50-subrequest limit
  const uniqueSpecs = new Map();
  for (const s of [...listSpecs, ...intersectSpecs, ...exclSpecs]) {
    if (!uniqueSpecs.has(s.key)) uniqueSpecs.set(s.key, s);
  }
  if (uniqueSpecs.size > MAX_TOTAL_FETCHES) {
    return jsonResp({ error: `Too many unique upstream sources (${uniqueSpecs.size}); maximum combined is ${MAX_TOTAL_FETCHES}` }, 400);
  }

  // Canonical edge cache key (only includes parameters that affect output)
  const canonUrl = new URL(url.origin + "/v1/custom");
  canonUrl.searchParams.set("family", family);
  canonUrl.searchParams.set("lists", listSpecs.map(s => s.token).join(","));
  canonUrl.searchParams.set("fmt", fmtRaw);
  if (!statsMode && fmtRaw === "txt") canonUrl.searchParams.set("bare", bareSingle ? "1" : "0");
  if (!statsMode && FORMATS_WITH_POSTURE.has(fmtRaw)) canonUrl.searchParams.set("posture", posture);
  if (!statsMode && customName) canonUrl.searchParams.set("name", customName);
  if (intersectTokens.length) canonUrl.searchParams.set("intersect", intersectTokens.join(","));
  if (exclTokens.length) canonUrl.searchParams.set("excl", exclTokens.join(","));
  if (minP.value !== null) canonUrl.searchParams.set("min_prefix", String(minP.value));
  if (maxP.value !== null) canonUrl.searchParams.set("max_prefix", String(maxP.value));
  if (limitP.value !== null) {
    canonUrl.searchParams.set("limit", String(limitP.value));
    if (limitSort === "broadest") canonUrl.searchParams.set("limit_sort", "broadest");
  }
  if (statsMode) canonUrl.searchParams.set("stats", "1");

  const cache = typeof caches !== "undefined" ? caches.default : null;
  const cacheReq = new Request(canonUrl.toString(), { method: "GET" });
  if (cache) {
    const cached = await cache.match(cacheReq);
    if (cached) {
      const headers = new Headers(cached.headers);
      headers.set("X-Cache", "HIT");
      const etag = cached.headers.get("ETag");
      if (matchesIfNoneMatch(request.headers.get("If-None-Match"), etag)) {
        return new Response(null, { status: 304, headers });
      }
      return new Response(request.method === "HEAD" ? null : cached.body, { status: cached.status, headers });
    }
  }

  // Fetch each unique upstream source exactly once per invocation
  const fetchedTexts = new Map();
  await Promise.all([...uniqueSpecs.values()].map(async spec => {
    const txt = spec.kind === "asn"
      ? await fetchAsnPrefixesText(spec.asn, family)
      : await fetchCachedText(upstream, spec.rel, spec.token);
    fetchedTexts.set(spec.key, txt);
  }));

  const intervals = [];
  for (const spec of listSpecs) {
    const parsed = parseListIntervals(fetchedTexts.get(spec.key), isV6);
    for (let i = 0; i < parsed.length; i++) intervals.push(parsed[i]);
  }
  const rawEntries = intervals.length;

  for (const spec of intersectSpecs) {
    const parsed = parseListIntervals(fetchedTexts.get(spec.key), isV6);
    for (let i = 0; i < parsed.length; i++) intersectCidrs.push(parsed[i]);
  }

  for (const spec of exclSpecs) {
    const parsed = parseListIntervals(fetchedTexts.get(spec.key), isV6);
    for (let i = 0; i < parsed.length; i++) exclCidrs.push(parsed[i]);
  }

  const hasIntersect = intersectTokens.length > 0;
  let cidrs = [];
  let plens = [];
  if (isV6) {
    let cur = collapseV6(intervals);
    if (hasIntersect) cur = intersectCidrs.length ? intersectV6(cur, collapseV6(intersectCidrs)) : [];
    const exclMerged = exclCidrs.length ? collapseV6(exclCidrs) : [];
    const finalIntervals = exclMerged.length ? subtractV6(cur, exclMerged) : cur;
    for (const [s, e] of finalIntervals) summarizeRangeV6(s, e, bareSingle, cidrs, plens);
  } else {
    let cur = collapseV4(intervals);
    if (hasIntersect) cur = intersectCidrs.length ? intersectV4(cur, collapseV4(intersectCidrs)) : [];
    const exclMerged = exclCidrs.length ? collapseV4(exclCidrs) : [];
    const finalIntervals = exclMerged.length ? subtractV4(cur, exclMerged) : cur;
    for (let i = 0; i < finalIntervals.length; i++) {
      summarizeRangeV4(finalIntervals[i][0], finalIntervals[i][1], bareSingle, cidrs, plens);
    }
  }

  const preFilterEntries = cidrs.length;

  if (minP.value !== null || maxP.value !== null) {
    const fCidrs = [];
    const fPlens = [];
    for (let i = 0; i < cidrs.length; i++) {
      const pl = plens[i];
      if (minP.value !== null && pl < minP.value) continue;
      if (maxP.value !== null && pl > maxP.value) continue;
      fCidrs.push(cidrs[i]);
      fPlens.push(pl);
    }
    cidrs = fCidrs;
    plens = fPlens;
  }

  let truncated = false;
  if (limitP.value !== null && cidrs.length > limitP.value) {
    truncated = true;
    if (limitSort === "broadest") {
      const idxs = cidrs.map((_, i) => i).sort((a, b) => plens[a] - plens[b] || a - b).slice(0, limitP.value);
      idxs.sort((a, b) => a - b);
      cidrs = idxs.map(i => cidrs[i]);
      plens = idxs.map(i => plens[i]);
    } else {
      cidrs = cidrs.slice(0, limitP.value);
      plens = plens.slice(0, limitP.value);
    }
  }

  // Guard isolate RAM against giant serialized exports
  if (!statsMode && fmtRaw === "stix" && cidrs.length > MAX_STIX_ENTRIES) {
    return jsonResp({ error: `STIX export capped at ${MAX_STIX_ENTRIES.toLocaleString()} entries (got ${cidrs.length.toLocaleString()}); add &limit=${MAX_STIX_ENTRIES}&limit_sort=broadest` }, 400);
  }
  if (!statsMode && fmtRaw === "paloalto" && cidrs.length > MAX_PALOALTO_ENTRIES) {
    return jsonResp({ error: `Palo Alto CLI export capped at ${MAX_PALOALTO_ENTRIES.toLocaleString()} entries (got ${cidrs.length.toLocaleString()}); prefer plain .txt EDL or add &limit=${MAX_PALOALTO_ENTRIES}` }, 400);
  }

  let minPlen = maxBits;
  let uniqueIpsStr = "0";
  let uniqueIpsNum = 0;
  if (isV6) {
    let totalIps = 0n;
    for (let i = 0; i < plens.length; i++) {
      if (plens[i] < minPlen) minPlen = plens[i];
      totalIps += (1n << BigInt(128 - plens[i]));
    }
    const slash64s = totalIps >> 64n;
    uniqueIpsStr = slash64s > 0n ? `${slash64s.toString()}/64s` : totalIps.toString();
    uniqueIpsNum = slash64s > 0n ? `${slash64s.toString()}/64s` : totalIps.toString();
  } else {
    let totalIps = 0;
    for (let i = 0; i < plens.length; i++) {
      if (plens[i] < minPlen) minPlen = plens[i];
      totalIps += Math.pow(2, 32 - plens[i]);
    }
    uniqueIpsStr = String(totalIps);
    uniqueIpsNum = totalIps;
  }
  const broadestPrefix = cidrs.length > 0 ? `/${minPlen}` : "n/a";

  let bodyText;
  let mime;
  let etag;
  if (statsMode) {
    mime = "application/json; charset=utf-8";
    bodyText = JSON.stringify({
      family,
      sources: listSpecs.map(s => s.token),
      intersect: intersectTokens,
      excl: exclTokens,
      min_prefix: minP.value,
      max_prefix: maxP.value,
      limit: limitP.value,
      limit_sort: limitP.value !== null ? limitSort : null,
      truncated,
      raw_entries: rawEntries,
      pre_filter_entries: preFilterEntries,
      cidrs: cidrs.length,
      unique_ips: uniqueIpsNum,
      broadest_prefix: broadestPrefix,
      posture,
      format: fmtRaw,
    }, null, 2);
    etag = `"${(await computeSha256Hex(bodyText)).slice(0, 32)}"`;
  } else {
    const listHash = fmtRaw === "stix" ? await computeSha256Hex(`${family}|${posture}|${cidrs.join(",")}`) : "";
    const formatted = await formatCustomOutput(cidrs, isV6, fmtRaw, posture, customName, listHash);
    bodyText = formatted.text;
    mime = formatted.mime;
    etag = fmtRaw === "stix"
      ? `"${listHash.slice(0, 32)}"`
      : `"${(await computeSha256Hex(bodyText)).slice(0, 32)}"`;
  }

  const headers = {
    "Content-Type": mime,
    "Cache-Control": `public, max-age=${EDGE_TTL_SECONDS}`,
    ETag: etag,
    "X-IP-Lists-Count": String(cidrs.length),
    "X-IP-Lists-Unique-IPs": uniqueIpsStr,
    "X-IP-Lists-Broadest-Prefix": broadestPrefix,
    "X-IP-Lists-Family": family,
    "X-IP-Lists-Sources": listSpecs.map(s => s.token).join(","),
    "X-Cache": "MISS",
    ...SECURITY_HEADERS,
    ...CORS_HEADERS,
  };

  const fullResp = new Response(bodyText, { status: 200, headers });
  if (cache && ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(cache.put(cacheReq, fullResp.clone()));
  }

  if (matchesIfNoneMatch(request.headers.get("If-None-Match"), etag)) {
    return new Response(null, { status: 304, headers });
  }
  return request.method === "HEAD" ? new Response(null, { status: 200, headers }) : fullResp;
}

function extractVpnAttributionForIps(csvTxt, targetIpSet) {
  const byIp = new Map();
  if (!csvTxt || !targetIpSet || !targetIpSet.size) return byIp;
  const lines = csvTxt.split(/\r?\n/);
  const hdrLine = (lines[0] || "").replace(/^\uFEFF/, "");
  const hdr = parseCsvRow(hdrLine);
  const idx = Object.fromEntries(hdr.map((h, i) => [h, i]));
  const ipCol = idx.ip;
  if (ipCol === undefined) return byIp;
  const needles = [...targetIpSet];
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    // Fast pre-filter before full CSV state-machine parse
    let hit = false;
    for (let j = 0; j < needles.length; j++) {
      if (line.includes(needles[j])) { hit = true; break; }
    }
    if (!hit) continue;
    const cols = parseCsvRow(line);
    const rowIp = cols[ipCol];
    if (!rowIp || !targetIpSet.has(rowIp)) continue;
    let arr = byIp.get(rowIp);
    if (!arr) { arr = []; byIp.set(rowIp, arr); }
    arr.push({
      provider: cols[idx.provider] || "",
      hostname: cols[idx.hostname] || "",
      asn: cols[idx.asn] || "",
      as_org: cols[idx.as_org] || "",
      country: cols[idx.country] || "",
      city: cols[idx.city] || "",
      protocols: cols[idx.protocols] || "",
      first_seen: idx.first_seen !== undefined ? (cols[idx.first_seen] || "") : "",
      last_seen: idx.last_seen !== undefined ? (cols[idx.last_seen] || "") : "",
    });
  }
  return byIp;
}

function parseLookupIp(rawIp) {
  const v4Int = ipv4ToInt(rawIp);
  if (v4Int !== null) return { rawIp, isV6: false, target: v4Int, canonicalIp: intToIpv4(v4Int) };
  const v6Big = ipv6ToBigInt(rawIp);
  if (v6Big !== null) return { rawIp, isV6: true, target: v6Big, canonicalIp: bigIntToIpv6(v6Big) };
  return null;
}

async function runBatchLookup(parsedInputs, includeVpn, includeRes, upstream) {
  const valid = parsedInputs.filter(p => !p.error);
  const needV4 = valid.some(p => !p.isV6);
  const needV6 = valid.some(p => p.isV6);
  const listSpecs = [];
  if (needV4) {
    for (const k of DEFAULT_LOOKUP_V4) listSpecs.push({ key: k, isV6: false, rel: `lists/${k}.txt` });
    if (includeRes) listSpecs.push({ key: "residential_proxies_top100k_ipv4", isV6: false, rel: "lists/residential_proxies_top100k_ipv4.txt" });
  }
  if (needV6) {
    for (const k of DEFAULT_LOOKUP_V6) listSpecs.push({ key: k, isV6: true, rel: `lists/ipv6/${k}.txt` });
  }

  const failedLists = [];
  const listIntervals = new Map();
  await Promise.all(listSpecs.map(async spec => {
    try {
      const txt = await fetchCachedText(upstream, spec.rel, spec.key);
      listIntervals.set(spec.key, parseListIntervals(txt, spec.isV6));
    } catch {
      failedLists.push(spec.key);
    }
  }));

  if (listSpecs.length > 0 && failedLists.length === listSpecs.length) {
    return { status: 503, payload: { error: "Upstream list service temporarily unavailable", failed_lists: failedLists } };
  }

  // Match each list once against all valid IPs of that family (O(lines) per list instead of O(N*lines))
  const results = parsedInputs.map(p => p.error
    ? { ip: p.rawIp, error: p.error }
    : { ip: p.rawIp, _canonicalIp: p.canonicalIp, family: p.isV6 ? "ipv6" : "ipv4", matched_lists: [], vpn_attribution: [] });

  const v4Entries = [];
  const v6Entries = [];
  for (let i = 0; i < parsedInputs.length; i++) {
    const p = parsedInputs[i];
    if (p.error) continue;
    (p.isV6 ? v6Entries : v4Entries).push({ target: p.target, res: results[i] });
  }

  for (const spec of listSpecs) {
    const ivs = listIntervals.get(spec.key);
    if (!ivs || !ivs.length) continue;
    const entries = spec.isV6 ? v6Entries : v4Entries;
    for (let i = 0; i < entries.length; i++) {
      if (intervalContainsTarget(ivs, spec.isV6, entries[i].target)) {
        entries[i].res.matched_lists.push(spec.key);
      }
    }
  }

  const vpnNeedIps = new Set();
  for (let i = 0; i < parsedInputs.length; i++) {
    const p = parsedInputs[i];
    if (p.error) continue;
    const r = results[i];
    if (includeVpn || r.matched_lists.some(k => k.includes("vpn"))) {
      vpnNeedIps.add(p.rawIp);
      vpnNeedIps.add(p.canonicalIp);
    }
  }

  if (vpnNeedIps.size > 0) {
    try {
      const csvTxt = await fetchCachedText(upstream, "lists/vpn_intel/all_hosts.csv", "VPN host inventory");
      const attrMap = extractVpnAttributionForIps(csvTxt, vpnNeedIps);
      for (const r of results) {
        if (!r.error) {
          r.vpn_attribution = attrMap.get(r._canonicalIp) || attrMap.get(r.ip) || [];
        }
      }
    } catch {
      failedLists.push("vpn_intel/all_hosts.csv");
    }
  }

  for (const r of results) delete r._canonicalIp;
  return { status: 200, results, failedLists };
}

async function handleBulkLookup(request, url, upstream) {
  let rawIps = [];
  let includeVpn = url.searchParams.get("vpn") === "1";
  let includeRes = url.searchParams.get("res") === "1";
  if (request.method === "POST") {
    const cl = Number(request.headers.get("Content-Length") || 0);
    if (cl > MAX_BULK_BODY_BYTES) {
      return jsonResp({ error: `Request body too large (max ${MAX_BULK_BODY_BYTES} bytes)` }, 413);
    }
    const rawBody = await request.text();
    if (rawBody.length > MAX_BULK_BODY_BYTES) {
      return jsonResp({ error: `Request body too large (max ${MAX_BULK_BODY_BYTES} bytes)` }, 413);
    }
    let body;
    try { body = JSON.parse(rawBody); } catch { return jsonResp({ error: "Expected JSON body: { ips: [...], vpn?: true, res?: true }" }, 400); }
    if (!body || !Array.isArray(body.ips)) return jsonResp({ error: "Missing 'ips' array in JSON body" }, 400);
    if (body.ips.length > MAX_BULK_RAW_ITEMS) {
      return jsonResp({ error: `Too many items in 'ips' (${body.ips.length}); maximum is ${MAX_BULK_RAW_ITEMS} raw (${MAX_BULK_IPS} unique)` }, 400);
    }
    rawIps = body.ips.map(x => String(x || "").trim()).filter(Boolean);
    if (body.vpn) includeVpn = true;
    if (body.res) includeRes = true;
  } else {
    rawIps = (url.searchParams.get("ips") || "").split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
    if (rawIps.length > MAX_BULK_RAW_ITEMS) {
      return jsonResp({ error: `Too many items in 'ips' (${rawIps.length}); maximum is ${MAX_BULK_RAW_ITEMS} raw (${MAX_BULK_IPS} unique)` }, 400);
    }
  }
  const uniq = [...new Set(rawIps)];
  if (!uniq.length) return jsonResp({ error: "Provide at least one IP via ?ips=1.1.1.1,8.8.8.8 or POST JSON { ips: [...] }" }, 400);
  if (uniq.length > MAX_BULK_IPS) return jsonResp({ error: `Too many IPs (${uniq.length}); maximum is ${MAX_BULK_IPS}` }, 400);

  const parsedInputs = uniq.map(ip => parseLookupIp(ip) || { rawIp: ip, error: "Invalid IPv4 or IPv6 address" });
  const outcome = await runBatchLookup(parsedInputs, includeVpn, includeRes, upstream);
  if (outcome.status !== 200) return jsonResp(outcome.payload, outcome.status, 0);

  const body = { count: outcome.results.length, results: outcome.results };
  if (outcome.failedLists.length) body.failed_lists = outcome.failedLists;
  const maxAge = (request.method === "POST" || outcome.failedLists.length) ? 0 : 120;
  return jsonResp(body, 200, maxAge);
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: { ...CORS_HEADERS, "Access-Control-Max-Age": "86400", ...SECURITY_HEADERS },
      });
    }
    const upstream = (env && env.UPSTREAM_BASE) || DEFAULT_UPSTREAM;
    const url = new URL(request.url);
    const path = trimTrailingSlashes(url.pathname);
    const isHead = request.method === "HEAD";

    if (request.method === "POST" && path === "/v1/lookup/bulk") {
      try { return await handleBulkLookup(request, url, upstream); }
      catch (err) {
        const status = err && err.status === 404 ? 404 : 502;
        if (status !== 404) console.error(JSON.stringify({ event: "worker_error", path, error: String(err && err.message || err) }));
        return jsonResp({ error: status === 404 ? "Resource not found" : "Upstream request failed" }, status, 0);
      }
    }
    if (request.method !== "GET" && !isHead) {
      const allow = path === "/v1/lookup/bulk" ? "GET, POST, HEAD, OPTIONS" : "GET, HEAD, OPTIONS";
      return jsonResp({ error: "Method not allowed" }, 405, 0, { Allow: allow });
    }

    const wrapHead = (resp) => isHead ? new Response(null, { status: resp.status, headers: resp.headers }) : resp;

    if (path === "/" || path === "/v1") {
      return wrapHead(jsonResp({
        service: "ErRoR7/ip-lists Lookup & Dynamic Custom List API",
        upstream,
        endpoints: [
          "GET /v1/custom?family=ipv4|ipv6&lists=list1,country:CN,vpn:mullvad,asn:13335[&intersect=country:US][&excl=1.2.3.4/32,vpn:airvpn][&min_prefix=16&max_prefix=24&limit=50000&limit_sort=broadest][&stats=1][&fmt=txt|mikrotik|nftables|ipset|nginx|htaccess|cisco|juniper|cloudflare|paloalto|pfsense|stix|misp][&bare=1|0][&posture=block|allow][&name=my_list]",
          "GET /v1/lookup/:ip[?vpn=1&res=1]",
          "GET /v1/lookup/bulk?ips=1.1.1.1,23.130.104.129[&vpn=1&res=1]",
          "POST /v1/lookup/bulk  (JSON: { \"ips\": [...], \"vpn\": true, \"res\": false })",
          "GET /v1/vpn",
          "GET /v1/vpn/:slug?family=ipv4|ipv6",
          "GET /v1/country",
          "GET /v1/country/:cc?family=ipv4|ipv6",
        ],
      }));
    }

    try {
      if (path === "/v1/custom") {
        return await handleCustomList(request, url, upstream, ctx);
      }
      if (path === "/v1/lookup/bulk") {
        return wrapHead(await handleBulkLookup(request, url, upstream));
      }
      if (path === "/v1/vpn") {
        const txt = await fetchCachedText(upstream, "lists/vpn_intel/providers/index.json", "VPN provider index");
        return wrapHead(new Response(txt, { status: 200, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "public, max-age=300", ...SECURITY_HEADERS, ...CORS_HEADERS } }));
      }
      if (path.startsWith("/v1/vpn/")) {
        const decoded = safeDecode(path.slice("/v1/vpn/".length));
        if (decoded === null) return wrapHead(jsonResp({ error: "Malformed URL encoding" }, 400));
        const slug = decoded.toLowerCase();
        if (!/^[a-z0-9_]{1,48}$/.test(slug)) return wrapHead(jsonResp({ error: "Invalid provider slug" }, 400));
        const fam = url.searchParams.get("family") === "ipv6" ? "ipv6" : "ipv4";
        const txt = await fetchCachedText(upstream, `lists/vpn_intel/providers/${slug}_${fam}.txt`, `VPN provider '${slug}'`);
        return wrapHead(new Response(txt, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=300", ...SECURITY_HEADERS, ...CORS_HEADERS } }));
      }
      if (path === "/v1/country") {
        const txt = await fetchCachedText(upstream, "lists/countries/index.json", "Country index");
        return wrapHead(new Response(txt, { status: 200, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "public, max-age=3600", ...SECURITY_HEADERS, ...CORS_HEADERS } }));
      }
      if (path.startsWith("/v1/country/")) {
        const decoded = safeDecode(path.slice("/v1/country/".length));
        if (decoded === null) return wrapHead(jsonResp({ error: "Malformed URL encoding" }, 400));
        const cc = decoded.toLowerCase();
        if (!/^[a-z]{2}$/.test(cc)) return wrapHead(jsonResp({ error: "Expected ISO-2 country code (e.g. US)" }, 400));
        const fam = url.searchParams.get("family") === "ipv6" ? "ipv6" : "ipv4";
        const txt = await fetchCachedText(upstream, `lists/countries/${cc}_${fam}.txt`, `Country '${cc.toUpperCase()}'`);
        return wrapHead(new Response(txt, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=3600", ...SECURITY_HEADERS, ...CORS_HEADERS } }));
      }
      if (path.startsWith("/v1/lookup/")) {
        const decoded = safeDecode(path.slice("/v1/lookup/".length));
        if (decoded === null) return wrapHead(jsonResp({ error: "Malformed URL encoding" }, 400));
        const rawIp = decoded.trim();
        const parsed = parseLookupIp(rawIp);
        if (!parsed) return wrapHead(jsonResp({ error: "Invalid IPv4 or IPv6 address" }, 400));
        const outcome = await runBatchLookup(
          [parsed],
          url.searchParams.get("vpn") === "1",
          url.searchParams.get("res") === "1",
          upstream,
        );
        if (outcome.status !== 200) return wrapHead(jsonResp(outcome.payload, outcome.status, 0));
        const res = outcome.results[0];
        if (outcome.failedLists.length) res.failed_lists = outcome.failedLists;
        return wrapHead(jsonResp(res, 200, outcome.failedLists.length ? 0 : 300));
      }
      return wrapHead(jsonResp({ error: "Not found" }, 404));
    } catch (err) {
      const status = err && err.status === 404 ? 404 : 502;
      if (status !== 404) console.error(JSON.stringify({ event: "worker_error", path, error: String(err && err.message || err) }));
      return wrapHead(jsonResp({ error: status === 404 ? String(err.message || "Resource not found") : "Upstream request failed" }, status, 0));
    }
  },
};
