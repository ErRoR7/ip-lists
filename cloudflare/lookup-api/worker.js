/**
 * cloudflare/lookup-api/worker.js
 * Zero-cost Cloudflare Worker API backed by ErRoR7/ip-lists GitHub Pages.
 *
 * Endpoints:
 *   GET /                       — API index & usage
 *   GET /v1/custom              — Dynamic auto-updating custom merged/collapsed/carved-out list
 *                                 (?family=ipv4|ipv6&lists=a,b,country:CN,vpn:mullvad&excl=...&fmt=txt&bare=1&posture=block&name=...)
 *   GET /v1/lookup/:ip          — Check an IPv4/IPv6 against published lists + VPN attribution
 *   GET /v1/vpn                 — Per-provider VPN manifest (providers/index.json)
 *   GET /v1/vpn/:slug           — Per-provider IPv4/IPv6 list (?family=ipv6)
 *   GET /v1/country             — Country GeoIP manifest (countries/index.json)
 *   GET /v1/country/:cc         — Per-country CIDR list (?family=ipv6)
 */

const DEFAULT_UPSTREAM = "https://error7.github.io/ip-lists";
const EDGE_TTL_SECONDS = 900; // 15 min cache (lists refresh every 3h)
const MAX_CUSTOM_LISTS = 20;
const MAX_CUSTOM_EXCL = 100;

const VALID_FORMATS = new Set([
  "txt", "mikrotik", "nftables", "ipset", "nginx", "htaccess",
  "cisco", "juniper", "cloudflare", "paloalto", "pfsense", "stix", "misp",
]);

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, If-None-Match",
  "Access-Control-Expose-Headers": "ETag, X-IP-Lists-Count, X-IP-Lists-Family, X-IP-Lists-Sources, X-Cache",
};

function jsonResp(data, status = 200, maxAge = 300) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": `public, max-age=${maxAge}`,
      ...CORS_HEADERS,
    },
  });
}

async function fetchCachedText(base, rel) {
  const url = `${base.replace(/\/+$/, "")}/${rel.replace(/^\/+/, "")}`;
  const resp = await fetch(url, { cf: { cacheTtl: EDGE_TTL_SECONDS, cacheEverything: true } });
  if (!resp.ok) throw new Error(`Upstream ${rel} returned HTTP ${resp.status}`);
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
  const ipStr = slash >= 0 ? raw.slice(0, slash) : raw;
  const base = ipv4ToInt(ipStr);
  if (base === null) return null;
  const plen = slash >= 0 ? Number(raw.slice(slash + 1)) : 32;
  if (!Number.isInteger(plen) || plen < 0 || plen > 32) return null;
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

function summarizeRangeV4(start, end, bareSingle, out) {
  let cur = start;
  while (cur <= end) {
    // Largest power-of-2 block aligned at cur
    let size = cur === 0 ? 4294967296 : ((cur >>> 0) & (-(cur >>> 0))) >>> 0;
    const rem = end - cur + 1;
    while (size > rem) size /= 2;
    const plen = 32 - Math.round(Math.log2(size));
    const ip = intToIpv4(cur);
    out.push(bareSingle && plen === 32 ? ip : `${ip}/${plen}`);
    cur += size;
  }
}

function ipv6ToBigInt(ip) {
  const parts = ip.toLowerCase().split("::");
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":").filter(Boolean) : [];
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
  const ipStr = slash >= 0 ? raw.slice(0, slash) : raw;
  const base = ipv6ToBigInt(ipStr);
  if (base === null) return null;
  const plen = slash >= 0 ? Number(raw.slice(slash + 1)) : 128;
  if (!Number.isInteger(plen) || plen < 0 || plen > 128) return null;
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

function summarizeRangeV6(start, end, bareSingle, out) {
  let cur = start;
  while (cur <= end) {
    let shift = 0n;
    while (shift < 128n && ((cur & (1n << shift)) === 0n) && (cur + (1n << (shift + 1n)) - 1n <= end)) {
      shift++;
    }
    const plen = 128 - Number(shift);
    const ip = bigIntToIpv6(cur);
    out.push(bareSingle && plen === 128 ? ip : `${ip}/${plen}`);
    cur += (1n << shift);
  }
}

function cidrContainsV4(cidr, targetInt) {
  const pair = parseCidrV4(cidr);
  return pair !== null && targetInt >= pair[0] && targetInt <= pair[1];
}

function cidrContainsV6(cidr, targetBig) {
  const [ipStr, plenStr] = cidr.split("/");
  const base = ipv6ToBigInt(ipStr);
  if (base === null) return false;
  const plen = plenStr === undefined ? 128 : Number(plenStr);
  if (!Number.isInteger(plen) || plen < 0 || plen > 128) return false;
  if (plen === 0) return true;
  const shift = BigInt(128 - plen);
  return (base >> shift) === (targetBig >> shift);
}

function listContainsIp(text, isV6, target) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const s = lines[i].trim();
    if (!s || s[0] === "#") continue;
    if (isV6 ? cidrContainsV6(s, target) : cidrContainsV4(s, target)) return true;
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

function formatCustomOutput(cidrs, isV6, fmt, postureMode = "block", customName = "") {
  const fam = isV6 ? "v6" : "v4";
  const listName = (customName && /^[a-zA-Z0-9_-]{1,40}$/.test(customName)) ? customName : `ip_lists_${fam}`;
  const isAllow = postureMode === "allow";
  if (fmt === "mikrotik") {
    const prefix = isV6 ? "/ipv6 firewall address-list" : "/ip firewall address-list";
    return { mime: "text/plain; charset=utf-8", text: `${prefix}\n` + (cidrs.length ? cidrs.map(c => `add list=${listName} address=${c}`).join("\n") + "\n" : "") };
  }
  if (fmt === "nftables") {
    const t = isV6 ? "ipv6_addr" : "ipv4_addr";
    const body = cidrs.length ? `\n  ${cidrs.join(",\n  ")}\n` : "";
    return { mime: "text/plain; charset=utf-8", text: `define ${listName} = {${body}}\n# Usage: set ${listName} { type ${t}; flags interval; elements = $${listName}; }\n` };
  }
  if (fmt === "ipset") {
    const inetFam = isV6 ? "inet6" : "inet";
    return {
      mime: "text/plain; charset=utf-8",
      text: `create ${listName} hash:net family ${inetFam} maxelem ${Math.max(65536, cidrs.length + 1024)} -exist\n` +
        (cidrs.length ? cidrs.map(c => `add ${listName} ${c} -exist`).join("\n") + "\n" : ""),
    };
  }
  if (fmt === "nginx") {
    const dir = isAllow ? "allow" : "deny";
    const hdr = isAllow ? "# Posture: ALLOWLIST — include inside http/server/location block\n" : "# Posture: BLOCKLIST — include inside http/server/location block\n";
    return { mime: "text/plain; charset=utf-8", text: hdr + (cidrs.length ? cidrs.map(c => `${dir} ${c};`).join("\n") + "\n" : "") };
  }
  if (fmt === "htaccess") {
    if (isAllow) {
      return { mime: "text/plain; charset=utf-8", text: `# Posture: ALLOWLIST\n<RequireAny>\n` + (cidrs.length ? cidrs.map(c => `  Require ip ${c}`).join("\n") + "\n" : "") + `</RequireAny>\n` };
    }
    return { mime: "text/plain; charset=utf-8", text: `# Posture: BLOCKLIST\n<RequireAll>\n  Require all granted\n` + (cidrs.length ? cidrs.map(c => `  Require not ip ${c}`).join("\n") + "\n" : "") + `</RequireAll>\n` };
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
    const names = cidrs.map((_, i) => `ipl_${fam}_${i + 1}`);
    const lines = cidrs.map((c, i) => `set address ${names[i]} ip-netmask ${c}`);
    for (let i = 0; i < names.length; i += 250) {
      lines.push(`set address-group ${listName} static [ ${names.slice(i, i + 250).join(" ")} ]`);
    }
    return { mime: "text/plain; charset=utf-8", text: hdr + lines.join("\n") + "\n" };
  }
  if (fmt === "pfsense") {
    const xml = [
      `<?xml version="1.0" encoding="UTF-8"?>`,
      `<!-- pfSense Aliases XML: paste the <alias> node into config.xml -->`,
      `<aliases>`,
      `  <alias>`,
      `    <name>${escXml(listName)}</name>`,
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
    const nowIso = new Date().toISOString();
    const identityId = `identity--${crypto.randomUUID()}`;
    const bundleId = `bundle--${crypto.randomUUID()}`;
    const obsKey = isV6 ? "ipv6-addr" : "ipv4-addr";
    const indType = isAllow ? "benign" : "malicious-activity";
    const famLabel = isV6 ? "ipv6" : "ipv4";
    const objs = [
      JSON.stringify({ type: "identity", spec_version: "2.1", id: identityId, created: nowIso, modified: nowIso, name: "ErRoR7/ip-lists", identity_class: "organization" }),
    ];
    for (const c of cidrs) {
      objs.push(JSON.stringify({
        type: "indicator", spec_version: "2.1", id: `indicator--${crypto.randomUUID()}`,
        created: nowIso, modified: nowIso, created_by_ref: identityId,
        name: `${famLabel.toUpperCase()} ${postureMode}: ${c}`,
        pattern: `[${obsKey}:value = '${c}']`, pattern_type: "stix", valid_from: nowIso,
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

function resolveSourceRel(token, family) {
  const s = String(token || "").trim();
  if (!s) return null;
  if (s.toLowerCase().startsWith("country:")) {
    const cc = s.slice(8).trim().toLowerCase();
    if (!/^[a-z]{2}$/.test(cc)) return null;
    return `lists/countries/${cc}_${family}.txt`;
  }
  if (s.toLowerCase().startsWith("vpn:")) {
    const slug = s.slice(4).trim().toLowerCase();
    if (!/^[a-z0-9_]{1,48}$/.test(slug)) return null;
    return `lists/vpn_intel/providers/${slug}_${family}.txt`;
  }
  if (/^[a-z0-9_]{2,64}$/.test(s)) {
    return family === "ipv6" ? `lists/ipv6/${s}.txt` : `lists/${s}.txt`;
  }
  return null;
}

async function computeSha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}

const DEFAULT_LOOKUP_V4 = [
  "block_strict_perimeter_ipv4",
  "malware_threats_ipv4",
  "internet_scanners_ipv4",
  "ultimate_vpn_ipv4",
  "tor_exit_nodes_ipv4",
  "bad_bots_ipv4",
  "good_bots_ipv4",
  "ai_bots_ipv4",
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
  "good_bots_ipv6",
  "ai_bots_ipv6",
  "dc_tier1_high_credibility_ipv6",
  "dc_tier2_medium_questionable_ipv6",
  "dc_tier3_low_reputability_ipv6",
];

async function handleCustomList(request, url, upstream, ctx) {
  const family = url.searchParams.get("family") === "ipv6" ? "ipv6" : "ipv4";
  const isV6 = family === "ipv6";
  const rawLists = (url.searchParams.get("lists") || "").split(",").map(s => s.trim()).filter(Boolean);
  const listTokens = [...new Set(rawLists)].sort();
  if (!listTokens.length) {
    return jsonResp({ error: "Missing required 'lists' query parameter (e.g. ?lists=malware_threats_ipv4,tor_exit_nodes_ipv4,country:CN,vpn:mullvad)" }, 400);
  }
  if (listTokens.length > MAX_CUSTOM_LISTS) {
    return jsonResp({ error: `Too many lists (${listTokens.length}); maximum is ${MAX_CUSTOM_LISTS}` }, 400);
  }

  const fmtRaw = (url.searchParams.get("fmt") || "txt").toLowerCase();
  if (!VALID_FORMATS.has(fmtRaw)) {
    return jsonResp({ error: `Invalid fmt '${fmtRaw}'. Valid: ${[...VALID_FORMATS].join(", ")}` }, 400);
  }
  const bareParam = (url.searchParams.get("bare") || "1").toLowerCase();
  const bareSingle = fmtRaw === "txt" && !(bareParam === "0" || bareParam === "false");
  const posture = url.searchParams.get("posture") === "allow" ? "allow" : "block";
  const customName = (url.searchParams.get("name") || "").trim();
  const rawExcl = (url.searchParams.get("excl") || "").split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
  const exclTokens = [...new Set(rawExcl)].sort();
  if (exclTokens.length > MAX_CUSTOM_EXCL) {
    return jsonResp({ error: `Too many exclusions (${exclTokens.length}); maximum is ${MAX_CUSTOM_EXCL}` }, 400);
  }

  const listRels = [];
  for (const tok of listTokens) {
    const rel = resolveSourceRel(tok, family);
    if (!rel) return jsonResp({ error: `Invalid list token: '${tok}'` }, 400);
    listRels.push({ tok, rel });
  }

  // Canonical edge cache key (so parameter order never splits cache)
  const canonUrl = new URL(url.origin + "/v1/custom");
  canonUrl.searchParams.set("family", family);
  canonUrl.searchParams.set("lists", listTokens.join(","));
  canonUrl.searchParams.set("fmt", fmtRaw);
  canonUrl.searchParams.set("bare", bareSingle ? "1" : "0");
  canonUrl.searchParams.set("posture", posture);
  if (customName && /^[a-zA-Z0-9_-]{1,40}$/.test(customName)) canonUrl.searchParams.set("name", customName);
  if (exclTokens.length) canonUrl.searchParams.set("excl", exclTokens.join(","));

  const cache = typeof caches !== "undefined" ? caches.default : null;
  const cacheReq = new Request(canonUrl.toString(), { method: "GET" });
  if (cache) {
    const cached = await cache.match(cacheReq);
    if (cached) {
      const etag = cached.headers.get("ETag");
      if (etag && request.headers.get("If-None-Match") === etag) {
        return new Response(null, { status: 304, headers: { ETag: etag, "Cache-Control": `public, max-age=${EDGE_TTL_SECONDS}`, "X-Cache": "HIT", ...CORS_HEADERS } });
      }
      const headers = new Headers(cached.headers);
      headers.set("X-Cache", "HIT");
      return new Response(request.method === "HEAD" ? null : cached.body, { status: cached.status, headers });
    }
  }

  // Parse exclusions: supports both bare IPs/CIDRs and named list/country/VPN tokens!
  const exclCidrs = [];
  const exclSourceRels = [];
  for (const tok of exclTokens) {
    const cidrPair = isV6 ? parseCidrV6(tok) : parseCidrV4(tok);
    if (cidrPair) {
      exclCidrs.push(cidrPair);
    } else {
      const rel = resolveSourceRel(tok, family);
      if (rel) exclSourceRels.push(rel);
      // Silently ignore wrong-family IPs (matches dashboard behavior)
    }
  }

  // Fetch all included and excluded source files concurrently (edge-cached per file)
  const [incTexts, exclTexts] = await Promise.all([
    Promise.all(listRels.map(x => fetchCachedText(upstream, x.rel))),
    Promise.all(exclSourceRels.map(rel => fetchCachedText(upstream, rel))),
  ]);

  const intervals = [];
  for (const txt of incTexts) {
    const lines = txt.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const s = lines[i].trim();
      if (!s || s[0] === "#") continue;
      const p = isV6 ? parseCidrV6(s) : parseCidrV4(s);
      if (p) intervals.push(p);
    }
  }

  for (const txt of exclTexts) {
    const lines = txt.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const s = lines[i].trim();
      if (!s || s[0] === "#") continue;
      const p = isV6 ? parseCidrV6(s) : parseCidrV4(s);
      if (p) exclCidrs.push(p);
    }
  }

  let finalIntervals;
  const cidrs = [];
  if (isV6) {
    const merged = collapseV6(intervals);
    const exclMerged = exclCidrs.length ? collapseV6(exclCidrs) : [];
    finalIntervals = exclMerged.length ? subtractV6(merged, exclMerged) : merged;
    for (const [s, e] of finalIntervals) summarizeRangeV6(s, e, bareSingle, cidrs);
  } else {
    const merged = collapseV4(intervals);
    const exclMerged = exclCidrs.length ? collapseV4(exclCidrs) : [];
    finalIntervals = exclMerged.length ? subtractV4(merged, exclMerged) : merged;
    for (let i = 0; i < finalIntervals.length; i++) {
      summarizeRangeV4(finalIntervals[i][0], finalIntervals[i][1], bareSingle, cidrs);
    }
  }

  const formatted = formatCustomOutput(cidrs, isV6, fmtRaw, posture, customName);
  const etag = `"${(await computeSha256Hex(formatted.text)).slice(0, 32)}"`;

  const headers = {
    "Content-Type": formatted.mime,
    "Cache-Control": `public, max-age=${EDGE_TTL_SECONDS}`,
    ETag: etag,
    "X-IP-Lists-Count": String(cidrs.length),
    "X-IP-Lists-Family": family,
    "X-IP-Lists-Sources": listTokens.join(","),
    "X-Cache": "MISS",
    ...CORS_HEADERS,
  };

  const fullResp = new Response(formatted.text, { status: 200, headers });
  if (cache && ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(cache.put(cacheReq, fullResp.clone()));
  }

  if (request.headers.get("If-None-Match") === etag) {
    return new Response(null, { status: 304, headers });
  }
  return request.method === "HEAD" ? new Response(null, { status: 200, headers }) : fullResp;
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
    if (request.method !== "GET" && request.method !== "HEAD") return jsonResp({ error: "Method not allowed" }, 405);

    const upstream = (env && env.UPSTREAM_BASE) || DEFAULT_UPSTREAM;
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (path === "/" || path === "/v1") {
      return jsonResp({
        service: "ErRoR7/ip-lists Lookup & Dynamic Custom List API",
        upstream,
        endpoints: [
          "GET /v1/custom?family=ipv4|ipv6&lists=list1,country:CN,vpn:mullvad[&excl=1.2.3.4/32,country:US][&fmt=txt|mikrotik|nftables|ipset|nginx|htaccess|cisco|juniper|cloudflare|paloalto|pfsense|stix|misp][&bare=1|0][&posture=block|allow][&name=my_list]",
          "GET /v1/lookup/:ip",
          "GET /v1/vpn",
          "GET /v1/vpn/:slug?family=ipv4|ipv6",
          "GET /v1/country",
          "GET /v1/country/:cc?family=ipv4|ipv6",
        ],
      });
    }

    try {
      if (path === "/v1/custom") {
        return await handleCustomList(request, url, upstream, ctx);
      }
      if (path === "/v1/vpn") {
        const txt = await fetchCachedText(upstream, "lists/vpn_intel/providers/index.json");
        return new Response(txt, { status: 200, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "public, max-age=300", ...CORS_HEADERS } });
      }
      if (path.startsWith("/v1/vpn/")) {
        const slug = decodeURIComponent(path.slice("/v1/vpn/".length)).toLowerCase().replace(/[^a-z0-9_]/g, "");
        const fam = url.searchParams.get("family") === "ipv6" ? "ipv6" : "ipv4";
        if (!slug) return jsonResp({ error: "Invalid provider slug" }, 400);
        const txt = await fetchCachedText(upstream, `lists/vpn_intel/providers/${slug}_${fam}.txt`);
        return new Response(txt, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=300", ...CORS_HEADERS } });
      }
      if (path === "/v1/country") {
        const txt = await fetchCachedText(upstream, "lists/countries/index.json");
        return new Response(txt, { status: 200, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "public, max-age=3600", ...CORS_HEADERS } });
      }
      if (path.startsWith("/v1/country/")) {
        const cc = decodeURIComponent(path.slice("/v1/country/".length)).toLowerCase();
        const fam = url.searchParams.get("family") === "ipv6" ? "ipv6" : "ipv4";
        if (!/^[a-z]{2}$/.test(cc)) return jsonResp({ error: "Expected ISO-2 country code (e.g. US)" }, 400);
        const txt = await fetchCachedText(upstream, `lists/countries/${cc}_${fam}.txt`);
        return new Response(txt, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=3600", ...CORS_HEADERS } });
      }
      if (path.startsWith("/v1/lookup/")) {
        const rawIp = decodeURIComponent(path.slice("/v1/lookup/".length)).trim();
        const v4Int = ipv4ToInt(rawIp);
        const v6Big = v4Int === null ? ipv6ToBigInt(rawIp) : null;
        if (v4Int === null && v6Big === null) return jsonResp({ error: "Invalid IPv4 or IPv6 address" }, 400);
        const isV6 = v6Big !== null;
        const target = isV6 ? v6Big : v4Int;
        const listKeys = isV6 ? DEFAULT_LOOKUP_V6 : DEFAULT_LOOKUP_V4;

        const results = await Promise.all(listKeys.map(async (k) => {
          const rel = isV6 ? `lists/ipv6/${k}.txt` : `lists/${k}.txt`;
          try {
            const txt = await fetchCachedText(upstream, rel);
            return listContainsIp(txt, isV6, target) ? k : null;
          } catch {
            return null;
          }
        }));
        const matched = results.filter(Boolean);

        const vpnMatches = [];
        if (matched.some(k => k.includes("vpn")) || url.searchParams.get("vpn") === "1") {
          try {
            const csvTxt = await fetchCachedText(upstream, "lists/vpn_intel/all_hosts.csv");
            const lines = csvTxt.split(/\r?\n/);
            const hdr = parseCsvRow(lines[0] || "");
            const idx = Object.fromEntries(hdr.map((h, i) => [h, i]));
            for (let i = 1; i < lines.length; i++) {
              if (!lines[i].includes(rawIp)) continue;
              const cols = parseCsvRow(lines[i]);
              if (cols[idx.ip] === rawIp) {
                vpnMatches.push({
                  provider: cols[idx.provider] || "",
                  hostname: cols[idx.hostname] || "",
                  asn: cols[idx.asn] || "",
                  as_org: cols[idx.as_org] || "",
                  country: cols[idx.country] || "",
                  city: cols[idx.city] || "",
                  protocols: cols[idx.protocols] || "",
                });
              }
            }
          } catch {}
        }

        return jsonResp({
          ip: rawIp,
          family: isV6 ? "ipv6" : "ipv4",
          matched_lists: matched,
          vpn_attribution: vpnMatches,
        });
      }
      return jsonResp({ error: "Not found" }, 404);
    } catch (err) {
      console.error(JSON.stringify({ event: "worker_error", path, error: String(err && err.message || err) }));
      return jsonResp({ error: String(err && err.message || err) }, 502, 10);
    }
  },
};
