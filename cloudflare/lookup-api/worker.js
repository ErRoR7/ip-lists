/**
 * cloudflare/lookup-api/worker.js
 * Zero-cost Cloudflare Worker lookup API backed by ErRoR7/ip-lists GitHub Pages.
 *
 * Endpoints:
 *   GET /                       — API index & usage
 *   GET /v1/lookup/:ip          — Check an IPv4/IPv6 against published lists + VPN attribution
 *   GET /v1/vpn                 — Per-provider VPN manifest (providers/index.json)
 *   GET /v1/vpn/:slug           — Per-provider IPv4/IPv6 list (?family=ipv6)
 *   GET /v1/country             — Country GeoIP manifest (countries/index.json)
 *   GET /v1/country/:cc         — Per-country CIDR list (?family=ipv6)
 */

const DEFAULT_UPSTREAM = "https://error7.github.io/ip-lists";
const EDGE_TTL_SECONDS = 900; // 15 min cache (lists refresh every 3h)

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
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

function ipv4ToInt(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const v = Number(p);
    if (v < 0 || v > 255) return null;
    n = n * 256 + v;
  }
  return n;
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

function cidrContainsV4(cidr, targetInt) {
  const [ipStr, plenStr] = cidr.split("/");
  const base = ipv4ToInt(ipStr);
  if (base === null) return false;
  const plen = plenStr === undefined ? 32 : Number(plenStr);
  if (!Number.isInteger(plen) || plen < 0 || plen > 32) return false;
  if (plen === 0) return true;
  const size = Math.pow(2, 32 - plen);
  const net = Math.floor(base / size) * size;
  return targetInt >= net && targetInt < net + size;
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

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
    if (request.method !== "GET" && request.method !== "HEAD") return jsonResp({ error: "Method not allowed" }, 405);

    const upstream = (env && env.UPSTREAM_BASE) || DEFAULT_UPSTREAM;
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (path === "/" || path === "/v1") {
      return jsonResp({
        service: "ErRoR7/ip-lists Lookup API",
        upstream,
        endpoints: [
          "GET /v1/lookup/:ip",
          "GET /v1/vpn",
          "GET /v1/vpn/:slug?family=ipv4|ipv6",
          "GET /v1/country",
          "GET /v1/country/:cc?family=ipv4|ipv6",
        ],
      });
    }

    try {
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

        // Optional VPN provider attribution when matched or requested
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
