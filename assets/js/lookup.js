// --- Fast Cached O(log n) IPv4 & IPv6 IP / CIDR Lookup ---
const LOOKUP_CACHE = new Map(); // file -> Array<[startBigInt, endBigInt, cidrString]>

const BOGONS_V4_RANGES = [
  "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16",
  "172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.88.99.0/24","192.168.0.0/16",
  "198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/3"
].map(c => [...parseCIDR(c, false), c]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

const BOGONS_V6_RANGES = [
  "::/128","::1/128","::ffff:0:0/96","64:ff9b::/96","100::/64",
  "2001:10::/28","2001:db8::/32","fc00::/7","fe80::/10","ff00::/8"
].map(c => [...parseCIDR(c, true), c]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

function isValidIPv4Octets(str) {
  const parts = str.split(".");
  if (parts.length !== 4) return false;
  for (const p of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(p)) return false;
    const n = Number(p);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function validateAndParseQuery(raw) {
  let s = (raw || "").trim();
  if (!s) return null;

  // If a full http(s):// URL is pasted, extract the host/authority so paths
  // like "/24" are never misinterpreted as CIDR prefix lengths.
  if (/^https?:\/\//i.test(s)) {
    s = s.replace(/^https?:\/\//i, "").split(/[/?#]/)[0];
    const at = s.lastIndexOf("@");
    if (at !== -1) s = s.slice(at + 1);
    if (!s) return null;
  }

  // Strictly handle [IPv6] or [IPv6]:port
  if (s.startsWith("[")) {
    const bm = s.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
    if (!bm) return null;
    if (bm[2] !== undefined) {
      const port = Number(bm[2]);
      if (port < 1 || port > 65535 || /^0/.test(bm[2])) return null;
    }
    s = bm[1];
  } else if (!s.includes("/")) {
    // Strip IPv4:port strictly only when the port is a valid integer 1..65535
    const pm = s.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
    if (pm) {
      const port = Number(pm[2]);
      if (port < 1 || port > 65535 || /^0/.test(pm[2])) return null;
      s = pm[1];
    } else if ((s.match(/:/g) || []).length === 1) {
      // Single colon that isn't a valid IPv4:port (e.g. "1.2.3.4:abc")
      return null;
    }
  }

  let ipPart = s;
  let pl = null;
  if (s.includes("/")) {
    const pieces = s.split("/");
    if (pieces.length !== 2) return null;
    const plRaw = pieces[1].trim();
    if (!/^(?:0|[1-9]\d{0,2})$/.test(plRaw)) return null;
    ipPart = pieces[0].trim();
    pl = parseInt(plRaw, 10);
  }

  if (ipPart.includes(":")) {
    let parsePart = ipPart;
    // Strip optional RFC 4007 zone ID (e.g. fe80::1%eth0) on single addresses
    if (pl === null && parsePart.includes("%")) {
      const zm = parsePart.match(/^([^%]+)%[A-Za-z0-9._-]+$/);
      if (!zm) return null;
      parsePart = zm[1];
      ipPart = parsePart;
    }
    // Support RFC 4291 dotted-quad IPv4-embedded IPv6 (e.g. ::ffff:192.0.2.128)
    if (parsePart.includes(".")) {
      const lastColon = parsePart.lastIndexOf(":");
      if (lastColon === -1) return null;
      const v4Tail = parsePart.slice(lastColon + 1);
      if (!isValidIPv4Octets(v4Tail)) return null;
      const octs = v4Tail.split(".").map(Number);
      const hiHex = ((octs[0] << 8) | octs[1]).toString(16);
      const loHex = ((octs[2] << 8) | octs[3]).toString(16);
      parsePart = parsePart.slice(0, lastColon + 1) + `${hiHex}:${loHex}`;
    }
    if (!/^[0-9a-fA-F:]+$/.test(parsePart)) return null;
    const dbl = parsePart.split("::");
    if (dbl.length > 2) return null;
    const left = dbl[0] ? dbl[0].split(":") : [];
    const right = dbl.length === 2 && dbl[1] ? dbl[1].split(":") : [];
    if (dbl.length === 1 && left.length !== 8) return null;
    if (dbl.length === 2 && left.length + right.length >= 8) return null;
    if ([...left, ...right].some(g => g.length < 1 || g.length > 4)) return null;
    if (pl !== null && (pl < 0 || pl > 128)) return null;
    const [start, end] = parseCIDR(pl !== null ? `${parsePart}/${pl}` : parsePart, true);
    return { isV6: true, query: pl !== null ? `${ipPart}/${pl}` : ipPart, isCidr: pl !== null && pl < 128, start, end };
  }

  if (!isValidIPv4Octets(ipPart)) return null;
  if (pl !== null && (pl < 0 || pl > 32)) return null;
  const [start, end] = parseCIDR(pl !== null ? `${ipPart}/${pl}` : ipPart, false);
  return { isV6: false, query: pl !== null ? `${ipPart}/${pl}` : ipPart, isCidr: pl !== null && pl < 32, start, end };
}

// Find all [start, end, cidr] entries in sorted non-overlapping `ranges` that overlap [qStart, qEnd]
function findOverlappingRanges(ranges, qStart, qEnd, limit = 5) {
  let lo = 0, hi = ranges.length - 1, first = ranges.length;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (ranges[mid][1] >= qStart) {
      first = mid;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  const hits = [];
  for (let i = first; i < ranges.length && ranges[i][0] <= qEnd; i++) {
    hits.push(ranges[i]);
    if (hits.length >= limit) break;
  }
  return hits;
}

function fmtRangeDetail([s, e, cidr], isV6) {
  const startStr = isV6 ? fmtIPv6(s) : fmtIPv4(s);
  const endStr = isV6 ? fmtIPv6(e) : fmtIPv4(e);
  if (s === e) {
    return `<div><b>${escHtml(cidr)}</b></div><div class="muted-xs">Single host (1 IP)</div>`;
  }
  const count = e - s + 1n;
  let sizeStr;
  if (!isV6) {
    sizeStr = `${Number(count).toLocaleString()} IPs`;
  } else {
    const slash64s = count >> 64n;
    sizeStr = slash64s > 0n ? `${slash64s.toLocaleString()} /64s` : `${count.toLocaleString()} IPs`;
  }
  return `<div><b>${escHtml(cidr)}</b></div><div class="muted-xs">${escHtml(startStr)} – ${escHtml(endStr)} (${sizeStr})</div>`;
}

async function getIndexedList(file, isV6) {
  if (LOOKUP_CACHE.has(file)) return LOOKUP_CACHE.get(file);
  const resp = await fetch(`./lists/${file}`, { cache: "no-cache" });
  if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${file}`);
  const text = await resp.text();
  const ranges = [];
  for (const line of text.split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.startsWith("#")) continue;
    const [st, en] = parseCIDR(s, isV6);
    ranges.push([st, en, s]);
  }
  LOOKUP_CACHE.set(file, ranges);
  return ranges;
}

const PROVENANCE_CACHE = new Map();
let LAST_LOOKUP_CTX = null;

// Reuse parent list provenance for derived subsets (zero duplicate JSON in git)
const PROVENANCE_SOURCE_ALIAS = {
  malware_consensus_ipv4: "malware_threats_ipv4",
  unannounced_ranges_ipv4: "dc_tier3_low_reputability",
};

const PROVENANCE_OMITTED_LISTS = new Set([
  "residential_proxies_ipv4",
  "residential_proxies_top100k_ipv4",
]);

function _parseProvEntry(s, isV6) {
  const txt = String(s || "").trim();
  if (!txt) return null;
  const full = txt.includes("/") ? txt : `${txt}/${isV6 ? 128 : 32}`;
  try {
    const [st, en] = parseCIDR(full, isV6);
    return [st, en, txt];
  } catch {
    return null;
  }
}

async function fetchProvenanceIndex(relPath, field, isV6) {
  const cacheKey = `${relPath}:${field}`;
  if (PROVENANCE_CACHE.has(cacheKey)) return PROVENANCE_CACHE.get(cacheKey);
  const p = fetch(`./lists/provenance/${relPath}`, { cache: "no-cache" })
    .then(async r => {
      if (!r.ok) {
        PROVENANCE_CACHE.delete(cacheKey);
        return null;
      }
      const doc = await r.json();
      const mapObj = doc && typeof doc[field] === "object" && doc[field] ? doc[field] : null;
      if (!mapObj) {
        PROVENANCE_CACHE.delete(cacheKey);
        return null;
      }
      const indexed = new Map();
      for (const [name, list] of Object.entries(mapObj)) {
        if (!Array.isArray(list)) continue;
        const arr = [];
        for (const item of list) {
          const parsed = _parseProvEntry(item, isV6);
          if (parsed) arr.push(parsed);
        }
        arr.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
        if (arr.length) indexed.set(name, arr);
      }
      return indexed;
    })
    .catch(() => {
      PROVENANCE_CACHE.delete(cacheKey);
      return null;
    });
  PROVENANCE_CACHE.set(cacheKey, p);
  return p;
}

function _matchProvenanceIndex(indexed, qStart, qEnd) {
  if (!indexed) return [];
  const hits = [];
  for (const [name, ranges] of indexed.entries()) {
    const ov = findOverlappingRanges(ranges, qStart, qEnd, 3);
    if (ov.length) hits.push({ name, cidrs: ov.map(x => x[2]) });
  }
  hits.sort((a, b) => a.name.localeCompare(b.name));
  return hits;
}

function _formatTraceSourceBadge(srcName, cidrs, metaByName, extraCls = "") {
  const meta = metaByName.get(srcName);
  const href = meta ? safeUrl(meta.url) : null;
  const label = href
    ? `<a href="${escHtml(href)}" target="_blank" rel="noopener noreferrer" class="mono">${escHtml(srcName)} ↗</a>`
    : `<span class="mono">${escHtml(srcName)}</span>`;
  const cidrNote = cidrs && cidrs.length
    ? ` <span class="mono muted-xs">(${escHtml(cidrs.slice(0, 2).join(", "))}${cidrs.length > 2 ? ", …" : ""})</span>`
    : "";
  return `<span class="tag ${extraCls || "tag-neutral"}" style="margin:2px 4px 2px 0;font-weight:500;">${label}${cidrNote}</span>`;
}

async function buildLookupTraceHtml(listKey, ctx) {
  const metaByName = new Map();
  for (const s of (MANIFEST?.sources || [])) metaByName.set(s.name, s);
  for (const [name, fb] of Object.entries(FALLBACK_SOURCE_META || {})) {
    if (!metaByName.has(name)) metaByName.set(name, { name, ...fb });
  }
  for (const b of (BUILTIN_LIST_SOURCES[listKey] || [])) {
    if (!metaByName.has(b.name)) metaByName.set(b.name, b);
  }

  const sections = [];

  // 1. Bundle drill-down: show which underlying base lists actually matched
  const members = getBundleMembers(listKey);
  if (members && members.length) {
    const matchByKey = new Map(ctx.matches.map(m => [m.key, m]));
    const matchedMembers = members.filter(mk => matchByKey.has(mk));
    if (matchedMembers.length) {
      const chips = matchedMembers.map(mk => {
        const m = matchByKey.get(mk);
        const cidrs = m.hits.slice(0, 2).map(h => h[2]).join(", ");
        return `<span style="display:inline-flex;align-items:center;gap:4px;margin:2px 6px 2px 0;">
          <button type="button" class="tag tag-${m.info.posture}" style="cursor:pointer;" data-action="trace-lookup-source" data-key="${escHtml(mk)}" title="Trace upstream source for ${escHtml(m.info.label)}">${escHtml(m.info.label)} ▾</button>
          <span class="mono muted-xs">${escHtml(cidrs)}</span>
        </span>`;
      }).join("");
      sections.push(`<div><div class="muted-xs" style="margin-bottom:4px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;">Matched Member Base List${matchedMembers.length === 1 ? "" : "s"} (click to trace source)</div><div>${chips}</div></div>`);
    } else {
      sections.push(`<div class="muted-xs">Derived bundle of ${members.length} lists: ${members.map(mk => `<code>${escHtml(mk)}</code>`).join(", ")}.</div>`);
    }
    return `<div style="display:flex;flex-direction:column;gap:8px;">${sections.join("")}</div>`;
  }

  // 2. VPN provider + in-house curated/probe attribution (works immediately on live files)
  if (listKey === "ultimate_vpn_ipv4" || listKey === "ultimate_vpn_ipv6") {
    const isV6 = listKey === "ultimate_vpn_ipv6";
    const [provIdx, srcIdx, curatedHits, probeHits] = await Promise.all([
      fetchProvenanceIndex(`${listKey}_providers.json`, "providers", isV6),
      fetchProvenanceIndex(`${listKey}_sources.json`, "sources", isV6),
      getIndexedList(`vpn_intel/curated_live_new_${isV6 ? "ipv6" : "ipv4"}.txt`, isV6).then(r => findOverlappingRanges(r, ctx.start, ctx.end, 3)).catch(() => []),
      getIndexedList(`vpn_intel/probe_learned_${isV6 ? "ipv6" : "ipv4"}.txt`, isV6).then(r => findOverlappingRanges(r, ctx.start, ctx.end, 3)).catch(() => []),
    ]);

    const provMatches = _matchProvenanceIndex(provIdx, ctx.start, ctx.end);
    if (provMatches.length) {
      const pChips = provMatches.map(pm =>
        `<button type="button" class="tag tag-warn" style="cursor:pointer;margin:2px 4px 2px 0;" data-action="vpn-provider" data-prov="${escHtml(pm.name)}" data-list="${escHtml(listKey)}" title="Inspect ${escHtml(pm.name)}">${escHtml(pm.name)} <span class="mono" style="opacity:0.8;">(${escHtml(pm.cidrs[0])}${pm.cidrs.length > 1 ? ", …" : ""})</span></button>`
      ).join("");
      sections.push(`<div><div class="muted-xs" style="margin-bottom:3px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;">VPN Provider${provMatches.length === 1 ? "" : "s"}</div><div>${pChips}</div></div>`);
    }

    const inHouse = [];
    if (curatedHits.length) {
      inHouse.push(_formatTraceSourceBadge(isV6 ? "Curated_Live_Net_New_v6" : "Curated_Live_Net_New", curatedHits.map(x => x[2]), metaByName, "tag-good"));
    }
    if (probeHits.length) {
      inHouse.push(_formatTraceSourceBadge(isV6 ? "Probe_Learned_v6" : "Probe_Learned", probeHits.map(x => x[2]), metaByName, "tag-good"));
    }
    if (inHouse.length) {
      sections.push(`<div><div class="muted-xs" style="margin-bottom:3px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;">In-House Discovery</div><div>${inHouse.join("")}</div></div>`);
    }

    if (srcIdx) {
      const srcMatches = _matchProvenanceIndex(srcIdx, ctx.start, ctx.end);
      if (srcMatches.length) {
        sections.push(`<div><div class="muted-xs" style="margin-bottom:3px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;">Upstream Source Feed${srcMatches.length === 1 ? "" : "s"}</div><div>${srcMatches.map(sm => _formatTraceSourceBadge(sm.name, sm.cidrs, metaByName)).join("")}</div></div>`);
      } else {
        sections.push(`<div class="muted-xs">No individual upstream source matched in the current provenance snapshot (may be from a newly updated build).</div>`);
      }
    } else {
      const cfg = getSourcesForKeys([listKey]).map(s => _formatTraceSourceBadge(s.name, [], metaByName)).join("");
      sections.push(`<div><div class="muted-xs" style="margin-bottom:3px;">Per-feed upstream source attribution populates on the next scheduled refresh. Configured feeds:</div><div>${cfg}</div></div>`);
    }
    return `<div style="display:flex;flex-direction:column;gap:8px;">${sections.join("")}</div>`;
  }

  // 3. Large residential proxy lists (per-IP provenance intentionally omitted)
  if (PROVENANCE_OMITTED_LISTS.has(listKey)) {
    const resEntries = MANIFEST?.lists?.residential_proxies_ipv4?.entries;
    const resLabel = Number.isFinite(resEntries) && resEntries > 0 ? `${Math.round(resEntries / 1000)}k-entry` : "large";
    const cfg = getSourcesForKeys([listKey]).map(s => _formatTraceSourceBadge(s.name, [], metaByName)).join("");
    return `<div style="display:flex;flex-direction:column;gap:6px;">
      <div class="muted-xs">Per-IP upstream source provenance is omitted for the ${escHtml(resLabel)} residential proxy list to keep repository size lean. Contributing feeds:</div>
      <div>${cfg}</div>
    </div>`;
  }

  // 4. Deterministic single-source lists (zero network fetch!)
  const listSrcNames = LIST_SOURCE_MAP[listKey] || [];
  if (listSrcNames.length === 1) {
    const only = listSrcNames[0];
    return `<div>
      <div class="muted-xs" style="margin-bottom:3px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;">Upstream Source (Single-Feed List)</div>
      <div>${_formatTraceSourceBadge(only, [], metaByName)}</div>
    </div>`;
  }

  // 5. Multi-source base lists (and aliased derived subsets)
  const provListKey = PROVENANCE_SOURCE_ALIAS[listKey] || listKey;
  const srcIdx = await fetchProvenanceIndex(`${provListKey}_sources.json`, "sources", ctx.isV6);
  if (listKey === "malware_consensus_ipv4") {
    sections.push(`<div class="muted-xs">Corroborated subset (≥2 independent feeds) of <code>malware_threats_ipv4</code>.</div>`);
  } else if (listKey === "unannounced_ranges_ipv4") {
    sections.push(`<div class="muted-xs">Split from <code>dc_tier3_low_reputability</code> where DB-IP Lite shows no origin AS.</div>`);
  }
  if (srcIdx) {
    const srcMatches = _matchProvenanceIndex(srcIdx, ctx.start, ctx.end);
    if (srcMatches.length) {
      sections.push(`<div><div class="muted-xs" style="margin-bottom:3px;font-weight:600;text-transform:uppercase;letter-spacing:0.04em;">Upstream Source Feed${srcMatches.length === 1 ? "" : "s"}</div><div>${srcMatches.map(sm => _formatTraceSourceBadge(sm.name, sm.cidrs, metaByName)).join("")}</div></div>`);
    } else if (listKey === "dc_tier1_high_credibility" || listKey === "dc_tier1_high_credibility_ipv6") {
      const bi = (BUILTIN_LIST_SOURCES[listKey] || []).map(b => _formatTraceSourceBadge(b.name, [], metaByName)).join("");
      sections.push(`<div><div class="muted-xs" style="margin-bottom:3px;">Matched built-in curated infrastructure range:</div><div>${bi || `<span class="mono muted-xs">Core DNS / Apple / Akamai</span>`}</div></div>`);
    } else {
      sections.push(`<div class="muted-xs">No exact upstream source entry matched in <code>lists/provenance/${escHtml(provListKey)}_sources.json</code> (may be a built-in range or manual override in <code>force_block.txt</code>).</div>`);
    }
  } else {
    const cfg = getSourcesForKeys([listKey]).map(s => _formatTraceSourceBadge(s.name, [], metaByName)).join("");
    sections.push(`<div><div class="muted-xs" style="margin-bottom:3px;">Exact per-IP upstream source attribution populates on the next scheduled refresh. Configured feeds:</div><div>${cfg}</div></div>`);
  }
  return `<div style="display:flex;flex-direction:column;gap:8px;">${sections.join("")}</div>`;
}

async function traceLookupSource(listKey, triggerEl) {
  if (!LAST_LOOKUP_CTX || !listKey) return;
  const resEl = document.getElementById("lookup-results");
  if (!resEl) return;
  const drawer = [...resEl.querySelectorAll("tr.trace-row")].find(r => r.getAttribute("data-trace-key") === listKey);
  if (!drawer) {
    showListSources(listKey);
    return;
  }
  const btn = [...resEl.querySelectorAll("button[data-action='trace-lookup-source']")].find(b => b.getAttribute("data-key") === listKey && b.closest("tr.click-row"));
  const openedFromBundle = triggerEl && triggerEl.closest("tr.trace-row");
  const isOpen = drawer.style.display !== "none";
  if (isOpen && !openedFromBundle) {
    drawer.style.display = "none";
    if (btn) {
      btn.setAttribute("aria-expanded", "false");
      btn.textContent = "Trace ▾";
    }
    return;
  }
  drawer.style.display = "table-row";
  if (btn) {
    btn.setAttribute("aria-expanded", "true");
    btn.textContent = "Hide ▴";
  }
  const cell = drawer.querySelector("td");
  if (cell && !drawer.getAttribute("data-loaded")) {
    cell.innerHTML = `<span class="muted-xs">Tracing upstream source…</span>`;
    try {
      const html = await buildLookupTraceHtml(listKey, LAST_LOOKUP_CTX);
      if (LAST_LOOKUP_CTX && drawer.isConnected) {
        cell.innerHTML = html;
        drawer.setAttribute("data-loaded", "1");
      }
    } catch (err) {
      if (drawer.isConnected) cell.innerHTML = `<span class="muted-xs" style="color:var(--bad);">Trace failed: ${escHtml(err?.message || err)}</span>`;
    }
  }
  if (openedFromBundle) {
    drawer.scrollIntoView({ behavior: scrollBehavior(), block: "nearest" });
  }
}

function quickLookup(ip) {
  visitorPrefillCancelled = true;
  document.getElementById("lookup-input").value = ip;
  runIpLookup();
}

function lookupWithResidential() {
  document.getElementById("lookup-include-res").checked = true;
  runIpLookup();
}

function extractHostname(raw) {
  let s = (raw || "").trim().toLowerCase();
  if (!s) return null;
  s = s.replace(/^https?:\/\//, "").split(/[/?#]/)[0];
  const at = s.lastIndexOf("@");
  if (at !== -1) s = s.slice(at + 1);
  if (s.startsWith("[")) return null;
  s = s.split(":")[0].replace(/\.$/, "");
  if (!s || s.length > 253 || !s.includes(".")) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(s)) return null;
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$/.test(s)) return null;
  return s;
}

async function resolveDomainViaDoH(domain) {
  const enc = encodeURIComponent(domain);
  const [aRes, aaaaRes] = await Promise.allSettled([
    fetchJsonTimeout(`https://dns.google/resolve?name=${enc}&type=A`, 4500),
    fetchJsonTimeout(`https://dns.google/resolve?name=${enc}&type=AAAA`, 4500),
  ]);
  const ipv4 = [];
  const ipv6 = [];
  if (aRes.status === "fulfilled" && Array.isArray(aRes.value?.Answer)) {
    for (const ans of aRes.value.Answer) {
      if (ans.type === 1 && ans.data) {
        const p = validateAndParseQuery(ans.data);
        if (p && !p.isV6 && !p.isCidr) ipv4.push(ans.data);
      }
    }
  }
  if (aaaaRes.status === "fulfilled" && Array.isArray(aaaaRes.value?.Answer)) {
    for (const ans of aaaaRes.value.Answer) {
      if (ans.type === 28 && ans.data) {
        const p = validateAndParseQuery(ans.data);
        if (p && p.isV6 && !p.isCidr) ipv6.push(ans.data);
      }
    }
  }
  return { ipv4: [...new Set(ipv4)], ipv6: [...new Set(ipv6)] };
}

async function runDomainLookup(domain) {
  const statusEl = document.getElementById("lookup-status");
  const resEl = document.getElementById("lookup-results");
  const btn = document.getElementById("lookup-btn");
  const includeFullRes = document.getElementById("lookup-include-res").checked;

  const mySeq = ++LOOKUP_SEQ;
  EXT_LOOKUP_SEQ++;
  btn.disabled = true;
  statusEl.style.display = "block";
  resEl.style.display = "none";
  statusEl.textContent = `Resolving ${domain} (A & AAAA) via Google DoH…`;

  try {
    const { ipv4, ipv6 } = await resolveDomainViaDoH(domain);
    if (mySeq !== LOOKUP_SEQ) return;
    const allIps = [...ipv4, ...ipv6];
    if (!allIps.length) {
      statusEl.textContent = `No A or AAAA DNS records found for ${domain}.`;
      return;
    }

    const t0 = performance.now();
    const v4Map = getFamilyMap("ipv4");
    const v6Map = getFamilyMap("ipv6");
    const v4Keys = ipv4.length ? Object.keys(v4Map).filter(k => includeFullRes || k !== "residential_proxies_ipv4") : [];
    const v6Keys = ipv6.length ? Object.keys(v6Map) : [];
    const [v4Idx, v6Idx] = await Promise.all([
      Promise.all(v4Keys.map(async k => ({ key: k, ranges: await getIndexedList(v4Map[k].file, false) }))),
      Promise.all(v6Keys.map(async k => ({ key: k, ranges: await getIndexedList(v6Map[k].file, true) }))),
    ]);
    if (mySeq !== LOOKUP_SEQ) return;

    const order = { bad: 0, warn: 1, good: 2 };
    const rows = allIps.map(ip => {
      const p = validateAndParseQuery(ip);
      const pool = p.isV6 ? v6Idx : v4Idx;
      const hits = [];
      for (const l of pool) {
        const m = findOverlappingRanges(l.ranges, p.start, p.end, 2);
        if (m.length) hits.push({ key: l.key, info: META_INFO[l.key] || { label: l.key, posture: "warn" }, cidr: m[0][2] });
      }
      hits.sort((a, b) => (order[a.info.posture] ?? 1) - (order[b.info.posture] ?? 1) || a.key.localeCompare(b.key));
      const top = hits.length ? hits[0].info.posture : "clean";
      return { ip, fam: p.isV6 ? "AAAA" : "A", top, hits };
    });

    const ms = Math.round(performance.now() - t0);
    const deepLink = syncDeepLink(domain, includeFullRes);
    statusEl.textContent = `Resolved ${domain} → ${ipv4.length} IPv4 + ${ipv6.length} IPv6 record${allIps.length === 1 ? "" : "s"} and checked lists in ${ms} ms.`;
    resEl.style.display = "block";

    const badgeFor = top => {
      if (top === "bad") return `<span class="tag tag-bad"><i class="dot dot-bad"></i>BLOCK</span>`;
      if (top === "warn") return `<span class="tag tag-warn"><i class="dot dot-warn"></i>CHALLENGE</span>`;
      if (top === "good") return `<span class="tag tag-good"><i class="dot dot-good"></i>ALLOW</span>`;
      return `<span class="tag tag-neutral">NOT LISTED</span>`;
    };

    const trs = rows.map(r => {
      const listsStr = r.hits.length ? r.hits.map(h => escHtml(h.info.label)).join(", ") : "—";
      const cidrsStr = r.hits.length ? [...new Set(r.hits.map(h => escHtml(h.cidr)))].slice(0, 3).join(", ") : "—";
      return `<tr>
        <td><span class="tag tag-neutral">${r.fam}</span></td>
        <td class="mono"><b>${escHtml(r.ip)}</b></td>
        <td>${badgeFor(r.top)}</td>
        <td class="wrap-cell muted">${listsStr}</td>
        <td class="mono muted">${cidrsStr}</td>
        <td><button type="button" class="btn btn-xs" data-action="quick-lookup" data-ip="${escHtml(r.ip)}">Full Context</button></td>
      </tr>`;
    }).join("");

    resEl.innerHTML = `<div style="padding:10px 14px;border-radius:6px;border:1px solid var(--border-strong);background:var(--bg);margin-bottom:10px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
      <div>
        <span class="tag tag-neutral">DOMAIN (DoH)</span>
        <span class="mono" style="margin-left:8px;font-weight:700;">${escHtml(domain)}</span>
        <span class="muted" style="margin-left:8px;">resolved to <b>${allIps.length}</b> IP${allIps.length === 1 ? "" : "s"} (${ipv4.length} A, ${ipv6.length} AAAA)</span>
      </div>
      <button type="button" class="btn btn-xs" data-copy="${escHtml(deepLink)}">Copy Link</button>
    </div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Record</th><th>Resolved IP</th><th>Verdict</th><th>Matched Lists</th><th>Matched CIDR(s)</th><th>Inspect</th></tr></thead>
        <tbody>${trs}</tbody>
      </table>
    </div>${renderDeepLinkTip(deepLink)}`;
  } catch (err) {
    if (mySeq !== LOOKUP_SEQ) return;
    statusEl.textContent = `Domain lookup error: ${err.message}`;
  } finally {
    if (mySeq === LOOKUP_SEQ) btn.disabled = false;
  }
}

let LAST_ASN_ROWS = [];
let LAST_ASN_BUNDLE = null;
let LAST_ASN_LABEL = "";

function parseAsnQuery(raw) {
  const s = String(raw || "").trim();
  const m = s.match(/^AS(\d{1,10})$/i);
  if (!m) return null;
  const num = Number(m[1]);
  if (!Number.isFinite(num) || num <= 0 || num > 4294967294) return null;
  return `AS${num}`;
}

function asnPrefixLen(prefix, isV6) {
  const idx = String(prefix || "").indexOf("/");
  if (idx !== -1) {
    const n = Number(prefix.slice(idx + 1));
    if (Number.isFinite(n)) return n;
  }
  return isV6 ? 128 : 32;
}

function fmtAsnSpace(countBig, isV6) {
  if (!isV6) return Number(countBig).toLocaleString();
  const s64 = countBig >> 64n;
  if (s64 > 0n) {
    if (s64 >= 1000000000000n) return `${Number(s64).toExponential(1)} /64s`;
    return `${s64.toLocaleString()} /64s`;
  }
  if (countBig >= 1000000000000n) return `${Number(countBig).toExponential(1)} IPs`;
  return countBig.toLocaleString();
}

function renderAsnPivotLinks(asn) {
  const norm = parseAsnQuery(asn);
  if (!norm) return "";
  const num = norm.slice(2);
  const links = [
    ["BGP.he.net", `https://bgp.he.net/${norm}`],
    ["IPinfo", `https://ipinfo.io/${norm}`],
    ["RIPEstat", `https://stat.ripe.net/app/launchpad/${norm}`],
    ["PeeringDB", `https://www.peeringdb.com/asn/${num}`],
  ].map(([lbl, u]) => {
    const safe = safeUrl(u);
    return safe ? `<a href="${escHtml(safe)}" target="_blank" rel="noopener noreferrer">${escHtml(lbl)} ↗</a>` : "";
  }).filter(Boolean).join(`<span class="muted">·</span>`);
  return `<div class="asn-pivot-row"><span>External:</span>${links}</div>`;
}

function buildCollapsedAsnRows(rawItems, isV6) {
  if (!rawItems.length) return [];
  const intervals = collapseBigIntIntervals(rawItems.map(r => [r.start, r.end]));
  const sortedRaw = rawItems.slice().sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : 0));
  const order = { bad: 0, warn: 1, good: 2 };
  const out = [];
  let rIdx = 0;

  for (const [isStart, isEnd] of intervals) {
    const cidrs = summarizeRange(isStart, isEnd, isV6, false);
    for (const prefix of cidrs) {
      const [cs, ce] = parseCIDR(prefix, isV6);
      const pl = asnPrefixLen(prefix, isV6);
      while (rIdx < sortedRaw.length && sortedRaw[rIdx].end < cs) rIdx++;
      const matchMap = new Map();
      let mergedFrom = 0;
      let checkedCount = 0;
      let uncheckedCount = 0;
      for (let j = rIdx; j < sortedRaw.length && sortedRaw[j].start <= ce; j++) {
        const src = sortedRaw[j];
        if (src.end < cs) continue;
        mergedFrom++;
        if (src.checked) {
          checkedCount++;
          for (const m of src.matches) {
            if (!matchMap.has(m.key)) matchMap.set(m.key, m);
          }
        } else {
          uncheckedCount++;
        }
      }
      const matches = [...matchMap.values()].sort((a, b) => (order[a.info.posture] ?? 1) - (order[b.info.posture] ?? 1) || a.key.localeCompare(b.key));
      let verdict = "CLEAN", vCls = "tag-good";
      if (checkedCount === 0 && uncheckedCount > 0) {
        verdict = "UNCHECKED";
        vCls = "tag-neutral";
      } else if (matches.length) {
        const top = matches[0].info.posture;
        if (top === "bad") { verdict = "BLOCK"; vCls = "tag-bad"; }
        else if (top === "warn") { verdict = "CHALLENGE"; vCls = "tag-warn"; }
        else { verdict = "ALLOW"; vCls = "tag-good"; }
      }
      out.push({
        prefix,
        pl,
        isV6,
        start: cs,
        end: ce,
        size: ce - cs + 1n,
        checked: checkedCount > 0,
        mergedFrom,
        uncheckedCount,
        matches,
        verdict,
        vCls,
      });
    }
  }
  return out;
}

function asnSizeBuckets(items, isV6) {
  const defs = isV6
    ? [
        { label: "/0 – /23", min: 0, max: 23 },
        { label: "/24 – /32", min: 24, max: 32 },
        { label: "/33 – /40", min: 33, max: 40 },
        { label: "/41 – /48", min: 41, max: 48 },
        { label: "/49 – /128", min: 49, max: 128 },
      ]
    : [
        { label: "/0 – /15", min: 0, max: 15 },
        { label: "/16 – /19", min: 16, max: 19 },
        { label: "/20 – /22", min: 20, max: 22 },
        { label: "/23 – /24", min: 23, max: 24 },
        { label: "/25 – /32", min: 25, max: 32 },
      ];
  const buckets = defs.map(d => ({ ...d, count: 0, size: 0n }));
  for (const r of items) {
    const b = buckets.find(x => r.pl >= x.min && r.pl <= x.max) || buckets[buckets.length - 1];
    b.count++;
    b.size += r.size;
  }
  return buckets;
}

async function fetchAsnBundle(asn, includeFullRes, onProgress) {
  const norm = parseAsnQuery(asn);
  if (!norm) throw new Error("Invalid ASN");

  let raw = ASN_RAW_CACHE.get(norm);
  if (!raw) {
    if (onProgress) onProgress(`Fetching announced prefixes and holder info for ${norm} from RIPEstat…`);
    const [prefRes, ovRes, rirRes] = await Promise.all([
      fetchJsonTimeout(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=${encodeURIComponent(norm)}`, 12000),
      fetchJsonTimeout(`https://stat.ripe.net/data/as-overview/data.json?resource=${encodeURIComponent(norm)}`, 8000).catch(() => null),
      fetchJsonTimeout(`https://stat.ripe.net/data/rir-stats-country/data.json?resource=${encodeURIComponent(norm)}`, 6000).catch(() => null),
    ]);
    const holder = String(ovRes?.data?.holder || "").trim();
    const rirLoc = rirRes?.data?.located_resources?.[0]?.location;
    const rirCountry = rirLoc ? String(rirLoc).trim().toUpperCase() : "";
    const rawPrefixes = Array.isArray(prefRes?.data?.prefixes) ? prefRes.data.prefixes : [];
    const seen = new Set();
    const parsedV4 = [];
    const parsedV6 = [];
    for (const p of rawPrefixes) {
      const tok = String(p?.prefix || "").trim();
      if (!tok) continue;
      const parsed = validateAndParseQuery(tok);
      if (!parsed) continue;
      const key = `${parsed.isV6 ? 6 : 4}|${parsed.start}|${parsed.end}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const prefix = parsed.query.includes("/") ? parsed.query : `${parsed.query}/${parsed.isV6 ? 128 : 32}`;
      const row = {
        prefix,
        pl: asnPrefixLen(prefix, parsed.isV6),
        isV6: parsed.isV6,
        start: parsed.start,
        end: parsed.end,
        size: parsed.end - parsed.start + 1n,
      };
      if (parsed.isV6) parsedV6.push(row);
      else parsedV4.push(row);
    }
    const cmpStart = (a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : (a.end > b.end ? -1 : a.end < b.end ? 1 : 0));
    parsedV4.sort(cmpStart);
    parsedV6.sort(cmpStart);
    raw = { asn: norm, holder, rirCountry, parsedV4, parsedV6, fetchedAt: Date.now() };
    ASN_RAW_CACHE.set(norm, raw);
  }

  const totalPrefixes = raw.parsedV4.length + raw.parsedV6.length;
  const CAP = 500;
  // On very large dual-stack ASNs, reserve up to 150 checks for IPv6 so IPv6 hits remain visible.
  let v4CheckCount = raw.parsedV4.length;
  let v6CheckCount = raw.parsedV6.length;
  if (totalPrefixes > CAP) {
    v6CheckCount = Math.min(raw.parsedV6.length, Math.max(150, CAP - raw.parsedV4.length));
    v4CheckCount = Math.min(raw.parsedV4.length, CAP - v6CheckCount);
    v6CheckCount = Math.min(raw.parsedV6.length, CAP - v4CheckCount);
  }
  const toCheckSet = new Set();
  for (let i = 0; i < v4CheckCount; i++) toCheckSet.add(raw.parsedV4[i].prefix);
  for (let i = 0; i < v6CheckCount; i++) toCheckSet.add(raw.parsedV6[i].prefix);
  const truncated = totalPrefixes > CAP;

  const v4Map = MANIFEST ? getFamilyMap("ipv4") : {};
  const v6Map = MANIFEST ? getFamilyMap("ipv6") : {};
  const v4Keys = v4CheckCount > 0 ? Object.keys(v4Map).filter(k => includeFullRes || k !== "residential_proxies_ipv4") : [];
  const v6Keys = v6CheckCount > 0 ? Object.keys(v6Map) : [];

  if (totalPrefixes > 0 && (v4Keys.length + v6Keys.length) > 0) {
    if (onProgress) onProgress(`Checking ${toCheckSet.size} of ${totalPrefixes} announced prefixes for ${norm} against ${v4Keys.length + v6Keys.length} lists…`);
  }

  const v4Ranges = {};
  const v6Ranges = {};
  await Promise.all([
    ...v4Keys.map(async k => { v4Ranges[k] = await getIndexedList(v4Map[k].file, false); }),
    ...v6Keys.map(async k => { v6Ranges[k] = await getIndexedList(v6Map[k].file, true); }),
  ]);

  const order = { bad: 0, warn: 1, good: 2 };
  let cntBad = 0, cntWarn = 0, cntGood = 0, cntClean = 0, cntUnchecked = 0;
  const listHitMap = new Map();

  const annotate = (list, keys, rangeMap) => list.map(item => {
    const shouldCheck = toCheckSet.has(item.prefix);
    if (!shouldCheck) {
      cntUnchecked++;
      return { ...item, checked: false, matches: [], verdict: "UNCHECKED", vCls: "tag-neutral" };
    }
    const matches = [];
    for (const k of keys) {
      const hits = findOverlappingRanges(rangeMap[k], item.start, item.end, 1);
      if (hits.length > 0) {
        const info = META_INFO[k] || { label: k, posture: "warn", tag: "LIST" };
        matches.push({ key: k, info });
        let agg = listHitMap.get(k);
        if (!agg) {
          agg = { key: k, info, isV6: item.isV6, count: 0, size: 0n };
          listHitMap.set(k, agg);
        }
        agg.count++;
        agg.size += item.size;
      }
    }
    matches.sort((a, b) => (order[a.info.posture] ?? 1) - (order[b.info.posture] ?? 1) || a.key.localeCompare(b.key));
    let verdict = "CLEAN", vCls = "tag-good";
    if (matches.length) {
      const top = matches[0].info.posture;
      if (top === "bad") { verdict = "BLOCK"; vCls = "tag-bad"; cntBad++; }
      else if (top === "warn") { verdict = "CHALLENGE"; vCls = "tag-warn"; cntWarn++; }
      else { verdict = "ALLOW"; vCls = "tag-good"; cntGood++; }
    } else {
      cntClean++;
    }
    return { ...item, checked: true, matches, verdict, vCls };
  });

  const announcedV4 = annotate(raw.parsedV4, v4Keys, v4Ranges);
  const announcedV6 = annotate(raw.parsedV6, v6Keys, v6Ranges);
  const collapsedV4 = buildCollapsedAsnRows(announcedV4, false);
  const collapsedV6 = buildCollapsedAsnRows(announcedV6, true);

  let uniqueV4Ips = 0n;
  for (const r of collapsedV4) uniqueV4Ips += r.size;
  let uniqueV6Ips = 0n;
  for (const r of collapsedV6) uniqueV6Ips += r.size;

  const listSummary = [...listHitMap.values()].sort((a, b) => {
    const pDiff = (order[a.info.posture] ?? 1) - (order[b.info.posture] ?? 1);
    return pDiff !== 0 ? pDiff : b.count - a.count || a.key.localeCompare(b.key);
  });

  return {
    asn: norm,
    holder: raw.holder,
    rirCountry: raw.rirCountry || "",
    totalPrefixes,
    checkedCount: toCheckSet.size,
    truncated,
    cap: CAP,
    includeFullRes: Boolean(includeFullRes),
    announcedV4,
    announcedV6,
    collapsedV4,
    collapsedV6,
    uniqueV4Ips,
    uniqueV6Ips,
    counts: { bad: cntBad, warn: cntWarn, good: cntGood, clean: cntClean, unchecked: cntUnchecked },
    listSummary,
  };
}

function getAsnModeRows(state, family = "all") {
  if (!state?.bundle) return [];
  const b = state.bundle;
  const v4 = state.collapsed ? b.collapsedV4 : b.announcedV4;
  const v6 = state.collapsed ? b.collapsedV6 : b.announcedV6;
  if (family === "ipv4") return v4;
  if (family === "ipv6") return v6;
  return [...v4, ...v6];
}

function countAsnVerdicts(rows) {
  const c = { all: rows.length, BLOCK: 0, CHALLENGE: 0, ALLOW: 0, CLEAN: 0, UNCHECKED: 0 };
  for (const r of rows) {
    if (r.verdict in c) c[r.verdict]++;
  }
  return c;
}

function getAsnOrgAndCountry(bundle) {
  const asn = bundle?.asn || LAST_ASN_LABEL || "";
  const dbip = getAsnDbipInfo(asn);
  const org = String(dbip.record?.o || bundle?.holder || "").trim();
  const country = String(bundle?.rirCountry || dbip.record?.c?.[0]?.[0] || "").trim().toUpperCase();
  return { org, country };
}

function exportAsnModalCsv() {
  const st = ASN_MODAL_STATE;
  if (!st?.bundle) return;
  const rows = getAsnModeRows(st, "all");
  if (!rows.length) return;
  const { org, country } = getAsnOrgAndCountry(st.bundle);
  const lines = ["asn,org,country,mode,prefix,family,range_start,range_end,ips_or_space,verdict,matched_count,lists"];
  const mode = st.collapsed ? "collapsed" : "announced";
  for (const r of rows) {
    const startStr = r.isV6 ? fmtIPv6(r.start) : fmtIPv4(r.start);
    const endStr = r.isV6 ? fmtIPv6(r.end) : fmtIPv4(r.end);
    lines.push([
      csvCell(st.bundle.asn),
      csvCell(org),
      csvCell(country),
      csvCell(mode),
      csvCell(r.prefix),
      csvCell(r.isV6 ? "IPv6" : "IPv4"),
      csvCell(startStr),
      csvCell(endStr),
      csvCell(fmtAsnSpace(r.size, r.isV6)),
      csvCell(r.verdict),
      r.matches.length,
      csvCell(r.matches.map(m => m.key).join(";")),
    ].join(","));
  }
  downloadBlob([lines.join("\n") + "\n"], `ip-lists_${st.bundle.asn.toLowerCase()}_${mode}.csv`, "text/csv;charset=utf-8");
}

function downloadAsnTxt() {
  const st = ASN_MODAL_STATE;
  if (!st?.bundle) return;
  const rows = getAsnModeRows(st, st.family);
  if (!rows.length) return;
  const mode = st.collapsed ? "collapsed" : "announced";
  const famSuffix = st.family === "all" ? "all" : st.family;
  downloadBlob([rows.map(r => r.prefix).join("\n") + "\n"], `ip-lists_${st.bundle.asn.toLowerCase()}_${famSuffix}_${mode}.txt`, "text/plain;charset=utf-8");
}

function copyAsnCidrs(scope, btn) {
  const st = ASN_MODAL_STATE;
  if (!st?.bundle) return;
  let rows = [];
  if (scope === "filtered") rows = st.filtered || [];
  else if (scope === "ipv4") rows = getAsnModeRows(st, "ipv4");
  else if (scope === "ipv6") rows = getAsnModeRows(st, "ipv6");
  else rows = getAsnModeRows(st, "all");
  if (!rows.length) return;
  copyText(rows.map(r => r.prefix).join("\n"), btn);
}

const ASN_SORT_DEFAULTS = {
  cidrs: { col: "verdict", dir: "asc" },
  live_lists: { col: "posture", dir: "asc" },
  v4_dist: { col: "bucket", dir: "asc" },
  v6_dist: { col: "bucket", dir: "asc" },
  dbip_lists: { col: "entries", dir: "desc" },
  dbip_countries: { col: "entries", dir: "desc" },
  dbip_providers: { col: "entries", dir: "desc" },
};
let ASN_REGION_NAMES = null;

function fmtCountryName(cc) {
  const code = String(cc || "").trim().toUpperCase();
  if (!code) return "Unknown";
  if (!ASN_REGION_NAMES && typeof Intl !== "undefined" && typeof Intl.DisplayNames === "function") {
    try { ASN_REGION_NAMES = new Intl.DisplayNames(["en"], { type: "region" }); } catch (_) { ASN_REGION_NAMES = false; }
  }
  if (ASN_REGION_NAMES) {
    try {
      const name = ASN_REGION_NAMES.of(code);
      if (name && name !== code) return name;
    } catch (_) {}
  }
  return code;
}

function loadAsnBreakdownData() {
  if (ASN_BREAKDOWN_CACHE) return Promise.resolve(ASN_BREAKDOWN_CACHE);
  if (ASN_BREAKDOWN_PROMISE) return ASN_BREAKDOWN_PROMISE;
  ASN_BREAKDOWN_PROMISE = fetch("./lists/asn_breakdown.json")
    .then(res => (res.ok ? res.json() : null))
    .then(doc => {
      if (doc && typeof doc === "object" && doc.asns) {
        ASN_BREAKDOWN_CACHE = doc;
      }
      return ASN_BREAKDOWN_CACHE;
    })
    .catch(() => null)
    .finally(() => { ASN_BREAKDOWN_PROMISE = null; });
  return ASN_BREAKDOWN_PROMISE;
}

function getAsnDbipInfo(rawAsn) {
  const norm = parseAsnQuery(rawAsn);
  const empty = {
    source: null,
    record: null,
    vintage: ASN_BREAKDOWN_CACHE?.vintage || MANIFEST?.enrichment_dataset?.vintage || "",
    minEntries: ASN_BREAKDOWN_CACHE?.min_entries || 20,
    asnCount: ASN_BREAKDOWN_CACHE?.asn_count || 0,
    totalAsnsSeen: ASN_BREAKDOWN_CACHE?.total_asns_seen || 0,
  };
  if (!norm) return empty;
  const numStr = norm.slice(2);
  const sidecarRec = ASN_BREAKDOWN_CACHE?.asns?.[numStr];
  if (sidecarRec) {
    return { ...empty, source: "sidecar", record: sidecarRec };
  }
  // Fallback: synthesize list footprint from manifest top_asns if present.
  const num = Number(numStr);
  const listRows = [];
  let org = "";
  let e4 = 0, e6 = 0, a4 = 0;
  for (const [sec, isV6] of [["lists", false], ["ipv6_lists", true]]) {
    const map = MANIFEST?.[sec] || {};
    for (const [key, meta] of Object.entries(map)) {
      const hit = (meta?.enrichment?.top_asns || []).find(r => r.asn === num);
      if (!hit) continue;
      if (!org && hit.org) org = hit.org;
      if (isV6) e6 += hit.entries || 0;
      else {
        e4 += hit.entries || 0;
        a4 += hit.addresses || 0;
      }
      listRows.push([key, hit.entries || 0, isV6 ? 0 : (hit.addresses || 0), hit.entries_share, hit.addresses_share]);
    }
  }
  if (listRows.length) {
    return {
      ...empty,
      source: "manifest",
      record: { o: org, e4, e6, a4, c: [], l: listRows, p: [] },
    };
  }
  return empty;
}

function asnCompareBigOrNum(a, b) {
  if (typeof a === "bigint" || typeof b === "bigint") {
    const ba = BigInt(a || 0);
    const bb = BigInt(b || 0);
    return ba < bb ? -1 : ba > bb ? 1 : 0;
  }
  const na = Number(a ?? 0);
  const nb = Number(b ?? 0);
  return na < nb ? -1 : na > nb ? 1 : 0;
}

function asnSortHeadHtml(tableId, cols, sortObj, action = "asn-sort") {
  return cols.map(c => {
    if (!c.sortable) return `<th>${escHtml(c.label)}</th>`;
    const active = sortObj && sortObj.col === c.key;
    const ariaSort = active ? ` aria-sort="${sortObj.dir === "desc" ? "descending" : "ascending"}"` : "";
    const ind = active ? (sortObj.dir === "desc" ? "▼" : "▲") : "";
    const tblAttr = action === "asn-sort" ? ` data-table="${escHtml(tableId)}"` : "";
    return `<th${ariaSort}><button type="button" class="sort-btn" data-action="${action}"${tblAttr} data-col="${escHtml(c.key)}">${escHtml(c.label)}<span class="sort-ind" aria-hidden="true">${ind}</span></button></th>`;
  }).join("");
}

function asnNextSort(cur, col, firstDir) {
  if (cur && cur.col === col) return { col, dir: cur.dir === "asc" ? "desc" : "asc" };
  return { col, dir: firstDir };
}

function asnColFirstDir(tableId, col) {
  const ascCols = {
    cidrs: new Set(["cidr", "range", "verdict"]),
    live_lists: new Set(["posture", "list"]),
    v4_dist: new Set(["bucket"]),
    v6_dist: new Set(["bucket"]),
    dbip_lists: new Set(["posture", "list", "family"]),
    dbip_countries: new Set(["country"]),
    dbip_providers: new Set(["provider"]),
    inline: new Set(["prefix", "family", "verdict"]),
  };
  return ascCols[tableId]?.has(col) ? "asc" : "desc";
}

function sortAsnModalTable(tableId, col) {
  const st = ASN_MODAL_STATE;
  if (!st?.bundle || !tableId || !col) return;
  if (!st.sort) st.sort = {};
  const cur = st.sort[tableId] || ASN_SORT_DEFAULTS[tableId];
  st.sort[tableId] = asnNextSort(cur, col, asnColFirstDir(tableId, col));
  if (tableId === "cidrs") {
    st.page = 0;
    sortAsnFilteredRows();
    renderAsnModalCidrPage();
  } else {
    renderAsnModalBreakdown();
  }
}

function sortAsnFilteredRows() {
  const st = ASN_MODAL_STATE;
  if (!st?.filtered) return;
  const sort = st.sort?.cidrs || ASN_SORT_DEFAULTS.cidrs;
  const mul = sort.dir === "desc" ? -1 : 1;
  const rank = { BLOCK: 0, CHALLENGE: 1, ALLOW: 2, CLEAN: 3, UNCHECKED: 4 };
  st.filtered.sort((a, b) => {
    let d = 0;
    if (sort.col === "size") {
      d = asnCompareBigOrNum(a.size, b.size);
    } else if (sort.col === "cidr" || sort.col === "range") {
      d = a.isV6 === b.isV6 ? asnCompareBigOrNum(a.start, b.start) : (a.isV6 ? 1 : -1);
    } else {
      d = (rank[a.verdict] ?? 9) - (rank[b.verdict] ?? 9);
      if (d === 0) d = (b.matches.length - a.matches.length);
    }
    if (d !== 0) return d * mul;
    if (a.isV6 !== b.isV6) return a.isV6 ? 1 : -1;
    return asnCompareBigOrNum(a.start, b.start);
  });
}

async function openAsnModal(rawAsn) {
  const norm = parseAsnQuery(rawAsn);
  if (!norm) return;
  const mySeq = ++ASN_MODAL_SEQ;
  clearTimeout(ASN_MODAL_TIMER);
  const includeFullRes = Boolean(document.getElementById("lookup-include-res")?.checked);
  const curParams = new URLSearchParams(window.location.search);
  const preserveSearch = Boolean(curParams.get("ip") || curParams.get("ips"));

  ASN_MODAL_STATE = {
    asn: norm,
    bundle: null,
    tab: "cidrs",
    collapsed: true,
    family: "all",
    verdict: "all",
    query: "",
    filtered: [],
    page: 0,
    pageSize: 200,
    sort: Object.fromEntries(Object.entries(ASN_SORT_DEFAULTS).map(([k, v]) => [k, { ...v }])),
  };

  openDetailModal(
    `${norm} — ASN Lookup`,
    "Fetching announced BGP prefixes and holder info from RIPEstat…",
    `<span class="tag tag-neutral">ASN</span>`,
    `<div id="asn-modal-root" class="muted mono" style="padding:14px 0;">Loading announced prefixes for ${escHtml(norm)}…</div>`
  );
  setModalDeepLink({ asn: norm }, { preserveSearch });

  try {
    const [bundle] = await Promise.all([
      fetchAsnBundle(norm, includeFullRes, msg => {
        if (mySeq !== ASN_MODAL_SEQ) return;
        const root = document.getElementById("asn-modal-root");
        if (root) root.textContent = msg;
      }),
      loadAsnBreakdownData(),
    ]);
    if (mySeq !== ASN_MODAL_SEQ || !ASN_MODAL_STATE || ASN_MODAL_STATE.asn !== norm) return;
    ASN_MODAL_STATE.bundle = bundle;
    const dbip = getAsnDbipInfo(norm);
    const displayHolder = bundle.holder || dbip.record?.o || "";
    const subEl = document.getElementById("sources-modal-sub");
    if (subEl) {
      subEl.textContent = displayHolder
        ? `${displayHolder} · ${bundle.announcedV4.length.toLocaleString()} IPv4 & ${bundle.announcedV6.length.toLocaleString()} IPv6 announced prefixes (RIPEstat)`
        : `${bundle.announcedV4.length.toLocaleString()} IPv4 & ${bundle.announcedV6.length.toLocaleString()} IPv6 announced prefixes (RIPEstat)`;
    }
    const tagEl = document.getElementById("sources-modal-tag");
    if (tagEl) {
      if (bundle.counts.bad > 0) tagEl.innerHTML = `<span class="tag tag-bad">BLOCK HITS</span>`;
      else if (bundle.counts.warn > 0) tagEl.innerHTML = `<span class="tag tag-warn">CHALLENGE HITS</span>`;
      else if (bundle.counts.good > 0) tagEl.innerHTML = `<span class="tag tag-good">ALLOW HITS</span>`;
      else tagEl.innerHTML = `<span class="tag tag-neutral">ASN</span>`;
    }
    renderAsnModalBody();
  } catch (err) {
    if (mySeq !== ASN_MODAL_SEQ) return;
    const root = document.getElementById("asn-modal-root");
    if (root) {
      root.innerHTML = `<div class="asn-modal-warn" style="border-color:var(--bad-border);background:var(--bad-soft);">
        <b>Failed to load ${escHtml(norm)} from RIPEstat:</b> ${escHtml(err.message)}. RIPEstat may be rate-limited or blocked by a browser extension.
      </div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
        <button type="button" class="btn btn-xs" data-action="asn-open-modal" data-asn="${escHtml(norm)}">Retry</button>
        ${renderAsnPivotLinks(norm)}
      </div>`;
    }
  }
}

function renderAsnModalBody() {
  const root = document.getElementById("asn-modal-root");
  const st = ASN_MODAL_STATE;
  if (!root || !st?.bundle) return;
  const b = st.bundle;
  const dbip = getAsnDbipInfo(b.asn);

  if (b.totalPrefixes === 0) {
    const dbipFallback = dbip.record
      ? `<div class="group-label" style="margin-top:12px;margin-bottom:6px;">DB-IP Lite Data Available</div><div id="asn-pane-breakdown"></div>`
      : "";
    root.innerHTML = `<div class="modal-explain">
      <span class="tag tag-neutral">NO PREFIXES</span>
      <span class="mono" style="margin-left:6px;font-weight:700;">${escHtml(b.asn)}</span>
      ${b.holder ? `<span style="margin-left:6px;">${escHtml(b.holder)}</span>` : ""}
      <div class="muted-sm" style="margin-top:6px;">No currently announced IPv4 or IPv6 prefixes were found in RIPEstat routing data.</div>
    </div>${renderAsnPivotLinks(b.asn)}${dbipFallback}`;
    if (dbip.record) renderAsnModalBreakdown();
    return;
  }

  const v4Mode = st.collapsed ? b.collapsedV4 : b.announcedV4;
  const v6Mode = st.collapsed ? b.collapsedV6 : b.announcedV6;
  const allMode = [...v4Mode, ...v6Mode];
  const allowLists = b.listSummary.filter(x => x.info.posture === "good");
  const allowOverlapCount = [...b.announcedV4, ...b.announcedV6].filter(r => r.checked && r.matches.some(m => m.info.posture === "good")).length;
  const savedPct = b.totalPrefixes > 0 ? Math.round((1 - (b.collapsedV4.length + b.collapsedV6.length) / b.totalPrefixes) * 100) : 0;
  const dbipListCount = dbip.record?.l?.length || 0;
  const bdCount = Math.max(b.listSummary.length, dbipListCount);

  const allowWarnHtml = allowLists.length
    ? `<div class="asn-modal-warn">
        <b>Review before blocking:</b> ${allowOverlapCount.toLocaleString()} checked prefix${allowOverlapCount === 1 ? "" : "es"} ${allowOverlapCount === 1 ? "overlaps" : "overlap"} <b>ALLOW</b> lists (${allowLists.slice(0, 4).map(x => escHtml(x.info.label)).join(", ")}${allowLists.length > 4 ? ` +${allowLists.length - 4} more` : ""}). Blocking this entire ASN could disrupt legitimate services.
      </div>`
    : "";

  const truncNote = b.truncated
    ? `<div class="muted-xs" style="margin-bottom:10px;">Checked <b>${b.checkedCount.toLocaleString()}</b> of <b>${b.totalPrefixes.toLocaleString()}</b> announced prefixes against published lists (cap ${b.cap}). Copy, Download, Collapse, and Size Breakdown include <b>all ${b.totalPrefixes.toLocaleString()}</b> prefixes.</div>`
    : "";

  const kpisHtml = `<div class="diff-kpis asn-modal-kpis">
    <div class="diff-kpi">
      <div class="lbl">IPv4 Prefixes</div>
      <div class="val">${v4Mode.length.toLocaleString()}</div>
      <div class="sub">${st.collapsed ? `${b.announcedV4.length.toLocaleString()} announced` : `${b.collapsedV4.length.toLocaleString()} collapsed`}</div>
    </div>
    <div class="diff-kpi">
      <div class="lbl">Unique IPv4 IPs</div>
      <div class="val">${Number(b.uniqueV4Ips).toLocaleString()}</div>
      <div class="sub">deduplicated</div>
    </div>
    <div class="diff-kpi">
      <div class="lbl">IPv6 Prefixes</div>
      <div class="val">${v6Mode.length.toLocaleString()}</div>
      <div class="sub">${st.collapsed ? `${b.announcedV6.length.toLocaleString()} announced` : `${b.collapsedV6.length.toLocaleString()} collapsed`}</div>
    </div>
    <div class="diff-kpi">
      <div class="lbl">IPv6 Space</div>
      <div class="val">${escHtml(fmtAsnSpace(b.uniqueV6Ips, true))}</div>
      <div class="sub">deduplicated</div>
    </div>
  </div>`;

  const actionsHtml = `<div class="asn-modal-actions">
    <div class="asn-btn-group">
      <button type="button" class="btn btn-xs btn-primary" data-action="asn-copy-all">Copy All (${allMode.length.toLocaleString()})</button>
      <button type="button" class="btn btn-xs" data-action="asn-copy-v4" ${v4Mode.length ? "" : "disabled"}>Copy IPv4 (${v4Mode.length.toLocaleString()})</button>
      <button type="button" class="btn btn-xs" data-action="asn-copy-v6" ${v6Mode.length ? "" : "disabled"}>Copy IPv6 (${v6Mode.length.toLocaleString()})</button>
      <button type="button" class="btn btn-xs" data-action="asn-dl-txt">Download .txt</button>
      <button type="button" class="btn btn-xs" data-action="asn-dl-csv">Export CSV</button>
    </div>
    <div class="asn-btn-group">
      <button type="button" class="btn btn-xs" data-action="builder-quick-op" data-op="add" data-key="asn:${escHtml(String(b.asn).replace(/^AS/i, ""))}" title="Include ${escHtml(b.asn)} announced prefixes in List Builder">+ Builder</button>
      <button type="button" class="btn btn-xs btn-int" data-action="builder-quick-op" data-op="int" data-key="asn:${escHtml(String(b.asn).replace(/^AS/i, ""))}" title="Intersect List Builder with ${escHtml(b.asn)}">∩ Int</button>
      <button type="button" class="btn btn-xs btn-sub" data-action="builder-quick-op" data-op="sub" data-key="asn:${escHtml(String(b.asn).replace(/^AS/i, ""))}" title="Subtract ${escHtml(b.asn)} from List Builder">− Sub</button>
      <button type="button" class="filter-pill ${st.collapsed ? "active" : ""}" data-action="asn-toggle-collapse" aria-pressed="${String(st.collapsed)}" title="Merge adjacent and overlapping prefixes into minimal CIDR blocks for firewall rules">${st.collapsed ? "Collapsed" : "Collapse CIDRs"}${savedPct > 0 ? ` (−${savedPct}%)` : ""}</button>
    </div>
  </div>`;

  const tabsHtml = `<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;margin-bottom:10px;">
    <div class="seg" role="group" aria-label="ASN modal view">
      <button type="button" id="asn-btn-cidrs" class="${st.tab === "cidrs" ? "active" : ""}" aria-pressed="${String(st.tab === "cidrs")}" data-action="asn-tab-cidrs">Browse CIDRs (${allMode.length.toLocaleString()})</button>
      <button type="button" id="asn-btn-breakdown" class="${st.tab === "breakdown" ? "active" : ""}" aria-pressed="${String(st.tab === "breakdown")}" data-action="asn-tab-breakdown">Breakdown &amp; DB-IP (${bdCount})</button>
    </div>
    ${renderAsnPivotLinks(b.asn)}
  </div>`;

  const paneHtml = st.tab === "cidrs"
    ? `<div id="asn-pane-cidrs">
        <div class="modal-cidr-toolbar">
          <input id="asn-modal-search" class="search-box mono" style="flex:1;min-width:min(220px,100%);" value="${escHtml(st.query)}" placeholder="Filter CIDRs, check an IP, or match list name…" aria-label="Filter ASN CIDRs" />
          <button type="button" class="btn btn-xs" id="asn-copy-vis-btn" data-action="asn-copy-vis">Copy Filtered</button>
        </div>
        <div class="asn-filter-bar" id="asn-filter-bar"></div>
        <div id="asn-cidr-table-wrap"></div>
        <div id="asn-cidr-pager" class="modal-cidr-pager"></div>
      </div>`
    : `<div id="asn-pane-breakdown"></div>`;

  root.innerHTML = allowWarnHtml + truncNote + kpisHtml + actionsHtml + tabsHtml + paneHtml;

  if (st.tab === "cidrs") {
    applyAsnModalFilters();
  } else {
    renderAsnModalBreakdown();
  }
}

function switchAsnModalTab(tab) {
  if (!ASN_MODAL_STATE?.bundle) return;
  ASN_MODAL_STATE.tab = tab === "breakdown" ? "breakdown" : "cidrs";
  renderAsnModalBody();
}

function toggleAsnModalCollapsed() {
  if (!ASN_MODAL_STATE?.bundle) return;
  ASN_MODAL_STATE.collapsed = !ASN_MODAL_STATE.collapsed;
  ASN_MODAL_STATE.page = 0;
  renderAsnModalBody();
}

function setAsnModalFilter(kind, val) {
  if (!ASN_MODAL_STATE?.bundle) return;
  if (kind === "family") ASN_MODAL_STATE.family = val;
  else if (kind === "verdict") ASN_MODAL_STATE.verdict = val;
  ASN_MODAL_STATE.page = 0;
  if (ASN_MODAL_STATE.tab !== "cidrs") {
    ASN_MODAL_STATE.tab = "cidrs";
    renderAsnModalBody();
  } else {
    applyAsnModalFilters();
  }
}

function filterAsnModalCidrs(rawQuery) {
  if (!ASN_MODAL_STATE?.bundle) return;
  ASN_MODAL_STATE.query = String(rawQuery || "");
  ASN_MODAL_STATE.page = 0;
  applyAsnModalFilters();
}

function applyAsnModalFilters() {
  const st = ASN_MODAL_STATE;
  if (!st?.bundle) return;
  const famRows = getAsnModeRows(st, st.family);
  const vCounts = countAsnVerdicts(famRows);
  const allRows = getAsnModeRows(st, "all");
  const v4Cnt = getAsnModeRows(st, "ipv4").length;
  const v6Cnt = getAsnModeRows(st, "ipv6").length;

  const filterBar = document.getElementById("asn-filter-bar");
  if (filterBar) {
    const famBtn = (val, lbl, cnt) => `<button type="button" class="filter-pill ${st.family === val ? "active" : ""}" aria-pressed="${String(st.family === val)}" data-action="asn-fam" data-fam="${val}">${lbl} (${cnt.toLocaleString()})</button>`;
    const verBtn = (val, lbl, cnt) => `<button type="button" class="filter-pill ${st.verdict === val ? "active" : ""}" aria-pressed="${String(st.verdict === val)}" data-action="asn-verdict" data-verdict="${val}">${lbl}: ${cnt.toLocaleString()}</button>`;
    filterBar.innerHTML = [
      famBtn("all", "All", allRows.length),
      famBtn("ipv4", "IPv4", v4Cnt),
      famBtn("ipv6", "IPv6", v6Cnt),
      `<span class="muted" style="margin:0 2px;">|</span>`,
      verBtn("all", "Any", vCounts.all),
      vCounts.BLOCK ? verBtn("BLOCK", "BLOCK", vCounts.BLOCK) : "",
      vCounts.CHALLENGE ? verBtn("CHALLENGE", "CHALLENGE", vCounts.CHALLENGE) : "",
      vCounts.ALLOW ? verBtn("ALLOW", "ALLOW", vCounts.ALLOW) : "",
      verBtn("CLEAN", "CLEAN", vCounts.CLEAN),
      vCounts.UNCHECKED ? verBtn("UNCHECKED", "UNCHECKED", vCounts.UNCHECKED) : "",
    ].join("");
  }

  let out = st.verdict === "all" ? famRows : famRows.filter(r => r.verdict === st.verdict);
  const q = (st.query || "").trim();
  if (q) {
    const qLow = q.toLowerCase();
    const parsed = validateAndParseQuery(q);
    out = out.filter(r => {
      if (parsed && parsed.isV6 === r.isV6 && r.start <= parsed.end && r.end >= parsed.start) return true;
      if (r.prefix.toLowerCase().includes(qLow)) return true;
      if (r.matches.some(m => m.key.toLowerCase().includes(qLow) || (m.info.label || "").toLowerCase().includes(qLow))) return true;
      return false;
    });
  }

  st.filtered = out.slice();
  sortAsnFilteredRows();
  renderAsnModalCidrPage();
}

function stepAsnModalPage(delta) {
  const st = ASN_MODAL_STATE;
  if (!st?.bundle) return;
  const totalPages = Math.max(1, Math.ceil((st.filtered?.length || 0) / st.pageSize));
  st.page = Math.min(totalPages - 1, Math.max(0, st.page + delta));
  renderAsnModalCidrPage();
}

function renderAsnModalCidrPage() {
  const wrap = document.getElementById("asn-cidr-table-wrap");
  const pager = document.getElementById("asn-cidr-pager");
  const copyVisBtn = document.getElementById("asn-copy-vis-btn");
  const st = ASN_MODAL_STATE;
  if (!wrap || !pager || !st) return;
  const filtered = st.filtered || [];
  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / st.pageSize));
  const startIdx = st.page * st.pageSize;
  const slice = filtered.slice(startIdx, startIdx + st.pageSize);

  if (copyVisBtn) {
    copyVisBtn.textContent = `Copy Filtered (${total.toLocaleString()})`;
    copyVisBtn.disabled = total === 0;
  }

  const headHtml = asnSortHeadHtml("cidrs", [
    { key: "cidr", label: "CIDR", sortable: true },
    { key: "range", label: "IP Range", sortable: true },
    { key: "size", label: "IPs / Space", sortable: true },
    { key: "verdict", label: "Verdict & Matched Lists", sortable: true },
    { key: "actions", label: "Actions", sortable: false },
  ], st.sort?.cidrs || ASN_SORT_DEFAULTS.cidrs);

  const rows = slice.map(r => {
    const startStr = r.isV6 ? fmtIPv6(r.start) : fmtIPv4(r.start);
    const endStr = r.isV6 ? fmtIPv6(r.end) : fmtIPv4(r.end);
    const sizeStr = fmtAsnSpace(r.size, r.isV6);
    const mergedNote = st.collapsed && r.mergedFrom > 1
      ? `<div class="muted-xs">merged from ${r.mergedFrom} announced</div>`
      : "";
    const listTags = r.matches.length
      ? r.matches.slice(0, 4).map(m => `<button type="button" class="tag tag-${m.info.posture}" style="cursor:pointer;margin-right:4px;margin-top:2px;" data-action="show-list" data-key="${escHtml(m.key)}">${escHtml(m.info.label)}</button>`).join("")
        + (r.matches.length > 4 ? `<span class="muted-xs">+${r.matches.length - 4}</span>` : "")
      : (r.verdict === "UNCHECKED" ? `<span class="muted-xs">Beyond ${st.bundle.cap}-prefix check cap</span>` : `<span class="muted-xs">No list hits</span>`);
    return `<tr>
      <td class="mono" style="white-space:nowrap;"><b>${escHtml(r.prefix)}</b>${mergedNote}</td>
      <td class="mono muted-xs wrap-sub">${r.start === r.end ? "Single host" : `${escHtml(startStr)} – ${escHtml(endStr)}`}</td>
      <td class="mono muted-xs" style="white-space:nowrap;">${escHtml(sizeStr)}</td>
      <td class="wrap-cell"><span class="tag ${r.vCls}" style="margin-right:4px;">${escHtml(r.verdict)}</span>${listTags}</td>
      <td class="cell-actions">
        <button type="button" class="btn btn-xs" data-copy="${escHtml(r.prefix)}">Copy</button>
        <button type="button" class="btn btn-xs" data-action="lookup-modal" data-ip="${escHtml(r.prefix)}">${r.start === r.end ? "Check IP" : "Check CIDR"}</button>
      </td>
    </tr>`;
  }).join("");

  wrap.innerHTML = `<div class="table-wrap keep-scroll" style="border:1px solid var(--border);border-radius:6px;max-height:360px;overflow-y:auto;">
    <table>
      <thead><tr>${headHtml}</tr></thead>
      <tbody>${rows || `<tr><td colspan="5" class="muted" style="text-align:center;padding:16px;">No CIDRs match your current filters.</td></tr>`}</tbody>
    </table>
  </div>`;

  const rangeLabel = total === 0
    ? "0 matching CIDRs"
    : `Showing ${(startIdx + 1).toLocaleString()}–${Math.min(startIdx + st.pageSize, total).toLocaleString()} of ${total.toLocaleString()} CIDRs (page ${st.page + 1} / ${totalPages})`;
  pager.innerHTML = `<span class="mono">${rangeLabel}</span>
    <div style="display:flex;gap:6px;">
      <button type="button" class="btn btn-xs" data-action="asn-prev" ${st.page <= 0 ? "disabled" : ""}>← Prev</button>
      <button type="button" class="btn btn-xs" data-action="asn-next" ${st.page >= totalPages - 1 ? "disabled" : ""}>Next →</button>
    </div>`;
}

function renderAsnModalBreakdown() {
  const pane = document.getElementById("asn-pane-breakdown");
  const st = ASN_MODAL_STATE;
  if (!pane || !st?.bundle) return;
  const b = st.bundle;
  const sortState = st.sort || ASN_SORT_DEFAULTS;
  const orderRank = { bad: 0, warn: 1, good: 2 };
  const modeLbl = st.collapsed ? "Collapsed" : "Announced";
  const v4Items = st.collapsed ? b.collapsedV4 : b.announcedV4;
  const v6Items = st.collapsed ? b.collapsedV6 : b.announcedV6;

  // --- 1. DB-IP Lite Enrichment Sub-Tables ---
  const dbip = getAsnDbipInfo(b.asn);
  const rec = dbip.record;
  const vintageTag = dbip.vintage ? `DB-IP Lite ${escHtml(dbip.vintage)}` : "DB-IP Lite";
  const rirLabel = b.rirCountry ? `${fmtCountryName(b.rirCountry)} (${b.rirCountry})` : "—";
  let dbipHtml = "";

  if (rec) {
    const totalListed = (rec.e4 || 0) + (rec.e6 || 0);
    const otherOrgs = Array.isArray(rec.os) && rec.os.length ? `Also seen as: ${rec.os.join("; ")}` : (dbip.source === "manifest" ? "Top-10 manifest aggregate" : "Primary DB-IP org");
    const countryCnt = Array.isArray(rec.c) ? rec.c.length : 0;
    const dbipKpis = `<div class="diff-kpis asn-modal-kpis" style="margin-bottom:10px;">
      <div class="diff-kpi">
        <div class="lbl">DB-IP Org</div>
        <div class="val" style="font-size:13px;font-family:var(--sans);line-height:1.25;">${escHtml(rec.o || b.holder || "—")}</div>
        <div class="sub">${escHtml(otherOrgs)}</div>
      </div>
      <div class="diff-kpi">
        <div class="lbl">Listed Entries</div>
        <div class="val">${totalListed.toLocaleString()}</div>
        <div class="sub">${(rec.e4 || 0).toLocaleString()} v4 · ${(rec.e6 || 0).toLocaleString()} v6</div>
      </div>
      <div class="diff-kpi">
        <div class="lbl">Unique IPv4 Listed</div>
        <div class="val">${(rec.a4 || 0).toLocaleString()}</div>
        <div class="sub">${dbip.source === "sidecar" ? "deduplicated across lists" : "from top-10 lists"}</div>
      </div>
      <div class="diff-kpi">
        <div class="lbl">${countryCnt ? "DB-IP Countries" : "RIR Country"}</div>
        <div class="val">${countryCnt ? countryCnt.toLocaleString() : escHtml(b.rirCountry || "—")}</div>
        <div class="sub">${countryCnt ? (b.rirCountry ? `RIR: ${escHtml(b.rirCountry)}` : "registered ranges") : escHtml(b.rirCountry ? fmtCountryName(b.rirCountry) : "registered")}</div>
      </div>
    </div>`;

    // DB-IP List Footprint (sortable)
    const dListSort = sortState.dbip_lists || ASN_SORT_DEFAULTS.dbip_lists;
    const dListMul = dListSort.dir === "desc" ? -1 : 1;
    const dListRows = (rec.l || []).map(([key, entries, a4]) => {
      const info = META_INFO[key] || { label: key, posture: "warn" };
      const isV6 = Boolean((MANIFEST?.ipv6_lists || {})[key]);
      const share = totalListed ? entries / totalListed : 0;
      return { key, label: info.label || key, posture: info.posture || "warn", family: isV6 ? "IPv6" : "IPv4", entries: entries || 0, a4: a4 || 0, share };
    }).sort((x, y) => {
      let d = 0;
      if (dListSort.col === "posture") d = (orderRank[x.posture] ?? 9) - (orderRank[y.posture] ?? 9);
      else if (dListSort.col === "list") d = x.label.localeCompare(y.label);
      else if (dListSort.col === "family") d = x.family.localeCompare(y.family);
      else if (dListSort.col === "a4") d = x.a4 - y.a4;
      else if (dListSort.col === "share") d = x.share - y.share;
      else d = x.entries - y.entries;
      return d !== 0 ? d * dListMul : y.entries - x.entries || x.key.localeCompare(y.key);
    });
    const dListHead = asnSortHeadHtml("dbip_lists", [
      { key: "posture", label: "Posture", sortable: true },
      { key: "list", label: "List", sortable: true },
      { key: "family", label: "Family", sortable: true },
      { key: "entries", label: "Entries", sortable: true },
      { key: "a4", label: "IPv4 Addrs", sortable: true },
      { key: "share", label: "Share", sortable: true },
    ], dListSort);
    const dListBody = dListRows.map(r => `<tr>
      <td><span class="tag tag-${escHtml(r.posture)}">${escHtml(r.posture.toUpperCase())}</span></td>
      <td class="wrap-sub"><button type="button" class="asn-link" data-action="show-list" data-key="${escHtml(r.key)}"><b>${escHtml(r.label)}</b></button><div class="mono muted-xs">${escHtml(r.key)}</div></td>
      <td class="mono muted">${r.family}</td>
      <td class="mono">${r.entries.toLocaleString()}</td>
      <td class="mono muted-xs">${r.family === "IPv6" ? "—" : r.a4.toLocaleString()}</td>
      <td class="mono muted-xs">${fmtSharePct(r.share)}</td>
    </tr>`).join("");
    const dListTable = `<div class="group-label" style="margin-top:0;margin-bottom:6px;">DB-IP List Footprint (${dListRows.length} ${dbip.source === "sidecar" ? "lists across all published CIDRs" : "lists in manifest top-10"})</div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:4px;">
        <table><thead><tr>${dListHead}</tr></thead><tbody>${dListBody}</tbody></table>
      </div>
      <div class="muted-xs" style="margin-bottom:12px;">Share is % of this ASN's unique listed entries; preset &amp; top-100k lists overlap, so values can sum above 100%.</div>`;

    // DB-IP Registered Countries (sortable)
    let countriesHtml = "";
    if (Array.isArray(rec.c) && rec.c.length) {
      const cSort = sortState.dbip_countries || ASN_SORT_DEFAULTS.dbip_countries;
      const cMul = cSort.dir === "desc" ? -1 : 1;
      const cTotal = totalListed || rec.c.reduce((s, x) => s + (x[1] || 0), 0);
      const cRows = rec.c.map(([cc, entries, a4, e6]) => ({
        cc,
        name: fmtCountryName(cc),
        entries: entries || 0,
        a4: a4 || 0,
        e6: e6 || 0,
        share: cTotal ? (entries || 0) / cTotal : 0,
      })).sort((x, y) => {
        let d = 0;
        if (cSort.col === "country") d = x.name.localeCompare(y.name);
        else if (cSort.col === "a4") d = x.a4 - y.a4;
        else if (cSort.col === "e6") d = x.e6 - y.e6;
        else if (cSort.col === "share") d = x.share - y.share;
        else d = x.entries - y.entries;
        return d !== 0 ? d * cMul : y.entries - x.entries || x.cc.localeCompare(y.cc);
      });
      const cHead = asnSortHeadHtml("dbip_countries", [
        { key: "country", label: "Country (Registered)", sortable: true },
        { key: "entries", label: "Entries", sortable: true },
        { key: "share", label: "Share", sortable: true },
        { key: "a4", label: "IPv4 Addrs", sortable: true },
        { key: "e6", label: "v6 Entries", sortable: true },
      ], cSort);
      const cBody = cRows.map(r => `<tr>
        <td class="wrap-sub"><b>${escHtml(r.name)}</b> <span class="mono muted-xs">${escHtml(r.cc)}</span></td>
        <td class="mono">${r.entries.toLocaleString()}</td>
        <td class="mono muted-xs">${fmtSharePct(r.share)}</td>
        <td class="mono muted-xs">${r.a4.toLocaleString()}</td>
        <td class="mono muted-xs">${r.e6.toLocaleString()}</td>
      </tr>`).join("");
      countriesHtml = `<div>
        <div class="group-label" style="margin-top:0;margin-bottom:6px;">DB-IP Registered Countries (Top ${cRows.length})</div>
        <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
          <table><thead><tr>${cHead}</tr></thead><tbody>${cBody}</tbody></table>
        </div>
        <div class="muted-xs" style="margin-top:4px;">Registry country of the covering DB-IP range, not user geolocation.</div>
      </div>`;
    }

    // DB-IP VPN Providers (sortable, shown when build provenance exists)
    let provsHtml = "";
    if (Array.isArray(rec.p) && rec.p.length) {
      const pSort = sortState.dbip_providers || ASN_SORT_DEFAULTS.dbip_providers;
      const pMul = pSort.dir === "desc" ? -1 : 1;
      const pTotal = rec.p.reduce((s, x) => s + (x[1] || 0), 0);
      const pRows = rec.p.map(([provider, entries, a4]) => ({
        provider,
        entries: entries || 0,
        a4: a4 || 0,
        share: pTotal ? (entries || 0) / pTotal : 0,
      })).sort((x, y) => {
        let d = 0;
        if (pSort.col === "provider") d = x.provider.localeCompare(y.provider);
        else if (pSort.col === "a4") d = x.a4 - y.a4;
        else if (pSort.col === "share") d = x.share - y.share;
        else d = x.entries - y.entries;
        return d !== 0 ? d * pMul : y.entries - x.entries || x.provider.localeCompare(y.provider);
      });
      const pHead = asnSortHeadHtml("dbip_providers", [
        { key: "provider", label: "VPN Provider", sortable: true },
        { key: "entries", label: "Entries", sortable: true },
        { key: "share", label: "Share", sortable: true },
        { key: "a4", label: "IPv4 Addrs", sortable: true },
      ], pSort);
      const pBody = pRows.map(r => `<tr>
        <td class="wrap-sub"><b>${escHtml(r.provider)}</b></td>
        <td class="mono">${r.entries.toLocaleString()}</td>
        <td class="mono muted-xs">${fmtSharePct(r.share)}</td>
        <td class="mono muted-xs">${r.a4.toLocaleString()}</td>
      </tr>`).join("");
      provsHtml = `<div>
        <div class="group-label" style="margin-top:0;margin-bottom:6px;">VPN Provider Attribution (Provenance)</div>
        <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
          <table><thead><tr>${pHead}</tr></thead><tbody>${pBody}</tbody></table>
        </div>
      </div>`;
    }

    const subGrid = countriesHtml && provsHtml
      ? `<div class="diff-cols" style="margin-bottom:14px;">${countriesHtml}${provsHtml}</div>`
      : (countriesHtml || provsHtml ? `<div style="margin-bottom:14px;">${countriesHtml}${provsHtml}</div>` : "");

    const dbipScopeNote = dbip.source === "sidecar"
      ? `${vintageTag} · ${dbip.asnCount.toLocaleString()} ASNs indexed (≥${dbip.minEntries} entries or manifest top-10)`
      : `${vintageTag} · manifest top-10 fallback`;
    dbipHtml = `<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:6px;margin-bottom:6px;">
        <div class="group-label" style="margin:0;">DB-IP Lite Profile</div>
        <span class="muted-xs mono">${dbipScopeNote}</span>
      </div>
      ${dbipKpis}${dListTable}${subGrid}`;
  } else {
    const noteParts = [];
    if (b.rirCountry) noteParts.push(`RIR registered country: <b>${escHtml(rirLabel)}</b>.`);
    noteParts.push(dbip.asnCount
      ? `Not in the ${dbip.asnCount.toLocaleString()} DB-IP Lite ASNs indexed with ≥${dbip.minEntries} entries (low or zero footprint across published lists).`
      : `DB-IP Lite ASN index unavailable; showing live RIPEstat check below.`);
    dbipHtml = `<div class="muted-xs" style="padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg);margin-bottom:12px;">
      <b>${vintageTag}:</b> ${noteParts.join(" ")}
    </div>`;
  }

  // --- 2. Live RIPEstat Check Breakdown (Sortable) ---
  const liveSort = sortState.live_lists || ASN_SORT_DEFAULTS.live_lists;
  const liveMul = liveSort.dir === "desc" ? -1 : 1;
  const sortedLiveLists = b.listSummary.slice().sort((x, y) => {
    let d = 0;
    if (liveSort.col === "posture") d = (orderRank[x.info.posture] ?? 9) - (orderRank[y.info.posture] ?? 9);
    else if (liveSort.col === "list") d = (x.info.label || x.key).localeCompare(y.info.label || y.key);
    else if (liveSort.col === "space") d = asnCompareBigOrNum(x.size, y.size);
    else d = x.count - y.count;
    return d !== 0 ? d * liveMul : y.count - x.count || x.key.localeCompare(y.key);
  });
  const liveHead = asnSortHeadHtml("live_lists", [
    { key: "posture", label: "Posture", sortable: true },
    { key: "list", label: "List", sortable: true },
    { key: "hits", label: "Prefix Hits", sortable: true },
    { key: "space", label: "Matched Space", sortable: true },
  ], liveSort);
  const listRows = sortedLiveLists.map(x => `<tr>
    <td><span class="tag tag-${escHtml(x.info.posture)}">${escHtml((x.info.posture || "warn").toUpperCase())}</span></td>
    <td class="wrap-sub"><button type="button" class="asn-link" data-action="show-list" data-key="${escHtml(x.key)}"><b>${escHtml(x.info.label)}</b></button><div class="mono muted-xs">${x.isV6 ? "IPv6" : "IPv4"} · ${escHtml(x.key)}</div></td>
    <td class="mono">${x.count.toLocaleString()}</td>
    <td class="mono muted-xs" style="white-space:nowrap;">${escHtml(fmtAsnSpace(x.size, x.isV6))}</td>
  </tr>`).join("");

  const renderBuckets = (items, isV6, tableId) => {
    if (!items.length) return `<div class="muted-sm" style="padding:12px;">No ${isV6 ? "IPv6" : "IPv4"} prefixes announced.</div>`;
    const bkSort = sortState[tableId] || ASN_SORT_DEFAULTS[tableId];
    const bkMul = bkSort.dir === "desc" ? -1 : 1;
    const buckets = asnSizeBuckets(items, isV6).map(bk => ({
      ...bk,
      pct: items.length ? (bk.count / items.length) * 100 : 0,
    })).sort((x, y) => {
      let d = 0;
      if (bkSort.col === "bucket") d = x.min - y.min;
      else if (bkSort.col === "share") d = x.pct - y.pct;
      else if (bkSort.col === "space") d = asnCompareBigOrNum(x.size, y.size);
      else d = x.count - y.count;
      return d !== 0 ? d * bkMul : x.min - y.min;
    });
    const head = asnSortHeadHtml(tableId, [
      { key: "bucket", label: "Prefix Size", sortable: true },
      { key: "count", label: "Count", sortable: true },
      { key: "share", label: "Share", sortable: true },
      { key: "space", label: isV6 ? "Space" : "IPs", sortable: true },
    ], bkSort);
    const rows = buckets.map(bk => {
      const barW = bk.count ? Math.max(2, Math.round(bk.pct)) : 0;
      return `<tr>
        <td class="mono" style="white-space:nowrap;"><b>${escHtml(bk.label)}</b></td>
        <td class="mono">${bk.count.toLocaleString()}</td>
        <td><div class="bar-track" title="${bk.pct.toFixed(1)}%"><div class="bar-val ${bk.pct < 20 ? "mid" : ""}" style="width:${barW}%;"></div></div></td>
        <td class="mono muted-xs" style="white-space:nowrap;">${escHtml(fmtAsnSpace(bk.size, isV6))}</td>
      </tr>`;
    }).join("");
    return `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table>
    </div>`;
  };

  const savedV4 = b.announcedV4.length - b.collapsedV4.length;
  const savedV6 = b.announcedV6.length - b.collapsedV6.length;
  const collapseSummary = b.totalPrefixes > 0
    ? ((savedV4 > 0 || savedV6 > 0)
        ? `<div class="muted-xs" style="margin-bottom:10px;">Collapsing reduces firewall entries from <b>${b.totalPrefixes.toLocaleString()}</b> announced → <b>${(b.collapsedV4.length + b.collapsedV6.length).toLocaleString()}</b> minimal CIDRs (${savedV4 > 0 ? `−${savedV4} IPv4` : "0 IPv4"}, ${savedV6 > 0 ? `−${savedV6} IPv6` : "0 IPv6"}).</div>`
        : `<div class="muted-xs" style="margin-bottom:10px;">All announced prefixes are already non-overlapping and minimal.</div>`)
    : "";

  const liveHtml = b.totalPrefixes > 0
    ? `${collapseSummary}
      <div class="group-label" style="margin-top:0;margin-bottom:6px;">Live Check: Matched Lists Summary (${b.checkedCount.toLocaleString()} checked)</div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:14px;">
        <table>
          <thead><tr>${liveHead}</tr></thead>
          <tbody>${listRows || `<tr><td colspan="4" class="muted" style="text-align:center;padding:14px;">No overlaps with published IP lists.</td></tr>`}</tbody>
        </table>
      </div>
      <div class="diff-cols">
        <div>
          <div class="group-label" style="margin-top:0;margin-bottom:6px;">IPv4 Size Distribution (${modeLbl})</div>
          ${renderBuckets(v4Items, false, "v4_dist")}
        </div>
        <div>
          <div class="group-label" style="margin-top:0;margin-bottom:6px;">IPv6 Size Distribution (${modeLbl})</div>
          ${renderBuckets(v6Items, true, "v6_dist")}
        </div>
      </div>`
    : "";

  const asnVpnSlot = `<div id="asn-vpn-providers-wrap" style="margin-top:14px;"></div>`;
  pane.innerHTML = dbipHtml + liveHtml + asnVpnSlot;
  const asnCode = String(b.asn || "").toUpperCase().startsWith("AS") ? String(b.asn).toUpperCase() : `AS${b.asn}`;
  const asnSeq = ASN_MODAL_SEQ;
  loadVpnHostsAnalytics().then(anl => {
    if (asnSeq !== ASN_MODAL_SEQ) return;
    const slot = document.getElementById("asn-vpn-providers-wrap");
    if (!slot || !anl) return;
    const provHits = anl.providersList
      .map(p => {
        const hit = p.topAsns.find(a => a.asn === asnCode);
        return hit ? { prov: p.prov, ips: hit.ips } : null;
      })
      .filter(Boolean)
      .sort((x, y) => y.ips - x.ips);
    if (!provHits.length) return;
    const totalVpnIps = provHits.reduce((s, r) => s + r.ips, 0);
    const maxI = provHits[0].ips || 1;
    const rows = provHits.map(r => `<tr>
      <td><button type="button" class="asn-link" data-action="vpn-provider-analysis" data-prov="${escHtml(r.prov)}"><b>${escHtml(r.prov)}</b></button></td>
      <td class="mono">${r.ips.toLocaleString()}</td>
      <td class="anl-bar-cell"><div class="bar-track"><div class="bar-val" style="width:${Math.max(2, Math.round(r.ips / maxI * 100))}%"></div></div><span class="mono muted-xs">${totalVpnIps ? (r.ips / totalVpnIps * 100).toFixed(1) : 0}%</span></td>
    </tr>`).join("");
    slot.innerHTML = `<div class="group-label" style="margin-bottom:6px;">VPN Providers Hosted on ${escHtml(asnCode)} (${provHits.length} provider${provHits.length === 1 ? "" : "s"}, ${totalVpnIps.toLocaleString()} VPN IPs)</div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table><thead><tr><th>VPN Provider</th><th>VPN IPs</th><th>Share on ${escHtml(asnCode)}</th></tr></thead><tbody>${rows}</tbody></table>
      </div>`;
  }).catch(() => {});
}

function exportAsnCsv() {
  if (!LAST_ASN_ROWS.length) return;
  const { org, country } = getAsnOrgAndCountry(LAST_ASN_BUNDLE);
  const lines = ["asn,org,country,prefix,family,verdict,matched_count,lists"];
  for (const r of LAST_ASN_ROWS) {
    lines.push([
      csvCell(LAST_ASN_LABEL),
      csvCell(org),
      csvCell(country),
      csvCell(r.prefix),
      csvCell(r.isV6 ? "IPv6" : "IPv4"),
      csvCell(r.verdict),
      r.matches.length,
      csvCell(r.matches.map(m => m.key).join(";")),
    ].join(","));
  }
  downloadBlob([lines.join("\n") + "\n"], `ip-lists_${LAST_ASN_LABEL.toLowerCase()}_prefixes.csv`, "text/csv;charset=utf-8");
}

function copyInlineAsnCidrs(family, btn) {
  if (!LAST_ASN_BUNDLE) return;
  const rows = family === "ipv4"
    ? LAST_ASN_BUNDLE.announcedV4
    : family === "ipv6"
      ? LAST_ASN_BUNDLE.announcedV6
      : [...LAST_ASN_BUNDLE.announcedV4, ...LAST_ASN_BUNDLE.announcedV6];
  if (!rows.length) return;
  copyText(rows.map(r => r.prefix).join("\n"), btn);
}

function sortInlineAsnTable(col) {
  if (!LAST_ASN_ROWS.length || !col) return;
  LAST_INLINE_ASN_SORT = asnNextSort(LAST_INLINE_ASN_SORT, col, asnColFirstDir("inline", col));
  renderInlineAsnTable();
}

function renderInlineAsnTable() {
  const wrap = document.getElementById("inline-asn-table-wrap");
  if (!wrap || !LAST_ASN_ROWS.length) return;
  const s = LAST_INLINE_ASN_SORT;
  const mul = s.dir === "desc" ? -1 : 1;
  const rank = { BLOCK: 0, CHALLENGE: 1, ALLOW: 2, CLEAN: 3, UNCHECKED: 4 };
  const sorted = LAST_ASN_ROWS.slice().sort((a, b) => {
    let d = 0;
    if (s.col === "prefix") d = a.isV6 === b.isV6 ? asnCompareBigOrNum(a.start, b.start) : (a.isV6 ? 1 : -1);
    else if (s.col === "family") d = (a.isV6 ? 1 : 0) - (b.isV6 ? 1 : 0);
    else if (s.col === "lists") d = a.matches.length - b.matches.length;
    else {
      d = (rank[a.verdict] ?? 9) - (rank[b.verdict] ?? 9);
      if (d === 0) d = b.matches.length - a.matches.length;
    }
    return d !== 0 ? d * mul : a.prefix.localeCompare(b.prefix);
  });
  const headHtml = asnSortHeadHtml("inline", [
    { key: "prefix", label: "Prefix", sortable: true },
    { key: "family", label: "Family", sortable: true },
    { key: "verdict", label: "Verdict", sortable: true },
    { key: "lists", label: "Matched Lists", sortable: true },
    { key: "inspect", label: "Inspect", sortable: false },
  ], s, "inline-asn-sort");
  const tableRows = sorted.map(r => {
    const listTags = r.matches.length
      ? r.matches.slice(0, 6).map(m => `<button type="button" class="tag tag-${m.info.posture}" style="cursor:pointer;margin-right:4px;margin-top:2px;" data-action="show-list" data-key="${escHtml(m.key)}">${escHtml(m.info.label)}</button>`).join("")
        + (r.matches.length > 6 ? `<span class="muted-xs">+${r.matches.length - 6} more</span>` : "")
      : `<span class="muted">No list hits</span>`;
    return `<tr>
      <td class="mono" style="white-space:nowrap;"><b>${escHtml(r.prefix)}</b></td>
      <td class="mono muted">${r.isV6 ? "IPv6" : "IPv4"}</td>
      <td><span class="tag ${r.vCls}">${escHtml(r.verdict)}</span></td>
      <td class="wrap-cell">${listTags}</td>
      <td><button type="button" class="btn btn-xs" data-action="quick-lookup" data-ip="${escHtml(r.prefix)}">Check</button></td>
    </tr>`;
  }).join("");
  wrap.innerHTML = `<table><thead><tr>${headHtml}</tr></thead><tbody>${tableRows}</tbody></table>`;
}

async function runAsnLookup(asn) {
  const statusEl = document.getElementById("lookup-status");
  const resEl = document.getElementById("lookup-results");
  const btn = document.getElementById("lookup-btn");
  const includeFullRes = document.getElementById("lookup-include-res").checked;
  const deepLink = syncDeepLink(asn, includeFullRes);

  const mySeq = ++LOOKUP_SEQ;
  EXT_LOOKUP_SEQ++;
  btn.disabled = true;
  statusEl.style.display = "block";
  resEl.style.display = "none";
  statusEl.textContent = `Fetching announced prefixes and holder info for ${asn} from RIPEstat…`;
  const t0 = performance.now();

  try {
    const [bundle] = await Promise.all([
      fetchAsnBundle(asn, includeFullRes, msg => {
        if (mySeq === LOOKUP_SEQ) statusEl.textContent = msg;
      }),
      loadAsnBreakdownData(),
    ]);
    if (mySeq !== LOOKUP_SEQ) return;

    if (!bundle.totalPrefixes) {
      statusEl.textContent = `RIPEstat returned 0 announced prefixes for ${asn}.`;
      resEl.style.display = "block";
      resEl.innerHTML = `<div style="padding:12px 14px;border-radius:6px;border:1px solid var(--border-strong);background:var(--bg);">
        <span class="tag tag-neutral">NO PREFIXES</span>
        <span class="mono" style="margin-left:8px;font-weight:700;">${escHtml(asn)}</span>
        ${bundle.holder ? `<span class="muted" style="margin-left:6px;">${escHtml(bundle.holder)}</span>` : ""}
        <div class="muted-sm" style="margin-top:4px;">No currently announced IPv4/IPv6 prefixes found in RIPEstat routing data.</div>
      </div>${renderDeepLinkTip(deepLink)}`;
      return;
    }

    LAST_ASN_ROWS = [...bundle.announcedV4, ...bundle.announcedV6].filter(r => r.checked);
    LAST_ASN_BUNDLE = bundle;
    LAST_ASN_LABEL = asn;
    LAST_INLINE_ASN_SORT = { col: "verdict", dir: "asc" };
    const ms = Math.round(performance.now() - t0);
    statusEl.textContent = `Checked ${LAST_ASN_ROWS.length} announced prefixes for ${asn} in ${ms} ms${bundle.truncated ? ` (capped at ${bundle.cap}; ${bundle.totalPrefixes} total)` : ""}.`;
    resEl.style.display = "block";

    resEl.innerHTML = `<div style="border:1px solid var(--border);border-radius:6px;overflow:hidden;background:var(--bg);">
      <div style="padding:12px 14px;border-bottom:1px solid var(--border);display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
        <div>
          <span class="tag tag-neutral">ASN</span>
          <button type="button" class="asn-link mono" style="margin-left:8px;font-weight:700;font-size:14px;" data-action="asn-open-modal" data-asn="${escHtml(asn)}">${escHtml(asn)}</button>
          ${bundle.holder ? `<span style="margin-left:8px;font-weight:600;">${escHtml(bundle.holder)}</span>` : ""}
          <div class="muted-xs mono" style="margin-top:4px;">${bundle.announcedV4.length} IPv4 (${Number(bundle.uniqueV4Ips).toLocaleString()} IPs) · ${bundle.announcedV6.length} IPv6 announced prefixes${bundle.truncated ? ` · showing first ${bundle.cap}` : ""}</div>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">
          <button type="button" class="btn btn-xs btn-primary" data-action="asn-open-modal" data-asn="${escHtml(asn)}">Open in Window ↗</button>
          <button type="button" class="btn btn-xs" data-action="copy-inline-asn" data-fam="all">Copy All</button>
          <button type="button" class="btn btn-xs" data-action="copy-inline-asn" data-fam="ipv4" ${bundle.announcedV4.length ? "" : "disabled"}>Copy IPv4</button>
          <button type="button" class="btn btn-xs" data-action="copy-inline-asn" data-fam="ipv6" ${bundle.announcedV6.length ? "" : "disabled"}>Copy IPv6</button>
          <button type="button" class="btn btn-xs" data-action="export-asn-csv">Export CSV</button>
          <button type="button" class="btn btn-xs" data-copy="${escHtml(deepLink)}">Copy Link</button>
        </div>
      </div>
      <div style="padding:8px 14px;border-bottom:1px solid var(--border);display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:12px;">
        <span class="tag tag-bad">BLOCK: ${bundle.counts.bad}</span>
        <span class="tag tag-warn">CHALLENGE: ${bundle.counts.warn}</span>
        <span class="tag tag-good">ALLOW: ${bundle.counts.good}</span>
        <span class="tag tag-neutral">CLEAN: ${bundle.counts.clean}</span>
      </div>
      <div id="inline-asn-table-wrap" class="table-wrap" style="max-height:420px;overflow-y:auto;"></div>
    </div>${renderDeepLinkTip(deepLink)}`;
    renderInlineAsnTable();
  } catch (err) {
    if (mySeq !== LOOKUP_SEQ) return;
    statusEl.textContent = `ASN lookup error (${asn}): ${err.message}. RIPEstat may be blocked by a browser extension or rate-limited.`;
  } finally {
    if (mySeq === LOOKUP_SEQ) btn.disabled = false;
  }
}

async function runIpLookup() {
  if (!MANIFEST) return;
  const raw = document.getElementById("lookup-input").value;
  const statusEl = document.getElementById("lookup-status");
  const resEl = document.getElementById("lookup-results");
  const btn = document.getElementById("lookup-btn");

  const asn = parseAsnQuery(raw);
  if (asn) {
    await runAsnLookup(asn);
    return;
  }

  const parsed = validateAndParseQuery(raw);
  if (!parsed) {
    const dom = extractHostname(raw);
    if (dom) {
      await runDomainLookup(dom);
      return;
    }
    LOOKUP_SEQ++;
    EXT_LOOKUP_SEQ++;
    btn.disabled = false;
    statusEl.style.display = "block";
    statusEl.textContent = "Invalid IP, CIDR, domain, or ASN. Enter an IPv4/IPv6 address, CIDR (e.g. 185.220.101.0/24), domain (e.g. example.com), or ASN (e.g. AS13335).";
    resEl.style.display = "none";
    return;
  }

  const bogonPool = parsed.isV6 ? BOGONS_V6_RANGES : BOGONS_V4_RANGES;
  const bogonHits = findOverlappingRanges(bogonPool, parsed.start, parsed.end, 1);
  const fullyInBogon = bogonHits.length > 0 && bogonHits[0][0] <= parsed.start && bogonHits[0][1] >= parsed.end;
  if (fullyInBogon) {
    LOOKUP_SEQ++;
    EXT_LOOKUP_SEQ++;
    btn.disabled = false;
    const [bs, be, bcidr] = bogonHits[0];
    const bStart = parsed.isV6 ? fmtIPv6(bs) : fmtIPv4(bs);
    const bEnd = parsed.isV6 ? fmtIPv6(be) : fmtIPv4(be);
    const link = syncDeepLink(parsed.query, false);
    const mappedV4Btn = (parsed.isV6 && bcidr === "::ffff:0:0/96" && parsed.start === parsed.end)
      ? `<button type="button" class="btn btn-xs btn-primary" data-action="quick-lookup" data-ip="${escHtml(fmtIPv4(parsed.start & 0xffffffffn))}">Check IPv4 (${escHtml(fmtIPv4(parsed.start & 0xffffffffn))})</button>`
      : "";
    statusEl.style.display = "none";
    resEl.style.display = "block";
    resEl.innerHTML = `<div style="padding:12px 14px;border-radius:6px;border:1px solid var(--border-strong);background:var(--bg);display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
      <div>
        <span class="tag tag-neutral">NON-ROUTABLE / BOGON</span>
        <span class="mono" style="margin-left:8px;font-weight:700;">${escHtml(parsed.query)}</span>
        <span class="muted" style="margin-left:8px;">matches <code>${escHtml(bcidr)}</code> (<code>${escHtml(bStart)} – ${escHtml(bEnd)}</code>) — stripped from all lists by design.</span>
      </div>
      <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">${mappedV4Btn}<button type="button" class="btn btn-xs" data-copy="${escHtml(link)}">Copy Link</button></div>
    </div>${renderDeepLinkTip(link)}`;
    return;
  }

  const fam = parsed.isV6 ? "ipv6" : "ipv4";
  const map = getFamilyMap(fam);
  const includeFullRes = document.getElementById("lookup-include-res").checked;
  const keys = Object.keys(map).filter(k => includeFullRes || k !== "residential_proxies_ipv4");
  const deepLink = syncDeepLink(parsed.query, includeFullRes && !parsed.isV6);

  const mySeq = ++LOOKUP_SEQ;
  EXT_LOOKUP_SEQ++;
  btn.disabled = true;
  statusEl.style.display = "block";
  resEl.style.display = "none";
  const t0 = performance.now();
  statusEl.textContent = `Checking ${parsed.query} across ${keys.length} ${fam.toUpperCase()} lists…`;

  try {
    const matches = [];
    await Promise.all(keys.map(async k => {
      const ranges = await getIndexedList(map[k].file, parsed.isV6);
      const hits = findOverlappingRanges(ranges, parsed.start, parsed.end, 5);
      if (hits.length > 0) {
        matches.push({ key: k, file: map[k].file, hits, info: META_INFO[k] || { label: k, posture: "warn", tag: "LIST", action: "" } });
      }
    }));
    if (mySeq !== LOOKUP_SEQ) return;

    const ms = Math.round(performance.now() - t0);
    const order = { bad: 0, warn: 1, good: 2 };
    matches.sort((a, b) => (order[a.info.posture] ?? 1) - (order[b.info.posture] ?? 1) || a.key.localeCompare(b.key));

    const resMeta = (MANIFEST.lists || {}).residential_proxies_ipv4;
    const resNote = (!parsed.isV6 && !includeFullRes && resMeta) ? ` (excluding full ${fmtSize(resMeta.size_bytes)} residential list)` : "";
    statusEl.textContent = `Checked ${keys.length} ${fam.toUpperCase()} lists in ${ms} ms${resNote}.`;
    resEl.style.display = "block";
    const baseIp = parsed.isV6 ? fmtIPv6(parsed.start) : fmtIPv4(parsed.start);
    const baseIsBogon = findOverlappingRanges(bogonPool, parsed.start, parsed.start, 1).length > 0;
    const extShell = renderExternalContextShell(baseIp, parsed.isCidr);

    if (matches.length === 0) {
      LAST_LOOKUP_CTX = null;
      const resHint = (!parsed.isV6 && !includeFullRes)
        ? `<button type="button" class="btn btn-xs" data-action="lookup-with-res">Also check full 24h Residential Proxies</button>`
        : "";
      resEl.innerHTML = `<div style="padding:12px 14px;border-radius:6px;border:1px solid var(--good-border);background:var(--good-soft);display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
        <div>
          <span class="tag tag-good"><i class="dot dot-good"></i>NOT LISTED</span>
          <span class="mono" style="margin-left:8px;font-weight:700;">${escHtml(parsed.query)}</span>
          <span class="muted" style="margin-left:8px;">was not found on any of the ${keys.length} checked ${fam.toUpperCase()} feeds.</span>
        </div>
        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">${resHint}<button type="button" class="btn btn-xs" data-copy="${escHtml(deepLink)}">Copy Link</button></div>
      </div>${extShell}${renderDeepLinkTip(deepLink)}`;
    } else {
      LAST_LOOKUP_CTX = { query: parsed.query, start: parsed.start, end: parsed.end, isV6: parsed.isV6, fam, matches };
      const topPosture = matches[0].info.posture;
      const verdictMap = {
        bad:  { cls: "tag-bad",  dot: "dot-bad",  border: "var(--bad-border)",  bg: "var(--bad-soft)",  text: "BLOCK / HIGH RISK" },
        warn: { cls: "tag-warn", dot: "dot-warn", border: "var(--warn-border)", bg: "var(--warn-soft)", text: "CHALLENGE / POLICY" },
        good: { cls: "tag-good", dot: "dot-good", border: "var(--good-border)", bg: "var(--good-soft)", text: "TRUSTED / ALLOW" },
      };
      const v = verdictMap[topPosture] || verdictMap.warn;
      const rows = matches.map(m => {
        const shown = m.hits.slice(0, 4).map(h => fmtRangeDetail(h, parsed.isV6)).join('<div style="margin-top:4px;"></div>');
        const more = m.hits.length >= 5 ? '<div class="muted-xs" style="margin-top:3px;">+ additional overlapping CIDRs</div>' : "";
        return `<tr class="click-row" data-action="show-list" data-key="${escHtml(m.key)}" tabindex="0" role="button" title="Click to inspect details &amp; upstream sources">
          <td>${postureTag(m.key)}</td>
          <td><b>${escHtml(m.info.label)}</b> <span class="muted-xs">↗</span><div class="mono muted-xs">${escHtml(m.file)}</div></td>
          <td class="mono">${shown}${more}</td>
          <td class="wrap-cell muted">${escHtml(m.info.action)}</td>
          <td style="text-align:right;white-space:nowrap;"><button type="button" class="btn btn-xs" data-action="trace-lookup-source" data-key="${escHtml(m.key)}" data-stop aria-expanded="false" title="Dig into the exact member list, VPN provider, or upstream feed that matched ${escHtml(parsed.query)}">Trace ▾</button></td>
        </tr>
        <tr class="trace-row" data-trace-key="${escHtml(m.key)}" style="display:none;background:var(--surface-2);">
          <td colspan="5" style="padding:10px 14px;border-top:none;"></td>
        </tr>`;
      }).join("");

      const hasVpnHit = !parsed.isCidr && matches.some(m => m.key === "ultimate_vpn_ipv4" || m.key === "ultimate_vpn_ipv6");
      const vpnAttrSlot = hasVpnHit
        ? `<div id="vpn-attr-card" style="padding:9px 12px;border-radius:6px;border:1px solid var(--border);background:var(--surface);margin-bottom:10px;font-size:12.5px;">Checking exact VPN provider &amp; server hostname in <code>host_inventory.json</code>…</div>`
        : "";

      resEl.innerHTML = `<div style="padding:10px 14px;border-radius:6px;border:1px solid ${v.border};background:${v.bg};margin-bottom:10px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
        <div>
          <span class="tag ${v.cls}"><i class="dot ${v.dot}"></i>${v.text}</span>
          <span class="mono" style="margin-left:8px;font-weight:700;">${escHtml(parsed.query)}</span>
          <span class="muted" style="margin-left:8px;">matched <b>${matches.length}</b> ${fam.toUpperCase()} list${matches.length === 1 ? "" : "s"}</span>
        </div>
        <button type="button" class="btn btn-xs" data-copy="${escHtml(deepLink)}">Copy Link</button>
      </div>${vpnAttrSlot}
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table>
          <thead><tr><th>Posture</th><th>List</th><th>Matched CIDR &amp; IP Range</th><th>Recommended Action</th><th style="text-align:right;white-space:nowrap;">Source</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>${extShell}${renderDeepLinkTip(deepLink)}`;
      if (hasVpnHit) {
        const vpnListKey = parsed.isV6 ? "ultimate_vpn_ipv6" : "ultimate_vpn_ipv4";
        Promise.all([loadVpnHostInventory(), loadVpnIpHistory()]).then(([inv, hist]) => {
          if (mySeq !== LOOKUP_SEQ) return;
          const card = document.getElementById("vpn-attr-card");
          if (!card) return;
          const hits = findVpnIpMatches(inv, baseIp);
          const histRec = hist && hist.ips && hasOwn(hist.ips, baseIp) ? hist.ips[baseIp] : null;
          const histTag = histRec
            ? `<span class="muted-xs mono" style="margin-left:6px;">First seen ${escHtml(histRec.f || "—")} · Last seen ${escHtml(histRec.l || "—")}</span>`
            : "";
          if (!hits.length) {
            const histProvs = histRec && Array.isArray(histRec.p) && histRec.p.length
              ? ` Previously seen on <b>${histRec.p.map(escHtml).join(", ")}</b> (${escHtml(histRec.f || "?")} – ${escHtml(histRec.l || "?")}).`
              : "";
            card.innerHTML = `<b>VPN Provider Attribution:</b> Not directly bound to a current hostname in <code>host_inventory.json</code> (likely matched via a provider CIDR block or API-only exit).${histProvs} <button type="button" class="btn btn-xs" style="margin-left:6px;" data-action="vpn-hosts-browser">Browse All VPN Hosts</button>`;
            return;
          }
          const lines = hits.map(h => {
            const provHosts = inv.providers?.[h.prov]?.hosts || {};
            const metaTags = new Set();
            for (const hn of h.hosts.slice(0, 6)) {
              const hr = provHosts[hn];
              if (!hr) continue;
              if (hr.city) metaTags.add(hr.city);
              if (Array.isArray(hr.protocols)) hr.protocols.forEach(pr => metaTags.add(pr));
              if (hr.owned === true) metaTags.add("owned");
              if (hr.multihop) metaTags.add("multihop");
            }
            const metaBadges = [...metaTags].slice(0, 5).map(t => `<span class="tag tag-neutral" style="font-size:10px;padding:1px 5px;">${escHtml(t)}</span>`).join(" ");
            const shown = h.hosts.slice(0, 6).map(hn => `<code>${escHtml(hn)}</code>`).join(", ");
            const extra = h.hosts.length > 6 ? ` <span class="muted-xs">+${h.hosts.length - 6} more</span>` : "";
            const hasProbe = hasOwn((MANIFEST.scorecard?.live_dns_probes || {})[vpnListKey], h.prov);
            const v4Url = `./lists/vpn_intel/providers/${encodeURIComponent(h.slug)}_ipv4.txt`;
            const v6Url = `./lists/vpn_intel/providers/${encodeURIComponent(h.slug)}_ipv6.txt`;
            return `<div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:4px 0;">
              <div><span class="tag tag-warn">VPN</span> <button type="button" class="asn-link" style="margin-left:4px;" data-action="vpn-provider-analysis" data-prov="${escHtml(h.prov)}"><b>${escHtml(h.prov)}</b></button> ${metaBadges} <span class="muted">· ${shown}${extra}</span>${histTag}</div>
              <div style="display:flex;flex-wrap:wrap;gap:4px;">
                ${hasProbe ? `<button type="button" class="btn btn-xs" data-action="vpn-provider" data-prov="${escHtml(h.prov)}" data-list="${vpnListKey}">View Provider</button>` : ""}
                <button type="button" class="btn btn-xs" data-action="vpn-dl-prov" data-prov="${escHtml(h.prov)}" data-fmt="csv">CSV</button>
                <a class="btn btn-xs btn-link-xs" href="${escHtml(v4Url)}" target="_blank" rel="noopener noreferrer" title="View ${escHtml(h.prov)} IPv4 list in browser">v4 ↗</a>
                <a class="btn btn-xs btn-link-xs" href="${escHtml(v6Url)}" target="_blank" rel="noopener noreferrer" title="View ${escHtml(h.prov)} IPv6 list in browser">v6 ↗</a>
                <a class="btn btn-xs btn-link-xs" href="${escHtml(v4Url)}" download="${escHtml(h.slug)}_ipv4.txt">v4 .txt</a>
                <a class="btn btn-xs btn-link-xs" href="${escHtml(v6Url)}" download="${escHtml(h.slug)}_ipv6.txt">v6 .txt</a>
              </div>
            </div>`;
          }).join("");
          card.innerHTML = `<div class="muted-xs" style="font-weight:700;text-transform:uppercase;letter-spacing:0.04em;margin-bottom:3px;">Matched VPN Provider &amp; Server Hostname${hits.length > 1 ? "s" : ""}</div>${lines}`;
        }).catch(() => {
          if (mySeq !== LOOKUP_SEQ) return;
          const card = document.getElementById("vpn-attr-card");
          if (card) card.style.display = "none";
        });
      }
    }
    if (baseIsBogon) {
      const ctxBody = document.getElementById("ext-context-body");
      if (ctxBody) {
        ctxBody.innerHTML = `<div class="ext-cell" style="grid-column:1 / -1;"><div class="ext-label">External Context Skipped</div><div class="ext-sub">Base IP <code class="mono">${escHtml(baseIp)}</code> is non-routable / bogon space, so external BGP/Geo/RDAP lookups were skipped.</div></div>`;
      }
    } else {
      loadExternalContext(baseIp, parsed.start, parsed.isV6);
    }
  } catch (err) {
    if (mySeq !== LOOKUP_SEQ) return;
    statusEl.textContent = `Lookup error: ${err.message}`;
  } finally {
    if (mySeq === LOOKUP_SEQ) btn.disabled = false;
  }
}

// --- External IP Context & SOC Pivot Links ---
let LOOKUP_SEQ = 0;
let EXT_LOOKUP_SEQ = 0;
let visitorPrefillCancelled = false;
const EXT_CONTEXT_CACHE = new Map();

function escHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, ch => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[ch]));
}

// Only https: URLs may become hrefs; anything else renders as plain text.
function safeUrl(u) {
  try {
    const parsed = new URL(String(u ?? ""));
    return parsed.protocol === "https:" ? parsed.href : null;
  } catch (_) {
    return null;
  }
}

// Human age for manifest timestamps ("2026-12-18 22:47 UTC").
function fmtAge(utcStr) {
  const t = Date.parse(String(utcStr || "").replace(" UTC", "Z").replace(" ", "T"));
  if (isNaN(t)) return "";
  const mins = Math.max(0, Math.round((Date.now() - t) / 60000));
  if (mins < 60) return `${mins}m ago`;
  const h = Math.floor(mins / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

// Format a manifest UTC timestamp in the viewer's local timezone (blank if viewer is UTC/GMT).
function fmtLocalTime(utcStr) {
  const t = Date.parse(String(utcStr || "").replace(" UTC", "Z").replace(" ", "T"));
  if (isNaN(t)) return "";
  try {
    const d = new Date(t);
    const parts = new Intl.DateTimeFormat(undefined, {
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
      timeZoneName: "short",
    }).formatToParts(d);
    const tz = (parts.find(p => p.type === "timeZoneName")?.value || "").toUpperCase();
    if (d.getTimezoneOffset() === 0 && (tz === "UTC" || tz === "GMT" || tz === "Z")) return "";
    return parts.map(p => p.value).join("");
  } catch (_) {
    return "";
  }
}

function fmtUtcAndLocal(utcStr) {
  const base = String(utcStr || "");
  if (!base) return "";
  const local = fmtLocalTime(base);
  return local ? `${base} (${local})` : base;
}

// Scheduled refresh boundaries matching the Cloudflare Worker cron (every 3h on the hour UTC).
const SCHEDULE_HOURS_UTC = [1, 4, 7, 10, 13, 16, 19, 22];
const SCHEDULE_MINUTE_UTC = 0;

function getNextScheduledUpdateMs(nowMs = Date.now()) {
  const d = new Date(nowMs);
  const y = d.getUTCFullYear(), mo = d.getUTCMonth(), da = d.getUTCDate();
  for (const h of SCHEDULE_HOURS_UTC) {
    const t = Date.UTC(y, mo, da, h, SCHEDULE_MINUTE_UTC, 0, 0);
    if (t > nowMs) return t;
  }
  return Date.UTC(y, mo, da + 1, SCHEDULE_HOURS_UTC[0], SCHEDULE_MINUTE_UTC, 0, 0);
}

function getPrevScheduledUpdateMs(nowMs = Date.now()) {
  const d = new Date(nowMs);
  const y = d.getUTCFullYear(), mo = d.getUTCMonth(), da = d.getUTCDate();
  for (let i = SCHEDULE_HOURS_UTC.length - 1; i >= 0; i--) {
    const t = Date.UTC(y, mo, da, SCHEDULE_HOURS_UTC[i], SCHEDULE_MINUTE_UTC, 0, 0);
    if (t <= nowMs) return t;
  }
  return Date.UTC(y, mo, da - 1, SCHEDULE_HOURS_UTC[SCHEDULE_HOURS_UTC.length - 1], SCHEDULE_MINUTE_UTC, 0, 0);
}

function fmtCountdown(ms) {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  return `${h}h ${String(m).padStart(2, "0")}m ${String(s).padStart(2, "0")}s`;
}

let _nextUpdateTimer = null;
let _lastCountdownTooltipKey = "";
let _liveRunState = null;
let _lastRunPollMs = 0;
let _runPollBackoffUntilMs = 0;
let _lastManifestPollMs = 0;
let _deployWaitUntilMs = 0;
let _manifestPollInFlight = false;

function _fmtSlotUtc(ms) {
  const nd = new Date(ms);
  const pad = n => String(n).padStart(2, "0");
  return `${nd.getUTCFullYear()}-${pad(nd.getUTCMonth() + 1)}-${pad(nd.getUTCDate())} ${pad(nd.getUTCHours())}:${pad(nd.getUTCMinutes())} UTC`;
}

const WORKFLOW_RUNS_URL = "https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml";

function _fmtElapsed(ms) {
  const sec = Math.max(0, Math.floor(ms / 1000));
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  if (m < 60) return s < 10 ? `${m}m0${s}s` : `${m}m${s}s`;
  const h = Math.floor(m / 60);
  return `${h}h${m % 60}m`;
}

function _isRunActive() {
  return Boolean(
    _liveRunState && (_liveRunState.status === "in_progress" || _liveRunState.status === "queued" || _liveRunState.status === "waiting")
  );
}

function renderNextUpdateCountdown() {
  const el = document.getElementById("hdr-next-update");
  if (!el) return;
  const now = Date.now();
  const nextMs = getNextScheduledUpdateMs(now);
  const prevSlotMs = getPrevScheduledUpdateMs(now);
  const lastRaw = typeof MANIFEST !== "undefined" && MANIFEST ? MANIFEST.updated_utc : "";
  const lastMs = lastRaw ? Date.parse(String(lastRaw).replace(" UTC", "Z").replace(" ", "T")) : NaN;

  const isRunning = _isRunActive();
  const isDeploying = !isRunning && _deployWaitUntilMs > now;
  const isBehind = !isRunning && !isDeploying && !isNaN(lastMs) && lastMs < prevSlotMs;
  const lagMs = now - prevSlotMs;
  const staleMs = !isNaN(lastMs) ? now - lastMs : 0;
  const isOverdue = isBehind && staleMs >= 6 * 3600 * 1000;
  const isWaiting = isBehind && !isOverdue;

  if (isRunning) {
    const st = _liveRunState.status;
    const elapsedMs = Number.isFinite(_liveRunState.startedAtMs) ? now - _liveRunState.startedAtMs : NaN;
    const elTxt = Number.isFinite(elapsedMs) && elapsedMs >= 0 ? ` · ${_fmtElapsed(elapsedMs)}` : "";
    if (st === "queued" || st === "waiting") {
      el.textContent = `${st}…${elTxt}`;
    } else if (_liveRunState.stepTotal > 0 && _liveRunState.stepIndex > 0) {
      el.textContent = `running ${_liveRunState.stepIndex}/${_liveRunState.stepTotal}${elTxt}`;
    } else {
      el.textContent = `running…${elTxt}`;
    }
  } else if (isDeploying) {
    el.textContent = "deploying…";
  } else if (isOverdue) {
    el.textContent = `overdue ${fmtCountdown(staleMs)}`;
  } else if (isWaiting) {
    el.textContent = `waiting +${fmtCountdown(lagMs)}`;
  } else {
    el.textContent = `next in ${fmtCountdown(nextMs - now)}`;
  }
  el.classList?.toggle("is-running", isRunning || isDeploying);
  el.classList?.toggle("is-waiting", isWaiting);
  el.classList?.toggle("is-delayed", isOverdue);

  const liveRunHref = isRunning && _liveRunState?.url ? safeUrl(_liveRunState.url) : null;
  const desiredHref = liveRunHref || WORKFLOW_RUNS_URL;
  if (typeof el.setAttribute === "function" && el.getAttribute("href") !== desiredHref) {
    el.setAttribute("href", desiredHref);
  }

  // While running (120s) or awaiting a slot (180s), gently re-check live workflow status
  // to stay within GitHub's 60 req/hr unauthenticated API limit (2 calls per active poll).
  const runPollMs = isRunning ? 120000 : (isWaiting || isOverdue) ? 180000 : 0;
  if (_nextUpdateTimer !== null && runPollMs > 0 && now >= _runPollBackoffUntilMs && now - _lastRunPollMs > runPollMs) {
    checkLiveUpdateRun();
  }
  // While Pages is deploying after a successful run (every 15s), or while behind a slot (every 60s),
  // quietly check for a newer manifest.json so the page updates in place without manual reload.
  const manifestIntervalMs = isDeploying ? 15000 : (isWaiting || isOverdue) ? 60000 : 0;
  if (_nextUpdateTimer !== null && manifestIntervalMs > 0 && now - _lastManifestPollMs > manifestIntervalMs) {
    checkForManifestUpdate();
  }

  const tipKey = isRunning
    ? `r|${_liveRunState.id || ""}|${_liveRunState.status}|${_liveRunState.stepIndex || 0}/${_liveRunState.stepTotal || 0}|${_liveRunState.stepName || ""}`
    : `${nextMs}|${isDeploying ? "p" : isOverdue ? "o" : isWaiting ? "w" : "n"}|${lastRaw || ""}`;
  if (tipKey !== _lastCountdownTooltipKey) {
    _lastCountdownTooltipKey = tipKey;
    const nextStr = fmtUtcAndLocal(_fmtSlotUtc(nextMs));
    const prevStr = fmtUtcAndLocal(_fmtSlotUtc(prevSlotMs));
    if (isRunning) {
      const stepPart = (_liveRunState.stepTotal > 0 && _liveRunState.stepIndex > 0)
        ? ` — step ${_liveRunState.stepIndex} of ${_liveRunState.stepTotal}${_liveRunState.stepName ? `: ${_liveRunState.stepName}` : ""}`
        : ` (${_liveRunState.status.replace("_", " ")})`;
      const evPart = _liveRunState.event ? ` · ${_liveRunState.event}` : "";
      el.title = `Update IP Lists workflow running${stepPart}${evPart}. Auto-refreshes after deployment. Click to open live run logs.`;
    } else if (isDeploying) {
      el.title = "Refresh completed — waiting for GitHub Pages to publish the updated manifest.json (auto-reloading in place).";
    } else if (isOverdue) {
      el.title = `Overdue: last refresh was over 6h ago (a full 3h cycle was missed). Check GitHub Actions or Cloudflare Cron Worker logs. Next slot: ${nextStr}.`;
    } else if (isWaiting) {
      el.title = `Scheduled ${prevStr} run hasn't started yet (GitHub Actions can delay free cron triggers by 30m–5h; external cron via cloudflare/cron-trigger/ bypasses this). Next slot: ${nextStr}. Click to view workflow runs.`;
    } else {
      el.title = `Next scheduled refresh: ${nextStr} (01:00, 04:00, 07:00, 10:00, 13:00, 16:00, 19:00, 22:00 UTC). Auto-updates in place once deployed. Click to view workflow runs.`;
    }
  }
}

function applyUpdatedManifest(data) {
  if (!data || !data.updated_utc) return;
  MANIFEST = data;
  // Invalidate derived caches so newly opened lookups/charts/modals read fresh data.
  if (typeof LOOKUP_CACHE !== "undefined" && LOOKUP_CACHE) LOOKUP_CACHE.clear();
  if (typeof PROVENANCE_CACHE !== "undefined" && PROVENANCE_CACHE) PROVENANCE_CACHE.clear();
  if (typeof VPN_INTEL_CACHE !== "undefined") VPN_INTEL_CACHE = null;
  if (typeof HISTORY_DATA_CACHE !== "undefined") HISTORY_DATA_CACHE = null;
  if (typeof RECENT_CHANGES_CACHE !== "undefined") { RECENT_CHANGES_CACHE = null; RECENT_CHANGES_ERROR = ""; }
  if (typeof RES_ANALYSIS_CACHE !== "undefined") RES_ANALYSIS_CACHE = null;
  if (typeof LIST_ANALYSIS_CACHE !== "undefined") LIST_ANALYSIS_CACHE = null;
  if (typeof ASN_BREAKDOWN_CACHE !== "undefined") ASN_BREAKDOWN_CACHE = null;
  if (typeof ENRICHED_INDEX_CACHE !== "undefined") ENRICHED_INDEX_CACHE = null;
  if (typeof DIFF_COMMITS_CACHE !== "undefined") DIFF_COMMITS_CACHE = null;
  if (typeof LATEST_COMMIT_SHA !== "undefined") LATEST_COMMIT_SHA = null;
  if (typeof COUNTRY_LISTS_DOC !== "undefined") COUNTRY_LISTS_DOC = null;
  if (typeof COUNTRY_PRECOMP_ANL_CACHE !== "undefined") COUNTRY_PRECOMP_ANL_CACHE = null;
  if (typeof VPN_PROVIDERS_INDEX_DOC !== "undefined") VPN_PROVIDERS_INDEX_DOC = null;
  if (typeof VPN_IP_HISTORY_CACHE !== "undefined") VPN_IP_HISTORY_CACHE = null;
  if (typeof VPN_HOSTS_INVENTORY_CACHE !== "undefined") VPN_HOSTS_INVENTORY_CACHE = null;
  if (typeof BUILDER_INTERVAL_CACHE !== "undefined" && BUILDER_INTERVAL_CACHE) BUILDER_INTERVAL_CACHE.clear();
  _deployWaitUntilMs = 0;
  _lastCountdownTooltipKey = "";

  const resMeta = (data.lists || {}).residential_proxies_ipv4;
  if (resMeta) document.querySelectorAll("[data-res-size]").forEach(el => { el.textContent = fmtSize(resMeta.size_bytes); });
  if (typeof renderKPIs === "function") renderKPIs();
  if (typeof renderBuilder === "function") renderBuilder();
  if (typeof renderSavedProfiles === "function") renderSavedProfiles();
  if (typeof renderCatalog === "function") renderCatalog();
  if (typeof renderScorecard === "function") renderScorecard();
  if (typeof renderSetup === "function") renderSetup(activeSetupTab);
  renderNextUpdateCountdown();
}

function checkForManifestUpdate() {
  if (typeof fetch !== "function" || _manifestPollInFlight) return;
  _manifestPollInFlight = true;
  _lastManifestPollMs = Date.now();
  fetch(`./lists/manifest.json?_=${_lastManifestPollMs}`, { cache: "no-store" })
    .then(r => (r.ok ? r.json() : null))
    .then(data => {
      if (!data || !data.updated_utc) return;
      const curRaw = typeof MANIFEST !== "undefined" && MANIFEST ? MANIFEST.updated_utc : "";
      if (curRaw && data.updated_utc === curRaw) return;
      applyUpdatedManifest(data);
    })
    .catch(() => {})
    .finally(() => {
      _manifestPollInFlight = false;
    });
}

function _extractJobStepProgress(jobsPayload) {
  const job = jobsPayload?.jobs?.[0];
  const rawSteps = Array.isArray(job?.steps) ? job.steps : [];
  const realSteps = rawSteps.filter(s => s && typeof s.name === "string" && !/^(Set up job|Complete job|Post )/i.test(s.name));
  if (!realSteps.length) return null;
  const inProgIdx = realSteps.findIndex(s => s.status === "in_progress");
  const completedCount = realSteps.filter(s => s.status === "completed").length;
  const stepIndex = inProgIdx >= 0 ? inProgIdx + 1 : Math.min(completedCount + 1, realSteps.length);
  const stepName = inProgIdx >= 0
    ? String(realSteps[inProgIdx].name || "")
    : (completedCount >= realSteps.length ? "Finalizing" : String(realSteps[completedCount]?.name || ""));
  return { stepIndex, stepTotal: realSteps.length, stepName };
}

function _applyGitHubRateBackoff(resp) {
  if (!resp || (resp.status !== 403 && resp.status !== 429)) return;
  const now = Date.now();
  let waitMs = 10 * 60 * 1000;
  try {
    const ra = Number(resp.headers?.get?.("Retry-After"));
    const rlReset = Number(resp.headers?.get?.("X-RateLimit-Reset"));
    if (Number.isFinite(ra) && ra > 0) {
      waitMs = Math.max(60 * 1000, ra * 1000);
    } else if (Number.isFinite(rlReset) && rlReset * 1000 > now) {
      waitMs = Math.max(60 * 1000, rlReset * 1000 - now + 5000);
    }
  } catch {}
  _runPollBackoffUntilMs = Math.max(_runPollBackoffUntilMs, now + waitMs);
}

function checkLiveUpdateRun() {
  if (typeof fetch !== "function" || Date.now() < _runPollBackoffUntilMs) return;
  _lastRunPollMs = Date.now();
  const wasActive = _isRunActive();
  fetch("https://api.github.com/repos/ErRoR7/ip-lists/actions/workflows/update-lists.yml/runs?per_page=1", {
    headers: { Accept: "application/vnd.github+json" },
  })
    .then(r => {
      if (!r.ok) {
        _applyGitHubRateBackoff(r);
        return null;
      }
      return r.json();
    })
    .then(d => {
      const run = d?.workflow_runs?.[0];
      if (!run) return;
      const prevSameRun = _liveRunState && _liveRunState.id === run.id ? _liveRunState : null;
      const startedRaw = run.run_started_at || run.created_at || "";
      const startedAtMs = startedRaw ? Date.parse(startedRaw) : NaN;
      _liveRunState = {
        id: run.id,
        status: String(run.status || ""),
        conclusion: String(run.conclusion || ""),
        event: String(run.event || ""),
        url: run.html_url || "",
        startedAtMs,
        stepIndex: prevSameRun?.stepIndex || 0,
        stepTotal: prevSameRun?.stepTotal || 0,
        stepName: prevSameRun?.stepName || "",
      };
      const nowActive = _isRunActive();
      if (wasActive && !nowActive && run.conclusion === "success") {
        // GitHub Pages typically publishes within ~1 minute after update-lists.yml finishes.
        _deployWaitUntilMs = Date.now() + 5 * 60 * 1000;
        checkForManifestUpdate();
      }
      renderNextUpdateCountdown();
      if (nowActive && run.status === "in_progress" && run.jobs_url && /^https:\/\/api\.github\.com\/repos\/ErRoR7\/ip-lists\//.test(String(run.jobs_url)) && Date.now() >= _runPollBackoffUntilMs) {
        const targetId = run.id;
        fetch(run.jobs_url, { headers: { Accept: "application/vnd.github+json" } })
          .then(r => {
            if (!r.ok) {
              _applyGitHubRateBackoff(r);
              return null;
            }
            return r.json();
          })
          .then(jd => {
            if (!_liveRunState || _liveRunState.id !== targetId) return;
            const prog = _extractJobStepProgress(jd);
            if (!prog) return;
            _liveRunState.stepIndex = prog.stepIndex;
            _liveRunState.stepTotal = prog.stepTotal;
            _liveRunState.stepName = prog.stepName;
            renderNextUpdateCountdown();
          })
          .catch(() => {});
      }
    })
    .catch(() => {});
}

function startNextUpdateCountdown() {
  renderNextUpdateCountdown();
  if (_nextUpdateTimer !== null || typeof setInterval !== "function") return;
  // In the browser (not the Node VM check where setInterval is absent), check live workflow status.
  checkLiveUpdateRun();
  _nextUpdateTimer = setInterval(() => {
    if (typeof document !== "undefined" && document.hidden) return;
    renderNextUpdateCountdown();
  }, 1000);
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) return;
      renderNextUpdateCountdown();
      const now = Date.now();
      if (now >= _runPollBackoffUntilMs && now - _lastRunPollMs > 120000) checkLiveUpdateRun();
      if (now - _lastManifestPollMs > 60000) checkForManifestUpdate();
    });
  }
}

function buildPtrDomain(ipInt, isV6) {
  if (!isV6) {
    return [
      Number((ipInt >> 24n) & 255n),
      Number((ipInt >> 16n) & 255n),
      Number((ipInt >> 8n) & 255n),
      Number(ipInt & 255n),
    ].reverse().join(".") + ".in-addr.arpa";
  }
  return ipInt.toString(16).padStart(32, "0").split("").reverse().join(".") + ".ip6.arpa";
}

async function fetchJsonTimeout(url, timeoutMs = 4500) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetch(url, { signal: ctrl.signal });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    return await resp.json();
  } finally {
    clearTimeout(timer);
  }
}

function extractRdapAbuse(entities) {
  if (!Array.isArray(entities)) return null;
  for (const ent of entities) {
    const roles = Array.isArray(ent.roles) ? ent.roles : [];
    if (roles.includes("abuse") && Array.isArray(ent.vcardArray) && Array.isArray(ent.vcardArray[1])) {
      for (const item of ent.vcardArray[1]) {
        if (Array.isArray(item) && item[0] === "email" && item[3]) return String(item[3]);
      }
    }
    const nested = extractRdapAbuse(ent.entities);
    if (nested) return nested;
  }
  return null;
}

function renderPivotLinks(ipStr) {
  const enc = encodeURIComponent(ipStr);
  const pivots = [
    { name: "VirusTotal", url: `https://www.virustotal.com/gui/ip-address/${enc}` },
    { name: "AbuseIPDB",  url: `https://www.abuseipdb.com/check/${enc}` },
    { name: "GreyNoise",  url: `https://viz.greynoise.io/ip/${enc}` },
    { name: "Shodan",     url: `https://www.shodan.io/host/${enc}` },
    { name: "Censys",     url: `https://search.censys.io/hosts/${enc}` },
    { name: "BGP.he.net", url: `https://bgp.he.net/ip/${enc}` },
    { name: "Talos",      url: `https://talosintelligence.com/reputation_center/lookup?search=${enc}` },
  ];
  return `<div class="pivot-bar">
    <span style="font-weight:600;color:var(--text);margin-right:2px;">SOC Pivots:</span>
    ${pivots.map(p => `<a class="btn btn-xs" href="${p.url}" target="_blank" rel="noopener noreferrer">${p.name} ↗</a>`).join("")}
  </div>`;
}

function renderExternalContextShell(ipStr, isCidr) {
  const note = isCidr ? ` <span class="muted">(base IP <code class="mono">${escHtml(ipStr)}</code>)</span>` : "";
  const loadingChips = ["RIPEstat", "ipwho.is", "Google DoH", "RDAP"]
    .map(n => `<span class="ext-api-chip" title="Checking ${n}…"><i class="dot dot-neutral"></i>${n}</span>`)
    .join("");
  return `<div class="ext-card" id="ext-context-card">
    <div class="ext-head">
      <div><b>External IP Context</b>${note}</div>
      <div class="ext-api-bar" id="ext-api-health">${loadingChips}</div>
    </div>
    <div class="ext-grid" id="ext-context-body">
      <div class="ext-cell"><div class="ext-label">ASN &amp; BGP Prefix</div><div class="ext-val muted">Loading…</div></div>
      <div class="ext-cell"><div class="ext-label">Reverse DNS (PTR)</div><div class="ext-val muted">Loading…</div></div>
      <div class="ext-cell"><div class="ext-label">Location &amp; ISP</div><div class="ext-val muted">Loading…</div></div>
      <div class="ext-cell"><div class="ext-label">RIR / RDAP</div><div class="ext-val muted">Loading…</div></div>
    </div>
    <div id="ext-api-notice" class="ext-api-notice" style="display:none;"></div>
    ${renderPivotLinks(ipStr)}
  </div>`;
}

function paintExternalContext(ctx) {
  const body = document.getElementById("ext-context-body");
  if (!body) return;
  const asnMatch = String(ctx.asnMain || "").match(/^(AS\d+)([\s\S]*)$/);
  const asnHtml = asnMatch
    ? `<button type="button" class="asn-link" data-action="lookup-asn" data-asn="${escHtml(asnMatch[1])}" title="Inspect all CIDRs for ${escHtml(asnMatch[1])}">${escHtml(asnMatch[1])}</button>${escHtml(asnMatch[2])}`
    : escHtml(ctx.asnMain);
  const geoCc = /^[A-Z]{2}$/.test(String(ctx.geoCc || "")) ? String(ctx.geoCc) : "";
  const geoHtml = geoCc
    ? `${escHtml(ctx.geoMain)} <button type="button" class="asn-link mono" style="font-size:11px;" data-action="country-analysis" data-cc="${escHtml(geoCc)}" title="Open GeoIP analysis for ${escHtml(countryDisplayName(geoCc))}">(${escHtml(geoCc)} ↗)</button>`
    : escHtml(ctx.geoMain);
  body.innerHTML = `
    <div class="ext-cell">
      <div class="ext-label">ASN &amp; BGP Prefix</div>
      <div class="ext-val mono">${asnHtml}</div>
      <div class="ext-sub">${escHtml(ctx.asnSub)}</div>
    </div>
    <div class="ext-cell">
      <div class="ext-label">Reverse DNS (PTR)</div>
      <div class="ext-val mono">${escHtml(ctx.ptrMain)}</div>
      <div class="ext-sub">${escHtml(ctx.ptrSub)}</div>
    </div>
    <div class="ext-cell">
      <div class="ext-label">Location &amp; ISP</div>
      <div class="ext-val">${geoHtml}</div>
      <div class="ext-sub">${escHtml(ctx.geoSub)}</div>
    </div>
    <div class="ext-cell">
      <div class="ext-label">RIR / RDAP</div>
      <div class="ext-val mono">${escHtml(ctx.rdapMain)}</div>
      <div class="ext-sub">${escHtml(ctx.rdapSub)}</div>
    </div>`;

  const healthEl = document.getElementById("ext-api-health");
  const health = Array.isArray(ctx.apiHealth) ? ctx.apiHealth : [];
  if (healthEl && health.length) {
    healthEl.innerHTML = health.map(h => {
      const dotCls = h.status === "ok" ? "dot-good" : h.status === "timeout" ? "dot-warn" : "dot-bad";
      const tip = `${h.name}: ${h.detail || h.status}`;
      return `<span class="ext-api-chip" title="${escHtml(tip)}"><i class="dot ${dotCls}"></i>${escHtml(h.name)}</span>`;
    }).join("");
  }
  const noticeEl = document.getElementById("ext-api-notice");
  if (noticeEl) {
    const failed = health.filter(h => h.status !== "ok");
    if (failed.length >= 2) {
      const failedNames = failed.map(f => f.name).join(", ");
      noticeEl.textContent = `External enrichment APIs (${failedNames}) could not be reached — they may be blocked by an ad-blocker, browser privacy shield, or corporate proxy. Local IP list matching is unaffected.`;
      noticeEl.style.display = "block";
    } else {
      noticeEl.style.display = "none";
      noticeEl.textContent = "";
    }
  }
}

async function loadExternalContext(ipStr, ipInt, isV6) {
  const reqId = ++EXT_LOOKUP_SEQ;
  if (EXT_CONTEXT_CACHE.has(ipStr)) {
    paintExternalContext(EXT_CONTEXT_CACHE.get(ipStr));
    return;
  }

  const enc = encodeURIComponent(ipStr);
  const ptrDomain = buildPtrDomain(ipInt, isV6);

  const [ripeRes, geoRes, ptrRes, rdapRes] = await Promise.allSettled([
    fetchJsonTimeout(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${enc}`),
    fetchJsonTimeout(`https://ipwho.is/${enc}`),
    fetchJsonTimeout(`https://dns.google/resolve?name=${encodeURIComponent(ptrDomain)}&type=PTR`),
    fetchJsonTimeout(`https://rdap.org/ip/${enc}`),
  ]);

  if (reqId !== EXT_LOOKUP_SEQ) return;

  const classify = (res, name, isValid) => {
    if (res.status === "rejected") {
      if (res.reason?.name === "AbortError") {
        return { name, status: "timeout", detail: "Timed out" };
      }
      return { name, status: "error", detail: res.reason?.message || "Request failed" };
    }
    if (!isValid(res.value)) {
      return { name, status: "error", detail: "Unexpected or empty response" };
    }
    return { name, status: "ok", detail: "OK" };
  };

  const apiHealth = [
    classify(ripeRes, "RIPEstat", v => Boolean(v && v.status === "ok" && v.data)),
    classify(geoRes, "ipwho.is", v => Boolean(v && v.success)),
    classify(ptrRes, "Google DoH", v => Boolean(v && typeof v.Status === "number")),
    classify(rdapRes, "RDAP", v => Boolean(v && (v.handle || v.name || v.objectClassName))),
  ];

  const ripe = ripeRes.status === "fulfilled" && ripeRes.value?.status === "ok" ? ripeRes.value.data : null;
  const geo = geoRes.status === "fulfilled" && geoRes.value?.success ? geoRes.value : null;
  const ptr = ptrRes.status === "fulfilled" ? ptrRes.value : null;
  const rdap = rdapRes.status === "fulfilled" && rdapRes.value ? rdapRes.value : null;

  // 1. ASN & BGP Prefix
  let asnMain = "Unavailable";
  let asnSub = "Not announced or lookup blocked";
  const ripeAsn = ripe?.asns?.[0];
  if (ripeAsn) {
    asnMain = `AS${ripeAsn.asn}${ripe?.resource ? ` · ${ripe.resource}` : ""}`;
    asnSub = ripeAsn.holder || geo?.connection?.org || "BGP announced";
  } else if (geo?.connection?.asn) {
    asnMain = `AS${geo.connection.asn}`;
    asnSub = geo.connection.org || geo.connection.isp || "Via ipwho.is";
  } else if (ripe && ripe.announced === false) {
    asnMain = "Unannounced";
    asnSub = "No active BGP route";
  }

  // 2. Reverse DNS (PTR)
  let ptrMain = "No PTR record";
  let ptrSub = isV6 ? "ip6.arpa" : "in-addr.arpa";
  if (ptr && Array.isArray(ptr.Answer)) {
    const ptrAns = ptr.Answer.find(a => a.type === 12 && a.data);
    if (ptrAns) {
      ptrMain = String(ptrAns.data).replace(/\.$/, "");
      ptrSub = "Resolved via Google DoH";
    }
  } else if (ptrRes.status === "rejected") {
    ptrMain = "Unavailable";
    ptrSub = "DoH lookup failed";
  }

  // 3. Location & ISP
  let geoMain = "Unavailable";
  let geoSub = "Geo lookup failed or rate-limited";
  if (geo) {
    const locParts = [geo.city, geo.region, geo.country_code || geo.country].filter(Boolean);
    geoMain = locParts.length ? locParts.join(", ") : (geo.country || "Unknown");
    const ispParts = [geo.connection?.isp, geo.connection?.org].filter(Boolean);
    const uniqIsp = [...new Set(ispParts)];
    geoSub = uniqIsp.join(" · ") || (geo.timezone?.id || "—");
  } else if (rdap?.country) {
    geoMain = rdap.country;
    geoSub = "Country via RDAP";
  }

  // 4. RIR / RDAP
  let rdapMain = "Unavailable";
  let rdapSub = "RDAP lookup failed";
  if (rdap) {
    rdapMain = rdap.name || rdap.handle || "Registered";
    const abuse = extractRdapAbuse(rdap.entities);
    const rangeStr = rdap.startAddress && rdap.endAddress ? `${rdap.startAddress} – ${rdap.endAddress}` : (rdap.handle || "");
    rdapSub = abuse ? `Abuse: ${abuse}` : (rangeStr || "RIR allocation");
  }

  const geoCc = String(geo?.country_code || rdap?.country || "").trim().toUpperCase();
  const ctx = { asnMain, asnSub, ptrMain, ptrSub, geoMain, geoSub, geoCc, rdapMain, rdapSub, apiHealth };
  EXT_CONTEXT_CACHE.set(ipStr, ctx);
  paintExternalContext(ctx);
}

function renderDeepLinkTip(deepLink) {
  const base = `${window.location.origin}${window.location.pathname}`;
  return `<div style="margin-top:10px;padding:9px 12px;border:1px solid var(--border);border-radius:6px;background:var(--bg);font-size:12px;color:var(--muted);line-height:1.5;">
    <b>Deep Link:</b> The page URL updated automatically to <code style="color:var(--text);word-break:break-all;">${escHtml(deepLink)}</code>.
    To pivot directly from a SIEM (Exabeam, Sentinel, Splunk), ticket, or bookmark, link to
    <code>${escHtml(base)}?ip=&lt;IP_OR_CIDR&gt;</code> (add <code>&amp;res=1</code> to include full 24h Residential Proxies).
  </div>`;
}

function syncDeepLink(query, includeRes) {
  const url = new URL(window.location.href);
  url.search = "";
  url.searchParams.set("ip", query);
  if (includeRes) url.searchParams.set("res", "1");
  url.hash = "";
  if (!IS_HYDRATING_LINK && !MODAL_DEEP_LINK) {
    try { history.replaceState(null, "", url.toString()); } catch (_) {}
  }
  return url.toString();
}

function clearSingleLookup() {
  visitorPrefillCancelled = true;
  LOOKUP_SEQ++;
  EXT_LOOKUP_SEQ++;
  const btn = document.getElementById("lookup-btn");
  if (btn) btn.disabled = false;
  const input = document.getElementById("lookup-input");
  input.value = "";
  document.getElementById("lookup-results").style.display = "none";
  document.getElementById("lookup-status").style.display = "none";
  const url = new URL(window.location.href);
  url.search = "";
  try { history.replaceState(null, "", url.toString()); } catch (_) {}
  input.focus();
}

function clearBulkLookup() {
  LOOKUP_SEQ++;
  EXT_LOOKUP_SEQ++;
  LAST_BULK_ROWS = [];
  LAST_BULK_TOKENS = [];
  BULK_ENRICHED = false;
  BULK_FILTER = "all";
  const btn = document.getElementById("bulk-btn");
  if (btn) btn.disabled = false;
  const input = document.getElementById("bulk-input");
  if (input) input.value = "";
  document.getElementById("lookup-results").style.display = "none";
  document.getElementById("lookup-status").style.display = "none";
  syncBulkDeepLink();
  if (input) input.focus();
}

// --- Bulk IP Lookup + Domain DoH + Opt-In Enrichment + CIDR Tool ---
let LAST_BULK_ROWS = [];
let LAST_BULK_TOKENS = [];
let BULK_FILTER = "all";
let BULK_ENRICHED = false;
const BULK_ENRICH_CAP = 100;
const BULK_LOOKUP_CAP = 500;
const BULK_DOMAIN_CAP = 30;
let LAST_RANDOM_IPS = [];

function copyBulkShareLink(btn) {
  if (!LAST_BULK_TOKENS.length) return;
  const meta = {};
  syncBulkDeepLink(meta, { explicit: true }).then(u => {
    copyText(u, btn);
    showLinkLimitNote("bulk-link-limit-note", btn, meta.skippedReason, "batch input", meta.infoNote);
  });
}

// Segmented controls signal selection via .active; mirror it into
// aria-pressed so assistive tech can perceive the selected state.
function syncSegPressed(scope) {
  document.querySelectorAll(scope + " button").forEach(b => {
    b.setAttribute("aria-pressed", b.classList.contains("active") ? "true" : "false");
  });
}

function setLookupMode(mode, keepResults = false) {
  LOOKUP_SEQ++;
  EXT_LOOKUP_SEQ++;
  const sBtn = document.getElementById("lookup-btn");
  const bBtn = document.getElementById("bulk-btn");
  if (sBtn) sBtn.disabled = false;
  if (bBtn) bBtn.disabled = false;
  document.querySelectorAll("#lookup-mode-tabs button").forEach(b => {
    b.classList.toggle("active", b.dataset.mode === mode);
  });
  syncSegPressed("#lookup-mode-tabs");
  document.getElementById("lookup-single-wrap").style.display = mode === "single" ? "block" : "none";
  document.getElementById("lookup-bulk-wrap").style.display = mode === "bulk" ? "block" : "none";
  document.getElementById("lookup-cidr-wrap").style.display = mode === "cidr" ? "block" : "none";
  const diffWrap = document.getElementById("lookup-diff-wrap");
  if (diffWrap) diffWrap.style.display = mode === "diff" ? "block" : "none";
  if (!keepResults) {
    document.getElementById("lookup-results").style.display = "none";
    document.getElementById("lookup-status").style.display = "none";
  }
  if (mode === "cidr") {
    runCidrCalc();
    runCidrOverlap();
    syncCidrDeepLink(null, { paramsOnly: true });
  } else if (mode === "diff") {
    populateDiffSelectors();
    syncDiffDeepLink(null, { paramsOnly: true });
  } else if (mode === "bulk" && !IS_HYDRATING_LINK && !MODAL_DEEP_LINK) {
    replaceUrlState(url => {
      url.searchParams.delete("ip");
      url.searchParams.delete("cidr_p");
      url.searchParams.delete("cidr_split");
      url.searchParams.delete("cidr_a");
      url.searchParams.delete("cidr_b");
      url.searchParams.delete("cidr_col");
      url.searchParams.delete("cidr_keep");
      url.searchParams.delete("diff_a");
      url.searchParams.delete("diff_raw");
      url.searchParams.delete("diff_b");
      url.searchParams.delete("diff_sha");
      url.searchParams.delete("diff_tab");
      if (!url.searchParams.get("ips")) url.searchParams.set("mode", "bulk");
      url.hash = "";
      LAST_HASH_Z.cidr = ""; LAST_HASH_Z.diff = "";
    });
  } else if (mode === "single" && !IS_HYDRATING_LINK && !MODAL_DEEP_LINK) {
    replaceUrlState(url => {
      url.searchParams.delete("mode");
      url.searchParams.delete("ips");
      url.searchParams.delete("res");
      url.searchParams.delete("cidr_p");
      url.searchParams.delete("cidr_split");
      url.searchParams.delete("cidr_a");
      url.searchParams.delete("cidr_b");
      url.searchParams.delete("cidr_col");
      url.searchParams.delete("cidr_keep");
      url.searchParams.delete("diff_a");
      url.searchParams.delete("diff_raw");
      url.searchParams.delete("diff_b");
      url.searchParams.delete("diff_sha");
      url.searchParams.delete("diff_tab");
      if ((url.hash || "").startsWith("#z=")) url.hash = "";
      LAST_HASH_Z.bulk = ""; LAST_HASH_Z.cidr = ""; LAST_HASH_Z.diff = "";
    });
  }
}

function loadBulkSample() {
  const base = LAST_RANDOM_IPS.length
    ? [...LAST_RANDOM_IPS]
    : ["66.249.66.1", "162.142.125.1"];
  const sample = [
    "# Sample batch — auto-cleaned, refanged, deduped & collapsed on Check All",
    ...base,
    "10.0.0.1",
    // Defanged URL -> IPv4 + duplicate IPv4 + inline comment
    "hxxps://1[.]1[.]1[.]1/login",
    "1.1.1.1  # duplicate after refang",
    // Defanged IPv4:port absorbed into CIDR + adjacent /25 pair -> /24
    "185(.)220(.)101(.)1:443",
    "185.220.101.0/24",
    "198.51.100.0/25",
    "198.51.100.128/25",
    // Defanged IPv6 duplicate + adjacent /64 pair -> /63
    "2606[:]4700[:]4700[::]1111",
    "2606:4700:4700::1111",
    "2001:0db8:0:0::/64",
    "2001:db8:0:1::/64",
    // URL -> domain + case-insensitive duplicate + defanged URL -> domain
    "https://example.com/path/page?ref=1",
    "EXAMPLE.COM",
    "hxxps://one[.]one[.]one[.]one/help",
  ];
  document.getElementById("bulk-input").value = sample.join("\n");
  scheduleBulkDeepLinkSync();
}

function inspectFromBulk(ip) {
  setLookupMode("single", true);
  quickLookup(ip);
}

const BULK_RAW_TOKEN_CAP = 10000;
const CIDR_COLLAPSE_TOKEN_CAP = 500000;

function refangToken(raw) {
  let s = String(raw || "").trim();
  if (!s) return { value: "", refanged: false };

  // Unwrap surrounding quotes/backticks/angle brackets/commas/semicolons
  s = s.replace(/^["'`<]+|["'`>,;]+$/g, "");
  if (s.startsWith("(") && s.endsWith(")")) s = s.slice(1, -1).trim();
  s = s.replace(/\.+$/, "");

  const beforeRefang = s;
  // Common SOC defang notations (preserve single [ ] around [IPv6]:port)
  s = s
    .replace(/^h[xX]{2}p(s?)(?=(?::|\[:\]|\(:\)|\{:\})\/\/)/i, "http$1")
    .replace(/^f[xX]p(s?)(?=(?::|\[:\]|\(:\)|\{:\})\/\/)/i, "ftp$1")
    .replace(/\[dot\]|\(dot\)|\{dot\}|\[\.\]|\(\.\)|\{\.\}|\\\./gi, ".")
    .replace(/\[::\]|\(::\)|\{::\}/g, "::")
    .replace(/\[:\]|\(:\)|\{:\}/g, ":")
    .replace(/\[\/\]|\(\/\)|\{\/\}/g, "/")
    .replace(/\[@\]|\(@\)|\{@\}/g, "@");
  const refanged = s !== beforeRefang;

  s = s.replace(/^["'`<]+|["'`>,;]+$/g, "").replace(/\.+$/, "");
  return { value: s, refanged };
}

function cleanAndConsolidateBulkInput(rawText, opts = {}) {
  const bareSingle = opts.bareSingle !== false;
  const splitBogons = opts.splitBogons !== false;
  const maxRawTokens = Number.isFinite(opts.maxRawTokens) && opts.maxRawTokens > 0 ? opts.maxRawTokens : BULK_RAW_TOKEN_CAP;
  let commentsStripped = 0;
  let refangedCount = 0;
  let dupesRemoved = 0;
  let rawTokenCount = 0;
  let overRawCap = false;

  const v4Public = [];
  const v4Bogon = [];
  const v6Public = [];
  const v6Bogon = [];
  const domains = [];
  const domainSeen = new Set();
  const invalid = [];
  const invalidSeen = new Set();
  const parsedSeen = new Set();
  const maskedCidrs = [];
  const maskedSeen = new Set();

  for (const line of String(rawText || "").split(/\r?\n/)) {
    const trimmedLine = line.trim();
    if (!trimmedLine) continue;
    if (trimmedLine.startsWith("#") || trimmedLine.startsWith("//")) {
      commentsStripped++;
      continue;
    }
    const strippedLine = trimmedLine.replace(/\s+#.*$/, "");
    if (strippedLine !== trimmedLine) commentsStripped++;
    const parts = strippedLine.split(/[\s,;]+/).filter(Boolean);
    for (const part of parts) {
      rawTokenCount++;
      if (rawTokenCount > maxRawTokens) {
        overRawCap = true;
        break;
      }
      const { value, refanged } = refangToken(part);
      if (!value) continue;
      if (refanged) refangedCount++;

      const p = validateAndParseQuery(value);
      if (p) {
        if (p.query.includes("/")) {
          const [rawIp, plStr] = p.query.split("/");
          if (!p.isV6 || !rawIp.includes(".")) {
            const rawBig = p.isV6 ? parseIPv6(rawIp.split("%")[0]) : parseIPv4(rawIp);
            if (rawBig !== p.start) {
              const maskedIp = p.isV6 ? fmtIPv6(p.start) : fmtIPv4(p.start);
              const pairKey = `${p.query}->${maskedIp}/${plStr}`;
              if (!maskedSeen.has(pairKey)) {
                maskedSeen.add(pairKey);
                maskedCidrs.push({ from: p.query, to: `${maskedIp}/${plStr}` });
              }
            }
          }
        }
        const key = `${p.isV6 ? "6" : "4"}:${p.start}:${p.end}`;
        if (parsedSeen.has(key)) {
          dupesRemoved++;
          continue;
        }
        parsedSeen.add(key);
        if (splitBogons) {
          const bogon = findOverlappingRanges(p.isV6 ? BOGONS_V6_RANGES : BOGONS_V4_RANGES, p.start, p.end, 1);
          const isFullBogon = bogon.length > 0 && bogon[0][0] <= p.start && bogon[0][1] >= p.end;
          if (p.isV6) (isFullBogon ? v6Bogon : v6Public).push([p.start, p.end]);
          else (isFullBogon ? v4Bogon : v4Public).push([p.start, p.end]);
        } else {
          (p.isV6 ? v6Public : v4Public).push([p.start, p.end]);
        }
        continue;
      }

      const dom = extractHostname(value);
      if (dom) {
        if (domainSeen.has(dom)) {
          dupesRemoved++;
          continue;
        }
        domainSeen.add(dom);
        domains.push(dom);
        continue;
      }

      const invKey = value.toLowerCase();
      if (invalidSeen.has(invKey)) {
        dupesRemoved++;
        continue;
      }
      invalidSeen.add(invKey);
      invalid.push(value);
    }
    if (overRawCap) break;
  }

  const collapseBucket = (bucket, isV6) => {
    if (!bucket.length) return { cidrs: [], totalIps: 0n };
    const merged = collapseBigIntIntervals(bucket);
    const cidrs = [];
    let totalIps = 0n;
    for (const [s, e] of merged) {
      totalIps += (e - s + 1n);
      for (const c of summarizeRange(s, e, isV6, bareSingle)) cidrs.push(c);
    }
    return { cidrs, totalIps };
  };

  const preCollapseCount = v4Public.length + v4Bogon.length + v6Public.length + v6Bogon.length;
  const v4Pub = collapseBucket(v4Public, false);
  const v4Bog = collapseBucket(v4Bogon, false);
  const v6Pub = collapseBucket(v6Public, true);
  const v6Bog = collapseBucket(v6Bogon, true);
  const ipTokens = [...v4Pub.cidrs, ...v6Pub.cidrs, ...v4Bog.cidrs, ...v6Bog.cidrs];
  const consolidatedSaved = preCollapseCount - ipTokens.length;

  const cleanedTokens = [...ipTokens, ...domains, ...invalid];
  const anyChanged = commentsStripped > 0 || refangedCount > 0 || dupesRemoved > 0 || consolidatedSaved !== 0 || maskedCidrs.length > 0;

  return {
    cleanedTokens,
    ipTokens,
    v4Cidrs: [...v4Pub.cidrs, ...v4Bog.cidrs],
    v6Cidrs: [...v6Pub.cidrs, ...v6Bog.cidrs],
    v4TotalIps: v4Pub.totalIps + v4Bog.totalIps,
    v6TotalIps: v6Pub.totalIps + v6Bog.totalIps,
    domains,
    invalid,
    maskedCidrs,
    preCollapseCount,
    rawTokenCount,
    commentsStripped,
    refangedCount,
    dupesRemoved,
    consolidatedSaved,
    anyChanged,
    overRawCap,
  };
}

async function runBulkLookup() {
  if (!MANIFEST) return;
  const mySeq = ++LOOKUP_SEQ;
  EXT_LOOKUP_SEQ++;
  BULK_ENRICHED = false;
  const inputEl = document.getElementById("bulk-input");
  const rawText = inputEl.value || "";
  const statusEl = document.getElementById("lookup-status");
  const resEl = document.getElementById("lookup-results");
  const btn = document.getElementById("bulk-btn");

  const cleaned = cleanAndConsolidateBulkInput(rawText);
  if (cleaned.overRawCap) {
    statusEl.style.display = "block";
    statusEl.textContent = `Too many raw tokens (exceeds ${BULK_RAW_TOKEN_CAP.toLocaleString()}). Please split the batch before pasting.`;
    resEl.style.display = "none";
    return;
  }
  const tokens = cleaned.cleanedTokens;
  if (tokens.length === 0) {
    statusEl.style.display = "block";
    statusEl.textContent = "Paste at least one IPv4/IPv6 address, CIDR, or domain to check.";
    resEl.style.display = "none";
    return;
  }
  if (tokens.length > BULK_LOOKUP_CAP) {
    statusEl.style.display = "block";
    statusEl.textContent = `Too many entries (${tokens.length} after cleaning & consolidating). Please limit bulk lookups to ${BULK_LOOKUP_CAP} entries per batch.`;
    resEl.style.display = "none";
    return;
  }
  if (cleaned.anyChanged) {
    inputEl.value = tokens.join("\n");
  }

  btn.disabled = true;
  statusEl.style.display = "block";
  resEl.style.display = "none";
  const t0 = performance.now();

  try {
    // Expand unique domain tokens via Google DoH (up to BULK_DOMAIN_CAP unique domains)
    const parsedItems = [];
    const domainSet = new Set();
    const skippedDomains = [];
    for (const tok of tokens) {
      const p = validateAndParseQuery(tok);
      if (p) {
        parsedItems.push({ raw: tok, parsed: p, viaDomain: "" });
      } else {
        const dom = extractHostname(tok);
        if (dom) {
          if (domainSet.has(dom)) continue;
          if (domainSet.size < BULK_DOMAIN_CAP) domainSet.add(dom);
          else skippedDomains.push(dom);
        } else {
          parsedItems.push({ raw: tok, parsed: null, viaDomain: "" });
        }
      }
    }
    const domainQueue = [...domainSet];

    if (domainQueue.length > 0) {
      const batchSize = 6;
      const resolvedList = [];
      for (let i = 0; i < domainQueue.length; i += batchSize) {
        statusEl.textContent = `Resolving domains via Google DoH (${Math.min(i + batchSize, domainQueue.length)}/${domainQueue.length})…`;
        const batch = domainQueue.slice(i, i + batchSize);
        const batchRes = await Promise.all(batch.map(async d => ({ domain: d, res: await resolveDomainViaDoH(d) })));
        if (mySeq !== LOOKUP_SEQ) return;
        resolvedList.push(...batchRes);
      }
      for (const { domain, res } of resolvedList) {
        const ips = [...res.ipv4, ...res.ipv6];
        if (!ips.length) {
          parsedItems.push({ raw: domain, parsed: null, viaDomain: "NXDOMAIN / no A/AAAA" });
        } else {
          for (const ip of ips) {
            parsedItems.push({ raw: ip, parsed: validateAndParseQuery(ip), viaDomain: domain });
          }
        }
      }
    }
    for (const dom of skippedDomains) {
      parsedItems.push({ raw: dom, parsed: null, label: "SKIPPED", viaDomain: `max ${BULK_DOMAIN_CAP} domains/batch` });
    }

    const needV4 = parsedItems.some(x => x.parsed && !x.parsed.isV6);
    const needV6 = parsedItems.some(x => x.parsed && x.parsed.isV6);
    const includeFullRes = document.getElementById("bulk-include-res").checked;

    statusEl.textContent = `Loading lists and checking ${parsedItems.length} entries…`;
    const v4Map = getFamilyMap("ipv4");
    const v6Map = getFamilyMap("ipv6");
    const v4Keys = needV4 ? Object.keys(v4Map).filter(k => includeFullRes || k !== "residential_proxies_ipv4") : [];
    const v6Keys = needV6 ? Object.keys(v6Map) : [];

    const [v4Indexed, v6Indexed] = await Promise.all([
      Promise.all(v4Keys.map(async k => ({ key: k, file: v4Map[k].file, ranges: await getIndexedList(v4Map[k].file, false) }))),
      Promise.all(v6Keys.map(async k => ({ key: k, file: v6Map[k].file, ranges: await getIndexedList(v6Map[k].file, true) }))),
    ]);
    if (mySeq !== LOOKUP_SEQ) return;

    const order = { bad: 0, warn: 1, good: 2 };
    const rows = [];

    for (const item of parsedItems) {
      if (!item.parsed) {
        rows.push({ query: item.raw, viaDomain: item.viaDomain, baseIp: "", isSingleIp: false, verdict: "invalid", label: item.label || "INVALID", posture: "neutral", matches: [], cidrs: [], ext: null });
        continue;
      }
      const p = item.parsed;
      const isSingleIp = p.start === p.end;
      const baseIp = p.isV6 ? fmtIPv6(p.start) : fmtIPv4(p.start);
      const bogon = findOverlappingRanges(p.isV6 ? BOGONS_V6_RANGES : BOGONS_V4_RANGES, p.start, p.end, 1);
      const fullyInBogon = bogon.length > 0 && bogon[0][0] <= p.start && bogon[0][1] >= p.end;
      if (fullyInBogon) {
        rows.push({ query: p.query, viaDomain: item.viaDomain, baseIp, isSingleIp, verdict: "bogon", label: "BOGON", posture: "neutral", matches: [], cidrs: [bogon[0][2]], ext: null });
        continue;
      }

      const pool = p.isV6 ? v6Indexed : v4Indexed;
      const hits = [];
      for (const listObj of pool) {
        const m = findOverlappingRanges(listObj.ranges, p.start, p.end, 2);
        if (m.length > 0) {
          hits.push({
            key: listObj.key,
            info: META_INFO[listObj.key] || { label: listObj.key, posture: "warn", tag: "LIST" },
            cidr: m[0][2],
          });
        }
      }
      hits.sort((a, b) => (order[a.info.posture] ?? 1) - (order[b.info.posture] ?? 1) || a.key.localeCompare(b.key));

      if (hits.length === 0) {
        rows.push({ query: p.query, viaDomain: item.viaDomain, baseIp, isSingleIp, verdict: "clean", label: "NOT LISTED", posture: "clean", matches: [], cidrs: [], ext: null });
      } else {
        const top = hits[0].info.posture;
        const lbl = top === "bad" ? "BLOCK" : top === "warn" ? "CHALLENGE" : "ALLOW";
        rows.push({
          query: p.query,
          viaDomain: item.viaDomain,
          baseIp,
          isSingleIp,
          verdict: top,
          label: lbl,
          posture: top,
          matches: hits,
          cidrs: [...new Set(hits.map(h => h.cidr))],
          ext: null,
        });
      }
    }

    const sortRank = { bad: 0, warn: 1, good: 2, clean: 3, bogon: 4, invalid: 5 };
    rows.sort((a, b) => (sortRank[a.verdict] ?? 9) - (sortRank[b.verdict] ?? 9));

    LAST_BULK_ROWS = rows;
    LAST_BULK_TOKENS = tokens;
    BULK_FILTER = "all";
    const ms = Math.round(performance.now() - t0);
    const domNote = domainQueue.length ? ` (including ${domainQueue.length} DoH-resolved domain${domainQueue.length === 1 ? "" : "s"})` : "";
    const skipNote = skippedDomains.length ? ` · ${skippedDomains.length} skipped (max ${BULK_DOMAIN_CAP} domains)` : "";
    const cleanParts = [];
    if (cleaned.refangedCount) cleanParts.push(`refanged ${cleaned.refangedCount}`);
    if (cleaned.commentsStripped) cleanParts.push(`stripped ${cleaned.commentsStripped} comment${cleaned.commentsStripped === 1 ? "" : "s"}`);
    if (cleaned.dupesRemoved) cleanParts.push(`removed ${cleaned.dupesRemoved} dupe${cleaned.dupesRemoved === 1 ? "" : "s"}`);
    if (cleaned.maskedCidrs.length) cleanParts.push(`masked ${cleaned.maskedCidrs.length} host-bit CIDR${cleaned.maskedCidrs.length === 1 ? "" : "s"}`);
    if (cleaned.consolidatedSaved > 0) cleanParts.push(`consolidated ${cleaned.consolidatedSaved} CIDR${cleaned.consolidatedSaved === 1 ? "" : "s"}`);
    const cleanNote = cleanParts.length ? ` · Auto-cleaned (${cleanParts.join(" · ")})` : "";
    statusEl.textContent = `Checked ${rows.length} entries in ${ms} ms${domNote}${skipNote}${cleanNote}.`;
    const applyVpnSeenFromHistory = (hist) => {
      if (!hist || !hist.ips || typeof hist.ips !== "object") return false;
      let changed = false;
      for (const r of LAST_BULK_ROWS) {
        if (!r.isSingleIp || !r.baseIp || !hasOwn(hist.ips, r.baseIp)) continue;
        const rec = hist.ips[r.baseIp];
        r.vpnSeen = { f: rec?.f || "", l: rec?.l || "", p: Array.isArray(rec?.p) ? rec.p : [] };
        changed = true;
      }
      return changed;
    };
    const hasSingleVpnOrClean = rows.some(
      r => r.isSingleIp && r.baseIp && (r.verdict === "clean" || r.matches.some(h => h.key.includes("vpn")))
    );
    if (VPN_IP_HISTORY_CACHE) {
      applyVpnSeenFromHistory(VPN_IP_HISTORY_CACHE);
    }
    renderBulkResults();
    if (!VPN_IP_HISTORY_CACHE && hasSingleVpnOrClean) {
      loadVpnIpHistory().then(hist => {
        if (mySeq !== LOOKUP_SEQ) return;
        if (applyVpnSeenFromHistory(hist)) renderBulkResults();
      }).catch(() => {});
    }
  } catch (err) {
    if (mySeq !== LOOKUP_SEQ) return;
    statusEl.textContent = `Bulk lookup error: ${err.message}`;
  } finally {
    if (mySeq === LOOKUP_SEQ) btn.disabled = false;
  }
}

let BULK_ENRICHING = false;
async function enrichBulkResults() {
  if (BULK_ENRICHING) return;
  const candidates = LAST_BULK_ROWS.filter(r => r.baseIp && r.verdict !== "bogon" && r.verdict !== "invalid");
  if (!candidates.length) return;
  BULK_ENRICHING = true;
  const mySeq = ++LOOKUP_SEQ;
  const targets = candidates.slice(0, BULK_ENRICH_CAP);
  const statusEl = document.getElementById("lookup-status");
  const btn = document.getElementById("bulk-enrich-btn");
  if (btn) btn.disabled = true;

  let done = 0;
  statusEl.style.display = "block";
  statusEl.textContent = `Enriching ${targets.length} IPs (ASN / Org / Country)…`;
  try {
  const batchSize = 5;
  for (let i = 0; i < targets.length; i += batchSize) {
    const batch = targets.slice(i, i + batchSize);
    await Promise.all(batch.map(async r => {
      const ip = r.baseIp;
      if (EXT_CONTEXT_CACHE.has(ip)) {
        const c = EXT_CONTEXT_CACHE.get(ip);
        r.ext = { asn: c.asnMain.split(" · ")[0], org: c.asnSub, country: c.geoMain };
      } else {
        const enc = encodeURIComponent(ip);
        const [ripeRes, geoRes] = await Promise.allSettled([
          fetchJsonTimeout(`https://stat.ripe.net/data/prefix-overview/data.json?resource=${enc}`, 4000),
          fetchJsonTimeout(`https://ipwho.is/${enc}`, 4000),
        ]);
        const ripe = ripeRes.status === "fulfilled" && ripeRes.value?.status === "ok" ? ripeRes.value.data : null;
        const geo = geoRes.status === "fulfilled" && geoRes.value?.success ? geoRes.value : null;
        const asnNum = ripe?.asns?.[0]?.asn || geo?.connection?.asn;
        const org = ripe?.asns?.[0]?.holder || geo?.connection?.org || geo?.connection?.isp || "—";
        const country = geo ? ([geo.city, geo.country_code || geo.country].filter(Boolean).join(", ") || "—") : "—";
        r.ext = { asn: asnNum ? `AS${asnNum}` : "—", org, country };
      }
      done++;
    }));
    if (mySeq !== LOOKUP_SEQ) return;
    statusEl.textContent = `Enriching IPs (ASN / Org / Country): ${done}/${targets.length}…`;
  }

  BULK_ENRICHED = true;
  const extraNote = candidates.length > BULK_ENRICH_CAP ? ` (capped at first ${BULK_ENRICH_CAP} of ${candidates.length} valid IPs)` : "";
  statusEl.textContent = `Enriched ${targets.length} IPs with ASN / Org / Country${extraNote}. CSV export now includes enrichment columns.`;
  renderBulkResults();
  } finally {
    BULK_ENRICHING = false;
    const b2 = document.getElementById("bulk-enrich-btn");
    if (b2) b2.disabled = false;
  }
}

function setBulkFilter(f) {
  BULK_FILTER = f;
  renderBulkResults();
}

function renderBulkResults() {
  const resEl = document.getElementById("lookup-results");
  resEl.style.display = "block";
  const counts = { all: LAST_BULK_ROWS.length, bad: 0, warn: 0, good: 0, clean: 0, bogon: 0, invalid: 0 };
  for (const r of LAST_BULK_ROWS) {
    if (r.verdict in counts) counts[r.verdict]++;
  }
  const filtered = BULK_FILTER === "all" ? LAST_BULK_ROWS : LAST_BULK_ROWS.filter(r => r.verdict === BULK_FILTER);
  const enrichable = LAST_BULK_ROWS.filter(r => r.baseIp && r.verdict !== "bogon" && r.verdict !== "invalid").length;

  const tagFor = r => {
    if (r.verdict === "bad") return `<span class="tag tag-bad"><i class="dot dot-bad"></i>BLOCK</span>`;
    if (r.verdict === "warn") return `<span class="tag tag-warn"><i class="dot dot-warn"></i>CHALLENGE</span>`;
    if (r.verdict === "good") return `<span class="tag tag-good"><i class="dot dot-good"></i>ALLOW</span>`;
    if (r.verdict === "clean") return `<span class="tag tag-neutral">NOT LISTED</span>`;
    return `<span class="tag tag-neutral">${escHtml(r.label)}</span>`;
  };

  const hasAnySeen = LAST_BULK_ROWS.some(r => r.vpnSeen);
  const tbody = filtered.map(r => {
    const listNames = r.matches.slice(0, 4).map(h => escHtml(h.info.label)).join(", ") + (r.matches.length > 4 ? ` (+${r.matches.length - 4})` : "");
    const cidrs = r.cidrs.slice(0, 2).map(escHtml).join(", ") + (r.cidrs.length > 2 ? ` (+${r.cidrs.length - 2})` : "");
    const domSub = r.viaDomain ? `<div class="muted-xs">via ${escHtml(r.viaDomain)}</div>` : "";
    const actionBtn = r.verdict !== "invalid"
      ? `<button type="button" class="btn btn-xs" data-action="inspect-bulk" data-query="${escHtml(r.query)}">Details</button>`
      : "";
    const seenCell = hasAnySeen
      ? (r.vpnSeen
          ? `<td class="mono muted-xs" style="white-space:nowrap;" title="Observed in VPN host history (${escHtml((r.vpnSeen.p || []).join(", "))})">${escHtml(r.vpnSeen.f || "—")}<br>${escHtml(r.vpnSeen.l || "—")}</td>`
          : `<td class="muted">—</td>`)
      : "";
    const extAsnHtml = r.ext
      ? (parseAsnQuery(r.ext.asn)
          ? `<button type="button" class="asn-link" data-action="lookup-asn" data-asn="${escHtml(parseAsnQuery(r.ext.asn))}" title="Inspect all CIDRs for ${escHtml(parseAsnQuery(r.ext.asn))}"><b>${escHtml(parseAsnQuery(r.ext.asn))}</b></button>`
          : `<b>${escHtml(r.ext.asn)}</b>`)
      : "";
    const extCells = BULK_ENRICHED
      ? `<td class="mono muted">${r.ext ? `${extAsnHtml}<div class="muted-xs">${escHtml(r.ext.org)}</div>` : "—"}</td>
         <td class="muted">${r.ext ? escHtml(r.ext.country) : "—"}</td>`
      : "";
    return `<tr>
      <td class="mono"><b>${escHtml(r.query)}</b>${domSub}</td>
      <td>${tagFor(r)}</td>
      <td class="wrap-cell muted">${listNames || (r.verdict === "bogon" ? "Non-routable bogon" : "—")}</td>
      <td class="mono muted">${cidrs || "—"}</td>
      ${seenCell}
      ${extCells}
      <td>${actionBtn}</td>
    </tr>`;
  }).join("");

  const enrichBtn = enrichable > 0
    ? `<button type="button" class="btn btn-xs" id="bulk-enrich-btn" data-action="enrich-bulk">${BULK_ENRICHED ? "Re-Enrich" : `Enrich ASN/Country (${Math.min(enrichable, BULK_ENRICH_CAP)})`}</button>`
    : "";
  const extraFilters = (counts.bogon > 0 ? `<button type="button" class="filter-pill ${BULK_FILTER === "bogon" ? "active" : ""}" aria-pressed="${BULK_FILTER === "bogon"}" data-action="bulk-filter" data-filter="bogon">Bogon (${counts.bogon})</button>` : "")
    + (counts.invalid > 0 ? `<button type="button" class="filter-pill ${BULK_FILTER === "invalid" ? "active" : ""}" aria-pressed="${BULK_FILTER === "invalid"}" data-action="bulk-filter" data-filter="invalid">Invalid (${counts.invalid})</button>` : "");
  const colSpan = 5 + (hasAnySeen ? 1 : 0) + (BULK_ENRICHED ? 2 : 0);

  resEl.innerHTML = `<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px;">
    <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;" role="group" aria-label="Filter bulk results">
      <button type="button" class="filter-pill ${BULK_FILTER === "all" ? "active" : ""}" aria-pressed="${BULK_FILTER === "all"}" data-action="bulk-filter" data-filter="all">All (${counts.all})</button>
      <button type="button" class="filter-pill ${BULK_FILTER === "bad" ? "active" : ""}" aria-pressed="${BULK_FILTER === "bad"}" data-action="bulk-filter" data-filter="bad"><i class="dot dot-bad" aria-hidden="true"></i>Block (${counts.bad})</button>
      <button type="button" class="filter-pill ${BULK_FILTER === "warn" ? "active" : ""}" aria-pressed="${BULK_FILTER === "warn"}" data-action="bulk-filter" data-filter="warn"><i class="dot dot-warn" aria-hidden="true"></i>Challenge (${counts.warn})</button>
      <button type="button" class="filter-pill ${BULK_FILTER === "good" ? "active" : ""}" aria-pressed="${BULK_FILTER === "good"}" data-action="bulk-filter" data-filter="good"><i class="dot dot-good" aria-hidden="true"></i>Allow (${counts.good})</button>
      <button type="button" class="filter-pill ${BULK_FILTER === "clean" ? "active" : ""}" aria-pressed="${BULK_FILTER === "clean"}" data-action="bulk-filter" data-filter="clean">Not Listed (${counts.clean})</button>
      ${extraFilters}
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:6px;">
      ${enrichBtn}
      <button type="button" class="btn btn-xs" id="btn-share-bulk" data-action="copy-bulk-share">Copy Link</button>
      <button type="button" class="btn btn-xs" data-action="export-bulk-csv">Export CSV</button>
      <button type="button" class="btn btn-xs" data-action="copy-bulk-csv">Copy CSV</button>
    </div>
  </div>
  <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:420px;overflow-y:auto;">
    <table>
      <thead><tr><th>IP / CIDR</th><th>Verdict</th><th>Matched Lists</th><th>Matched CIDR(s)</th>${hasAnySeen ? "<th>VPN Seen (First / Last)</th>" : ""}${BULK_ENRICHED ? "<th>ASN / Org</th><th>Location</th>" : ""}<th>Inspect</th></tr></thead>
      <tbody>${tbody || `<tr><td colspan="${colSpan}" class="muted" style="text-align:center;">No entries match this filter.</td></tr>`}</tbody>
    </table>
  </div>`;
}

function buildBulkCsvText() {
  const esc = v => csvCell(v);
  const hasAnySeen = LAST_BULK_ROWS.some(r => r.vpnSeen);
  const hdrCols = ["query", "domain", "verdict", "matched_count", "lists", "cidrs"];
  if (hasAnySeen) hdrCols.push("vpn_first_seen", "vpn_last_seen");
  if (BULK_ENRICHED) hdrCols.push("asn", "org", "location");
  const lines = [hdrCols.join(",")];
  for (const r of LAST_BULK_ROWS) {
    const cols = [
      esc(r.query),
      esc(r.viaDomain || ""),
      esc(r.label),
      r.matches.length,
      esc(r.matches.map(h => h.key).join(";")),
      esc(r.cidrs.join(";")),
    ];
    if (hasAnySeen) {
      cols.push(esc(r.vpnSeen?.f || ""), esc(r.vpnSeen?.l || ""));
    }
    if (BULK_ENRICHED) {
      cols.push(esc(r.ext?.asn || ""), esc(r.ext?.org || ""), esc(r.ext?.country || ""));
    }
    lines.push(cols.join(","));
  }
  return lines.join("\n") + "\n";
}

function exportBulkCsv() {
  downloadBlob([buildBulkCsvText()], `ip-lists_bulk_lookup_${LAST_BULK_ROWS.length}.csv`, "text/csv;charset=utf-8");
}
function copyBulkCsv(btn) { copyText(buildBulkCsvText(), btn); }

// --- CIDR Calculator, Subnet Splitter & Overlap Checker ---
function runCidrCalc() {
  const raw = (document.getElementById("cidr-calc-input")?.value || "").trim();
  const splitBits = parseInt(document.getElementById("cidr-split-select")?.value || "0", 10);
  const out = document.getElementById("cidr-calc-out");
  if (!out) return;
  const p = validateAndParseQuery(raw);
  if (!p) {
    out.innerHTML = `<div class="muted" style="font-size:12px;">Enter a valid IPv4 or IPv6 CIDR (e.g. <code>1.1.1.0/24</code> or <code>2606:4700:4700::/48</code>).</div>`;
    return;
  }
  const bits = p.isV6 ? 128 : 32;
  const pl = p.query.includes("/") ? parseInt(p.query.split("/")[1], 10) : bits;
  const netStr = p.isV6 ? fmtIPv6(p.start) : fmtIPv4(p.start);
  const endStr = p.isV6 ? fmtIPv6(p.end) : fmtIPv4(p.end);
  const total = p.end - p.start + 1n;
  const bogon = findOverlappingRanges(p.isV6 ? BOGONS_V6_RANGES : BOGONS_V4_RANGES, p.start, p.end, 1);

  let rowsHtml = `
    <tr><td class="muted">Canonical CIDR</td><td class="mono"><b>${escHtml(netStr)}/${pl}</b></td></tr>
    <tr><td class="muted">First / Last IP</td><td class="mono">${escHtml(netStr)} – ${escHtml(endStr)}</td></tr>`;

  if (!p.isV6) {
    const maskInt = pl === 0 ? 0n : (((1n << 32n) - 1n) ^ ((1n << BigInt(32 - pl)) - 1n));
    const wildInt = ((1n << 32n) - 1n) ^ maskInt;
    const usable = total > 2n ? total - 2n : total;
    const firstUsable = total > 2n ? fmtIPv4(p.start + 1n) : netStr;
    const lastUsable = total > 2n ? fmtIPv4(p.end - 1n) : endStr;
    rowsHtml += `
      <tr><td class="muted">Netmask / Wildcard</td><td class="mono">${fmtIPv4(maskInt)} / ${fmtIPv4(wildInt)}</td></tr>
      <tr><td class="muted">Usable Range</td><td class="mono">${firstUsable} – ${lastUsable} (${Number(usable).toLocaleString()} usable / ${Number(total).toLocaleString()} total)</td></tr>`;
  } else {
    const slash64s = total >> 64n;
    rowsHtml += `<tr><td class="muted">Address Space</td><td class="mono">${slash64s > 0n ? `${slash64s.toLocaleString()} /64 subnets` : `${total.toLocaleString()} addresses`}</td></tr>`;
  }
  rowsHtml += `<tr><td class="muted">Routing Scope</td><td>${bogon.length ? `<span class="tag tag-neutral">BOGON (${escHtml(bogon[0][2])})</span>` : `<span class="tag tag-good">PUBLIC ROUTABLE</span>`}</td></tr>`;

  let splitHtml = "";
  if (splitBits > 0 && pl + splitBits <= bits) {
    const newPl = pl + splitBits;
    const count = 1 << splitBits;
    const step = 1n << BigInt(bits - newPl);
    const subs = [];
    for (let i = 0; i < count; i++) {
      const s = p.start + step * BigInt(i);
      subs.push(`${p.isV6 ? fmtIPv6(s) : fmtIPv4(s)}/${newPl}`);
    }
    splitHtml = `<div style="margin-top:8px;">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px;">
        <div class="muted-sm">Split into ${count} × <code>/${newPl}</code> subnets (click to copy):</div>
        <button type="button" class="btn btn-xs" data-copy="${escHtml(subs.join("\n"))}">Copy All</button>
      </div>
      <div class="src-chip-list" style="margin-top:0;">${subs.map(s => `<button type="button" class="src-chip" style="cursor:pointer;" data-copy="${escHtml(s)}" title="Click to copy ${escHtml(s)}">${escHtml(s)}</button>`).join("")}</div>
    </div>`;
  } else if (splitBits > 0) {
    splitHtml = `<div class="muted-sm" style="margin-top:6px;">Cannot split /${pl} by +${splitBits} bits (exceeds /${bits}).</div>`;
  }

  out.innerHTML = `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
    <table><tbody>${rowsHtml}</tbody></table>
  </div>${splitHtml}
  <div style="margin-top:8px;"><button type="button" class="btn btn-xs" data-action="inspect-bulk" data-query="${escHtml(netStr)}/${pl}">Check ${escHtml(netStr)}/${pl} against Lists ↗</button></div>`;
  if (document.getElementById("lookup-cidr-wrap")?.style.display !== "none") syncCidrDeepLink(null, { paramsOnly: true });
}

function runCidrOverlap() {
  const rawA = (document.getElementById("cidr-ov-a")?.value || "").trim();
  const rawB = (document.getElementById("cidr-ov-b")?.value || "").trim();
  const out = document.getElementById("cidr-ov-out");
  if (!out) return;
  const a = validateAndParseQuery(rawA);
  const b = validateAndParseQuery(rawB);
  if (!a || !b) {
    out.innerHTML = `<div class="muted" style="font-size:12px;">Enter two valid IPv4 or IPv6 CIDRs to compare.</div>`;
    return;
  }
  if (a.isV6 !== b.isV6) {
    out.innerHTML = `<div class="tag tag-neutral">MISMATCH</div> <span class="muted" style="font-size:12px;margin-left:6px;">Cannot compare IPv4 with IPv6.</span>`;
    return;
  }
  const ovStart = a.start > b.start ? a.start : b.start;
  const ovEnd = a.end < b.end ? a.end : b.end;
  const fmt = n => a.isV6 ? fmtIPv6(n) : fmtIPv4(n);

  if (ovStart > ovEnd) {
    out.innerHTML = `<div style="padding:10px 12px;border-radius:6px;border:1px solid var(--good-border);background:var(--good-soft);font-size:12.5px;">
      <span class="tag tag-good">DISJOINT (NO OVERLAP)</span>
      <div class="muted" style="margin-top:5px;"><code class="mono">${escHtml(a.query)}</code> and <code class="mono">${escHtml(b.query)}</code> share <b>0</b> IP addresses.</div>
    </div>`;
    if (document.getElementById("lookup-cidr-wrap")?.style.display !== "none") syncCidrDeepLink(null, { paramsOnly: true });
    return;
  }

  let relation = "PARTIAL OVERLAP";
  if (a.start === b.start && a.end === b.end) relation = "IDENTICAL";
  else if (a.start <= b.start && a.end >= b.end) relation = "A CONTAINS B";
  else if (b.start <= a.start && b.end >= a.end) relation = "B CONTAINS A";

  const ovCount = ovEnd - ovStart + 1n;
  const sizeStr = a.isV6 ? (ovCount >> 64n > 0n ? `${(ovCount >> 64n).toLocaleString()} /64s` : `${ovCount.toLocaleString()} IPs`) : `${Number(ovCount).toLocaleString()} IPs`;

  out.innerHTML = `<div style="padding:10px 12px;border-radius:6px;border:1px solid var(--warn-border);background:var(--warn-soft);font-size:12.5px;">
    <span class="tag tag-warn">${relation}</span>
    <div style="margin-top:6px;">Overlap range: <code class="mono">${escHtml(fmt(ovStart))} – ${escHtml(fmt(ovEnd))}</code> (<b>${sizeStr}</b>)</div>
  </div>`;
  if (document.getElementById("lookup-cidr-wrap")?.style.display !== "none") syncCidrDeepLink(null, { paramsOnly: true });
}

let LAST_COLLAPSED_CIDRS = [];
let LAST_COLLAPSED_INDEX = null;
let LAST_COLLAPSE_CHECK_QUERY = "";
let LAST_COLLAPSE_CHECK_MATCH = null;
let CIDR_COLLAPSE_UNDO = [];
let CIDR_COLLAPSE_FILE_TEXT = "";
let CIDR_COLLAPSE_FILE_NAME = "";
let CIDR_COLLAPSE_SEQ = 0;

function pushCidrCollapseUndo(label) {
  const maxDepth = LAST_COLLAPSED_CIDRS.length > 10000 ? 5 : 20;
  CIDR_COLLAPSE_UNDO.push({
    v4Cidrs: LAST_COLLAPSED_INDEX ? LAST_COLLAPSED_INDEX.v4Cidrs.slice() : [],
    v6Cidrs: LAST_COLLAPSED_INDEX ? LAST_COLLAPSED_INDEX.v6Cidrs.slice() : [],
    ipTokens: LAST_COLLAPSED_CIDRS.slice(),
    isFileText: Boolean(CIDR_COLLAPSE_FILE_TEXT),
    checkQuery: LAST_COLLAPSE_CHECK_QUERY,
    label,
  });
  if (CIDR_COLLAPSE_UNDO.length > maxDepth) {
    CIDR_COLLAPSE_UNDO.splice(0, CIDR_COLLAPSE_UNDO.length - maxDepth);
  }
}

function undoButtonHtml() {
  if (!CIDR_COLLAPSE_UNDO.length) return "";
  const top = CIDR_COLLAPSE_UNDO[CIDR_COLLAPSE_UNDO.length - 1];
  const lbl = CIDR_COLLAPSE_UNDO.length > 1 ? `Undo (${CIDR_COLLAPSE_UNDO.length})` : "Undo";
  return `<button type="button" class="btn btn-xs" id="cidr-collapse-undo-btn" data-action="undo-cidr-collapse" title="${escHtml(`Undo: ${top.label}`)}">↩ ${escHtml(lbl)}</button>`;
}

function syncCidrCollapseInputText(tokens) {
  const inputEl = document.getElementById("cidr-collapse-input");
  const joined = tokens.join("\n");
  if (CIDR_COLLAPSE_FILE_TEXT) {
    CIDR_COLLAPSE_FILE_TEXT = joined;
  } else if (inputEl) {
    inputEl.value = joined;
    scheduleCidrDeepLinkSync();
  }
}

function onCidrCollapseCheckInput(el) {
  LAST_COLLAPSE_CHECK_QUERY = el.value;
  const stale = !LAST_COLLAPSE_CHECK_MATCH || el.value.trim() !== LAST_COLLAPSE_CHECK_MATCH.rawQuery;
  const rb = document.getElementById("cidr-collapse-remove-btn");
  if (rb) rb.disabled = stale;
  const ab = document.getElementById("cidr-collapse-add-btn");
  if (ab) ab.disabled = stale;
}

function onCidrCollapseCheckKeydown(e, el) {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    runCidrCollapseCheck();
  } else if (e.key === "Enter" && !e.shiftKey && !el.value.includes("\n")) {
    e.preventDefault();
    runCidrCollapseCheck();
  }
}

const CIDR_COLLAPSE_URL_MAX_BYTES = 16 * 1024 * 1024;
const CIDR_COLLAPSE_URL_TIMEOUT_MS = 20000;
const CIDR_COLLAPSE_ALLOWED_ORIGINS = new Set([
  "https://ip-lists-lookup-api.error7.workers.dev",
  "https://raw.githubusercontent.com",
]);
let CIDR_COLLAPSE_FETCH_CTRL = null;

function setCidrCollapseUrlStatus(msg, tone = "") {
  const el = document.getElementById("cidr-collapse-url-status");
  const input = document.getElementById("cidr-collapse-url-input");
  if (el) {
    if (!msg) {
      el.textContent = "";
      el.style.display = "none";
      el.style.color = "";
    } else {
      el.textContent = msg;
      el.style.display = "block";
      el.style.color = tone === "bad" ? "var(--bad)" : tone === "good" ? "var(--good)" : "";
    }
  }
  if (input) {
    if (tone === "bad") input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
  }
}

function abortCidrCollapseFetch() {
  if (CIDR_COLLAPSE_FETCH_CTRL) {
    CIDR_COLLAPSE_FETCH_CTRL.abort();
    CIDR_COLLAPSE_FETCH_CTRL = null;
  }
  const btn = document.getElementById("cidr-collapse-url-btn");
  if (btn) {
    btn.disabled = false;
    btn.removeAttribute("aria-busy");
  }
}

function _cidrUrlHasTraversal(pathname) {
  let decoded = String(pathname || "");
  try { decoded = decodeURIComponent(decoded); } catch (_) { return true; }
  return decoded.split(/[\\/]/).some(seg => seg === "..");
}

function _formatCidrUrlLabel(urlObj) {
  const pathParts = urlObj.pathname.split("/").filter(Boolean);
  if (urlObj.hostname === "ip-lists-lookup-api.error7.workers.dev") {
    return `${urlObj.hostname}${urlObj.pathname}`;
  }
  return pathParts[pathParts.length - 1] || urlObj.hostname;
}

function resolveCidrCollapseLinkUrl(rawUrl) {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) {
    return {
      ok: false,
      error: "Enter a list URL or relative path (for example, ./lists/ultimate_vpn_ipv4.txt).",
    };
  }
  if (/\s/.test(trimmed)) {
    return {
      ok: false,
      error: "URL cannot contain spaces or line breaks.",
    };
  }

  const pageHref = (typeof window !== "undefined" && window.location && window.location.href) || "https://error7.github.io/ip-lists/";
  const pageOrigin = (typeof window !== "undefined" && window.location && window.location.origin) || "https://error7.github.io";

  let candidate = trimmed;
  let parsed;
  const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(candidate);
  const isProtocolRelative = candidate.startsWith("//");

  if (!hasScheme && !isProtocolRelative) {
    const cleanRel = candidate.replace(/^\/+/, "");
    if (_cidrUrlHasTraversal(cleanRel.split(/[?#]/)[0])) {
      return { ok: false, error: "Relative paths cannot contain '..' segments." };
    }
    try {
      const baseHref = candidate.startsWith("/") ? `${pageOrigin}/` : pageHref;
      parsed = new URL(candidate, baseHref);
    } catch (_) {
      return { ok: false, error: "Enter a valid URL or relative path (for example, ./lists/tor_exit_nodes_ipv4.txt)." };
    }
    if (parsed.origin !== pageOrigin) {
      return { ok: false, error: "Relative path must stay on this site." };
    }
    return { ok: true, fetchUrl: parsed.href, label: _formatCidrUrlLabel(parsed), rewritten: false };
  }

  try {
    parsed = new URL(isProtocolRelative ? `https:${candidate}` : candidate);
  } catch (_) {
    return { ok: false, error: "Enter a valid https:// URL or same-origin relative path." };
  }

  // Reject dot-segment traversal on the raw input before URL normalization folds it away.
  const rawPathPart = candidate.split(/[?#]/)[0].replace(/^(?:[a-z][a-z0-9+.-]*:)?\/\/[^/]*/i, "");
  if (_cidrUrlHasTraversal(rawPathPart)) {
    return { ok: false, error: "URL path cannot contain '..' segments." };
  }

  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && parsed.origin === pageOrigin)) {
    if (parsed.protocol === "http:") {
      return { ok: false, error: "Only https:// links are allowed (insecure http:// is blocked)." };
    }
    return {
      ok: false,
      error: "Only https:// links and same-origin relative paths (like ./lists/...) are supported.",
    };
  }

  // Rewrite GitHub blob/raw links to raw.githubusercontent.com so they pass CSP and CORS cleanly.
  if (parsed.hostname === "github.com") {
    const m = parsed.pathname.match(/^\/([^/]+)\/([^/]+)\/(?:blob|raw)\/(.+)$/);
    if (!m || _cidrUrlHasTraversal(m[3])) {
      return {
        ok: false,
        error: "Use a direct GitHub file link (github.com/<owner>/<repo>/blob/<ref>/<path>) or a raw.githubusercontent.com URL.",
      };
    }
    const rawUrlObj = new URL(`https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}`);
    return { ok: true, fetchUrl: rawUrlObj.href, label: _formatCidrUrlLabel(rawUrlObj), rewritten: true };
  }

  // Rewrite error7.github.io/ip-lists/... links to same-origin relative URLs.
  if (parsed.hostname === "error7.github.io" && parsed.pathname.startsWith("/ip-lists/")) {
    const relPath = parsed.pathname.slice("/ip-lists/".length);
    if (!relPath || _cidrUrlHasTraversal(relPath)) {
      return {
        ok: false,
        error: "Provide a direct list file under https://error7.github.io/ip-lists/lists/…",
      };
    }
    const localUrl = new URL(`./${relPath}${parsed.search}`, pageHref);
    return { ok: true, fetchUrl: localUrl.href, label: _formatCidrUrlLabel(localUrl), rewritten: parsed.origin !== pageOrigin };
  }

  if (parsed.origin === pageOrigin || CIDR_COLLAPSE_ALLOWED_ORIGINS.has(parsed.origin)) {
    if (_cidrUrlHasTraversal(parsed.pathname)) {
      return { ok: false, error: "URL path cannot contain '..' segments." };
    }
    return { ok: true, fetchUrl: parsed.href, label: _formatCidrUrlLabel(parsed), rewritten: false };
  }

  return {
    ok: false,
    error: `Blocked by strict CSP: ${parsed.hostname} is not an allowed fetch host. Use this site (./lists/...), GitHub raw/blob links, or ip-lists-lookup-api.error7.workers.dev — or download the file and use Load File / paste.`,
  };
}

function onCidrCollapseUrlInput() {
  const input = document.getElementById("cidr-collapse-url-input");
  if (input && input.getAttribute("aria-invalid") === "true") {
    setCidrCollapseUrlStatus("", "");
  }
}

async function _readResponseTextBounded(resp, maxBytes) {
  const clHeader = resp.headers?.get("content-length");
  if (clHeader) {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      throw new Error(`Remote file exceeds the ${(maxBytes / (1024 * 1024)).toFixed(0)} MB limit.`);
    }
  }
  if (resp.body && typeof resp.body.getReader === "function") {
    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: false });
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new Error(`Remote file exceeds the ${(maxBytes / (1024 * 1024)).toFixed(0)} MB limit.`);
        }
        chunks.push(decoder.decode(value, { stream: true }));
      }
      chunks.push(decoder.decode());
      return { text: chunks.join(""), byteLength: total };
    } finally {
      reader.releaseLock?.();
    }
  }
  const text = await resp.text();
  if (text.length > maxBytes) {
    throw new Error(`Remote file exceeds the ${(maxBytes / (1024 * 1024)).toFixed(0)} MB limit.`);
  }
  return { text, byteLength: text.length };
}

async function loadCidrCollapseFromUrl() {
  const urlInput = document.getElementById("cidr-collapse-url-input");
  const btn = document.getElementById("cidr-collapse-url-btn");
  const out = document.getElementById("cidr-collapse-out");
  const ta = document.getElementById("cidr-collapse-input");
  if (!urlInput) return;

  const resolved = resolveCidrCollapseLinkUrl(urlInput.value);
  if (!resolved.ok) {
    setCidrCollapseUrlStatus(resolved.error, "bad");
    urlInput.focus();
    return;
  }

  abortCidrCollapseFetch();
  const mySeq = ++CIDR_COLLAPSE_SEQ;
  const ctrl = new AbortController();
  CIDR_COLLAPSE_FETCH_CTRL = ctrl;
  const timer = setTimeout(() => ctrl.abort(), CIDR_COLLAPSE_URL_TIMEOUT_MS);

  if (btn) {
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
  }
  setCidrCollapseUrlStatus(`Loading ${resolved.label}…`, "");
  if (out) {
    out.innerHTML = `<div class="muted-sm mono" style="padding:10px 0;">Fetching ${escHtml(resolved.label)}…</div>`;
  }

  try {
    const resp = await fetch(resolved.fetchUrl, { signal: ctrl.signal, credentials: "omit" });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} ${resp.statusText || "request failed"}`);
    }
    const ctype = (resp.headers?.get("content-type") || "").toLowerCase();
    if (ctype.includes("text/html")) {
      throw new Error("URL returned an HTML page instead of a plain-text IP/CIDR list. Use a raw file URL or GitHub blob link.");
    }
    const { text, byteLength } = await _readResponseTextBounded(resp, CIDR_COLLAPSE_URL_MAX_BYTES);
    if (mySeq !== CIDR_COLLAPSE_SEQ) return;
    if (!text.trim()) {
      throw new Error("Remote file is empty.");
    }

    CIDR_COLLAPSE_FILE_TEXT = text;
    CIDR_COLLAPSE_FILE_NAME = resolved.label;
    const fi = document.getElementById("cidr-collapse-file");
    if (fi) fi.value = "";
    const kb = (byteLength / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 });
    if (ta) {
      if (text.length <= 150000) {
        ta.value = text;
        CIDR_COLLAPSE_FILE_TEXT = "";
      } else {
        ta.value = "";
        ta.placeholder = `Loaded ${resolved.label} (${kb} KB) in memory — click Collapse or toggle Keep /32 & /128. Type or paste here to replace.`;
      }
    }
    const note = resolved.rewritten ? `Loaded ${resolved.label} (${kb} KB, resolved to raw source).` : `Loaded ${resolved.label} (${kb} KB).`;
    setCidrCollapseUrlStatus(note, "good");
    runCidrCollapse();
  } catch (err) {
    if (mySeq !== CIDR_COLLAPSE_SEQ) return;
    const isAbort = err && err.name === "AbortError";
    const msg = isAbort
      ? `Timed out after ${CIDR_COLLAPSE_URL_TIMEOUT_MS / 1000}s while fetching ${resolved.label}.`
      : `Failed to load link: ${err?.message || String(err)}`;
    setCidrCollapseUrlStatus(msg, "bad");
    if (out) {
      out.innerHTML = `<div class="muted-sm" style="color:var(--bad);">${escHtml(msg)}</div>`;
    }
  } finally {
    clearTimeout(timer);
    if (CIDR_COLLAPSE_FETCH_CTRL === ctrl) CIDR_COLLAPSE_FETCH_CTRL = null;
    if (btn && mySeq === CIDR_COLLAPSE_SEQ) {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }
}

function onCidrCollapsePaste(e) {
  const text = e?.clipboardData?.getData("text/plain") || "";
  if (text.length <= 150000) return;
  e.preventDefault();
  abortCidrCollapseFetch();
  CIDR_COLLAPSE_SEQ++;
  LAST_COLLAPSED_CIDRS = [];
  LAST_COLLAPSED_INDEX = null;
  LAST_COLLAPSE_CHECK_QUERY = "";
  LAST_COLLAPSE_CHECK_MATCH = null;
  CIDR_COLLAPSE_UNDO = [];
  CIDR_COLLAPSE_FILE_TEXT = text;
  CIDR_COLLAPSE_FILE_NAME = "pasted list";
  const fi = document.getElementById("cidr-collapse-file");
  if (fi) fi.value = "";
  const ta = document.getElementById("cidr-collapse-input");
  const lines = text.split(/\r?\n/).length;
  const kb = (text.length / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 });
  if (ta) {
    ta.value = "";
    ta.placeholder = `Pasted ~${lines.toLocaleString()} lines (${kb} KB) in memory — click Collapse or toggle Keep /32 & /128. Type or paste here to replace.`;
  }
  const out = document.getElementById("cidr-collapse-out");
  if (out) {
    out.innerHTML = `<div class="muted-sm mono" style="padding:10px 0;">Pasted ~${lines.toLocaleString()} lines (${kb} KB) in memory for instant speed — click <b>Collapse</b> to process.</div>`;
  }
}

function onCidrCollapseInput() {
  abortCidrCollapseFetch();
  CIDR_COLLAPSE_FILE_TEXT = "";
  CIDR_COLLAPSE_FILE_NAME = "";
  const fi = document.getElementById("cidr-collapse-file");
  if (fi) fi.value = "";
  scheduleCidrDeepLinkSync();
}

async function loadCidrCollapseFile(input) {
  const file = input?.files?.[0];
  if (!file) return;
  abortCidrCollapseFetch();
  const out = document.getElementById("cidr-collapse-out");
  const ta = document.getElementById("cidr-collapse-input");
  const mySeq = ++CIDR_COLLAPSE_SEQ;
  if (out) {
    out.innerHTML = `<div class="muted-sm mono" style="padding:10px 0;">Reading ${escHtml(file.name)} (${(file.size / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 })} KB)…</div>`;
  }
  try {
    const text = await file.text();
    if (mySeq !== CIDR_COLLAPSE_SEQ) return;
    CIDR_COLLAPSE_FILE_TEXT = text;
    CIDR_COLLAPSE_FILE_NAME = file.name;
    // Keep very large files out of the textarea DOM so the browser stays responsive.
    if (ta) {
      if (text.length <= 150000) {
        ta.value = text;
        CIDR_COLLAPSE_FILE_TEXT = "";
      } else {
        ta.value = "";
        ta.placeholder = `Loaded ${file.name} (${(file.size / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 })} KB) in memory — click Collapse or toggle Keep /32 & /128. Type or paste here to replace.`;
      }
    }
    runCidrCollapse();
  } catch (err) {
    if (mySeq !== CIDR_COLLAPSE_SEQ) return;
    if (out) out.innerHTML = `<div class="muted-sm" style="color:var(--bad);">Failed to read file: ${escHtml(err.message)}</div>`;
  }
}

function renderCollapsedOutput(state, out, opts = {}) {
  const hasEntries = state.ipTokens.length > 0;
  const savedPct = state.preCollapseCount > 0 ? ((1 - state.ipTokens.length / state.preCollapseCount) * 100).toFixed(1) : "0.0";
  const parts = [];
  if (state.v4Cidrs.length) parts.push(`<b>${state.v4Cidrs.length.toLocaleString()}</b> IPv4 (${Number(state.v4TotalIps).toLocaleString()} IPs)`);
  if (state.v6Cidrs.length) {
    const s64 = state.v6TotalIps >> 64n;
    const v6Space = s64 > 0n ? `${s64.toLocaleString()} /64s` : `${state.v6TotalIps.toLocaleString()} IPs`;
    parts.push(`<b>${state.v6Cidrs.length.toLocaleString()}</b> IPv6 (${v6Space})`);
  }
  const cleanTags = state.cleanTags || [];
  const skippedNotes = state.skippedNotes || [];

  const SHOW_CAP = 500;
  const shown = state.ipTokens.slice(0, SHOW_CAP);
  const trunc = state.ipTokens.length > SHOW_CAP
    ? `<div class="muted-xs" style="padding:5px 8px;border-top:1px solid var(--border);">Showing first ${SHOW_CAP} of ${state.ipTokens.length.toLocaleString()} entries — use Copy or Download for the full list.</div>`
    : "";

  const overBulkCap = state.ipTokens.length > BULK_LOOKUP_CAP;
  const bulkBtnTitle = overBulkCap
    ? `Bulk Lookup accepts up to ${BULK_LOOKUP_CAP.toLocaleString()} entries — use Copy or Download for larger lists`
    : "Send collapsed CIDRs to Bulk Lookup";

  const summaryHtml = state.summaryHtml
    ? state.summaryHtml
    : `<b>${state.preCollapseCount.toLocaleString()}</b> → <b>${state.ipTokens.length.toLocaleString()}</b> collapsed (${savedPct}% reduction)`;

  const previewHtml = hasEntries
    ? `<div style="border:1px solid var(--border);border-radius:6px;background:var(--surface);overflow:hidden;">
        <pre style="margin:0;border:none;border-radius:0;max-height:145px;overflow-y:auto;">${escHtml(shown.join("\n"))}</pre>${trunc}
      </div>`
    : `<div style="padding:10px;border:1px dashed var(--border);border-radius:6px;background:var(--surface-2);font-size:12px;" class="muted">The collapsed list is empty. Use <b>Undo</b> or check an IP/CIDR below to add entries back.</div>`;

  out.innerHTML = `<div style="font-size:12px;margin-bottom:6px;">
      ${summaryHtml}${parts.length ? ` · ${parts.join(" · ")}` : ""}
      ${cleanTags.length ? `<div class="muted-xs" style="margin-top:2px;">${escHtml(cleanTags.join(" · "))}</div>` : ""}
    </div>
    ${previewHtml}
    <div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;">
      <button type="button" class="btn btn-xs" data-action="copy-cidr-collapse" ${hasEntries ? "" : "disabled"}>Copy CIDRs</button>
      <button type="button" class="btn btn-xs" data-action="dl-cidr-collapse" ${hasEntries ? "" : "disabled"}>Download .txt</button>
      <button type="button" class="btn btn-xs" data-action="send-collapsed-bulk" ${!hasEntries || overBulkCap ? "disabled" : ""} title="${escHtml(bulkBtnTitle)}">Check in Bulk Lookup ↗</button>
      ${undoButtonHtml()}
    </div>
    <div style="margin-top:10px;padding-top:8px;border-top:1px solid var(--border);">
      <label for="cidr-collapse-check-input" class="muted-xs" style="display:block;margin-bottom:4px;">Check, add, or remove one or more IPs / CIDRs in this collapsed list</label>
      <div style="display:flex;gap:6px;align-items:flex-start;">
        <textarea id="cidr-collapse-check-input" class="url-field mono" rows="2" spellcheck="false" autocomplete="off" autocorrect="off" autocapitalize="off" data-gramm="false" style="flex:1;min-width:0;resize:vertical;line-height:1.4;font-size:12px;" placeholder="One or more IPv4/IPv6 IPs or CIDRs (comma, space, or newline separated; # comments &amp; defanged ok; Ctrl/⌘ + Enter to check)" aria-label="IP addresses or CIDRs to check, add, or remove against collapsed list">${escHtml(LAST_COLLAPSE_CHECK_QUERY)}</textarea>
        <button type="button" class="btn btn-xs" style="flex-shrink:0;" data-action="run-cidr-check">Check</button>
      </div>
      <div id="cidr-collapse-check-out" style="margin-top:6px;">${opts.checkHtml || ""}</div>
    </div>
    ${skippedNotes.length ? `<div class="muted-xs" style="margin-top:6px;color:var(--warn);">${skippedNotes.join("<br>")}</div>` : ""}`;
  if (!opts.checkHtml && LAST_COLLAPSE_CHECK_QUERY.trim()) runCidrCollapseCheck();
}

function executeCidrCollapse(raw, forceMask, sourceLabel, out, btn) {
  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const res = cleanAndConsolidateBulkInput(raw, {
    bareSingle: !forceMask,
    splitBogons: false,
    maxRawTokens: CIDR_COLLAPSE_TOKEN_CAP,
  });
  const ms = Math.round((typeof performance !== "undefined" ? performance.now() : Date.now()) - t0);
  if (btn) btn.disabled = false;

  LAST_COLLAPSE_CHECK_MATCH = null;
  CIDR_COLLAPSE_UNDO = [];
  if (res.overRawCap) {
    LAST_COLLAPSED_CIDRS = [];
    LAST_COLLAPSED_INDEX = null;
    out.innerHTML = `<div class="muted-sm" style="color:var(--bad);">Input exceeds ${CIDR_COLLAPSE_TOKEN_CAP.toLocaleString()} tokens. Split the batch and try again.</div>`;
    return;
  }
  LAST_COLLAPSED_CIDRS = res.ipTokens;
  if (!res.ipTokens.length) {
    LAST_COLLAPSED_INDEX = null;
    const extra = res.invalid.length
      ? ` Unrecognized: <code>${escHtml(res.invalid.slice(0, 8).join(", "))}</code>.`
      : "";
    out.innerHTML = `<div class="muted-sm" style="color:var(--warn);">No valid IPv4/IPv6 addresses or CIDRs found.${extra}</div>`;
    return;
  }
  LAST_COLLAPSED_INDEX = {
    v4Cidrs: res.v4Cidrs,
    v6Cidrs: res.v6Cidrs,
    v4Ranges: null,
    v6Ranges: null,
  };

  const cleanTags = [];
  if (sourceLabel) cleanTags.push(`source: ${sourceLabel}`);
  if (res.refangedCount) cleanTags.push(`refanged ${res.refangedCount.toLocaleString()}`);
  if (res.commentsStripped) cleanTags.push(`${res.commentsStripped.toLocaleString()} comment${res.commentsStripped === 1 ? "" : "s"} stripped`);
  if (res.dupesRemoved) cleanTags.push(`${res.dupesRemoved.toLocaleString()} dupe${res.dupesRemoved === 1 ? "" : "s"} removed`);
  if (res.consolidatedSaved > 0) cleanTags.push(`${res.consolidatedSaved.toLocaleString()} CIDR${res.consolidatedSaved === 1 ? "" : "s"} merged`);
  if (ms >= 250) cleanTags.push(`${(ms / 1000).toFixed(1)}s`);

  const skippedNotes = [];
  if (res.maskedCidrs.length) {
    const sample = res.maskedCidrs.slice(0, 5).map(m => `<code>${escHtml(m.from)}</code> → <code>${escHtml(m.to)}</code>`).join(", ");
    skippedNotes.push(`Normalized ${res.maskedCidrs.length.toLocaleString()} CIDR${res.maskedCidrs.length === 1 ? "" : "s"} with host bits set: ${sample}${res.maskedCidrs.length > 5 ? "…" : ""}`);
  }
  if (res.domains.length) skippedNotes.push(`Ignored ${res.domains.length.toLocaleString()} domain${res.domains.length === 1 ? "" : "s"}: <code>${escHtml(res.domains.slice(0, 5).join(", "))}${res.domains.length > 5 ? "…" : ""}</code>`);
  if (res.invalid.length) skippedNotes.push(`Ignored ${res.invalid.length.toLocaleString()} invalid token${res.invalid.length === 1 ? "" : "s"}: <code>${escHtml(res.invalid.slice(0, 5).join(", "))}${res.invalid.length > 5 ? "…" : ""}</code>`);

  renderCollapsedOutput({
    ipTokens: res.ipTokens,
    v4Cidrs: res.v4Cidrs,
    v6Cidrs: res.v6Cidrs,
    v4TotalIps: res.v4TotalIps,
    v6TotalIps: res.v6TotalIps,
    preCollapseCount: res.preCollapseCount,
    cleanTags,
    skippedNotes,
  }, out);
}

function getCollapsedRanges(isV6) {
  if (!LAST_COLLAPSED_INDEX) return [];
  const key = isV6 ? "v6Ranges" : "v4Ranges";
  if (LAST_COLLAPSED_INDEX[key]) return LAST_COLLAPSED_INDEX[key];
  const src = isV6 ? LAST_COLLAPSED_INDEX.v6Cidrs : LAST_COLLAPSED_INDEX.v4Cidrs;
  const built = src.map(c => {
    const [s, e] = parseCIDR(c, isV6);
    return [s, e, c];
  });
  LAST_COLLAPSED_INDEX[key] = built;
  return built;
}

function fmtFamilyCount(n, isV6) {
  if (isV6) {
    const s64 = n >> 64n;
    return s64 > 0n ? `${s64.toLocaleString()} /64s` : `${n.toLocaleString()} IP${n === 1n ? "" : "s"}`;
  }
  return `${Number(n).toLocaleString()} IP${n === 1n ? "" : "s"}`;
}

function fmtCombinedIpCounts(v4, v6) {
  const parts = [];
  if (v4 > 0n) parts.push(`${fmtFamilyCount(v4, false)}${v6 > 0n ? " v4" : ""}`);
  if (v6 > 0n) parts.push(`${fmtFamilyCount(v6, true)}${v4 > 0n ? " v6" : ""}`);
  return parts.length ? parts.join(" + ") : "0 IPs";
}

function parseCidrCollapseCheckInput(rawText) {
  const items = [];
  const seen = new Set();
  const invalid = [];
  const invalidSeen = new Set();
  let refangedCount = 0;
  let dupesRemoved = 0;
  let commentsStripped = 0;
  let rawTokenCount = 0;
  let overCap = false;

  for (const line of String(rawText || "").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) {
      commentsStripped++;
      continue;
    }
    const stripped = trimmed.replace(/\s+#.*$/, "");
    if (stripped !== trimmed) commentsStripped++;
    const parts = stripped.split(/[\s,;]+/).filter(Boolean);
    for (const part of parts) {
      rawTokenCount++;
      if (rawTokenCount > CIDR_COLLAPSE_TOKEN_CAP) {
        overCap = true;
        break;
      }
      const { value, refanged } = refangToken(part);
      if (!value) continue;
      if (refanged) refangedCount++;
      const q = validateAndParseQuery(value);
      if (!q) {
        if (!invalidSeen.has(part)) {
          invalidSeen.add(part);
          invalid.push(part);
        }
        continue;
      }
      const dedupeKey = `${q.isV6 ? 6 : 4}:${q.start}:${q.end}`;
      if (seen.has(dedupeKey)) {
        dupesRemoved++;
        continue;
      }
      seen.add(dedupeKey);
      items.push({ query: q.query, start: q.start, end: q.end, isV6: q.isV6, refanged });
    }
    if (overCap) break;
  }
  return { items, invalid, refangedCount, dupesRemoved, commentsStripped, overCap };
}

function findCollapsedRangeHits(ranges, start, end, hitCap = 10) {
  let lo = 0, hi = ranges.length - 1, first = ranges.length;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (ranges[mid][1] >= start) {
      first = mid;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  const shownHits = [];
  let matchCount = 0;
  let covered = 0n;
  for (let i = first; i < ranges.length && ranges[i][0] <= end; i++) {
    const [s, e, cidr] = ranges[i];
    const os = s > start ? s : start;
    const oe = e < end ? e : end;
    if (oe >= os) covered += (oe - os + 1n);
    matchCount++;
    if (shownHits.length < hitCap) shownHits.push([s, e, cidr]);
  }
  return { shownHits, matchCount, covered };
}

function runCidrCollapseCheck() {
  const inputEl = document.getElementById("cidr-collapse-check-input");
  const out = document.getElementById("cidr-collapse-check-out");
  if (!inputEl || !out) return;
  const raw = (inputEl.value || "").trim();
  LAST_COLLAPSE_CHECK_QUERY = raw;
  LAST_COLLAPSE_CHECK_MATCH = null;
  if (!raw) {
    out.innerHTML = "";
    return;
  }

  const parsed = parseCidrCollapseCheckInput(raw);
  if (parsed.overCap) {
    out.innerHTML = `<div class="muted-xs" style="color:var(--bad);">Check batch exceeds ${CIDR_COLLAPSE_TOKEN_CAP.toLocaleString()} tokens. Split the batch and try again.</div>`;
    return;
  }
  if (!parsed.items.length) {
    const sample = parsed.invalid.length
      ? ` Ignored: <code>${escHtml(parsed.invalid.slice(0, 6).join(", "))}${parsed.invalid.length > 6 ? "…" : ""}</code>.`
      : "";
    out.innerHTML = `<div class="muted-xs" style="color:var(--warn);">Enter one or more valid IPv4 or IPv6 addresses or CIDRs (e.g. <code>198.51.100.42</code> or <code>2001:db8::/64</code>).${sample}</div>`;
    return;
  }

  const v4Ranges = getCollapsedRanges(false);
  const v6Ranges = getCollapsedRanges(true);
  const qV4Raw = [];
  const qV6Raw = [];
  for (const it of parsed.items) {
    if (it.isV6) qV6Raw.push([it.start, it.end]);
    else qV4Raw.push([it.start, it.end]);
  }
  const v4Intervals = collapseBigIntIntervals(qV4Raw);
  const v6Intervals = collapseBigIntIntervals(qV6Raw);
  const v4Total = sumIntervalIps(v4Intervals);
  const v6Total = sumIntervalIps(v6Intervals);
  const srcV4Pairs = v4Ranges.map(([s, e]) => [s, e]);
  const srcV6Pairs = v6Ranges.map(([s, e]) => [s, e]);
  const v4Covered = v4Intervals.length && srcV4Pairs.length ? sumIntervalIps(intersectBigIntIntervals(v4Intervals, srcV4Pairs)) : 0n;
  const v6Covered = v6Intervals.length && srcV6Pairs.length ? sumIntervalIps(intersectBigIntIntervals(v6Intervals, srcV6Pairs)) : 0n;
  const v4Missing = v4Total - v4Covered;
  const v6Missing = v6Total - v6Covered;

  const isSingle = parsed.items.length === 1 && !parsed.invalid.length && !parsed.dupesRemoved;
  const famParts = [];
  if (qV4Raw.length) famParts.push(`${qV4Raw.length.toLocaleString()} IPv4`);
  if (qV6Raw.length) famParts.push(`${qV6Raw.length.toLocaleString()} IPv6`);
  const matchLabel = isSingle
    ? parsed.items[0].query
    : `${parsed.items.length.toLocaleString()} entries (${famParts.join(", ")})`;

  LAST_COLLAPSE_CHECK_MATCH = {
    rawQuery: raw,
    isBulk: !isSingle,
    label: matchLabel,
    query: parsed.items[0].query,
    v4Intervals,
    v6Intervals,
    v4Total,
    v6Total,
    v4Covered,
    v6Covered,
    v4Missing,
    v6Missing,
    itemCount: parsed.items.length,
    v4ItemCount: qV4Raw.length,
    v6ItemCount: qV6Raw.length,
  };

  // Preserve the detailed single-item card when checking a single IP or CIDR.
  if (isSingle) {
    const q = parsed.items[0];
    const ranges = q.isV6 ? v6Ranges : v4Ranges;
    const refangNote = q.refanged ? ` <span class="muted-xs">(refanged → <code>${escHtml(q.query)}</code>)</span>` : "";
    const total = q.end - q.start + 1n;
    const fmtIp = n => q.isV6 ? fmtIPv6(n) : fmtIPv4(n);
    const fmtCount = n => fmtFamilyCount(n, q.isV6);

    if (!ranges.length) {
      const fam = q.isV6 ? "IPv6" : "IPv4";
      const emptyMsg = !LAST_COLLAPSED_INDEX
        ? `The collapsed list is currently empty.`
        : `The collapsed list has no ${fam} entries, so <code class="mono">${escHtml(q.query)}</code> is not included.`;
      out.innerHTML = `<div style="padding:8px 10px;border-radius:6px;border:1px solid var(--border);background:var(--surface-2);font-size:12px;">
        <span class="tag tag-neutral">NOT IN LIST</span>${refangNote}
        <div class="muted" style="margin-top:4px;">${emptyMsg}</div>
        <div style="margin-top:8px;">
          <button type="button" class="btn btn-xs" id="cidr-collapse-add-btn" data-action="add-checked-collapse" title="Add this IP or CIDR to the list above (auto-merges with adjacent prefixes)">Add ${escHtml(q.query)} to list above</button>
        </div>
      </div>`;
      return;
    }

    const { shownHits, matchCount, covered } = findCollapsedRangeHits(ranges, q.start, q.end, 10);
    if (matchCount === 0) {
      out.innerHTML = `<div style="padding:8px 10px;border-radius:6px;border:1px solid var(--border);background:var(--surface-2);font-size:12px;">
        <span class="tag tag-neutral">NOT IN LIST</span>${refangNote}
        <div class="muted" style="margin-top:4px;"><code class="mono">${escHtml(q.query)}</code> is not covered by any entry in this collapsed list.</div>
        <div style="margin-top:8px;">
          <button type="button" class="btn btn-xs" id="cidr-collapse-add-btn" data-action="add-checked-collapse" title="Add this IP or CIDR to the list above (auto-merges with adjacent prefixes)">Add ${escHtml(q.query)} to list above</button>
        </div>
      </div>`;
      return;
    }

    const isFull = covered === total;
    const chips = shownHits.map(([, , c]) => `<button type="button" class="src-chip" style="cursor:pointer;" data-copy="${escHtml(c)}" title="Click to copy ${escHtml(c)}">${escHtml(c)}</button>`).join("");
    const moreNote = matchCount > 10 ? `<span class="muted-xs" style="align-self:center;">+${(matchCount - 10).toLocaleString()} more</span>` : "";
    const removeLabel = isFull
      ? `Remove ${q.query} from list above`
      : `Remove overlapping IPs (${fmtCount(covered)}) from list above`;
    const removeTitle = q.start === q.end
      ? "Remove only this exact IP from the list above (splits any enclosing CIDR into minimal exact prefixes)"
      : "Remove only the matching IP range from the list above (splits any enclosing CIDRs into minimal exact prefixes)";
    const missing = total - covered;
    const addActionHtml = missing > 0n
      ? `<button type="button" class="btn btn-xs" id="cidr-collapse-add-btn" data-action="add-checked-collapse" title="Add the missing IP range to the list above (auto-merges with adjacent prefixes)">Add missing IPs (${fmtCount(missing)}) to list above</button>`
      : "";
    const actionRowHtml = `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;">
      <button type="button" class="btn btn-xs" id="cidr-collapse-remove-btn" data-action="remove-checked-collapse" title="${escHtml(removeTitle)}">${escHtml(removeLabel)}</button>
      ${addActionHtml}
    </div>`;

    if (isFull && q.start === q.end) {
      const [hs, he] = shownHits[0];
      const detail = hs === he
        ? `exact host entry`
        : `range <code class="mono">${escHtml(fmtIp(hs))} – ${escHtml(fmtIp(he))}</code> (${fmtCount(he - hs + 1n)})`;
      out.innerHTML = `<div style="padding:8px 10px;border-radius:6px;border:1px solid var(--good-border);background:var(--good-soft);font-size:12px;">
        <span class="tag tag-good">IN LIST</span>${refangNote}
        <div style="margin-top:5px;"><code class="mono">${escHtml(q.query)}</code> is covered by ${chips} <span class="muted-xs">(${detail})</span></div>
        ${actionRowHtml}
      </div>`;
      return;
    }

    if (isFull) {
      out.innerHTML = `<div style="padding:8px 10px;border-radius:6px;border:1px solid var(--good-border);background:var(--good-soft);font-size:12px;">
        <span class="tag tag-good">IN LIST (100%)</span>${refangNote}
        <div style="margin-top:5px;">All <b>${fmtCount(total)}</b> in <code class="mono">${escHtml(q.query)}</code> are covered by <b>${matchCount.toLocaleString()}</b> collapsed entr${matchCount === 1 ? "y" : "ies"}:</div>
        <div class="src-chip-list" style="margin-top:4px;">${chips}${moreNote}</div>
        ${actionRowHtml}
      </div>`;
      return;
    }

    const tenths = (covered * 1000n) / total;
    const pctStr = tenths === 0n && covered > 0n ? "<0.1" : `${(Number(tenths) / 10).toFixed(1)}`;
    out.innerHTML = `<div style="padding:8px 10px;border-radius:6px;border:1px solid var(--warn-border);background:var(--warn-soft);font-size:12px;">
      <span class="tag tag-warn">PARTIAL MATCH (${pctStr}%)</span>${refangNote}
      <div style="margin-top:5px;"><b>${fmtCount(covered)}</b> of <b>${fmtCount(total)}</b> in <code class="mono">${escHtml(q.query)}</code> overlap <b>${matchCount.toLocaleString()}</b> collapsed entr${matchCount === 1 ? "y" : "ies"}:</div>
      <div class="src-chip-list" style="margin-top:4px;">${chips}${moreNote}</div>
      ${actionRowHtml}
    </div>`;
    return;
  }

  // Bulk check card
  let fullCount = 0;
  let partialCount = 0;
  let missingCount = 0;
  const SHOW_ITEM_CAP = 12;
  const previewChips = [];
  for (const it of parsed.items) {
    const ranges = it.isV6 ? v6Ranges : v4Ranges;
    const { matchCount, covered } = ranges.length ? findCollapsedRangeHits(ranges, it.start, it.end, 1) : { matchCount: 0, covered: 0n };
    const total = it.end - it.start + 1n;
    let statusTag = "missing";
    if (matchCount === 0 || covered === 0n) {
      missingCount++;
      statusTag = "missing";
    } else if (covered === total) {
      fullCount++;
      statusTag = "in";
    } else {
      partialCount++;
      statusTag = "partial";
    }
    if (previewChips.length < SHOW_ITEM_CAP) {
      const dotCls = statusTag === "in" ? "dot-good" : (statusTag === "partial" ? "dot-warn" : "");
      const dotStyle = statusTag === "missing" ? ` style="background:var(--border-strong);"` : "";
      const titleTxt = statusTag === "in" ? "In list" : (statusTag === "partial" ? "Partial match" : "Not in list");
      previewChips.push(`<span class="src-chip mono" title="${escHtml(`${it.query}: ${titleTxt}`)}"><i class="dot ${dotCls}"${dotStyle}></i>${escHtml(it.query)}</span>`);
    }
  }
  const moreItemsNote = parsed.items.length > SHOW_ITEM_CAP
    ? `<span class="muted-xs" style="align-self:center;">+${(parsed.items.length - SHOW_ITEM_CAP).toLocaleString()} more</span>`
    : "";

  const hasCovered = (v4Covered + v6Covered) > 0n;
  const hasMissing = (v4Missing + v6Missing) > 0n;
  const covText = fmtCombinedIpCounts(v4Covered, v6Covered);
  const missText = fmtCombinedIpCounts(v4Missing, v6Missing);

  const notes = [];
  if (parsed.refangedCount) notes.push(`refanged ${parsed.refangedCount.toLocaleString()}`);
  if (parsed.commentsStripped) notes.push(`${parsed.commentsStripped.toLocaleString()} comment${parsed.commentsStripped === 1 ? "" : "s"} stripped`);
  if (parsed.dupesRemoved) notes.push(`${parsed.dupesRemoved.toLocaleString()} dupe${parsed.dupesRemoved === 1 ? "" : "s"} removed`);
  if (parsed.invalid.length) {
    notes.push(`ignored ${parsed.invalid.length.toLocaleString()} invalid (${parsed.invalid.slice(0, 4).join(", ")}${parsed.invalid.length > 4 ? "…" : ""})`);
  }

  let borderStyle = "border:1px solid var(--border);background:var(--surface-2);";
  let badgeHtml = `<span class="tag tag-neutral">NONE IN LIST (0/${parsed.items.length.toLocaleString()})</span>`;
  if (!hasMissing && hasCovered) {
    borderStyle = "border:1px solid var(--good-border);background:var(--good-soft);";
    badgeHtml = `<span class="tag tag-good">ALL IN LIST (${fullCount.toLocaleString()}/${parsed.items.length.toLocaleString()})</span>`;
  } else if (hasCovered && hasMissing) {
    borderStyle = "border:1px solid var(--warn-border);background:var(--warn-soft);";
    badgeHtml = `<span class="tag tag-warn">MIXED (${fullCount.toLocaleString()} in · ${partialCount.toLocaleString()} partial · ${missingCount.toLocaleString()} missing)</span>`;
  }

  const statLineParts = [];
  if (hasCovered) statLineParts.push(`<b>${escHtml(covText)}</b> in list`);
  if (hasMissing) statLineParts.push(`<b>${escHtml(missText)}</b> missing`);

  const removeBtn = hasCovered
    ? `<button type="button" class="btn btn-xs" id="cidr-collapse-remove-btn" data-action="remove-checked-collapse" title="Remove all matching IPv4/IPv6 ranges from the list above (splits enclosing CIDRs into minimal exact prefixes)">Remove matching (${escHtml(covText)}) from list above</button>`
    : "";
  const addBtn = hasMissing
    ? `<button type="button" class="btn btn-xs" id="cidr-collapse-add-btn" data-action="add-checked-collapse" title="Add all missing IPv4/IPv6 ranges to the list above (auto-merges with adjacent prefixes)">Add missing (${escHtml(missText)}) to list above</button>`
    : "";

  out.innerHTML = `<div style="padding:8px 10px;border-radius:6px;${borderStyle}font-size:12px;">
    ${badgeHtml}
    <div style="margin-top:5px;">Checked <b>${parsed.items.length.toLocaleString()}</b> unique entries (${escHtml(famParts.join(", "))}) — ${statLineParts.join(" · ")}.</div>
    <div class="src-chip-list" style="margin-top:5px;">${previewChips.join("")}${moreItemsNote}</div>
    ${notes.length ? `<div class="muted-xs" style="margin-top:5px;">${escHtml(notes.join(" · "))}</div>` : ""}
    <div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;">${removeBtn}${addBtn}</div>
  </div>`;
}

function addCheckedToCidrCollapse() {
  const m = LAST_COLLAPSE_CHECK_MATCH;
  const out = document.getElementById("cidr-collapse-out");
  if (!m || !out) return;
  if (m.v4Missing <= 0n && m.v6Missing <= 0n) return;

  const forceMask = Boolean(document.getElementById("cidr-collapse-force-mask")?.checked);
  const bareSingle = !forceMask;
  const prevCount = LAST_COLLAPSED_CIDRS.length;
  const existingV4Cidrs = LAST_COLLAPSED_INDEX ? LAST_COLLAPSED_INDEX.v4Cidrs.slice() : [];
  const existingV6Cidrs = LAST_COLLAPSED_INDEX ? LAST_COLLAPSED_INDEX.v6Cidrs.slice() : [];
  const srcV4 = getCollapsedRanges(false).map(([s, e]) => [s, e]);
  const srcV6 = getCollapsedRanges(true).map(([s, e]) => [s, e]);

  pushCidrCollapseUndo(`add ${m.label}`);

  const newV4Intervals = m.v4Missing > 0n ? collapseBigIntIntervals([...srcV4, ...m.v4Intervals]) : srcV4;
  const newV6Intervals = m.v6Missing > 0n ? collapseBigIntIntervals([...srcV6, ...m.v6Intervals]) : srcV6;

  const newV4Cidrs = m.v4Missing > 0n
    ? newV4Intervals.flatMap(([rs, re]) => summarizeRange(rs, re, false, bareSingle))
    : existingV4Cidrs;
  const newV6Cidrs = m.v6Missing > 0n
    ? newV6Intervals.flatMap(([rs, re]) => summarizeRange(rs, re, true, bareSingle))
    : existingV6Cidrs;
  const newTokens = [...newV4Cidrs, ...newV6Cidrs];
  const v4TotalIps = sumIntervalIps(newV4Intervals);
  const v6TotalIps = sumIntervalIps(newV6Intervals);
  const addedSummary = fmtCombinedIpCounts(m.v4Missing, m.v6Missing);

  syncCidrCollapseInputText(newTokens);
  LAST_COLLAPSED_CIDRS = newTokens;
  LAST_COLLAPSE_CHECK_MATCH = null;
  LAST_COLLAPSED_INDEX = {
    v4Cidrs: newV4Cidrs,
    v6Cidrs: newV6Cidrs,
    v4Ranges: null,
    v6Ranges: null,
  };

  let mergeNote = "";
  const deltaEntries = newTokens.length - prevCount;
  if (deltaEntries < 0) {
    mergeNote = `auto-merged into <b>${newTokens.length.toLocaleString()}</b> total entr${newTokens.length === 1 ? "y" : "ies"} (${(-deltaEntries).toLocaleString()} fewer)`;
  } else if (deltaEntries === 0) {
    mergeNote = `merged into adjacent prefix(es) (entry count unchanged)`;
  } else {
    mergeNote = `added as <b>${deltaEntries.toLocaleString()}</b> new entr${deltaEntries === 1 ? "y" : "ies"}`;
  }

  const checkHtml = `<div style="padding:8px 10px;border-radius:6px;border:1px solid var(--good-border);background:var(--good-soft);font-size:12px;">
    <span class="tag tag-good">ADDED</span>
    <div style="margin-top:4px;">Added <code class="mono">${escHtml(m.label)}</code> (${escHtml(addedSummary)}) — ${mergeNote}. Click <b>Check</b> to confirm.</div>
  </div>`;

  renderCollapsedOutput({
    ipTokens: newTokens,
    v4Cidrs: newV4Cidrs,
    v6Cidrs: newV6Cidrs,
    v4TotalIps,
    v6TotalIps,
    preCollapseCount: prevCount,
    summaryHtml: `<b>${prevCount.toLocaleString()}</b> → <b>${newTokens.length.toLocaleString()}</b> entries after adding <code class="mono">${escHtml(m.label)}</code>`,
    cleanTags: [`list above updated`, `${addedSummary} added`],
    skippedNotes: [],
  }, out, { checkHtml });
}

function removeCheckedFromCidrCollapse() {
  const m = LAST_COLLAPSE_CHECK_MATCH;
  const out = document.getElementById("cidr-collapse-out");
  if (!m || !LAST_COLLAPSED_INDEX || !out || (m.v4Covered + m.v6Covered) <= 0n) return;

  const forceMask = Boolean(document.getElementById("cidr-collapse-force-mask")?.checked);
  const bareSingle = !forceMask;
  const srcV4 = getCollapsedRanges(false);
  const srcV6 = getCollapsedRanges(true);
  const prevCount = LAST_COLLAPSED_CIDRS.length;

  const applySub = (srcRanges, exclIntervals, isV6) => {
    if (!exclIntervals.length || !srcRanges.length) {
      return {
        hitCidrs: [],
        replacementParts: 0,
        remainingIntervals: srcRanges.map(([s, e]) => [s, e]),
        changed: false,
      };
    }
    const hitCidrs = [];
    let replacementParts = 0;
    const remainingIntervals = [];
    let j = 0;
    for (const [s, e, cidr] of srcRanges) {
      while (j < exclIntervals.length && exclIntervals[j][1] < s) j++;
      if (j >= exclIntervals.length || exclIntervals[j][0] > e) {
        remainingIntervals.push([s, e]);
        continue;
      }
      hitCidrs.push(cidr);
      let k = j;
      while (k < exclIntervals.length && exclIntervals[k][0] <= e) k++;
      const sub = subtractIntervalsBigInt([[s, e]], exclIntervals.slice(j, k));
      j = k > j ? k - 1 : j;
      for (const [rs, re] of sub) {
        remainingIntervals.push([rs, re]);
        replacementParts += summarizeRange(rs, re, isV6, bareSingle).length;
      }
    }
    return { hitCidrs, replacementParts, remainingIntervals, changed: hitCidrs.length > 0 };
  };

  const resV4 = m.v4Covered > 0n ? applySub(srcV4, m.v4Intervals, false) : { hitCidrs: [], replacementParts: 0, remainingIntervals: srcV4.map(([s, e]) => [s, e]), changed: false };
  const resV6 = m.v6Covered > 0n ? applySub(srcV6, m.v6Intervals, true) : { hitCidrs: [], replacementParts: 0, remainingIntervals: srcV6.map(([s, e]) => [s, e]), changed: false };
  const hitCidrs = [...resV4.hitCidrs, ...resV6.hitCidrs];
  const replacementParts = resV4.replacementParts + resV6.replacementParts;
  if (!hitCidrs.length) {
    LAST_COLLAPSE_CHECK_MATCH = null;
    runCidrCollapseCheck();
    return;
  }

  pushCidrCollapseUndo(`remove ${m.label}`);

  const newV4Cidrs = resV4.changed
    ? resV4.remainingIntervals.flatMap(([rs, re]) => summarizeRange(rs, re, false, bareSingle))
    : LAST_COLLAPSED_INDEX.v4Cidrs.slice();
  const newV6Cidrs = resV6.changed
    ? resV6.remainingIntervals.flatMap(([rs, re]) => summarizeRange(rs, re, true, bareSingle))
    : LAST_COLLAPSED_INDEX.v6Cidrs.slice();
  const newTokens = [...newV4Cidrs, ...newV6Cidrs];
  const v4TotalIps = sumIntervalIps(resV4.remainingIntervals);
  const v6TotalIps = sumIntervalIps(resV6.remainingIntervals);
  const removedSummary = fmtCombinedIpCounts(m.v4Covered, m.v6Covered);

  syncCidrCollapseInputText(newTokens);
  LAST_COLLAPSED_CIDRS = newTokens;
  LAST_COLLAPSE_CHECK_MATCH = null;

  if (!newTokens.length) {
    LAST_COLLAPSED_INDEX = null;
    const checkHtml = `<div style="padding:8px 10px;border-radius:6px;border:1px solid var(--border);background:var(--surface-2);font-size:12px;">
      <span class="tag tag-neutral">REMOVED</span>
      <div style="margin-top:4px;">Removed <code class="mono">${escHtml(m.label)}</code> (${escHtml(removedSummary)}). The collapsed list is now empty.</div>
    </div>`;
    renderCollapsedOutput({
      ipTokens: [],
      v4Cidrs: [],
      v6Cidrs: [],
      v4TotalIps: 0n,
      v6TotalIps: 0n,
      preCollapseCount: prevCount,
      summaryHtml: `<b>${prevCount.toLocaleString()}</b> → <b>0</b> entries after removing <code class="mono">${escHtml(m.label)}</code>`,
      cleanTags: [`list above updated`, `${removedSummary} removed`],
      skippedNotes: [],
    }, out, { checkHtml });
    return;
  }

  LAST_COLLAPSED_INDEX = {
    v4Cidrs: newV4Cidrs,
    v6Cidrs: newV6Cidrs,
    v4Ranges: null,
    v6Ranges: null,
  };

  let splitNote = "";
  if (replacementParts === 0) {
    splitNote = `removed ${hitCidrs.length.toLocaleString()} exact entr${hitCidrs.length === 1 ? "y" : "ies"}`;
  } else if (hitCidrs.length === 1) {
    splitNote = `split <code class="mono">${escHtml(hitCidrs[0])}</code> into <b>${replacementParts.toLocaleString()}</b> CIDR${replacementParts === 1 ? "" : "s"}`;
  } else {
    splitNote = `updated <b>${hitCidrs.length.toLocaleString()}</b> overlapping entries into <b>${replacementParts.toLocaleString()}</b> remaining CIDR${replacementParts === 1 ? "" : "s"}`;
  }

  const checkHtml = `<div style="padding:8px 10px;border-radius:6px;border:1px solid var(--border);background:var(--surface-2);font-size:12px;">
    <span class="tag tag-neutral">REMOVED</span>
    <div style="margin-top:4px;">Removed <code class="mono">${escHtml(m.label)}</code> (${escHtml(removedSummary)}) — ${splitNote}. Click <b>Check</b> to confirm.</div>
  </div>`;

  renderCollapsedOutput({
    ipTokens: newTokens,
    v4Cidrs: newV4Cidrs,
    v6Cidrs: newV6Cidrs,
    v4TotalIps,
    v6TotalIps,
    preCollapseCount: prevCount,
    summaryHtml: `<b>${prevCount.toLocaleString()}</b> → <b>${newTokens.length.toLocaleString()}</b> entries after removing <code class="mono">${escHtml(m.label)}</code>`,
    cleanTags: [`list above updated`, `${removedSummary} removed`],
    skippedNotes: [],
  }, out, { checkHtml });
}

function undoCidrCollapse() {
  const snap = CIDR_COLLAPSE_UNDO.pop();
  const out = document.getElementById("cidr-collapse-out");
  if (!snap || !out) return;

  const prevCount = LAST_COLLAPSED_CIDRS.length;
  LAST_COLLAPSED_CIDRS = snap.ipTokens.slice();
  LAST_COLLAPSE_CHECK_QUERY = snap.checkQuery;
  LAST_COLLAPSE_CHECK_MATCH = null;

  const inputEl = document.getElementById("cidr-collapse-input");
  const joined = snap.ipTokens.join("\n");
  if (snap.isFileText) {
    CIDR_COLLAPSE_FILE_TEXT = joined;
  } else if (inputEl) {
    CIDR_COLLAPSE_FILE_TEXT = "";
    inputEl.value = joined;
  }

  if (!snap.ipTokens.length) {
    LAST_COLLAPSED_INDEX = null;
  } else {
    LAST_COLLAPSED_INDEX = {
      v4Cidrs: snap.v4Cidrs.slice(),
      v6Cidrs: snap.v6Cidrs.slice(),
      v4Ranges: null,
      v6Ranges: null,
    };
  }
  const v4TotalIps = sumIntervalIps(getCollapsedRanges(false));
  const v6TotalIps = sumIntervalIps(getCollapsedRanges(true));

  const checkHtml = `<div style="padding:8px 10px;border-radius:6px;border:1px solid var(--border);background:var(--surface-2);font-size:12px;">
    <span class="tag tag-neutral">UNDONE</span>
    <div style="margin-top:4px;">Reverted <b>${escHtml(snap.label)}</b> (${prevCount.toLocaleString()} → ${snap.ipTokens.length.toLocaleString()} entr${snap.ipTokens.length === 1 ? "y" : "ies"}).</div>
  </div>`;

  renderCollapsedOutput({
    ipTokens: snap.ipTokens.slice(),
    v4Cidrs: snap.v4Cidrs.slice(),
    v6Cidrs: snap.v6Cidrs.slice(),
    v4TotalIps,
    v6TotalIps,
    preCollapseCount: prevCount,
    summaryHtml: `<b>${prevCount.toLocaleString()}</b> → <b>${snap.ipTokens.length.toLocaleString()}</b> entries restored`,
    cleanTags: [`list above restored`, `undid ${snap.label}`],
    skippedNotes: [],
  }, out, { checkHtml });
}

function runCidrCollapse() {
  const inputEl = document.getElementById("cidr-collapse-input");
  const out = document.getElementById("cidr-collapse-out");
  const btn = document.getElementById("cidr-collapse-btn");
  if (!inputEl || !out) return;
  const raw = CIDR_COLLAPSE_FILE_TEXT || inputEl.value || "";
  const sourceLabel = CIDR_COLLAPSE_FILE_TEXT ? CIDR_COLLAPSE_FILE_NAME : "";
  if (!raw.trim()) {
    LAST_COLLAPSED_CIDRS = [];
    LAST_COLLAPSED_INDEX = null;
    LAST_COLLAPSE_CHECK_MATCH = null;
    CIDR_COLLAPSE_UNDO = [];
    out.innerHTML = `<div class="muted-sm" style="padding:10px 0;">Paste at least one IPv4 or IPv6 address or CIDR to collapse.</div>`;
    return;
  }
  const forceMask = Boolean(document.getElementById("cidr-collapse-force-mask")?.checked);
  const mySeq = ++CIDR_COLLAPSE_SEQ;
  if (raw.length > 150000) {
    if (btn) btn.disabled = true;
    out.innerHTML = `<div class="muted-sm mono" style="padding:10px 0;">Collapsing large input (${(raw.length / 1024).toLocaleString(undefined, { maximumFractionDigits: 0 })} KB)${sourceLabel ? ` from ${escHtml(sourceLabel)}` : ""}…</div>`;
    setTimeout(() => {
      if (mySeq !== CIDR_COLLAPSE_SEQ) {
        if (btn) btn.disabled = false;
        return;
      }
      executeCidrCollapse(raw, forceMask, sourceLabel, out, btn);
    }, 16);
    return;
  }
  executeCidrCollapse(raw, forceMask, sourceLabel, out, btn);
}

function loadCidrCollapseSample() {
  onCidrCollapseInput();
  const el = document.getElementById("cidr-collapse-input");
  if (!el) return;
  el.value = [
    "# Mixed firewall / threat report dump",
    "198.51.100.0/25",
    "198.51.100.128/25",
    "198.51.100.42",
    "hxxps://185[.]220[.]101[.]1/beacon",
    "185(.)220(.)101(.)0/24",
    "1.1.1.0",
    "1.1.1.1",
    "2001:0db8:0:0::/64",
    "2001:db8:0:1::/64",
    "2606[:]4700[:]4700[::]1111",
    "2606:4700:4700::1111",
  ].join("\n");
  runCidrCollapse();
}

function clearCidrCollapse() {
  abortCidrCollapseFetch();
  CIDR_COLLAPSE_SEQ++;
  LAST_COLLAPSED_CIDRS = [];
  LAST_COLLAPSED_INDEX = null;
  LAST_COLLAPSE_CHECK_QUERY = "";
  LAST_COLLAPSE_CHECK_MATCH = null;
  CIDR_COLLAPSE_UNDO = [];
  onCidrCollapseInput();
  const btn = document.getElementById("cidr-collapse-btn");
  if (btn) btn.disabled = false;
  const urlInput = document.getElementById("cidr-collapse-url-input");
  if (urlInput) urlInput.value = "";
  setCidrCollapseUrlStatus("", "");
  const el = document.getElementById("cidr-collapse-input");
  const out = document.getElementById("cidr-collapse-out");
  if (el) {
    el.value = "";
    el.placeholder = "Paste messy IPv4/IPv6 addresses or CIDRs (up to 500k tokens — or use Load File / Load from Link)…";
  }
  if (out) out.innerHTML = `<div class="muted-sm" style="padding:10px 0;">Paste IPs or CIDRs (or use <b>Load File</b> / <b>Load from Link</b>) and click <b>Collapse</b> to compute minimal sorted non-overlapping prefixes without running a threat-list lookup.</div>`;
}

function copyCidrCollapse(btn) {
  if (!LAST_COLLAPSED_CIDRS.length) return;
  copyText(LAST_COLLAPSED_CIDRS.join("\n"), btn);
}

function downloadCidrCollapse() {
  if (!LAST_COLLAPSED_CIDRS.length) return;
  downloadBlob([LAST_COLLAPSED_CIDRS.join("\n") + "\n"], `collapsed_cidrs_${LAST_COLLAPSED_CIDRS.length}.txt`, "text/plain;charset=utf-8");
}

function sendCollapsedToBulk() {
  if (!LAST_COLLAPSED_CIDRS.length || LAST_COLLAPSED_CIDRS.length > BULK_LOOKUP_CAP) return;
  setLookupMode("bulk");
  const bulk = document.getElementById("bulk-input");
  if (bulk) bulk.value = LAST_COLLAPSED_CIDRS.join("\n");
  runBulkLookup();
}

document.getElementById("lookup-input")?.addEventListener("input", () => {
  visitorPrefillCancelled = true;
});

document.getElementById("bulk-input")?.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    runBulkLookup();
  }
});

document.querySelectorAll("#lookup-mode-tabs button").forEach(btn => {
  btn.addEventListener("click", () => setLookupMode(btn.dataset.mode));
});

document.querySelectorAll("#builder-family-tabs button").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#builder-family-tabs button").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    syncSegPressed("#builder-family-tabs");
    builderFamily = btn.dataset.family;
    filterBuilderTextareaForFamily("custom-exclude-input", builderFamily);
    filterBuilderTextareaForFamily("custom-intersect-input", builderFamily);
    if (builderFamily === "ipv4") {
      for (const id of ["opt-min-prefix", "opt-max-prefix"]) {
        const inp = document.getElementById(id);
        if (inp && inp.value && Number(inp.value) > 32) inp.value = "";
      }
    }
    const famMap = getFamilyMap(builderFamily);
    selectedKeys = new Set(PRESET_BUNDLES[builderFamily][0].members.filter(k => hasOwn(famMap, k)));
    syncBareIpControl();
    renderBuilder();
    syncBuilderDeepLink();
  });
});
// --- Bulk Allowlist / Firewall Diff Tool ---
let LAST_DIFF_DATA = null;
let DIFF_ACTIVE_TAB = "overlap";

function collapseBigIntIntervals(raw) {
  if (!raw.length) return [];
  const sorted = raw.slice().sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)));
  const out = [[sorted[0][0], sorted[0][1]]];
  for (let i = 1; i < sorted.length; i++) {
    const [s, e] = sorted[i];
    const last = out[out.length - 1];
    if (s <= last[1] + 1n) {
      if (e > last[1]) last[1] = e;
    } else {
      out.push([s, e]);
    }
  }
  return out;
}

function intersectBigIntIntervals(a, b) {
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

function intervalsToCidrs(intervals, isV6) {
  const out = [];
  for (const [s, e] of intervals) {
    const parts = summarizeRange(s, e, isV6, false);
    for (const c of parts) out.push(c);
  }
  return out;
}

function sumIntervalIps(intervals) {
  let total = 0n;
  for (const [s, e] of intervals) total += (e - s + 1n);
  return total;
}

function resolveDiffSelection(val) {
  const s = String(val || "").trim();
  const colon = s.indexOf(":");
  if (colon <= 0) return null;
  const prefix = s.slice(0, colon);
  const rest = s.slice(colon + 1);
  if (prefix === "ipv4" || prefix === "ipv6") {
    const famMap = getFamilyMap(prefix);
    const meta = hasOwn(famMap, rest) ? famMap[rest] : null;
    if (!meta) return null;
    return { fam: prefix, isV6: prefix === "ipv6", file: meta.file, label: META_INFO[rest]?.label || rest };
  }
  if (prefix === "country") {
    const m = rest.match(/^([a-z]{2})_(ipv4|ipv6)$/i);
    if (!m) return null;
    const cc = m[1].toUpperCase();
    const fam = m[2].toLowerCase();
    return { fam, isV6: fam === "ipv6", file: `countries/${cc.toLowerCase()}_${fam}.txt`, label: `${countryDisplayName(cc)} (${cc}) ${fam.toUpperCase()}` };
  }
  if (prefix === "vpn") {
    const m = rest.match(/^([a-z0-9_]+)_(ipv4|ipv6)$/i);
    if (!m) return null;
    const slug = m[1].toLowerCase();
    const fam = m[2].toLowerCase();
    const p = (VPN_PROVIDERS_INDEX_DOC?.providers || []).find(x => x.slug === slug);
    return { fam, isV6: fam === "ipv6", file: `vpn_intel/providers/${slug}_${fam}.txt`, label: `${p ? p.provider : slug} (VPN ${fam.toUpperCase()})` };
  }
  return null;
}

function populateDiffSelectors(forceRefresh = false) {
  if (!MANIFEST) return;
  const selA = document.getElementById("diff-preset-a");
  const selB = document.getElementById("diff-select-b");
  if (!selA || !selB) return;
  if (!forceRefresh && selB.options.length > 0) return;

  const prevA = selA.value;
  const prevB = selB.value;
  selA.innerHTML = `<option value="">Paste custom CIDRs / IPs…</option>`;
  selB.innerHTML = "";

  const appendGroup = (sel, label, items) => {
    if (!items.length) return;
    const grp = document.createElement("optgroup");
    grp.label = label;
    for (const o of items) {
      const opt = document.createElement("option");
      opt.value = o.val;
      opt.textContent = o.label;
      grp.appendChild(opt);
    }
    sel.appendChild(grp);
  };

  const v4Opts = Object.keys(MANIFEST.lists || {}).sort().map(k => ({
    val: `ipv4:${k}`,
    label: `[IPv4] ${META_INFO[k]?.label || k} (${(MANIFEST.lists[k].entries || 0).toLocaleString()})`,
  }));
  const v6Opts = Object.keys(MANIFEST.ipv6_lists || {}).sort().map(k => ({
    val: `ipv6:${k}`,
    label: `[IPv6] ${META_INFO[k]?.label || k} (${(MANIFEST.ipv6_lists[k].entries || 0).toLocaleString()})`,
  }));
  const cOpts = COUNTRY_LISTS_DOC?.countries
    ? getSortedCountries("ipv4_ips").flatMap(c => [
        { val: `country:${c.slug}_ipv4`, label: `[Country IPv4] ${c._name} (${c.code}) — ${(Number(c.ipv4_entries) || 0).toLocaleString()}` },
        { val: `country:${c.slug}_ipv6`, label: `[Country IPv6] ${c._name} (${c.code}) — ${(Number(c.ipv6_entries) || 0).toLocaleString()}` },
      ])
    : [];
  const vpnOpts = (VPN_PROVIDERS_INDEX_DOC?.providers || [])
    .slice()
    .sort((a, b) => a.provider.localeCompare(b.provider))
    .flatMap(p => {
      const arr = [{ val: `vpn:${p.slug}_ipv4`, label: `[VPN IPv4] ${p.provider} (${(Number(p.published_ipv4) || 0).toLocaleString()})` }];
      if (Number(p.published_ipv6) > 0) arr.push({ val: `vpn:${p.slug}_ipv6`, label: `[VPN IPv6] ${p.provider} (${Number(p.published_ipv6).toLocaleString()})` });
      return arr;
    });

  for (const sel of [selA, selB]) {
    appendGroup(sel, "Published IPv4 Lists", v4Opts);
    appendGroup(sel, "Published IPv6 Lists", v6Opts);
    if (vpnOpts.length) appendGroup(sel, `Individual VPN Providers (${(VPN_PROVIDERS_INDEX_DOC?.providers || []).length})`, vpnOpts);
    if (cOpts.length) appendGroup(sel, `Country GeoIP Lists (${COUNTRY_LISTS_DOC.countries.length})`, cOpts);
  }
  if (prevA && [...selA.options].some(o => o.value === prevA)) selA.value = prevA;
  if (prevB && [...selB.options].some(o => o.value === prevB)) selB.value = prevB;
  else if (MANIFEST.lists?.block_high_confidence_ipv4) selB.value = "ipv4:block_high_confidence_ipv4";
}

const DIFF_INPUT_A_PLACEHOLDER = "Paste IPv4 or IPv6 addresses / CIDRs (one per line, # comments allowed)…";
let DIFF_LINK_TEXT = "";
let DIFF_LINK_LABEL = "";
let DIFF_URL_SEQ = 0;
let DIFF_FETCH_CTRL = null;

function setDiffUrlStatus(msg, tone = "") {
  const el = document.getElementById("diff-url-status");
  const input = document.getElementById("diff-url-input");
  if (el) {
    if (!msg) {
      el.textContent = "";
      el.style.display = "none";
      el.style.color = "";
    } else {
      el.textContent = msg;
      el.style.display = "block";
      el.style.color = tone === "bad" ? "var(--bad)" : tone === "good" ? "var(--good)" : "";
    }
  }
  if (input) {
    if (tone === "bad") input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
  }
}

function abortDiffUrlFetch() {
  if (DIFF_FETCH_CTRL) {
    DIFF_FETCH_CTRL.abort();
    DIFF_FETCH_CTRL = null;
  }
  const btn = document.getElementById("diff-url-btn");
  if (btn) {
    btn.disabled = false;
    btn.removeAttribute("aria-busy");
  }
}

function resetDiffLinkSource(clearStatus = false) {
  abortDiffUrlFetch();
  DIFF_URL_SEQ++;
  DIFF_LINK_TEXT = "";
  DIFF_LINK_LABEL = "";
  const ta = document.getElementById("diff-input-a");
  if (ta) ta.placeholder = DIFF_INPUT_A_PLACEHOLDER;
  if (clearStatus) setDiffUrlStatus("", "");
}

function onDiffUrlInput() {
  const input = document.getElementById("diff-url-input");
  if (input && input.getAttribute("aria-invalid") === "true") {
    setDiffUrlStatus("", "");
  }
}

async function loadDiffFromUrl() {
  const urlInput = document.getElementById("diff-url-input");
  const btn = document.getElementById("diff-url-btn");
  const out = document.getElementById("diff-out");
  const ta = document.getElementById("diff-input-a");
  const selA = document.getElementById("diff-preset-a");
  if (!urlInput) return;

  const resolved = resolveCidrCollapseLinkUrl(urlInput.value);
  if (!resolved.ok) {
    setDiffUrlStatus(resolved.error, "bad");
    urlInput.focus();
    return;
  }

  abortDiffUrlFetch();
  const mySeq = ++DIFF_URL_SEQ;
  const ctrl = new AbortController();
  DIFF_FETCH_CTRL = ctrl;
  const timer = setTimeout(() => ctrl.abort(), CIDR_COLLAPSE_URL_TIMEOUT_MS);

  if (btn) {
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
  }
  setDiffUrlStatus(`Loading ${resolved.label}…`, "");
  if (out) {
    out.innerHTML = `<div class="muted-sm mono">Fetching ${escHtml(resolved.label)}…</div>`;
  }

  try {
    const resp = await fetch(resolved.fetchUrl, { signal: ctrl.signal, credentials: "omit" });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} ${resp.statusText || "request failed"}`);
    }
    const ctype = (resp.headers?.get("content-type") || "").toLowerCase();
    if (ctype.includes("text/html")) {
      throw new Error("URL returned an HTML page instead of a plain-text IP/CIDR list. Use a raw file URL or GitHub blob link.");
    }
    const { text, byteLength } = await _readResponseTextBounded(resp, CIDR_COLLAPSE_URL_MAX_BYTES);
    if (mySeq !== DIFF_URL_SEQ) return;
    if (!text.trim()) {
      throw new Error("Remote file is empty.");
    }

    if (selA) selA.value = "";
    DIFF_LINK_TEXT = text;
    DIFF_LINK_LABEL = resolved.label;
    const kb = (byteLength / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 });
    if (ta) {
      ta.disabled = false;
      ta.style.opacity = "1";
      if (text.length <= 150000) {
        ta.value = text;
        ta.placeholder = DIFF_INPUT_A_PLACEHOLDER;
        DIFF_LINK_TEXT = "";
      } else {
        ta.value = "";
        ta.placeholder = `Loaded ${resolved.label} (${kb} KB) in memory — click Compare. Type or paste here to replace.`;
      }
    }
    const note = resolved.rewritten
      ? `Loaded ${resolved.label} (${kb} KB, resolved to raw source) into Set A.`
      : `Loaded ${resolved.label} (${kb} KB) into Set A.`;
    setDiffUrlStatus(note, "good");
    if (MANIFEST && document.getElementById("diff-select-b")?.value) {
      runDiffTool();
    } else if (out) {
      out.innerHTML = `<div class="muted-sm mono">Loaded ${escHtml(resolved.label)} (${kb} KB) into Set A — select Set B and click <b>Compare</b>.</div>`;
    }
  } catch (err) {
    if (mySeq !== DIFF_URL_SEQ) return;
    const isAbort = err && err.name === "AbortError";
    const msg = isAbort
      ? `Timed out after ${CIDR_COLLAPSE_URL_TIMEOUT_MS / 1000}s while fetching ${resolved.label}.`
      : `Failed to load link: ${err?.message || String(err)}`;
    setDiffUrlStatus(msg, "bad");
    if (out) {
      out.innerHTML = `<div class="muted-sm" style="color:var(--bad);">${escHtml(msg)}</div>`;
    }
  } finally {
    clearTimeout(timer);
    if (DIFF_FETCH_CTRL === ctrl) DIFF_FETCH_CTRL = null;
    if (btn && mySeq === DIFF_URL_SEQ) {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }
}

function loadDiffSample() {
  resetDiffLinkSource(true);
  populateDiffSelectors();
  const ta = document.getElementById("diff-input-a");
  const selA = document.getElementById("diff-preset-a");
  const selB = document.getElementById("diff-select-b");
  if (selA) selA.value = "";
  if (ta) {
    ta.value = [
      "# Sample office / allowlist / watchlist entries",
      "1.1.1.1",
      "8.8.8.0/24",
      "104.16.132.229",
      "140.82.121.4",
      "185.220.101.0/24",
    ].join("\n");
  }
  if (selB && MANIFEST?.lists?.allow_trusted_all_ipv4) {
    selB.value = "ipv4:allow_trusted_all_ipv4";
  }
  if (ta) {
    ta.disabled = false;
    ta.style.opacity = "1";
  }
  scheduleDiffDeepLinkSync();
}

function clearDiffTool() {
  resetDiffLinkSource(true);
  DIFF_SEQ++;
  const ta = document.getElementById("diff-input-a");
  const selA = document.getElementById("diff-preset-a");
  const urlInput = document.getElementById("diff-url-input");
  const out = document.getElementById("diff-out");
  if (ta) {
    ta.value = "";
    ta.disabled = false;
    ta.style.opacity = "1";
    ta.placeholder = DIFF_INPUT_A_PLACEHOLDER;
  }
  if (selA) selA.value = "";
  if (urlInput) urlInput.value = "";
  if (out) out.innerHTML = "";
  LAST_DIFF_DATA = null;
  syncDiffDeepLink();
}

function getDiffBucketCidrs(tab) {
  if (!LAST_DIFF_DATA) return [];
  return LAST_DIFF_DATA[tab] || [];
}

function copyDiffBucket(tab, btn) {
  const cidrs = getDiffBucketCidrs(tab);
  copyText(cidrs.join("\n"), btn);
}

function downloadDiffBucket(tab) {
  const cidrs = getDiffBucketCidrs(tab);
  if (!LAST_DIFF_DATA) return;
  downloadBlob([cidrs.join("\n") + (cidrs.length ? "\n" : "")], `ip-lists_diff_${tab}_${LAST_DIFF_DATA.isV6 ? "ipv6" : "ipv4"}.txt`, "text/plain;charset=utf-8");
}

function switchDiffResultTab(tab) {
  DIFF_ACTIVE_TAB = VALID_DIFF_TABS.has(tab) ? tab : "overlap";
  renderDiffOutput();
  syncDiffDeepLink(null, { paramsOnly: true });
}

function renderDiffOutput() {
  const out = document.getElementById("diff-out");
  if (!out || !LAST_DIFF_DATA) return;
  const d = LAST_DIFF_DATA;
  const fmtCnt = (nBig) => d.isV6 ? (nBig > 999999999999n ? "large v6" : nBig.toString()) : nBig.toLocaleString();
  const active = getDiffBucketCidrs(DIFF_ACTIVE_TAB);
  const SHOW_CAP = 500;
  const slice = active.slice(0, SHOW_CAP);
  const truncNote = active.length > SHOW_CAP
    ? `<div class="muted-xs" style="padding:6px 10px;border-top:1px solid var(--border);background:var(--bg);">Showing first ${SHOW_CAP.toLocaleString()} of <b>${active.length.toLocaleString()}</b> CIDRs — use <b>Copy</b> or <b>Download .txt</b> for the complete set.</div>`
    : "";
  const listHtml = slice.length
    ? `<pre style="margin:0;border:none;border-radius:0;max-height:280px;overflow-y:auto;">${escHtml(slice.join("\n"))}</pre>${truncNote}`
    : `<div class="muted-sm" style="padding:14px;text-align:center;">0 CIDRs in this bucket.</div>`;
  const badNote = d.invalidTokens.length
    ? `<div class="muted-xs" style="margin-bottom:8px;color:var(--warn);">Ignored ${d.invalidTokens.length} invalid token(s): ${escHtml(d.invalidTokens.slice(0, 8).join(", "))}${d.invalidTokens.length > 8 ? "…" : ""}</div>`
    : "";
  out.innerHTML = `${badNote}
    <div class="diff-kpis">
      <div class="diff-kpi">
        <div class="lbl">Set A (${escHtml(d.labelA)})</div>
        <div class="val">${d.aCidrsCount.toLocaleString()}</div>
        <div class="sub">${fmtCnt(d.aIps)} ${d.isV6 ? "addrs" : "IPs"}</div>
      </div>
      <div class="diff-kpi">
        <div class="lbl">Overlap (A ∩ B)</div>
        <div class="val" style="color:var(--warn);">${d.overlap.length.toLocaleString()}</div>
        <div class="sub">${fmtCnt(d.overlapIps)} ${d.isV6 ? "addrs" : "IPs"}</div>
      </div>
      <div class="diff-kpi">
        <div class="lbl">Only in A (A \ B)</div>
        <div class="val" style="color:var(--good);">${d.onlyA.length.toLocaleString()}</div>
        <div class="sub">${fmtCnt(d.onlyAIps)} ${d.isV6 ? "addrs" : "IPs"}</div>
      </div>
      <div class="diff-kpi">
        <div class="lbl">Only in B (B \ A)</div>
        <div class="val" style="color:var(--link);">${d.onlyB.length.toLocaleString()}</div>
        <div class="sub">${fmtCnt(d.onlyBIps)} ${d.isV6 ? "addrs" : "IPs"}</div>
      </div>
    </div>
    <div style="border:1px solid var(--border);border-radius:6px;overflow:hidden;background:var(--surface);">
      <div style="padding:8px 10px;border-bottom:1px solid var(--border);background:var(--bg);display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
        <div class="seg" role="group" aria-label="Diff result bucket">
          <button type="button" class="${DIFF_ACTIVE_TAB === "overlap" ? "active" : ""}" aria-pressed="${DIFF_ACTIVE_TAB === "overlap"}" data-action="diff-tab" data-tab="overlap">Overlap (${d.overlap.length.toLocaleString()})</button>
          <button type="button" class="${DIFF_ACTIVE_TAB === "onlyA" ? "active" : ""}" aria-pressed="${DIFF_ACTIVE_TAB === "onlyA"}" data-action="diff-tab" data-tab="onlyA">Only in A (${d.onlyA.length.toLocaleString()})</button>
          <button type="button" class="${DIFF_ACTIVE_TAB === "onlyB" ? "active" : ""}" aria-pressed="${DIFF_ACTIVE_TAB === "onlyB"}" data-action="diff-tab" data-tab="onlyB">Only in B (${d.onlyB.length.toLocaleString()})</button>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <button type="button" class="btn btn-xs" data-action="copy-diff-bucket">Copy CIDRs</button>
          <button type="button" class="btn btn-xs" data-action="dl-diff-bucket">Download .txt</button>
        </div>
      </div>
      ${listHtml}
    </div>`;
}

let DIFF_SEQ = 0;

async function runDiffTool() {
  if (!MANIFEST) return;
  const myDiffSeq = ++DIFF_SEQ;
  populateDiffSelectors();
  const selAVal = document.getElementById("diff-preset-a")?.value || "";
  const selBVal = document.getElementById("diff-select-b")?.value || "";
  const rawA = DIFF_LINK_TEXT || document.getElementById("diff-input-a")?.value || "";
  const out = document.getElementById("diff-out");
  const btn = document.getElementById("diff-run-btn");
  if (!out || !selBVal) return;

  const resB = resolveDiffSelection(selBVal);
  if (!resB) { out.innerHTML = `<div class="muted" style="color:var(--bad);">Select a valid Set B published list.</div>`; return; }
  const famB = resB.fam;
  const isV6 = resB.isV6;
  const metaB = { file: resB.file };

  btn.disabled = true;
  out.innerHTML = `<div class="muted mono">Computing exact interval diff…</div>`;
  try {
    let intervalsA = [];
    let labelA = DIFF_LINK_LABEL || "Custom Paste";
    const invalidTokens = [];

    if (selAVal) {
      const resA = resolveDiffSelection(selAVal);
      if (!resA) throw new Error("Invalid Set A list selection.");
      if (resA.fam !== famB) {
        throw new Error(`Family mismatch: Set A is ${resA.fam.toUpperCase()} but Set B is ${famB.toUpperCase()}. Pick matching address families.`);
      }
      const loadedA = await getIndexedList(resA.file, isV6);
      intervalsA = collapseBigIntIntervals(loadedA.map(r => [r[0], r[1]]));
      labelA = resA.label;
    } else {
      const tokens = [];
      for (const line of rawA.split(/\r?\n/)) {
        const s = line.replace(/#.*$/, "").trim();
        if (!s) continue;
        for (const tok of s.split(/[\s,;]+/)) {
          const t = tok.trim();
          if (t) tokens.push(t);
        }
      }
      if (!tokens.length) throw new Error("Paste at least one IP/CIDR into Set A, or choose a published list from the Set A dropdown.");
      const rawPairs = [];
      for (const tok of tokens) {
        const p = validateAndParseQuery(tok);
        if (!p || p.isV6 !== isV6) {
          invalidTokens.push(tok);
          continue;
        }
        rawPairs.push([p.start, p.end]);
      }
      if (!rawPairs.length) {
        throw new Error(`No valid ${famB.toUpperCase()} entries found in Set A (make sure Set A and Set B use the same IP family).`);
      }
      intervalsA = collapseBigIntIntervals(rawPairs);
    }

    const commitSha = (document.getElementById("diff-commit-select")?.value || "").trim();
    let loadedB;
    let labelB = resB.label;
    if (commitSha && /^[0-9a-f]{40}$/i.test(commitSha)) {
      const histUrl = `https://raw.githubusercontent.com/ErRoR7/ip-lists/${commitSha}/lists/${metaB.file}`;
      const resp = await fetch(histUrl);
      if (!resp.ok) throw new Error(`Could not load ${metaB.file} at ${commitSha.slice(0, 7)} (HTTP ${resp.status})`);
      const txt = await resp.text();
      const parsedB = [];
      for (const line of txt.split(/\r?\n/)) {
        const s = line.trim();
        if (!s || s.startsWith("#")) continue;
        const p = validateAndParseQuery(s);
        if (p && p.isV6 === isV6) parsedB.push([p.start, p.end]);
      }
      loadedB = parsedB;
      labelB = `${labelB} @ ${commitSha.slice(0, 7)}`;
    } else {
      loadedB = await getIndexedList(metaB.file, isV6);
    }
    const intervalsB = collapseBigIntIntervals(loadedB.map(r => [r[0], r[1]]));

    const ovIntervals = intersectBigIntIntervals(intervalsA, intervalsB);
    if (myDiffSeq !== DIFF_SEQ) return;
    const onlyAIntervals = subtractIntervalsBigInt(intervalsA, intervalsB);
    const onlyBIntervals = subtractIntervalsBigInt(intervalsB, intervalsA);

    LAST_DIFF_DATA = {
      isV6,
      labelA,
      labelB,
      aCidrsCount: intervalsToCidrs(intervalsA, isV6).length,
      aIps: sumIntervalIps(intervalsA),
      overlap: intervalsToCidrs(ovIntervals, isV6),
      overlapIps: sumIntervalIps(ovIntervals),
      onlyA: intervalsToCidrs(onlyAIntervals, isV6),
      onlyAIps: sumIntervalIps(onlyAIntervals),
      onlyB: intervalsToCidrs(onlyBIntervals, isV6),
      onlyBIps: sumIntervalIps(onlyBIntervals),
      invalidTokens,
    };
    DIFF_ACTIVE_TAB = (window.__INIT_DIFF_TAB && VALID_DIFF_TABS.has(window.__INIT_DIFF_TAB))
      ? window.__INIT_DIFF_TAB
      : (LAST_DIFF_DATA.overlap.length ? "overlap" : "onlyA");
    window.__INIT_DIFF_TAB = null;
    renderDiffOutput();
    syncDiffDeepLink(null, { paramsOnly: true });
  } catch (err) {
    out.innerHTML = `<div class="muted" style="color:var(--bad);">Diff error: ${escHtml(err.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

document.getElementById("diff-preset-a")?.addEventListener("change", e => {
  const ta = document.getElementById("diff-input-a");
  const val = e.target.value;
  if (val) resetDiffLinkSource(true);
  if (ta) {
    ta.disabled = Boolean(val);
    ta.style.opacity = val ? "0.55" : "1";
  }
  if (val) {
    const resolvedA = resolveDiffSelection(val);
    const famA = resolvedA ? resolvedA.fam : "";
    const selB = document.getElementById("diff-select-b");
    if (famA && selB) {
      const resolvedB = resolveDiffSelection(selB.value);
      if (resolvedB && resolvedB.fam !== famA) {
        const matchOpt = [...selB.options].find(o => resolveDiffSelection(o.value)?.fam === famA);
        if (matchOpt) selB.value = matchOpt.value;
      }
    }
  }
  syncDiffDeepLink();
});
document.getElementById("lookup-input")?.addEventListener("input", () => scheduleSingleDeepLinkSync());
document.getElementById("lookup-include-res")?.addEventListener("change", () => scheduleSingleDeepLinkSync());
document.getElementById("bulk-input")?.addEventListener("input", () => scheduleBulkDeepLinkSync());
document.getElementById("bulk-include-res")?.addEventListener("change", () => syncBulkDeepLink(null, { paramsOnly: true }));
document.getElementById("diff-input-a")?.addEventListener("input", () => {
  resetDiffLinkSource(false);
  scheduleDiffDeepLinkSync();
});
document.getElementById("diff-select-b")?.addEventListener("change", () => syncDiffDeepLink(null, { paramsOnly: true }));
document.getElementById("diff-commit-select")?.addEventListener("change", () => syncDiffDeepLink(null, { paramsOnly: true }));

document.getElementById("catalog-search")?.addEventListener("input", () => {
  clearTimeout(CATALOG_LINK_TIMER);
  CATALOG_LINK_TIMER = setTimeout(() => syncCatalogDeepLink(), 250);
});

document.querySelectorAll("#catalog-filter-pills button").forEach(btn => {
  btn.addEventListener("click", () => {
    catalogFilter = btn.dataset.filter || "all";
    document.querySelectorAll("#catalog-filter-pills button").forEach(b => {
      const active = b === btn;
      b.classList.toggle("active", active);
      b.setAttribute("aria-pressed", String(active));
    });
    renderCatalog();
    syncCatalogDeepLink();
  });
});

document.querySelectorAll("#catalog-tabs button").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#catalog-tabs button").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    syncSegPressed("#catalog-tabs");
    catalogTab = btn.dataset.tab;
    renderCatalog();
    syncCatalogDeepLink();
  });
});
document.querySelectorAll("#setup-tabs button").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#setup-tabs button").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    syncSegPressed("#setup-tabs");
    renderSetup(btn.dataset.setup);
    syncSetupDeepLink(btn.dataset.setup);
  });
});

syncBareIpControl();
renderSetup(activeSetupTab);

function pickRandomIpFromRanges(ranges, isV6) {
  if (!ranges || !ranges.length) return null;
  const [s, e] = ranges[Math.floor(Math.random() * ranges.length)];
  const span = e - s + 1n;
  // Pick a random offset inside the CIDR (capped to safe random range for huge IPv6 subnets)
  const maxOff = span > 65536n ? 65536n : span;
  const off = BigInt(Math.floor(Math.random() * Number(maxOff)));
  const ipVal = s + off;
  return isV6 ? fmtIPv6(ipVal) : fmtIPv4(ipVal);
}

async function loadRandomExamples() {
  const el = document.getElementById("lookup-examples");
  const specs = [
    { file: "tor_exit_nodes_ipv4.txt", isV6: false, dot: "dot-bad", title: "Random Tor Exit (IPv4)" },
    { file: "dc_tier3_low_reputability.txt", isV6: false, dot: "dot-bad", title: "Random Tier 3 High-Risk" },
    { file: "ai_bots_ipv4.txt", isV6: false, dot: "dot-warn", title: "Random AI Crawler" },
    { file: "good_bots_ipv4.txt", isV6: false, dot: "dot-good", title: "Random Good Bot" },
    { file: "ipv6/tor_exit_nodes_ipv6.txt", isV6: true, dot: "dot-bad", title: "Random Tor Exit (IPv6)" },
  ];

  const results = await Promise.all(specs.map(async sp => {
    try {
      const ranges = await getIndexedList(sp.file, sp.isV6);
      const ip = pickRandomIpFromRanges(ranges, sp.isV6);
      return ip ? { ip, dot: sp.dot, title: sp.title } : null;
    } catch (_) {
      return null;
    }
  }));
  const picked = results.filter(Boolean);

  LAST_RANDOM_IPS = picked.map(p => p.ip);
  if (!picked.length) {
    el.innerHTML = `<span>Examples:</span> <span class="muted-xs">unavailable (failed to sample live lists)</span>`;
    return;
  }
  el.innerHTML = `<span>Try random:</span>` + picked.map(p =>
    `<button type="button" class="btn btn-xs mono" title="${escHtml(p.title)}" data-action="quick-lookup" data-ip="${escHtml(p.ip)}"><i class="dot ${escHtml(p.dot)}"></i>${escHtml(p.ip)}</button>`
  ).join("");
}

async function prefillVisitorIp() {
  const input = document.getElementById("lookup-input");
  if (!input || visitorPrefillCancelled || input.value.trim()) return;
  for (const url of ["https://api64.ipify.org?format=json", "https://api.ipify.org?format=json"]) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 3500);
    try {
      const resp = await fetch(url, { cache: "no-store", signal: ctrl.signal });
      if (!resp.ok) continue;
      const data = await resp.json();
      if (visitorPrefillCancelled || input.value.trim()) return;
      if (data && data.ip && validateAndParseQuery(data.ip)) {
        input.value = data.ip;
        input.placeholder = `Your IP (${data.ip}) or any IPv4 / IPv6 / CIDR`;
        return;
      }
    } catch (_) {} finally {
      clearTimeout(timer);
    }
  }
}

