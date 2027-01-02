let VPN_PROVIDERS_INDEX_DOC = null;
const BUILDER_INTERVAL_CACHE = new Map();
let BUILDER_STATS_SEQ = 0;
let BUILDER_STATS_TIMER = 0;
const BUILDER_AUTO_CALC_MAX_ENTRIES = 300000;
const POW2_V4 = Array.from({ length: 33 }, (_, i) => 2 ** i);

function parseCidrV4Fast(raw) {
  const s = String(raw || "").trim();
  if (!s || s.charCodeAt(0) === 35) return null;
  const sl = s.indexOf("/");
  const ipStr = sl >= 0 ? s.slice(0, sl) : s;
  let plen = 32;
  if (sl >= 0) {
    const plenStr = s.slice(sl + 1);
    if (!/^(?:0|[1-9]\d?)$/.test(plenStr)) return null;
    plen = Number(plenStr);
    if (plen < 0 || plen > 32) return null;
  }
  const d1 = ipStr.indexOf(".");
  if (d1 < 1) return null;
  const d2 = ipStr.indexOf(".", d1 + 1);
  if (d2 < 0) return null;
  const d3 = ipStr.indexOf(".", d2 + 1);
  if (d3 < 0 || ipStr.indexOf(".", d3 + 1) >= 0) return null;
  const o0 = ipStr.slice(0, d1);
  const o1 = ipStr.slice(d1 + 1, d2);
  const o2 = ipStr.slice(d2 + 1, d3);
  const o3 = ipStr.slice(d3 + 1);
  if ((o0.length > 1 && o0.charCodeAt(0) === 48) || (o1.length > 1 && o1.charCodeAt(0) === 48) ||
      (o2.length > 1 && o2.charCodeAt(0) === 48) || (o3.length > 1 && o3.charCodeAt(0) === 48)) return null;
  const a = Number(o0), b = Number(o1), c = Number(o2), d = Number(o3);
  if (!Number.isInteger(a) || !Number.isInteger(b) || !Number.isInteger(c) || !Number.isInteger(d)) return null;
  if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return null;
  const ip = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  const mask = plen === 0 ? 0 : (0xffffffff << (32 - plen)) >>> 0;
  const start = (ip & mask) >>> 0;
  const end = (start + POW2_V4[32 - plen] - 1) >>> 0;
  return [start, end];
}

function collapseV4Fast(intervals) {
  if (!intervals.length) return [];
  const sorted = intervals.slice().sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = [[sorted[0][0], sorted[0][1]]];
  for (let i = 1; i < sorted.length; i++) {
    const s = sorted[i][0], e = sorted[i][1];
    const last = out[out.length - 1];
    if (s <= last[1] + 1) {
      if (e > last[1]) last[1] = e;
    } else {
      out.push([s, e]);
    }
  }
  return out;
}

function subtractV4Fast(src, excl) {
  if (!excl.length || !src.length) return src;
  const out = [];
  let j = 0;
  for (let i = 0; i < src.length; i++) {
    let cur = src[i][0];
    const e0 = src[i][1];
    while (j < excl.length && excl[j][1] < cur) j++;
    let k = j;
    while (k < excl.length && excl[k][0] <= e0) {
      const es = excl[k][0], ee = excl[k][1];
      if (es > cur) out.push([cur, es - 1]);
      cur = ee + 1;
      if (cur > e0) break;
      k++;
    }
    if (cur <= e0) out.push([cur, e0]);
  }
  return out;
}

function intersectV4Fast(a, b) {
  if (!a.length || !b.length) return [];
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

function summarizeRangeV4Plens(merged, bareSingle) {
  const cidrs = [];
  const plens = [];
  for (let i = 0; i < merged.length; i++) {
    let cur = merged[i][0];
    const end = merged[i][1];
    while (cur <= end) {
      let shift = 0;
      while (shift < 32 && (cur % POW2_V4[shift + 1]) === 0 && (cur + POW2_V4[shift + 1] - 1) <= end) {
        shift++;
      }
      const plen = 32 - shift;
      const ipTxt = `${(cur >>> 24) & 255}.${(cur >>> 16) & 255}.${(cur >>> 8) & 255}.${cur & 255}`;
      cidrs.push(bareSingle && plen === 32 ? ipTxt : `${ipTxt}/${plen}`);
      plens.push(plen);
      cur += POW2_V4[shift];
    }
  }
  return { cidrs, plens };
}

function summarizeRangeV6Plens(merged, bareSingle) {
  const cidrs = [];
  const plens = [];
  for (let i = 0; i < merged.length; i++) {
    let cur = merged[i][0];
    const end = merged[i][1];
    while (cur <= end) {
      let maxShift = 0n;
      while (maxShift < 128n && ((cur & (1n << maxShift)) === 0n) && (cur + (1n << (maxShift + 1n)) - 1n <= end)) {
        maxShift++;
      }
      const plen = 128 - Number(maxShift);
      const ipTxt = fmtIPv6(cur);
      cidrs.push(bareSingle && plen === 128 ? ipTxt : `${ipTxt}/${plen}`);
      plens.push(plen);
      cur += (1n << maxShift);
    }
  }
  return { cidrs, plens };
}

function applyGuardrailsToPlens(plens, opts, isV6, cidrs = null) {
  const maxBits = isV6 ? 128 : 32;
  const minP = opts.minPrefix;
  const maxP = opts.maxPrefix;
  const limit = opts.limit;
  const limitSort = opts.limitSort === "broadest" ? "broadest" : "asc";
  let outCidrs = cidrs;
  let outPlens = plens;
  if (minP !== null || maxP !== null) {
    const fc = outCidrs ? [] : null;
    const fp = [];
    for (let i = 0; i < outPlens.length; i++) {
      const pl = outPlens[i];
      if (minP !== null && pl < minP) continue;
      if (maxP !== null && pl > maxP) continue;
      if (fc) fc.push(outCidrs[i]);
      fp.push(pl);
    }
    outCidrs = fc;
    outPlens = fp;
  }
  let truncated = false;
  if (limit !== null && outPlens.length > limit) {
    truncated = true;
    if (limitSort === "broadest") {
      const idxs = outPlens.map((_, i) => i).sort((a, b) => outPlens[a] - outPlens[b] || a - b).slice(0, limit);
      idxs.sort((a, b) => a - b);
      outPlens = idxs.map(i => outPlens[i]);
      if (outCidrs) outCidrs = idxs.map(i => outCidrs[i]);
    } else {
      outPlens = outPlens.slice(0, limit);
      if (outCidrs) outCidrs = outCidrs.slice(0, limit);
    }
  }
  let minPlen = maxBits;
  let totalIps = isV6 ? 0n : 0;
  for (let i = 0; i < outPlens.length; i++) {
    const pl = outPlens[i];
    if (pl < minPlen) minPlen = pl;
    totalIps += isV6 ? (1n << BigInt(128 - pl)) : POW2_V4[32 - pl];
  }
  return {
    cidrs: outCidrs,
    plens: outPlens,
    count: outPlens.length,
    totalIps,
    slash64s: isV6 ? (totalIps >> 64n) : 0n,
    broadestPrefix: outPlens.length > 0 ? `/${minPlen}` : "n/a",
    truncated,
  };
}

function getBuilderGuardrails(isV6 = builderFamily === "ipv6") {
  const maxBits = isV6 ? 128 : 32;
  const parseIntOrNull = (id, lo, hi) => {
    const raw = (document.getElementById(id)?.value || "").trim();
    if (!raw || !/^\d+$/.test(raw)) return null;
    const n = Number(raw);
    return Number.isInteger(n) && n >= lo && n <= hi ? n : null;
  };
  const minPrefix = parseIntOrNull("opt-min-prefix", 0, maxBits);
  const maxPrefix = parseIntOrNull("opt-max-prefix", 0, maxBits);
  const limit = parseIntOrNull("opt-limit", 1, 500000);
  const limitSort = (document.getElementById("opt-limit-sort")?.value || "asc") === "broadest" ? "broadest" : "asc";
  const prefixInvalid = (minPrefix !== null && maxPrefix !== null && minPrefix > maxPrefix);
  return {
    minPrefix: prefixInvalid ? null : minPrefix,
    maxPrefix: prefixInvalid ? null : maxPrefix,
    rawMinPrefix: minPrefix,
    rawMaxPrefix: maxPrefix,
    prefixInvalid,
    limit,
    limitSort,
  };
}

function hasAnyBuilderGuardrail(cfg = getCurrentBuilderConfig()) {
  return cfg.minPrefix !== null && cfg.minPrefix !== undefined && cfg.minPrefix !== "" ||
    cfg.maxPrefix !== null && cfg.maxPrefix !== undefined && cfg.maxPrefix !== "" ||
    cfg.limit !== null && cfg.limit !== undefined && cfg.limit !== "";
}

function formatEdlBadgeLabel(count) {
  if (count <= 50000) return "≤50k";
  if (count <= 100000) return "≤100k";
  return ">100k";
}

function updateOutBadgeEdl(count) {
  const badge = document.getElementById("out-badge");
  if (!badge) return;
  const base = badge.getAttribute("data-base-text") || badge.textContent;
  const edl = formatEdlBadgeLabel(count);
  badge.textContent = `${base} · ${edl}`;
  badge.className = count <= 50000 ? "tag tag-good" : (count <= 100000 ? "tag tag-warn" : "tag tag-bad");
}

function summarizeStatsV4Fast(merged) {
  let cidrs = 0;
  let ips = 0;
  let minPlen = 32;
  for (let i = 0; i < merged.length; i++) {
    let cur = merged[i][0];
    const end = merged[i][1];
    ips += (end - cur + 1);
    while (cur <= end) {
      let shift = 0;
      while (shift < 32 && (cur % POW2_V4[shift + 1]) === 0 && (cur + POW2_V4[shift + 1] - 1) <= end) {
        shift++;
      }
      cidrs++;
      const plen = 32 - shift;
      if (plen < minPlen) minPlen = plen;
      cur += POW2_V4[shift];
    }
  }
  return { cidrs, ips, broadestPrefix: cidrs > 0 ? `/${minPlen}` : "n/a" };
}

function collapseBigIntIntervals(intervals) {
  if (!intervals.length) return [];
  const sorted = intervals.slice().sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)));
  const out = [[sorted[0][0], sorted[0][1]]];
  for (let i = 1; i < sorted.length; i++) {
    const s = sorted[i][0], e = sorted[i][1];
    const last = out[out.length - 1];
    if (s <= last[1] + 1n) {
      if (e > last[1]) last[1] = e;
    } else {
      out.push([s, e]);
    }
  }
  return out;
}

function builderCacheKey(file, fam) {
  if (String(file || "").startsWith("asn:")) return `asn|${fam}|${file.slice(4)}`;
  const stamp = MANIFEST?.updated_utc || "";
  return `${stamp}|${fam}|${file}`;
}

async function fetchBuilderIntervals(file, fam) {
  const key = builderCacheKey(file, fam);
  const hit = BUILDER_INTERVAL_CACHE.get(key);
  if (hit) return hit;
  const isV6 = fam === "ipv6";
  let txt;
  if (String(file || "").startsWith("asn:")) {
    const asnNum = file.slice(4);
    const resp = await fetch(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${encodeURIComponent(asnNum)}`);
    if (!resp.ok) throw new Error(`RIPEstat AS${asnNum} HTTP ${resp.status}`);
    const data = await resp.json();
    const list = Array.isArray(data?.data?.prefixes) ? data.data.prefixes : [];
    txt = list
      .map(p => String(p?.prefix || "").trim())
      .filter(p => p && (isV6 ? p.includes(":") : !p.includes(":")))
      .join("\n");
  } else {
    const url = `./lists/${file}`;
    const resp = await fetch(url, { cache: "no-cache" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status} (${url})`);
    txt = await resp.text();
  }
  const intervals = [];
  let rawCount = 0;
  let rawIps = isV6 ? 0n : 0;
  const lines = txt.split(/\r?\n/);
  if (isV6) {
    for (let i = 0; i < lines.length; i++) {
      const s = lines[i].trim();
      if (!s || s.charCodeAt(0) === 35) continue;
      const p = validateAndParseQuery(s);
      if (!p || !p.isV6) continue;
      rawCount++;
      rawIps += (p.end - p.start + 1n);
      intervals.push([p.start, p.end]);
    }
  } else {
    for (let i = 0; i < lines.length; i++) {
      const pair = parseCidrV4Fast(lines[i]);
      if (!pair) continue;
      rawCount++;
      rawIps += (pair[1] - pair[0] + 1);
      intervals.push(pair);
    }
  }
  const entry = { isV6, intervals, rawCount, rawIps };
  BUILDER_INTERVAL_CACHE.set(key, entry);
  return entry;
}

function parseBuilderExclusions(exclRaw, fam) {
  const isV6 = fam === "ipv6";
  const literalIntervals = [];
  const namedMeta = [];
  const seenFiles = new Set();
  const ignored = [];
  let literalCount = 0;
  if (!exclRaw) return { literalIntervals, namedMeta, ignored, literalCount };
  for (const line of String(exclRaw).split(/\r?\n/)) {
    const cleanLine = line.replace(/#.*$/, "").trim();
    if (!cleanLine) continue;
    for (const tok of cleanLine.split(/[\s,;]+/).map(x => x.trim()).filter(Boolean)) {
      if (isV6) {
        const p = validateAndParseQuery(tok);
        if (p && p.isV6) { literalIntervals.push([p.start, p.end]); literalCount++; continue; }
      } else {
        const pair = parseCidrV4Fast(tok);
        if (pair) { literalIntervals.push(pair); literalCount++; continue; }
        const p = validateAndParseQuery(tok);
        if (p && !p.isV6) { literalIntervals.push([Number(p.start), Number(p.end)]); literalCount++; continue; }
      }
      const normExtra = normalizeExtraBuilderKey(tok) || tok;
      const meta = resolveBuilderKeyMeta(normExtra, fam);
      if (meta && meta.file) {
        if (!seenFiles.has(meta.file)) {
          seenFiles.add(meta.file);
          namedMeta.push(meta);
        }
      } else {
        ignored.push(tok);
      }
    }
  }
  return { literalIntervals, namedMeta, ignored, literalCount };
}

function isExtraBuilderKey(k) {
  return typeof k === "string" && (k.startsWith("country:") || k.startsWith("vpn:") || k.startsWith("asn:"));
}

function normalizeExtraBuilderKey(k) {
  if (typeof k !== "string") return null;
  const s = k.trim();
  if (/^country:[A-Za-z]{2}$/i.test(s)) return `country:${s.slice(8).toUpperCase()}`;
  if (/^vpn:[A-Za-z0-9_]+$/i.test(s)) return `vpn:${s.slice(4).toLowerCase()}`;
  const am = s.match(/^asn:(?:as)?([1-9]\d{0,9})$/i);
  if (am) return `asn:${am[1]}`;
  return null;
}

function normalizeAnyBuilderToken(k) {
  const extra = normalizeExtraBuilderKey(k);
  if (extra) return extra;
  const s = String(k || "").trim();
  if (/^[a-z0-9_]{2,64}$/.test(s)) return s;
  return null;
}

function getTextareaTokens(id, onlyExtra = true) {
  const raw = document.getElementById(id)?.value || "";
  const out = [];
  const seen = new Set();
  for (const line of String(raw).split(/\r?\n/)) {
    const stripped = line.replace(/#.*$/, "").trim();
    if (!stripped) continue;
    for (const tok of stripped.split(/[\s,;]+/)) {
      const norm = onlyExtra ? normalizeExtraBuilderKey(tok) : normalizeAnyBuilderToken(tok);
      if (norm && !seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
      }
    }
  }
  return out;
}

function setTokenInTextarea(textareaId, token, shouldInclude, detailsId = "") {
  const norm = normalizeAnyBuilderToken(token);
  if (!norm) return;
  const el = document.getElementById(textareaId);
  if (!el) return;
  const lines = String(el.value || "").split(/\r?\n/);
  const keptLines = [];
  let alreadyPresent = false;
  for (const line of lines) {
    const hashIdx = line.indexOf("#");
    const codePart = hashIdx >= 0 ? line.slice(0, hashIdx) : line;
    const commentPart = hashIdx >= 0 ? line.slice(hashIdx) : "";
    const trimmedCode = codePart.trim();
    if (!trimmedCode) {
      if (commentPart) keptLines.push(line);
      continue;
    }
    const toks = trimmedCode.split(/[\s,;]+/).filter(Boolean);
    const filtered = [];
    for (const t of toks) {
      const tn = normalizeAnyBuilderToken(t);
      if (tn === norm) {
        if (shouldInclude && !alreadyPresent) {
          filtered.push(norm);
          alreadyPresent = true;
        }
      } else {
        filtered.push(t);
      }
    }
    if (filtered.length) {
      keptLines.push(commentPart ? `${filtered.join(" ")} ${commentPart}` : filtered.join(" "));
    } else if (commentPart) {
      keptLines.push(commentPart);
    }
  }
  if (shouldInclude && !alreadyPresent) keptLines.push(norm);
  el.value = keptLines.join("\n");
  if (shouldInclude && detailsId) {
    const det = document.getElementById(detailsId);
    if (det) det.open = true;
  }
}

function getExcludedExtraKeys() {
  return getTextareaTokens("custom-exclude-input", true);
}

function getIntersectExtraKeys() {
  return getTextareaTokens("custom-intersect-input", true);
}

function setExcludedExtraKey(key, shouldExclude) {
  const norm = normalizeAnyBuilderToken(key);
  if (!norm) return;
  setTokenInTextarea("custom-exclude-input", norm, shouldExclude, "custom-exclude-details");
  if (shouldExclude) {
    selectedKeys.delete(norm);
    setTokenInTextarea("custom-intersect-input", norm, false);
  }
}

function setIntersectExtraKey(key, shouldIntersect) {
  const norm = normalizeAnyBuilderToken(key);
  if (!norm) return;
  setTokenInTextarea("custom-intersect-input", norm, shouldIntersect, "custom-intersect-details");
  if (shouldIntersect) {
    selectedKeys.delete(norm);
    setTokenInTextarea("custom-exclude-input", norm, false);
  }
}

function clearExcludedExtraKeys() {
  for (const k of getTextareaTokens("custom-exclude-input", false)) setTokenInTextarea("custom-exclude-input", k, false);
}

function clearCustomExclusions() {
  const el = document.getElementById("custom-exclude-input");
  if (el) el.value = "";
  renderBuilder();
  syncBuilderDeepLink();
}

function clearCustomFilters() {
  const el = document.getElementById("custom-intersect-input");
  if (el) el.value = "";
  for (const id of ["opt-min-prefix", "opt-max-prefix", "opt-limit"]) {
    const inp = document.getElementById(id);
    if (inp) inp.value = "";
  }
  const ls = document.getElementById("opt-limit-sort");
  if (ls) ls.value = "asc";
  renderBuilder();
  syncBuilderDeepLink();
}

function syncExcludeSummary() {
  const sum = document.getElementById("custom-exclude-summary");
  if (sum) {
    const clean = cleanExclForUrl(document.getElementById("custom-exclude-input")?.value || "");
    const count = clean ? clean.split(",").filter(Boolean).length : 0;
    sum.textContent = count > 0
      ? `Exclude / Carve-Out Custom IPs, Countries, VPNs, or ASNs (${count} active)`
      : "Exclude / Carve-Out Custom IPs, Countries, VPNs, or ASNs (optional)";
  }
  const intSum = document.getElementById("custom-intersect-summary");
  const g = getBuilderGuardrails(builderFamily === "ipv6");
  if (intSum) {
    const intClean = cleanExclForUrl(document.getElementById("custom-intersect-input")?.value || "");
    const badges = [];
    if (intClean) badges.push(`∩ ${intClean.split(",").filter(Boolean).length}`);
    if (g.minPrefix !== null) badges.push(`≥/${g.minPrefix}`);
    if (g.maxPrefix !== null) badges.push(`≤/${g.maxPrefix}`);
    if (g.prefixInvalid) badges.push("invalid prefix range");
    if (g.limit !== null) badges.push(`limit ${g.limit.toLocaleString()}`);
    intSum.textContent = badges.length
      ? `Intersect (∩) & Prefix / Size Guardrails (${badges.join(" · ")})`
      : "Intersect (∩) & Prefix / Size Guardrails (optional)";
  }
  const warnEl = document.getElementById("builder-guardrail-warn");
  if (warnEl) {
    if (g.prefixInvalid) {
      warnEl.textContent = `Min prefix (/${g.rawMinPrefix}) cannot exceed Max prefix (/${g.rawMaxPrefix}) — prefix filter is ignored until corrected.`;
      warnEl.style.display = "block";
    } else {
      warnEl.textContent = "";
      warnEl.style.display = "none";
    }
  }
}

function filterBuilderTextareaForFamily(textareaId, targetFam) {
  const el = document.getElementById(textareaId);
  if (!el || !el.value.trim()) return;
  const isV6 = targetFam === "ipv6";
  const otherFam = isV6 ? "ipv4" : "ipv6";
  const otherMap = getFamilyMap(otherFam);
  const keptLines = [];
  for (const line of String(el.value).split(/\r?\n/)) {
    const hashIdx = line.indexOf("#");
    const codePart = hashIdx >= 0 ? line.slice(0, hashIdx) : line;
    const commentPart = hashIdx >= 0 ? line.slice(hashIdx) : "";
    const trimmed = codePart.trim();
    if (!trimmed) {
      if (commentPart) keptLines.push(line);
      continue;
    }
    const toks = trimmed.split(/[\s,;]+/).filter(Boolean);
    const kept = [];
    for (const tok of toks) {
      if (normalizeExtraBuilderKey(tok)) { kept.push(tok); continue; }
      const parsed = validateAndParseQuery(tok);
      if (parsed) {
        if (parsed.isV6 === isV6) kept.push(tok);
        continue;
      }
      if (hasOwn(otherMap, tok)) continue; // drop opposite-family published list key
      kept.push(tok);
    }
    if (kept.length) keptLines.push(commentPart ? `${kept.join(" ")} ${commentPart}` : kept.join(" "));
    else if (commentPart) keptLines.push(commentPart);
  }
  el.value = keptLines.join("\n");
}

function resolveBuilderKeyMeta(k, fam = builderFamily) {
  const map = getFamilyMap(fam);
  if (hasOwn(map, k) && map[k]?.file) {
    return {
      key: k,
      file: map[k].file,
      label: META_INFO[k]?.label || k,
      posture: META_INFO[k]?.posture || "warn",
      entries: Number(map[k].entries) || 0,
      unique_ipv4: Number(map[k].unique_ipv4) || 0,
      edl_cap: map[k].edl_cap || "",
      broadest_cidr: map[k].broadest_cidr || "",
      isExtra: false,
    };
  }
  if (typeof k === "string" && k.startsWith("country:")) {
    const cc = k.slice(8).toUpperCase();
    if (!/^[A-Z]{2}$/.test(cc)) return null;
    const slug = cc.toLowerCase();
    const c = (COUNTRY_LISTS_DOC?.countries || []).find(x => x.code === cc);
    return {
      key: `country:${cc}`,
      file: `countries/${slug}_${fam}.txt`,
      label: `${countryDisplayName(cc)} (${cc})`,
      posture: "warn",
      entries: c ? Number(fam === "ipv6" ? c.ipv6_entries : c.ipv4_entries) || 0 : 0,
      unique_ipv4: c && fam === "ipv4" ? Number(c.ipv4_ips) || 0 : 0,
      edl_cap: "Country GeoIP",
      broadest_cidr: "",
      isExtra: true,
    };
  }
  if (typeof k === "string" && k.startsWith("vpn:")) {
    const slug = k.slice(4).toLowerCase();
    if (!/^[a-z0-9_]+$/.test(slug)) return null;
    const p = (VPN_PROVIDERS_INDEX_DOC?.providers || []).find(x => x.slug === slug);
    return {
      key: `vpn:${slug}`,
      file: `vpn_intel/providers/${slug}_${fam}.txt`,
      label: `${p ? p.provider : slug} (VPN)`,
      posture: "warn",
      entries: p ? Number(fam === "ipv6" ? p.published_ipv6 : p.published_ipv4) || 0 : 0,
      unique_ipv4: p && fam === "ipv4" ? Number(p.published_ipv4) || 0 : 0,
      edl_cap: "VPN Provider",
      broadest_cidr: "",
      isExtra: true,
    };
  }
  if (typeof k === "string" && k.startsWith("asn:")) {
    const m = k.match(/^asn:(?:as)?([1-9]\d{0,9})$/i);
    if (!m) return null;
    return {
      key: `asn:${m[1]}`,
      file: `asn:${m[1]}`,
      label: `AS${m[1]} (ASN)`,
      posture: "warn",
      entries: 0,
      unique_ipv4: 0,
      edl_cap: "RIPEstat ASN",
      broadest_cidr: "",
      isExtra: true,
    };
  }
  return null;
}

function renderBuilderExtraPickers() {
  const wrap = document.getElementById("builder-extra-pickers");
  if (!wrap) return;
  const prevCountry = document.getElementById("builder-country-select")?.value || "";
  const prevVpn = document.getElementById("builder-vpn-select")?.value || "";
  const prevAsn = document.getElementById("builder-asn-input")?.value || "";
  const countries = COUNTRY_LISTS_DOC?.countries ? getSortedCountries("name") : [];
  const vpns = (VPN_PROVIDERS_INDEX_DOC?.providers || []).slice().sort((a, b) => a.provider.localeCompare(b.provider));
  const addChips = [...selectedKeys].filter(isExtraBuilderKey).map(k => {
    const m = resolveBuilderKeyMeta(k, builderFamily);
    if (!m) return "";
    return `<span class="src-chip chip-add" style="gap:5px;"><span class="mono" style="color:var(--good);font-weight:700;" aria-hidden="true">+</span><span>${escHtml(m.label)}</span><button type="button" class="asn-link" data-action="builder-remove-extra" data-key="${escHtml(k)}" aria-label="Remove included ${escHtml(m.label)}" title="Remove ${escHtml(m.label)}">✕</button></span>`;
  }).filter(Boolean);
  const subChips = getExcludedExtraKeys().map(k => {
    const m = resolveBuilderKeyMeta(k, builderFamily);
    if (!m) return "";
    return `<span class="src-chip chip-sub" style="gap:5px;"><span class="mono" style="color:var(--bad);font-weight:700;" aria-hidden="true">−</span><span>${escHtml(m.label)}</span><button type="button" class="asn-link" data-action="builder-remove-excl-extra" data-key="${escHtml(k)}" aria-label="Remove subtracted ${escHtml(m.label)}" title="Stop subtracting ${escHtml(m.label)}">✕</button></span>`;
  }).filter(Boolean);
  const intChips = getIntersectExtraKeys().map(k => {
    const m = resolveBuilderKeyMeta(k, builderFamily);
    if (!m) return "";
    return `<span class="src-chip chip-int" style="gap:5px;"><span class="mono" style="color:var(--link);font-weight:700;" aria-hidden="true">∩</span><span>${escHtml(m.label)}</span><button type="button" class="asn-link" data-action="builder-remove-int-extra" data-key="${escHtml(k)}" aria-label="Remove intersected ${escHtml(m.label)}" title="Stop intersecting with ${escHtml(m.label)}">✕</button></span>`;
  }).filter(Boolean);
  const chipsHtml = [...addChips, ...intChips, ...subChips].join("");
  const cOpts = countries.length
    ? countries.map(c => `<option value="${escHtml(c.code)}"${c.code === prevCountry ? " selected" : ""}>${escHtml(c._name)} (${escHtml(c.code)}) — ${(Number(builderFamily === "ipv6" ? c.ipv6_entries : c.ipv4_entries) || 0).toLocaleString()} CIDRs</option>`).join("")
    : `<option value="">Loading countries…</option>`;
  const vOpts = vpns.length
    ? vpns.map(p => `<option value="${escHtml(p.slug)}"${p.slug === prevVpn ? " selected" : ""}>${escHtml(p.provider)} — ${(Number(builderFamily === "ipv6" ? p.published_ipv6 : p.published_ipv4) || 0).toLocaleString()} ${builderFamily === "ipv6" ? "IPv6" : "IPv4"}</option>`).join("")
    : `<option value="">Loading VPN providers…</option>`;
  const needIncludeNote = (subChips.length > 0 || intChips.length > 0) && selectedKeys.size === 0
    ? `<div class="muted-xs" style="margin-top:6px;">Select at least one list, bundle, country, VPN, or ASN to include — subtracted and intersected items apply on top of your included selection.</div>`
    : "";
  wrap.innerHTML = `<div class="group-label"><i class="dot dot-warn"></i> Add (+), Intersect (∩), or Subtract (−) Countries, VPN Providers &amp; ASNs<button type="button" class="help-tip-btn" interestfor="tip-builder-extras" popovertarget="tip-builder-extras" popovertargetaction="show" aria-label="Help for Add, Intersect, and Subtract pickers">?</button><div id="tip-builder-extras" class="help-tip-popover" popover="hint"><b>Set math order:</b> <code>(union of + items) ∩ (intersect items) − (subtract items)</code>.<ul><li><b>+ Add:</b> merge a country, VPN provider, or ASN into your list.</li><li><b>∩ Intersect:</b> keep <i>only</i> IPs that also appear here (e.g. <code>VPNs ∩ US</code>).</li><li><b>− Subtract:</b> carve out ranges (e.g. exclude <code>vpn:airvpn</code> or <code>AS13335</code>).</li></ul>Your Live API URL updates automatically for firewalls and scripts.</div></div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:8px;">
      <div class="builder-picker-card">
        <label class="builder-picker-lbl" for="builder-country-select">Country GeoIP</label>
        <div class="builder-picker-row">
          <select id="builder-country-select" class="search-box" aria-label="Select country to add, intersect, or subtract" style="flex:1;min-width:0;font-size:12px;">${cOpts}</select>
          <button type="button" class="btn btn-xs" data-action="builder-add-country" title="Include selected country"${countries.length ? "" : " disabled"}>+ Add</button>
          <button type="button" class="btn btn-xs btn-int" data-action="builder-int-country" aria-label="Intersect with selected country" title="Intersect with selected country (keep only overlap)"${countries.length ? "" : " disabled"}>∩</button>
          <button type="button" class="btn btn-xs btn-sub" data-action="builder-sub-country" aria-label="Subtract selected country" title="Subtract selected country"${countries.length ? "" : " disabled"}>−</button>
        </div>
      </div>
      <div class="builder-picker-card">
        <label class="builder-picker-lbl" for="builder-vpn-select">Individual VPN Provider</label>
        <div class="builder-picker-row">
          <select id="builder-vpn-select" class="search-box" aria-label="Select VPN provider to add, intersect, or subtract" style="flex:1;min-width:0;font-size:12px;">${vOpts}</select>
          <button type="button" class="btn btn-xs" data-action="builder-add-vpn" title="Include selected VPN provider"${vpns.length ? "" : " disabled"}>+ Add</button>
          <button type="button" class="btn btn-xs btn-int" data-action="builder-int-vpn" aria-label="Intersect with selected VPN provider" title="Intersect with selected VPN provider"${vpns.length ? "" : " disabled"}>∩</button>
          <button type="button" class="btn btn-xs btn-sub" data-action="builder-sub-vpn" aria-label="Subtract selected VPN provider" title="Subtract selected VPN provider"${vpns.length ? "" : " disabled"}>−</button>
        </div>
      </div>
      <div class="builder-picker-card">
        <label class="builder-picker-lbl" for="builder-asn-input">Autonomous System (ASN via RIPEstat)</label>
        <div class="builder-picker-row">
          <input id="builder-asn-input" class="search-box mono" value="${escHtml(prevAsn)}" placeholder="e.g. AS13335 or 13335" aria-label="ASN number to add, intersect, or subtract" style="flex:1;min-width:0;font-size:12px;" />
          <button type="button" class="btn btn-xs" data-action="builder-add-asn" title="Include announced prefixes for this ASN">+ Add</button>
          <button type="button" class="btn btn-xs btn-int" data-action="builder-int-asn" aria-label="Intersect with announced prefixes for this ASN" title="Intersect with announced prefixes for this ASN">∩</button>
          <button type="button" class="btn btn-xs btn-sub" data-action="builder-sub-asn" aria-label="Subtract announced prefixes for this ASN" title="Subtract announced prefixes for this ASN">−</button>
        </div>
        <div id="builder-asn-hint" class="muted-xs" role="alert" style="display:none;color:var(--bad);margin-top:4px;"></div>
      </div>
    </div>
    ${chipsHtml ? `<div class="src-chip-list" style="margin-top:8px;">${chipsHtml}</div>` : ""}${needIncludeNote}`;
  if (typeof initHelpTooltips === "function") initHelpTooltips(wrap);
}

function renderBuilder() {
  const map = getFamilyMap(builderFamily);
  const bundles = PRESET_BUNDLES[builderFamily] || [];

  document.getElementById("bundle-grid").innerHTML = bundles.map(b => {
    const m = map[b.key];
    const isMatch = b.members.length === selectedKeys.size && b.members.every(k => selectedKeys.has(k));
    return `<div class="bundle-btn posture-${b.posture} ${isMatch ? "active" : ""}">
      <button type="button" class="bundle-main" data-action="select-bundle" data-key="${escHtml(b.key)}" aria-pressed="${isMatch}">
        <span class="b-top">
          <span>${escHtml(b.title)}</span>
          ${m ? `<span class="mono muted-xs">${m.entries.toLocaleString()}</span>` : ""}
        </span>
        <span class="b-sub">${escHtml(b.desc)}</span>
      </button>
      <button type="button" class="info-btn" data-action="show-list" data-key="${escHtml(b.key)}" data-prevent aria-label="About ${escHtml(b.title)} and its upstream sources" title="About ${escHtml(b.title)} &amp; its upstream sources">i</button>
    </div>`;
  }).join("");

  const baseKeys = Object.keys(map).filter(k => (META_INFO[k]?.kind || "base") !== "bundle");
  const groups = [
    { posture: "bad",  title: "Blocklists — Known Malicious / High-Risk", dot: "dot-bad" },
    { posture: "warn", title: "Challenge / Tag — Policy-Dependent (VPN, Proxies, VPS, Scanners)", dot: "dot-warn" },
    { posture: "good", title: "Allowlists — Trusted Infrastructure & Good Bots (Do Not Block)", dot: "dot-good" },
  ];

  const exclSet = new Set(getTextareaTokens("custom-exclude-input", false));
  const intSet = new Set(getTextareaTokens("custom-intersect-input", false));
  document.getElementById("builder-groups").innerHTML = groups.map(g => {
    const keys = baseKeys.filter(k => (META_INFO[k]?.posture || "warn") === g.posture);
    if (!keys.length) return "";
    return `<div class="group-label"><i class="dot ${g.dot}"></i> ${escHtml(g.title)}</div>
      <div class="check-list">${keys.map(k => {
        const m = map[k];
        const info = META_INFO[k] || { label: k, posture: "warn" };
        const checked = selectedKeys.has(k);
        const isSub = exclSet.has(k);
        const isInt = intSet.has(k);
        const stateCls = isSub ? "is-sub" : (isInt ? "is-int" : (checked ? "selected" : ""));
        const srcCount = getSourcesForKeys([k]).length;
        return `<div class="check-row posture-${info.posture} ${stateCls}">
          <label class="check-row-label">
            <input type="checkbox" ${checked ? "checked" : ""} data-toggle-key="${escHtml(k)}" />
            <span class="check-row-main">
              <span class="c-name">${escHtml(info.label)}</span>
              <span class="c-meta">${m.entries.toLocaleString()} · ${fmtSize(m.size_bytes)} · ${srcCount} src</span>
            </span>
          </label>
          <div class="row-op-btns">
            <button type="button" class="row-op-btn ${isInt ? "is-int" : ""}" data-action="builder-toggle-int" data-key="${escHtml(k)}" aria-pressed="${isInt}" aria-label="Intersect with ${escHtml(info.label)}" title="${isInt ? "Remove intersection" : "Intersect (∩) — keep only IPs also in this list"}">∩</button>
            <button type="button" class="row-op-btn ${isSub ? "is-sub" : ""}" data-action="builder-toggle-sub" data-key="${escHtml(k)}" aria-pressed="${isSub}" aria-label="Subtract ${escHtml(info.label)}" title="${isSub ? "Remove subtraction" : "Subtract (−) — carve out this list"}">−</button>
            <button type="button" class="info-btn" data-action="show-list" data-key="${escHtml(k)}" data-prevent aria-label="View ${srcCount} upstream source${srcCount === 1 ? "" : "s"} for ${escHtml(info.label)}" title="View ${srcCount} upstream source${srcCount === 1 ? "" : "s"}">i</button>
          </div>
        </div>`;
      }).join("")}</div>`;
  }).join("");

  renderBuilderExtraPickers();
  updateOutputPanel();
}

function selectBundle(bundleKey) {
  const b = (PRESET_BUNDLES[builderFamily] || []).find(x => x.key === bundleKey);
  if (!b) return;
  const map = getFamilyMap(builderFamily);
  selectedKeys = new Set(b.members.filter(k => hasOwn(map, k)));
  renderBuilder();
  syncBuilderDeepLink();
}
function toggleKey(k, checked) {
  if (checked) {
    selectedKeys.add(k);
    setTokenInTextarea("custom-exclude-input", k, false);
    setTokenInTextarea("custom-intersect-input", k, false);
  } else {
    selectedKeys.delete(k);
  }
  renderBuilder();
  syncBuilderDeepLink();
}
function clearSelection() {
  selectedKeys.clear();
  clearExcludedExtraKeys();
  for (const k of getTextareaTokens("custom-intersect-input", false)) setTokenInTextarea("custom-intersect-input", k, false);
  renderBuilder();
  if (typeof syncExtraSummaryCounts === "function") syncExtraSummaryCounts();
  syncBuilderDeepLink();
}

function findMatchingLiveFile() {
  if (selectedKeys.size === 1) {
    const k = [...selectedKeys][0];
    const resolved = resolveBuilderKeyMeta(k, builderFamily);
    if (resolved) {
      return { key: k, meta: resolved, label: resolved.label, posture: resolved.posture };
    }
  }
  const map = getFamilyMap(builderFamily);
  for (const b of (PRESET_BUNDLES[builderFamily] || [])) {
    if (b.members.length === selectedKeys.size && b.members.every(k => selectedKeys.has(k)) && map[b.key]) {
      return { key: b.key, meta: map[b.key], label: b.title, posture: b.posture };
    }
  }
  return null;
}

const BUILDER_NAME_RE = /^[a-zA-Z_][a-zA-Z0-9_-]{0,30}$/;

function buildCustomApiUrl(cfg = getCurrentBuilderConfig()) {
  const url = new URL(`${API_BASE}/v1/custom`);
  const fam = cfg.family === "ipv6" ? "ipv6" : "ipv4";
  url.searchParams.set("family", fam);
  const rawListArr = Array.isArray(cfg.lists) ? [...new Set(cfg.lists.filter(Boolean))].sort() : [];
  let listArr = rawListArr;
  // Collapse exact pre-built bundle selections to a single bundle key (shorter URL, 1 upstream fetch on the Worker)
  const map = getFamilyMap(fam);
  for (const b of (PRESET_BUNDLES[fam] || [])) {
    if (b.members.length === rawListArr.length && b.members.every(k => rawListArr.includes(k)) && hasOwn(map, b.key)) {
      listArr = [b.key];
      break;
    }
  }
  if (listArr.length) url.searchParams.set("lists", listArr.join(","));
  const fmt = cfg.fmt || "txt";
  if (fmt !== "txt" && getValidExportFormats().has(fmt)) url.searchParams.set("fmt", fmt);
  if (fmt === "txt" && cfg.bare === false) url.searchParams.set("bare", "0");
  const allAllow = rawListArr.length > 0 && rawListArr.every(k => META_INFO[k]?.posture === "good");
  if (allAllow) url.searchParams.set("posture", "allow");
  const rname = FORMATS_WITH_RULESET_NAME.has(fmt) ? String(cfg.name || "").trim() : "";
  if (rname && BUILDER_NAME_RE.test(rname)) url.searchParams.set("name", rname);
  const intClean = cleanExclForUrl(cfg.intersect);
  let intTruncated = false;
  if (intClean) {
    if (intClean.length <= 1200) url.searchParams.set("intersect", intClean);
    else intTruncated = true;
  }
  const exclClean = cleanExclForUrl(cfg.excl);
  let exclTruncated = false;
  if (exclClean) {
    if (exclClean.length <= 1200) url.searchParams.set("excl", exclClean);
    else exclTruncated = true;
  }
  if (cfg.minPrefix !== null && cfg.minPrefix !== undefined && cfg.minPrefix !== "") url.searchParams.set("min_prefix", String(cfg.minPrefix));
  if (cfg.maxPrefix !== null && cfg.maxPrefix !== undefined && cfg.maxPrefix !== "") url.searchParams.set("max_prefix", String(cfg.maxPrefix));
  if (cfg.limit !== null && cfg.limit !== undefined && cfg.limit !== "") {
    url.searchParams.set("limit", String(cfg.limit));
    if (cfg.limitSort === "broadest") url.searchParams.set("limit_sort", "broadest");
  }
  return { url: url.toString(), exclTruncated, intTruncated };
}

function isConfigExactStatic(cfg = getCurrentBuilderConfig()) {
  const fam = cfg.family === "ipv6" ? "ipv6" : "ipv4";
  const listArr = Array.isArray(cfg.lists) ? [...new Set(cfg.lists.filter(Boolean))] : [];
  if (!listArr.length) return null;
  if ((cfg.fmt || "txt") !== "txt" || cfg.bare === false) return null;
  if (cleanExclForUrl(cfg.excl) || cleanExclForUrl(cfg.intersect) || hasAnyBuilderGuardrail(cfg)) return null;
  if (listArr.length === 1 && listArr[0].startsWith("asn:")) return null;
  const map = getFamilyMap(fam);
  if (listArr.length === 1) {
    const m = resolveBuilderKeyMeta(listArr[0], fam);
    if (m && !String(m.file || "").startsWith("asn:")) return { key: listArr[0], meta: m, label: m.label, posture: m.posture };
  }
  for (const b of (PRESET_BUNDLES[fam] || [])) {
    if (b.members.length === listArr.length && b.members.every(k => listArr.includes(k)) && map[b.key]) {
      return { key: b.key, meta: map[b.key], label: b.title, posture: b.posture };
    }
  }
  return null;
}

function syncLiveUrlBox() {
  syncExcludeSummary();
  const liveSec = document.getElementById("live-url-section");
  const badge = document.getElementById("out-badge");
  const descEl = document.getElementById("live-url-desc");
  const urlInp = document.getElementById("live-url-input");
  const openLink = document.getElementById("open-raw-link");
  const copyLiveBtn = document.getElementById("copy-live-url-btn");
  const copyRawBtn = document.getElementById("copy-raw-btn");
  const pinBtn = document.getElementById("copy-pinned-sha-btn");
  const pinStatus = document.getElementById("live-url-pin-status");
  if (!liveSec || !urlInp) return;

  if (selectedKeys.size === 0) {
    liveSec.style.display = "none";
    return;
  }

  const cfg = getCurrentBuilderConfig();
  const exclClean = cleanExclForUrl(cfg.excl);
  const intClean = cleanExclForUrl(cfg.intersect);
  const exclCount = exclClean ? exclClean.split(",").filter(Boolean).length : 0;
  const intCount = intClean ? intClean.split(",").filter(Boolean).length : 0;
  const staticMatch = isConfigExactStatic(cfg);

  const exclSet = new Set(getTextareaTokens("custom-exclude-input", false));
  const conflicts = [...selectedKeys].filter(k => exclSet.has(k));

  if (pinStatus) { pinStatus.style.display = "none"; pinStatus.textContent = ""; }

  if (staticMatch) {
    const pagesUrl = `${PAGES_BASE}/${staticMatch.meta.file}`;
    const rawUrl = `${RAW_BASE}/${staticMatch.meta.file}`;
    if (badge) {
      const txt = `LIVE URL · ${staticMatch.meta.edl_cap}`;
      badge.className = `tag tag-${staticMatch.posture}`;
      badge.setAttribute("data-base-text", txt);
      badge.textContent = txt;
    }
    if (descEl) descEl.textContent = "Auto-updating HTTPS feed URL (paste directly into UniFi, Palo Alto EDL, OPNsense, FortiGate):";
    urlInp.value = pagesUrl;
    if (openLink) openLink.href = safeUrl(pagesUrl) || "#";
    if (copyLiveBtn) { copyLiveBtn.textContent = "Copy Pages"; copyLiveBtn.title = "Copy GitHub Pages URL"; }
    if (copyRawBtn) { copyRawBtn.style.display = ""; copyRawBtn.onclick = function () { copyText(rawUrl, this); }; }
    if (pinBtn) { pinBtn.style.display = ""; pinBtn.onclick = function () { pinAndCopyCommitShaUrl(staticMatch.meta.file, this, pinStatus); }; }
    liveSec.style.display = "block";
    return;
  }

  const { url: apiUrl, exclTruncated } = buildCustomApiUrl(cfg);
  if (badge) {
    const parts = [`LIVE CUSTOM · ${selectedKeys.size} ${selectedKeys.size === 1 ? "list" : "lists"}`];
    if (intCount > 0) parts.push(`∩${intCount}`);
    if (exclCount > 0) parts.push(`−${exclCount}`);
    const baseTxt = parts.join(" · ");
    badge.className = "tag tag-good";
    badge.setAttribute("data-base-text", baseTxt);
    badge.textContent = baseTxt;
  }
  if (descEl) {
    descEl.textContent = "Auto-updating Custom API URL (dynamically merged, filtered, collapsed & formatted on every 3h refresh — no GitHub file needed):";
  }
  urlInp.value = apiUrl;
  if (openLink) openLink.href = safeUrl(apiUrl) || "#";
  if (copyLiveBtn) { copyLiveBtn.textContent = "Copy Live URL"; copyLiveBtn.title = "Copy auto-updating Custom API URL"; }
  if (copyRawBtn) copyRawBtn.style.display = "none";
  if (pinBtn) pinBtn.style.display = "none";
  const notices = [];
  if (exclTruncated) {
    notices.push("Custom exclusions exceeded 1,200-char URL cap and were omitted from the live URL — use Merge & Export below for huge carve-out lists.");
  }
  if (conflicts.length) {
    notices.push(`Note: ${conflicts.join(", ")} is in both Included and Excluded (excluded wins).`);
  }
  if (notices.length && pinStatus) {
    pinStatus.style.display = "block";
    pinStatus.textContent = notices.join(" ");
  }
  liveSec.style.display = "block";
}

function updateOutputPanel() {
  // Reset any previous merged payload so changing selection or family never
  // leaves stale IPv4/IPv6 output behind for format dropdown changes.
  lastMergedCidrs = [];
  lastMergedText = "";
  lastMergedPosture = "block";

  const hasSelection = selectedKeys.size > 0;
  for (const id of ["btn-merge-now", "btn-copy-builder-link", "btn-curl-unix", "btn-curl-win", "btn-clear-sel"]) {
    const b = document.getElementById(id);
    if (b) b.disabled = !hasSelection;
  }

  const postures = new Set([...selectedKeys].map(k => META_INFO[k]?.posture || "warn"));
  const mixedGoodBad = postures.has("good") && (postures.has("bad") || postures.has("warn"));
  document.getElementById("mix-warning").style.display = mixedGoodBad ? "block" : "none";

  const badge = document.getElementById("out-badge");
  const liveSec = document.getElementById("live-url-section");
  const metricsEl = document.getElementById("out-metrics");
  const sourcesWrap = document.getElementById("out-sources-wrap");
  const cidrsEl = document.getElementById("out-cidrs");
  const ipsEl = document.getElementById("out-ips");
  const ipsLbl = document.getElementById("out-ips-label");
  document.getElementById("btn-download").style.display = "none";
  document.getElementById("btn-copy-merged").style.display = "none";
  const diffMergedBtn = document.getElementById("btn-diff-merged");
  if (diffMergedBtn) diffMergedBtn.style.display = "none";
  const prevDet = document.getElementById("merged-preview-details");
  if (prevDet) { prevDet.style.display = "none"; prevDet.open = false; }
  document.getElementById("merge-stats").textContent = "";

  const match = findMatchingLiveFile();
  if (!hasSelection) {
    BUILDER_STATS_SEQ++;
    clearTimeout(BUILDER_STATS_TIMER);
    badge.className = "tag tag-neutral";
    badge.textContent = "0 selected";
    metricsEl.style.display = "none";
    sourcesWrap.style.display = "none";
    liveSec.style.display = "none";
    return;
  }

  const isV4 = builderFamily === "ipv4";
  metricsEl.style.display = "grid";

  // Populate live Upstream Sources drawer for selected list(s)
  const selSources = getSourcesForKeys([...selectedKeys]);
  if (selSources.length > 0) {
    const chips = selSources.map(s => {
      const dot = (s.builtin || s.scheduled) ? "" : `<i class="dot ${s.ok ? "dot-good" : "dot-warn"}"></i>`;
      const href = safeUrl(s.url);
      return href
        ? `<a class="src-chip" href="${escHtml(href)}" target="_blank" rel="noopener noreferrer" title="${escHtml(href)}">${dot}${escHtml(s.name)}</a>`
        : `<span class="src-chip" title="${escHtml(s.note || s.url || "")}">${dot}${escHtml(s.name)}</span>`;
    }).join("");
    sourcesWrap.innerHTML = `<details class="out-sources-box">
      <summary>
        <span>Upstream Sources (${selSources.length}) ▾</span>
        <button type="button" class="btn btn-xs" data-action="show-selected-sources" data-prevent data-stop>Details</button>
      </summary>
      <div class="src-chip-list">${chips}</div>
    </details>`;
    sourcesWrap.style.display = "block";
  } else {
    sourcesWrap.style.display = "none";
  }

  const cidrsSubEl = document.getElementById("out-cidrs-sub");
  const ipsSubEl = document.getElementById("out-ips-sub");
  const cfg = getCurrentBuilderConfig();
  const isStatic = isConfigExactStatic(cfg);
  if (isStatic) {
    BUILDER_STATS_SEQ++;
    clearTimeout(BUILDER_STATS_TIMER);
    cidrsEl.textContent = isStatic.meta.entries.toLocaleString();
    if (cidrsSubEl) cidrsSubEl.textContent = "exact · published";
    if (isV4) {
      ipsLbl.textContent = "Total Unique IPv4s";
      ipsEl.textContent = isStatic.meta.unique_ipv4.toLocaleString();
      if (ipsSubEl) ipsSubEl.textContent = "";
    } else {
      ipsLbl.textContent = "Broadest Prefix";
      ipsEl.textContent = isStatic.meta.broadest_cidr || "n/a";
      if (ipsSubEl) ipsSubEl.textContent = "";
    }
  } else {
    const estCidrs = [...selectedKeys].reduce((a, k) => a + (resolveBuilderKeyMeta(k, builderFamily)?.entries || 0), 0);
    cidrsEl.textContent = `~${estCidrs.toLocaleString()}`;
    if (cidrsSubEl) cidrsSubEl.textContent = "pre-merge estimate…";
    if (isV4) {
      const estIps = [...selectedKeys].reduce((a, k) => a + (resolveBuilderKeyMeta(k, builderFamily)?.unique_ipv4 || 0), 0);
      ipsLbl.textContent = "Total Unique IPv4s";
      ipsEl.textContent = `≤ ${estIps.toLocaleString()}`;
      if (ipsSubEl) ipsSubEl.textContent = "";
    } else {
      ipsLbl.textContent = "Broadest Prefix";
      ipsEl.textContent = "…";
      if (ipsSubEl) ipsSubEl.textContent = `${selectedKeys.size} IPv6 ${selectedKeys.size === 1 ? "feed" : "feeds"}`;
    }
    scheduleExactBuilderStats(false);
  }
  syncLiveUrlBox();
}

function scheduleExactBuilderStats(force = false, delayMs = 60) {
  const cidrsEl = document.getElementById("out-cidrs");
  const cidrsSubEl = document.getElementById("out-cidrs-sub");
  const ipsEl = document.getElementById("out-ips");
  const ipsLbl = document.getElementById("out-ips-label");
  const ipsSubEl = document.getElementById("out-ips-sub");
  if (!cidrsEl || !ipsEl) return;

  if (selectedKeys.size === 0) {
    BUILDER_STATS_SEQ++;
    clearTimeout(BUILDER_STATS_TIMER);
    return;
  }

  const fam = builderFamily === "ipv6" ? "ipv6" : "ipv4";
  const cfg = getCurrentBuilderConfig();
  const staticMatch = isConfigExactStatic(cfg);
  if (staticMatch) {
    BUILDER_STATS_SEQ++;
    clearTimeout(BUILDER_STATS_TIMER);
    cidrsEl.textContent = staticMatch.meta.entries.toLocaleString();
    if (cidrsSubEl) cidrsSubEl.textContent = "exact · published";
    if (fam === "ipv4") {
      if (ipsLbl) ipsLbl.textContent = "Total Unique IPv4s";
      ipsEl.textContent = staticMatch.meta.unique_ipv4.toLocaleString();
      if (ipsSubEl) ipsSubEl.textContent = "";
    } else {
      if (ipsLbl) ipsLbl.textContent = "Broadest Prefix";
      ipsEl.textContent = staticMatch.meta.broadest_cidr || "n/a";
      if (ipsSubEl) ipsSubEl.textContent = "";
    }
    return;
  }

  const exclRaw = (cfg.excl || "").trim();
  const intRaw = (cfg.intersect || "").trim();
  const guardrails = getBuilderGuardrails(fam === "ipv6");

  const seq = ++BUILDER_STATS_SEQ;
  clearTimeout(BUILDER_STATS_TIMER);
  BUILDER_STATS_TIMER = setTimeout(async () => {
    if (seq !== BUILDER_STATS_SEQ) return;
    const isV6 = fam === "ipv6";
    const incMetas = [...selectedKeys].map(k => resolveBuilderKeyMeta(k, fam)).filter(m => m && m.file);
    const exclParsed = parseBuilderExclusions(exclRaw, fam);
    const intParsed = parseBuilderExclusions(intRaw, fam);
    const allFiles = [
      ...incMetas.map(m => m.file),
      ...intParsed.namedMeta.map(m => m.file),
      ...exclParsed.namedMeta.map(m => m.file),
    ];
    const allCached = allFiles.every(f => BUILDER_INTERVAL_CACHE.has(builderCacheKey(f, fam)));
    const estTotal = incMetas.reduce((a, m) => a + (m.entries || 0), 0) +
      intParsed.namedMeta.reduce((a, m) => a + (m.entries || 0), 0) +
      exclParsed.namedMeta.reduce((a, m) => a + (m.entries || 0), 0);

    if (!force && !allCached && estTotal > BUILDER_AUTO_CALC_MAX_ENTRIES) {
      if (cidrsSubEl) {
        cidrsSubEl.innerHTML = `est. · <button type="button" class="t-sub-link" data-action="builder-calc-exact" title="Fetch &amp; compute exact collapsed CIDR and IP counts">Calculate exact</button>`;
      }
      if (ipsSubEl) ipsSubEl.textContent = `>${(BUILDER_AUTO_CALC_MAX_ENTRIES / 1000).toFixed(0)}k entries`;
      return;
    }

    if (cidrsSubEl) cidrsSubEl.textContent = "calculating exact…";
    if (ipsSubEl) ipsSubEl.textContent = "";

    try {
      const [incData, intData, exclData] = await Promise.all([
        Promise.all(incMetas.map(m => fetchBuilderIntervals(m.file, fam))),
        Promise.all(intParsed.namedMeta.map(m => fetchBuilderIntervals(m.file, fam))),
        Promise.all(exclParsed.namedMeta.map(m => fetchBuilderIntervals(m.file, fam))),
      ]);
      if (seq !== BUILDER_STATS_SEQ) return;

      const rawCidrs = incData.reduce((a, d) => a + d.rawCount, 0);
      const rawIps = incData.reduce((a, d) => a + d.rawIps, isV6 ? 0n : 0);
      const allInc = [];
      for (const d of incData) for (let i = 0; i < d.intervals.length; i++) allInc.push(d.intervals[i]);
      const allInt = intParsed.literalIntervals.slice();
      for (const d of intData) for (let i = 0; i < d.intervals.length; i++) allInt.push(d.intervals[i]);
      const allExcl = exclParsed.literalIntervals.slice();
      for (const d of exclData) for (let i = 0; i < d.intervals.length; i++) allExcl.push(d.intervals[i]);
      const hasInt = intRaw.length > 0;
      const hasExcl = allExcl.length > 0;

      let res;
      let preStatsIps = 0;
      if (isV6) {
        let cur = collapseBigIntIntervals(allInc);
        if (hasInt) cur = allInt.length ? intersectBigIntIntervals(cur, collapseBigIntIntervals(allInt)) : [];
        const exclMerged = hasExcl ? collapseBigIntIntervals(allExcl) : [];
        const finalMerged = exclMerged.length ? subtractIntervalsBigInt(cur, exclMerged) : cur;
        const { plens } = summarizeRangeV6Plens(finalMerged, false);
        res = applyGuardrailsToPlens(plens, guardrails, true, null);
      } else {
        let cur = collapseV4Fast(allInc);
        for (let i = 0; i < cur.length; i++) preStatsIps += (cur[i][1] - cur[i][0] + 1);
        if (hasInt) cur = allInt.length ? intersectV4Fast(cur, collapseV4Fast(allInt)) : [];
        const exclMerged = hasExcl ? collapseV4Fast(allExcl) : [];
        const finalMerged = exclMerged.length ? subtractV4Fast(cur, exclMerged) : cur;
        const { plens } = summarizeRangeV4Plens(finalMerged, false);
        res = applyGuardrailsToPlens(plens, guardrails, false, null);
      }

      const deltaCidrs = res.count - rawCidrs;
      const cSubParts = ["exact"];
      if (rawCidrs > 0 && deltaCidrs !== 0) cSubParts.push(`${deltaCidrs > 0 ? "+" : "−"}${Math.abs(deltaCidrs).toLocaleString()} vs raw`);
      else if (hasExcl || hasInt) cSubParts.push("filtered");
      if (res.truncated) cSubParts.push("capped");
      if (cidrsEl) cidrsEl.textContent = res.count.toLocaleString();
      if (cidrsSubEl) cidrsSubEl.textContent = cSubParts.join(" · ");
      updateOutBadgeEdl(res.count);

      if (isV6) {
        if (ipsLbl) ipsLbl.textContent = res.slash64s > 0n ? "Merged IPv6 Space" : "Broadest Prefix";
        if (ipsEl) ipsEl.textContent = res.count === 0 ? "0" : (res.slash64s > 0n ? `${res.slash64s.toLocaleString()} /64s` : res.broadestPrefix);
        if (ipsSubEl) {
          const iParts = [];
          if (res.count > 0 && res.slash64s > 0n) iParts.push(`broadest ${res.broadestPrefix}`);
          if (hasInt) iParts.push("∩ filtered");
          if (hasExcl) iParts.push("− excl");
          ipsSubEl.textContent = iParts.join(" · ");
        }
      } else {
        if (ipsLbl) ipsLbl.textContent = "Total Unique IPv4s";
        if (ipsEl) ipsEl.textContent = res.totalIps.toLocaleString();
        if (ipsSubEl) {
          const iParts = [];
          if (hasInt || hasExcl || res.truncated || guardrails.minPrefix !== null || guardrails.maxPrefix !== null) {
            const diff = preStatsIps - res.totalIps;
            iParts.push(diff > 0 ? `−${diff.toLocaleString()} filtered out` : "0 filtered out");
          } else {
            const dupIps = rawIps - res.totalIps;
            if (dupIps > 0) iParts.push(`−${dupIps.toLocaleString()} overlap`);
          }
          if (res.count > 0) iParts.push(`broadest ${res.broadestPrefix}`);
          ipsSubEl.textContent = iParts.join(" · ");
        }
      }
    } catch (err) {
      if (seq !== BUILDER_STATS_SEQ) return;
      if (cidrsSubEl) cidrsSubEl.textContent = `exact calc failed`;
      if (ipsSubEl) ipsSubEl.textContent = "";
    }
  }, delayMs);
}

// --- Exact BigInt CIDR Merger & Collapser (IPv4 & IPv6) ---
function parseIPv4(s) {
  const p = s.split(".").map(Number);
  return ((BigInt(p[0]) << 24n) | (BigInt(p[1]) << 16n) | (BigInt(p[2]) << 8n) | BigInt(p[3]));
}
function fmtIPv4(n) {
  return `${(n >> 24n) & 255n}.${(n >> 16n) & 255n}.${(n >> 8n) & 255n}.${n & 255n}`;
}
function parseIPv6(s) {
  const halves = s.split("::");
  const left = halves[0] ? halves[0].split(":").map(x => parseInt(x, 16)) : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(":").map(x => parseInt(x, 16)) : [];
  const zeros = new Array(8 - left.length - right.length).fill(0);
  let n = 0n;
  for (const w of [...left, ...zeros, ...right]) n = (n << 16n) | BigInt(w);
  return n;
}
function fmtIPv6(n) {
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
function parseCIDR(line, isV6) {
  const bits = isV6 ? 128 : 32;
  const [ipStr, plStr] = line.split("/");
  const pl = plStr !== undefined ? parseInt(plStr, 10) : bits;
  const ip = isV6 ? parseIPv6(ipStr) : parseIPv4(ipStr);
  const hostBits = BigInt(bits - pl);
  const start = (ip >> hostBits) << hostBits;
  const end = start + ((1n << hostBits) - 1n);
  return [start, end];
}
function summarizeRange(start, end, isV6, bareSingle) {
  const bits = isV6 ? 128 : 32;
  const out = [];
  let cur = start;
  while (cur <= end) {
    let maxShift = 0n;
    while (maxShift < BigInt(bits) && ((cur & (1n << maxShift)) === 0n) && (cur + (1n << (maxShift + 1n)) - 1n <= end)) {
      maxShift++;
    }
    const pl = bits - Number(maxShift);
    const ipTxt = isV6 ? fmtIPv6(cur) : fmtIPv4(cur);
    out.push(bareSingle && pl === bits ? ipTxt : `${ipTxt}/${pl}`);
    cur += (1n << maxShift);
  }
  return out;
}

let lastMergedCidrs = [];
let lastMergedIsV6 = false;
let lastMergedPosture = "block";
let lastMergedMime = "text/plain;charset=utf-8";

function genUuidV4() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, ch => {
    const r = Math.random() * 16 | 0;
    return (ch === "x" ? r : (r & 0x3 | 0x8)).toString(16);
  });
}

function escXml(s) {
  return String(s ?? "").replace(/[&<>"']/g, ch => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"
  }[ch]));
}

function subtractIntervalsBigInt(src, excl) {
  if (!excl.length) return src;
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

function formatExportedList(cidrs, isV6, fmt, postureMode = "block", customName = "") {
  const safeName = String(customName || "").trim();
  const baseName = (safeName && BUILDER_NAME_RE.test(safeName)) ? safeName : `ip_lists_${isV6 ? "v6" : "v4"}`;
  const listName = fmt === "pfsense" ? baseName.replace(/-/g, "_") : baseName;
  const isAllow = postureMode === "allow";
  const fam = isV6 ? "v6" : "v4";
  if (fmt === "mikrotik") {
    const prefix = isV6 ? "/ipv6 firewall address-list" : "/ip firewall address-list";
    const lines = cidrs.map(c => `add list=${listName} address=${c}`);
    return {
      ext: "rsc",
      mime: "text/plain;charset=utf-8",
      text: `${prefix}\n` + (lines.length ? lines.join("\n") + "\n" : ""),
    };
  }
  if (fmt === "nftables") {
    const t = isV6 ? "ipv6_addr" : "ipv4_addr";
    if (!cidrs.length) {
      return {
        ext: "nft",
        mime: "text/plain;charset=utf-8",
        text: `# Empty set (0 entries)\n# define ${listName} = { }\n# Usage: set ${listName} { type ${t}; flags interval; }\n`,
      };
    }
    return {
      ext: "nft",
      mime: "text/plain;charset=utf-8",
      text: `define ${listName} = {\n  ${cidrs.join(",\n  ")}\n}\n# Usage: set ${listName} { type ${t}; flags interval; elements = $${listName}; }\n`,
    };
  }
  if (fmt === "ipset") {
    const inetFam = isV6 ? "inet6" : "inet";
    const expanded = [];
    for (const c of cidrs) {
      if (!isV6 && c === "0.0.0.0/0") expanded.push("0.0.0.0/1", "128.0.0.0/1");
      else if (isV6 && c === "::/0") expanded.push("::/1", "8000::/1");
      else expanded.push(c);
    }
    const lines = expanded.map(c => `add ${listName} ${c} -exist`);
    return {
      ext: "ipset",
      mime: "text/plain;charset=utf-8",
      text: `create ${listName} hash:net family ${inetFam} maxelem ${Math.max(65536, expanded.length + 1024)} -exist\n` +
        (lines.length ? lines.join("\n") + "\n" : ""),
    };
  }
  if (fmt === "nginx") {
    const directive = isAllow ? "allow" : "deny";
    const hdr = isAllow
      ? "# Posture: ALLOWLIST — include inside http/server/location block\n"
      : "# Posture: BLOCKLIST — include inside http/server/location block\n";
    const lines = cidrs.map(c => `${directive} ${c};`);
    return {
      ext: "conf",
      mime: "text/plain;charset=utf-8",
      text: hdr + (lines.length ? lines.join("\n") + "\n" : ""),
    };
  }
  if (fmt === "htaccess") {
    if (isAllow) {
      if (!cidrs.length) {
        return {
          ext: "htaccess",
          mime: "text/plain;charset=utf-8",
          text: `# Posture: ALLOWLIST (0 entries — empty RequireAny omitted to avoid invalid syntax)\n`,
        };
      }
      const lines = cidrs.map(c => `  Require ip ${c}`);
      return {
        ext: "htaccess",
        mime: "text/plain;charset=utf-8",
        text: `# Posture: ALLOWLIST\n<RequireAny>\n${lines.join("\n")}\n</RequireAny>\n`,
      };
    }
    const lines = cidrs.map(c => `  Require not ip ${c}`);
    return {
      ext: "htaccess",
      mime: "text/plain;charset=utf-8",
      text: `# Posture: BLOCKLIST\n<RequireAll>\n  Require all granted\n` + (lines.length ? lines.join("\n") + "\n" : "") + `</RequireAll>\n`,
    };
  }
  if (fmt === "cisco") {
    const cmd = isV6 ? "ipv6 prefix-list" : "ip prefix-list";
    return {
      ext: "txt",
      mime: "text/plain;charset=utf-8",
      text: cidrs.length ? cidrs.map((c, i) => `${cmd} ${listName} seq ${(i + 1) * 5} permit ${c}`).join("\n") + "\n" : "",
    };
  }
  if (fmt === "juniper") {
    return {
      ext: "conf",
      mime: "text/plain;charset=utf-8",
      text: cidrs.length ? cidrs.map(c => `set policy-options prefix-list ${listName} ${c}`).join("\n") + "\n" : "",
    };
  }
  if (fmt === "cloudflare") {
    return {
      ext: "txt",
      mime: "text/plain;charset=utf-8",
      text: cidrs.length ? `ip.src in { ${cidrs.join(" ")} }\n` : "",
    };
  }
  if (fmt === "paloalto") {
    const hdr = `# Palo Alto PAN-OS CLI address objects (${cidrs.length} entries)\n# Tip: for dynamic 3h updates, prefer External Dynamic Lists (EDL) pointing at a plain .txt URL.\n`;
    if (!cidrs.length) return { ext: "txt", mime: "text/plain;charset=utf-8", text: hdr };
    const safePrefix = listName.replace(/[^a-zA-Z0-9_]/g, "_").slice(0, 20) || `ipl_${fam}`;
    const names = cidrs.map((_, i) => `${safePrefix}_${i + 1}`);
    const lines = cidrs.map((c, i) => `set address ${names[i]} ip-netmask ${c}`);
    const chunkSize = 250;
    for (let i = 0; i < names.length; i += chunkSize) {
      lines.push(`set address-group ${listName} static [ ${names.slice(i, i + chunkSize).join(" ")} ]`);
    }
    return {
      ext: "txt",
      mime: "text/plain;charset=utf-8",
      text: hdr + lines.join("\n") + "\n",
    };
  }
  if (fmt === "pfsense") {
    const xml = [
      `<?xml version="1.0" encoding="UTF-8"?>`,
      `<!-- pfSense Aliases XML: paste the <alias> node into config.xml (restoring Aliases area replaces existing aliases; hyphens in name normalized to underscores) -->`,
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
    return { ext: "xml", mime: "application/xml;charset=utf-8", text: xml };
  }
  if (fmt === "stix") {
    const nowIso = new Date().toISOString();
    const identityId = `identity--${genUuidV4()}`;
    const bundleId = `bundle--${genUuidV4()}`;
    const obsKey = isV6 ? "ipv6-addr" : "ipv4-addr";
    const indType = isAllow ? "benign" : "malicious-activity";
    const famLabel = isV6 ? "ipv6" : "ipv4";
    const objs = [
      JSON.stringify({
        type: "identity",
        spec_version: "2.1",
        id: identityId,
        created: nowIso,
        modified: nowIso,
        name: "ErRoR7/ip-lists",
        identity_class: "organization",
      }),
    ];
    for (const c of cidrs) {
      objs.push(JSON.stringify({
        type: "indicator",
        spec_version: "2.1",
        id: `indicator--${genUuidV4()}`,
        created: nowIso,
        modified: nowIso,
        created_by_ref: identityId,
        name: `${famLabel.toUpperCase()} ${postureMode}: ${c}`,
        pattern: `[${obsKey}:value = '${c}']`,
        pattern_type: "stix",
        valid_from: nowIso,
        indicator_types: [indType],
        labels: [postureMode, famLabel],
      }));
    }
    return {
      ext: "json",
      mime: "application/json;charset=utf-8",
      text: `{"type":"bundle","id":"${bundleId}","objects":[${objs.join(",")}]}\n`,
    };
  }
  if (fmt === "misp") {
    const toIds = isAllow ? "false" : "true";
    const comment = `ErRoR7/ip-lists (${postureMode})`;
    const lines = ["type,category,value,to_ids,comment"];
    for (const c of cidrs) {
      lines.push(`ip-dst,Network activity,"${c}",${toIds},"${comment}"`);
    }
    return {
      ext: "csv",
      mime: "text/csv;charset=utf-8",
      text: lines.join("\n") + "\n",
    };
  }
  return { ext: "txt", mime: "text/plain;charset=utf-8", text: cidrs.length ? cidrs.join("\n") + "\n" : "" };
}

const FORMATS_WITH_RULESET_NAME = new Set(["mikrotik", "nftables", "ipset", "cisco", "juniper", "paloalto", "pfsense"]);

function syncBareIpControl() {
  const fmt = document.getElementById("opt-export-format")?.value || "txt";
  const cb = document.getElementById("opt-bare-ip");
  const lbl = document.getElementById("opt-bare-ip-label");
  const isTxt = fmt === "txt";
  if (cb) cb.disabled = !isTxt;
  if (lbl) lbl.classList.toggle("opt-disabled", !isTxt);

  const nameRow = document.getElementById("opt-ruleset-name-row");
  const nameInp = document.getElementById("opt-ruleset-name");
  const usesName = FORMATS_WITH_RULESET_NAME.has(fmt);
  if (nameInp) {
    nameInp.disabled = !usesName;
    nameInp.placeholder = `ip_lists_${builderFamily === "ipv6" ? "v6" : "v4"} (optional, for firewall formats)`;
  }
  if (nameRow) nameRow.classList.toggle("opt-disabled", !usesName);
}

function updateMergedPreview() {
  const det = document.getElementById("merged-preview-details");
  const sum = document.getElementById("merged-preview-summary");
  const pre = document.getElementById("merged-preview-code");
  const diffBtn = document.getElementById("btn-diff-merged");
  if (!det || !pre) return;
  if (!lastMergedText) {
    det.style.display = "none";
    det.open = false;
    pre.textContent = "";
    if (diffBtn) diffBtn.style.display = "none";
    return;
  }
  const allLines = lastMergedText.replace(/\n$/, "").split("\n");
  const maxLines = 50;
  const shown = allLines.slice(0, maxLines);
  pre.textContent = shown.join("\n") + (allLines.length > maxLines ? `\n# … (+${(allLines.length - maxLines).toLocaleString()} more lines)` : "");
  if (sum) {
    sum.textContent = allLines.length > maxLines
      ? `Preview Output (first ${maxLines} of ${allLines.length.toLocaleString()} lines)`
      : `Preview Output (${allLines.length.toLocaleString()} ${allLines.length === 1 ? "line" : "lines"})`;
  }
  det.style.display = "block";
  if (diffBtn) diffBtn.style.display = lastMergedCidrs.length ? "inline-flex" : "none";
}

function openMergedInDiff() {
  if (!lastMergedCidrs.length) return;
  setLookupMode("diff");
  populateDiffSelectors();
  if (typeof resetDiffLinkSource === "function") resetDiffLinkSource(true);
  const selA = document.getElementById("diff-preset-a");
  if (selA) selA.value = "";
  const ta = document.getElementById("diff-input-a");
  if (ta) {
    ta.disabled = false;
    ta.style.opacity = "1";
    ta.value = lastMergedCidrs.join("\n");
  }
  const wantPrefix = lastMergedIsV6 ? "ipv6:" : "ipv4:";
  const selB = document.getElementById("diff-select-b");
  if (selB && (!selB.value || !selB.value.startsWith(wantPrefix))) {
    const matchOpt = [...selB.options].find(o => o.value.startsWith(wantPrefix));
    if (matchOpt) selB.value = matchOpt.value;
  }
  document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
  document.getElementById("diff-run-btn")?.focus({ preventScroll: true });
}

function onCustomExcludeInput() {
  clearTimeout(BUILDER_LINK_TIMER);
  BUILDER_LINK_TIMER = setTimeout(() => { renderBuilderExtraPickers(); syncLiveUrlBox(); syncBuilderDeepLink(); scheduleExactBuilderStats(false, 0); }, 250);
  if (!lastMergedCidrs.length && !lastMergedText) return;
  lastMergedCidrs = [];
  lastMergedText = "";
  const dl = document.getElementById("btn-download");
  const cp = document.getElementById("btn-copy-merged");
  const df = document.getElementById("btn-diff-merged");
  const pd = document.getElementById("merged-preview-details");
  const st = document.getElementById("merge-stats");
  if (dl) dl.style.display = "none";
  if (cp) cp.style.display = "none";
  if (df) df.style.display = "none";
  if (pd) { pd.style.display = "none"; pd.open = false; }
  if (st) st.textContent = "Exclusions or filters modified — click Merge & Export to rebuild.";
}

function onRulesetNameInput() {
  clearTimeout(BUILDER_LINK_TIMER);
  BUILDER_LINK_TIMER = setTimeout(() => { syncLiveUrlBox(); syncBuilderDeepLink(); }, 200);
  if (lastMergedCidrs.length) refreshMergedFormat();
}

function refreshMergedFormat() {
  syncBareIpControl();
  syncLiveUrlBox();
  syncBuilderDeepLink();
  if (!lastMergedCidrs.length) return;
  const fmt = document.getElementById("opt-export-format").value || "txt";
  const bareSingle = fmt === "txt" && document.getElementById("opt-bare-ip").checked;
  const customName = (document.getElementById("opt-ruleset-name")?.value || "").trim();
  const src = bareSingle
    ? lastMergedCidrs.map(c => c.replace(/\/(32|128)$/, ""))
    : lastMergedCidrs;
  const res = formatExportedList(src, lastMergedIsV6, fmt, lastMergedPosture, customName);
  lastMergedText = res.text;
  lastMergedMime = res.mime || "text/plain;charset=utf-8";
  const baseFile = (customName && BUILDER_NAME_RE.test(customName)) ? customName : `ip-lists_custom_${lastMergedIsV6 ? "ipv6" : "ipv4"}_${lastMergedCidrs.length}`;
  lastMergedFilename = `${baseFile}.${res.ext}`;
  const dlBtn = document.getElementById("btn-download");
  if (dlBtn) dlBtn.textContent = `Download .${res.ext}`;
  updateOutBadgeEdl(lastMergedCidrs.length);
  updateMergedPreview();
}

let BUILDER_MERGE_SEQ = 0;

async function runBrowserMerge() {
  if (selectedKeys.size === 0) return;
  const mergeSeq = ++BUILDER_MERGE_SEQ;
  BUILDER_STATS_SEQ++;
  clearTimeout(BUILDER_STATS_TIMER);
  const stats = document.getElementById("merge-stats");
  const btn = document.getElementById("btn-merge-now");
  const dlBtn = document.getElementById("btn-download");
  const cpBtn = document.getElementById("btn-copy-merged");
  const cidrsSubEl = document.getElementById("out-cidrs-sub");
  const ipsSubEl = document.getElementById("out-ips-sub");
  const selSnapshot = [...selectedKeys];
  btn.disabled = true;
  stats.textContent = "Fetching & collapsing CIDRs…";

  try {
    const fam = builderFamily === "ipv6" ? "ipv6" : "ipv4";
    const isV6 = fam === "ipv6";
    const incMetas = selSnapshot.map(k => resolveBuilderKeyMeta(k, fam)).filter(m => m && m.file);
    const exclRaw = (document.getElementById("custom-exclude-input")?.value || "").trim();
    const intRaw = (document.getElementById("custom-intersect-input")?.value || "").trim();
    const guardrails = getBuilderGuardrails(isV6);
    const exclParsed = parseBuilderExclusions(exclRaw, fam);
    const intParsed = parseBuilderExclusions(intRaw, fam);
    const exclNamedCount = exclParsed.namedMeta.length;
    const exclCount = exclParsed.literalCount;
    const ignoredExcl = [...exclParsed.ignored, ...intParsed.ignored];

    const [incData, intData, exclData] = await Promise.all([
      Promise.all(incMetas.map(m => fetchBuilderIntervals(m.file, fam))),
      Promise.all(intParsed.namedMeta.map(m => fetchBuilderIntervals(m.file, fam))),
      Promise.all(exclParsed.namedMeta.map(m => fetchBuilderIntervals(m.file, fam))),
    ]);
    if (mergeSeq !== BUILDER_MERGE_SEQ) return;

    const rawCount = incData.reduce((a, d) => a + d.rawCount, 0);
    const rawIps = incData.reduce((a, d) => a + d.rawIps, isV6 ? 0n : 0);
    const allInc = [];
    for (const d of incData) for (let i = 0; i < d.intervals.length; i++) allInc.push(d.intervals[i]);
    const allInt = intParsed.literalIntervals.slice();
    for (const d of intData) for (let i = 0; i < d.intervals.length; i++) allInt.push(d.intervals[i]);
    const allExcl = exclParsed.literalIntervals.slice();
    for (const d of exclData) for (let i = 0; i < d.intervals.length; i++) allExcl.push(d.intervals[i]);
    const hasInt = cleanExclForUrl(intRaw).length > 0;
    const hasExcl = allExcl.length > 0;

    let res;
    let preIps = 0;
    if (isV6) {
      let cur = collapseBigIntIntervals(allInc);
      if (hasInt) cur = allInt.length ? intersectBigIntIntervals(cur, collapseBigIntIntervals(allInt)) : [];
      const exclMerged = hasExcl ? collapseBigIntIntervals(allExcl) : [];
      const finalMerged = exclMerged.length ? subtractIntervalsBigInt(cur, exclMerged) : cur;
      const { cidrs: rawCidrsOut, plens } = summarizeRangeV6Plens(finalMerged, false);
      res = applyGuardrailsToPlens(plens, guardrails, true, rawCidrsOut);
    } else {
      let cur = collapseV4Fast(allInc);
      for (let i = 0; i < cur.length; i++) preIps += (cur[i][1] - cur[i][0] + 1);
      if (hasInt) cur = allInt.length ? intersectV4Fast(cur, collapseV4Fast(allInt)) : [];
      const exclMerged = hasExcl ? collapseV4Fast(allExcl) : [];
      const finalMerged = exclMerged.length ? subtractV4Fast(cur, exclMerged) : cur;
      const { cidrs: rawCidrsOut, plens } = summarizeRangeV4Plens(finalMerged, false);
      res = applyGuardrailsToPlens(plens, guardrails, false, rawCidrsOut);
    }
    const cidrs = res.cidrs;

    lastMergedIsV6 = isV6;
    lastMergedPosture = selSnapshot.length > 0 && selSnapshot.every(k => META_INFO[k]?.posture === "good") ? "allow" : "block";
    const ignoredNote = ignoredExcl.length
      ? ` · ${ignoredExcl.length} token${ignoredExcl.length === 1 ? "" : "s"} ignored (invalid/wrong family): ${ignoredExcl.slice(0, 3).join(", ")}${ignoredExcl.length > 3 ? "…" : ""}`
      : "";

    if (cidrs.length === 0) {
      lastMergedCidrs = [];
      lastMergedText = "";
      document.getElementById("out-cidrs").textContent = "0";
      if (cidrsSubEl) cidrsSubEl.textContent = "exact · empty result";
      document.getElementById("out-ips-label").textContent = isV6 ? "Merged IPv6 Space" : "Total Unique IPv4s";
      document.getElementById("out-ips").textContent = "0";
      if (ipsSubEl) ipsSubEl.textContent = "";
      updateOutBadgeEdl(0);
      stats.textContent = `0 CIDRs remaining after filters/exclusions${ignoredNote}`;
      if (dlBtn) dlBtn.style.display = "none";
      if (cpBtn) cpBtn.style.display = "none";
      updateMergedPreview();
      return;
    }

    lastMergedCidrs = cidrs;
    refreshMergedFormat();

    const saved = rawCount > 0 ? ((1 - cidrs.length / rawCount) * 100).toFixed(1) : "0.0";
    const opNotes = [];
    if (hasInt) opNotes.push("intersected");
    const exclParts = [];
    if (exclNamedCount > 0) exclParts.push(`${exclNamedCount} subtracted list${exclNamedCount === 1 ? "" : "s"}`);
    if (exclCount > 0) exclParts.push(`${exclCount} custom CIDR${exclCount === 1 ? "" : "s"}`);
    if (exclParts.length) opNotes.push(`${exclParts.join(" + ")} carved out`);
    if (res.truncated) opNotes.push(`capped at ${guardrails.limit.toLocaleString()}`);
    const exclNote = opNotes.length ? ` · ${opNotes.join(" · ")}` : "";
    const deltaCidrs = cidrs.length - rawCount;
    document.getElementById("out-cidrs").textContent = cidrs.length.toLocaleString();
    if (cidrsSubEl) {
      cidrsSubEl.textContent = deltaCidrs !== 0
        ? `exact · ${deltaCidrs > 0 ? "+" : "−"}${Math.abs(deltaCidrs).toLocaleString()} vs raw`
        : "exact";
    }
    updateOutBadgeEdl(cidrs.length);
    if (!isV6) {
      document.getElementById("out-ips-label").textContent = "Total Unique IPv4s";
      document.getElementById("out-ips").textContent = res.totalIps.toLocaleString();
      if (ipsSubEl) {
        const filtered = preIps - res.totalIps;
        ipsSubEl.textContent = (hasInt || hasExcl || res.truncated || guardrails.minPrefix !== null || guardrails.maxPrefix !== null)
          ? (filtered > 0 ? `−${filtered.toLocaleString()} filtered out` : "0 filtered out")
          : ((rawIps - res.totalIps) > 0 ? `−${(rawIps - res.totalIps).toLocaleString()} overlap` : "");
      }
      stats.textContent = `${rawCount.toLocaleString()} raw → ${cidrs.length.toLocaleString()} CIDRs (${res.totalIps.toLocaleString()} unique IPs, ${saved}% reduction${exclNote})${ignoredNote}`;
    } else {
      document.getElementById("out-ips-label").textContent = res.slash64s > 0n ? "Merged IPv6 Space" : "Broadest Prefix";
      document.getElementById("out-ips").textContent = res.slash64s > 0n ? `${res.slash64s.toLocaleString()} /64s` : res.broadestPrefix;
      if (ipsSubEl) ipsSubEl.textContent = opNotes.length ? opNotes.join(" · ") : "";
      stats.textContent = `${rawCount.toLocaleString()} raw → ${cidrs.length.toLocaleString()} collapsed IPv6 CIDRs (${saved}% reduction${exclNote})${ignoredNote}`;
    }
    if (dlBtn) dlBtn.style.display = "inline-flex";
    if (cpBtn) cpBtn.style.display = "inline-flex";
  } catch (err) {
    stats.textContent = `Merge failed: ${err.message}`;
  } finally {
    btn.disabled = selectedKeys.size === 0;
  }
}

async function downloadAllLists(btn) {
  if (!MANIFEST) return;
  const orig = btn.textContent;
  btn.disabled = true;
  try {
    const files = [...Object.values(MANIFEST.lists || {}), ...Object.values(MANIFEST.ipv6_lists || {})]
      .map(m => m.file)
      .sort();
    const results = new Array(files.length);
    let nextIdx = 0;
    let done = 0;
    const workers = Array.from({ length: Math.min(5, files.length) }, async () => {
      while (nextIdx < files.length) {
        const i = nextIdx++;
        const file = files[i];
        const resp = await fetch(`./lists/${file}`, { cache: "no-cache" });
        if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${file}`);
        const text = await resp.text();
        results[i] = `\n# ===== ${file} =====\n${text.replace(/\s+$/, "")}\n`;
        btn.textContent = `Fetching ${++done}/${files.length}…`;
      }
    });
    await Promise.all(workers);
    const chunks = [`# ErRoR7/ip-lists — all published lists, concatenated\n# Generated ${new Date().toISOString()} · manifest updated ${MANIFEST.updated_utc || "unknown"}\n`, ...results];
    downloadBlob(chunks, "ip-lists_all.txt", "text/plain;charset=utf-8");
    btn.textContent = "Downloaded";
  } catch (err) {
    btn.textContent = `Failed: ${err.message}`;
  } finally {
    setTimeout(() => { btn.disabled = false; btn.textContent = orig; }, 2500);
  }
}

function downloadMerged() {
  if (!lastMergedText) return;
  downloadBlob([lastMergedText], lastMergedFilename, lastMergedMime || "text/plain;charset=utf-8");
}
function copyMerged(btn) { copyText(lastMergedText, btn); }
function copyCurlCmd(btn, osMode = "unix") {
  if (selectedKeys.size === 0) return;
  const cfg = getCurrentBuilderConfig();
  const fmt = cfg.fmt || "txt";
  const staticMatch = isConfigExactStatic(cfg);
  let targetUrl;
  let out;
  if (staticMatch) {
    targetUrl = `${PAGES_BASE}/${staticMatch.meta.file}`;
    out = staticMatch.meta.file.split("/").pop();
  } else {
    targetUrl = buildCustomApiUrl(cfg).url;
    const extMap = { mikrotik: "rsc", nftables: "nft", ipset: "ipset", nginx: "conf", htaccess: "htaccess", juniper: "conf", pfsense: "xml", stix: "json", misp: "csv" };
    const base = (cfg.name && /^[a-zA-Z0-9_-]{1,40}$/.test(cfg.name)) ? cfg.name : `custom_${builderFamily}`;
    out = `${base}.${extMap[fmt] || "txt"}`;
  }
  const cmd = osMode === "win"
    ? `curl.exe -fsSL "${targetUrl}" -o ${out}`
    : `curl -fsSL "${targetUrl}" -o ${out}`;
  copyText(cmd, btn);
}

// --- Shareable Builder URLs & Saved Custom Profiles ---
const PROFILES_STORAGE_KEY = "iplists-profiles-v1";
const PROFILES_MAX = 50;

function getValidExportFormats() {
  const sel = document.getElementById("opt-export-format");
  if (!sel) return new Set(["txt"]);
  return new Set([...sel.options].map(o => o.value));
}

function cleanExclForUrl(rawExcl) {
  const tokens = [];
  for (const line of String(rawExcl || "").split(/\r?\n/)) {
    const stripped = line.replace(/#.*$/, "").trim();
    if (!stripped) continue;
    for (const tok of stripped.split(/[\s,;]+/)) {
      const t = tok.trim();
      if (t) tokens.push(t);
    }
  }
  return [...new Set(tokens)].join(",");
}

function getCurrentBuilderConfig() {
  const g = getBuilderGuardrails(builderFamily === "ipv6");
  const fmtVal = document.getElementById("opt-export-format")?.value || "txt";
  return {
    family: builderFamily === "ipv6" ? "ipv6" : "ipv4",
    lists: [...selectedKeys],
    fmt: fmtVal,
    bare: Boolean(document.getElementById("opt-bare-ip")?.checked),
    name: FORMATS_WITH_RULESET_NAME.has(fmtVal) ? (document.getElementById("opt-ruleset-name")?.value || "").trim() : "",
    intersect: document.getElementById("custom-intersect-input")?.value || "",
    excl: document.getElementById("custom-exclude-input")?.value || "",
    minPrefix: g.minPrefix,
    maxPrefix: g.maxPrefix,
    limit: g.limit,
    limitSort: g.limitSort,
  };
}

function applyBuilderConfig(cfg) {
  if (!cfg || !MANIFEST) return false;
  const fam = cfg.family === "ipv6" ? "ipv6" : "ipv4";
  const map = getFamilyMap(fam);
  const bundles = PRESET_BUNDLES[fam] || [];
  const nextSel = new Set();
  for (const rawKey of (Array.isArray(cfg.lists) ? cfg.lists : [])) {
    const k = String(rawKey || "").trim();
    if (!k) continue;
    const bundle = bundles.find(b => b.key === k);
    if (bundle) {
      bundle.members.forEach(m => { if (hasOwn(map, m)) nextSel.add(m); });
    } else if (hasOwn(map, k) && ((hasOwn(META_INFO, k) ? META_INFO[k]?.kind : null) || "base") !== "bundle") {
      nextSel.add(k);
    } else if (/^country:[A-Za-z]{2}$/.test(k)) {
      nextSel.add(`country:${k.slice(8).toUpperCase()}`);
    } else if (/^vpn:[a-z0-9_]+$/i.test(k)) {
      nextSel.add(`vpn:${k.slice(4).toLowerCase()}`);
    } else if (/^asn:(?:as)?[1-9]\d{0,9}$/i.test(k)) {
      nextSel.add(normalizeExtraBuilderKey(k));
    }
  }
  if (nextSel.size === 0) return false;

  builderFamily = fam;
  document.querySelectorAll("#builder-family-tabs button").forEach(b => {
    b.classList.toggle("active", b.dataset.family === fam);
  });
  syncSegPressed("#builder-family-tabs");
  selectedKeys = nextSel;

  const fmtEl = document.getElementById("opt-export-format");
  const validFmts = getValidExportFormats();
  if (fmtEl) fmtEl.value = (cfg.fmt && validFmts.has(cfg.fmt)) ? cfg.fmt : "txt";

  const bareEl = document.getElementById("opt-bare-ip");
  if (bareEl) bareEl.checked = Boolean(cfg.bare);

  const nameEl = document.getElementById("opt-ruleset-name");
  if (nameEl) nameEl.value = typeof cfg.name === "string" && /^[a-zA-Z0-9_-]{1,40}$/.test(cfg.name) ? cfg.name : "";

  const exclEl = document.getElementById("custom-exclude-input");
  const exclDet = document.getElementById("custom-exclude-details");
  if (exclEl) {
    exclEl.value = typeof cfg.excl === "string" ? cfg.excl : "";
    if (exclDet && exclEl.value.trim()) exclDet.open = true;
  }

  const intEl = document.getElementById("custom-intersect-input");
  const intDet = document.getElementById("custom-intersect-details");
  if (intEl) {
    intEl.value = typeof cfg.intersect === "string" ? cfg.intersect : "";
  }
  const minEl = document.getElementById("opt-min-prefix");
  if (minEl) minEl.value = cfg.minPrefix !== null && cfg.minPrefix !== undefined ? String(cfg.minPrefix) : "";
  const maxEl = document.getElementById("opt-max-prefix");
  if (maxEl) maxEl.value = cfg.maxPrefix !== null && cfg.maxPrefix !== undefined ? String(cfg.maxPrefix) : "";
  const limEl = document.getElementById("opt-limit");
  if (limEl) limEl.value = cfg.limit !== null && cfg.limit !== undefined ? String(cfg.limit) : "";
  const lsEl = document.getElementById("opt-limit-sort");
  if (lsEl) lsEl.value = cfg.limitSort === "broadest" ? "broadest" : "asc";
  if (intDet && ((intEl && intEl.value.trim()) || hasAnyBuilderGuardrail(cfg))) intDet.open = true;

  syncBareIpControl();
  renderBuilder();
  return nextSel.size > 0;
}

function buildBuilderShareUrl(cfg = getCurrentBuilderConfig()) {
  const url = new URL(window.location.href);
  url.search = "";
  url.searchParams.set("family", cfg.family === "ipv6" ? "ipv6" : "ipv4");
  const listArr = Array.isArray(cfg.lists) ? [...new Set(cfg.lists.filter(Boolean))].sort() : [];
  if (listArr.length) url.searchParams.set("lists", listArr.join(","));
  const fmt = cfg.fmt || "txt";
  if (fmt !== "txt" && getValidExportFormats().has(fmt)) {
    url.searchParams.set("fmt", fmt);
  }
  if (fmt === "txt" && cfg.bare === false) url.searchParams.set("bare", "0");
  if (cfg.name && /^[a-zA-Z0-9_-]{1,40}$/.test(cfg.name)) url.searchParams.set("name", cfg.name);
  const intClean = cleanExclForUrl(cfg.intersect);
  if (intClean && intClean.length <= 600) url.searchParams.set("intersect", intClean);
  const exclClean = cleanExclForUrl(cfg.excl);
  let exclTruncated = false;
  if (exclClean) {
    if (exclClean.length <= 600) url.searchParams.set("excl", exclClean);
    else exclTruncated = true;
  }
  if (cfg.minPrefix !== null && cfg.minPrefix !== undefined && cfg.minPrefix !== "") url.searchParams.set("min_prefix", String(cfg.minPrefix));
  if (cfg.maxPrefix !== null && cfg.maxPrefix !== undefined && cfg.maxPrefix !== "") url.searchParams.set("max_prefix", String(cfg.maxPrefix));
  if (cfg.limit !== null && cfg.limit !== undefined && cfg.limit !== "") {
    url.searchParams.set("limit", String(cfg.limit));
    if (cfg.limitSort === "broadest") url.searchParams.set("limit_sort", "broadest");
  }
  url.hash = "builder";
  return { url: url.toString(), exclTruncated };
}

function syncBuilderDeepLink() {
  if (IS_HYDRATING_LINK || MODAL_DEEP_LINK) return;
  if (selectedKeys.size === 0) {
    replaceUrlState(url => {
      for (const k of ["family", "lists", "fmt", "bare", "name", "intersect", "excl", "min_prefix", "max_prefix", "limit", "limit_sort", "builder"]) url.searchParams.delete(k);
      if (url.hash === "#builder") url.hash = "";
    });
    return;
  }
  const { url } = buildBuilderShareUrl();
  try { history.replaceState(null, "", url); } catch (_) {}
}

function copyBuilderShareLink(btn) {
  if (selectedKeys.size === 0) return;
  const { url, exclTruncated } = buildBuilderShareUrl();
  try { history.replaceState(null, "", url); } catch (_) {}
  copyText(url, btn);
  if (exclTruncated) {
    const st = document.getElementById("merge-stats");
    if (st) {
      const note = "Share link copied without exclusions (exceeded 600-character URL limit).";
      st.textContent = st.textContent ? `${st.textContent} · ${note}` : note;
    }
  }
}

function setProfileStatus(msg, isErr = false) {
  const el = document.getElementById("profile-status");
  if (!el) return;
  el.textContent = msg || "";
  el.style.color = isErr ? "var(--bad)" : "var(--muted)";
}

function validateProfileObj(p) {
  if (!p || typeof p !== "object" || Array.isArray(p)) return null;
  const name = typeof p.name === "string" ? p.name.trim() : "";
  if (!name || name.length > 60) return null;
  if (p.family !== "ipv4" && p.family !== "ipv6") return null;
  if (!Array.isArray(p.lists)) return null;
  const lists = [...new Set(p.lists.map(x => typeof x === "string" ? x.trim() : "").filter(x => x && x.length <= 80))];
  if (!lists.length || lists.length > 50) return null;
  const validFmts = getValidExportFormats();
  const fmt = p.fmt === undefined ? "txt" : (typeof p.fmt === "string" && validFmts.has(p.fmt) ? p.fmt : null);
  if (!fmt) return null;
  const bare = p.bare === undefined ? true : (typeof p.bare === "boolean" ? p.bare : null);
  if (bare === null) return null;
  if (p.excl !== undefined && (typeof p.excl !== "string" || p.excl.length > 4000)) return null;
  if (p.intersect !== undefined && (typeof p.intersect !== "string" || p.intersect.length > 2000)) return null;
  const rname = typeof p.rulesetName === "string" && (p.rulesetName === "" || BUILDER_NAME_RE.test(p.rulesetName)) ? p.rulesetName : "";
  const optNum = (v, lo, hi) => (typeof v === "number" && Number.isInteger(v) && v >= lo && v <= hi) ? v : null;
  const maxBits = p.family === "ipv6" ? 128 : 32;
  return {
    name,
    family: p.family,
    lists,
    fmt,
    bare,
    rulesetName: rname,
    intersect: typeof p.intersect === "string" ? p.intersect : "",
    excl: typeof p.excl === "string" ? p.excl : "",
    minPrefix: optNum(p.minPrefix, 0, maxBits),
    maxPrefix: optNum(p.maxPrefix, 0, maxBits),
    limit: optNum(p.limit, 1, 500000),
    limitSort: p.limitSort === "broadest" ? "broadest" : "asc",
    savedAt: typeof p.savedAt === "string" ? p.savedAt.slice(0, 40) : "",
  };
}

function loadSavedProfiles() {
  try {
    const raw = localStorage.getItem(PROFILES_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.map(validateProfileObj).filter(Boolean).slice(0, PROFILES_MAX);
  } catch (_) {
    return [];
  }
}

function persistSavedProfiles(arr) {
  try {
    localStorage.setItem(PROFILES_STORAGE_KEY, JSON.stringify(arr.slice(0, PROFILES_MAX)));
    return true;
  } catch (err) {
    setProfileStatus(`Could not save to localStorage: ${err.message}`, true);
    return false;
  }
}

function renderSavedProfiles() {
  const profiles = loadSavedProfiles();
  const sum = document.getElementById("saved-profiles-summary");
  const listEl = document.getElementById("saved-profiles-list");
  if (sum) sum.textContent = `Saved Profiles (${profiles.length})`;
  if (!listEl) return;
  if (!profiles.length) {
    listEl.innerHTML = `<div class="muted-xs">No saved profiles yet. Select lists, exclusions, and export format above, then click Save Current.</div>`;
    return;
  }
  listEl.innerHTML = profiles.map((p, i) => {
    const famLabel = p.family === "ipv6" ? "IPv6" : "IPv4";
    const intNote = p.intersect && p.intersect.trim() ? " · ∩" : "";
    const exclNote = p.excl && p.excl.trim() ? " · excl" : "";
    const limNote = p.limit ? ` · ≤${p.limit.toLocaleString()}` : "";
    const meta = `${famLabel} · ${p.lists.length} list${p.lists.length === 1 ? "" : "s"} · ${p.fmt}${p.fmt === "txt" && p.bare ? " (bare)" : ""}${intNote}${exclNote}${limNote}`;
    return `<div class="profile-row">
      <div class="profile-row-main">
        <div style="font-size:12px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escHtml(p.name)}</div>
        <div class="mono muted-xs">${escHtml(meta)}</div>
      </div>
      <div style="display:flex;gap:4px;flex-shrink:0;flex-wrap:wrap;">
        <button type="button" class="btn btn-xs btn-primary" data-action="profile-load" data-idx="${i}">Load</button>
        <button type="button" class="btn btn-xs" data-action="profile-live-url" data-idx="${i}" title="Copy auto-updating feed or /v1/custom API URL">Live URL</button>
        <button type="button" class="btn btn-xs" data-action="profile-share" data-idx="${i}">Share</button>
        <button type="button" class="btn btn-xs" data-action="profile-delete" data-idx="${i}" aria-label="Delete profile ${escHtml(p.name)}">Delete</button>
      </div>
    </div>`;
  }).join("");
}

function copySavedProfileLiveUrl(idx, btn) {
  const profiles = loadSavedProfiles();
  const p = profiles[idx];
  if (!p) return;
  const cfg = { ...p, name: p.rulesetName || "" };
  const staticMatch = isConfigExactStatic(cfg);
  const url = staticMatch ? `${PAGES_BASE}/${staticMatch.meta.file}` : buildCustomApiUrl(cfg).url;
  copyText(url, btn);
  setProfileStatus(`Copied Live URL for "${p.name}".`);
}

function saveBuilderProfile() {
  if (selectedKeys.size === 0) {
    setProfileStatus("Select at least one list before saving a profile.", true);
    return;
  }
  const input = document.getElementById("profile-name-input");
  const name = (input?.value || "").trim();
  if (!name) {
    setProfileStatus("Enter a profile name (up to 60 characters).", true);
    input?.focus();
    return;
  }
  const cfg = getCurrentBuilderConfig();
  if (cfg.excl.length > 4000) {
    setProfileStatus("Exclusions exceed 4,000 characters; trim them before saving.", true);
    return;
  }
  const entry = validateProfileObj({
    name,
    family: cfg.family,
    lists: cfg.lists,
    fmt: cfg.fmt,
    bare: cfg.bare,
    rulesetName: cfg.name,
    intersect: cfg.intersect,
    excl: cfg.excl,
    minPrefix: cfg.minPrefix,
    maxPrefix: cfg.maxPrefix,
    limit: cfg.limit,
    limitSort: cfg.limitSort,
    savedAt: new Date().toISOString(),
  });
  if (!entry) {
    setProfileStatus("Could not validate current builder configuration.", true);
    return;
  }
  const profiles = loadSavedProfiles();
  const existingIdx = profiles.findIndex(p => p.name.toLowerCase() === name.toLowerCase());
  if (existingIdx >= 0) {
    profiles[existingIdx] = entry;
  } else {
    if (profiles.length >= PROFILES_MAX) {
      setProfileStatus(`Maximum of ${PROFILES_MAX} saved profiles reached. Delete one first.`, true);
      return;
    }
    profiles.unshift(entry);
  }
  if (!persistSavedProfiles(profiles)) return;
  if (input) input.value = "";
  renderSavedProfiles();
  setProfileStatus(`${existingIdx >= 0 ? "Updated" : "Saved"} profile "${entry.name}".`);
}

function applySavedProfile(idx) {
  const profiles = loadSavedProfiles();
  const p = profiles[idx];
  if (!p) return;
  const ok = applyBuilderConfig({ ...p, name: p.rulesetName || "" });
  if (ok) {
    syncBuilderDeepLink();
    setProfileStatus(`Loaded "${p.name}". Click Merge & Export to rebuild output.`);
  } else {
    setProfileStatus(`Profile "${p.name}" has no lists matching the current manifest.`, true);
  }
}

function shareSavedProfile(idx, btn) {
  const profiles = loadSavedProfiles();
  const p = profiles[idx];
  if (!p) return;
  const { url, exclTruncated } = buildBuilderShareUrl({ ...p, name: p.rulesetName || "" });
  copyText(url, btn);
  if (exclTruncated) {
    setProfileStatus(`Copied share link for "${p.name}" without exclusions (>600 chars).`);
  } else {
    setProfileStatus(`Copied share link for "${p.name}".`);
  }
}

function deleteSavedProfile(idx) {
  const profiles = loadSavedProfiles();
  const p = profiles[idx];
  if (!p) return;
  profiles.splice(idx, 1);
  if (!persistSavedProfiles(profiles)) return;
  renderSavedProfiles();
  setProfileStatus(`Deleted "${p.name}".`);
}

function exportProfilesJson() {
  const profiles = loadSavedProfiles();
  if (!profiles.length) {
    setProfileStatus("No saved profiles to export.", true);
    return;
  }
  const payload = JSON.stringify({ version: 1, exportedAt: new Date().toISOString(), profiles }, null, 2);
  downloadBlob([payload], "ip-lists-profiles.json", "application/json;charset=utf-8");
  setProfileStatus(`Exported ${profiles.length} profile${profiles.length === 1 ? "" : "s"} to ip-lists-profiles.json.`);
}

function importProfilesJson(input) {
  const file = input?.files?.[0];
  if (!file) return;
  if (file.size > 512 * 1024) {
    setProfileStatus("Profile file too large (max 512 KB).", true);
    input.value = "";
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const parsed = JSON.parse(String(reader.result || ""));
      const rawList = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.profiles) ? parsed.profiles : null);
      if (!rawList) {
        setProfileStatus("Invalid JSON: expected an array or { profiles: [...] }.", true);
        return;
      }
      const existing = loadSavedProfiles();
      let added = 0, updated = 0, rejected = 0;
      for (const item of rawList) {
        const valid = validateProfileObj(item);
        if (!valid) { rejected++; continue; }
        const idx = existing.findIndex(p => p.name.toLowerCase() === valid.name.toLowerCase());
        if (idx >= 0) {
          existing[idx] = valid;
          updated++;
        } else if (existing.length < PROFILES_MAX) {
          existing.push(valid);
          added++;
        } else {
          rejected++;
        }
      }
      if (!persistSavedProfiles(existing)) return;
      renderSavedProfiles();
      const parts = [];
      if (added) parts.push(`${added} added`);
      if (updated) parts.push(`${updated} updated`);
      if (rejected) parts.push(`${rejected} skipped/invalid`);
      setProfileStatus(parts.length ? `Imported profiles: ${parts.join(", ")}.` : "No profiles found in file.", added === 0 && updated === 0);
    } catch (err) {
      setProfileStatus(`Failed to parse JSON: ${err.message}`, true);
    } finally {
      input.value = "";
    }
  };
  reader.onerror = () => {
    setProfileStatus("Failed to read profile file.", true);
    input.value = "";
  };
  reader.readAsText(file);
}

function renderDeltaSparkline(m, listKey = "") {
  const d = typeof m.delta_entries === "number" ? m.delta_entries : 0;
  const cls = d > 0 ? "delta-up" : d < 0 ? "delta-down" : "delta-flat";
  const sign = d > 0 ? "+" : "";
  const label = d === 0 ? "0" : `${sign}${d.toLocaleString()}`;
  const hist = Array.isArray(m.history) && m.history.length >= 2 ? m.history : null;
  let svg = "";
  if (hist) {
    const min = Math.min(...hist);
    const max = Math.max(...hist);
    const span = max - min;
    const w = 44, h = 14;
    const pts = hist.map((v, i) => {
      const x = (i / (hist.length - 1)) * w;
      const y = span === 0 ? h / 2 : h - 2 - ((v - min) / span) * (h - 4);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    svg = `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="Entry-count history sparkline" style="vertical-align:middle;margin-left:6px;"><polyline fill="none" stroke="currentColor" stroke-width="1.5" points="${pts}"/></svg>`;
  }
  const tipParts = ["Change since previous 3h refresh"];
  if (typeof m.added_entries === "number" || typeof m.removed_entries === "number") {
    tipParts.push(`+${(m.added_entries || 0).toLocaleString()} / -${(m.removed_entries || 0).toLocaleString()}`);
  }
  if (m.updated_utc) tipParts.push(`last changed ${fmtUtcAndLocal(m.updated_utc)}`);
  if (listKey && hist) {
    tipParts.push("click for 14-run history chart");
    return `<button type="button" class="spark-btn mono ${cls}" data-action="show-history" data-key="${escHtml(listKey)}" title="${escHtml(tipParts.join(" · "))}">${label}${svg}</button>`;
  }
  return `<span class="mono ${cls}" title="${escHtml(tipParts.join(" · "))}">${label}${svg}</span>`;
}

function matchesCatalogFilter(k, m, filter) {
  if (!filter || filter === "all") return true;
  const info = META_INFO[k] || {};
  if (filter === "bad" || filter === "warn" || filter === "good") return info.posture === filter;
  if (filter === "changed") return (Number(m.added_entries) || 0) > 0 || (Number(m.removed_entries) || 0) > 0 || (Number(m.delta_entries) || 0) !== 0;
  if (filter === "edl50k") return (Number(m.entries) || 0) <= 50000;
  if (filter === "edl100k") return (Number(m.entries) || 0) <= 100000;
  return true;
}

function getFilteredCatalogEntries(tabOverride = null) {
  const tab = tabOverride || (catalogTab === "ipv6" ? "ipv6" : "ipv4");
  const rawQ = (document.getElementById("catalog-search")?.value || "").trim();
  const q = rawQ.toLowerCase();
  const map = getFamilyMap(tab);
  const order = { bad: 0, warn: 1, good: 2 };
  return Object.entries(map)
    .sort((a, b) => {
      const pa = order[META_INFO[a[0]]?.posture] ?? 1;
      const pb = order[META_INFO[b[0]]?.posture] ?? 1;
      if (pa !== pb) return pa - pb;
      const ka = META_INFO[a[0]]?.kind === "bundle" ? 0 : 1;
      const kb = META_INFO[b[0]]?.kind === "bundle" ? 0 : 1;
      if (ka !== kb) return ka - kb;
      return (META_INFO[a[0]]?.label || a[0]).localeCompare(META_INFO[b[0]]?.label || b[0]);
    })
    .filter(([k, m]) => {
      if (!matchesCatalogFilter(k, m, catalogFilter)) return false;
      if (!q) return true;
      const info = META_INFO[k] || {};
      const desc = LIST_DESCRIPTIONS[k] || "";
      const srcNames = getSourcesForKeys([k]).map(s => s.name).join(" ");
      const hay = `${k} ${m.file || ""} ${info.label || ""} ${info.tag || ""} ${info.action || ""} ${desc} ${srcNames}`.toLowerCase();
      return hay.includes(q);
    });
}

function exportCatalogReport(fmt) {
  if (!MANIFEST) return;
  const tab = catalogTab === "ipv6" ? "ipv6" : "ipv4";
  const entries = getFilteredCatalogEntries(tab);
  const ts = (MANIFEST.updated_utc || new Date().toISOString()).replace(/[^0-9a-zA-Z]+/g, "-").replace(/^-|-$/g, "");
  if (fmt === "json") {
    const payload = {
      generated_at: new Date().toISOString(),
      manifest_updated_utc: MANIFEST.updated_utc || "",
      family: tab,
      filter: catalogFilter,
      search: (document.getElementById("catalog-search")?.value || "").trim(),
      count: entries.length,
      lists: entries.map(([key, m]) => ({
        key,
        label: META_INFO[key]?.label || key,
        posture: META_INFO[key]?.posture || "",
        tag: META_INFO[key]?.tag || "",
        action: META_INFO[key]?.action || "",
        url: `${PAGES_BASE}/${m.file}`,
        ...m,
      })),
    };
    downloadBlob([JSON.stringify(payload, null, 2)], `ip-lists_catalog_${tab}_${ts}.json`, "application/json;charset=utf-8");
    return;
  }
  const hdr = "key,label,posture,family,file,entries,added_entries,removed_entries,delta_entries,unique_ipv4,broadest_cidr,size_bytes,edl_cap,updated_utc,sha256,url";
  const lines = [hdr];
  for (const [k, m] of entries) {
    const info = META_INFO[k] || {};
    lines.push([
      csvCell(k),
      csvCell(info.label || k),
      csvCell(info.tag || info.posture || ""),
      csvCell(tab),
      csvCell(m.file || ""),
      m.entries ?? 0,
      m.added_entries ?? 0,
      m.removed_entries ?? 0,
      m.delta_entries ?? 0,
      typeof m.unique_ipv4 === "number" ? m.unique_ipv4 : "",
      csvCell(m.broadest_cidr || ""),
      m.size_bytes ?? 0,
      csvCell(m.edl_cap || ""),
      csvCell(m.updated_utc || ""),
      csvCell(m.sha256 || ""),
      csvCell(`${PAGES_BASE}/${m.file}`),
    ].join(","));
  }
  downloadBlob([lines.join("\n") + "\n"], `ip-lists_catalog_${tab}_${ts}.csv`, "text/csv;charset=utf-8");
}

function exportScorecardReport(fmt) {
  if (!MANIFEST) return;
  const sc = MANIFEST.scorecard || {};
  const ts = (MANIFEST.updated_utc || new Date().toISOString()).replace(/[^0-9a-zA-Z]+/g, "-").replace(/^-|-$/g, "");
  if (fmt === "json") {
    const payload = {
      generated_at: new Date().toISOString(),
      manifest_updated_utc: MANIFEST.updated_utc || "",
      scorecard: sc,
      exclusivity: MANIFEST.exclusivity || [],
      allow_block_overlaps: MANIFEST.allow_block_overlaps || [],
      circuit_breakers_tripped: MANIFEST.circuit_breakers_tripped || [],
      missing_lists: MANIFEST.missing_lists || [],
      overrides: MANIFEST.overrides || {},
      sources: MANIFEST.sources || [],
    };
    downloadBlob([JSON.stringify(payload, null, 2)], `ip-lists_scorecard_${ts}.json`, "application/json;charset=utf-8");
    return;
  }
  const lines = ["section,name,target_or_ip,passed,metric,detail"];
  for (const a of (sc.anchors || [])) {
    lines.push([
      csvCell("anchor"),
      csvCell(a.name),
      csvCell(a.ip),
      csvCell(a.passed ? "PASS" : "FAIL"),
      csvCell(a.category || ""),
      csvCell(`missed=${(a.missed || []).join(";")};overblocked=${(a.overblocked || []).join(";")}`),
    ].join(","));
  }
  for (const [listName, provs] of Object.entries(sc.live_dns_probes || {})) {
    for (const [prov, st] of Object.entries(provs || {})) {
      lines.push([
        csvCell(`vpn_probe_${listName}`),
        csvCell(prov),
        csvCell(listName),
        csvCell((st.resolved || 0) === 0 ? "DEAD" : ((st.recall_pct ?? 0) >= 80 ? "PASS" : "WARN")),
        csvCell(`${st.hits ?? 0}/${st.resolved ?? 0} (${st.recall_pct ?? 0}%)`),
        csvCell((st.probes || []).map(p => `${p.host}:${(p.ips || []).map(x => `${x.ip}=${x.hit ? "IN" : "MISS"}`).join("|")}`).join("; ")),
      ].join(","));
    }
  }
  for (const group of [sc.datacenter_tiers || {}, sc.datacenter_tiers_v6 || {}]) {
    for (const [tierKey, data] of Object.entries(group)) {
      for (const p of (data.providers || [])) {
        lines.push([
          csvCell("dc_tier"),
          csvCell(p.provider),
          csvCell(p.ip),
          csvCell(p.passed ? "PASS" : "FAIL"),
          csvCell(tierKey),
          csvCell(`in_expected=${p.in_expected};leaked_into=${(p.leaked_into || []).join(";")}`),
        ].join(","));
      }
    }
  }
  for (const dp of (sc.dead_probes || [])) {
    lines.push([
      csvCell("dead_probe"),
      csvCell(dp.provider),
      csvCell(dp.list),
      csvCell("DEAD"),
      csvCell("0 resolved"),
      csvCell((dp.hosts || []).join(";")),
    ].join(","));
  }
  for (const s of (MANIFEST.sources || [])) {
    lines.push([
      csvCell("source"),
      csvCell(s.name),
      csvCell(s.url || ""),
      csvCell(s.ok ? "OK" : "FAIL"),
      csvCell(String(s.raw_entries ?? 0)),
      csvCell(s.error || ""),
    ].join(","));
  }
  downloadBlob([lines.join("\n") + "\n"], `ip-lists_scorecard_${ts}.csv`, "text/csv;charset=utf-8");
}

let CATALOG_SORT = { col: "posture", dir: "asc" };

const CATALOG_SORT_COLS = [
  { key: "posture", label: "Posture", first: "asc", type: "num", get: ([k]) => ({ bad: 0, warn: 1, good: 2 })[META_INFO[k]?.posture] ?? 3 },
  { key: "list", label: "List", first: "asc", type: "text", get: ([k]) => META_INFO[k]?.label || k },
  { key: "entries", label: "CIDRs", first: "desc", type: "num", get: ([, m]) => Number(m.entries) || 0 },
  { key: "delta", label: "3h Delta", first: "desc", type: "num", get: ([, m]) => Number(m.delta_entries) || 0 },
  { key: "addr", label: "Unique IPv4s", first: "desc", type: "num", get: ([, m], isV4) => {
    if (isV4) return Number(m.unique_ipv4) || 0;
    const pl = parseInt(String(m.broadest_cidr ?? "128").replace("/", ""), 10);
    return Number.isFinite(pl) ? (128 - pl) : 0;
  } },
  { key: "size", label: "Size", first: "desc", type: "num", get: ([, m]) => Number(m.size_bytes) || 0 },
  { key: "edl", label: "EDL", first: "asc", type: "num", get: ([, m]) => m.edl_cap === "<=50k" ? 0 : m.edl_cap === "<=100k" ? 1 : 2 },
  { key: "updated", label: "Recommended Action", first: "asc", type: "text", get: ([k]) => META_INFO[k]?.action || "" },
];

function sortCatalogTable(colKey) {
  const col = CATALOG_SORT_COLS.find(c => c.key === colKey);
  if (!col) return;
  if (CATALOG_SORT.col === colKey) {
    CATALOG_SORT = { col: colKey, dir: CATALOG_SORT.dir === "desc" ? "asc" : "desc" };
  } else {
    CATALOG_SORT = { col: colKey, dir: col.first };
  }
  renderCatalog();
  syncCatalogDeepLink();
}

