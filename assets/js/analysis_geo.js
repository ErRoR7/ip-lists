let VPN_HOSTS_ANL_PROMISE = null;
let VPN_HOSTS_ANL_CACHE = null;

function parseCsvLine(line) {
  const out = [];
  let cur = "";
  let inQ = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQ) {
      if (ch === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; }
        else inQ = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQ = true;
    } else if (ch === ",") {
      out.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

function buildVpnHostsAnalyticsFromCsv(csvText) {
  const lines = String(csvText || "").replace(/\r\n/g, "\n").split("\n");
  if (!lines.length) throw new Error("Empty all_hosts.csv");
  const hdr = parseCsvLine(lines[0]).map(s => s.trim());
  const col = (name) => hdr.indexOf(name);
  const iProv = col("provider"), iHost = col("hostname"), iFam = col("family"), iIp = col("ip");
  const iUlt = col("in_ultimate"), iAsn = col("asn"), iOrg = col("as_org"), iCc = col("country");
  if (iProv < 0 || iHost < 0 || iIp < 0) throw new Error("Unexpected all_hosts.csv header");

  const provStats = new Map();
  const globalV4 = new Set(), globalV6 = new Set();
  const globalUltV4 = new Set(), globalUltV6 = new Set();
  const globalHosts = new Set(), resolvedHosts = new Set();
  const asnMap = new Map(); // asn -> { org, ips:Set, provs:Set }
  const ccMap = new Map();  // cc -> { v4:Set, v6:Set, ips:Set, provs:Map(prov->Set) }
  const ipProvs = new Map(); // ip -> { fam, provs:Set, asn, org, cc }

  for (let i = 1; i < lines.length; i++) {
    const raw = lines[i];
    if (!raw) continue;
    const row = parseCsvLine(raw);
    const prov = row[iProv] || "";
    const host = row[iHost] || "";
    const fam = row[iFam] || "";
    const ip = row[iIp] || "";
    const inUlt = row[iUlt] === "true";
    const asn = iAsn >= 0 ? (row[iAsn] || "") : "";
    const org = iOrg >= 0 ? (row[iOrg] || "") : "";
    const cc = iCc >= 0 ? (row[iCc] || "").toUpperCase() : "";
    if (!prov) continue;

    let ps = provStats.get(prov);
    if (!ps) {
      ps = { prov, hosts: new Set(), resHosts: new Set(), v4: new Set(), v6: new Set(), ultV4: new Set(), ultV6: new Set(), asns: new Map(), ccs: new Map() };
      provStats.set(prov, ps);
    }
    if (host) {
      ps.hosts.add(host);
      globalHosts.add(`${prov}|${host}`);
    }
    if (!ip) continue;
    if (host) {
      ps.resHosts.add(host);
      resolvedHosts.add(`${prov}|${host}`);
    }
    if (fam === "ipv6") {
      ps.v6.add(ip); globalV6.add(ip);
      if (inUlt) { ps.ultV6.add(ip); globalUltV6.add(ip); }
    } else {
      ps.v4.add(ip); globalV4.add(ip);
      if (inUlt) { ps.ultV4.add(ip); globalUltV4.add(ip); }
    }
    if (asn) {
      let a = asnMap.get(asn);
      if (!a) { a = { asn, org, ips: new Set(), provs: new Set() }; asnMap.set(asn, a); }
      if (!a.org && org) a.org = org;
      a.ips.add(ip); a.provs.add(prov);
      let pa = ps.asns.get(asn);
      if (!pa) { pa = { asn, org, ips: new Set() }; ps.asns.set(asn, pa); }
      pa.ips.add(ip);
    }
    if (cc && /^[A-Z]{2}$/.test(cc) && cc !== "ZZ") {
      let c = ccMap.get(cc);
      if (!c) { c = { code: cc, v4: new Set(), v6: new Set(), ips: new Set(), provIps: new Map(), asns: new Map() }; ccMap.set(cc, c); }
      (fam === "ipv6" ? c.v6 : c.v4).add(ip);
      c.ips.add(ip);
      let cp = c.provIps.get(prov);
      if (!cp) { cp = { v4: new Set(), v6: new Set(), ips: new Set() }; c.provIps.set(prov, cp); }
      (fam === "ipv6" ? cp.v6 : cp.v4).add(ip);
      cp.ips.add(ip);
      if (asn) {
        let ca = c.asns.get(asn);
        if (!ca) { ca = { asn, org, ips: new Set(), provs: new Set() }; c.asns.set(asn, ca); }
        if (!ca.org && org) ca.org = org;
        ca.ips.add(ip); ca.provs.add(prov);
      }
      let pc = ps.ccs.get(cc);
      if (!pc) { pc = { v4: new Set(), v6: new Set(), ips: new Set() }; ps.ccs.set(cc, pc); }
      (fam === "ipv6" ? pc.v6 : pc.v4).add(ip);
      pc.ips.add(ip);
    }
    let ipRec = ipProvs.get(ip);
    if (!ipRec) { ipRec = { ip, fam, provs: new Set(), asn, org, cc }; ipProvs.set(ip, ipRec); }
    ipRec.provs.add(prov);
  }

  const sharedAll = [...ipProvs.values()].filter(r => r.provs.size >= 2);
  const sharedByProv = new Map();
  const sharedByProvRows = new Map();
  for (const r of sharedAll) {
    const pArr = [...r.provs].sort();
    for (const p of pArr) {
      sharedByProv.set(p, (sharedByProv.get(p) || 0) + 1);
      let list = sharedByProvRows.get(p);
      if (!list) { list = []; sharedByProvRows.set(p, list); }
      if (list.length < 40) {
        list.push({ ip: r.ip, family: r.fam, partners: pArr.filter(x => x !== p), asn: r.asn, org: r.org, country: r.cc });
      }
    }
  }
  const sharedIps = sharedAll
    .sort((a, b) => b.provs.size - a.provs.size || a.ip.localeCompare(b.ip))
    .slice(0, 60)
    .map(r => ({ ip: r.ip, family: r.fam, providers: [...r.provs].sort(), asn: r.asn, org: r.org, country: r.cc }));

  const totalUniqueIps = globalV4.size + globalV6.size;
  const topAsns = [...asnMap.values()]
    .map(a => ({ asn: a.asn, org: a.org, ips: a.ips.size, providers: a.provs.size, pct: totalUniqueIps ? +(a.ips.size / totalUniqueIps * 100).toFixed(1) : 0 }))
    .sort((a, b) => b.ips - a.ips);

  const byCountry = new Map();
  const topCountries = [...ccMap.values()]
    .map(c => {
      const provList = [...c.provIps.entries()].map(([prov, s]) => ({ prov, v4: s.v4.size, v6: s.v6.size, ips: s.ips.size })).sort((a, b) => b.ips - a.ips);
      const asnList = [...c.asns.values()].map(a => ({ asn: a.asn, org: a.org, ips: a.ips.size, providers: a.provs.size })).sort((a, b) => b.ips - a.ips);
      const item = { code: c.code, v4: c.v4.size, v6: c.v6.size, ips: c.ips.size, providers: provList.length, topProviders: provList, topAsns: asnList, pct: totalUniqueIps ? +(c.ips.size / totalUniqueIps * 100).toFixed(1) : 0 };
      byCountry.set(c.code, item);
      return item;
    })
    .sort((a, b) => b.ips - a.ips);

  const byProvider = new Map();
  const providersList = [...provStats.values()].map(ps => {
    const topAsnsP = [...ps.asns.values()].map(a => ({ asn: a.asn, org: a.org, ips: a.ips.size })).sort((a, b) => b.ips - a.ips);
    const topCcsP = [...ps.ccs.entries()].map(([code, s]) => ({ code, v4: s.v4.size, v6: s.v6.size, ips: s.ips.size })).sort((a, b) => b.ips - a.ips);
    const row = {
      prov: ps.prov,
      hosts: ps.hosts.size,
      hostsResolved: ps.resHosts.size,
      uniqueV4: ps.v4.size,
      uniqueV6: ps.v6.size,
      inUltV4: ps.ultV4.size,
      inUltV6: ps.ultV6.size,
      topAsns: topAsnsP,
      topCountries: topCcsP,
      sharedCount: sharedByProv.get(ps.prov) || 0,
      sharedRows: sharedByProvRows.get(ps.prov) || [],
    };
    byProvider.set(ps.prov, row);
    return row;
  }).sort((a, b) => (b.uniqueV4 + b.uniqueV6) - (a.uniqueV4 + a.uniqueV6));

  return {
    totals: {
      providers: provStats.size,
      hosts: globalHosts.size,
      hostsResolved: resolvedHosts.size,
      uniqueV4: globalV4.size,
      uniqueV6: globalV6.size,
      inUltV4: globalUltV4.size,
      inUltV6: globalUltV6.size,
      asns: asnMap.size,
      countries: ccMap.size,
      sharedIps: sharedAll.length,
    },
    topAsns,
    topCountries,
    byCountry,
    byProvider,
    providersList,
    sharedIps,
  };
}

function loadVpnHostsAnalytics() {
  if (VPN_HOSTS_ANL_CACHE) return Promise.resolve(VPN_HOSTS_ANL_CACHE);
  if (VPN_HOSTS_ANL_PROMISE) return VPN_HOSTS_ANL_PROMISE;
  VPN_HOSTS_ANL_PROMISE = fetch("./lists/vpn_intel/all_hosts.csv", { cache: "no-cache" })
    .then(r => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.text(); })
    .then(txt => {
      const anl = buildVpnHostsAnalyticsFromCsv(txt);
      VPN_HOSTS_ANL_CACHE = anl;
      return anl;
    })
    .catch(err => { VPN_HOSTS_ANL_PROMISE = null; throw err; });
  return VPN_HOSTS_ANL_PROMISE;
}

function showVpnProviderAnalysisModal(prov) {
  if (!prov) return;
  const hasProbe = hasOwn((MANIFEST.scorecard?.live_dns_probes || {}).ultimate_vpn_ipv4, prov);
  const backBtn = hasProbe
    ? `<button type="button" class="btn btn-xs" data-action="vpn-provider" data-prov="${escHtml(prov)}" data-list="ultimate_vpn_ipv4">← Back to ${escHtml(prov)}</button>`
    : "";
  openDetailModal(
    `${prov} — VPN Provider Analysis`,
    "Loading DB-IP enriched lists/vpn_intel/all_hosts.csv…",
    `<span class="tag tag-neutral">PROVIDER ANALYSIS</span>`,
    `<div class="vpn-dl-bar">${backBtn}<button type="button" class="btn btn-primary btn-xs" data-action="vpn-analysis">All VPNs Analysis</button></div><div class="muted" style="padding:12px 0;">Computing hosting ASNs, countries, and overlaps for <b>${escHtml(prov)}</b>…</div>`
  );
  const seq = MODAL_RENDER_SEQ;
  setModalDeepLink({ vpn_analysis: prov });

  Promise.all([loadVpnHostsAnalytics(), loadVpnIpHistory()]).then(([anl, hist]) => {
    if (seq !== MODAL_RENDER_SEQ) return;
    const bodyEl = document.getElementById("sources-modal-body");
    const subEl = document.getElementById("sources-modal-sub");
    if (!bodyEl) return;
    const p = anl.byProvider.get(prov);
    if (!p) {
      bodyEl.innerHTML = `<div class="vpn-dl-bar">${backBtn}<button type="button" class="btn btn-primary btn-xs" data-action="vpn-analysis">All VPNs Analysis</button></div><div class="muted">No detailed rows found for <b>${escHtml(prov)}</b> in <code>all_hosts.csv</code>.</div>`;
      return;
    }
    const slug = vpnSlug(prov);
    const v4Url = `./lists/vpn_intel/providers/${encodeURIComponent(slug)}_ipv4.txt`;
    const v6Url = `./lists/vpn_intel/providers/${encodeURIComponent(slug)}_ipv6.txt`;
    const totIps = p.uniqueV4 + p.uniqueV6;
    const hostPct = p.hosts ? (p.hostsResolved / p.hosts * 100).toFixed(1) : "0";
    const ch = hist?.per_provider_churn && hasOwn(hist.per_provider_churn, prov) ? hist.per_provider_churn[prov] : null;
    const churnSub = ch ? ` · Δ +${ch.added_v4 || 0}/-${ch.removed_v4 || 0} v4` : "";
    if (subEl) subEl.textContent = `${p.hostsResolved}/${p.hosts} hosts (${hostPct}%) · ${p.uniqueV4.toLocaleString()} IPv4 / ${p.uniqueV6.toLocaleString()} IPv6${churnSub}`;

    const kpis = `<div class="anl-kpi-grid">
      <div class="anl-kpi"><div class="anl-kpi-lbl">Hosts Resolved</div><div class="anl-kpi-val">${p.hostsResolved.toLocaleString()}/${p.hosts.toLocaleString()}</div><div class="anl-kpi-sub">${hostPct}% resolving</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Unique IPv4</div><div class="anl-kpi-val">${p.uniqueV4.toLocaleString()}</div><div class="anl-kpi-sub">${p.uniqueV4 ? (p.inUltV4 / p.uniqueV4 * 100).toFixed(1) : "0"}% in ultimate_vpn</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Unique IPv6</div><div class="anl-kpi-val">${p.uniqueV6.toLocaleString()}</div><div class="anl-kpi-sub">${p.uniqueV6 ? (p.inUltV6 / p.uniqueV6 * 100).toFixed(1) : "0"}% in ultimate_vpn</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Hosting ASNs</div><div class="anl-kpi-val">${p.topAsns.length.toLocaleString()}</div><div class="anl-kpi-sub">DB-IP Lite</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Countries</div><div class="anl-kpi-val">${p.topCountries.length}</div><div class="anl-kpi-sub">Registered GeoIP</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Shared IPs</div><div class="anl-kpi-val">${p.sharedCount.toLocaleString()}</div><div class="anl-kpi-sub">Overlap w/ other VPNs</div></div>
    </div>`;

    const maxA = p.topAsns[0]?.ips || 1;
    const asnRows = p.topAsns.slice(0, 20).map(a => `<tr>
      <td class="mono"><button type="button" class="asn-link" data-action="lookup-asn" data-asn="${escHtml(a.asn)}">${escHtml(a.asn)}</button></td>
      <td class="wrap-sub">${escHtml(a.org || "—")}</td>
      <td class="mono">${a.ips.toLocaleString()}</td>
      <td class="anl-bar-cell"><div class="bar-track"><div class="bar-val" style="width:${Math.max(2, Math.round(a.ips / maxA * 100))}%"></div></div><span class="mono muted-xs">${totIps ? (a.ips / totIps * 100).toFixed(1) : 0}%</span></td>
    </tr>`).join("");

    const maxC = p.topCountries[0]?.ips || 1;
    const ccRows = p.topCountries.slice(0, 25).map(c => `<tr>
      <td><button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(c.code)}"><b>${escHtml(countryDisplayName(c.code))}</b></button> <span class="mono muted-xs">${escHtml(c.code)}</span></td>
      <td class="mono">${(c.v4 || 0).toLocaleString()}</td>
      <td class="mono">${(c.v6 || 0).toLocaleString()}</td>
      <td class="anl-bar-cell"><div class="bar-track"><div class="bar-val" style="width:${Math.max(2, Math.round(c.ips / maxC * 100))}%"></div></div><span class="mono muted-xs">${totIps ? (c.ips / totIps * 100).toFixed(1) : 0}%</span></td>
    </tr>`).join("");

    const sharedRows = (p.sharedRows || []).map(s => `<tr>
      <td class="mono"><b>${escHtml(s.ip)}</b></td>
      <td class="wrap-sub">${s.partners.map(pt => `<button type="button" class="asn-link" data-action="vpn-provider-analysis" data-prov="${escHtml(pt)}">${escHtml(pt)}</button>`).join(", ")}</td>
      <td class="mono">${s.asn ? `<button type="button" class="asn-link" data-action="lookup-asn" data-asn="${escHtml(s.asn)}">${escHtml(s.asn)}</button>` : "—"}</td>
      <td class="mono">${s.country ? `<button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(s.country)}">${escHtml(s.country)}</button>` : "—"}</td>
      <td class="cell-actions"><button type="button" class="btn btn-xs" data-action="lookup-modal" data-ip="${escHtml(s.ip)}">Check IP</button></td>
    </tr>`).join("");

    bodyEl.innerHTML = `<div class="vpn-dl-bar">
        ${backBtn}
        <button type="button" class="btn btn-primary btn-xs" data-action="vpn-analysis">All VPNs Analysis</button>
        <button type="button" class="btn btn-xs" data-action="builder-quick-op" data-op="add" data-key="vpn:${escHtml(slug)}" title="Include ${escHtml(prov)} in List Builder">+ Builder</button>
        <button type="button" class="btn btn-xs btn-int" data-action="builder-quick-op" data-op="int" data-key="vpn:${escHtml(slug)}" title="Intersect List Builder with ${escHtml(prov)}">∩ Int</button>
        <button type="button" class="btn btn-xs btn-sub" data-action="builder-quick-op" data-op="sub" data-key="vpn:${escHtml(slug)}" title="Subtract ${escHtml(prov)} from List Builder">− Sub</button>
        <button type="button" class="btn btn-xs" data-action="vpn-dl-prov" data-prov="${escHtml(prov)}" data-fmt="csv">Download CSV</button>
        <a class="btn btn-xs btn-link-xs" href="${escHtml(v4Url)}" target="_blank" rel="noopener noreferrer">View IPv4 ↗</a>
        <a class="btn btn-xs btn-link-xs" href="${escHtml(v6Url)}" target="_blank" rel="noopener noreferrer">View IPv6 ↗</a>
        <a class="btn btn-xs btn-link-xs" href="${escHtml(v4Url)}" download="${escHtml(slug)}_ipv4.txt">Download IPv4 .txt</a>
        <a class="btn btn-xs btn-link-xs" href="${escHtml(v6Url)}" download="${escHtml(slug)}_ipv6.txt">Download IPv6 .txt</a>
      </div>
      <div class="modal-explain">Per-provider breakdown for <b>${escHtml(prov)}</b> from DB-IP Lite enriched <code>all_hosts.csv</code>. Click any ASN or country to drill deeper, or pivot back to <b>All VPNs Analysis</b> above.</div>
      ${kpis}
      <div class="group-label" style="margin:12px 0 6px;">1. Top Hosting ASNs (${p.topAsns.length} total)</div>
      <div tabindex="0" role="region" aria-label="Hosting ASNs for ${escHtml(prov)}" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table><thead><tr><th>ASN</th><th>Organization</th><th>Unique IPs</th><th>Share</th></tr></thead><tbody>${asnRows || `<tr><td colspan="4" class="muted" style="text-align:center;">No ASN data available.</td></tr>`}</tbody></table>
      </div>
      <div class="group-label" style="margin:14px 0 6px;">2. Registered Countries (${p.topCountries.length} total)</div>
      <div tabindex="0" role="region" aria-label="Registered countries for ${escHtml(prov)}" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table><thead><tr><th>Country</th><th>IPv4</th><th>IPv6</th><th>Share</th></tr></thead><tbody>${ccRows || `<tr><td colspan="4" class="muted" style="text-align:center;">No country data available.</td></tr>`}</tbody></table>
      </div>
      ${sharedRows ? `<div class="group-label" style="margin:14px 0 6px;">3. Shared IPs with Other VPN Providers (${p.sharedCount.toLocaleString()} total, showing up to ${p.sharedRows.length})${renderHelpTip("tip-modal-vpn-prov-shared", "Help for shared VPN IPs", `Commercial VPN brands frequently lease bare-metal servers or recycled IP blocks from the same upstream providers (such as Datacamp or M247), so one exit IP can legitimately map to multiple VPN brands over time.`)}</div>
      <div tabindex="0" role="region" aria-label="Shared IPs for ${escHtml(prov)}" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table><thead><tr><th>IP</th><th>Also Used By</th><th>ASN</th><th>CC</th><th>Lookup</th></tr></thead><tbody>${sharedRows}</tbody></table>
      </div>` : ""}`;
    if (typeof initHelpTooltips === "function") initHelpTooltips(bodyEl);
  }).catch(err => {
    if (seq !== MODAL_RENDER_SEQ) return;
    const bodyEl = document.getElementById("sources-modal-body");
    if (bodyEl) bodyEl.innerHTML = `<div class="vpn-dl-bar">${backBtn}<button type="button" class="btn btn-primary btn-xs" data-action="vpn-analysis">All VPNs Analysis</button></div><div class="muted">Could not load <code>lists/vpn_intel/all_hosts.csv</code> (${escHtml(err.message)}).</div>`;
  });
}

const COUNTRY_LIST_ANL_CACHE = new Map();
let COUNTRY_PRECOMP_ANL_CACHE = null;
let COUNTRY_PRECOMP_ANL_PROMISE = null;
function loadCountryPrecomputedAnalysis() {
  if (COUNTRY_PRECOMP_ANL_CACHE) return Promise.resolve(COUNTRY_PRECOMP_ANL_CACHE);
  if (COUNTRY_PRECOMP_ANL_PROMISE) return COUNTRY_PRECOMP_ANL_PROMISE;
  COUNTRY_PRECOMP_ANL_PROMISE = fetch("./lists/countries/analysis.json", { cache: "no-cache" })
    .then(r => (r.ok ? r.json() : null))
    .then(doc => {
      if (doc && typeof doc === "object" && doc.countries) COUNTRY_PRECOMP_ANL_CACHE = doc;
      return COUNTRY_PRECOMP_ANL_CACHE;
    })
    .catch(() => null);
  return COUNTRY_PRECOMP_ANL_PROMISE;
}

function expandIpv6Hextets(addr) {
  const s = String(addr || "").trim().toLowerCase();
  if (!s || !s.includes(":")) return null;
  if (s.includes(":::")) return null;
  const parts = s.split("::");
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(":") : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  if (left.some(h => !h) || right.some(h => !h)) return null;
  if (parts.length === 1 && left.length !== 8) return null;
  if (parts.length === 2 && left.length + right.length > 7) return null;
  const zeros = parts.length === 2 ? new Array(8 - left.length - right.length).fill("0") : [];
  const all = [...left, ...zeros, ...right];
  if (all.length !== 8) return null;
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(all[i])) return null;
    all[i] = all[i].replace(/^0+/, "") || "0";
  }
  return all;
}

function parseIpv4PrefixStats(text) {
  const prefixDist = new Map();
  const by16 = new Map();
  const by24 = new Map();
  const largest = [];
  let totalCidrs = 0;
  let totalIps = 0;
  let broadLt24 = 0;
  let broadLt16 = 0;
  const buckets = { lt16: { cidrs: 0, ips: 0 }, p16_23: { cidrs: 0, ips: 0 }, p24: { cidrs: 0, ips: 0 }, gt24: { cidrs: 0, ips: 0 } };
  let gt24Cidrs = 0;

  const lines = String(text || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw || raw[0] === "#") continue;
    const slash = raw.indexOf("/");
    if (slash >= 0 && raw.indexOf("/", slash + 1) >= 0) continue;
    const ipStr = slash >= 0 ? raw.slice(0, slash).trim() : raw;
    const plenStr = slash >= 0 ? raw.slice(slash + 1).trim() : "32";
    if (!/^(?:0|[1-9]\d?)$/.test(plenStr)) continue;
    const plen = Number(plenStr);
    if (!Number.isInteger(plen) || plen < 0 || plen > 32) continue;
    const octs = ipStr.split(".");
    if (octs.length !== 4 || octs.some(o => !/^(?:0|[1-9]\d{0,2})$/.test(o))) continue;
    const a = Number(octs[0]), b = Number(octs[1]), c = Number(octs[2]), d = Number(octs[3]);
    if (!(a >= 0 && a <= 255 && b >= 0 && b <= 255 && c >= 0 && c <= 255 && d >= 0 && d <= 255)) continue;

    const ips = Math.pow(2, 32 - plen);
    totalCidrs++;
    totalIps += ips;
    prefixDist.set(plen, (prefixDist.get(plen) || 0) + 1);

    if (plen < 16) { broadLt16++; buckets.lt16.cidrs++; buckets.lt16.ips += ips; }
    else if (plen < 24) { buckets.p16_23.cidrs++; buckets.p16_23.ips += ips; }
    else if (plen === 24) { buckets.p24.cidrs++; buckets.p24.ips += ips; }
    else { buckets.gt24.cidrs++; buckets.gt24.ips += ips; gt24Cidrs++; }
    if (plen < 24) broadLt24++;

    if (plen >= 16) {
      const k16 = `${a}.${b}.0.0/16`;
      let e16 = by16.get(k16);
      if (!e16) { e16 = { cidr: k16, ips: 0, cidrs: 0 }; by16.set(k16, e16); }
      e16.ips += ips;
      e16.cidrs++;
    }
    if (plen >= 24) {
      const k24 = `${a}.${b}.${c}.0/24`;
      let e24 = by24.get(k24);
      if (!e24) { e24 = { cidr: k24, ips: 0, cidrs: 0 }; by24.set(k24, e24); }
      e24.ips += ips;
      e24.cidrs++;
    }
    if (largest.length < 10 || plen < largest[largest.length - 1].plen) {
      largest.push({ cidr: slash >= 0 ? raw : `${ipStr}/32`, plen, ips });
      largest.sort((x, y) => x.plen - y.plen || x.cidr.localeCompare(y.cidr));
      if (largest.length > 10) largest.length = 10;
    }
  }

  const top16s = [...by16.values()].sort((x, y) => y.ips - x.ips || y.cidrs - x.cidrs).slice(0, 10);
  const frag24All = [...by24.values()].filter(x => x.cidrs > 1);
  const topFrag24s = frag24All.sort((x, y) => y.cidrs - x.cidrs || y.ips - x.ips).slice(0, 10);
  const sortedPrefixes = [...prefixDist.entries()].sort((x, y) => x[0] - y[0]);

  return {
    totalCidrs,
    totalIps,
    broadLt16,
    broadLt24,
    gt24Cidrs,
    unique16s: by16.size,
    unique24s: by24.size,
    meanIpsPer16: by16.size ? Math.round((totalIps - buckets.lt16.ips) / by16.size) : 0,
    frag24Count: frag24All.length,
    buckets,
    prefixDist: sortedPrefixes,
    largestCidrs: largest,
    top16s,
    topFrag24s,
  };
}

function parseIpv6PrefixStats(text) {
  const prefixDist = new Map();
  const by32 = new Map();
  const by48 = new Map();
  const largest = [];
  let totalCidrs = 0;
  let broadLt32 = 0;
  let entriesGe48 = 0;

  const lines = String(text || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw || raw[0] === "#") continue;
    const slash = raw.indexOf("/");
    const ipStr = slash >= 0 ? raw.slice(0, slash).trim() : raw;
    const plen = slash >= 0 ? Number(raw.slice(slash + 1).trim()) : 128;
    if (!Number.isInteger(plen) || plen < 0 || plen > 128) continue;
    const hextets = expandIpv6Hextets(ipStr);
    if (!hextets) continue;

    totalCidrs++;
    prefixDist.set(plen, (prefixDist.get(plen) || 0) + 1);
    if (plen < 32) {
      broadLt32++;
    } else {
      const k32 = `${hextets[0]}:${hextets[1]}::/32`;
      by32.set(k32, (by32.get(k32) || 0) + 1);
    }
    if (plen >= 48) {
      entriesGe48++;
      const k48 = `${hextets[0]}:${hextets[1]}:${hextets[2]}::/48`;
      by48.set(k48, (by48.get(k48) || 0) + 1);
    }
    if (largest.length < 10 || plen < largest[largest.length - 1].plen) {
      largest.push({ cidr: slash >= 0 ? raw : `${ipStr}/128`, plen });
      largest.sort((x, y) => x.plen - y.plen || x.cidr.localeCompare(y.cidr));
      if (largest.length > 10) largest.length = 10;
    }
  }

  const top32s = [...by32.entries()].map(([cidr, entries]) => ({ cidr, entries })).sort((x, y) => y.entries - x.entries).slice(0, 10);
  const frag48All = [...by48.entries()].filter(([, n]) => n > 1).map(([cidr, entries]) => ({ cidr, entries }));
  const top48s = frag48All.sort((x, y) => y.entries - x.entries).slice(0, 10);
  const sortedPrefixes = [...prefixDist.entries()].sort((x, y) => x[0] - y[0]);

  return {
    totalCidrs,
    broadLt32,
    unique32s: by32.size,
    unique48s: by48.size,
    meanEntriesPer48: by48.size ? (entriesGe48 / by48.size).toFixed(2) : "0",
    frag48Count: frag48All.length,
    prefixDist: sortedPrefixes,
    largestCidrs: largest,
    top32s,
    top48s,
  };
}

function loadCountryListAnalysis(cc, v4File, v6File) {
  const key = String(cc || "").toUpperCase();
  if (COUNTRY_LIST_ANL_CACHE.has(key)) return COUNTRY_LIST_ANL_CACHE.get(key);
  const p = Promise.all([
    fetch(`./${v4File}`, { cache: "no-cache" }).then(r => { if (!r.ok) throw new Error(`IPv4 HTTP ${r.status}`); return r.text(); }),
    fetch(`./${v6File}`, { cache: "no-cache" }).then(r => { if (!r.ok) throw new Error(`IPv6 HTTP ${r.status}`); return r.text(); }),
  ]).then(([v4Text, v6Text]) => ({
    v4: parseIpv4PrefixStats(v4Text),
    v6: parseIpv6PrefixStats(v6Text),
  })).catch(err => {
    COUNTRY_LIST_ANL_CACHE.delete(key);
    throw err;
  });
  COUNTRY_LIST_ANL_CACHE.set(key, p);
  return p;
}

function showCountryAnalysisModal(code) {
  if (!COUNTRY_LISTS_DOC || !Array.isArray(COUNTRY_LISTS_DOC.countries)) return;
  const cc = String(code || "").toUpperCase();
  const c = COUNTRY_LISTS_DOC.countries.find(x => x.code === cc);
  if (!c) return;
  const name = countryDisplayName(cc);
  const slug = c.slug || cc.toLowerCase();
  const v4File = c.ipv4_file || `lists/countries/${slug}_ipv4.txt`;
  const v6File = c.ipv6_file || `lists/countries/${slug}_ipv6.txt`;

  const byV4 = [...COUNTRY_LISTS_DOC.countries].sort((a, b) => (Number(b.ipv4_ips) || 0) - (Number(a.ipv4_ips) || 0));
  const byV6 = [...COUNTRY_LISTS_DOC.countries].sort((a, b) => (Number(b.ipv6_entries) || 0) - (Number(a.ipv6_entries) || 0));
  const rankV4 = byV4.findIndex(x => x.code === cc) + 1;
  const rankV6 = byV6.findIndex(x => x.code === cc) + 1;
  const totalV4Ips = Number(COUNTRY_LISTS_DOC.totals?.ipv4_ips) || byV4.reduce((s, x) => s + (Number(x.ipv4_ips) || 0), 0);
  const totalV6Entries = Number(COUNTRY_LISTS_DOC.totals?.ipv6_entries) || byV6.reduce((s, x) => s + (Number(x.ipv6_entries) || 0), 0);
  const shareV4 = totalV4Ips ? ((Number(c.ipv4_ips) || 0) / totalV4Ips * 100).toFixed(2) : "0.00";
  const shareV6 = totalV6Entries ? ((Number(c.ipv6_entries) || 0) / totalV6Entries * 100).toFixed(2) : "0.00";
  const avgCidr = c.ipv4_entries ? Math.round((Number(c.ipv4_ips) || 0) / c.ipv4_entries) : 0;

  const pStart = Math.max(0, rankV4 - 3);
  const pEnd = Math.min(byV4.length, rankV4 + 2);
  const peerRows = byV4.slice(pStart, pEnd).map((p, idx) => {
    const r = pStart + idx + 1;
    const isCur = p.code === cc;
    const pShare = totalV4Ips ? ((Number(p.ipv4_ips) || 0) / totalV4Ips * 100).toFixed(2) : "0.00";
    return `<tr${isCur ? ` style="background:var(--surface-2);"` : ""}>
      <td class="mono muted-xs">#${r}</td>
      <td>${isCur ? `<b>${escHtml(countryDisplayName(p.code))}</b>` : `<button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(p.code)}">${escHtml(countryDisplayName(p.code))}</button>`} <span class="mono muted-xs">${escHtml(p.code)}</span></td>
      <td class="mono">${(Number(p.ipv4_ips) || 0).toLocaleString()}</td>
      <td class="mono">${(Number(p.ipv4_entries) || 0).toLocaleString()}</td>
      <td class="mono muted-xs">${pShare}%</td>
    </tr>`;
  }).join("");

  const body = `<div class="vpn-dl-bar">
      <button type="button" class="btn btn-xs" data-action="country-detail" data-cc="${escHtml(cc)}">← Back to ${escHtml(name)}</button>
      <button type="button" class="btn btn-primary btn-xs" data-action="countries-analysis">All Countries Analysis</button>
      <button type="button" class="btn btn-xs" data-action="builder-quick-op" data-op="add" data-key="country:${escHtml(cc)}" title="Include ${escHtml(name)} in List Builder">+ Builder</button>
      <button type="button" class="btn btn-xs btn-int" data-action="builder-quick-op" data-op="int" data-key="country:${escHtml(cc)}" title="Intersect List Builder with ${escHtml(name)}">∩ Int</button>
      <button type="button" class="btn btn-xs btn-sub" data-action="builder-quick-op" data-op="sub" data-key="country:${escHtml(cc)}" title="Subtract ${escHtml(name)} from List Builder">− Sub</button>
      <a class="btn btn-xs btn-link-xs" href="./${escHtml(v4File)}" target="_blank" rel="noopener noreferrer">View IPv4 ↗</a>
      <a class="btn btn-xs btn-link-xs" href="./${escHtml(v6File)}" target="_blank" rel="noopener noreferrer">View IPv6 ↗</a>
      <a class="btn btn-xs btn-link-xs" href="./${escHtml(v4File)}" download="${escHtml(slug)}_ipv4.txt">Download IPv4 .txt</a>
      <a class="btn btn-xs btn-link-xs" href="./${escHtml(v6File)}" download="${escHtml(slug)}_ipv6.txt">Download IPv6 .txt</a>
    </div>
    <div class="modal-explain">GeoIP CIDR list analysis for <b>${escHtml(name)}</b> (<code>${escHtml(cc)}</code>) from DB-IP Lite${COUNTRY_LISTS_DOC.dbip_vintage ? ` (<code>${escHtml(COUNTRY_LISTS_DOC.dbip_vintage)}</code>)` : ""} — prefix distribution, block clustering, fragmentation, and global peer comparison.</div>
    <div class="anl-kpi-grid">
      <div class="anl-kpi"><div class="anl-kpi-lbl">IPv4 Rank</div><div class="anl-kpi-val">#${rankV4}</div><div class="anl-kpi-sub">${shareV4}% of allocated IPv4</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">IPv4 Space</div><div class="anl-kpi-val">${fmtCompactCount(Number(c.ipv4_ips) || 0)}</div><div class="anl-kpi-sub">${(Number(c.ipv4_entries) || 0).toLocaleString()} CIDRs</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Avg IPs / CIDR</div><div class="anl-kpi-val">${avgCidr.toLocaleString()}</div><div class="anl-kpi-sub">IPv4 contiguity</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">IPv6 Rank</div><div class="anl-kpi-val">#${rankV6}</div><div class="anl-kpi-sub">${shareV6}% of v6 CIDRs</div></div>
    </div>
    <div id="country-anl-list-wrap" class="muted-sm" style="margin-top:12px;">Analyzing <code>${escHtml(v4File)}</code> and <code>${escHtml(v6File)}</code>…</div>
    <div class="group-label" style="margin:14px 0 6px;">6. Global IPv4 Peer Comparison</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table><thead><tr><th>Rank</th><th>Country</th><th>IPv4 IPs</th><th>CIDRs</th><th>Share</th></tr></thead><tbody>${peerRows}</tbody></table>
    </div>`;

  openDetailModal(
    `${name} (${cc}) — Country Analysis`,
    `IPv4 Rank #${rankV4} (${shareV4}%) · IPv6 Rank #${rankV6} (${shareV6}%)`,
    `<span class="tag tag-neutral">${escHtml(cc)}</span>`,
    body
  );
  const seq = MODAL_RENDER_SEQ;
  setModalDeepLink({ country_analysis: cc });

  Promise.all([loadCountryListAnalysis(cc, v4File, v6File), loadCountryPrecomputedAnalysis()]).then(([{ v4, v6 }, preDoc]) => {
    if (seq !== MODAL_RENDER_SEQ) return;
    const el = document.getElementById("country-anl-list-wrap");
    if (!el) return;

    const v4PrefChips = v4.prefixDist.map(([p, n]) =>
      `<span class="src-chip mono" style="font-size:10.5px;">/${p}: ${n.toLocaleString()}</span>`
    ).join(" ");
    const v6PrefChips = v6.prefixDist.map(([p, n]) =>
      `<span class="src-chip mono" style="font-size:10.5px;">/${p}: ${n.toLocaleString()}</span>`
    ).join(" ");

    const bRows = [
      { label: "Supernets (</16)", data: v4.buckets.lt16 },
      { label: "Large (/16–/23)", data: v4.buckets.p16_23 },
      { label: "Standard (/24)", data: v4.buckets.p24 },
      { label: "Subnets (>/24)", data: v4.buckets.gt24 },
    ].map(b => {
      const ipShare = v4.totalIps ? (b.data.ips / v4.totalIps * 100).toFixed(2) : "0.00";
      return `<tr><td><b>${escHtml(b.label)}</b></td><td class="mono">${b.data.cidrs.toLocaleString()}</td><td class="mono">${b.data.ips.toLocaleString()}</td><td class="mono muted-xs">${ipShare}%</td></tr>`;
    }).join("");

    const v4LargestRows = v4.largestCidrs.map(r => {
      const share = v4.totalIps ? (r.ips / v4.totalIps * 100).toFixed(2) : "0.00";
      return `<tr><td class="mono">${escHtml(r.cidr)}</td><td class="mono">${r.ips.toLocaleString()}</td><td class="mono muted-xs">${share}%</td></tr>`;
    }).join("");

    const max16 = v4.top16s[0]?.ips || 1;
    const v4Top16Rows = v4.top16s.map(r => {
      const share = v4.totalIps ? (r.ips / v4.totalIps * 100).toFixed(2) : "0.00";
      return `<tr>
        <td class="mono">${escHtml(r.cidr)}</td>
        <td class="mono">${r.ips.toLocaleString()}</td>
        <td class="mono">${r.cidrs.toLocaleString()}</td>
        <td class="anl-bar-cell"><div class="bar-track"><div class="bar-val" style="width:${Math.max(2, Math.round(r.ips / max16 * 100))}%"></div></div><span class="mono muted-xs">${share}%</span></td>
      </tr>`;
    }).join("");

    const v4Frag24Rows = v4.topFrag24s.map(r =>
      `<tr><td class="mono">${escHtml(r.cidr)}</td><td class="mono">${r.cidrs.toLocaleString()}</td><td class="mono">${r.ips.toLocaleString()}</td></tr>`
    ).join("");

    const v6LargestRows = v6.largestCidrs.map(r =>
      `<tr><td class="mono">${escHtml(r.cidr)}</td><td class="mono">/${r.plen}</td></tr>`
    ).join("");

    const max32 = v6.top32s[0]?.entries || 1;
    const v6Top32Rows = v6.top32s.map(r => {
      const share = v6.totalCidrs ? (r.entries / v6.totalCidrs * 100).toFixed(2) : "0.00";
      return `<tr>
        <td class="mono">${escHtml(r.cidr)}</td>
        <td class="mono">${r.entries.toLocaleString()}</td>
        <td class="anl-bar-cell"><div class="bar-track"><div class="bar-val" style="width:${Math.max(2, Math.round(r.entries / max32 * 100))}%"></div></div><span class="mono muted-xs">${share}%</span></td>
      </tr>`;
    }).join("");

    const v6Top48Rows = v6.top48s.map(r =>
      `<tr><td class="mono">${escHtml(r.cidr)}</td><td class="mono">${r.entries.toLocaleString()}</td></tr>`
    ).join("");

    const v4Headline = `<b>${v4.totalIps.toLocaleString()}</b> IPs (<b>${v4.totalCidrs.toLocaleString()}</b> CIDRs) across <b>${v4.unique16s.toLocaleString()}</b> /16s (≥/16) and <b>${v4.unique24s.toLocaleString()}</b> /24s (≥/24)${v4.broadLt16 ? ` plus <b>${v4.broadLt16.toLocaleString()}</b> supernet${v4.broadLt16 === 1 ? "" : "s"} (&lt;/16)` : ""}. <b>${v4.broadLt24.toLocaleString()}</b> broad CIDRs (&lt;/24)${v4.frag24Count ? ` · <b>${v4.frag24Count.toLocaleString()}</b> fragmented /24s with multiple sub-CIDRs.` : "."}`;
    const v6Headline = `<b>${v6.totalCidrs.toLocaleString()}</b> IPv6 CIDRs across <b>${v6.unique32s.toLocaleString()}</b> /32s (≥/32) and <b>${v6.unique48s.toLocaleString()}</b> /48s (≥/48; avg ${v6.meanEntriesPer48} entries/48)${v6.broadLt32 ? ` plus <b>${v6.broadLt32.toLocaleString()}</b> broad prefix${v6.broadLt32 === 1 ? "" : "es"} (&lt;/32)` : ""}.`;

    el.innerHTML = `
      <div class="group-label" style="margin-bottom:6px;">1. Prefix Length Distribution</div>
      <div class="muted-xs" style="margin-bottom:4px;"><b>IPv4</b> (${v4.prefixDist.length} prefix sizes)</div>
      ${v4PrefChips ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:8px;">${v4PrefChips}</div>` : `<div class="muted-sm" style="margin-bottom:8px;">No IPv4 prefixes in this country file.</div>`}
      ${v4.totalCidrs ? `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:10px;">
        <table><thead><tr><th>IPv4 Block Tier</th><th>CIDRs</th><th>IPv4 IPs</th><th>Share</th></tr></thead><tbody>${bRows}</tbody></table>
      </div>` : ""}
      <div class="muted-xs" style="margin-bottom:4px;"><b>IPv6</b> (${v6.prefixDist.length} prefix sizes)</div>
      ${v6PrefChips ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:14px;">${v6PrefChips}</div>` : `<div class="muted-sm" style="margin-bottom:14px;">No IPv6 prefixes in this country file.</div>`}

      <div class="group-label" style="margin-bottom:6px;">2. IPv4 Prefix Clustering &amp; Block Density</div>
      <div class="muted-xs" style="margin-bottom:8px;">${v4Headline}</div>
      ${v4LargestRows ? `<div class="muted-xs" style="margin-bottom:4px;"><b>Largest Single IPv4 CIDRs</b></div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:200px;overflow-y:auto;margin-bottom:10px;">
        <table><thead><tr><th>CIDR Block</th><th>IPv4 IPs</th><th>Share of ${escHtml(cc)}</th></tr></thead><tbody>${v4LargestRows}</tbody></table>
      </div>` : ""}
      ${v4Top16Rows ? `<div class="muted-xs" style="margin-bottom:4px;"><b>Top /16 Aggregates (≥/16)</b></div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:210px;overflow-y:auto;margin-bottom:10px;">
        <table><thead><tr><th>/16 Prefix</th><th>IPv4 IPs</th><th>CIDRs</th><th>Share</th></tr></thead><tbody>${v4Top16Rows}</tbody></table>
      </div>` : ""}
      ${v4Frag24Rows ? `<div class="muted-xs" style="margin-bottom:4px;"><b>Most Fragmented /24s</b> (${v4.frag24Count.toLocaleString()} total with &gt;1 sub-CIDR)</div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:200px;overflow-y:auto;margin-bottom:14px;">
        <table><thead><tr><th>/24 Block</th><th>Sub-CIDRs</th><th>IPv4 IPs</th></tr></thead><tbody>${v4Frag24Rows}</tbody></table>
      </div>` : ""}

      <div class="group-label" style="margin-bottom:6px;">3. IPv6 Prefix Clustering (/32 &amp; /48)</div>
      <div class="muted-xs" style="margin-bottom:8px;">${v6Headline}</div>
      ${v6LargestRows ? `<div class="muted-xs" style="margin-bottom:4px;"><b>Broadest IPv6 Prefixes</b></div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:190px;overflow-y:auto;margin-bottom:10px;">
        <table><thead><tr><th>IPv6 CIDR</th><th>Prefix</th></tr></thead><tbody>${v6LargestRows}</tbody></table>
      </div>` : ""}
      ${v6Top32Rows ? `<div class="muted-xs" style="margin-bottom:4px;"><b>Top /32 Prefixes by Entry Count (≥/32)</b></div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:210px;overflow-y:auto;margin-bottom:10px;">
        <table><thead><tr><th>/32 Prefix</th><th>Entries</th><th>Share</th></tr></thead><tbody>${v6Top32Rows}</tbody></table>
      </div>` : ""}
      ${v6Top48Rows ? `<div class="muted-xs" style="margin-bottom:4px;"><b>Most Fragmented /48s</b> (${v6.frag48Count.toLocaleString()} total with &gt;1 sub-CIDR)</div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:190px;overflow-y:auto;margin-bottom:14px;">
        <table><thead><tr><th>/48 Prefix</th><th>Entries</th></tr></thead><tbody>${v6Top48Rows}</tbody></table>
      </div>` : ""}
      ${(() => {
        const pre = preDoc?.countries && hasOwn(preDoc.countries, cc) ? preDoc.countries[cc] : null;
        if (!pre) return "";
        const ov = Array.isArray(pre.cross_list_overlap) ? pre.cross_list_overlap : [];
        const ovHtml = ov.length
          ? `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:220px;overflow-y:auto;margin-bottom:14px;">
              <table><thead><tr><th>Published List</th><th>Overlap IPv4s</th><th>Share of ${escHtml(cc)}</th></tr></thead>
              <tbody>${ov.map(r => `<tr class="click-row" data-action="list-analysis" data-key="${escHtml(r.list)}" tabindex="0" role="button"><td class="mono">${escHtml(META_INFO[r.list]?.label || r.list)} <span class="muted-xs">(${escHtml(r.list)})</span></td><td class="mono">${Number(r.overlap_ips || 0).toLocaleString()}</td><td class="mono">${Number(r.share_pct || 0).toFixed(3)}%</td></tr>`).join("")}</tbody></table>
            </div>`
          : `<div class="muted-sm" style="margin-bottom:14px;padding:8px 10px;border:1px solid var(--good-border);background:var(--good-soft);border-radius:6px;">0 IPv4 overlaps with published threat, VPN, bot, or datacenter lists.</div>`;
        const clsLabels = {
          broadband_isp: ["Broadband / Consumer ISP", "var(--link)"],
          mobile: ["Mobile / Cellular (CGNAT Risk)", "var(--warn)"],
          hosting: ["Hosting / Cloud / VPS", "var(--bad)"],
          edu_gov_enterprise: ["Education / Gov / Enterprise", "var(--good)"],
          other: ["Other / Unclassified ASN", "var(--accent, var(--link))"],
          unmatched: ["Unannounced / Unmatched", "var(--muted)"],
        };
        const clsMap = pre.asn_classes || null;
        let clsHtml = `<div class="muted-sm" style="margin-bottom:14px;">DB-IP Lite network class breakdown populates automatically on the next CI refresh.</div>`;
        if (clsMap && Object.keys(clsMap).length) {
          const segs = Object.entries(clsLabels).map(([k, [lbl, col]]) => ({ k, lbl, col, ...(clsMap[k] || { ips: 0, pct: 0 }) })).filter(x => x.ips > 0);
          const bar = segs.map(s => `<div style="width:${Math.max(0, Math.min(100, Number(s.pct) || 0))}%;background:${s.col};height:10px;" title="${escHtml(s.lbl)}: ${s.pct}%"></div>`).join("");
          const cRows = segs.map(s => `<tr><td><i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${s.col};margin-right:6px;"></i><b>${escHtml(s.lbl)}</b></td><td class="mono">${Number(s.ips).toLocaleString()}</td><td class="mono">${Number(s.pct).toFixed(2)}%</td></tr>`).join("");
          const tAsns = (pre.top_asns || []).map(a => {
            const clsTxt = Object.prototype.hasOwnProperty.call(clsLabels, a.cls) ? clsLabels[a.cls][0] : (a.cls || "—");
            return `<tr><td class="mono"><button type="button" class="asn-link" data-action="lookup-asn" data-asn="AS${escHtml(a.asn)}">AS${escHtml(a.asn)}</button></td><td class="wrap-sub">${escHtml(a.org || "—")}</td><td class="mono">${Number(a.ips || 0).toLocaleString()}</td><td class="muted-xs">${escHtml(clsTxt)}</td></tr>`;
          }).join("");
          clsHtml = `<div style="display:flex;overflow:hidden;border-radius:4px;border:1px solid var(--border);margin-bottom:8px;">${bar}</div>
            <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:10px;">
              <table><thead><tr><th>Network Class</th><th>IPv4 IPs</th><th>Share</th></tr></thead><tbody>${cRows}</tbody></table>
            </div>
            ${tAsns ? `<div class="muted-xs" style="margin-bottom:4px;"><b>Top ASNs in ${escHtml(name)}</b></div>
            <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:14px;">
              <table><thead><tr><th>ASN</th><th>Organization</th><th>IPv4 IPs</th><th>Class</th></tr></thead><tbody>${tAsns}</tbody></table>
            </div>` : ""}`;
        }
        return `<div class="group-label" style="margin-bottom:6px;">4. Cross-List Overlap Check (IPv4)${renderHelpTip("tip-modal-country-overlap", "Help for country cross-list overlap", `Shows how much of this country's registered IPv4 space overlaps each published threat, VPN, bot, or datacenter feed. Click any row to open that list's deep analysis.`)}</div>${ovHtml}<div class="group-label" style="margin-bottom:6px;">5. Network Class Breakdown &amp; Top ASNs (DB-IP Lite)</div>${clsHtml}`;
      })()}
    `;
    if (typeof initHelpTooltips === "function") initHelpTooltips(el);
  }).catch(err => {
    if (seq !== MODAL_RENDER_SEQ) return;
    const el = document.getElementById("country-anl-list-wrap");
    if (el) el.textContent = `Could not analyze ${v4File} / ${v6File} (${err.message}).`;
  });
}

function showVpnAnalysisModal() {
  openDetailModal(
    "VPN Fleet & Hosting Analysis",
    "Loading DB-IP enriched lists/vpn_intel/all_hosts.csv…",
    `<span class="tag tag-neutral">VPN ANALYSIS</span>`,
    `<div class="muted" style="padding:12px 0;">Computing ASN, country, shared-IP, and per-provider breakdowns across all VPN hosts…</div>`
  );
  const seq = MODAL_RENDER_SEQ;
  setModalDeepLink({ modal: "vpn-analysis" });

  loadVpnHostsAnalytics().then(anl => {
    if (seq !== MODAL_RENDER_SEQ) return;
    const t = anl.totals;
    const bodyEl = document.getElementById("sources-modal-body");
    const subEl = document.getElementById("sources-modal-sub");
    if (!bodyEl) return;
    if (subEl) subEl.textContent = `${t.providers} providers · ${t.hosts.toLocaleString()} hosts · ${t.uniqueV4.toLocaleString()} IPv4 / ${t.uniqueV6.toLocaleString()} IPv6`;

    const kpis = `<div class="anl-kpi-grid">
      <div class="anl-kpi"><div class="anl-kpi-lbl">Providers</div><div class="anl-kpi-val">${t.providers}</div><div class="anl-kpi-sub">${t.hostsResolved.toLocaleString()}/${t.hosts.toLocaleString()} hosts live</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Unique IPv4</div><div class="anl-kpi-val">${t.uniqueV4.toLocaleString()}</div><div class="anl-kpi-sub">${t.uniqueV4 ? (t.inUltV4 / t.uniqueV4 * 100).toFixed(1) : "0"}% in ultimate_vpn</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Unique IPv6</div><div class="anl-kpi-val">${t.uniqueV6.toLocaleString()}</div><div class="anl-kpi-sub">${t.uniqueV6 ? (t.inUltV6 / t.uniqueV6 * 100).toFixed(1) : "0"}% in ultimate_vpn</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Hosting ASNs</div><div class="anl-kpi-val">${t.asns.toLocaleString()}</div><div class="anl-kpi-sub">DB-IP Lite</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Countries</div><div class="anl-kpi-val">${t.countries}</div><div class="anl-kpi-sub">Registered GeoIP</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Shared IPs</div><div class="anl-kpi-val">${t.sharedIps.toLocaleString()}</div><div class="anl-kpi-sub">2+ VPN providers</div></div>
    </div>`;

    const maxAsn = anl.topAsns[0]?.ips || 1;
    const asnRows = anl.topAsns.slice(0, 15).map(a => `<tr>
      <td class="mono"><button type="button" class="asn-link" data-action="lookup-asn" data-asn="${escHtml(a.asn)}">${escHtml(a.asn)}</button></td>
      <td class="wrap-sub">${escHtml(a.org || "—")}</td>
      <td class="mono">${a.ips.toLocaleString()}</td>
      <td class="anl-bar-cell"><div class="bar-track"><div class="bar-val" style="width:${Math.max(2, Math.round(a.ips / maxAsn * 100))}%"></div></div><span class="mono muted-xs">${a.pct}%</span></td>
      <td class="mono">${a.providers}</td>
    </tr>`).join("");

    const maxCc = anl.topCountries[0]?.ips || 1;
    const ccRows = anl.topCountries.slice(0, 15).map(c => `<tr>
      <td><button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(c.code)}"><b>${escHtml(countryDisplayName(c.code))}</b></button> <span class="mono muted-xs">${escHtml(c.code)}</span></td>
      <td class="mono">${c.v4.toLocaleString()}</td>
      <td class="mono">${c.v6.toLocaleString()}</td>
      <td class="anl-bar-cell"><div class="bar-track"><div class="bar-val" style="width:${Math.max(2, Math.round(c.ips / maxCc * 100))}%"></div></div><span class="mono muted-xs">${c.pct}%</span></td>
      <td class="mono">${c.providers}</td>
    </tr>`).join("");

    const sharedRows = anl.sharedIps.slice(0, 30).map(s => `<tr>
      <td class="mono"><b>${escHtml(s.ip)}</b></td>
      <td class="wrap-sub">${s.providers.map(p => `<button type="button" class="asn-link" data-action="vpn-provider-analysis" data-prov="${escHtml(p)}">${escHtml(p)}</button>`).join(", ")}</td>
      <td class="mono">${s.asn ? `<button type="button" class="asn-link" data-action="lookup-asn" data-asn="${escHtml(s.asn)}">${escHtml(s.asn)}</button>` : "—"}</td>
      <td class="mono">${s.country ? `<button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(s.country)}">${escHtml(s.country)}</button>` : "—"}</td>
      <td class="cell-actions"><button type="button" class="btn btn-xs" data-action="lookup-modal" data-ip="${escHtml(s.ip)}">Check IP</button></td>
    </tr>`).join("");

    const provRows = anl.providersList.map(p => {
      const topA = p.topAsns[0];
      const topC = p.topCountries[0];
      return `<tr>
        <td><button type="button" class="asn-link" data-action="vpn-provider-analysis" data-prov="${escHtml(p.prov)}"><b>${escHtml(p.prov)}</b></button></td>
        <td class="mono">${p.hostsResolved}/${p.hosts}</td>
        <td class="mono">${p.uniqueV4.toLocaleString()}</td>
        <td class="mono">${p.uniqueV6.toLocaleString()}</td>
        <td class="mono muted-xs">${topA ? `${escHtml(topA.asn)}` : "—"}</td>
        <td class="mono muted-xs">${topC ? `<button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(topC.code)}">${escHtml(topC.code)}</button>` : "—"}</td>
        <td class="mono">${p.sharedCount || "—"}</td>
      </tr>`;
    }).join("");

    bodyEl.innerHTML = `<div class="vpn-dl-bar">
        <a class="btn btn-primary btn-xs btn-link-xs" href="./lists/vpn_intel/all_hosts.csv" download="all_hosts.csv">Download all_hosts.csv</a>
        <a class="btn btn-xs btn-link-xs" href="./lists/vpn_intel/providers/index.json" target="_blank" rel="noopener noreferrer">View index.json ↗</a>
        <button type="button" class="btn btn-xs" data-action="vpn-hosts-browser">Browse All Hosts &amp; IPs</button>
      </div>
      <div class="modal-explain">Computed client-side from DB-IP Lite enriched <a href="./lists/vpn_intel/all_hosts.csv" target="_blank" rel="noopener noreferrer">all_hosts.csv ↗</a>. Click any provider, ASN, or country to drill into its analysis.</div>
      ${kpis}
      <div class="group-label" style="margin:12px 0 6px;">1. Top 15 Hosting ASNs Across All VPNs</div>
      <div tabindex="0" role="region" aria-label="Top hosting ASNs across VPN providers" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table><thead><tr><th>ASN</th><th>Organization</th><th>Unique IPs</th><th>Share</th><th>VPNs</th></tr></thead><tbody>${asnRows}</tbody></table>
      </div>
      <div class="group-label" style="margin:14px 0 6px;">2. Top 15 Registered Countries Across All VPNs</div>
      <div tabindex="0" role="region" aria-label="Top countries across VPN providers" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table><thead><tr><th>Country</th><th>IPv4</th><th>IPv6</th><th>Share</th><th>VPNs</th></tr></thead><tbody>${ccRows}</tbody></table>
      </div>
      ${sharedRows ? `<div class="group-label" style="margin:14px 0 6px;">3. Shared IPs Across Multiple VPN Providers (${t.sharedIps.toLocaleString()} total, showing top ${Math.min(30, anl.sharedIps.length)})${renderHelpTip("tip-modal-vpn-fleet-shared", "Help for shared VPN IPs across providers", `Commercial VPN brands often rent servers from the same bare-metal hosting providers (e.g. Datacamp, M247), causing IPs to appear under multiple VPN provider host inventories.`)}</div>
      <div tabindex="0" role="region" aria-label="IPs shared by multiple VPN providers" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table><thead><tr><th>IP</th><th>Providers</th><th>ASN</th><th>CC</th><th>Lookup</th></tr></thead><tbody>${sharedRows}</tbody></table>
      </div>` : ""}
      <div class="group-label" style="margin:14px 0 6px;">${sharedRows ? "4" : "3"}. All ${anl.providersList.length} Providers Breakdown</div>
      <div tabindex="0" role="region" aria-label="All VPN providers breakdown" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table><thead><tr><th>Provider</th><th>Hosts</th><th>IPv4</th><th>IPv6</th><th>Top ASN</th><th>Top CC</th><th>Shared</th></tr></thead><tbody>${provRows}</tbody></table>
      </div>`;
    if (typeof initHelpTooltips === "function") initHelpTooltips(bodyEl);
  }).catch(err => {
    if (seq !== MODAL_RENDER_SEQ) return;
    const bodyEl = document.getElementById("sources-modal-body");
    if (bodyEl) bodyEl.innerHTML = `<div class="muted">Could not load <code>lists/vpn_intel/all_hosts.csv</code> (${escHtml(err.message)}).</div>`;
  });
}

function showCountriesAnalysisModal() {
  if (!COUNTRY_LISTS_DOC || !Array.isArray(COUNTRY_LISTS_DOC.countries) || !COUNTRY_LISTS_DOC.countries.length) return;
  const countries = COUNTRY_LISTS_DOC.countries.map(c => ({
    ...c,
    _name: countryDisplayName(c.code),
    _avg: c.ipv4_entries ? c.ipv4_ips / c.ipv4_entries : 0,
  }));
  const t = COUNTRY_LISTS_DOC.totals || {};
  const totalV4Ips = Number(t.ipv4_ips) || countries.reduce((s, c) => s + (Number(c.ipv4_ips) || 0), 0);
  const totalV4Entries = Number(t.ipv4_entries) || countries.reduce((s, c) => s + (Number(c.ipv4_entries) || 0), 0);
  const totalV6Entries = Number(t.ipv6_entries) || countries.reduce((s, c) => s + (Number(c.ipv6_entries) || 0), 0);
  const pctOfGlobalV4 = (totalV4Ips / 4294967296 * 100).toFixed(1);

  const byV4 = [...countries].sort((a, b) => (Number(b.ipv4_ips) || 0) - (Number(a.ipv4_ips) || 0));
  const byV6 = [...countries].sort((a, b) => (Number(b.ipv6_entries) || 0) - (Number(a.ipv6_entries) || 0));
  const fragPool = countries.filter(c => (Number(c.ipv4_entries) || 0) >= 100);
  const mostFrag = [...fragPool].sort((a, b) => a._avg - b._avg).slice(0, 12);
  const mostConsol = [...fragPool].sort((a, b) => b._avg - a._avg).slice(0, 12);

  const maxV4 = Number(byV4[0]?.ipv4_ips) || 1;
  const v4Rows = byV4.slice(0, 15).map((c, idx) => {
    const share = totalV4Ips ? (c.ipv4_ips / totalV4Ips * 100).toFixed(1) : "0";
    return `<tr>
      <td class="mono muted-xs">#${idx + 1}</td>
      <td><button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(c.code)}"><b>${escHtml(c._name)}</b></button> <span class="mono muted-xs">${escHtml(c.code)}</span></td>
      <td class="mono">${(Number(c.ipv4_ips) || 0).toLocaleString()}</td>
      <td class="mono">${(Number(c.ipv4_entries) || 0).toLocaleString()}</td>
      <td class="anl-bar-cell"><div class="bar-track"><div class="bar-val" style="width:${Math.max(2, Math.round(c.ipv4_ips / maxV4 * 100))}%"></div></div><span class="mono muted-xs">${share}%</span></td>
    </tr>`;
  }).join("");

  const maxV6 = Number(byV6[0]?.ipv6_entries) || 1;
  const v6Rows = byV6.slice(0, 15).map((c, idx) => {
    const share = totalV6Entries ? (c.ipv6_entries / totalV6Entries * 100).toFixed(1) : "0";
    return `<tr>
      <td class="mono muted-xs">#${idx + 1}</td>
      <td><button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(c.code)}"><b>${escHtml(c._name)}</b></button> <span class="mono muted-xs">${escHtml(c.code)}</span></td>
      <td class="mono">${(Number(c.ipv6_entries) || 0).toLocaleString()}</td>
      <td class="anl-bar-cell"><div class="bar-track"><div class="bar-val" style="width:${Math.max(2, Math.round(c.ipv6_entries / maxV6 * 100))}%"></div></div><span class="mono muted-xs">${share}%</span></td>
    </tr>`;
  }).join("");

  const fragRows = mostFrag.map(c => `<tr>
    <td><button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(c.code)}">${escHtml(c._name)}</button> <span class="mono muted-xs">${escHtml(c.code)}</span></td>
    <td class="mono">${(Number(c.ipv4_entries) || 0).toLocaleString()}</td>
    <td class="mono">${Math.round(c._avg).toLocaleString()}</td>
  </tr>`).join("");

  const consolRows = mostConsol.map(c => `<tr>
    <td><button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(c.code)}">${escHtml(c._name)}</button> <span class="mono muted-xs">${escHtml(c.code)}</span></td>
    <td class="mono">${(Number(c.ipv4_entries) || 0).toLocaleString()}</td>
    <td class="mono">${Math.round(c._avg).toLocaleString()}</td>
  </tr>`).join("");

  const sumIps = (arr) => arr.reduce((s, c) => s + (Number(c.ipv4_ips) || 0), 0);
  const top10Ips = sumIps(byV4.slice(0, 10));
  const next15Ips = sumIps(byV4.slice(10, 25));
  const next75Ips = sumIps(byV4.slice(25, 100));
  const restIps = Math.max(0, totalV4Ips - top10Ips - next15Ips - next75Ips);
  const pctOf = (n) => totalV4Ips ? +(n / totalV4Ips * 100).toFixed(1) : 0;
  const concSegs = [
    { label: "Top 10", ips: top10Ips, pct: pctOf(top10Ips), color: "var(--link)" },
    { label: "Rank 11–25", ips: next15Ips, pct: pctOf(next15Ips), color: "var(--warn)" },
    { label: "Rank 26–100", ips: next75Ips, pct: pctOf(next75Ips), color: "var(--good)" },
    { label: "Remaining", ips: restIps, pct: pctOf(restIps), color: "var(--muted)" },
  ];
  const concBar = concSegs.filter(s => s.pct > 0).map(s =>
    `<div style="width:${s.pct}%;background:${s.color};height:10px;" title="${escHtml(s.label)}: ${s.pct}%"></div>`
  ).join("");
  const tiers = [
    { label: "≥100M IPv4 IPs", min: 1e8, max: Infinity },
    { label: "10M – 100M", min: 1e7, max: 1e8 },
    { label: "1M – 10M", min: 1e6, max: 1e7 },
    { label: "100k – 1M", min: 1e5, max: 1e6 },
    { label: "10k – 100k", min: 1e4, max: 1e5 },
    { label: "<10k IPv4 IPs", min: 0, max: 1e4 },
  ].map(tr => {
    const grp = countries.filter(c => { const n = Number(c.ipv4_ips) || 0; return n >= tr.min && n < tr.max; });
    const ips = sumIps(grp);
    return `<tr><td><b>${escHtml(tr.label)}</b></td><td class="mono">${grp.length}</td><td class="mono">${fmtCompactCount(ips)}</td><td class="mono muted-xs">${pctOf(ips)}%</td></tr>`;
  }).join("");
  const v6ActiveCount = countries.filter(c => (Number(c.ipv6_entries) || 0) > 0).length;
  const v4ActiveCount = countries.filter(c => (Number(c.ipv4_entries) || 0) > 0).length;

  const body = `<div class="vpn-dl-bar">
      <a class="btn btn-primary btn-xs btn-link-xs" href="./lists/countries/index.json" target="_blank" rel="noopener noreferrer">View index.json ↗</a>
      <a class="btn btn-xs btn-link-xs" href="./lists/countries/index.json" download="index.json">Download index.json</a>
      <button type="button" class="btn btn-xs" data-action="countries-show-more" data-offset="23">Browse All Countries</button>
    </div>
    <div class="modal-explain">Global IPv4 &amp; IPv6 CIDR list analysis across <b>${countries.length}</b> ISO-2 countries from DB-IP Lite${COUNTRY_LISTS_DOC.dbip_vintage ? ` (<code>${escHtml(COUNTRY_LISTS_DOC.dbip_vintage)}</code>)` : ""}. Click any country to inspect its prefix distribution, /16 &amp; /24 clustering, IPv6 /32 &amp; /48 prefixes, and peer comparison. IP geolocation by <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">DB-IP</a> (<a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer">CC BY 4.0</a>).</div>
    <div class="anl-kpi-grid">
      <div class="anl-kpi"><div class="anl-kpi-lbl">Countries</div><div class="anl-kpi-val">${countries.length}</div><div class="anl-kpi-sub">${v4ActiveCount} v4 · ${v6ActiveCount} v6</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">IPv4 Space</div><div class="anl-kpi-val">${fmtCompactCount(totalV4Ips)}</div><div class="anl-kpi-sub">${pctOfGlobalV4}% of 2^32</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">IPv4 CIDRs</div><div class="anl-kpi-val">${totalV4Entries.toLocaleString()}</div><div class="anl-kpi-sub">Avg ${Math.round(totalV4Ips / (totalV4Entries || 1)).toLocaleString()} IPs/CIDR</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">IPv6 CIDRs</div><div class="anl-kpi-val">${totalV6Entries.toLocaleString()}</div><div class="anl-kpi-sub">Collapsed prefixes</div></div>
      <div class="anl-kpi"><div class="anl-kpi-lbl">Top-10 Share</div><div class="anl-kpi-val">${pctOf(top10Ips)}%</div><div class="anl-kpi-sub">Of allocated IPv4</div></div>
    </div>
    <div class="group-label" style="margin:12px 0 6px;">1. Allocation Concentration &amp; Size Tiers (IPv4)</div>
    <div style="display:flex;overflow:hidden;border-radius:4px;border:1px solid var(--border);margin-bottom:6px;">${concBar}</div>
    <div class="muted-xs" style="margin-bottom:8px;">${concSegs.map(s => `<i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${s.color};margin-right:4px;"></i><b>${escHtml(s.label)}</b>: ${s.pct}%`).join(" · ")}</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:14px;">
      <table><thead><tr><th>Country Size Tier</th><th>Countries</th><th>IPv4 Space</th><th>Share</th></tr></thead><tbody>${tiers}</tbody></table>
    </div>
    <div class="group-label" style="margin:12px 0 6px;">2. Top 15 Countries by IPv4 Address Space</div>
    <div tabindex="0" role="region" aria-label="Top countries by IPv4 address space" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table><thead><tr><th>Rank</th><th>Country</th><th>IPv4 IPs</th><th>CIDRs</th><th>Share</th></tr></thead><tbody>${v4Rows}</tbody></table>
    </div>
    <div class="group-label" style="margin:14px 0 6px;">3. Top 15 Countries by IPv6 CIDR Entries</div>
    <div tabindex="0" role="region" aria-label="Top countries by IPv6 CIDR entries" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table><thead><tr><th>Rank</th><th>Country</th><th>IPv6 CIDRs</th><th>Share</th></tr></thead><tbody>${v6Rows}</tbody></table>
    </div>
    <div class="group-label" style="margin:14px 0 6px;">4. Fragmentation &amp; Contiguity (≥100 IPv4 CIDRs)${renderHelpTip("tip-modal-country-frag", "Help for fragmentation and contiguity", `Measures <b>average IPv4 addresses per collapsed CIDR</b>. Lower values mean fragmented small prefixes (heavier firewall tables per IP); higher values mean large contiguous RIR allocations.`)}</div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;">
      <div>
        <div class="muted-xs" style="margin-bottom:4px;"><b>Most Fragmented</b> (smallest avg IPs/CIDR)</div>
        <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
          <table><thead><tr><th>Country</th><th>CIDRs</th><th>Avg IPs/CIDR</th></tr></thead><tbody>${fragRows}</tbody></table>
        </div>
      </div>
      <div>
        <div class="muted-xs" style="margin-bottom:4px;"><b>Most Consolidated</b> (largest avg IPs/CIDR)</div>
        <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
          <table><thead><tr><th>Country</th><th>CIDRs</th><th>Avg IPs/CIDR</th></tr></thead><tbody>${consolRows}</tbody></table>
        </div>
      </div>
    </div>`;

  openDetailModal(
    "Country GeoIP Allocation Analysis",
    `${countries.length} countries · ${fmtCompactCount(totalV4Ips)} IPv4 IPs (${pctOfGlobalV4}% of global space) · ${totalV6Entries.toLocaleString()} IPv6 CIDRs`,
    `<span class="tag tag-neutral">COUNTRY ANALYSIS</span>`,
    body
  );
  setModalDeepLink({ modal: "countries-analysis" });
}

let COUNTRY_LISTS_DOC = null;
let PENDING_COUNTRY_LINK = null;
const COUNTRY_NAMES_FMT = (typeof Intl !== "undefined" && typeof Intl.DisplayNames === "function")
  ? (() => { try { return new Intl.DisplayNames(["en"], { type: "region" }); } catch (_) { return null; } })()
  : null;

function countryDisplayName(code) {
  const cc = String(code || "").toUpperCase();
  if (COUNTRY_NAMES_FMT && /^[A-Z]{2}$/.test(cc)) {
    try { return COUNTRY_NAMES_FMT.of(cc) || cc; } catch (_) { return cc; }
  }
  return cc;
}

function getSortedCountries(sortBy = "ipv4_ips") {
  const list = (COUNTRY_LISTS_DOC?.countries || []).map(c => ({
    ...c,
    _name: countryDisplayName(c.code),
  }));
  list.sort((a, b) => {
    if (sortBy === "name") return a._name.localeCompare(b._name);
    return (Number(b[sortBy]) || 0) - (Number(a[sortBy]) || 0) || a._name.localeCompare(b._name);
  });
  return list;
}

function _renderCountryRow(c, sortBy = "ipv4_ips") {
  const v4e = (Number(c.ipv4_entries) || 0).toLocaleString();
  const v6e = (Number(c.ipv6_entries) || 0).toLocaleString();
  const v4i = fmtCompactCount(Number(c.ipv4_ips) || 0);
  const metric = sortBy === "ipv6_entries"
    ? `${v6e} v6`
    : (sortBy === "ipv4_entries" ? `${v4e} v4` : `${v4i} IPs`);
  return `<div class="country-row">
    <button type="button" class="country-name" data-action="country-detail" data-cc="${escHtml(c.code)}" title="Inspect &amp; download ${escHtml(c._name)} (${escHtml(c.code)}) GeoIP lists">${escHtml(c._name)}</button>
    <span class="mono country-code">${escHtml(c.code)}</span>
    <span class="mono country-metric" title="${escHtml(`${v4e} IPv4 CIDRs · ${v6e} IPv6 CIDRs`)}">${escHtml(metric)}</span>
  </div>`;
}

function fmtCompactCount(n) {
  if (n >= 1e9) return `${(n / 1e9).toFixed(1)}B`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}K`;
  return String(n);
}

function showCountryModal(code) {
  if (!COUNTRY_LISTS_DOC || !Array.isArray(COUNTRY_LISTS_DOC.countries)) return;
  const cc = String(code || "").toUpperCase();
  const c = COUNTRY_LISTS_DOC.countries.find(x => x.code === cc);
  if (!c) return;
  const name = countryDisplayName(cc);
  const slug = /^[a-z0-9_-]+$/i.test(String(c.slug || "")) ? c.slug : cc.toLowerCase();
  const safeCountryPath = (p, fallback) => /^lists\/countries\/[a-z0-9_-]+_ipv[46]\.txt$/i.test(String(p || "")) ? String(p) : fallback;
  const v4File = safeCountryPath(c.ipv4_file, `lists/countries/${slug}_ipv4.txt`);
  const v6File = safeCountryPath(c.ipv6_file, `lists/countries/${slug}_ipv6.txt`);
  const curlV4 = `curl -fsSL ${PAGES_BASE}/${v4File.replace(/^lists\//, "")} -o ${slug}_ipv4.txt`;
  const curlV6 = `curl -fsSL ${PAGES_BASE}/${v6File.replace(/^lists\//, "")} -o ${slug}_ipv6.txt`;

  const byV4Rank = [...COUNTRY_LISTS_DOC.countries].sort((a, b) => (Number(b.ipv4_ips) || 0) - (Number(a.ipv4_ips) || 0));
  const byV6Rank = [...COUNTRY_LISTS_DOC.countries].sort((a, b) => (Number(b.ipv6_entries) || 0) - (Number(a.ipv6_entries) || 0));
  const rankV4 = byV4Rank.findIndex(x => x.code === cc) + 1;
  const rankV6 = byV6Rank.findIndex(x => x.code === cc) + 1;
  const totalV4Ips = Number(COUNTRY_LISTS_DOC.totals?.ipv4_ips) || byV4Rank.reduce((s, x) => s + (Number(x.ipv4_ips) || 0), 0);
  const shareV4 = totalV4Ips ? ((Number(c.ipv4_ips) || 0) / totalV4Ips * 100).toFixed(2) : "0.00";
  const avgPerCidr = c.ipv4_entries ? Math.round((Number(c.ipv4_ips) || 0) / c.ipv4_entries) : 0;

  const body = `<div class="vpn-dl-bar">
    <a class="btn btn-primary btn-xs btn-link-xs" href="./${escHtml(v4File)}" target="_blank" rel="noopener noreferrer">View IPv4 ↗</a>
    <a class="btn btn-xs btn-link-xs" href="./${escHtml(v6File)}" target="_blank" rel="noopener noreferrer">View IPv6 ↗</a>
    <button type="button" class="btn btn-xs" data-action="builder-quick-op" data-op="add" data-key="country:${escHtml(cc)}" title="Include ${escHtml(name)} in List Builder">+ Builder</button>
    <button type="button" class="btn btn-xs btn-int" data-action="builder-quick-op" data-op="int" data-key="country:${escHtml(cc)}" title="Intersect List Builder with ${escHtml(name)}">∩ Int</button>
    <button type="button" class="btn btn-xs btn-sub" data-action="builder-quick-op" data-op="sub" data-key="country:${escHtml(cc)}" title="Subtract ${escHtml(name)} from List Builder">− Sub</button>
    <a class="btn btn-xs btn-link-xs" href="./${escHtml(v4File)}" download="${escHtml(slug)}_ipv4.txt">Download IPv4 .txt</a>
    <a class="btn btn-xs btn-link-xs" href="./${escHtml(v6File)}" download="${escHtml(slug)}_ipv6.txt">Download IPv6 .txt</a>
    <button type="button" class="btn btn-xs" data-copy="${escHtml(curlV4)}">Copy curl IPv4</button>
    <button type="button" class="btn btn-xs" data-copy="${escHtml(curlV6)}">Copy curl IPv6</button>
    <button type="button" class="btn btn-xs" data-action="country-analysis" data-cc="${escHtml(cc)}">Analysis</button>
    <button type="button" class="btn btn-xs" data-action="countries-show-more" data-offset="23">Browse All Countries</button>
  </div>
  <div class="modal-explain">Collapsed, bogon-stripped GeoIP CIDR lists for <b>${escHtml(name)}</b> (<code>${escHtml(cc)}</code>) from DB-IP Lite${COUNTRY_LISTS_DOC.dbip_vintage ? ` (<code>${escHtml(COUNTRY_LISTS_DOC.dbip_vintage)}</code>)` : ""}. IP geolocation by <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">DB-IP</a> (<a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer">CC BY 4.0</a>).</div>
  <div class="anl-kpi-grid">
    <div class="anl-kpi"><div class="anl-kpi-lbl">Global IPv4 Rank</div><div class="anl-kpi-val">#${rankV4 || "—"}</div><div class="anl-kpi-sub">${shareV4}% of allocated IPv4</div></div>
    <div class="anl-kpi"><div class="anl-kpi-lbl">Global IPv6 Rank</div><div class="anl-kpi-val">#${rankV6 || "—"}</div><div class="anl-kpi-sub">${(Number(c.ipv6_entries) || 0).toLocaleString()} CIDRs</div></div>
    <div class="anl-kpi"><div class="anl-kpi-lbl">Avg IPs / CIDR</div><div class="anl-kpi-val">${avgPerCidr.toLocaleString()}</div><div class="anl-kpi-sub">IPv4 contiguity</div></div>
  </div>
  <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
    <table>
      <thead><tr><th>Family</th><th>CIDR Entries</th><th>Address Space</th><th>Live List</th></tr></thead>
      <tbody>
        <tr><td><b>IPv4</b></td><td class="mono">${(Number(c.ipv4_entries) || 0).toLocaleString()}</td><td class="mono">${(Number(c.ipv4_ips) || 0).toLocaleString()} IPs</td><td class="mono muted-xs"><a href="./${escHtml(v4File)}" target="_blank" rel="noopener noreferrer">${escHtml(v4File)} ↗</a></td></tr>
        <tr><td><b>IPv6</b></td><td class="mono">${(Number(c.ipv6_entries) || 0).toLocaleString()}</td><td class="muted">Collapsed prefixes</td><td class="mono muted-xs"><a href="./${escHtml(v6File)}" target="_blank" rel="noopener noreferrer">${escHtml(v6File)} ↗</a></td></tr>
      </tbody>
    </table>
  </div>`;

  openDetailModal(
    `${name} (${cc}) — Country GeoIP Lists`,
    `${(Number(c.ipv4_entries) || 0).toLocaleString()} IPv4 CIDRs · ${(Number(c.ipv6_entries) || 0).toLocaleString()} IPv6 CIDRs`,
    `<span class="tag tag-neutral">${escHtml(cc)}</span>`,
    body
  );
  setModalDeepLink({ country: cc });
}

function showCountriesMoreModal(offset = 23) {
  if (!COUNTRY_LISTS_DOC || !Array.isArray(COUNTRY_LISTS_DOC.countries) || !COUNTRY_LISTS_DOC.countries.length) return;
  const sortEl = document.getElementById("country-sort");
  let curSort = String(sortEl?.value || "ipv4_ips");
  let showAll = false;
  const total = COUNTRY_LISTS_DOC.countries.length;
  const safeOffset = Math.max(0, Math.min(Number(offset) || 0, total));

  const body = `<div class="modal-explain">Browse all <b>${total}</b> DB-IP Lite country GeoIP lists. Click any country to view counts and download its IPv4 / IPv6 <code>.txt</code> files or copy <code>curl</code> commands.</div>
  <div class="vpn-more-controls">
    <input type="search" id="countries-more-filter" placeholder="Filter countries by name or ISO code…" aria-label="Filter countries" autocomplete="off">
    <select id="countries-more-sort" aria-label="Sort countries in modal" style="padding:5px 8px;font-size:12px;border:1px solid var(--border);border-radius:6px;background:var(--surface);color:var(--text);">
      <option value="ipv4_ips"${curSort === "ipv4_ips" ? " selected" : ""}>IPv4 IPs (high–low)</option>
      <option value="ipv4_entries"${curSort === "ipv4_entries" ? " selected" : ""}>IPv4 CIDRs (high–low)</option>
      <option value="ipv6_entries"${curSort === "ipv6_entries" ? " selected" : ""}>IPv6 CIDRs (high–low)</option>
      <option value="name"${curSort === "name" ? " selected" : ""}>Country (A–Z)</option>
    </select>
    <button type="button" class="btn btn-xs" id="countries-more-toggle" aria-pressed="false">Show all (${total})</button>
  </div>
  <div id="countries-more-grid" class="vpn-more-list"></div>
  <div id="countries-more-empty" class="muted-sm" style="display:none;padding:10px 0;">No countries match that filter.</div>`;

  openDetailModal(
    "More Country GeoIP Lists",
    `${Math.max(0, total - safeOffset)} additional countries beyond the ${safeOffset} shown inline (${total} total)`,
    `<span class="tag tag-neutral">${total} COUNTRIES</span>`,
    body
  );
  setModalDeepLink({ modal: "countries" });

  const grid = document.getElementById("countries-more-grid");
  const empty = document.getElementById("countries-more-empty");
  const inp = document.getElementById("countries-more-filter");
  const msel = document.getElementById("countries-more-sort");
  const toggleBtn = document.getElementById("countries-more-toggle");

  const renderGrid = () => {
    const q = (inp?.value || "").trim().toLowerCase();
    const sorted = getSortedCountries(curSort);
    const rest = sorted.slice(safeOffset);
    const base = (showAll || q) ? sorted : rest;
    const filtered = q ? base.filter(c => c.code.toLowerCase().includes(q) || c._name.toLowerCase().includes(q)) : base;
    if (grid) grid.innerHTML = filtered.map(c => _renderCountryRow(c, curSort)).join("");
    if (empty) empty.style.display = filtered.length === 0 ? "block" : "none";
    if (toggleBtn) {
      toggleBtn.textContent = showAll ? `Show remaining (${rest.length})` : `Show all (${sorted.length})`;
      toggleBtn.setAttribute("aria-pressed", showAll ? "true" : "false");
    }
  };

  inp?.addEventListener("input", renderGrid);
  msel?.addEventListener("change", () => { curSort = msel.value || "ipv4_ips"; renderGrid(); });
  toggleBtn?.addEventListener("click", () => { showAll = !showAll; renderGrid(); });
  renderGrid();
}

function renderCountrySection() {
  const metaEl = document.getElementById("countries-meta");
  const statusEl = document.getElementById("countries-status");
  const gridEl = document.getElementById("countries-grid");
  const searchEl = document.getElementById("country-search");
  const sortEl = document.getElementById("country-sort");
  if (!statusEl || !gridEl) return;
  if (!COUNTRY_LISTS_DOC || !Array.isArray(COUNTRY_LISTS_DOC.countries) || !COUNTRY_LISTS_DOC.countries.length) {
    gridEl.innerHTML = "";
    return;
  }

  const t = COUNTRY_LISTS_DOC.totals || {};
  if (metaEl) {
    metaEl.textContent = `${t.countries || COUNTRY_LISTS_DOC.countries.length} countries${COUNTRY_LISTS_DOC.dbip_vintage ? ` · DB-IP ${COUNTRY_LISTS_DOC.dbip_vintage}` : ""}`;
  }
  const q = String(searchEl?.value || "").trim().toLowerCase();
  const sortBy = String(sortEl?.value || "ipv4_ips");
  const sorted = getSortedCountries(sortBy);
  const filtered = q ? sorted.filter(c => c.code.toLowerCase().includes(q) || c._name.toLowerCase().includes(q)) : sorted;

  if (!filtered.length) {
    gridEl.innerHTML = `<div class="muted-sm" style="grid-column:1 / -1;padding:6px 0;">No countries match &ldquo;${escHtml(searchEl?.value || "")}&rdquo;.</div>`;
    statusEl.textContent = "0 matching countries.";
    return;
  }

  if (!q && filtered.length > 23) {
    const shown = filtered.slice(0, 23);
    const hiddenCount = filtered.length - 23;
    const moreBtn = `<button type="button" class="vpn-show-more" data-action="countries-show-more" data-offset="23" title="View the remaining ${hiddenCount} countries">
      <span>Show more (+${hiddenCount})</span>
      <span class="mono">${filtered.length} total ↗</span>
    </button>`;
    gridEl.innerHTML = shown.map(c => _renderCountryRow(c, sortBy)).join("") + moreBtn;
    statusEl.innerHTML = `Top 23 of <b>${filtered.length}</b> countries (click any row to download IPv4/IPv6 <code>.txt</code> · <b>${(t.ipv4_entries || 0).toLocaleString()}</b> v4 CIDRs, <b>${(t.ipv6_entries || 0).toLocaleString()}</b> v6 CIDRs total).`;
  } else {
    gridEl.innerHTML = filtered.map(c => _renderCountryRow(c, sortBy)).join("");
    statusEl.innerHTML = `Showing <b>${filtered.length}</b> ${q ? "matching " : ""}countr${filtered.length === 1 ? "y" : "ies"} (click any row to download IPv4/IPv6 <code>.txt</code>).`;
  }
}

function loadCountryLists() {
  const statusEl = document.getElementById("countries-status");
  const copyIdxBtn = document.getElementById("countries-copy-index-curl");
  if (copyIdxBtn && !copyIdxBtn.dataset.bound) {
    copyIdxBtn.dataset.bound = "1";
    copyIdxBtn.setAttribute("data-copy", `curl -fsSL ${PAGES_BASE}/countries/index.json -o index.json`);
  }
  const searchEl = document.getElementById("country-search");
  if (searchEl && !searchEl.dataset.bound) {
    searchEl.dataset.bound = "1";
    let t = 0;
    searchEl.addEventListener("input", () => {
      clearTimeout(t);
      t = setTimeout(renderCountrySection, 100);
    });
  }
  const sortEl = document.getElementById("country-sort");
  if (sortEl && !sortEl.dataset.bound) {
    sortEl.dataset.bound = "1";
    sortEl.addEventListener("change", renderCountrySection);
  }
  fetch("./lists/countries/index.json", { cache: "no-cache" })
    .then(r => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    })
    .then(doc => {
      COUNTRY_LISTS_DOC = doc;
      renderCountrySection();
      renderBuilderExtraPickers();
      populateDiffSelectors(true);
      if (PENDING_COUNTRY_LINK) {
        const pending = PENDING_COUNTRY_LINK;
        PENDING_COUNTRY_LINK = null;
        if (pending.type === "country") showCountryModal(pending.code);
        else if (pending.type === "country-analysis") showCountryAnalysisModal(pending.code);
        else if (pending.type === "more") showCountriesMoreModal(23);
        else if (pending.type === "analysis") showCountriesAnalysisModal();
      }
    })
    .catch(() => {
      if (statusEl) {
        statusEl.textContent = "Per-country GeoIP lists will appear automatically after the next scheduled or manual full refresh completes.";
      }
    });
}

function initDashboard() {
  const errBox = document.getElementById("fatal-error");
  if (errBox) errBox.classList.remove("show");
  fetch("./lists/manifest.json", { cache: "no-cache" })
    .then(r => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    })
    .then(data => {
      MANIFEST = data;
      const bulkInput = document.getElementById("bulk-input");
      if (bulkInput) bulkInput.placeholder = `Paste IPv4/IPv6 addresses, CIDRs, or domains (one per line, or comma/space-separated, up to ${BULK_LOOKUP_CAP} entries)…`;
      const resMeta = (data.lists || {}).residential_proxies_ipv4;
      if (resMeta) document.querySelectorAll("[data-res-size]").forEach(el => { el.textContent = fmtSize(resMeta.size_bytes); });
      renderKPIs();
      renderBuilder();
      renderSavedProfiles();
      renderCatalog();
      renderScorecard();
      loadCountryLists();
      loadVpnProvidersIndex();
      renderSetup(activeSetupTab);
      loadRandomExamples();

      hydrateDeepLinks();
    })
    .catch(err => {
      document.getElementById("hdr-updated").textContent = "failed to load manifest.json";
      if (errBox) {
        errBox.innerHTML = `<b>Could not load the list manifest.</b> The dashboard has no data to display, so the panels below are empty. <span class="mono">${escHtml(err.message)}</span><br><button type="button" class="btn btn-sm" style="margin-top:8px;" data-action="retry-init">Retry</button>`;
        errBox.classList.add("show");
      }
      console.error(err);
    });
}

function hydrateSectionHash(hash) {
  const h = String(hash || "").replace(/^#/, "").toLowerCase();
  if (h === "sources") {
    const det = document.getElementById("sources-details");
    if (det) {
      det.open = true;
      det.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
      return true;
    }
  }
  if (h === "setup") {
    document.getElementById("integrations")?.scrollIntoView({ behavior: scrollBehavior() });
    return true;
  }
  if (["lookup", "builder", "catalog", "scorecard", "countries", "integrations"].includes(h)) {
    document.getElementById(h)?.scrollIntoView({ behavior: scrollBehavior() });
    return true;
  }
  return false;
}

function hydrateDeepLinks() {
  const params = new URLSearchParams(window.location.search);
  const hash = window.location.hash || "";
  const hashZ = parseHashZ();
  const qIp = params.get("ip");
  const qIps = params.get("ips");
  const qIpsToks = qIps ? qIps.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean) : [];
  const qMode = (params.get("mode") || "").toLowerCase();
  const qLists = params.get("lists");
  const qBuilderFam = params.get("builder");
  const qTab = (params.get("tab") || "").toLowerCase();
  const qFilter = (params.get("filter") || "").toLowerCase();
  const qSearch = params.get("q");
  const qSort = params.get("sort");
  const qDir = (params.get("dir") || "").toLowerCase();
  const qSetup = (params.get("setup") || "").toLowerCase();

  // Modal overlays (hydrated on top of underlying page state).
  const mList = params.get("list");
  const mTab = (params.get("mtab") || "").toLowerCase();
  const mQuery = params.get("mq") || "";
  const mHistory = params.get("history");
  const mVpnHistory = params.get("vpn_history");
  const mResAnalysis = params.get("res_analysis");
  const mVpnIntel = params.get("vpn_intel");
  const mAnalysis = params.get("analysis");
  const mScorecard = (params.get("scorecard") || "").toLowerCase();
  const mVpn = params.get("vpn");
  const mVlist = params.get("vlist") || "ultimate_vpn_ipv4";
  const mDc = params.get("dc");
  const mProvider = params.get("provider") || "";
  const hasEnrich = params.has("enrich");
  const mEnrich = params.get("enrich") || "";
  const mAsn = params.get("asn") || "";
  const mCountry = (params.get("country") || "").trim().toUpperCase();
  const mCountryAnalysis = (params.get("country_analysis") || "").trim().toUpperCase();
  const mVpnAnalysis = params.get("vpn_analysis") || "";
  const mModal = (params.get("modal") || "").toLowerCase();

  let scrolled = false;
  let cancelPrefill = false;

  IS_HYDRATING_LINK = true;
  try {
    // 1. Lookup / Bulk / CIDR / Diff
    if (qIp) {
      cancelPrefill = true;
      visitorPrefillCancelled = true;
      document.getElementById("lookup-input").value = qIp;
      if (params.get("res") === "1" || params.get("res") === "true") {
        document.getElementById("lookup-include-res").checked = true;
      }
      document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
      scrolled = true;
      runIpLookup();
    } else if (qIpsToks.length > 0) {
      cancelPrefill = true;
      visitorPrefillCancelled = true;
      setLookupMode("bulk");
      document.getElementById("bulk-input").value = qIpsToks.join("\n");
      if (params.get("res") === "1" || params.get("res") === "true") {
        document.getElementById("bulk-include-res").checked = true;
      }
      document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
      scrolled = true;
      runBulkLookup();
    } else if (qMode === "bulk") {
      setLookupMode("bulk");
      if (params.get("res") === "1" || params.get("res") === "true") {
        document.getElementById("bulk-include-res").checked = true;
      }
      document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
      scrolled = true;
      if (hashZ) {
        cancelPrefill = true;
        visitorPrefillCancelled = true;
        LAST_HASH_Z.bulk = hashZ;
        decodeListFromHash(hashZ).then(text => {
          document.getElementById("bulk-input").value = text;
          runBulkLookup();
        }).catch(err => showLinkLimitNote("bulk-link-limit-note", null, String(err?.message || err), "batch input"));
      }
    } else if (qMode === "cidr") {
      const cp = params.get("cidr_p");
      const csplit = params.get("cidr_split");
      const ca = params.get("cidr_a");
      const cb = params.get("cidr_b");
      const ccol = params.get("cidr_col");
      const ckeep = params.get("cidr_keep");
      if (cp) document.getElementById("cidr-calc-input").value = cp.slice(0, 64);
      if (csplit && ["0", "1", "2", "3", "4"].includes(csplit)) {
        document.getElementById("cidr-split-select").value = csplit;
      }
      if (ca) document.getElementById("cidr-ov-a").value = ca.slice(0, 64);
      if (cb) document.getElementById("cidr-ov-b").value = cb.slice(0, 64);
      if (ckeep === "1") {
        const km = document.getElementById("cidr-collapse-force-mask");
        if (km) km.checked = true;
      }
      if (ccol) {
        const toks = ccol.slice(0, CIDR_LINK_MAX_CHARS).split(/[\s,;]+/).filter(Boolean).slice(0, CIDR_LINK_MAX_ITEMS);
        const ta = document.getElementById("cidr-collapse-input");
        if (ta && toks.length) ta.value = toks.join("\n");
      }
      setLookupMode("cidr");
      cancelPrefill = true;
      if (hashZ) {
        LAST_HASH_Z.cidr = hashZ;
        decodeListFromHash(hashZ).then(text => {
          if (activeLookupMode !== "cidr") return;
          CIDR_COLLAPSE_FILE_TEXT = text.length > 150000 ? text : "";
          const ta = document.getElementById("cidr-collapse-input");
          if (ta) {
            if (text.length > 150000) {
              ta.value = "";
              ta.placeholder = `Loaded from compressed #z link (${(text.length / 1024).toFixed(1)} KB). Kept out of textarea DOM for responsiveness.`;
            } else {
              ta.value = text;
            }
          }
          runCidrCollapse();
        }).catch(err => showLinkLimitNote("cidr-link-limit-note", null, String(err?.message || err), "Collapser input"));
      } else if (ccol && document.getElementById("cidr-collapse-input")?.value.trim()) {
        runCidrCollapse();
      }
      document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
      scrolled = true;
    } else if (qMode === "diff") {
      const da = params.get("diff_a") || "";
      const draw = params.get("diff_raw") || "";
      const db = params.get("diff_b") || "";
      const dsha = params.get("diff_sha") || "";
      const dtabRaw = (params.get("diff_tab") || "").toLowerCase();
      const dtab = { overlap: "overlap", onlya: "onlyA", onlyb: "onlyB" }[dtabRaw] || "";
      setLookupMode("diff");
      cancelPrefill = true;
      populateDiffSelectors();
      const selA = document.getElementById("diff-preset-a");
      const selB = document.getElementById("diff-select-b");
      const ta = document.getElementById("diff-input-a");
      const selSha = document.getElementById("diff-commit-select");
      let readyToRun = false;
      const _ensureDiffOption = (sel, val) => {
        if (!sel || !val) return false;
        if ([...sel.options].some(o => o.value === val)) return true;
        if (/^(?:country:[A-Za-z]{2}:(?:ipv4|ipv6)|vpn:[a-z0-9_-]+:(?:ipv4|ipv6))$/i.test(val)) {
          const opt = document.createElement("option");
          opt.value = val;
          opt.textContent = `${val} (loading…)`;
          sel.appendChild(opt);
          return true;
        }
        return false;
      };
      if (da && _ensureDiffOption(selA, da)) {
        selA.value = da;
        if (ta) { ta.disabled = true; ta.style.opacity = "0.55"; }
        readyToRun = true;
      } else if (draw && ta) {
        const toks = draw.slice(0, URL_LIST_MAX_CHARS).split(/[\s,;]+/).filter(Boolean).slice(0, URL_LIST_MAX_ITEMS);
        if (toks.length) {
          ta.value = toks.join("\n");
          ta.disabled = false;
          ta.style.opacity = "1";
          readyToRun = true;
        }
      }
      if (db && _ensureDiffOption(selB, db)) {
        selB.value = db;
      } else {
        readyToRun = false;
      }
      if (dsha && /^[0-9a-f]{40}$/i.test(dsha) && selSha) {
        if (![...selSha.options].some(o => o.value === dsha)) {
          const opt = document.createElement("option");
          opt.value = dsha;
          opt.textContent = `${dsha.slice(0, 7)} · pinned snapshot`;
          selSha.appendChild(opt);
        }
        selSha.value = dsha;
        selSha.style.display = "inline-block";
      }
      if (dtab && VALID_DIFF_TABS.has(dtab)) {
        window.__INIT_DIFF_TAB = dtab;
      }
      document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
      scrolled = true;
      if (hashZ && !da) {
        LAST_HASH_Z.diff = hashZ;
        decodeListFromHash(hashZ).then(text => {
          if (ta) {
            ta.value = text;
            ta.disabled = false;
            ta.style.opacity = "1";
          }
          if (db && selB && [...selB.options].some(o => o.value === db)) runDiffTool();
        }).catch(err => showLinkLimitNote("diff-link-limit-note", null, String(err?.message || err), "custom Set A"));
      } else if (readyToRun) {
        runDiffTool();
      }
    }

    // 2. Custom List Builder
    if (qLists) {
      const fam = params.get("family") === "ipv6" ? "ipv6" : "ipv4";
      const bareRaw = (params.get("bare") || "").toLowerCase();
      const bare = !(bareRaw === "0" || bareRaw === "false");
      const rawTokens = qLists.split(",").map(s => s.trim()).filter(Boolean);
      const exclText = (params.get("excl") || "").split(",").map(s => s.trim()).filter(Boolean).join("\n");
      const intText = (params.get("intersect") || "").split(",").map(s => s.trim()).filter(Boolean).join("\n");
      const fmtVal = params.get("fmt") || "txt";
      const rnameVal = params.get("name") || "";
      const pInt = (v) => (v !== null && v !== "" && /^\d+$/.test(v) ? Number(v) : null);
      const applied = applyBuilderConfig({
        family: fam,
        lists: rawTokens,
        fmt: fmtVal,
        bare,
        name: rnameVal,
        intersect: intText,
        excl: exclText,
        minPrefix: pInt(params.get("min_prefix")),
        maxPrefix: pInt(params.get("max_prefix")),
        limit: pInt(params.get("limit")),
        limitSort: params.get("limit_sort") === "broadest" ? "broadest" : "asc",
      });
      if (applied) {
        const famMap = getFamilyMap(builderFamily);
        const famBundles = PRESET_BUNDLES[builderFamily] || [];
        const skipped = rawTokens.filter(tok => !isExtraBuilderKey(tok) && !famBundles.some(b => b.key === tok) && !(Object.prototype.hasOwnProperty.call(famMap, tok) && (META_INFO[tok]?.kind || "base") !== "bundle"));
        const statsEl = document.getElementById("merge-stats");
        const needsAutoBuild = !isConfigExactStatic() || Boolean(exclText.trim()) || Boolean(intText.trim());
        const estCidrs = [...selectedKeys].reduce((a, k) => a + (resolveBuilderKeyMeta(k, builderFamily)?.entries || 0), 0);
        if (needsAutoBuild) {
          if (estCidrs <= 150000) {
            runBrowserMerge();
          } else if (statsEl) {
            statsEl.textContent = "Shared custom selection loaded — click Merge & Export to build.";
          }
        } else if (skipped.length && statsEl) {
          statsEl.textContent = `Ignored unknown list key(s): ${skipped.join(", ")}.`;
        }
        if (!scrolled) {
          document.getElementById("builder")?.scrollIntoView({ behavior: scrollBehavior() });
          scrolled = true;
        }
      }
    } else if (qBuilderFam === "ipv6" || params.get("family") === "ipv6") {
      builderFamily = "ipv6";
      selectedKeys = new Set(PRESET_BUNDLES.ipv6[0].members);
      document.querySelectorAll("#builder-family-tabs button").forEach(b => b.classList.toggle("active", b.dataset.family === "ipv6"));
      syncSegPressed("#builder-family-tabs");
      renderBuilder();
      if (!scrolled) {
        document.getElementById("builder")?.scrollIntoView({ behavior: scrollBehavior() });
        scrolled = true;
      }
    }

    // 3. Feed Catalog tab / filter / search / sort
    if ((qTab && VALID_CATALOG_TABS.has(qTab)) || (qFilter && VALID_CATALOG_FILTERS.has(qFilter)) || qSearch || (qSort && CATALOG_SORT_COLS.some(c => c.key === qSort))) {
      if (qTab && VALID_CATALOG_TABS.has(qTab)) {
        catalogTab = qTab;
        document.querySelectorAll("#catalog-tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === catalogTab));
        syncSegPressed("#catalog-tabs");
      }
      if (qFilter && VALID_CATALOG_FILTERS.has(qFilter)) {
        catalogFilter = qFilter;
        document.querySelectorAll("#catalog-filter-pills button").forEach(b => {
          const active = b.dataset.filter === catalogFilter;
          b.classList.toggle("active", active);
          b.setAttribute("aria-pressed", String(active));
        });
      }
      if (qSearch !== null) {
        const box = document.getElementById("catalog-search");
        if (box) box.value = qSearch.slice(0, 120);
      }
      if (qSort && CATALOG_SORT_COLS.some(c => c.key === qSort)) {
        const colDef = CATALOG_SORT_COLS.find(c => c.key === qSort);
        CATALOG_SORT = { col: qSort, dir: (qDir === "asc" || qDir === "desc") ? qDir : colDef.first };
      }
      renderCatalog();
      if (!scrolled) {
        document.getElementById("catalog")?.scrollIntoView({ behavior: scrollBehavior() });
        scrolled = true;
      }
    }

    // 4. Device & SIEM Setup tab
    if (qSetup) {
      const setupBtn = [...document.querySelectorAll("#setup-tabs button")].find(b => b.dataset.setup === qSetup);
      if (setupBtn) {
        document.querySelectorAll("#setup-tabs button").forEach(b => b.classList.remove("active"));
        setupBtn.classList.add("active");
        syncSegPressed("#setup-tabs");
        renderSetup(qSetup);
        if (!scrolled) {
          document.getElementById("integrations")?.scrollIntoView({ behavior: scrollBehavior() });
          scrolled = true;
        }
      }
    }

    // 5. Section hash anchor fallback (#sources, #scorecard, etc.)
    if (!scrolled && hash) {
      hydrateSectionHash(hash);
    }

    // 6. Modal deep links (opened on top of hydrated page)
    const hasMetaKey = k => hasOwn(MANIFEST?.lists, k) || hasOwn(MANIFEST?.ipv6_lists, k);
    if (mList && (hasMetaKey(mList) || hasOwn(META_INFO, mList))) {
      showListSources(mList);
      if (mTab === "cidrs" && hasMetaKey(mList)) {
        openModalCidrBrowser(mList, mQuery);
      }
    } else if (mHistory && hasMetaKey(mHistory)) {
      showHistoryModal(mHistory);
    } else if (mVpnHistory === "ipv4" || mVpnHistory === "ipv6") {
      showVpnRecallHistoryModal(mVpnHistory);
    } else if (mResAnalysis === "1") {
      showResidentialAnalysisModal();
    } else if (mVpnIntel === "1") {
      showVpnIntelligenceModal();
    } else if (mAnalysis && hasMetaKey(mAnalysis)) {
      showListAnalysisModal(mAnalysis);
    } else if (mScorecard && VALID_SCORECARD_KINDS.has(mScorecard)) {
      showScorecardDetail(mScorecard);
    } else if (mVpn) {
      const validList = (mVlist === "ultimate_vpn_ipv4" || mVlist === "ultimate_vpn_ipv6") ? mVlist : "ultimate_vpn_ipv4";
      showVpnProviderModal(mVpn, validList);
    } else if (mDc) {
      showDcTierModal(mDc, mProvider);
    } else if (hasEnrich) {
      openEnrichSearchModal(mEnrich);
    } else if (mAsn && parseAsnQuery(mAsn)) {
      openAsnModal(parseAsnQuery(mAsn));
    } else if (mVpnAnalysis) {
      showVpnProviderAnalysisModal(mVpnAnalysis);
    } else if (mCountryAnalysis && /^[A-Z]{2}$/.test(mCountryAnalysis)) {
      if (COUNTRY_LISTS_DOC) showCountryAnalysisModal(mCountryAnalysis);
      else PENDING_COUNTRY_LINK = { type: "country-analysis", code: mCountryAnalysis };
    } else if (mCountry && /^[A-Z]{2}$/.test(mCountry)) {
      if (COUNTRY_LISTS_DOC) showCountryModal(mCountry);
      else PENDING_COUNTRY_LINK = { type: "country", code: mCountry };
    } else if (mModal === "countries") {
      if (COUNTRY_LISTS_DOC) showCountriesMoreModal(23);
      else PENDING_COUNTRY_LINK = { type: "more" };
    } else if (mModal === "countries-analysis") {
      if (COUNTRY_LISTS_DOC) showCountriesAnalysisModal();
      else PENDING_COUNTRY_LINK = { type: "analysis" };
    } else if (mModal === "vpn-analysis") {
      showVpnAnalysisModal();
    } else if (mModal === "vpn-hosts") {
      showVpnAllHostsModal();
    } else if (mModal === "vpn-more") {
      showVpnMoreModal("ultimate_vpn_ipv4", 23);
    } else if (mModal === "vpn-more-v6") {
      showVpnMoreModal("ultimate_vpn_ipv6", 11);
    } else if (mModal === "shortcuts") {
      showShortcutsModal();
    } else if (mModal === "api") {
      showApiExplorerModal();
    } else if (mModal === "excluded-sources") {
      showExcludedSourcesModal();
    } else if (mModal === "sources" && qLists && selectedKeys.size > 0) {
      showSelectedSourcesModal();
    }
  } finally {
    IS_HYDRATING_LINK = false;
  }

  if (!cancelPrefill) {
    prefillVisitorIp();
  }
}

if (typeof window.addEventListener === "function") {
  window.addEventListener("hashchange", () => {
    hydrateSectionHash(window.location.hash);
  });
}
let DIFF_COMMITS_CACHE = null;
async function loadDiffCommitHistory() {
  const btn = document.getElementById("diff-load-commits-btn");
  const sel = document.getElementById("diff-commit-select");
  const status = document.getElementById("diff-commit-status");
  if (!sel || !status) return;
  if (DIFF_COMMITS_CACHE && sel.options.length > 1) {
    sel.style.display = "inline-block";
    return;
  }
  if (btn) btn.disabled = true;
  status.style.display = "block";
  status.textContent = "Loading recent refreshes from GitHub API…";
  try {
    const resp = await fetch("https://api.github.com/repos/ErRoR7/ip-lists/commits?path=lists&per_page=15", {
      headers: { "Accept": "application/vnd.github+json" },
    });
    if (!resp.ok) {
      if (resp.status === 403 || resp.status === 429) {
        throw new Error("GitHub API rate limit reached (HTTP " + resp.status + "). Try again later.");
      }
      throw new Error("GitHub API returned HTTP " + resp.status);
    }
    const data = await resp.json();
    const commits = (Array.isArray(data) ? data : []).filter(c => c && /^[0-9a-f]{40}$/i.test(c.sha || ""));
    DIFF_COMMITS_CACHE = commits;
    const prevSha = sel.value;
    sel.innerHTML = `<option value="">Latest published (main)</option>`;
    for (const c of commits) {
      const opt = document.createElement("option");
      const dateStr = (c.commit?.committer?.date || "").slice(0, 16).replace("T", " ");
      const msg = String(c.commit?.message || "").split("\n")[0].slice(0, 46);
      opt.value = c.sha;
      opt.textContent = `${c.sha.slice(0, 7)} · ${dateStr} · ${msg}`;
      sel.appendChild(opt);
    }
    if (prevSha && /^[0-9a-f]{40}$/i.test(prevSha)) {
      if (![...sel.options].some(o => o.value === prevSha)) {
        const pinOpt = document.createElement("option");
        pinOpt.value = prevSha;
        pinOpt.textContent = `${prevSha.slice(0, 7)} · pinned snapshot`;
        sel.appendChild(pinOpt);
      }
      sel.value = prevSha;
    }
    sel.style.display = "inline-block";
    status.textContent = `Loaded ${commits.length} snapshots — pick one to diff Set B against a historical run.`;
  } catch (err) {
    status.textContent = `Could not load history: ${err.message}`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

function syncMobileTopbarOffset() {
  if (typeof document.querySelector !== "function") return;
  const bar = document.querySelector(".topbar");
  const nav = document.querySelector(".top-nav");
  if (!document.documentElement?.style) return;
  if (bar && bar.offsetHeight) {
    document.documentElement.style.setProperty("--topbar-h", `${Math.ceil(bar.offsetHeight)}px`);
  }
  if (!nav) return;
  if (window.innerWidth <= 640) {
    const offset = Math.max(0, nav.offsetTop || 0);
    document.documentElement.style.setProperty("--mobile-nav-offset", `${offset}px`);
  } else {
    document.documentElement.style.removeProperty("--mobile-nav-offset");
  }
}

syncMobileTopbarOffset();
if (typeof window.addEventListener === "function") {
  window.addEventListener("resize", syncMobileTopbarOffset, { passive: true });
}
if (typeof ResizeObserver === "function" && typeof document.querySelector === "function") {
  const rt = document.querySelector(".repo-title");
  if (rt) new ResizeObserver(syncMobileTopbarOffset).observe(rt);
}

initHelpTooltips();
startNextUpdateCountdown();
initDashboard();
if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1")) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js", { updateViaCache: "none" }).catch(() => {});
  });
}
