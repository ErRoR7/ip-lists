function renderCatalog() {
  const rawQ = (document.getElementById("catalog-search").value || "").trim();
  const q = rawQ.toLowerCase();
  const c = document.getElementById("catalog-container");
  const pillsBar = document.getElementById("catalog-filter-pills");
  if (pillsBar) pillsBar.style.display = (catalogTab === "ipv4" || catalogTab === "ipv6") ? "flex" : "none";
  if (catalogTab === "siem") {
    const siemItems = [
      { feed: "Unified SIEM Enrichment (IPv4)", format: "CSV (cidr,category,risk,recommended_action,list_name)", file: "siem_enrichment_ipv4.csv" },
      { feed: "Unified SIEM Enrichment (IPv6)", format: "CSV (cidr,category,risk,recommended_action,list_name)", file: "siem_enrichment_ipv6.csv" },
      { feed: "SHA-256 Checksums", format: "sha256sum", file: "SHA256SUMS.txt" },
      { feed: "Machine-Readable Manifest", format: "JSON", file: "manifest.json" },
      { feed: "Atom Change Feed", format: "Atom XML (refresh history)", file: "feed.xml" },
    ].filter(item => !q || item.feed.toLowerCase().includes(q) || item.format.toLowerCase().includes(q) || item.file.toLowerCase().includes(q));
    const siemRows = siemItems.map(item => {
      const url = `${PAGES_BASE}/${item.file}`;
      return `<tr>
        <td><b>${escHtml(item.feed)}</b></td>
        <td class="mono muted">${escHtml(item.format)}</td>
        <td class="mono">${escHtml(item.file)}</td>
        <td><button type="button" class="btn btn-xs" data-copy="${escHtml(url)}">Copy URL</button> <a class="btn btn-xs" href="${escHtml(safeUrl(url) || "#")}" target="_blank" rel="noopener noreferrer">Open ↗</a></td>
      </tr>`;
    }).join("");
    const verifyCmd = `# Download & verify SHA-256 checksums before importing into your firewall/SIEM:
curl -fsSLO ${PAGES_BASE}/SHA256SUMS.txt
curl -fsSLO ${PAGES_BASE}/block_high_confidence_ipv4.txt
sha256sum -c --ignore-missing SHA256SUMS.txt

# Or use the ready-to-run atomic sync script (supports --reload-cmd):
./scripts/sync_verified.sh --out-dir /etc/ip-lists block_high_confidence_ipv4.txt ipv6/block_high_confidence_ipv6.txt`;
    const verifyCard = `<div style="padding:14px 16px;border-top:1px solid var(--border);background:var(--bg);">
      <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
        <div class="muted-sm"><b>Verify Integrity Before Loading</b> (Linux <code>sha256sum</code> / macOS <code>shasum -a 256</code>)</div>
        <button type="button" class="btn btn-xs" data-copy="${escHtml(verifyCmd)}">Copy Verification Snippet</button>
      </div>
      <pre>${escHtml(verifyCmd)}</pre>
    </div>`;
    c.innerHTML = `<table>
      <thead><tr><th>Feed</th><th>Format</th><th>File</th><th>Actions</th></tr></thead>
      <tbody>${siemRows || `<tr><td colspan="4" class="muted" style="text-align:center;padding:18px;">No SIEM or metadata feeds match &ldquo;${escHtml(rawQ)}&rdquo;.</td></tr>`}</tbody></table>${verifyCard}`;
    return;
  }

  if (catalogTab === "changes") {
    const inlineRuns = Array.isArray(MANIFEST?.recent_changes) ? MANIFEST.recent_changes : null;
    if (!RECENT_CHANGES_CACHE && !inlineRuns) {
      if (RECENT_CHANGES_ERROR) {
        c.innerHTML = `<div class="changes-hdr"><div class="muted-sm">Refresh history unavailable</div></div><div class="muted" style="text-align:center;padding:24px;">Could not load <code>lists/recent_changes.json</code> (${escHtml(RECENT_CHANGES_ERROR)}). <button type="button" class="btn btn-xs" style="margin-left:6px;" data-action="retry-changes">Retry</button></div>`;
        return;
      }
      if (!RECENT_CHANGES_PROMISE) {
        const rcFile = (MANIFEST?.recent_changes_file && /^[a-z0-9_.-]+\.json$/i.test(MANIFEST.recent_changes_file)) ? MANIFEST.recent_changes_file : "recent_changes.json";
        const bust = MANIFEST?.updated_utc ? `?_=${encodeURIComponent(MANIFEST.updated_utc)}` : "";
        RECENT_CHANGES_PROMISE = fetch(`./lists/${rcFile}${bust}`)
          .then(r => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
          .then(doc => {
            RECENT_CHANGES_CACHE = Array.isArray(doc) ? doc : (Array.isArray(doc?.runs) ? doc.runs : []);
            RECENT_CHANGES_ERROR = "";
          })
          .catch(err => { RECENT_CHANGES_ERROR = String(err?.message || err); })
          .finally(() => {
            RECENT_CHANGES_PROMISE = null;
            if (catalogTab === "changes") renderCatalog();
          });
      }
      c.innerHTML = `<div class="changes-hdr"><div class="muted-sm">Loading refresh history…</div></div><div class="muted" style="text-align:center;padding:24px;">Fetching <code>lists/recent_changes.json</code>…</div>`;
      return;
    }
    const runs = RECENT_CHANGES_CACHE || inlineRuns || [];
    const filteredRuns = [];
    for (const run of runs) {
      const runTime = String(run.run_utc || "");
      const runMatch = !q || runTime.toLowerCase().includes(q);
      const changed = Array.isArray(run.changed_lists) ? run.changed_lists : [];
      const rows = runMatch ? changed : changed.filter(cl => {
        const info = META_INFO[cl.name] || {};
        return `${cl.name} ${cl.family || ""} ${info.label || ""} ${info.tag || ""}`.toLowerCase().includes(q);
      });
      if (runMatch || rows.length > 0) {
        filteredRuns.push({ run, rows });
      }
    }
    const hdrHtml = `<div class="changes-hdr">
      <div class="muted-sm">Showing <b>${filteredRuns.length}</b> of ${runs.length} recorded refresh run${runs.length === 1 ? "" : "s"}</div>
      <div style="display:flex;flex-wrap:wrap;gap:6px;">
        <a class="btn btn-xs" href="./lists/feed.xml" target="_blank" rel="noopener noreferrer">Atom Feed (feed.xml) ↗</a>
        <a class="btn btn-xs" href="https://github.com/ErRoR7/ip-lists/blob/main/CHANGELOG.md" target="_blank" rel="noopener noreferrer">CHANGELOG.md ↗</a>
      </div>
    </div>`;

    if (!filteredRuns.length) {
      const msg = runs.length === 0
        ? "No refresh history recorded yet in recent_changes.json."
        : `No refresh runs or lists match &ldquo;${escHtml(rawQ)}&rdquo;.`;
      c.innerHTML = `${hdrHtml}<div class="muted" style="text-align:center;padding:24px;">${msg}</div>`;
      return;
    }

    const runsHtml = filteredRuns.map(({ run, rows }, idx) => {
      const age = run.run_utc ? fmtAge(run.run_utc) : "";
      const totAdded = rows.reduce((a, r) => a + (Number(r.added_entries) || 0), 0);
      const totRemoved = rows.reduce((a, r) => a + (Number(r.removed_entries) || 0), 0);
      const snapBadge = run.initial_snapshot
        ? ` <span class="tag tag-neutral" style="margin-left:4px;">INITIAL SNAPSHOT</span>`
        : "";
      const tblRows = rows.map(cl => {
        const info = META_INFO[cl.name] || { label: cl.name, posture: "warn" };
        const added = Number(cl.added_entries) || 0;
        const removed = Number(cl.removed_entries) || 0;
        const net = added - removed;
        const netCls = net > 0 ? "delta-up" : net < 0 ? "delta-down" : "delta-flat";
        const netStr = net === 0 ? "0" : `${net > 0 ? "+" : ""}${net.toLocaleString()}`;
        const famLabel = cl.family === "ipv6" ? "IPv6" : "IPv4";
        const addSmp = Array.isArray(cl.added_sample) ? cl.added_sample : [];
        const remSmp = Array.isArray(cl.removed_sample) ? cl.removed_sample : [];
        const sampleHtml = (addSmp.length || remSmp.length)
          ? `<details style="margin-top:4px;">
              <summary class="muted-xs" style="cursor:pointer;color:var(--link);">Sample changed CIDRs (${addSmp.length ? `+${addSmp.length}` : ""}${addSmp.length && remSmp.length ? " / " : ""}${remSmp.length ? `-${remSmp.length}` : ""})</summary>
              <div class="diff-sample-box">
                ${addSmp.length ? `<div><b class="delta-up">Added (sample)</b><div class="diff-sample-list">${addSmp.map(s => `<span class="sample-chip-add">+${escHtml(s)}</span>`).join("")}</div></div>` : ""}
                ${remSmp.length ? `<div style="${addSmp.length ? "margin-top:6px;" : ""}"><b class="delta-down">Removed (sample)</b><div class="diff-sample-list">${remSmp.map(s => `<span class="sample-chip-rem">-${escHtml(s)}</span>`).join("")}</div></div>` : ""}
              </div>
            </details>`
          : "";
        return `<tr>
          <td>${postureTag(cl.name)}</td>
          <td><button type="button" class="btn btn-xs" style="border:none;background:none;padding:0;color:var(--link);font-weight:600;text-align:left;" data-action="show-list" data-key="${escHtml(cl.name)}">${escHtml(info.label)} ↗</button><div class="mono muted-xs">${escHtml(cl.name)}</div>${sampleHtml}</td>
          <td class="mono muted">${famLabel}</td>
          <td class="mono">${(Number(cl.entries) || 0).toLocaleString()}</td>
          <td class="mono delta-up">+${added.toLocaleString()}</td>
          <td class="mono delta-down">-${removed.toLocaleString()}</td>
          <td class="mono ${netCls}">${netStr}</td>
        </tr>`;
      }).join("");
      return `<details class="changes-run"${idx < 3 ? " open" : ""}>
        <summary>
          <span><b>${escHtml(run.run_utc ? fmtUtcAndLocal(run.run_utc) : "Unknown run")}</b>${age ? ` <span class="muted-xs">(${escHtml(age)})</span>` : ""}${snapBadge}</span>
          <span class="mono muted-xs">${rows.length} list${rows.length === 1 ? "" : "s"} · <span class="delta-up">+${totAdded.toLocaleString()}</span> / <span class="delta-down">-${totRemoved.toLocaleString()}</span></span>
        </summary>
        <div class="changes-run-body">
          ${rows.length ? `<div class="table-wrap"><table>
            <thead><tr><th>Posture</th><th>List</th><th>Family</th><th>Entries</th><th>+Added</th><th>-Removed</th><th>Net Delta</th></tr></thead>
            <tbody>${tblRows}</tbody>
          </table></div>` : `<div class="muted-sm" style="padding:10px 14px;">No entry-count changes recorded in this run.</div>`}
        </div>
      </details>`;
    }).join("");

    c.innerHTML = `${hdrHtml}${runsHtml}`;
    return;
  }

  const isV4 = catalogTab === "ipv4";
  const sortCol = CATALOG_SORT_COLS.find(col => col.key === CATALOG_SORT.col) || CATALOG_SORT_COLS[0];
  const entries = getFilteredCatalogEntries(catalogTab).slice().sort((a, b) => {
    const va = sortCol.get(a, isV4);
    const vb = sortCol.get(b, isV4);
    const cmp = sortCol.type === "text" ? String(va).localeCompare(String(vb)) : va - vb;
    if (cmp !== 0) return CATALOG_SORT.dir === "desc" ? -cmp : cmp;
    return String(a[0]).localeCompare(String(b[0]));
  });
  const rows = entries
    .map(([k, m]) => {
      const info = META_INFO[k] || { label: k, action: "", posture: "warn", tag: "LIST" };
      const url = `${PAGES_BASE}/${m.file}`;
      const srcCount = getSourcesForKeys([k]).length;
      const age = m.updated_utc ? fmtAge(m.updated_utc) : "";
      const bundleBadge = info.kind === "bundle" ? ` <span class="tag tag-neutral" style="font-size:10.5px;padding:1px 5px;vertical-align:middle;">BUNDLE</span>` : "";
      return `<tr class="click-row" data-action="show-list" data-key="${escHtml(k)}" title="Click to inspect details &amp; ${srcCount} upstream source${srcCount === 1 ? "" : "s"}">
        <td>${postureTag(k)}</td>
        <td class="wrap-sub"><button type="button" class="row-title-btn" data-action="show-list" data-key="${escHtml(k)}"><b>${escHtml(info.label)}</b>${bundleBadge} <span class="muted-xs">↗</span></button><div class="mono muted-xs wrap-sub"><span class="cat-fname">${escHtml(m.file)}</span> <span class="nowrap-frag">· ${srcCount} src</span>${age ? ` <span class="nowrap-frag">· ${escHtml(age)}</span>` : ""}</div></td>
        <td class="mono">${m.entries.toLocaleString()}</td>
        <td>${renderDeltaSparkline(m, k)}</td>
        <td class="mono">${isV4 ? m.unique_ipv4.toLocaleString() : escHtml(m.broadest_cidr)}</td>
        <td class="mono">${fmtSize(m.size_bytes)}</td>
        <td>${edlTag(m.edl_cap)}</td>
        <td class="wrap-cell muted">${escHtml(info.action)}</td>
        <td class="cell-actions">
          <button type="button" class="btn btn-xs" data-copy="${escHtml(url)}">Copy URL</button>
          <a class="btn btn-xs" href="${escHtml(safeUrl(url) || "#")}" target="_blank" rel="noopener noreferrer">Raw</a>
        </td>
      </tr>`;
    }).join("");

  let missingNote = "";
  if (!isV4) {
    const missingV6 = (MANIFEST?.missing_lists || []).filter(ml => ml.family === "ipv6");
    if (missingV6.length) {
      const items = missingV6.map(ml => `<code>${escHtml(ml.name)}</code>: ${escHtml(ml.reason || "not produced")}`).join(" · ");
      missingNote = `<div class="muted-sm" style="padding:10px 14px;border-top:1px solid var(--border);background:var(--bg);"><b>Note on omitted IPv6 feed${missingV6.length === 1 ? "" : "s"}:</b> ${items}</div>`;
    }
  }

  const headHtml = CATALOG_SORT_COLS.map(col => {
    const lbl = col.key === "addr" ? (isV4 ? "Unique IPv4s" : "Broadest") : col.label;
    const active = CATALOG_SORT.col === col.key;
    const ariaSort = active ? ` aria-sort="${CATALOG_SORT.dir === "desc" ? "descending" : "ascending"}"` : "";
    const ind = active ? (CATALOG_SORT.dir === "desc" ? "▼" : "▲") : "";
    return `<th${ariaSort}><button type="button" class="sort-btn" data-action="catalog-sort" data-col="${col.key}">${escHtml(lbl)}<span class="sort-ind" aria-hidden="true">${ind}</span></button></th>`;
  }).join("") + `<th>Feed</th>`;

  const colgroupHtml = `<colgroup>
    <col class="c-posture"><col class="c-list"><col class="c-cidrs"><col class="c-delta"><col class="c-addr"><col class="c-size"><col class="c-edl"><col class="c-action"><col class="c-feed">
  </colgroup>`;

  c.innerHTML = `<table class="catalog-tbl">${colgroupHtml}
    <thead><tr>${headHtml}</tr></thead>
    <tbody>${rows || `<tr><td colspan="9" class="muted" style="text-align:center;padding:18px;">No lists match &ldquo;${escHtml(rawQ)}&rdquo;.</td></tr>`}</tbody></table>${missingNote}`;
}

function openDetailModal(title, sub, tagHtml, bodyHtml) {
  MODAL_RENDER_SEQ++;
  setModalDeepLink(null);
  document.getElementById("sources-modal-title").textContent = title;
  document.getElementById("sources-modal-sub").textContent = sub;
  document.getElementById("sources-modal-tag").innerHTML = tagHtml || "";
  const bodyEl = document.getElementById("sources-modal-body");
  bodyEl.innerHTML = bodyHtml;
  if (typeof initHelpTooltips === "function") initHelpTooltips(bodyEl);
  showModal();
}

function lookupFromModal(ip) {
  closeSourcesModal();
  setLookupMode("single", true);
  document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
  quickLookup(ip);
}

function diffListFromModal(listKey) {
  if (!MANIFEST) return;
  const isV6 = Boolean((MANIFEST.ipv6_lists || {})[listKey]);
  const fam = isV6 ? "ipv6" : "ipv4";
  closeSourcesModal();
  setLookupMode("diff", true);
  populateDiffSelectors();
  if (typeof resetDiffLinkSource === "function") resetDiffLinkSource(true);
  const selA = document.getElementById("diff-preset-a");
  const selB = document.getElementById("diff-select-b");
  const ta = document.getElementById("diff-input-a");
  if (selA) {
    selA.value = `${fam}:${listKey}`;
    if (ta) {
      ta.disabled = Boolean(selA.value);
      ta.style.opacity = selA.value ? "0.55" : "1";
    }
  }
  if (selB) {
    const preferred = isV6 ? "ipv6:block_high_confidence_ipv6" : "ipv4:block_high_confidence_ipv4";
    if (selA?.value !== preferred && [...selB.options].some(o => o.value === preferred)) {
      selB.value = preferred;
    } else {
      const alt = [...selB.options].find(o => o.value.startsWith(fam + ":") && o.value !== selA?.value);
      if (alt) selB.value = alt.value;
    }
  }
  document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
}

function fmtShortLocalAxisTime(utcStr) {
  const s = String(utcStr || "").trim();
  const iso = s.replace(" UTC", "Z").replace(" ", "T");
  const d = new Date(iso);
  if (isNaN(d.getTime())) return s.replace(" UTC", "");
  const pad = n => String(n).padStart(2, "0");
  return `${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

let HISTORY_DATA_CACHE = null;
let HISTORY_DATA_PROMISE = null;
async function loadHistoryData() {
  if (HISTORY_DATA_CACHE) return HISTORY_DATA_CACHE;
  if (HISTORY_DATA_PROMISE) return HISTORY_DATA_PROMISE;
  HISTORY_DATA_PROMISE = fetch("./lists/history.json", { cache: "no-cache" })
    .then(resp => {
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      return resp.json();
    })
    .then(doc => {
      HISTORY_DATA_CACHE = doc;
      return doc;
    })
    .catch(() => ({ lists: {}, ipv6_lists: {} }))
    .finally(() => { HISTORY_DATA_PROMISE = null; });
  return HISTORY_DATA_PROMISE;
}

function summarizeVpnProbeMap(providerMap) {
  if (!providerMap || typeof providerMap !== "object") return null;
  let hits = 0, resolved = 0, providers = 0;
  for (const data of Object.values(providerMap)) {
    if (!data || typeof data !== "object") continue;
    providers += 1;
    hits += Number(data.hits || 0);
    resolved += Number(data.resolved || 0);
  }
  if (resolved <= 0) return null;
  return {
    hits,
    resolved,
    recall_pct: Math.round((hits / resolved) * 1000) / 10,
    providers,
  };
}

function buildVpnRecallRuns(sc, histDoc) {
  let runs = Array.isArray(histDoc?.vpn_recall)
    ? histDoc.vpn_recall.filter(r => r && (r.ipv4 || r.ipv6))
    : [];
  if (!runs.length) {
    const probes = sc?.live_dns_probes || {};
    const v4 = summarizeVpnProbeMap(probes.ultimate_vpn_ipv4);
    const v6 = summarizeVpnProbeMap(probes.ultimate_vpn_ipv6);
    if (v4 || v6) {
      runs = [{ run_utc: String(MANIFEST?.updated_utc || ""), ipv4: v4, ipv6: v6 }];
    }
  }
  return runs;
}

function buildMiniVpnSparkSvg(vals, colorVar) {
  const w = 44, h = 14;
  if (!vals.length) return "";
  if (vals.length === 1) {
    const y = (h / 2).toFixed(1);
    return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="VPN recall history sparkline" style="vertical-align:middle;margin-left:5px;"><line x1="2" y1="${y}" x2="${w - 2}" y2="${y}" stroke="${colorVar}" stroke-width="1.4" stroke-dasharray="2,2" opacity="0.55"/><circle cx="${(w / 2).toFixed(1)}" cy="${y}" r="2.2" fill="${colorVar}"/></svg>`;
  }
  const min = Math.min(...vals);
  const max = Math.max(...vals);
  const span = max - min;
  const pts = vals.map((v, i) => {
    const x = (i / (vals.length - 1)) * w;
    const y = span === 0 ? h / 2 : h - 2 - ((v - min) / span) * (h - 4);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(" ");
  return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="VPN recall history sparkline" style="vertical-align:middle;margin-left:5px;"><polyline fill="none" stroke="${colorVar}" stroke-width="1.5" stroke-linejoin="round" points="${pts}"/></svg>`;
}

let VPN_SPARK_REQ_ID = 0;
async function renderVpnMiniSparklines(sc) {
  const reqId = ++VPN_SPARK_REQ_ID;
  const histDoc = await loadHistoryData();
  if (reqId !== VPN_SPARK_REQ_ID) return;
  const runs = buildVpnRecallRuns(sc, histDoc);
  const alerts = Array.isArray(sc?.vpn_regression_alerts) ? sc.vpn_regression_alerts : [];

  const renderOne = (elId, fam, colorVar) => {
    const el = document.getElementById(elId);
    if (!el) return;
    const vals = runs.map(r => (r[fam] && typeof r[fam].recall_pct === "number") ? Number(r[fam].recall_pct) : null).filter(v => typeof v === "number");
    if (!vals.length) { el.innerHTML = ""; return; }
    const cur = vals[vals.length - 1];
    const famAlerts = alerts.filter(a => a.family === fam);
    const alertBadge = famAlerts.length
      ? ` <span class="dot dot-warn" style="width:6px;height:6px;margin-left:4px;display:inline-block;" title="${famAlerts.length} provider alert(s)"></span>`
      : "";
    const tip = `${fam.toUpperCase()} recall: ${cur.toFixed(1)}% across ${vals.length} run${vals.length === 1 ? "" : "s"}${famAlerts.length ? ` · ${famAlerts.length} alert(s)` : ""} · click for larger history chart`;
    el.innerHTML = `<button type="button" class="spark-btn mono muted-sm" data-action="vpn-history" data-family="${fam}" title="${escHtml(tip)}">${cur.toFixed(1)}%${buildMiniVpnSparkSvg(vals, colorVar)}${alertBadge}</button>`;
  };
  renderOne("vpn-spark-v4", "ipv4", "var(--link)");
  renderOne("vpn-spark-v6", "ipv6", "var(--warn)");
}

async function showVpnRecallHistoryModal(family) {
  const seq = ++MODAL_RENDER_SEQ;
  const fam = family === "ipv6" ? "ipv6" : "ipv4";
  const famLabel = fam === "ipv6" ? "IPv6" : "IPv4";
  const listKey = fam === "ipv6" ? "ultimate_vpn_ipv6" : "ultimate_vpn_ipv4";
  const colorVar = fam === "ipv6" ? "var(--warn)" : "var(--link)";
  const sc = MANIFEST?.scorecard || {};
  const histDoc = await loadHistoryData();
  if (seq !== MODAL_RENDER_SEQ) return;
  const runs = buildVpnRecallRuns(sc, histDoc)
    .filter(r => r[fam] && typeof r[fam].recall_pct === "number")
    .map(r => ({ run_utc: String(r.run_utc || ""), ...r[fam] }));
  if (!runs.length) return;

  const vals = runs.map(r => Number(r.recall_pct));
  const min = Math.min(...vals);
  const max = Math.max(...vals);
  const avg = Math.round((vals.reduce((a, b) => a + b, 0) / vals.length) * 10) / 10;
  const cur = vals[vals.length - 1];
  const rawSpan = max - min;
  const yMin = Math.max(0, Math.floor((min - (rawSpan < 4 ? 5 : rawSpan * 0.2)) / 5) * 5);
  const yMax = Math.min(100, Math.ceil((max + (rawSpan < 4 ? 2 : rawSpan * 0.15)) / 5) * 5);
  const span = Math.max(1, yMax - yMin);
  const yMid = Math.round(((yMin + yMax) / 2) * 10) / 10;

  const W = 720, H = 164, PL = 58, PR = 20, PT = 14, PB = 26;
  const plotW = W - PL - PR;
  const plotH = H - PT - PB;
  const xFor = i => runs.length === 1 ? PL + plotW / 2 : PL + (i / (runs.length - 1)) * plotW;
  const yFor = v => PT + plotH - ((v - yMin) / span) * plotH;
  const midY = (PT + plotH / 2).toFixed(1);

  const pts = vals.map((v, i) => ({ i, x: xFor(i), y: yFor(v), v }));
  const linePts = pts.map(p => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const areaPts = pts.length >= 2
    ? `${pts[0].x.toFixed(1)},${(PT + plotH).toFixed(1)} ${linePts} ${pts[pts.length - 1].x.toFixed(1)},${(PT + plotH).toFixed(1)}`
    : "";
  const firstLbl = runs[0].run_utc ? fmtShortLocalAxisTime(runs[0].run_utc) : "Oldest";
  const midIdx = Math.floor((runs.length - 1) / 2);
  const midLbl = runs.length >= 3 && runs[midIdx].run_utc ? fmtShortLocalAxisTime(runs[midIdx].run_utc) : "";
  const lastLbl = runs[runs.length - 1].run_utc ? fmtShortLocalAxisTime(runs[runs.length - 1].run_utc) : "Latest";

  const dots = pts.map(p => {
    const ts = runs[p.i].run_utc ? fmtUtcAndLocal(runs[p.i].run_utc) : `Run #${p.i + 1}`;
    return `<circle class="hist-dot" data-idx="${p.i}" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="3.4" fill="${colorVar}" stroke="var(--bg)" stroke-width="1.2"><title>${escHtml(ts)}: ${p.v.toFixed(1)}% (${runs[p.i].hits}/${runs[p.i].resolved})</title></circle>`;
  }).join("");
  const hits = runs.map((r, i) => {
    const left = i === 0 ? PL : (xFor(i - 1) + xFor(i)) / 2;
    const right = i === runs.length - 1 ? W - PR : (xFor(i) + xFor(i + 1)) / 2;
    const ts = r.run_utc ? fmtUtcAndLocal(r.run_utc) : `Run #${i + 1}`;
    return `<rect class="hist-hit" data-idx="${i}" x="${left.toFixed(1)}" y="${PT}" width="${Math.max(6, right - left).toFixed(1)}" height="${plotH}" fill="transparent"><title>${escHtml(ts)}: ${Number(r.recall_pct).toFixed(1)}% (${r.hits}/${r.resolved})</title></rect>`;
  }).join("");

  const fmtPctDelta = diff => {
    if (diff === null || diff === undefined) return `<span class="muted">baseline</span>`;
    const cls = diff > 0 ? "delta-up" : diff < 0 ? "delta-down" : "delta-flat";
    const s = diff === 0 ? "±0.0%" : `${diff > 0 ? "+" : ""}${diff.toFixed(1)}%`;
    return `<span class="${cls}">${s}</span>`;
  };

  const tableRows = runs.map((r, i) => {
    const prev = i > 0 ? runs[i - 1] : null;
    const diff = prev ? Math.round((r.recall_pct - prev.recall_pct) * 10) / 10 : null;
    const ts = r.run_utc ? fmtUtcAndLocal(r.run_utc) : `Run #${i + 1}`;
    const latestTag = i === runs.length - 1 ? ` <span class="tag tag-neutral" style="font-size:10.5px;padding:1px 5px;margin-left:4px;">LATEST</span>` : "";
    return `<tr class="hist-row" data-idx="${i}">
      <td class="mono wrap-sub" style="font-size:11.5px;">${escHtml(ts)}${latestTag}</td>
      <td class="mono"><b>${Number(r.recall_pct).toFixed(1)}%</b></td>
      <td class="mono">${fmtPctDelta(diff)}</td>
      <td class="mono">${r.hits}/${r.resolved}</td>
      <td class="mono">${r.providers}</td>
    </tr>`;
  }).reverse().join("");

  // Per-provider alerts
  const famAlerts = (Array.isArray(sc.vpn_regression_alerts) ? sc.vpn_regression_alerts : []).filter(a => a.family === fam);
  const alertsHtml = famAlerts.length
    ? `<div style="margin-top:12px;border:1px solid var(--warn-border);background:var(--warn-soft);border-radius:6px;padding:9px 12px;font-size:12px;">
        <b>Provider Recall Alerts (${famAlerts.length})</b>
        <ul style="margin:5px 0 0 18px;padding:0;">
          ${famAlerts.map(a => `<li><b>${escHtml(a.provider)}</b>: <span class="mono">${Number(a.recall_pct).toFixed(1)}%</span> (${a.hits}/${a.resolved}) — ${escHtml((a.reasons || []).join(", "))}</li>`).join("")}
        </ul>
      </div>`
    : "";

  // Dynamic API-sampled relay recall (unbiased complement to static hostnames)
  const dynProvs = (sc.dynamic_api_probes || {})[listKey] || {};
  const dynEntries = Object.entries(dynProvs);
  const dynHtml = dynEntries.length
    ? `<div style="margin-top:12px;">
        <div class="group-label" style="margin-bottom:5px;">Dynamic Live-API Sampled Recall (Unbiased Check)</div>
        <div class="muted-xs" style="margin-bottom:6px;">Random relays sampled directly from provider APIs on the latest refresh (complements fixed reference hostnames; note DNS mostly probes entry IPs rather than separate exit NAT pools).</div>
        <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
          <table>
            <thead><tr><th>Provider</th><th>Hits / Sampled</th><th>Recall</th></tr></thead>
            <tbody>${dynEntries.map(([p, d]) => `<tr><td><b>${escHtml(p)}</b></td><td class="mono">${d.hits}/${d.resolved}</td><td class="mono">${Number(d.recall_pct).toFixed(1)}%</td></tr>`).join("")}</tbody>
          </table>
        </div>
      </div>`
    : `<div class="muted-xs" style="margin-top:10px;">Note: DNS probes primarily measure provider <i>entry</i> IPs; multi-resolver DoH (Cloudflare, Google, DNS.SB, AliDNS) runs on every build to capture rotating round-robin pools. Unbiased live-API relay sampling appears after the next scheduled refresh.</div>`;

  const body = `<div id="vpn-hist-modal-readout" class="hist-readout mono" aria-live="polite"></div>
    <div class="hist-chart-card" style="position:relative;">
      <div class="hist-chart-head">
        <b>Overall ${famLabel} VPN Recall %</b>
        <span class="mono muted-xs">Now <b>${cur.toFixed(1)}%</b> · Min ${min.toFixed(1)}% · Avg ${avg.toFixed(1)}% · Max ${max.toFixed(1)}% · Spread ${rawSpan.toFixed(1)} pts</span>
      </div>
      <div style="position:relative;">
        <svg id="vpn-hist-modal-svg" class="hist-svg" viewBox="0 0 ${W} ${H}" tabindex="0" role="img" aria-label="${famLabel} VPN recall history across ${runs.length} runs. Hover or use left and right arrow keys to inspect each run.">
          <line x1="${PL}" y1="${PT}" x2="${PL}" y2="${PT + plotH}" stroke="var(--border)" stroke-width="1"/>
          <line x1="${PL}" y1="${PT + plotH}" x2="${W - PR}" y2="${PT + plotH}" stroke="var(--border)" stroke-width="1"/>
          <line x1="${PL}" y1="${PT}" x2="${W - PR}" y2="${PT}" stroke="var(--border)" stroke-dasharray="3,3" stroke-width="1"/>
          <line x1="${PL}" y1="${midY}" x2="${W - PR}" y2="${midY}" stroke="var(--border)" stroke-dasharray="2,4" stroke-width="1" opacity="0.6"/>
          <text x="${PL - 8}" y="${PT + 4}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${yMax}%</text>
          <text x="${PL - 8}" y="${Number(midY) + 4}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)" opacity="0.85">${yMid}%</text>
          <text x="${PL - 8}" y="${PT + plotH}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${yMin}%</text>
          <text x="${PL}" y="${H - 8}" text-anchor="start" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${escHtml(firstLbl)}</text>
          ${midLbl ? `<text x="${xFor(midIdx).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${escHtml(midLbl)}</text>` : ""}
          <text x="${W - PR}" y="${H - 8}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${escHtml(lastLbl)}</text>
          ${areaPts ? `<polygon points="${areaPts}" fill="${colorVar}" opacity="0.12"/>` : ""}
          ${pts.length >= 2 ? `<polyline points="${linePts}" fill="none" stroke="${colorVar}" stroke-width="2" stroke-linejoin="round"/>` : ""}
          <line class="hist-crosshair" x1="0" y1="${PT}" x2="0" y2="${PT + plotH}" stroke="${colorVar}" stroke-width="1.2" stroke-dasharray="3,2" opacity="0"/>
          <circle class="hist-active-dot" cx="0" cy="0" r="5.5" fill="${colorVar}" stroke="var(--bg)" stroke-width="2" opacity="0"/>
          ${dots}
          ${hits}
        </svg>
        <div id="vpn-hist-tooltip" class="mono" style="display:none;position:absolute;pointer-events:none;z-index:10;background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:6px 9px;font-size:11px;line-height:1.4;box-shadow:0 4px 12px rgba(0,0,0,0.14);white-space:nowrap;"></div>
      </div>
    </div>
    ${alertsHtml}
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:220px;overflow-y:auto;margin-top:10px;">
      <table>
        <thead><tr><th>Run Time (UTC / Local)</th><th>Recall</th><th>Δ</th><th>Hits / Resolved</th><th>Providers</th></tr></thead>
        <tbody>${tableRows}</tbody>
      </table>
    </div>
    ${dynHtml}`;

  openDetailModal(
    `${famLabel} VPN Recall History`,
    `${runs.length}-run rolling trend (${listKey}) · Hover chart or use arrow keys`,
    `<span class="tag tag-warn">VPN ${famLabel}</span>`,
    body
  );
  setModalDeepLink({ vpn_history: fam });

  let activeIdx = runs.length - 1;
  const readout = document.getElementById("vpn-hist-modal-readout");
  const svg = document.getElementById("vpn-hist-modal-svg");
  const tooltip = document.getElementById("vpn-hist-tooltip");
  const rowEls = [...document.querySelectorAll("#sources-modal-body .hist-row")];

  function updateActive(idx) {
    const c = Math.max(0, Math.min(runs.length - 1, idx));
    activeIdx = c;
    const r = runs[c];
    const prev = c > 0 ? runs[c - 1] : null;
    const diff = prev ? Math.round((r.recall_pct - prev.recall_pct) * 10) / 10 : null;
    const ts = r.run_utc ? fmtUtcAndLocal(r.run_utc) : `Run #${c + 1}`;
    const latestMark = c === runs.length - 1 ? " (latest)" : "";
    if (readout) {
      readout.innerHTML =
        `<span><b>${escHtml(ts)}</b><span class="muted">${latestMark}</span></span>` +
        `<span style="display:flex;flex-wrap:wrap;gap:14px;">` +
        `<span>Recall: <b>${Number(r.recall_pct).toFixed(1)}%</b> (${fmtPctDelta(diff)})</span>` +
        `<span>Hits: <b>${r.hits}/${r.resolved}</b> · ${r.providers} providers</span>` +
        `</span>`;
    }
    if (svg && typeof svg.querySelector === "function") {
      const dot = svg.querySelector(`.hist-dot[data-idx="${c}"]`);
      const ch = svg.querySelector(".hist-crosshair");
      const ad = svg.querySelector(".hist-active-dot");
      if (dot && ch && ad) {
        ch.setAttribute("x1", dot.getAttribute("cx"));
        ch.setAttribute("x2", dot.getAttribute("cx"));
        ch.setAttribute("opacity", "0.75");
        ad.setAttribute("cx", dot.getAttribute("cx"));
        ad.setAttribute("cy", dot.getAttribute("cy"));
        ad.setAttribute("opacity", "1");
      }
    }
    for (const tr of rowEls) tr.classList.toggle("hist-active", Number(tr.getAttribute("data-idx")) === c);
  }
  function showTooltipAt(idx, clientX, clientY) {
    if (!tooltip || !svg || typeof svg.getBoundingClientRect !== "function") return;
    const r = runs[idx];
    const prev = idx > 0 ? runs[idx - 1] : null;
    const diff = prev ? Math.round((r.recall_pct - prev.recall_pct) * 10) / 10 : null;
    const ts = r.run_utc ? fmtUtcAndLocal(r.run_utc) : `Run #${idx + 1}`;
    tooltip.innerHTML = `<div><b>${escHtml(ts)}</b></div><div>${famLabel}: <b>${Number(r.recall_pct).toFixed(1)}%</b> (${fmtPctDelta(diff)})</div><div class="muted">${r.hits}/${r.resolved} · ${r.providers} providers</div>`;
    tooltip.style.display = "block";
    const rect = svg.getBoundingClientRect();
    const relX = clientX - rect.left;
    const relY = clientY - rect.top;
    const placeLeft = relX > rect.width * 0.62;
    tooltip.style.left = placeLeft ? `${Math.max(4, relX - (tooltip.offsetWidth || 170) - 12)}px` : `${Math.min(Math.max(4, rect.width - 180), relX + 12)}px`;
    tooltip.style.top = `${Math.max(4, Math.min(rect.height - 54, relY - 14))}px`;
  }
  if (svg && typeof svg.querySelectorAll === "function") {
    const nearestIdxFromEvent = e => {
      if (runs.length <= 1 || typeof svg.getBoundingClientRect !== "function") return 0;
      const rect = svg.getBoundingClientRect();
      if (!rect.width) return activeIdx;
      const svgX = ((e.clientX - rect.left) / rect.width) * W;
      const frac = Math.max(0, Math.min(1, (svgX - PL) / plotW));
      return Math.round(frac * (runs.length - 1));
    };
    svg.addEventListener("mousemove", e => {
      const idx = nearestIdxFromEvent(e);
      updateActive(idx);
      showTooltipAt(idx, e.clientX, e.clientY);
    });
    svg.addEventListener("mouseleave", () => {
      if (tooltip) tooltip.style.display = "none";
    });
    svg.querySelectorAll(".hist-hit").forEach(rect => {
      const idx = Number(rect.getAttribute("data-idx"));
      rect.addEventListener("mouseenter", e => { updateActive(idx); showTooltipAt(idx, e.clientX, e.clientY); });
      rect.addEventListener("click", () => updateActive(idx));
    });
    svg.addEventListener("keydown", e => {
      if (e.key === "ArrowLeft") { e.preventDefault(); updateActive(activeIdx - 1); }
      else if (e.key === "ArrowRight") { e.preventDefault(); updateActive(activeIdx + 1); }
    });
  }
  for (const tr of rowEls) {
    const idx = Number(tr.getAttribute("data-idx"));
    tr.addEventListener("mouseenter", () => updateActive(idx));
    tr.addEventListener("click", () => updateActive(idx));
  }
  updateActive(runs.length - 1);
}

let LIST_ANALYSIS_CACHE = null;
async function loadAllListAnalysis() {
  if (LIST_ANALYSIS_CACHE) return LIST_ANALYSIS_CACHE;
  const resp = await fetch("./lists/list_analysis.json", { cache: "no-cache" });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  LIST_ANALYSIS_CACHE = await resp.json();
  return LIST_ANALYSIS_CACHE;
}

const EXT_RECALL_ORDER = ["sans_isc_top500", "abuseipdb_s100_1d", "c2intelfeeds_30d"];
let EXT_RECALL_REQ_ID = 0;

function _extRecallPosture(fd) {
  if (!fd || !fd.ok) return "warn";
  if (fd.role === "informational") return "warn";
  const p = Number(fd.blockable_core_pct || 0);
  if (fd.id === "sans_isc_top500") return p >= 85 ? "good" : (p >= 70 ? "warn" : "bad");
  if (fd.id === "abuseipdb_s100_1d") return p >= 40 ? "good" : (p >= 25 ? "warn" : "bad");
  return "warn";
}

function renderExternalRecallSection(sc) {
  const sec = document.getElementById("ext-recall-section");
  const grid = document.getElementById("ext-recall-grid");
  const metaEl = document.getElementById("ext-recall-meta");
  if (!sec || !grid) return;

  const ext = sc?.external_recall || {};
  const keys = EXT_RECALL_ORDER.filter(k => ext[k]).concat(
    Object.keys(ext).filter(k => !EXT_RECALL_ORDER.includes(k))
  );
  if (!keys.length) {
    sec.style.display = "none";
    return;
  }
  sec.style.display = "block";
  const alerts = Array.isArray(sc?.external_recall_alerts) ? sc.external_recall_alerts : [];
  if (metaEl) {
    const okCnt = keys.filter(k => ext[k]?.ok).length;
    metaEl.textContent = alerts.length
      ? `${okCnt}/${keys.length} ok · ${alerts.length} alert(s)`
      : `${okCnt}/${keys.length} feeds checked`;
  }

  grid.innerHTML = keys.map(fid => {
    const fd = ext[fid];
    if (!fd) return "";
    const posture = _extRecallPosture(fd);
    const roleTag = fd.role === "canary"
      ? `<span class="tag tag-neutral" style="font-size:10.5px;padding:1px 5px;">CANARY</span>`
      : `<span class="tag tag-warn" style="font-size:10.5px;padding:1px 5px;">INFO</span>`;
    if (!fd.ok) {
      return `<div class="dc-tier-card posture-warn">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:4px;">
          <b style="font-size:12px;">${escHtml(fd.label || fid)}</b>${roleTag}
        </div>
        <div class="muted-sm">Skipped on latest run: ${escHtml(fd.error || "unavailable")}</div>
      </div>`;
    }
    const al = alerts.find(a => a.id === fid);
    const alDot = al ? `<span class="dot dot-bad" style="width:6px;height:6px;display:inline-block;margin-right:4px;" title="${escHtml((al.reasons || []).join(", "))}"></span>` : "";
    const tagCls = posture === "good" ? "tag-good" : (posture === "bad" ? "tag-bad" : "tag-warn");
    const headline = `${Number(fd.blockable_core_pct || 0).toFixed(1)}%`;
    return `<div class="dc-tier-card posture-${posture}" style="cursor:pointer;" data-action="ext-recall" data-id="${escHtml(fid)}" tabindex="0" role="button" title="Click to inspect ${escHtml(fd.label || fid)} breakdown and trend">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:5px;">
        <b style="font-size:12px;">${alDot}${escHtml(fd.label || fid)} <span class="muted" style="font-weight:400;">↗</span></b>
        <span class="tag ${tagCls}">${headline}</span>
      </div>
      <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:6px;">
        <span class="muted-xs">${escHtml(fd.category || "")} · ${(fd.total || 0).toLocaleString()} IPs</span>
        <span style="display:inline-flex;align-items:center;gap:4px;">${roleTag}<span id="ext-spark-${escHtml(fid)}"></span></span>
      </div>
      <div class="mono muted-xs" style="display:flex;flex-wrap:wrap;gap:4px 10px;">
        <span>Core <b>${Number(fd.core_pct || 0).toFixed(1)}%</b></span>
        <span>Any <b>${Number(fd.any_block_pct || 0).toFixed(1)}%</b></span>
        <span>Tier2 <b>${Number(fd.dc_tier2_pct || 0).toFixed(1)}%</b></span>
        <span>Cloud <b>${Number(fd.allow_excluded_pct || 0).toFixed(1)}%</b></span>
        <span>Unlisted <b>${Number(fd.unlisted_pct || 0).toFixed(1)}%</b></span>
      </div>
    </div>`;
  }).join("");

  const reqId = ++EXT_RECALL_REQ_ID;
  loadHistoryData().then(histDoc => {
    if (reqId !== EXT_RECALL_REQ_ID) return;
    const runs = Array.isArray(histDoc?.external_recall) ? histDoc.external_recall : [];
    for (const fid of keys) {
      const el = document.getElementById(`ext-spark-${fid}`);
      if (!el) continue;
      const vals = runs
        .map(r => (r?.feeds?.[fid] && typeof r.feeds[fid].blockable_core_pct === "number") ? Number(r.feeds[fid].blockable_core_pct) : null)
        .filter(v => typeof v === "number");
      if (!vals.length && ext[fid]?.ok) vals.push(Number(ext[fid].blockable_core_pct || 0));
      if (vals.length) {
        const col = _extRecallPosture(ext[fid]) === "good" ? "var(--good)" : (_extRecallPosture(ext[fid]) === "bad" ? "var(--bad)" : "var(--warn)");
        el.innerHTML = buildMiniVpnSparkSvg(vals, col);
      }
    }
  }).catch(() => {});
}

async function showExternalRecallModal(feedId) {
  const seq = ++MODAL_RENDER_SEQ;
  const sc = MANIFEST?.scorecard || {};
  const fd = (Object.prototype.hasOwnProperty.call(sc.external_recall || {}, feedId)) ? sc.external_recall[feedId] : null;
  if (!fd || !fd.ok) return;
  const histDoc = await loadHistoryData().catch(() => ({}));
  if (seq !== MODAL_RENDER_SEQ) return;
  let runs = (Array.isArray(histDoc?.external_recall) ? histDoc.external_recall : [])
    .filter(r => r?.feeds?.[feedId] && typeof r.feeds[feedId].blockable_core_pct === "number")
    .map(r => ({ run_utc: String(r.run_utc || ""), ...r.feeds[feedId] }));
  if (!runs.length) {
    runs = [{
      run_utc: String(fd.checked_utc || MANIFEST?.updated_utc || ""),
      total: fd.total,
      blockable: fd.blockable,
      core_pct: fd.core_pct,
      any_block_pct: fd.any_block_pct,
      blockable_core_pct: fd.blockable_core_pct,
      blockable_any_block_pct: fd.blockable_any_block_pct,
      dc_tier2_pct: fd.dc_tier2_pct,
      unlisted_pct: fd.unlisted_pct,
    }];
  }

  const vals = runs.map(r => Number(r.blockable_core_pct));
  const min = Math.min(...vals);
  const max = Math.max(...vals);
  const rawSpan = max - min;
  const yMin = Math.max(0, Math.floor((min - (rawSpan < 4 ? 5 : rawSpan * 0.2)) / 5) * 5);
  const yMax = Math.min(100, Math.ceil((max + (rawSpan < 4 ? 2 : rawSpan * 0.15)) / 5) * 5);
  const span = Math.max(1, yMax - yMin);
  const yMid = Math.round(((yMin + yMax) / 2) * 10) / 10;
  const W = 720, H = 152, PL = 58, PR = 20, PT = 14, PB = 26;
  const plotW = W - PL - PR, plotH = H - PT - PB;
  const xFor = i => runs.length === 1 ? PL + plotW / 2 : PL + (i / (runs.length - 1)) * plotW;
  const yFor = v => PT + plotH - ((v - yMin) / span) * plotH;
  const midY = (PT + plotH / 2).toFixed(1);
  const colorVar = _extRecallPosture(fd) === "good" ? "var(--good)" : (_extRecallPosture(fd) === "bad" ? "var(--bad)" : "var(--warn)");
  const pts = vals.map((v, i) => ({ i, x: xFor(i), y: yFor(v), v }));
  const linePts = pts.map(p => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const dots = pts.map(p => {
    const ts = runs[p.i].run_utc ? fmtUtcAndLocal(runs[p.i].run_utc) : `Run #${p.i + 1}`;
    return `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="3.4" fill="${colorVar}" stroke="var(--bg)" stroke-width="1.2"><title>${escHtml(ts)}: non-cloud core ${p.v.toFixed(1)}% (raw ${Number(runs[p.i].core_pct || 0).toFixed(1)}%)</title></circle>`;
  }).join("");
  const firstLbl = runs[0].run_utc ? fmtShortLocalAxisTime(runs[0].run_utc) : "Oldest";
  const lastLbl = runs[runs.length - 1].run_utc ? fmtShortLocalAxisTime(runs[runs.length - 1].run_utc) : "Latest";

  const topRows = (fd.top_lists || []).map(tl =>
    `<tr><td class="mono"><button type="button" class="asn-link" data-action="show-list" data-key="${escHtml(tl.list)}">${escHtml(tl.list)}</button></td><td class="mono">${(tl.hits || 0).toLocaleString()}</td><td class="mono">${Number(tl.pct || 0).toFixed(1)}%</td></tr>`
  ).join("") || `<tr><td colspan="3" class="muted-sm">No matching lists recorded.</td></tr>`;

  const missedHtml = (Array.isArray(fd.sample_unlisted) && fd.sample_unlisted.length)
    ? `<div style="margin-top:12px;"><div class="group-label" style="margin-bottom:4px;">Sample Completely Unlisted IPs</div><div class="mono muted-sm" style="word-break:break-all;">${fd.sample_unlisted.map(escHtml).join(", ")}</div></div>`
    : "";
  const safePage = safeUrl(String(fd.source_page || ""));
  const srcLink = safePage ? ` · <a href="${escHtml(safePage)}" target="_blank" rel="noopener noreferrer">Source ↗</a>` : "";

  const body = `<div class="muted-sm" style="margin-bottom:10px;">${escHtml(fd.note || "")}${fd.updated_hint ? ` · <span class="mono">${escHtml(fd.updated_hint)}</span>` : ""}${srcLink}</div>
    <div class="stats-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:8px;margin-bottom:12px;">
      <div class="dc-tier-card posture-${_extRecallPosture(fd)}"><div class="muted-xs">Non-cloud Core</div><div class="mono" style="font-size:16px;font-weight:700;">${Number(fd.blockable_core_pct || 0).toFixed(1)}%</div><div class="muted-xs mono">${(fd.blockable_core_hits || 0).toLocaleString()} / ${(fd.blockable || 0).toLocaleString()}</div></div>
      <div class="dc-tier-card"><div class="muted-xs">Raw Core</div><div class="mono" style="font-size:16px;font-weight:700;">${Number(fd.core_pct || 0).toFixed(1)}%</div><div class="muted-xs mono">${(fd.core_hits || 0).toLocaleString()} / ${(fd.total || 0).toLocaleString()}</div></div>
      <div class="dc-tier-card"><div class="muted-xs">Any Block / Challenge</div><div class="mono" style="font-size:16px;font-weight:700;">${Number(fd.any_block_pct || 0).toFixed(1)}%</div><div class="muted-xs mono">non-cloud ${Number(fd.blockable_any_block_pct || 0).toFixed(1)}%</div></div>
      <div class="dc-tier-card"><div class="muted-xs">Hosting (dc_tier2)</div><div class="mono" style="font-size:16px;font-weight:700;">${Number(fd.dc_tier2_pct || 0).toFixed(1)}%</div><div class="muted-xs mono">${(fd.dc_tier2_hits || 0).toLocaleString()} IPs</div></div>
      <div class="dc-tier-card"><div class="muted-xs">Cloud / Allow Excl.</div><div class="mono" style="font-size:16px;font-weight:700;">${Number(fd.allow_excluded_pct || 0).toFixed(1)}%</div><div class="muted-xs mono">${(fd.allow_excluded || 0).toLocaleString()} IPs</div></div>
      <div class="dc-tier-card"><div class="muted-xs">Completely Unlisted</div><div class="mono" style="font-size:16px;font-weight:700;">${Number(fd.unlisted_pct || 0).toFixed(1)}%</div><div class="muted-xs mono">${(fd.unlisted || 0).toLocaleString()} IPs</div></div>
    </div>
    <div class="hist-chart-card">
      <div class="hist-chart-head">
        <b>Non-cloud Core Recall Trend (${runs.length} run${runs.length === 1 ? "" : "s"})</b>
        <span class="mono muted-xs">Now ${Number(fd.blockable_core_pct || 0).toFixed(1)}% · Min ${min.toFixed(1)}% · Max ${max.toFixed(1)}%</span>
      </div>
      <svg class="hist-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="${escHtml(fd.label || feedId)} recall trend">
        <line x1="${PL}" y1="${PT}" x2="${PL}" y2="${PT + plotH}" stroke="var(--border)" stroke-width="1"/>
        <line x1="${PL}" y1="${PT + plotH}" x2="${W - PR}" y2="${PT + plotH}" stroke="var(--border)" stroke-width="1"/>
        <line x1="${PL}" y1="${midY}" x2="${W - PR}" y2="${midY}" stroke="var(--border)" stroke-dasharray="2,4" stroke-width="1" opacity="0.6"/>
        <text x="${PL - 8}" y="${PT + 4}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${yMax}%</text>
        <text x="${PL - 8}" y="${Number(midY) + 4}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${yMid}%</text>
        <text x="${PL - 8}" y="${PT + plotH}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${yMin}%</text>
        <text x="${PL}" y="${H - 8}" text-anchor="start" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${escHtml(firstLbl)}</text>
        <text x="${W - PR}" y="${H - 8}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${escHtml(lastLbl)}</text>
        ${pts.length >= 2 ? `<polyline points="${linePts}" fill="none" stroke="${colorVar}" stroke-width="2" stroke-linejoin="round"/>` : ""}
        ${dots}
      </svg>
    </div>
    <div style="margin-top:12px;">
      <div class="group-label" style="margin-bottom:5px;">Top Matching Lists (raw % of ${(fd.total || 0).toLocaleString()} IPs)</div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table><thead><tr><th>List</th><th>Hits</th><th>% of Feed</th></tr></thead><tbody>${topRows}</tbody></table>
      </div>
    </div>
    ${missedHtml}`;

  openDetailModal(
    `${fd.label || feedId} — External Recall`,
    `${fd.category || "Benchmark"} · ${fd.role === "canary" ? "Canary (alerts on drops)" : "Informational blind-spot tracker"} · Checked ${fd.checked_utc || "—"}`,
    fd.role === "canary" ? `<span class="tag tag-neutral">READ-ONLY CANARY</span>` : `<span class="tag tag-warn">BLIND-SPOT INFO</span>`,
    body
  );
}

let VPN_INTEL_CACHE = null;
async function loadVpnIntelligence() {
  if (VPN_INTEL_CACHE) return VPN_INTEL_CACHE;
  const resp = await fetch("./lists/vpn_intelligence.json", { cache: "no-cache" });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  VPN_INTEL_CACHE = await resp.json();
  return VPN_INTEL_CACHE;
}

async function showVpnIntelligenceModal() {
  const backLinks = `<div class="btn-row" style="margin-top:0;margin-bottom:12px;">
    <button type="button" class="btn btn-xs" data-action="show-list" data-key="ultimate_vpn_ipv4">← Back to VPN IPv4 Details</button>
    <button type="button" class="btn btn-xs" data-action="show-list" data-key="ultimate_vpn_ipv6">VPN IPv6 Details</button>
    <button type="button" class="btn btn-xs" data-action="vpn-history" data-family="ipv4">Recall History</button>
  </div>`;
  openDetailModal(
    "VPN Intelligence & Confidence Tiers",
    "Loading lists/vpn_intelligence.json…",
    `<span class="tag tag-warn">VPN INTEL</span>`,
    `${backLinks}<div class="muted" style="padding:12px 0;">Loading VPN intelligence…</div>`
  );
  const seq = MODAL_RENDER_SEQ;
  setModalDeepLink({ vpn_intel: "1" });
  let d;
  try {
    d = await loadVpnIntelligence();
  } catch (err) {
    if (seq !== MODAL_RENDER_SEQ) return;
    const b = document.getElementById("sources-modal-body");
    if (b) b.innerHTML = `${backLinks}<div class="muted"><code>lists/vpn_intelligence.json</code> will populate on the next pipeline refresh (${escHtml(err.message)}).</div>`;
    return;
  }
  if (seq !== MODAL_RENDER_SEQ) return;

  const tiers = d.confidence_tiers || {};
  const tierCards = ["tier_a_verified", "tier_b_observed"].map(tk => {
    const t = tiers[tk];
    if (!t) return "";
    return `<div style="border:1px solid var(--border);border-radius:6px;padding:10px 12px;background:var(--bg);flex:1;min-width:220px;">
      <div class="group-label" style="margin-bottom:4px;">${escHtml(t.label)}</div>
      <div class="mono" style="font-size:15px;font-weight:700;">${Number(t.ok || 0)}/${Number(t.sources || 0)} sources OK · ${Number(t.unique_entries || 0).toLocaleString()} unique</div>
      <div class="muted-xs" style="margin-top:4px;">${escHtml(t.description || "")}</div>
    </div>`;
  }).join("");

  const sc = d.sticky_cache || {};
  const scRows = [
    ...((sc.ipv4?.sources || []).map(r => ({ ...r, fam: "IPv4" }))),
    ...((sc.ipv6?.sources || []).map(r => ({ ...r, fam: "IPv6" }))),
  ].map(r => `<tr>
    <td class="mono"><b>${escHtml(r.source)}</b></td>
    <td class="mono">${r.fam}</td>
    <td class="mono">${Number(r.cached_ips || 0).toLocaleString()}</td>
    <td class="mono">${Number(r.multi_hit_ips || 0).toLocaleString()}</td>
    <td class="mono">${r.median_age_days ?? 0}d / ${r.max_age_days ?? 0}d</td>
  </tr>`).join("");

  const asnCls = d.asn_classification || {};
  const dedRows = (asnCls.top_dedicated_asns || []).slice(0, 8).map(r =>
    `<tr><td class="mono">AS${escHtml(r.asn)}</td><td class="wrap-cell muted-sm">${escHtml(r.org || "—")}</td><td class="mono">${Number(r.ips || 0).toLocaleString()}</td><td><span class="tag tag-good" style="font-size:10.5px;padding:1px 5px;">DEDICATED</span></td></tr>`
  ).join("");
  const shRows = (asnCls.top_shared_hosting_asns || []).slice(0, 8).map(r =>
    `<tr><td class="mono">AS${escHtml(r.asn)}</td><td class="wrap-cell muted-sm">${escHtml(r.org || "—")}</td><td class="mono">${Number(r.ips || 0).toLocaleString()}</td><td><span class="tag tag-bad" style="font-size:10.5px;padding:1px 5px;">SHARED</span></td></tr>`
  ).join("");

  const tc = d.tier_c_candidates || {};
  const tcRows = [
    ...((tc.ipv4_candidates || []).slice(0, 8).map(r => ({ ...r, fam: "IPv4", cnt: r.observed_ips }))),
    ...((tc.ipv6_candidates || []).slice(0, 6).map(r => ({ ...r, fam: "IPv6", cnt: r.observed_entries }))),
  ].map(r => `<tr>
    <td class="mono">${escHtml(r.cidr)}</td>
    <td class="mono">${r.fam}</td>
    <td class="mono">${Number(r.cnt || 0).toLocaleString()}</td>
    <td class="wrap-cell muted-sm">${r.asn ? `AS${r.asn} ` : ""}${escHtml(r.org || "—")}</td>
    <td><span class="tag ${r.classification === "dedicated_vpn" ? "tag-good" : "tag-warn"}" style="font-size:10.5px;padding:1px 5px;">${r.classification === "dedicated_vpn" ? "LOW RISK" : "SHARED"}</span></td>
  </tr>`).join("");

  const gapRows = (d.provider_gap_matrix || []).slice(0, 18).map(r => `<tr>
    <td class="mono">${r.family.toUpperCase()}</td>
    <td><b>${escHtml(r.provider)}</b></td>
    <td class="mono">${r.dns_resolved ? `${r.dns_hits}/${r.dns_resolved} (${r.dns_recall_pct}%)` : "—"}</td>
    <td class="mono">${r.api_resolved ? `${r.api_hits}/${r.api_resolved} (${r.api_recall_pct}%)` : "—"}</td>
    <td>${r.uses_sticky_cache ? `<span class="tag tag-good" style="font-size:10.5px;padding:1px 5px;">STICKY 14d</span>` : `<span class="muted-xs">—</span>`}</td>
  </tr>`).join("");

  const exports = Array.isArray(d.exports) ? d.exports : [];
  const populatedExports = exports.filter(e => Number(e.entries || 0) > 0);
  const emptyExports = exports.filter(e => Number(e.entries || 0) === 0);
  const exportRows = populatedExports.map(e => {
    const rel = String(e.file || "").replace(/^lists\//, "");
    const localHref = /^vpn_intel\/[a-z0-9_.-]+\.txt$/.test(rel) ? `./lists/${rel}` : "#";
    const pagesUrl = `${PAGES_BASE}/${rel}`;
    const rawUrl = `${RAW_BASE}/${rel}`;
    const riskTag = e.key === "tier_c_shared_ipv4"
      ? ` <span class="tag tag-bad" style="font-size:10.5px;padding:1px 5px;">HIGH RISK</span>`
      : (e.key === "tier_c_dedicated_ipv4"
        ? ` <span class="tag tag-good" style="font-size:10.5px;padding:1px 5px;">DEDICATED</span>`
        : (e.key === "tier_c_clusters_ipv6" ? ` <span class="tag tag-warn" style="font-size:10.5px;padding:1px 5px;">REVIEW</span>` : ""));
    const cntText = e.family === "ipv4" && typeof e.ips === "number"
      ? `${Number(e.entries || 0).toLocaleString()} CIDRs<div class="muted-xs mono">${e.ips.toLocaleString()} IPs</div>`
      : `${Number(e.entries || 0).toLocaleString()} CIDRs`;
    const fname = String(e.file || "").split("/").pop() || "list.txt";
    return `<tr>
      <td class="wrap-cell"><b>${escHtml(e.label || e.key)}</b>${riskTag}<div class="muted-xs">${escHtml(e.note || "")}</div></td>
      <td class="mono exp-meta">${escHtml((e.family || "").toUpperCase())}</td>
      <td class="mono exp-meta">${cntText}</td>
      <td class="mono exp-meta">${fmtSize(e.size_bytes || 0)}</td>
      <td class="exp-actions" style="white-space:nowrap;">
        <a class="btn btn-xs" href="${escHtml(localHref)}" target="_blank" rel="noopener noreferrer" title="Open plain-text list in new tab">View ↗</a>
        <a class="btn btn-xs" href="${escHtml(localHref)}" download="${escHtml(fname)}" title="Download ${escHtml(fname)}">Download</a>
        <button type="button" class="btn btn-xs" data-copy="${escHtml(pagesUrl)}" title="Copy GitHub Pages URL: ${escHtml(pagesUrl)}">Copy URL</button>
        <button type="button" class="btn btn-xs" data-copy="${escHtml(rawUrl)}" title="Copy raw GitHub URL: ${escHtml(rawUrl)}">Raw</button>
      </td>
    </tr>`;
  }).join("");
  const emptyExportsNote = emptyExports.length
    ? `<div class="muted-xs" style="margin-top:6px;padding:7px 10px;border:1px dashed var(--border);border-radius:6px;background:var(--bg);"><b>0 pending new IPs</b> in ${emptyExports.length} tier${emptyExports.length === 1 ? "" : "s"} (${emptyExports.map(e => escHtml(e.label || e.key)).join(" · ")}). All valid entries from those tiers are already merged into <code>ultimate_vpn_*</code>.</div>`
    : "";

  const rotProbes = MANIFEST?.scorecard?.rotating_hostname_probes || {};
  const rotKeys = Object.keys(rotProbes).sort();
  const rotRows = rotKeys.map(p => {
    const r = rotProbes[p];
    const pct = Number(r.recall_pct || 0);
    const cls = pct >= 95 ? "tag-good" : (pct >= 80 ? "tag-warn" : "tag-bad");
    return `<tr><td><b>${escHtml(p)}</b></td><td class="mono">${r.hosts_sampled}/${r.fleet_size}</td><td class="mono">${r.hits}/${r.resolved}</td><td><span class="tag ${cls}">${pct.toFixed(1)}%</span></td><td class="mono">${r.learned_new > 0 ? `+${r.learned_new}` : "0"}</td></tr>`;
  }).join("");
  const plInfo = d.probe_learned || MANIFEST?.scorecard?.probe_learned || {};
  const inv = MANIFEST?.scorecard?.host_inventory || {};
  const invTotals = inv.totals || {};
  const fullFleet = Number(invTotals.unique_hostnames || 0) > 0;
  const rotSection = rotKeys.length
    ? `<div style="height:14px;"></div>
    <div class="group-label" style="margin-bottom:6px;">7. ${fullFleet ? `Full VPN Host Inventory (${Number(invTotals.providers || rotKeys.length).toLocaleString()} Providers · ${Number(invTotals.unique_hostnames).toLocaleString()} Hosts · ${Number(invTotals.unique_ipv4 || 0).toLocaleString()} v4 / ${Number(invTotals.unique_ipv6 || 0).toLocaleString()} v6 IPs)` : `Rotating Hostname Fleet Sampler (${rotKeys.length} Providers · ${Number(plInfo.cached_v4 ?? plInfo.ipv4_count ?? 0).toLocaleString()} v4 learned cached)`}</div>
    <div class="muted-xs" style="margin-bottom:6px;">${fullFleet
      ? `Every known server hostname per provider resolved A+AAAA each refresh via multi-resolver DoH — no sampling. Full host→IP map: <a href="./lists/vpn_intel/host_inventory.json" target="_blank" rel="noopener noreferrer">host_inventory.json</a> · per-provider lists under <code>lists/vpn_intel/providers/</code> · <a href="./lists/vpn_intel/all_providers_ipv4.txt" target="_blank" rel="noopener noreferrer">all_providers_ipv4.txt</a> · <a href="./lists/vpn_intel/coverage_matrix.json" target="_blank" rel="noopener noreferrer">coverage_matrix.json</a>. Safe missed IPs feed <code>Probe_Learned</code> → <code>ultimate_vpn_ipv4.txt</code>.`
      : `Samples 12 random hostnames per provider each refresh (hourly seed) via multi-resolver DoH. Safe missed IPs feed <code>Probe_Learned</code> → <code>curated_live_new_ipv4.txt</code> → <code>ultimate_vpn_ipv4.txt</code>.`}</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:220px;overflow-y:auto;">
      <table><thead><tr><th>Provider</th><th>${fullFleet ? "Hosts Checked / Fleet" : "Sampled / Fleet"}</th><th>Hits / IPs</th><th>Recall</th><th>Learned</th></tr></thead><tbody>${rotRows}</tbody></table>
    </div>`
    : "";

  const body = `${backLinks}
    <div class="group-label" style="margin-bottom:6px;">1. Confidence Tiers${renderHelpTip("tip-modal-vpn-tiers", "Help for VPN confidence tiers", `<b>Tier A (Verified):</b> official provider relay APIs, OpenVPN/WireGuard bundles, and verified BGP/ASN feeds. <b>Tier B (Observed):</b> rotating DNS hostnames, Certspotter CT, ECS GeoDNS, and <code>Probe_Learned</code> exits filtered against cloud/residential safelists.`)}</div>
    <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;">${tierCards}</div>

    <div class="group-label" style="margin-bottom:6px;">2. Strictly New / Unlisted IPs — Not On Any Existing List (${populatedExports.length} active${emptyExports.length ? ` · ${emptyExports.length} empty` : ""})</div>
    <div class="muted-xs" style="margin-bottom:6px;">Exports under <code>lists/vpn_intel/</code>. <code>curated_live_new_ipv4.txt</code> holds only the net-new live rotating-DNS VPN IPs not in external aggregates/Gluetun/Tier A APIs (and feeds into <code>ultimate_vpn_ipv4.txt</code>); the remaining <code>tier_*</code> exports are strictly absent from <code>ultimate_vpn_*</code> and all other lists. Single IPs are bare for direct UniFi/EDL compatibility.</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table class="intel-exports-table"><thead><tr><th>List</th><th>Family</th><th>Count</th><th>Size</th><th>Actions</th></tr></thead><tbody>${exportRows || `<tr><td colspan="5" class="muted" style="text-align:center;">No pending unlisted IPs outside existing lists.</td></tr>`}</tbody></table>
    </div>
    ${emptyExportsNote}
    <div style="height:14px;"></div>

    <div class="group-label" style="margin-bottom:6px;">3. Sticky Rotating-DNS Cache (${sc.ttl_days || 14}-Day TTL · ${Number(sc.ipv4?.total_cached_ips || 0).toLocaleString()} v4 · ${Number(sc.ipv6?.total_cached_ips || 0).toLocaleString()} v6)${renderHelpTip("tip-modal-vpn-sticky", "Help for sticky rotating-DNS cache", `GeoDNS/round-robin VPN hostnames return only a subset of exits on any single query. Retaining observed IPs for <b>14 days</b> (tracking <code>first_seen</code>, <code>last_seen</code>, and <b>Multi-Hit</b> recurrence) keeps coverage stable across refreshes without holding stale IPs forever.`)}</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:200px;overflow-y:auto;margin-bottom:14px;">
      <table><thead><tr><th>Source</th><th>Family</th><th>Cached IPs</th><th>Multi-Hit</th><th>Median / Max Age</th></tr></thead><tbody>${scRows || `<tr><td colspan="5" class="muted" style="text-align:center;">Cache populates on the next live refresh.</td></tr>`}</tbody></table>
    </div>

    <div class="group-label" style="margin-bottom:6px;">4. Dedicated VPN vs. Shared Hosting ASNs (DB-IP Lite)</div>
    ${asnCls.dbip_available ? `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:10px;margin-bottom:14px;">
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;"><table><thead><tr><th>Dedicated ASN</th><th>Org</th><th>IPv4s</th><th>Type</th></tr></thead><tbody>${dedRows || `<tr><td colspan="4" class="muted">—</td></tr>`}</tbody></table></div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;"><table><thead><tr><th>Shared ASN</th><th>Org</th><th>IPv4s</th><th>Risk</th></tr></thead><tbody>${shRows || `<tr><td colspan="4" class="muted">—</td></tr>`}</tbody></table></div>
    </div>` : `<div class="muted-sm" style="margin-bottom:14px;">DB-IP Lite classification unavailable on last run.</div>`}

    <div class="group-label" style="margin-bottom:6px;">5. Tier C Dense Clusters — Review Only (Not Auto-Blocked)${renderHelpTip("tip-modal-vpn-tierc", "Help for Tier C review-only clusters", `Highlights dense <code>/24</code> (IPv4) or <code>/48</code> (IPv6) subnets with many observed VPN exits. Kept <b>review-only</b> (never auto-merged into <code>ultimate_vpn_*</code>) so shared-hosting neighbors aren't overblocked.`)}</div>
    <div class="muted-xs" style="margin-bottom:6px;">${escHtml(tc.note || "")}</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:210px;overflow-y:auto;margin-bottom:14px;">
      <table><thead><tr><th>Cluster</th><th>Family</th><th>Exits</th><th>Dominant ASN / Org</th><th>Subnet Risk</th></tr></thead><tbody>${tcRows || `<tr><td colspan="5" class="muted" style="text-align:center;">No clusters above threshold.</td></tr>`}</tbody></table>
    </div>

    <div class="group-label" style="margin-bottom:6px;">6. Provider Recall &amp; Gap Matrix</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:220px;overflow-y:auto;">
      <table><thead><tr><th>Family</th><th>Provider</th><th>DNS Recall</th><th>Dynamic API</th><th>Cache</th></tr></thead><tbody>${gapRows || `<tr><td colspan="5" class="muted" style="text-align:center;">No probe data yet.</td></tr>`}</tbody></table>
    </div>
    ${rotSection}
    <div class="muted-xs" style="margin-top:6px;">Updated ${escHtml(d.updated_utc || "")}${d.dbip_vintage ? ` · DB-IP Lite ${escHtml(d.dbip_vintage)}` : ""}.</div>`;

  openDetailModal(
    "VPN Intelligence & Confidence Tiers",
    `${Number(sc.ipv4?.total_cached_ips || 0).toLocaleString()} sticky v4 · ${Number(sc.ipv6?.total_cached_ips || 0).toLocaleString()} sticky v6 · Review-only Tier C clusters separated`,
    `<span class="tag tag-warn">VPN INTEL</span>`,
    body
  );
  setModalDeepLink({ vpn_intel: "1" });
}

async function showListAnalysisModal(listKey) {
  if (listKey === "residential_proxies_ipv4" || listKey === "residential_proxies_top100k_ipv4") {
    return showResidentialAnalysisModal(listKey);
  }
  const meta = (MANIFEST?.lists || {})[listKey] || (MANIFEST?.ipv6_lists || {})[listKey];
  if (!meta) return;
  const info = META_INFO[listKey] || { label: listKey, posture: "warn" };
  const backBtnHtml = `<div class="btn-row" style="margin-top:0;margin-bottom:12px;"><button type="button" class="btn btn-xs" data-action="show-list" data-key="${escHtml(listKey)}">← Back to ${escHtml(info.label)} Details</button></div>`;
  openDetailModal(
    `${info.label} — List Analysis`,
    "Loading lists/list_analysis.json…",
    postureTag(listKey),
    `${backBtnHtml}<div class="muted" style="padding:12px 0;">Loading analytics for <code>${escHtml(listKey)}</code>…</div>`
  );
  const seq = MODAL_RENDER_SEQ;
  setModalDeepLink({ analysis: listKey });

  let doc;
  try {
    doc = await loadAllListAnalysis();
  } catch (err) {
    if (seq !== MODAL_RENDER_SEQ) return;
    const b = document.getElementById("sources-modal-body");
    if (b) b.innerHTML = `${backBtnHtml}<div class="muted">Could not load <code>lists/list_analysis.json</code> (${escHtml(err.message)}).</div>`;
    return;
  }
  if (seq !== MODAL_RENDER_SEQ) return;
  const d = hasOwn(doc.lists, listKey) ? doc.lists[listKey] : null;
  if (!d) {
    const b = document.getElementById("sources-modal-body");
    if (b) b.innerHTML = `${backBtnHtml}<div class="muted">No precomputed analysis entry found for <code>${escHtml(listKey)}</code> yet.</div>`;
    return;
  }

  const isV4 = d.family !== "ipv6";
  const churn = d.churn || {};
  const dens = d.density || {};
  const ov = Array.isArray(d.cross_list_overlap) ? d.cross_list_overlap : [];
  const cls = d.asn_classification || {};
  const unitLbl = d.unit || (isV4 ? "IPs" : "CIDRs");

  // 1. Churn & persistence decay
  const horizons = churn.horizons || [];
  const hasAnyHorizon = horizons.some(h => h.available && typeof h.retention_pct === "number");
  const horizonCards = hasAnyHorizon
    ? horizons.map(h => {
        const val = h.available && typeof h.retention_pct === "number" ? `${h.retention_pct.toFixed(1)}%` : "Pending";
        const sub = h.available ? `${h.retained}/${h.cohort_size} kept (${h.age_days}d)` : `Need ≥${h.days}d snapshots`;
        return `<div style="border:1px solid var(--border);border-radius:6px;padding:8px 10px;background:var(--bg);min-width:110px;flex:1;">
          <div class="muted-xs mono">${h.days}-Day Retention</div>
          <div style="font-size:16px;font-weight:700;" class="mono">${escHtml(val)}</div>
          <div class="muted-xs">${escHtml(sub)}</div>
        </div>`;
      }).join("")
    : `<div class="muted-sm" style="width:100%;border:1px solid var(--border);border-radius:6px;padding:8px 12px;background:var(--bg);"><b>Retention decay pending:</b> Collecting daily snapshots (1d / 3d / 7d / 14d curves unlock automatically as snapshots age).</div>`;

  // 2. Density / CGNAT
  const denseArr = isV4 ? (dens.top_24s || []) : (dens.top_48s || []);
  const broadArr = isV4 ? (dens.top_16s || []) : (dens.top_32s || []);
  const denseRows = denseArr.slice(0, 10).map(r => {
    const flags = [];
    if (r.gateway_risk) flags.push(`<span class="tag tag-bad" style="font-size:10.5px;padding:1px 5px;">≥${dens.dense_24_threshold || 20}</span>`);
    if (r.cgnat_risk) flags.push(`<span class="tag tag-warn" style="font-size:10.5px;padding:1px 5px;">MOBILE/CGNAT</span>`);
    return `<tr>
      <td class="mono">${escHtml(r.cidr)}</td>
      <td class="mono">${Number(r.ips).toLocaleString()}</td>
      <td>${flags.join(" ") || `<span class="muted-xs">—</span>`}</td>
      <td class="wrap-cell muted-sm">${r.asn ? `AS${r.asn} ` : ""}${escHtml(r.org || "—")}${r.country ? ` (${escHtml(r.country)})` : ""}</td>
    </tr>`;
  }).join("");
  const broadRows = broadArr.slice(0, 5).map(r =>
    `<tr><td class="mono">${escHtml(r.cidr)}</td><td class="mono">${Number(r.ips).toLocaleString()}</td><td>${r.cgnat_risk ? `<span class="tag tag-warn" style="font-size:10.5px;padding:1px 5px;">MOBILE/CGNAT</span>` : `<span class="muted-xs">—</span>`}</td><td class="wrap-cell muted-sm">${r.asn ? `AS${r.asn} ` : ""}${escHtml(r.org || "—")}</td></tr>`
  ).join("");
  const prefEntries = Object.entries(dens.prefix_distribution || {});
  const prefSummary = prefEntries.slice(0, 12).map(([p, c]) => `<span class="src-chip mono" style="font-size:10.5px;">${escHtml(p)}: ${Number(c).toLocaleString()}</span>`).join(" ");
  const densityHeadline = isV4
    ? `<b>${Number(dens.total_ips || 0).toLocaleString()}</b> IPs (${Number(dens.total_cidrs || 0).toLocaleString()} CIDRs) across <b>${Number(dens.unique_16s || 0).toLocaleString()}</b> /16s and <b>${Number(dens.unique_24s || 0).toLocaleString()}</b> /24s (avg ${dens.mean_ips_per_24 || 0}/24). <b>${Number(dens.dense_24_count || 0).toLocaleString()}</b> /24s have ≥${dens.dense_24_threshold || 20} hits (${dens.dense_24_share_pct || 0}%).`
    : `<b>${Number(dens.total_cidrs || 0).toLocaleString()}</b> IPv6 CIDRs across <b>${Number(dens.unique_32s || 0).toLocaleString()}</b> /32s and <b>${Number(dens.unique_48s || 0).toLocaleString()}</b> /48s (avg ${dens.mean_entries_per_48 || 0} entries/48).`;

  // 3. Cross-list overlap
  const ovHtml = ov.length
    ? `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:200px;overflow-y:auto;margin-bottom:14px;">
        <table><thead><tr><th>Overlapping List</th><th>${isV4 ? "Overlap IPs" : "Overlap Entries"}</th><th>Share of This List</th></tr></thead>
        <tbody>${ov.map(r => `<tr class="click-row" data-action="list-analysis" data-key="${escHtml(r.list)}" tabindex="0" role="button"><td class="mono">${escHtml(r.list)}</td><td class="mono">${Number(isV4 ? r.overlap_ips : r.overlap_entries).toLocaleString()}</td><td class="mono">${Number(r.share_pct).toFixed(3)}%</td></tr>`).join("")}</tbody></table>
      </div>`
    : `<div class="muted-sm" style="margin-bottom:14px;padding:8px 10px;border:1px solid var(--good-border);background:var(--good-soft);border-radius:6px;">0 overlaps with every other ${isV4 ? "IPv4" : "IPv6"} list.</div>`;

  // 4. ASN Classification
  const catColors = { broadband_isp: "var(--link)", mobile: "var(--warn)", hosting: "var(--bad)", edu_gov_enterprise: "var(--good)", other: "var(--accent, var(--link))", unmatched: "var(--muted)" };
  const cats = Array.isArray(cls.categories) ? cls.categories : [];
  const barSegs = cats.filter(c => Number(c.share_pct) > 0).map(c => {
    const col = Object.prototype.hasOwnProperty.call(catColors, c.key) ? catColors[c.key] : "var(--muted)";
    const w = Math.max(0, Math.min(100, Number(c.share_pct) || 0));
    return `<div style="width:${w}%;background:${col};height:10px;" title="${escHtml(c.label)}: ${w}%"></div>`;
  }).join("");
  const catRows = cats.map(c => {
    const col = Object.prototype.hasOwnProperty.call(catColors, c.key) ? catColors[c.key] : "var(--muted)";
    const ex = (c.top_asns || []).slice(0, 3).map(a => `AS${a.asn} ${a.org.split(/\s+/)[0]}`).join(", ") || "—";
    return `<tr><td><i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${col};margin-right:6px;"></i><b>${escHtml(c.label)}</b></td><td class="mono">${Number(c.count || 0).toLocaleString()}</td><td class="mono">${Number(c.share_pct).toFixed(2)}%</td><td class="wrap-cell muted-sm">${escHtml(ex)}</td></tr>`;
  }).join("");

  // 5. Feed-by-feed unique contribution (live from MANIFEST.sources)
  const sources = getSourcesForKeys([listKey]);
  const feedHtml = sources.length
    ? `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:220px;overflow-y:auto;">
        <table>
          <thead><tr><th>Feed</th><th>Status</th><th>Raw</th><th>Unique</th><th>Shared</th><th>${isV4 ? "IPv4s" : "IPv6"}</th></tr></thead>
          <tbody>${sources.map(s => `<tr>
            <td><b>${escHtml(s.name)}</b></td>
            <td><span class="tag ${s.ok ? "tag-good" : "tag-bad"}" style="font-size:10.5px;padding:1px 5px;">${s.ok ? "OK" : "FAIL"}</span></td>
            <td class="mono">${Number(s.raw_entries || 0).toLocaleString()}</td>
            <td class="mono">${typeof s.unique_entries === "number" ? s.unique_entries.toLocaleString() : "—"}</td>
            <td class="mono">${typeof s.shared_entries === "number" ? s.shared_entries.toLocaleString() : "—"}</td>
            <td class="mono">${isV4 ? (typeof s.unique_ipv4 === "number" ? s.unique_ipv4.toLocaleString() : "—") : escHtml(fmtSourceIpCount(s))}</td>
          </tr>`).join("")}</tbody>
        </table>
      </div>`
    : `<div class="muted-sm">No upstream sources mapped.</div>`;

  const body = `
    ${backBtnHtml}
    <div class="group-label" style="margin-bottom:6px;">1. Churn &amp; Persistence Decay (Consistent-Hash Cohort)${renderHelpTip("tip-modal-anl-churn", "Help for churn and persistence decay", `Samples a fixed deterministic subset of entries via consistent hashing and tracks what % remains listed after 1, 3, 7, and 14 days. Low retention = fast-rotating IPs (prefer short-TTL challenge/tag); high retention = stable infrastructure.`)}</div>
    <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:6px;">${horizonCards}</div>
    <div class="muted-xs" style="margin-bottom:14px;">Tracks a deterministic ~${churn.cohort_sample_rate_pct || 0}% cohort (${Number(churn.cohort_sample_size || 0).toLocaleString()} ${escHtml(churn.cohort_unit || unitLbl)}, ${churn.snapshots_collected || 1} daily snapshot${churn.snapshots_collected === 1 ? "" : "s"}). Latest delta: +${Number(churn.latest_added_entries || 0).toLocaleString()} / -${Number(churn.latest_removed_entries || 0).toLocaleString()} CIDRs.</div>

    <div class="group-label" style="margin-bottom:6px;">2. ${isV4 ? "Dense /24 &amp; Mobile/CGNAT Flagging" : "Dense /48 &amp; /32 Prefix Clustering"}${renderHelpTip("tip-modal-anl-dense", "Help for dense cluster and CGNAT flags", `Flags subnets with many individual hits (<code>≥20</code> in a <code>/24</code>) or carrier-grade NAT (<b>MOBILE/CGNAT</b>). Useful for spotting shared gateways where widening a block to a full <code>/24</code> would cause collateral false positives.`)}</div>
    <div class="muted-xs" style="margin-bottom:6px;">${densityHeadline}</div>
    ${prefSummary ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:8px;">${prefSummary}</div>` : ""}
    ${denseRows ? `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:200px;overflow-y:auto;margin-bottom:8px;">
      <table><thead><tr><th>${isV4 ? "/24 Cluster" : "/48 Cluster"}</th><th>${isV4 ? "IPs" : "Entries"}</th><th>Flags</th><th>Dominant ASN / Org</th></tr></thead><tbody>${denseRows}</tbody></table>
    </div>` : ""}
    ${broadRows ? `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:14px;">
      <table><thead><tr><th>${isV4 ? "Top /16" : "Top /32"}</th><th>${isV4 ? "IPs" : "Entries"}</th><th>CGNAT Flag</th><th>Dominant ASN / Org</th></tr></thead><tbody>${broadRows}</tbody></table>
    </div>` : ""}

    <div class="group-label" style="margin-bottom:6px;">3. Cross-List Overlap Check (${isV4 ? "IPv4" : "IPv6"})</div>
    ${ovHtml}

    <div class="group-label" style="margin-bottom:6px;">4. Network Class Breakdown (DB-IP Lite)${renderHelpTip("tip-modal-anl-netclass", "Help for network class breakdown", `Classifies covering DB-IP Lite ASNs into Broadband ISP, Mobile/Cellular (CGNAT risk), Hosting/Cloud/VPS, Education/Gov/Enterprise, or Unannounced. Helps gauge collateral risk before moving a list from Challenge to Block.`)}</div>
    ${cls.available ? `<div style="display:flex;overflow:hidden;border-radius:4px;border:1px solid var(--border);margin-bottom:8px;">${barSegs}</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:14px;">
      <table><thead><tr><th>Network Class</th><th>${escHtml(unitLbl)}</th><th>Share</th><th>Top ASNs</th></tr></thead><tbody>${catRows}</tbody></table>
    </div>` : `<div class="muted-sm" style="margin-bottom:14px;">DB-IP Lite classification unavailable on last run.</div>`}

    <div class="group-label" style="margin-bottom:6px;">5. Feed-by-Feed Unique Contribution (${sources.length})</div>
    ${feedHtml}
    <div class="muted-xs" style="margin-top:6px;">Updated ${escHtml(doc.updated_utc || "")}${doc.dbip_vintage ? ` · DB-IP Lite ${escHtml(doc.dbip_vintage)}` : ""} · Click any overlapping list row to jump to its analysis.</div>`;

  openDetailModal(
    `${info.label} — List Analysis`,
    `${isV4 ? `${Number(dens.total_ips || 0).toLocaleString()} IPv4s` : `${Number(dens.total_cidrs || 0).toLocaleString()} IPv6 CIDRs`} · Churn, density, overlaps, ASN mix, and feed contribution`,
    postureTag(listKey),
    body
  );
  setModalDeepLink({ analysis: listKey });
}

let RES_ANALYSIS_CACHE = null;
async function loadResidentialAnalysis() {
  if (RES_ANALYSIS_CACHE) return RES_ANALYSIS_CACHE;
  const resp = await fetch("./lists/residential_analysis.json", { cache: "no-cache" });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  RES_ANALYSIS_CACHE = await resp.json();
  return RES_ANALYSIS_CACHE;
}

async function showResidentialAnalysisModal(sourceKey) {
  const backKey = (sourceKey && META_INFO[sourceKey]) ? sourceKey : "residential_proxies_ipv4";
  const backInfo = META_INFO[backKey] || { label: "Residential Proxies" };
  const backBtnHtml = `<div class="btn-row" style="margin-top:0;margin-bottom:12px;"><button type="button" class="btn btn-xs" data-action="show-list" data-key="${escHtml(backKey)}">← Back to ${escHtml(backInfo.label)} Details</button></div>`;
  openDetailModal(
    "Residential Proxy IP Analysis",
    "Loading lists/residential_analysis.json…",
    `<span class="tag tag-warn">TAG</span>`,
    `${backBtnHtml}<div class="muted" style="padding:12px 0;">Loading residential proxy analytics…</div>`
  );
  const seq = MODAL_RENDER_SEQ;
  setModalDeepLink({ res_analysis: "1" });
  let d;
  try {
    d = await loadResidentialAnalysis();
  } catch (err) {
    if (seq !== MODAL_RENDER_SEQ) return;
    const b = document.getElementById("sources-modal-body");
    if (b) b.innerHTML = `${backBtnHtml}<div class="muted">Could not load <code>lists/residential_analysis.json</code> (${escHtml(err.message)}).</div>`;
    return;
  }
  if (seq !== MODAL_RENDER_SEQ) return;

  const churn = d.churn || {};
  const dens = d.density || {};
  const ov = Array.isArray(d.cross_list_overlap) ? d.cross_list_overlap : [];
  const cls = d.asn_classification || {};
  const fc = d.feed_comparison || {};

  // 1. Churn & persistence decay
  const resHorizons = churn.horizons || [];
  const hasAnyResHorizon = resHorizons.some(h => h.available && typeof h.retention_pct === "number");
  const horizonCards = hasAnyResHorizon
    ? resHorizons.map(h => {
        const val = h.available && typeof h.retention_pct === "number" ? `${h.retention_pct.toFixed(1)}%` : "Pending";
        const sub = h.available ? `${h.retained}/${h.cohort_size} kept (${h.age_days}d)` : `Need ≥${h.days}d snapshots`;
        return `<div style="border:1px solid var(--border);border-radius:6px;padding:8px 10px;background:var(--bg);min-width:110px;flex:1;">
          <div class="muted-xs mono">${h.days}-Day Retention</div>
          <div style="font-size:16px;font-weight:700;" class="mono">${escHtml(val)}</div>
          <div class="muted-xs">${escHtml(sub)}</div>
        </div>`;
      }).join("")
    : `<div class="muted-sm" style="width:100%;border:1px solid var(--border);border-radius:6px;padding:8px 12px;background:var(--bg);"><b>Retention decay pending:</b> Collecting daily snapshots (1d / 3d / 7d / 14d curves unlock automatically as snapshots age).</div>`;

  // 2. Density / CGNAT
  const dense24Rows = (dens.top_24s || []).slice(0, 12).map(r => {
    const flags = [];
    if (r.gateway_risk) flags.push(`<span class="tag tag-bad" style="font-size:10.5px;padding:1px 5px;">≥${dens.dense_24_threshold || 20}</span>`);
    if (r.cgnat_risk) flags.push(`<span class="tag tag-warn" style="font-size:10.5px;padding:1px 5px;">MOBILE/CGNAT</span>`);
    return `<tr>
      <td class="mono">${escHtml(r.cidr)}</td>
      <td class="mono">${Number(r.ips).toLocaleString()}</td>
      <td>${flags.join(" ") || `<span class="muted-xs">—</span>`}</td>
      <td class="wrap-cell muted-sm">${r.asn ? `AS${r.asn} ` : ""}${escHtml(r.org || "—")}${r.country ? ` (${escHtml(r.country)})` : ""}</td>
    </tr>`;
  }).join("");

  const top16Rows = (dens.top_16s || []).slice(0, 6).map(r =>
    `<tr><td class="mono">${escHtml(r.cidr)}</td><td class="mono">${Number(r.ips).toLocaleString()}</td><td>${r.cgnat_risk ? `<span class="tag tag-warn" style="font-size:10.5px;padding:1px 5px;">MOBILE/CGNAT</span>` : `<span class="muted-xs">—</span>`}</td><td class="wrap-cell muted-sm">${r.asn ? `AS${r.asn} ` : ""}${escHtml(r.org || "—")}</td></tr>`
  ).join("");

  // 3. Cross-list overlap
  const ovRows = ov.map(r =>
    `<tr><td class="mono">${escHtml(r.list)}</td><td><span class="tag tag-neutral" style="font-size:10.5px;padding:1px 5px;">${escHtml(r.role)}</span></td><td class="mono">${Number(r.overlap_ips).toLocaleString()}</td><td class="mono">${Number(r.share_pct).toFixed(3)}%</td></tr>`
  ).join("");

  // 4. ASN Classification
  const catColors = { broadband_isp: "var(--link)", mobile: "var(--warn)", hosting: "var(--bad)", edu_gov_enterprise: "var(--good)", unmatched: "var(--muted)" };
  const cats = Array.isArray(cls.categories) ? cls.categories : [];
  const barSegs = cats.filter(c => c.share_pct > 0).map(c =>
    `<div style="width:${c.share_pct}%;background:${catColors[c.key] || "var(--muted)"};height:10px;" title="${escHtml(c.label)}: ${c.share_pct}%"></div>`
  ).join("");
  const catRows = cats.map(c => {
    const ex = (c.top_asns || []).slice(0, 3).map(a => `AS${a.asn} ${a.org.split(/\s+/)[0]}`).join(", ") || "—";
    return `<tr><td><i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${catColors[c.key] || "var(--muted)"};margin-right:6px;"></i><b>${escHtml(c.label)}</b></td><td class="mono">${Number(c.ips).toLocaleString()}</td><td class="mono">${Number(c.share_pct).toFixed(2)}%</td><td class="wrap-cell muted-sm">${escHtml(ex)}</td></tr>`;
  }).join("");

  // 5. Feed comparison
  const feedHtml = fc.available && Array.isArray(fc.feeds)
    ? `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table>
          <thead><tr><th>Feed</th><th>Kept IPs</th><th>Unique</th><th>Threat Hit</th><th>Hosting Noise</th><th>Cleanliness</th></tr></thead>
          <tbody>${fc.feeds.map(f => `<tr>
            <td><b>${escHtml(f.name)}</b></td>
            <td class="mono">${Number(f.kept_ips).toLocaleString()}</td>
            <td class="mono">${Number(f.unique_ips).toLocaleString()} (${f.unique_pct}%)</td>
            <td class="mono">${f.threat_corroborated_pct}%</td>
            <td class="mono">${f.hosting_noise_pct}%</td>
            <td class="mono"><b>${f.cleanliness_score}</b></td>
          </tr>`).join("")}</tbody>
        </table>
      </div>
      ${Array.isArray(fc.pairwise) && fc.pairwise.length ? `<div class="muted-xs mono" style="margin-top:6px;">Pairwise overlap: ${fc.pairwise.map(p => `${escHtml(p.a.split("_")[0])}∩${escHtml(p.b.split("_")[0])}=${Number(p.overlap_ips).toLocaleString()} (${p.overlap_of_smaller_pct}%)`).join(" · ")}</div>` : ""}`
    : `<div class="muted-sm">Feed-by-feed comparison will populate on the next full residential refresh.</div>`;

  const body = `
    ${backBtnHtml}
    <div class="group-label" style="margin-bottom:6px;">1. Churn &amp; Persistence Decay (Consistent-Hash Cohort)${renderHelpTip("tip-modal-res-churn", "Help for residential proxy churn", `Residential proxy IPs rotate rapidly across consumer DHCP leases. Use this decay curve to choose short-TTL CAPTCHA/step-up rules rather than permanent firewall blocks.`)}</div>
    <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:6px;">${horizonCards}</div>
    <div class="muted-xs" style="margin-bottom:14px;">Tracks a deterministic ~${churn.cohort_sample_rate_pct || 1}% cohort (${Number(churn.cohort_sample_size || 0).toLocaleString()} IPs, ${churn.snapshots_collected || 1} daily snapshot${churn.snapshots_collected === 1 ? "" : "s"}). Latest delta: +${Number(churn.latest_added_entries || 0).toLocaleString()} / -${Number(churn.latest_removed_entries || 0).toLocaleString()} CIDRs.</div>

    <div class="group-label" style="margin-bottom:6px;">2. Dense /24 &amp; Mobile/CGNAT Flagging</div>
    <div class="muted-xs" style="margin-bottom:6px;"><b>${Number(dens.total_ips || 0).toLocaleString()}</b> IPs across <b>${Number(dens.unique_16s || 0).toLocaleString()}</b> /16s and <b>${Number(dens.unique_24s || 0).toLocaleString()}</b> /24s (avg ${dens.mean_ips_per_24 || 0}/24). <b>${Number(dens.dense_24_count || 0).toLocaleString()}</b> /24s have ≥${dens.dense_24_threshold || 20} hits (${Number(dens.dense_24_ips || 0).toLocaleString()} IPs, ${dens.dense_24_share_pct || 0}%).</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:220px;overflow-y:auto;margin-bottom:8px;">
      <table><thead><tr><th>/24 Cluster</th><th>IPs</th><th>Flags</th><th>ASN / Org (DB-IP Lite)</th></tr></thead><tbody>${dense24Rows}</tbody></table>
    </div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:14px;">
      <table><thead><tr><th>Top /16</th><th>IPs</th><th>CGNAT Flag</th><th>ASN / Org</th></tr></thead><tbody>${top16Rows}</tbody></table>
    </div>

    <div class="group-label" style="margin-bottom:6px;">3. Cross-List Overlap &amp; Datacenter Leak Check</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:220px;overflow-y:auto;margin-bottom:14px;">
      <table><thead><tr><th>List</th><th>Role</th><th>Overlap IPs</th><th>% of Residential</th></tr></thead><tbody>${ovRows}</tbody></table>
    </div>

    <div class="group-label" style="margin-bottom:6px;">4. ISP vs. Mobile vs. Hosting Classification</div>
    ${cls.available ? `<div style="display:flex;overflow:hidden;border-radius:4px;border:1px solid var(--border);margin-bottom:8px;">${barSegs}</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:14px;">
      <table><thead><tr><th>Network Class</th><th>IPv4s</th><th>Share</th><th>Top ASNs</th></tr></thead><tbody>${catRows}</tbody></table>
    </div>` : `<div class="muted-sm" style="margin-bottom:14px;">DB-IP Lite classification unavailable on last run.</div>`}

    <div class="group-label" style="margin-bottom:6px;">5. Feed-by-Feed Unique Contribution &amp; Precision${renderHelpTip("tip-modal-res-feeds", "Help for residential feed precision", `<b>Cleanliness:</b> <code>100% − Hosting Noise %</code> (higher means fewer misclassified VPS/datacenter IPs). <b>Threat Hit:</b> share of IPs independently corroborated by <code>malware_threats_ipv4</code> or <code>bad_bots_ipv4</code>.`)}</div>
    ${feedHtml}
    <div class="muted-xs" style="margin-top:6px;">Cleanliness = 100% − Hosting Noise %. Threat Hit = % also observed in <code>malware_threats_ipv4</code> or <code>bad_bots_ipv4</code>. Updated ${escHtml(d.updated_utc || "")}${d.dbip_vintage ? ` · DB-IP Lite ${escHtml(d.dbip_vintage)}` : ""}.</div>`;

  openDetailModal(
    "Residential Proxy IP Analysis",
    `${Number(dens.total_ips || 0).toLocaleString()} IPv4s · Churn, density/CGNAT, overlaps, ASN mix, and feed comparison`,
    `<span class="tag tag-warn">ANALYSIS</span>`,
    body
  );
  setModalDeepLink({ res_analysis: "1" });
}

async function showHistoryModal(listKey) {
  const seq = ++MODAL_RENDER_SEQ;
  const meta = (MANIFEST?.lists || {})[listKey] || (MANIFEST?.ipv6_lists || {})[listKey];
  if (!meta) return;
  const info = META_INFO[listKey] || { label: listKey, posture: "warn" };
  const isV4 = Boolean((MANIFEST?.lists || {})[listKey]);
  const histDoc = await loadHistoryData();
  if (seq !== MODAL_RENDER_SEQ) return;
  const extRuns = (isV4 ? histDoc?.lists : histDoc?.ipv6_lists)?.[listKey];

  // Prefer lists/history.json, fall back to embedded meta.history_runs or legacy history ints.
  let runs = [];
  const rawRuns = Array.isArray(extRuns) && extRuns.length > 0 ? extRuns : meta.history_runs;
  if (Array.isArray(rawRuns) && rawRuns.length > 0) {
    runs = rawRuns
      .filter(r => r && typeof r.entries === "number")
      .map(r => ({
        run_utc: String(r.run_utc || ""),
        entries: Number(r.entries),
        unique_ipv4: typeof r.unique_ipv4 === "number" ? Number(r.unique_ipv4) : null,
      }));
  } else if (Array.isArray(meta.history) && meta.history.length > 0) {
    runs = meta.history.map((v, i) => ({
      run_utc: i === meta.history.length - 1 ? String(meta.updated_utc || "") : "",
      entries: Number(v),
      unique_ipv4: i === meta.history.length - 1 && isV4 && typeof meta.unique_ipv4 === "number" ? Number(meta.unique_ipv4) : null,
    }));
  }
  if (!runs.length) return;

  const hasIpSeries = isV4 && runs.some(r => typeof r.unique_ipv4 === "number");
  const fmtDeltaHtml = diff => {
    if (diff === null || diff === undefined) return `<span class="muted">baseline</span>`;
    const cls = diff > 0 ? "delta-up" : diff < 0 ? "delta-down" : "delta-flat";
    const str = diff === 0 ? "0" : `${diff > 0 ? "+" : ""}${diff.toLocaleString()}`;
    return `<span class="${cls}">${str}</span>`;
  };

  function buildChartCard(chartId, title, colorVar, values, unitLabel) {
    const valid = values.filter(v => typeof v === "number");
    if (!valid.length) return "";
    const min = Math.min(...valid);
    const max = Math.max(...valid);
    const avg = Math.round(valid.reduce((a, b) => a + b, 0) / valid.length);
    const cur = valid[valid.length - 1];
    const span = max - min;
    const W = 720, H = 136, PL = 94, PR = 20, PT = 14, PB = 26;
    const plotW = W - PL - PR;
    const plotH = H - PT - PB;
    const xFor = i => runs.length === 1 ? PL + plotW / 2 : PL + (i / (runs.length - 1)) * plotW;
    const yFor = v => span === 0 ? PT + plotH / 2 : PT + plotH - ((v - min) / span) * plotH;

    const definedPts = [];
    values.forEach((v, i) => {
      if (typeof v === "number") definedPts.push({ i, x: xFor(i), y: yFor(v), v });
    });
    const linePts = definedPts.map(p => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
    const areaPts = definedPts.length >= 2
      ? `${definedPts[0].x.toFixed(1)},${(PT + plotH).toFixed(1)} ${linePts} ${definedPts[definedPts.length - 1].x.toFixed(1)},${(PT + plotH).toFixed(1)}`
      : "";
    const midY = (PT + plotH / 2).toFixed(1);
    const midVal = Math.round((max + min) / 2);

    const firstLbl = runs[0].run_utc ? fmtShortLocalAxisTime(runs[0].run_utc) : "Oldest";
    const midIdx = Math.floor((runs.length - 1) / 2);
    const midLbl = runs.length >= 3 && runs[midIdx].run_utc ? fmtShortLocalAxisTime(runs[midIdx].run_utc) : "";
    const lastLbl = runs[runs.length - 1].run_utc ? fmtShortLocalAxisTime(runs[runs.length - 1].run_utc) : "Latest";

    const dots = definedPts.map(p => {
      const ts = runs[p.i].run_utc ? fmtUtcAndLocal(runs[p.i].run_utc) : `Run #${p.i + 1}`;
      return `<circle class="hist-dot" data-idx="${p.i}" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="3.2" fill="${colorVar}" stroke="var(--bg)" stroke-width="1.2"><title>${escHtml(ts)}: ${p.v.toLocaleString()} ${escHtml(unitLabel)}</title></circle>`;
    }).join("");

    const hits = runs.map((r, i) => {
      const left = i === 0 ? PL : (xFor(i - 1) + xFor(i)) / 2;
      const right = i === runs.length - 1 ? W - PR : (xFor(i) + xFor(i + 1)) / 2;
      const ts = r.run_utc ? fmtUtcAndLocal(r.run_utc) : `Run #${i + 1}`;
      const val = typeof values[i] === "number" ? `${values[i].toLocaleString()} ${unitLabel}` : "—";
      return `<rect class="hist-hit" data-idx="${i}" x="${left.toFixed(1)}" y="${PT}" width="${Math.max(4, right - left).toFixed(1)}" height="${plotH}" fill="transparent"><title>${escHtml(ts)}: ${escHtml(val)}</title></rect>`;
    }).join("");

    return `<div class="hist-chart-card">
      <div class="hist-chart-head">
        <b>${escHtml(title)}</b>
        <span class="mono muted-xs">Now <b>${cur.toLocaleString()}</b> · Min ${min.toLocaleString()} · Avg ${avg.toLocaleString()} · Max ${max.toLocaleString()} · Spread ${span.toLocaleString()}</span>
      </div>
      <div style="position:relative;">
        <svg id="${chartId}" class="hist-svg" viewBox="0 0 ${W} ${H}" tabindex="0" role="img" aria-label="${escHtml(title)} trend chart across ${runs.length} runs. Hover or use left and right arrow keys to inspect each run.">
          <line x1="${PL}" y1="${PT}" x2="${PL}" y2="${PT + plotH}" stroke="var(--border)" stroke-width="1"/>
          <line x1="${PL}" y1="${PT + plotH}" x2="${W - PR}" y2="${PT + plotH}" stroke="var(--border)" stroke-width="1"/>
          <line x1="${PL}" y1="${PT}" x2="${W - PR}" y2="${PT}" stroke="var(--border)" stroke-dasharray="3,3" stroke-width="1"/>
          <line x1="${PL}" y1="${midY}" x2="${W - PR}" y2="${midY}" stroke="var(--border)" stroke-dasharray="2,4" stroke-width="1" opacity="0.6"/>
          <text x="${PL - 8}" y="${PT + 4}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${max.toLocaleString()}</text>
          ${span > 0 ? `<text x="${PL - 8}" y="${Number(midY) + 4}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)" opacity="0.85">${midVal.toLocaleString()}</text>` : ""}
          <text x="${PL - 8}" y="${PT + plotH}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${min.toLocaleString()}</text>
          <text x="${PL}" y="${H - 8}" text-anchor="start" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${escHtml(firstLbl)}</text>
          ${midLbl ? `<text x="${xFor(midIdx).toFixed(1)}" y="${H - 8}" text-anchor="middle" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${escHtml(midLbl)}</text>` : ""}
          <text x="${W - PR}" y="${H - 8}" text-anchor="end" fill="var(--muted)" font-size="10.5" font-family="var(--mono)">${escHtml(lastLbl)}</text>
          ${areaPts ? `<polygon points="${areaPts}" fill="${colorVar}" opacity="0.12"/>` : ""}
          ${linePts ? `<polyline points="${linePts}" fill="none" stroke="${colorVar}" stroke-width="2"/>` : ""}
          <line class="hist-crosshair" x1="0" y1="${PT}" x2="0" y2="${PT + plotH}" stroke="${colorVar}" stroke-width="1.2" stroke-dasharray="3,2" opacity="0"/>
          <circle class="hist-active-dot" cx="0" cy="0" r="5.5" fill="${colorVar}" stroke="var(--bg)" stroke-width="2" opacity="0"/>
          ${dots}
          ${hits}
        </svg>
        <div class="hist-tooltip mono" id="${chartId}-tooltip"></div>
      </div>
    </div>`;
  }

  const entryChart = buildChartCard("hist-svg-entries", "CIDRs (Collapsed Entries)", "var(--link)", runs.map(r => r.entries), "CIDRs");
  const ipChart = hasIpSeries
    ? buildChartCard("hist-svg-ips", "Total IPv4 Addresses", "var(--warn)", runs.map(r => r.unique_ipv4), "IPv4 addresses")
    : "";
  const v6Note = !isV4
    ? `<div class="muted-xs" style="margin-bottom:8px;">Note: IPv6 lists chart CIDRs only because integer address counts (e.g. a single /48 = 1.2×10²⁴ addresses) are not meaningful to plot linearly.</div>`
    : "";

  const rowsHtml = runs.map((r, i) => {
    const prev = i > 0 ? runs[i - 1] : null;
    const eDiff = prev ? r.entries - prev.entries : null;
    const ipDiff = (prev && typeof r.unique_ipv4 === "number" && typeof prev.unique_ipv4 === "number")
      ? r.unique_ipv4 - prev.unique_ipv4
      : null;
    const timeLabel = r.run_utc ? fmtUtcAndLocal(r.run_utc) : `Run #${i + 1}`;
    const latestTag = i === runs.length - 1 ? ` <span class="tag tag-neutral" style="font-size:10.5px;padding:1px 5px;margin-left:4px;">LATEST</span>` : "";
    return `<tr class="hist-row" data-idx="${i}">
      <td class="mono wrap-sub" style="font-size:11.5px;">${escHtml(timeLabel)}${latestTag}</td>
      <td class="mono">${r.entries.toLocaleString()}</td>
      <td class="mono">${fmtDeltaHtml(eDiff)}</td>
      ${hasIpSeries ? `<td class="mono">${typeof r.unique_ipv4 === "number" ? r.unique_ipv4.toLocaleString() : "—"}</td><td class="mono">${typeof r.unique_ipv4 === "number" ? fmtDeltaHtml(ipDiff) : `<span class="muted">—</span>`}</td>` : ""}
    </tr>`;
  }).reverse().join("");

  const body = `<div id="hist-readout" class="hist-readout mono" aria-live="polite"></div>
  ${entryChart}
  ${ipChart}
  ${v6Note}
  <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:260px;overflow-y:auto;">
    <table>
      <thead><tr><th>Run Time (UTC / Local)</th><th>CIDRs</th><th>CIDRs Δ</th>${hasIpSeries ? `<th>Total IPv4 IPs</th><th>IPs Δ</th>` : ""}</tr></thead>
      <tbody>${rowsHtml}</tbody>
    </table>
  </div>`;

  openDetailModal(
    `${info.label} — Run History`,
    `${runs.length}-run rolling trend (${meta.file}) · Hover chart or use arrow keys`,
    postureTag(listKey),
    body
  );
  setModalDeepLink({ history: listKey });

  // Wire synchronized hover + floating tooltip + keyboard focus across charts and table rows.
  let activeIdx = runs.length - 1;
  const readout = document.getElementById("hist-readout");
  const svgEls = ["hist-svg-entries", "hist-svg-ips"]
    .map(id => document.getElementById(id))
    .filter(Boolean);
  const rowEls = [...document.querySelectorAll("#sources-modal-body .hist-row")];

  function updateActive(idx) {
    const clamped = Math.max(0, Math.min(runs.length - 1, idx));
    activeIdx = clamped;
    const r = runs[clamped];
    const prev = clamped > 0 ? runs[clamped - 1] : null;
    const eDiff = prev ? r.entries - prev.entries : null;
    const ipDiff = (prev && typeof r.unique_ipv4 === "number" && typeof prev.unique_ipv4 === "number")
      ? r.unique_ipv4 - prev.unique_ipv4
      : null;
    const ts = r.run_utc ? fmtUtcAndLocal(r.run_utc) : `Run #${clamped + 1}`;
    const latestMark = clamped === runs.length - 1 ? " (latest)" : "";

    if (readout) {
      readout.innerHTML =
        `<span><b>${escHtml(ts)}</b><span class="muted">${latestMark}</span></span>` +
        `<span style="display:flex;flex-wrap:wrap;gap:14px;">` +
        `<span>CIDRs: <b>${r.entries.toLocaleString()}</b> (${fmtDeltaHtml(eDiff)})</span>` +
        (hasIpSeries
          ? `<span>Total IPs: <b>${typeof r.unique_ipv4 === "number" ? r.unique_ipv4.toLocaleString() : "—"}</b>${typeof r.unique_ipv4 === "number" ? ` (${fmtDeltaHtml(ipDiff)})` : ""}</span>`
          : "") +
        `</span>`;
    }

    for (const svg of svgEls) {
      const dot = svg.querySelector(`.hist-dot[data-idx="${clamped}"]`);
      const ch = svg.querySelector(".hist-crosshair");
      const ad = svg.querySelector(".hist-active-dot");
      if (dot && ch && ad) {
        const cx = dot.getAttribute("cx");
        const cy = dot.getAttribute("cy");
        ch.setAttribute("x1", cx);
        ch.setAttribute("x2", cx);
        ch.setAttribute("opacity", "0.75");
        ad.setAttribute("cx", cx);
        ad.setAttribute("cy", cy);
        ad.setAttribute("opacity", "1");
      } else if (ch && ad) {
        ch.setAttribute("opacity", "0");
        ad.setAttribute("opacity", "0");
      }
    }

    for (const tr of rowEls) {
      tr.classList.toggle("hist-active", Number(tr.getAttribute("data-idx")) === clamped);
    }
  }

  function showHistTooltipAt(svg, idx, clientX, clientY) {
    const tip = document.getElementById(`${svg.id}-tooltip`);
    if (!tip || typeof svg.getBoundingClientRect !== "function") return;
    const r = runs[idx];
    const prev = idx > 0 ? runs[idx - 1] : null;
    const eDiff = prev ? r.entries - prev.entries : null;
    const ipDiff = (prev && typeof r.unique_ipv4 === "number" && typeof prev.unique_ipv4 === "number")
      ? r.unique_ipv4 - prev.unique_ipv4
      : null;
    const ts = r.run_utc ? fmtUtcAndLocal(r.run_utc) : `Run #${idx + 1}`;
    const isIpChart = svg.id === "hist-svg-ips";
    const metricLine = isIpChart
      ? `IPs: <b>${typeof r.unique_ipv4 === "number" ? r.unique_ipv4.toLocaleString() : "—"}</b>${typeof r.unique_ipv4 === "number" ? ` (${fmtDeltaHtml(ipDiff)})` : ""}`
      : `CIDRs: <b>${r.entries.toLocaleString()}</b> (${fmtDeltaHtml(eDiff)})`;
    tip.innerHTML = `<div><b>${escHtml(ts)}</b></div><div>${metricLine}</div>`;
    tip.style.display = "block";
    const rect = svg.getBoundingClientRect();
    const relX = clientX - rect.left;
    const relY = clientY - rect.top;
    const placeLeft = relX > rect.width * 0.62;
    tip.style.left = placeLeft ? `${Math.max(4, relX - (tip.offsetWidth || 165) - 12)}px` : `${Math.min(Math.max(4, rect.width - 175), relX + 12)}px`;
    tip.style.top = `${Math.max(4, Math.min(rect.height - 46, relY - 12))}px`;
  }

  const hideAllHistTooltips = () => {
    for (const svg of svgEls) {
      const tip = document.getElementById(`${svg.id}-tooltip`);
      if (tip) tip.style.display = "none";
    }
  };

  for (const svg of svgEls) {
    const plotW = 720 - 94 - 20;
    const nearestIdxFromEvent = e => {
      if (runs.length <= 1 || typeof svg.getBoundingClientRect !== "function") return 0;
      const rect = svg.getBoundingClientRect();
      if (!rect.width) return activeIdx;
      const svgX = ((e.clientX - rect.left) / rect.width) * 720;
      const frac = Math.max(0, Math.min(1, (svgX - 94) / plotW));
      return Math.round(frac * (runs.length - 1));
    };
    svg.addEventListener("mousemove", e => {
      const idx = nearestIdxFromEvent(e);
      updateActive(idx);
      showHistTooltipAt(svg, idx, e.clientX, e.clientY);
    });
    svg.addEventListener("mouseleave", hideAllHistTooltips);
    svg.querySelectorAll(".hist-hit").forEach(rect => {
      const idx = Number(rect.getAttribute("data-idx"));
      rect.addEventListener("mouseenter", e => { updateActive(idx); showHistTooltipAt(svg, idx, e.clientX, e.clientY); });
      rect.addEventListener("click", () => updateActive(idx));
    });
    svg.addEventListener("keydown", e => {
      if (e.key === "ArrowLeft") { e.preventDefault(); updateActive(activeIdx - 1); }
      else if (e.key === "ArrowRight") { e.preventDefault(); updateActive(activeIdx + 1); }
    });
  }
  for (const tr of rowEls) {
    const idx = Number(tr.getAttribute("data-idx"));
    tr.addEventListener("mouseenter", () => updateActive(idx));
  }

  updateActive(runs.length - 1);
}

function renderEnrichSearchResults(query) {
  const out = document.getElementById("enrich-search-out");
  if (!out || !MANIFEST) return;
  const q = String(query || "").trim().toLowerCase();
  if (!q) {
    out.innerHTML = `<div class="muted-sm" style="padding:14px;text-align:center;">Type an ASN (e.g. <code>AS9009</code> or <code>9009</code>), org (e.g. <code>M247</code>, <code>Hetzner</code>), country code (e.g. <code>DE</code>, <code>NL</code>), or VPN provider (e.g. <code>Mullvad</code>).</div>`;
    return;
  }
  const matches = [];
  const all = [
    ...Object.entries(MANIFEST.lists || {}).map(([k, m]) => ({ key: k, fam: "IPv4", meta: m })),
    ...Object.entries(MANIFEST.ipv6_lists || {}).map(([k, m]) => ({ key: k, fam: "IPv6", meta: m })),
  ];
  for (const item of all) {
    const e = item.meta.enrichment;
    if (!e) continue;
    for (const r of (e.top_asns || [])) {
      const hay = `as${r.asn} ${r.asn} ${r.org || ""}`.toLowerCase();
      if (hay.includes(q)) {
        matches.push({ key: item.key, fam: item.fam, kind: "ASN", label: `AS${r.asn} · ${r.org || ""}`, entries: r.entries, share: r.addresses_share, asn: `AS${r.asn}` });
      }
    }
    for (const r of (e.top_countries || [])) {
      if (String(r.country || "").toLowerCase() === q || (q.length >= 2 && String(r.country || "").toLowerCase().includes(q))) {
        matches.push({ key: item.key, fam: item.fam, kind: "Country", label: r.country, entries: r.entries, share: r.addresses_share });
      }
    }
    for (const r of (e.top_providers || [])) {
      if (String(r.provider || "").toLowerCase().includes(q)) {
        matches.push({ key: item.key, fam: item.fam, kind: "VPN Provider", label: r.provider, entries: r.entries, share: r.addresses_share });
      }
    }
  }
  matches.sort((a, b) => (b.share || 0) - (a.share || 0) || (b.entries || 0) - (a.entries || 0));
  if (!matches.length) {
    out.innerHTML = `<div class="muted-sm" style="padding:14px;text-align:center;">No top-10 enrichment matches for &ldquo;${escHtml(query)}&rdquo; across ${all.length} lists.</div>`;
    return;
  }
  const rows = matches.slice(0, 80).map(m => {
    const info = META_INFO[m.key] || { label: m.key };
    const lblHtml = m.asn
      ? `<button type="button" class="asn-link mono" data-action="lookup-asn" data-asn="${escHtml(m.asn)}">${escHtml(m.asn)}</button> <span class="muted-xs">${escHtml(m.label.replace(/^AS\d+\s*·\s*/, ""))}</span>`
      : `<span class="mono">${escHtml(m.label)}</span>`;
    return `<tr>
      <td><span class="tag tag-neutral">${escHtml(m.kind)}</span></td>
      <td class="wrap-cell">${lblHtml}</td>
      <td class="wrap-sub"><button type="button" class="asn-link" data-action="show-list" data-key="${escHtml(m.key)}"><b>${escHtml(info.label)}</b></button><div class="mono muted-xs">${m.fam} · ${escHtml(m.key)}</div></td>
      <td class="mono">${(m.entries || 0).toLocaleString()}</td>
      <td class="mono">${fmtSharePct(m.share)}</td>
    </tr>`;
  }).join("");
  const capNote = matches.length > 80 ? `<div class="muted-xs" style="padding:6px 10px;border-top:1px solid var(--border);">Showing top 80 of ${matches.length} matches.</div>` : "";
  out.innerHTML = `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
    <table>
      <thead><tr><th>Type</th><th>Match</th><th>List</th><th>Entries</th><th>Addr Share</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>${capNote}
  </div>`;
}

function openEnrichSearchModal(initialQuery = "") {
  const body = `<div class="modal-explain">Search across every IPv4 &amp; IPv6 list's top-10 enrichment tables (DB-IP Lite ASNs, registered countries, and VPN provider provenance).</div>
    <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
      <input type="text" id="enrich-search-input" class="search-box mono" style="flex:1;min-width:220px;" placeholder="e.g. AS9009, M247, DE, Mullvad, Hetzner…" aria-label="Search ASNs, orgs, countries, or VPN providers across all lists" />
    </div>
    <div id="enrich-search-out"></div>`;
  openDetailModal("Cross-List Enrichment Search", "Matches ASNs, orgs, registered countries, and VPN providers", `<span class="tag tag-neutral">SEARCH</span>`, body);
  const startQ = String(initialQuery || "").trim().slice(0, 120);
  setModalDeepLink({ enrich: startQ });
  const inp = document.getElementById("enrich-search-input");
  if (inp) {
    inp.value = startQ;
    inp.addEventListener("input", () => {
      renderEnrichSearchResults(inp.value);
      clearTimeout(ENRICH_LINK_TIMER);
      ENRICH_LINK_TIMER = setTimeout(() => {
        if (MODAL_DEEP_LINK && "enrich" in (MODAL_DEEP_LINK.params || {})) {
          setModalDeepLink({ enrich: inp.value.trim().slice(0, 120) });
        }
      }, 250);
    });
    renderEnrichSearchResults(startQ);
    setTimeout(() => inp.focus(), 20);
  }
}

function showScorecardDetail(kind) {
  if (!VALID_SCORECARD_KINDS.has(kind)) return;
  _renderScorecardDetail(kind);
  if (document.getElementById("sources-modal")?.classList.contains("open")) {
    setModalDeepLink({ scorecard: kind });
  }
}

function _renderScorecardDetail(kind) {
  if (!VALID_SCORECARD_KINDS.has(kind)) return;
  const sc = MANIFEST.scorecard || {};
  const anchors = sc.anchors || [];
  const allEntries = [
    ...Object.entries(MANIFEST.lists || {}).map(([k, m]) => ({ key: k, fam: "IPv4", ...m })),
    ...Object.entries(MANIFEST.ipv6_lists || {}).map(([k, m]) => ({ key: k, fam: "IPv6", ...m })),
  ];

  if (kind === "overblock" || kind === "recall") {
    const list = (kind === "recall" ? anchors.filter(a => (a.must_be_in || []).length > 0) : anchors)
      .slice()
      .sort((a, b) => Number(a.passed) - Number(b.passed));
    const isOver = kind === "overblock";
    const rows = list.map(a => {
      const expected = (a.must_be_in || []).map(k => META_INFO[k]?.label || k).join(", ") || "Must not be blocked";
      const issue = [...(a.missed || []).map(x => `Missed: ${x}`), ...(a.overblocked || []).map(x => `Overblocked: ${x}`)].join("; ");
      return `<tr>
        <td><b>${escHtml(a.name)}</b><div class="muted-xs">${escHtml(a.category)}</div></td>
        <td class="mono">${escHtml(a.ip)}</td>
        <td class="wrap-cell muted">${escHtml(issue || expected)}</td>
        <td><span class="tag ${a.passed ? "tag-good" : "tag-bad"}">${a.passed ? "PASS" : "FAIL"}</span></td>
        <td><button type="button" class="btn btn-xs" data-action="lookup-modal" data-ip="${escHtml(a.ip)}">Check IP</button></td>
      </tr>`;
    }).join("");
    const body = `<div class="modal-explain">${isOver
      ? `Every build verifies <b>${sc.overblock_checks ?? 0}</b> blocklist-exclusion checks across <b>${anchors.length}</b> trusted IPv4 &amp; IPv6 reference anchors (DNS, Cloud, CDNs, GitHub, Apple, Good Bots, Bogons) to guarantee 0% false-positive overblocking.`
      : `Verifies <b>${sc.recall_hits ?? 0}/${sc.recall_checks ?? 0} (${sc.recall_pct ?? 100}%)</b> expected positive list placements across known cloud, bot, and scanner reference IPs.`
    }</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Reference Anchor</th><th>Tested IP</th><th>${isOver ? "Expected / Notes" : "Expected List(s)"}</th><th>Result</th><th>Lookup</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
    openDetailModal(
      isOver ? "Overblock (False Positives) Audit" : "Reference Anchor Recall Audit",
      isOver ? `${sc.overblock_fps ?? 0}/${sc.overblock_checks ?? 0} false positives (${sc.overblock_fp_pct ?? 0}%)` : `${sc.recall_hits ?? 0}/${sc.recall_checks ?? 0} recall hits (${sc.recall_pct ?? 100}%)`,
      `<span class="tag ${(isOver ? (sc.overblock_fps ?? 0) === 0 : (sc.recall_pct ?? 100) === 100) ? "tag-good" : "tag-bad"}">${(isOver ? (sc.overblock_fps ?? 0) === 0 : (sc.recall_pct ?? 100) === 100) ? "PASS" : "FAIL"}</span>`,
      body
    );
    return;
  }

  if (kind === "bloat" || kind === "bogons") {
    const isBloat = kind === "bloat";
    const totalBad = allEntries.reduce((a, m) => a + (isBloat ? (m.bloat || 0) : (m.bogon_overlap || 0)), 0);
    const sorted = allEntries.slice().sort((a, b) => {
      const va = isBloat ? (a.bloat || 0) : (a.bogon_overlap || 0);
      const vb = isBloat ? (b.bloat || 0) : (b.bogon_overlap || 0);
      return vb - va || a.key.localeCompare(b.key);
    });
    const rows = sorted.map(m => {
      const val = isBloat ? (m.bloat || 0) : (m.bogon_overlap || 0);
      const label = META_INFO[m.key]?.label || m.key;
      return `<tr>
        <td><b>${escHtml(label)}</b> <span class="muted-xs mono">(${escHtml(m.fam)})</span></td>
        <td class="mono">${m.entries.toLocaleString()}</td>
        <td class="mono">${val.toLocaleString()}</td>
        <td><span class="tag ${val === 0 ? "tag-good" : "tag-bad"}">${val === 0 ? "PASS" : "FAIL"}</span></td>
      </tr>`;
    }).join("");
    const body = `<div class="modal-explain">${isBloat
      ? "Every list is collapsed to minimal non-overlapping CIDRs (adjacent subnets merged, e.g. two /24s → one /23) and strictly sorted before promotion."
      : "Every list is audited against all IANA IPv4 &amp; IPv6 bogon ranges (RFC1918, CGNAT, loopback, link-local, ULA, multicast, reserved) to guarantee zero bogon leaks."
    }</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Feed</th><th>CIDRs</th><th>${isBloat ? "Bloat Entries" : "Bogon Leaks"}</th><th>Result</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
    openDetailModal(
      isBloat ? "CIDR Consolidation Audit" : "Zero-Bogon Hygiene Audit",
      `${totalBad} total issues across ${allEntries.length} published lists`,
      `<span class="tag ${totalBad === 0 ? "tag-good" : "tag-bad"}">${totalBad === 0 ? "PASS" : "FAIL"}</span>`,
      body
    );
    return;
  }

  if (kind === "exclusivity") {
    const ex = (MANIFEST.exclusivity || []).slice().sort((a, b) => Number(a.passed) - Number(b.passed));
    const exOk = ex.filter(e => e.passed).length;
    const rows = ex.map(e => `<tr>
      <td><b>${escHtml(META_INFO[e.a]?.label || e.a)}</b><div class="mono muted-xs">${escHtml(e.a)}</div></td>
      <td><b>${escHtml(META_INFO[e.b]?.label || e.b)}</b><div class="mono muted-xs">${escHtml(e.b)}</div></td>
      <td class="mono">${(e.overlap_ips || 0).toLocaleString()}</td>
      <td><span class="tag ${e.passed ? "tag-good" : "tag-bad"}">${e.passed ? "PASS" : "FAIL"}</span></td>
    </tr>`).join("");
    const body = `<div class="modal-explain">Verifies <b>0 overlapping IP addresses</b> between protected list pairs (e.g. Tier 1 vs Tier 2/3, Good Bots vs Blocklists, VPNs vs Tor, Residential Proxies vs Datacenters).</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>List A</th><th>List B</th><th>Overlap IPs</th><th>Result</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
    openDetailModal(
      "Cross-List Mutual Exclusivity Audit",
      `${exOk}/${ex.length} protected IPv4 & IPv6 pairs have 0 overlap`,
      `<span class="tag ${exOk === ex.length ? "tag-good" : "tag-bad"}">${exOk === ex.length ? "PASS" : "FAIL"}</span>`,
      body
    );
    return;
  }

  if (kind === "breakers") {
    const tripped = MANIFEST.circuit_breakers_tripped || [];
    const sorted = allEntries.map(m => {
      const baseFile = String(m.file || "").split("/").pop();
      const isTripped = (m.circuit_breaker && m.circuit_breaker !== "ok")
        || tripped.some(t => t.startsWith(m.file + ":") || t.startsWith(baseFile + ":"));
      return { ...m, isTripped };
    }).sort((a, b) => Number(b.isTripped) - Number(a.isTripped) || a.key.localeCompare(b.key));
    const rows = sorted.map(m => {
      const reasonHtml = m.isTripped && m.breaker_reason
        ? `<div class="muted-xs" style="white-space:normal;color:var(--bad);">${escHtml(m.breaker_reason)}</div>`
        : "";
      return `<tr>
        <td><b>${escHtml(META_INFO[m.key]?.label || m.key)}</b> <span class="muted-xs mono">(${escHtml(m.fam)})</span>${reasonHtml}</td>
        <td class="mono">${m.entries.toLocaleString()}</td>
        <td>${renderDeltaSparkline(m)}</td>
        <td><span class="tag ${m.isTripped ? "tag-bad" : "tag-good"}">${m.isTripped ? "TRIPPED" : "OK"}</span></td>
      </tr>`;
    }).join("");
    const body = `<div class="modal-explain">Circuit breakers reject any staged list that fails format, bogon, bloat, max-prefix, <code>never_block.txt</code>, or sudden drop/spike delta checks—preserving the last known-good feed automatically.</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Feed</th><th>CIDRs</th><th>3h Delta</th><th>Status</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
    openDetailModal(
      "Anti-Poisoning Circuit Breakers",
      `${tripped.length} tripped across ${allEntries.length} feeds`,
      `<span class="tag ${tripped.length === 0 ? "tag-good" : "tag-bad"}">${tripped.length === 0 ? "PASS" : "TRIPPED"}</span>`,
      body
    );
    return;
  }

  if (kind === "missing") {
    const missing = MANIFEST.missing_lists || [];
    const rows = missing.map(ml => `<tr>
      <td><b>${escHtml(META_INFO[ml.name]?.label || ml.name)}</b><div class="mono muted-xs">${escHtml(ml.name)}</div></td>
      <td class="mono">${escHtml((ml.family || "").toUpperCase())}</td>
      <td class="wrap-cell muted">${escHtml(ml.reason || "Not produced by the pipeline")}</td>
    </tr>`).join("");
    const body = `<div class="modal-explain">Expected lists defined in validator policies that were not emitted during the last build. Empty outputs are surfaced loudly instead of failing silently.</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Expected List</th><th>Family</th><th>Reason</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="3" class="muted" style="text-align:center;">All expected lists are present.</td></tr>`}</tbody>
      </table>
    </div>`;
    openDetailModal(
      "Expected Feed Coverage",
      `${missing.length} expected feed${missing.length === 1 ? "" : "s"} currently omitted`,
      `<span class="tag ${missing.length === 0 ? "tag-good" : "tag-warn"}">${missing.length === 0 ? "COMPLETE" : `${missing.length} OMITTED`}</span>`,
      body
    );
    return;
  }

  if (kind === "tier1_guard") {
    const hits = Array.isArray(MANIFEST.tier1_broad_overlaps) ? MANIFEST.tier1_broad_overlaps : [];
    const tg = sc.tier1_guard || null;
    const v4Thresh = tg?.ipv4_threshold || 24;
    const v6Thresh = tg?.ipv6_threshold || 48;
    const hitRows = hits.map(h => `<tr>
      <td><button type="button" class="asn-link" data-action="show-list" data-key="${escHtml(h.list)}"><b>${escHtml(META_INFO[h.list]?.label || h.list)}</b></button><div class="mono muted-xs">${escHtml(h.list)}</div></td>
      <td class="mono">${escHtml(h.cidr)}</td>
      <td class="mono">${typeof h.overlap_ips === "number" ? h.overlap_ips.toLocaleString() : "n/a (v6)"}</td>
    </tr>`).join("");

    // Fall back to canonical guarded lists + manifest entry counts on older manifests.
    const fallbackLists = [
      ...["malware_threats_ipv4", "malware_consensus_ipv4", "bad_bots_ipv4", "tor_exit_nodes_ipv4", "dc_tier3_low_reputability", "unannounced_ranges_ipv4", "ultimate_vpn_ipv4", "block_high_confidence_ipv4", "block_strict_perimeter_ipv4"]
        .filter(k => (MANIFEST.lists || {})[k])
        .map(k => ({ list: k, family: "ipv4", total_cidrs: (MANIFEST.lists[k] || {}).entries ?? null, broad_cidrs: null, hits: hits.filter(h => h.list === k).length })),
      ...["malware_threats_ipv6", "bad_bots_ipv6", "tor_exit_nodes_ipv6", "dc_tier3_low_reputability_ipv6", "unannounced_ranges_ipv6", "ultimate_vpn_ipv6", "block_high_confidence_ipv6", "block_strict_perimeter_ipv6"]
        .filter(k => (MANIFEST.ipv6_lists || {})[k])
        .map(k => ({ list: k, family: "ipv6", total_cidrs: (MANIFEST.ipv6_lists[k] || {}).entries ?? null, broad_cidrs: null, hits: hits.filter(h => h.list === k).length })),
    ];
    const checkedLists = Array.isArray(tg?.lists) && tg.lists.length ? tg.lists : fallbackLists;
    const t1v4 = typeof tg?.tier1_ipv4_cidrs === "number" ? tg.tier1_ipv4_cidrs : ((MANIFEST.lists || {}).dc_tier1_high_credibility?.entries ?? null);
    const t1v6 = typeof tg?.tier1_ipv6_cidrs === "number" ? tg.tier1_ipv6_cidrs : ((MANIFEST.ipv6_lists || {}).dc_tier1_high_credibility_ipv6?.entries ?? null);
    const refPoolNote = (t1v4 !== null || t1v6 !== null)
      ? `Checked against <button type="button" class="asn-link mono" data-action="show-list" data-key="dc_tier1_high_credibility">dc_tier1_high_credibility</button> (${t1v4 !== null ? t1v4.toLocaleString() : "—"} v4 CIDRs) &amp; <button type="button" class="asn-link mono" data-action="show-list" data-key="dc_tier1_high_credibility_ipv6">dc_tier1_high_credibility_ipv6</button> (${t1v6 !== null ? t1v6.toLocaleString() : "—"} v6 CIDRs).`
      : "";
    const checkedRows = checkedLists.map(r => {
      const lbl = META_INFO[r.list]?.label || r.list;
      const isV6 = r.family === "ipv6";
      const ok = !r.hits;
      const broadCell = typeof r.broad_cidrs === "number"
        ? r.broad_cidrs.toLocaleString()
        : `<span class="muted-xs">—</span>`;
      return `<tr>
        <td><button type="button" class="asn-link" data-action="show-list" data-key="${escHtml(r.list)}"><b>${escHtml(lbl)}</b></button><div class="mono muted-xs">${escHtml(r.list)}</div></td>
        <td class="mono">${isV6 ? `IPv6 (&lt;/${v6Thresh})` : `IPv4 (&lt;/${v4Thresh})`}</td>
        <td class="mono">${typeof r.total_cidrs === "number" ? r.total_cidrs.toLocaleString() : "—"}</td>
        <td class="mono">${broadCell}</td>
        <td><span class="tag ${ok ? "tag-good" : "tag-bad"}">${ok ? "PASS" : `${r.hits} HIT`}</span></td>
      </tr>`;
    }).join("");
    const totalBroad = checkedLists.every(r => typeof r.broad_cidrs === "number")
      ? checkedLists.reduce((s, r) => s + r.broad_cidrs, 0)
      : null;

    const body = `<div class="modal-explain">Checks every guarded blocklist against Tier 1 infrastructure for any CIDR broader than <code>/${v4Thresh}</code> (IPv4) or <code>/${v6Thresh}</code> (IPv6). Individual compromised cloud <code>/32</code>s are expected; a broader prefix inside AWS, Azure, GCP, Cloudflare, Fastly, Akamai, GitHub, Apple, or Core DNS trips a hard breaker.${refPoolNote ? `<div style="margin-top:6px;">${refPoolNote}</div>` : ""}</div>
    ${hits.length ? `<div class="group-label" style="margin-bottom:6px;">Broad-Prefix Hits (${hits.length})</div>
    <div class="table-wrap" style="border:1px solid var(--bad-border);border-radius:6px;margin-bottom:14px;">
      <table>
        <thead><tr><th>Blocklist</th><th>CIDR</th><th>Overlapping Tier 1 IPs</th></tr></thead>
        <tbody>${hitRows}</tbody>
      </table>
    </div>` : ""}
    <div class="group-label" style="margin-bottom:6px;">Guarded Lists Checked (${checkedLists.length}${totalBroad !== null ? ` · ${totalBroad.toLocaleString()} broad prefixes inspected` : ""})</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:360px;overflow-y:auto;">
      <table>
        <thead><tr><th>Blocklist</th><th>Rule</th><th>Total CIDRs</th><th>Broad CIDRs</th><th>Status</th></tr></thead>
        <tbody>${checkedRows}</tbody>
      </table>
    </div>
    ${totalBroad === null ? `<div class="muted-xs" style="margin-top:6px;">Per-list broad-prefix counts will populate on the next validation refresh.</div>` : ""}`;
    openDetailModal(
      `Tier 1 Broad-Prefix Guard (</${v4Thresh} v4 · </${v6Thresh} v6)`,
      `${checkedLists.length} guarded lists checked · ${hits.length} broad prefix hit${hits.length === 1 ? "" : "s"} detected`,
      `<span class="tag ${hits.length === 0 ? "tag-good" : "tag-bad"}">${hits.length === 0 ? "PASS" : "TRIPPED"}</span>`,
      body
    );
    return;
  }

  if (kind === "critical_domains") {
    const cd = sc.critical_domains || { domains_checked: 0, domains_resolved: 0, fps: 0, hits: [] };
    const hits = Array.isArray(cd.hits) ? cd.hits : [];
    const guarded = Array.isArray(cd.guarded_lists) && cd.guarded_lists.length
      ? cd.guarded_lists
      : [
          "block_high_confidence_ipv4",
          "block_strict_perimeter_ipv4",
          "dc_tier3_low_reputability",
          "unannounced_ranges_ipv4",
          "block_high_confidence_ipv6",
          "block_strict_perimeter_ipv6",
          "dc_tier3_low_reputability_ipv6",
          "unannounced_ranges_ipv6",
        ].filter(k => (MANIFEST.lists || {})[k] || (MANIFEST.ipv6_lists || {})[k]);
    const guardedChips = guarded.map(k => {
      const lbl = META_INFO[k]?.label || k;
      return `<button type="button" class="tag tag-neutral" style="cursor:pointer;" data-action="show-list" data-key="${escHtml(k)}" title="${escHtml(k)}">${escHtml(lbl)}</button>`;
    }).join(" ");
    const hitRows = hits.map(h => `<tr>
      <td class="mono"><b>${escHtml(h.domain)}</b></td>
      <td class="mono">${escHtml(h.ip)}</td>
      <td class="mono">${escHtml((h.family || "").toUpperCase())}</td>
      <td class="wrap-cell mono">${escHtml((h.lists || []).join(", "))}</td>
    </tr>`).join("");
    const checkedDomains = Array.isArray(cd.checked) ? cd.checked : [];
    const fmtCat = c => String(c || "—").replace(/_/g, " ");
    const renderDomRows = (list, hasLiveIps) => list.map(d => {
      const v4 = Array.isArray(d.ipv4) ? d.ipv4 : [];
      const v6 = Array.isArray(d.ipv6) ? d.ipv6 : [];
      const allIps = [...v4, ...v6];
      const ipsHtml = hasLiveIps
        ? (allIps.length
          ? allIps.slice(0, 6).map(ip => `<button type="button" class="asn-link mono" style="font-size:11px;margin-right:6px;" data-action="lookup-modal" data-ip="${escHtml(ip)}" title="Check ${escHtml(ip)}">${escHtml(ip)}</button>`).join("")
            + (allIps.length > 6 ? `<span class="muted-xs mono">+${allIps.length - 6} more</span>` : "")
          : `<span class="muted-xs">No A/AAAA returned</span>`)
        : `<span class="muted-xs">Pending next live refresh</span>`;
      const badge = hasLiveIps
        ? (d.fps > 0
          ? `<span class="tag tag-bad">${d.fps} FP</span>`
          : (d.resolved ? `<span class="tag tag-good">PASS</span>` : `<span class="tag tag-warn">UNRES</span>`))
        : `<span class="tag tag-neutral">LISTED</span>`;
      return `<tr>
        <td class="mono"><b>${escHtml(d.domain)}</b></td>
        <td class="muted-sm" style="text-transform:capitalize;">${escHtml(fmtCat(d.category))}</td>
        <td class="wrap-cell">${ipsHtml}</td>
        <td>${badge}</td>
      </tr>`;
    }).join("");
    const domCount = checkedDomains.length || cd.domains_checked || 0;
    const body = `<div class="modal-explain">Resolves high-value domains (cloud identity, package registries, OS updates, payments, SaaS, government, NTP) during live refreshes and verifies 0 resolved IPv4/IPv6 addresses appear in the guarded blocklists below.</div>
    <div class="group-label" style="margin-bottom:6px;">Guarded Lists Checked (${guarded.length})</div>
    <div style="display:flex;flex-wrap:wrap;gap:5px;margin-bottom:14px;">${guardedChips}</div>
    ${hits.length ? `<div class="group-label" style="margin-bottom:6px;">Collateral Hits (${hits.length})</div>
    <div class="table-wrap" style="border:1px solid var(--bad-border);border-radius:6px;margin-bottom:14px;">
      <table>
        <thead><tr><th>Domain</th><th>IP</th><th>Family</th><th>Matched Lists</th></tr></thead>
        <tbody>${hitRows}</tbody>
      </table>
    </div>` : ""}
    <div class="group-label" style="margin-bottom:6px;">Domains Checked (${domCount})</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:360px;overflow-y:auto;">
      <table>
        <thead><tr><th>Domain</th><th>Category</th><th>Resolved IPs</th><th>Status</th></tr></thead>
        <tbody id="crit-dom-tbody">${checkedDomains.length ? renderDomRows(checkedDomains, true) : `<tr><td colspan="4" class="muted" style="text-align:center;">Loading domain list from config/reference_ips.json…</td></tr>`}</tbody>
      </table>
    </div>
    ${!checkedDomains.length ? `<div class="muted-xs" style="margin-top:6px;">Per-domain resolved IPv4/IPv6 addresses will populate on the next live refresh (latest run resolved ${cd.domains_resolved || 0}/${cd.domains_checked || 0} with ${cd.fps || 0} collateral hits).</div>` : ""}`;
    openDetailModal(
      "Critical Domain Collateral Check",
      `${cd.domains_resolved || 0}/${cd.domains_checked || 0} domains resolved · ${guarded.length} guarded lists · ${cd.fps || 0} false positives`,
      `<span class="tag ${(cd.fps || 0) === 0 ? "tag-good" : "tag-bad"}">${(cd.fps || 0) === 0 ? "PASS" : `${cd.fps} FP`}</span>`,
      body
    );
    if (!checkedDomains.length && typeof fetch === "function") {
      fetch("./config/reference_ips.json", { cache: "no-cache" })
        .then(r => r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`)))
        .then(ref => {
          const tb = document.getElementById("crit-dom-tbody");
          if (!tb) return;
          const list = Array.isArray(ref?.critical_domains) ? ref.critical_domains : [];
          tb.innerHTML = list.length
            ? renderDomRows(list, false)
            : `<tr><td colspan="4" class="muted" style="text-align:center;">${cd.domains_resolved || 0}/${cd.domains_checked || 0} critical domains resolved cleanly with 0 collateral hits.</td></tr>`;
        })
        .catch(() => {
          const tb = document.getElementById("crit-dom-tbody");
          if (tb) tb.innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;">${cd.domains_resolved || 0}/${cd.domains_checked || 0} critical domains resolved cleanly with 0 collateral hits.</td></tr>`;
        });
    }
    return;
  }

  if (kind === "source_anomalies") {
    const anomalies = Array.isArray(MANIFEST.source_anomalies) ? MANIFEST.source_anomalies : [];
    const rows = anomalies.map(a => `<tr>
      <td><b>${escHtml(a.source)}</b></td>
      <td><span class="tag ${a.kind === "spike" ? "tag-warn" : "tag-neutral"}">${escHtml((a.kind || "").toUpperCase())}</span></td>
      <td class="wrap-cell muted">${a.kind === "spike" ? `${(a.raw_entries || 0).toLocaleString()} raw entries (${a.ratio}x rolling median ${(a.median || 0).toLocaleString()})` : `Raw entry count unchanged for ${a.unchanged_runs || 0} consecutive runs`}</td>
    </tr>`).join("");
    const body = `<div class="modal-explain">Tracks each upstream source against its rolling 14-run median to catch sudden entry spikes (&gt;3.5×) and monitors dynamic threat/Tor/bot feeds for staleness (&ge;56 unchanged runs, ~7 days at 3h cadence).</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Source</th><th>Type</th><th>Detail</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="3" class="muted" style="text-align:center;">No upstream spikes or stale dynamic feeds detected.</td></tr>`}</tbody>
      </table>
    </div>`;
    openDetailModal(
      "Upstream Source Anomalies",
      `${anomalies.length} active warning${anomalies.length === 1 ? "" : "s"}`,
      `<span class="tag ${anomalies.length === 0 ? "tag-good" : "tag-warn"}">${anomalies.length === 0 ? "CLEAN" : `${anomalies.length} WARN`}</span>`,
      body
    );
    return;
  }

  if (kind === "overlaps") {
    const overlaps = MANIFEST.allow_block_overlaps || [];
    const rows = overlaps.map(o => `<tr>
      <td><b>${escHtml(META_INFO[o.allow]?.label || o.allow)}</b><div class="mono muted-xs">${escHtml(o.allow)}</div></td>
      <td><b>${escHtml(META_INFO[o.block]?.label || o.block)}</b><div class="mono muted-xs">${escHtml(o.block)}</div></td>
      <td class="mono">${(o.overlapping_entries || 0).toLocaleString()}</td>
      <td class="mono">${typeof o.overlapping_ips === "number" ? o.overlapping_ips.toLocaleString() : "n/a (v6)"}</td>
    </tr>`).join("");
    const body = `<div class="modal-explain"><b>Informational (expected by design):</b> Trusted allowlists contain broad hyperscaler and CDN ranges, while blocklists legitimately contain individual abusive IPs inside those shared clouds. Apply specific block entries ahead of broad allow rules (see <code>docs/INTEGRATIONS.md</code> &ldquo;List Precedence&rdquo;).</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Allowlist</th><th>Block / Policy List</th><th>Block Entries Inside Allow</th><th>Overlapping IPv4s</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
    openDetailModal(
      "Allow vs Block Precedence Audit",
      `${overlaps.length} measured allow/block pairs (informational)`,
      `<span class="tag tag-neutral">INFO</span>`,
      body
    );
    return;
  }

  if (kind === "overrides") {
    const ov = MANIFEST.overrides || { never_block: [], force_block: [] };
    const nb = Array.isArray(ov.never_block) ? ov.never_block : [];
    const fb = Array.isArray(ov.force_block) ? ov.force_block : [];
    const renderOvTable = (entries, emptyMsg) => {
      if (!entries.length) return `<div class="muted-sm" style="padding:10px 12px;">${escHtml(emptyMsg)}</div>`;
      const rows = entries.map(e => {
        const isMulti = e.includes("/") && !/\/(32|128)$/.test(e);
        return `<tr>
          <td class="mono"><b>${escHtml(e)}</b></td>
          <td style="text-align:right;white-space:nowrap;">
            <button type="button" class="btn btn-xs" data-copy="${escHtml(e)}">Copy</button>
            <button type="button" class="btn btn-xs" data-action="lookup-modal" data-ip="${escHtml(e)}">${isMulti ? "Check CIDR" : "Check IP"}</button>
          </td>
        </tr>`;
      }).join("");
      return `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:240px;overflow-y:auto;">
        <table><thead><tr><th>IP / CIDR</th><th style="text-align:right;">Actions</th></tr></thead><tbody>${rows}</tbody></table>
      </div>`;
    };
    const body = `<div class="modal-explain">Read-only snapshot of repository override files applied during every build. <code>never_block.txt</code> entries are strictly subtracted from every blocklist; <code>force_block.txt</code> entries are injected into malware and high-confidence blocklists (still respecting bogons and <code>never_block.txt</code>).</div>
    <div class="group-label" style="margin-bottom:6px;">config/never_block.txt (${nb.length} active)</div>
    ${renderOvTable(nb, "No manual never-block entries configured.")}
    <div class="group-label" style="margin-top:14px;margin-bottom:6px;">config/force_block.txt (${fb.length} active)</div>
    ${renderOvTable(fb, "No manual force-block entries configured.")}`;
    openDetailModal(
      "Manual Override Rules",
      `${nb.length} never-block · ${fb.length} force-block entries`,
      `<span class="tag tag-neutral">INFO</span>`,
      body
    );
    return;
  }

  if (kind === "dead_probes") {
    const dead = Array.isArray(sc.dead_probes) ? sc.dead_probes : [];
    const rows = dead.map(dp => `<tr>
      <td><b>${escHtml(dp.provider)}</b></td>
      <td class="mono">${escHtml(dp.list)}</td>
      <td class="mono muted wrap-cell">${escHtml((dp.hosts || []).join(", "))}</td>
      <td><span class="tag tag-warn">0 RESOLVED</span></td>
    </tr>`).join("");
    const body = `<div class="modal-explain">One or more live VPN DNS probe providers returned <b>0 resolved IP addresses</b> during the last live-probe run. This usually means the vendor rotated or retired probe hostnames in <code>config/reference_ips.json</code>.</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Provider</th><th>List</th><th>Configured Hostnames</th><th>Status</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="4" class="muted" style="text-align:center;">All probe providers resolved cleanly.</td></tr>`}</tbody>
      </table>
    </div>`;
    openDetailModal(
      "Dead VPN DNS Probes",
      `${dead.length} provider${dead.length === 1 ? "" : "s"} resolved 0 endpoints`,
      `<span class="tag tag-warn">${dead.length} DEAD</span>`,
      body
    );
    return;
  }

  if (kind === "degraded_probes") {
    const deg = Array.isArray(sc.degraded_probes) ? sc.degraded_probes : [];
    const rows = deg.map(dp => `<tr>
      <td><b>${escHtml(dp.provider)}</b></td>
      <td class="mono">${escHtml(dp.list)}</td>
      <td class="mono muted wrap-cell">${escHtml((dp.dead_hosts || []).join(", "))}</td>
      <td><span class="tag tag-neutral">${(dp.dead_hosts || []).length}/${dp.total_hosts || "?"} DEAD</span></td>
    </tr>`).join("");
    const body = `<div class="modal-explain">Individual probe hostnames in <code>config/reference_ips.json</code> that returned 0 IPs during the last live-probe run (other hostnames for the provider still resolved). Replace retired hostnames to keep spot-check diversity sharp.</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Provider</th><th>List</th><th>Unresolved Hostnames</th><th>Count</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="4" class="muted" style="text-align:center;">Every configured VPN probe hostname resolved cleanly.</td></tr>`}</tbody>
      </table>
    </div>`;
    openDetailModal(
      "Unresolved VPN Probe Hostnames",
      `${deg.length} provider${deg.length === 1 ? "" : "s"} with 1+ dead hostname`,
      `<span class="tag tag-neutral">${deg.length} PARTIAL</span>`,
      body
    );
    return;
  }

  if (kind === "vpn_test_suite") {
    const vts = sc.vpn_test_suite || {};
    const api = vts.api_full_inventory || {};
    const fl = vts.hostname_fleet_sweep || {};
    const st = vts.static_dns_anchors || {};
    const sf = vts.safety_invariants || {};
    const layerRows = [
      ["Full API Inventory (100%)", api.passed ? "PASS" : "WARN", api.passed ? "tag-good" : "tag-warn", `${(api.hits || 0).toLocaleString()}/${(api.total_ips || 0).toLocaleString()} (${api.recall_pct ?? 0}%) across ${api.providers_tested || 0} official APIs`],
      ["Hostname Fleet Sweep", fl.passed ? "PASS" : "WARN", fl.passed ? "tag-good" : "tag-warn", `${(fl.hits || 0).toLocaleString()}/${(fl.resolved_ips || 0).toLocaleString()} (${fl.recall_pct ?? 0}%) · ${(fl.hosts_tested || 0).toLocaleString()}/${(fl.fleet_total || 0).toLocaleString()} hosts (${fl.full_fleet_providers || 0}/${fl.providers_tested || 0} full-fleet)`],
      ["Static DNS Probes", st.passed ? "PASS" : "WARN", st.passed ? "tag-good" : "tag-warn", `${(st.hits || 0).toLocaleString()}/${(st.resolved || 0).toLocaleString()} (${st.recall_pct ?? 0}%) · ${st.providers_v4 || 0} v4 + ${st.providers_v6 || 0} v6 · ${st.dead_providers || 0} dead / ${st.degraded_providers || 0} degraded`],
      ["Safety Invariants", sf.passed ? "PASS" : "FAIL", sf.passed ? "tag-good" : "tag-bad", sf.passed ? "0 Tier 1, bogon, never_block, Private Relay overlaps & 0 bloat (v4 + v6)" : Object.entries(sf.violations || {}).map(([k, v]) => `${k}=${v}`).join(", ")],
    ].map(([n, b, c, d]) => `<tr><td><b>${escHtml(n)}</b></td><td><span class="tag ${c}">${escHtml(b)}</span></td><td class="wrap-cell muted">${escHtml(d)}</td></tr>`).join("");

    const apiRows = [];
    for (const [fam, label] of [["ultimate_vpn_ipv4", "IPv4"], ["ultimate_vpn_ipv6", "IPv6"]]) {
      const m = (sc.dynamic_api_probes || {})[fam] || {};
      for (const [prov, d] of Object.entries(m).sort((a, b) => a[0].localeCompare(b[0]))) {
        const miss = d.missed_count ?? Math.max(0, (d.resolved || 0) - (d.hits || 0));
        const pct = d.recall_pct ?? 0;
        apiRows.push(`<tr><td><b>${escHtml(prov)}</b></td><td class="mono muted">${label}</td><td class="mono">${(d.hits || 0).toLocaleString()}/${(d.resolved || 0).toLocaleString()}</td><td class="mono">${miss}</td><td><span class="tag ${pct >= 99 ? "tag-good" : "tag-warn"}">${pct}%</span></td></tr>`);
      }
    }

    const flRows = Object.entries(sc.rotating_hostname_probes || {})
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([prov, d]) => {
        const pct = d.recall_pct ?? 0;
        const isFull = d.fleet_size > 0 && d.hosts_sampled >= d.fleet_size;
        return `<tr><td><b>${escHtml(prov)}</b></td><td class="mono">${(d.hosts_sampled || 0).toLocaleString()}/${(d.fleet_size || 0).toLocaleString()}${isFull ? " (100%)" : ""}</td><td class="mono">${(d.hits || 0).toLocaleString()}/${(d.resolved || 0).toLocaleString()}</td><td><span class="tag ${pct >= 95 ? "tag-good" : "tag-warn"}">${pct}%</span></td></tr>`;
      }).join("");

    const body = `<div class="modal-explain">Full 4-layer VPN verification suite testing 100% of official API inventories, full-fleet hostname resolution, curated static DNS anchors (fallback), and zero-leak safety invariants.${sc.host_inventory?.totals?.unique_hostnames ? ` Full artifacts: <a href="./lists/vpn_intel/host_inventory.json" target="_blank" rel="noopener noreferrer">host_inventory.json</a> · <a href="./lists/vpn_intel/coverage_matrix.json" target="_blank" rel="noopener noreferrer">coverage_matrix.json</a>.` : ""}</div>
    <div class="group-label" style="margin-bottom:6px;">Test Layers</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table><thead><tr><th>Layer</th><th>Status</th><th>Result</th></tr></thead><tbody>${layerRows}</tbody></table>
    </div>
    ${apiRows.length ? `<div class="group-label" style="margin:14px 0 6px;">Full Official API Inventory (${apiRows.length} APIs)</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table><thead><tr><th>Provider</th><th>Family</th><th>Hits / Total</th><th>Missed</th><th>Recall</th></tr></thead><tbody>${apiRows.join("")}</tbody></table>
    </div>` : ""}
    ${flRows ? `<div class="group-label" style="margin:14px 0 6px;">Hostname Fleet Sweep (${Object.keys(sc.rotating_hostname_probes || {}).length} Fleets)</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;max-height:260px;overflow-y:auto;">
      <table><thead><tr><th>Provider</th><th>Hosts Tested / Fleet</th><th>Hits / Resolved</th><th>Recall</th></tr></thead><tbody>${flRows}</tbody></table>
    </div>` : ""}`;

    const badgeCls = vts.status === "PASS" ? "tag-good" : vts.status === "FAIL" ? "tag-bad" : "tag-warn";
    openDetailModal(
      "Full VPN Test Suite",
      `Mode: ${vts.mode || "full"} · API: ${api.recall_pct ?? 0}% · Fleet: ${fl.recall_pct ?? 0}% · Static: ${st.recall_pct ?? 0}%`,
      `<span class="tag ${badgeCls}">${escHtml(vts.status || "PASS")}</span>`,
      body
    );
  }
}

let VPN_HOST_INV_PROMISE = null;
let VPN_HOST_INV_CACHE = null;
let VPN_IP_INDEX = null;

function vpnSlug(name, fallbackSlug = "") {
  return fallbackSlug || String(name || "").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "vpn";
}

function getVpnIpIndex(inv) {
  if (VPN_IP_INDEX) return VPN_IP_INDEX;
  const idx = new Map();
  const provMap = inv?.providers || {};
  for (const prov of Object.keys(provMap)) {
    const entry = provMap[prov] || {};
    const slug = vpnSlug(prov, entry.slug);
    const hosts = entry.hosts || {};
    for (const host of Object.keys(hosts)) {
      const rec = hosts[host] || {};
      const addIp = (ip) => {
        const key = String(ip || "").trim().toLowerCase();
        if (!key) return;
        let byProv = idx.get(key);
        if (!byProv) { byProv = new Map(); idx.set(key, byProv); }
        let recP = byProv.get(prov);
        if (!recP) { recP = { prov, slug, hosts: new Set() }; byProv.set(prov, recP); }
        recP.hosts.add(host);
      };
      for (const ip of (rec.ipv4 || [])) addIp(ip);
      for (const ip of (rec.ipv6 || [])) addIp(ip);
    }
  }
  VPN_IP_INDEX = idx;
  return idx;
}

function findVpnIpMatches(inv, ip) {
  const key = String(ip || "").trim().toLowerCase();
  const byProv = getVpnIpIndex(inv).get(key);
  if (!byProv) return [];
  return [...byProv.values()]
    .map(v => ({ prov: v.prov, slug: v.slug, hosts: [...v.hosts].sort((a, b) => a.localeCompare(b)) }))
    .sort((a, b) => a.prov.localeCompare(b.prov));
}

async function copyVpnProviderIps(prov, fam = "ipv4", btn = null) {
  if (!prov) return;
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "Copying…"; }
  try {
    const inv = await loadVpnHostInventory();
    const entry = hasOwn(inv.providers, prov) ? inv.providers[prov] : null;
    if (!entry) throw new Error(`Provider not found: ${prov}`);
    const ips = new Set();
    for (const rec of Object.values(entry.hosts || {})) {
      const arr = fam === "ipv6" ? (rec.ipv6 || []) : (rec.ipv4 || []);
      for (const ip of arr) ips.add(ip);
    }
    const text = [...ips].sort().join("\n");
    if (!text) {
      if (btn) btn.textContent = `No ${fam.toUpperCase()} IPs`;
    } else if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      if (btn) btn.textContent = `Copied ${ips.size.toLocaleString()}`;
    } else {
      downloadBlob([text + "\n"], `vpn-${vpnSlug(prov, entry.slug)}-${fam}.txt`, "text/plain;charset=utf-8");
      if (btn) btn.textContent = "Downloaded";
    }
  } catch (err) {
    if (btn) btn.textContent = "Copy failed";
    console.error("Failed to copy VPN provider IPs:", err);
  } finally {
    if (btn) setTimeout(() => { btn.disabled = false; btn.textContent = orig; }, 1400);
  }
}

function loadVpnHostInventory() {
  if (VPN_HOST_INV_CACHE) return Promise.resolve(VPN_HOST_INV_CACHE);
  if (VPN_HOST_INV_PROMISE) return VPN_HOST_INV_PROMISE;
  VPN_HOST_INV_PROMISE = fetch("./lists/vpn_intel/host_inventory.json", { cache: "no-cache" })
    .then(r => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    })
    .then(doc => {
      if (!doc || typeof doc !== "object" || !doc.providers) {
        throw new Error("Invalid host_inventory.json format");
      }
      VPN_HOST_INV_CACHE = doc;
      return doc;
    })
    .catch(err => {
      VPN_HOST_INV_PROMISE = null;
      throw err;
    });
  return VPN_HOST_INV_PROMISE;
}

function buildVpnHostsCsv(inv, filterProvider = "", hist = null) {
  const histIps = hist && hist.ips && typeof hist.ips === "object" ? hist.ips : null;
  const lines = ["provider,hostname,family,ip,in_ultimate,sources,first_seen,last_seen"];
  const provMap = inv?.providers || {};
  const names = filterProvider
    ? (hasOwn(provMap, filterProvider) ? [filterProvider] : [])
    : Object.keys(provMap).sort((a, b) => a.localeCompare(b));
  for (const prov of names) {
    const hosts = provMap[prov]?.hosts || {};
    for (const host of Object.keys(hosts).sort((a, b) => a.localeCompare(b))) {
      const rec = hosts[host] || {};
      const srcs = Array.isArray(rec.sources) ? rec.sources.join(";") : "";
      let emitted = false;
      const v4s = Array.isArray(rec.ipv4) ? rec.ipv4 : [];
      const in4 = Array.isArray(rec.in_ultimate_v4) ? rec.in_ultimate_v4 : [];
      for (let i = 0; i < v4s.length; i++) {
        const hRec = histIps && hasOwn(histIps, v4s[i]) ? histIps[v4s[i]] : null;
        lines.push([csvCell(prov), csvCell(host), "ipv4", csvCell(v4s[i]), in4[i] ? "true" : "false", csvCell(srcs), csvCell(hRec?.f || ""), csvCell(hRec?.l || "")].join(","));
        emitted = true;
      }
      const v6s = Array.isArray(rec.ipv6) ? rec.ipv6 : [];
      const in6 = Array.isArray(rec.in_ultimate_v6) ? rec.in_ultimate_v6 : [];
      for (let i = 0; i < v6s.length; i++) {
        const hRec = histIps && hasOwn(histIps, v6s[i]) ? histIps[v6s[i]] : null;
        lines.push([csvCell(prov), csvCell(host), "ipv6", csvCell(v6s[i]), in6[i] ? "true" : "false", csvCell(srcs), csvCell(hRec?.f || ""), csvCell(hRec?.l || "")].join(","));
        emitted = true;
      }
      if (!emitted) {
        lines.push([csvCell(prov), csvCell(host), "", "", "", csvCell(srcs), "", ""].join(","));
      }
    }
  }
  return lines.join("\n") + "\n";
}

let VPN_IP_HISTORY_CACHE = null;
let VPN_IP_HISTORY_PROMISE = null;
function loadVpnIpHistory() {
  if (VPN_IP_HISTORY_CACHE) return Promise.resolve(VPN_IP_HISTORY_CACHE);
  if (VPN_IP_HISTORY_PROMISE) return VPN_IP_HISTORY_PROMISE;
  VPN_IP_HISTORY_PROMISE = fetch("./lists/vpn_intel/ip_history.json", { cache: "no-cache" })
    .then(r => (r.ok ? r.json() : null))
    .then(doc => {
      if (doc && typeof doc === "object" && doc.ips) VPN_IP_HISTORY_CACHE = doc;
      return VPN_IP_HISTORY_CACHE;
    })
    .catch(() => null)
    .finally(() => { VPN_IP_HISTORY_PROMISE = null; });
  return VPN_IP_HISTORY_PROMISE;
}

function loadVpnProvidersIndex() {
  fetch("./lists/vpn_intel/providers/index.json", { cache: "no-cache" })
    .then(r => (r.ok ? r.json() : null))
    .then(doc => {
      if (!doc || !Array.isArray(doc.providers)) return;
      VPN_PROVIDERS_INDEX_DOC = doc;
      renderBuilderExtraPickers();
      populateDiffSelectors(true);
    })
    .catch(() => {});
}

function flattenVpnHostRows(inv, filterProvider = "", familyFilter = "all", hist = null) {
  const rows = [];
  const provMap = inv?.providers || {};
  const histIps = hist && hist.ips && typeof hist.ips === "object" ? hist.ips : null;
  const names = filterProvider
    ? (hasOwn(provMap, filterProvider) ? [filterProvider] : [])
    : Object.keys(provMap).sort((a, b) => a.localeCompare(b));
  for (const prov of names) {
    const hosts = provMap[prov]?.hosts || {};
    for (const host of Object.keys(hosts).sort((a, b) => a.localeCompare(b))) {
      const rec = hosts[host] || {};
      const srcs = Array.isArray(rec.sources) ? rec.sources.join(", ") : "";
      const metaParts = [];
      if (rec.city) metaParts.push(rec.city);
      if (Array.isArray(rec.protocols) && rec.protocols.length) metaParts.push(rec.protocols.join("/"));
      if (rec.owned === true) metaParts.push("owned");
      if (rec.multihop) metaParts.push("multihop");
      const metaStr = metaParts.join(" · ");
      const v4s = Array.isArray(rec.ipv4) ? rec.ipv4 : [];
      const in4 = Array.isArray(rec.in_ultimate_v4) ? rec.in_ultimate_v4 : [];
      const v6s = Array.isArray(rec.ipv6) ? rec.ipv6 : [];
      const in6 = Array.isArray(rec.in_ultimate_v6) ? rec.in_ultimate_v6 : [];
      let emitted = false;
      if (familyFilter !== "ipv6") {
        for (let i = 0; i < v4s.length; i++) {
          const hRec = histIps && hasOwn(histIps, v4s[i]) ? histIps[v4s[i]] : null;
          rows.push({ prov, host, family: "ipv4", ip: v4s[i], hit: Boolean(in4[i]), status: in4[i] ? "in_list" : "missed", srcs, metaStr, firstSeen: hRec?.f || "", lastSeen: hRec?.l || "" });
          emitted = true;
        }
      }
      if (familyFilter !== "ipv4") {
        for (let i = 0; i < v6s.length; i++) {
          const hRec = histIps && hasOwn(histIps, v6s[i]) ? histIps[v6s[i]] : null;
          rows.push({ prov, host, family: "ipv6", ip: v6s[i], hit: Boolean(in6[i]), status: in6[i] ? "in_list" : "missed", srcs, metaStr, firstSeen: hRec?.f || "", lastSeen: hRec?.l || "" });
          emitted = true;
        }
      }
      if (!emitted && (familyFilter === "all" || (!v4s.length && !v6s.length))) {
        rows.push({ prov, host, family: "", ip: "", hit: false, status: "unresolved", srcs, metaStr, firstSeen: "", lastSeen: "" });
      }
    }
  }
  return rows;
}

async function downloadVpnProviderData(prov, fmt = "csv", btn = null) {
  if (!prov) return;
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "Preparing…"; }
  try {
    const [inv, hist] = await Promise.all([loadVpnHostInventory(), loadVpnIpHistory().catch(() => null)]);
    const entry = hasOwn(inv.providers, prov) ? inv.providers[prov] : null;
    if (!entry) throw new Error(`Provider not found: ${prov}`);
    const slug = vpnSlug(prov, entry.slug);
    if (fmt === "json") {
      const histIps = hist && hist.ips && typeof hist.ips === "object" ? hist.ips : null;
      const ipHistory = {};
      if (histIps) {
        for (const rec of Object.values(entry.hosts || {})) {
          for (const ip of [...(rec?.ipv4 || []), ...(rec?.ipv6 || [])]) {
            if (hasOwn(histIps, ip) && !hasOwn(ipHistory, ip)) {
              ipHistory[ip] = { first_seen: histIps[ip].f || "", last_seen: histIps[ip].l || "" };
            }
          }
        }
      }
      const payload = {
        provider: prov,
        generated_utc: inv.generated_utc || "",
        ...entry,
        ...(histIps ? { ip_history: ipHistory } : {}),
      };
      downloadBlob([JSON.stringify(payload, null, 2)], `vpn-${slug}-hosts-ips.json`, "application/json;charset=utf-8");
    } else {
      const csv = buildVpnHostsCsv(inv, prov, hist);
      downloadBlob([csv], `vpn-${slug}-hosts-ips.csv`, "text/csv;charset=utf-8");
    }
  } catch (err) {
    if (btn) btn.textContent = "Download failed";
    console.error("Failed to download provider VPN hosts:", err);
  } finally {
    if (btn) {
      setTimeout(() => { btn.disabled = false; btn.textContent = orig; }, 1200);
    }
  }
}

function mountVpnHostBrowser(containerId, inv, opts = {}) {
  const hostEl = document.getElementById(containerId);
  if (!hostEl) return;
  const showProviderCol = !opts.fixedProvider;
  const familyFilter = opts.familyFilter || "all";
  const pageSize = opts.pageSize || 150;
  let curProv = opts.fixedProvider || opts.initialProvider || "";
  let curStatus = "all";
  let curQuery = String(opts.initialQuery || "").trim().toLowerCase();
  let curPage = 0;
  const hist = opts.hist || VPN_IP_HISTORY_CACHE || null;
  let cachedRows = flattenVpnHostRows(inv, curProv, familyFilter, hist);

  const provNames = Object.keys(inv.providers || {}).sort((a, b) => a.localeCompare(b));
  const provOptions = showProviderCol
    ? `<option value="">All providers (${provNames.length})</option>` + provNames.map(p => `<option value="${escHtml(p)}"${p === curProv ? " selected" : ""}>${escHtml(p)} (${(inv.providers[p]?.stats?.hosts_attempted || 0).toLocaleString()} hosts)</option>`).join("")
    : "";

  const uid = containerId;
  hostEl.innerHTML = `
    <div class="vpn-host-controls">
      ${showProviderCol ? `<select id="${uid}-prov" aria-label="Filter by VPN provider">${provOptions}</select>` : ""}
      <input type="search" id="${uid}-q" value="${escHtml(opts.initialQuery || "")}" placeholder="Search hostname, IP, or source…" aria-label="Search VPN hostnames and resolved IPs" autocomplete="off">
      <div class="seg" role="group" aria-label="Filter host status">
        <button type="button" data-hstat="all" class="active" aria-pressed="true">All</button>
        <button type="button" data-hstat="in_list" aria-pressed="false">In List</button>
        <button type="button" data-hstat="missed" aria-pressed="false">Missed</button>
        <button type="button" data-hstat="unresolved" aria-pressed="false">Unresolved</button>
      </div>
    </div>
    <div tabindex="0" role="region" aria-label="${escHtml(opts.ariaLabel || "VPN hostnames and resolved IP addresses")}" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr>${showProviderCol ? "<th>Provider</th>" : ""}<th>Hostname</th><th>Resolved IP</th><th>Family</th><th>Status</th><th>Seen (First / Last)</th><th>Lookup</th></tr></thead>
        <tbody id="${uid}-tbody"></tbody>
      </table>
    </div>
    <div class="vpn-host-pager">
      <span id="${uid}-meta"></span>
      <span style="display:flex;gap:6px;">
        <button type="button" class="btn btn-xs" id="${uid}-prev">Prev</button>
        <button type="button" class="btn btn-xs" id="${uid}-next">Next</button>
      </span>
    </div>`;

  const tbody = document.getElementById(`${uid}-tbody`);
  const metaEl = document.getElementById(`${uid}-meta`);
  const prevBtn = document.getElementById(`${uid}-prev`);
  const nextBtn = document.getElementById(`${uid}-next`);
  const qEl = document.getElementById(`${uid}-q`);
  const provEl = showProviderCol ? document.getElementById(`${uid}-prov`) : null;

  function render() {
    const filtered = cachedRows.filter(r => {
      if (curStatus !== "all" && r.status !== curStatus) return false;
      if (curQuery) {
        const hay = `${r.prov} ${r.host} ${r.ip} ${r.srcs} ${r.metaStr || ""} ${r.firstSeen || ""} ${r.lastSeen || ""}`.toLowerCase();
        if (!hay.includes(curQuery)) return false;
      }
      return true;
    });
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    if (curPage >= totalPages) curPage = totalPages - 1;
    const start = curPage * pageSize;
    const slice = filtered.slice(start, start + pageSize);
    const colSpan = showProviderCol ? 7 : 6;
    if (!slice.length) {
      tbody.innerHTML = `<tr><td colspan="${colSpan}" class="muted" style="text-align:center;padding:16px;">No matching hosts or IPs.</td></tr>`;
    } else {
      tbody.innerHTML = slice.map(r => {
        const badge = r.status === "in_list"
          ? `<span class="tag tag-good">IN LIST</span>`
          : (r.status === "missed"
            ? `<span class="tag tag-warn">MISSED</span>`
            : `<span class="tag tag-neutral">UNRESOLVED</span>`);
        const ipCell = r.ip ? `<span class="mono"><b>${escHtml(r.ip)}</b></span>` : `<span class="muted">No record</span>`;
        const famCell = r.family ? `<span class="mono muted">${r.family === "ipv6" ? "IPv6" : "IPv4"}</span>` : `<span class="muted">—</span>`;
        const seenCell = (r.firstSeen || r.lastSeen)
          ? `<span class="mono muted-xs" style="white-space:nowrap;">${escHtml(r.firstSeen || "—")}<br>${escHtml(r.lastSeen || "—")}</span>`
          : `<span class="muted">—</span>`;
        const actCell = r.ip ? `<button type="button" class="btn btn-xs" data-action="lookup-modal" data-ip="${escHtml(r.ip)}">Check IP</button>` : `<span class="muted">—</span>`;
        const subMeta = [r.metaStr, r.srcs].filter(Boolean).join(" · ");
        return `<tr>${showProviderCol ? `<td class="wrap-sub"><b>${escHtml(r.prov)}</b></td>` : ""}<td class="mono wrap-sub">${escHtml(r.host)}${subMeta ? `<div class="muted-xs">${escHtml(subMeta)}</div>` : ""}</td><td>${ipCell}</td><td>${famCell}</td><td>${badge}</td><td>${seenCell}</td><td class="cell-actions">${actCell}</td></tr>`;
      }).join("");
    }
    const end = Math.min(total, start + slice.length);
    metaEl.textContent = total
      ? `Showing ${(start + 1).toLocaleString()}–${end.toLocaleString()} of ${total.toLocaleString()} rows (page ${curPage + 1}/${totalPages})`
      : "0 rows";
    if (prevBtn) prevBtn.disabled = curPage <= 0;
    if (nextBtn) nextBtn.disabled = curPage >= totalPages - 1;
  }

  hostEl.querySelectorAll("[data-hstat]").forEach(btn => {
    btn.addEventListener("click", () => {
      curStatus = btn.getAttribute("data-hstat") || "all";
      curPage = 0;
      hostEl.querySelectorAll("[data-hstat]").forEach(b => {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-pressed", String(active));
      });
      render();
    });
  });
  if (qEl) {
    let t = 0;
    qEl.addEventListener("input", () => {
      clearTimeout(t);
      t = setTimeout(() => {
        curQuery = String(qEl.value || "").trim().toLowerCase();
        curPage = 0;
        render();
      }, 120);
    });
  }
  if (provEl) {
    provEl.addEventListener("change", () => {
      curProv = provEl.value || "";
      curPage = 0;
      cachedRows = flattenVpnHostRows(inv, curProv, familyFilter, hist);
      render();
      if (typeof opts.onProviderChange === "function") opts.onProviderChange(curProv);
    });
  }
  if (prevBtn) prevBtn.addEventListener("click", () => { if (curPage > 0) { curPage--; render(); } });
  if (nextBtn) nextBtn.addEventListener("click", () => { curPage++; render(); });
  render();
}

function showVpnAllHostsModal(initialProvider = "", initialQuery = "") {
  const curlCsvCmd = `curl -fsSL ${PAGES_BASE}/vpn_intel/all_hosts.csv -o all_hosts.csv`;
  const body = `<div class="vpn-dl-bar">
    <a class="btn btn-primary btn-xs btn-link-xs" href="./lists/vpn_intel/all_hosts.csv" download="all_hosts.csv">All Hosts CSV</a>
    <button type="button" class="btn btn-xs" data-action="vpn-analysis">Analysis</button>
    <a class="btn btn-xs btn-link-xs" href="./lists/vpn_intel/host_inventory.json" download="host_inventory.json">All JSON</a>
    <a class="btn btn-xs btn-link-xs" href="./lists/vpn_intel/all_providers_ipv4.txt" download="all_providers_ipv4.txt">All IPv4 .txt</a>
    <a class="btn btn-xs btn-link-xs" href="./lists/vpn_intel/all_providers_ipv6.txt" download="all_providers_ipv6.txt">All IPv6 .txt</a>
    <a class="btn btn-xs btn-link-xs" href="./lists/vpn_intel/providers/index.json" download="index.json">API Index JSON</a>
    <a class="btn btn-xs btn-link-xs" href="./lists/vpn_intel/coverage_matrix.json" download="coverage_matrix.json">Coverage JSON</a>
    <button type="button" class="btn btn-xs" data-copy="${escHtml(curlCsvCmd)}" title="Copy curl command to download all VPN host-to-IP mappings">Copy curl CSV</button>
  </div>
  <div class="modal-explain">Browse and download every VPN provider's server hostnames and the exact IPv4/IPv6 addresses they resolved to. Download all providers at once above, or grab any individual provider below.</div>
  <div id="vpn-all-hosts-status" class="muted-sm" style="margin-bottom:8px;">Loading full host inventory (<code>host_inventory.json</code>)…</div>
  <div id="vpn-all-hosts-browser"></div>
  <div id="vpn-all-prov-dl-wrap" style="margin-top:16px;"></div>`;

  openDetailModal(
    "All VPN Hosts & Resolved IPs",
    "Mass downloads & per-provider host-to-IP browser",
    `<span class="tag tag-neutral">ALL PROVIDERS</span>`,
    body
  );
  const seq = MODAL_RENDER_SEQ;
  setModalDeepLink({ modal: "vpn-hosts" });

  Promise.all([loadVpnHostInventory(), loadVpnIpHistory().catch(() => null)]).then(([inv, hist]) => {
    if (seq !== MODAL_RENDER_SEQ) return;
    const statusEl = document.getElementById("vpn-all-hosts-status");
    const dlWrap = document.getElementById("vpn-all-prov-dl-wrap");
    if (!statusEl || !dlWrap) return;
    const t = inv.totals || {};
    statusEl.innerHTML = `Loaded <b>${(t.providers || Object.keys(inv.providers || {}).length).toLocaleString()}</b> providers · <b>${(t.unique_hostnames || 0).toLocaleString()}</b> hosts · <b>${(t.unique_ipv4 || 0).toLocaleString()}</b> IPv4 / <b>${(t.unique_ipv6 || 0).toLocaleString()}</b> IPv6 IPs (${escHtml(inv.generated_utc || "")})${hist?.retention_days ? ` · ${hist.retention_days}d first/last-seen history` : ""}.`;
    mountVpnHostBrowser("vpn-all-hosts-browser", inv, {
      initialProvider,
      initialQuery,
      hist,
      pageSize: 200,
      ariaLabel: "All VPN hostnames and resolved IP addresses",
    });

    const provNames = Object.keys(inv.providers || {}).sort((a, b) => a.localeCompare(b));
    const renderProvRows = (q = "") => {
      const needle = String(q || "").trim().toLowerCase();
      const filtered = needle ? provNames.filter(p => p.toLowerCase().includes(needle)) : provNames;
      if (!filtered.length) return `<tr><td colspan="5" class="muted" style="text-align:center;padding:12px;">No providers match "${escHtml(q)}".</td></tr>`;
      return filtered.map(prov => {
        const entry = inv.providers[prov] || {};
        const st = entry.stats || {};
        const slug = vpnSlug(prov, entry.slug);
        const v4Url = `./lists/vpn_intel/providers/${encodeURIComponent(slug)}_ipv4.txt`;
        const v6Url = `./lists/vpn_intel/providers/${encodeURIComponent(slug)}_ipv6.txt`;
        const hasProbe = hasOwn((MANIFEST.scorecard?.live_dns_probes || {}).ultimate_vpn_ipv4, prov);
        return `<tr>
          <td class="wrap-sub"><button type="button" class="asn-link" data-action="vpn-provider-analysis" data-prov="${escHtml(prov)}"><b>${escHtml(prov)}</b></button></td>
          <td class="mono">${(st.hosts_resolved || 0).toLocaleString()}/${(st.hosts_attempted || 0).toLocaleString()}</td>
          <td class="mono">${(st.unique_ipv4 || 0).toLocaleString()}</td>
          <td class="mono">${(st.unique_ipv6 || 0).toLocaleString()}</td>
          <td class="cell-actions" style="white-space:nowrap;">
            <button type="button" class="btn btn-xs" data-action="${hasProbe ? "vpn-provider" : "vpn-host-filter"}" data-prov="${escHtml(prov)}" data-list="ultimate_vpn_ipv4">${hasProbe ? "View" : "Filter"}</button>
            <button type="button" class="btn btn-xs" data-action="vpn-dl-prov" data-prov="${escHtml(prov)}" data-fmt="csv">CSV</button>
            <button type="button" class="btn btn-xs" data-action="vpn-dl-prov" data-prov="${escHtml(prov)}" data-fmt="json">JSON</button>
            <a class="btn btn-xs btn-link-xs" href="${escHtml(v4Url)}" target="_blank" rel="noopener noreferrer" title="View ${escHtml(prov)} IPv4 list in browser">v4 ↗</a>
            <a class="btn btn-xs btn-link-xs" href="${escHtml(v6Url)}" target="_blank" rel="noopener noreferrer" title="View ${escHtml(prov)} IPv6 list in browser">v6 ↗</a>
            <a class="btn btn-xs btn-link-xs" href="${escHtml(v4Url)}" download="${escHtml(slug)}_ipv4.txt">v4 .txt</a>
            <a class="btn btn-xs btn-link-xs" href="${escHtml(v6Url)}" download="${escHtml(slug)}_ipv6.txt">v6 .txt</a>
          </td>
        </tr>`;
      }).join("");
    };
    dlWrap.innerHTML = `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
        <div class="group-label" style="margin:0;">Download Per Provider (${provNames.length} Providers)</div>
        <input type="search" id="vpn-prov-dl-filter" placeholder="Filter providers…" aria-label="Filter VPN providers for download" autocomplete="off" style="padding:4px 8px;font-size:12px;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--text);min-width:170px;">
      </div>
      <div tabindex="0" role="region" aria-label="Per-provider VPN host and IP downloads" class="table-wrap keep-scroll vpn-host-table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table>
          <thead><tr><th>Provider</th><th>Hosts Resolved</th><th>IPv4</th><th>IPv6</th><th>Downloads</th></tr></thead>
          <tbody id="vpn-prov-dl-tbody">${renderProvRows("")}</tbody>
        </table>
      </div>`;
    const pFilter = document.getElementById("vpn-prov-dl-filter");
    const pTbody = document.getElementById("vpn-prov-dl-tbody");
    if (pFilter && pTbody) {
      pFilter.addEventListener("input", () => { pTbody.innerHTML = renderProvRows(pFilter.value); });
    }
  }).catch(err => {
    if (seq !== MODAL_RENDER_SEQ) return;
    const statusEl = document.getElementById("vpn-all-hosts-status");
    if (statusEl) {
      statusEl.innerHTML = `Could not load <code>host_inventory.json</code> (${escHtml(err.message)}). You can still download directly: <a href="./lists/vpn_intel/all_hosts.csv" download="all_hosts.csv">all_hosts.csv</a> · <a href="./lists/vpn_intel/host_inventory.json" download="host_inventory.json">host_inventory.json</a> · <a href="./lists/vpn_intel/all_providers_ipv4.txt" download="all_providers_ipv4.txt">all_providers_ipv4.txt</a> · <a href="./lists/vpn_intel/all_providers_ipv6.txt" download="all_providers_ipv6.txt">all_providers_ipv6.txt</a>.`;
    }
  });
}

function showVpnProviderModal(prov, listName = "ultimate_vpn_ipv4") {
  const probes = MANIFEST.scorecard?.live_dns_probes;
  const vpns = hasOwn(probes, listName) ? probes[listName] : {};
  const st = hasOwn(vpns, prov) ? vpns[prov] : null;
  if (!st) return;
  const isV6 = listName.includes("ipv6");
  const recLabel = isV6 ? "AAAA" : "A";
  const fileLabel = isV6 ? `ipv6/${listName}.txt` : `${listName}.txt`;
  const pct = st.recall_pct ?? 0;
  const isDead = (st.resolved || 0) === 0;
  const isFullInv = st.probe_mode === "full_inventory";
  const slug = vpnSlug(prov, st.slug);
  const provV4File = `./lists/vpn_intel/providers/${encodeURIComponent(slug)}_ipv4.txt`;
  const provV6File = `./lists/vpn_intel/providers/${encodeURIComponent(slug)}_ipv6.txt`;
  let body = isFullInv
    ? `<div class="modal-explain">Full-fleet inventory resolving every known <b>${escHtml(prov)}</b> server hostname (<code>A</code> + <code>AAAA</code> via multi-resolver DoH) and verifying unique ${isV6 ? "IPv6" : "IPv4"} addresses against <code>${escHtml(fileLabel)}</code>.</div>`
    : `<div class="modal-explain">Live DNS probe resolving public <b>${escHtml(prov)}</b> gateway hostnames (<code>${recLabel}</code> records) and checking whether the returned ${isV6 ? "IPv6" : "IPv4"} addresses are covered by <code>${escHtml(fileLabel)}</code>.</div>`;

  const dynMap = hasOwn(MANIFEST.scorecard?.dynamic_api_probes, listName) ? MANIFEST.scorecard.dynamic_api_probes[listName] : null;
  const dynSt = dynMap && hasOwn(dynMap, prov) ? dynMap[prov] : null;
  const rotSt = (!isV6 && hasOwn(MANIFEST.scorecard?.rotating_hostname_probes, prov)) ? MANIFEST.scorecard.rotating_hostname_probes[prov] : null;
  const crossNotes = [];
  if (dynSt) {
    const fsTxt = dynSt.mode === "full"
      ? " (full 100% API inventory)"
      : (dynSt.fleet_size ? ` (sampled from ${Number(dynSt.fleet_size).toLocaleString()} IPs)` : "");
    crossNotes.push(`<b>Official API check:</b> ${dynSt.hits}/${dynSt.resolved} (${dynSt.recall_pct ?? 0}%)${fsTxt}`);
  }
  if (rotSt && !isFullInv) {
    crossNotes.push(`<b>Hostname fleet sweep:</b> ${rotSt.hits}/${rotSt.resolved} (${rotSt.recall_pct ?? 0}%) across ${rotSt.hosts_sampled}/${rotSt.fleet_size} hosts`);
  }
  if (isFullInv) {
    crossNotes.push(`<b>Hosts resolved:</b> ${(st.hosts_resolved || 0).toLocaleString()}/${(st.hosts_attempted || 0).toLocaleString()}`);
    if ((st.hosts_failed || 0) > 0) {
      crossNotes.push(`<b>Unresolved hosts:</b> ${Number(st.hosts_failed).toLocaleString()}`);
    }
  } else if ((st.dead_host_count || 0) > 0) {
    crossNotes.push(`<b>Unresolved hostnames:</b> ${st.dead_host_count} of ${(st.probes || []).length} returned no ${recLabel} record`);
  }
  if (crossNotes.length) {
    body += `<div class="muted-sm" style="margin:-4px 0 10px;line-height:1.6;">${crossNotes.join(" · ")}</div>`;
  }

  if (Array.isArray(st.probes) && st.probes.length > 0) {
    const rows = st.probes.flatMap(pr => {
      if (!pr.ips || !pr.ips.length) {
        return [`<tr><td class="mono wrap-sub">${escHtml(pr.host)}</td><td class="muted">No ${recLabel} record</td><td><span class="tag tag-neutral">UNRESOLVED</span></td><td>—</td></tr>`];
      }
      return pr.ips.map(x => `<tr>
        <td class="mono wrap-sub">${escHtml(pr.host)}</td>
        <td class="mono wrap-sub"><b>${escHtml(x.ip)}</b></td>
        <td><span class="tag ${x.hit ? "tag-good" : "tag-warn"}">${x.hit ? "IN LIST" : "MISSED"}</span></td>
        <td class="cell-actions"><button type="button" class="btn btn-xs" data-action="lookup-modal" data-ip="${escHtml(x.ip)}">Check IP</button></td>
      </tr>`);
    }).join("");
    body += `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
      <table>
        <thead><tr><th>Probed Gateway Hostname</th><th>Resolved IP</th><th>${escHtml(listName)}</th><th>Lookup</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
  } else if (isFullInv) {
    body += `<div class="muted-sm" style="margin-bottom:8px;">Unique ${isV6 ? "IPv6" : "IPv4"} IPs: <b>${(st.hits || 0).toLocaleString()}</b> matched · <b>${(st.missed_count || 0).toLocaleString()}</b> missed (${pct}%).${st.learned_new ? ` <b>+${st.learned_new}</b> queued for <code>Probe_Learned</code>.` : ""}</div>`;
    body += `<div class="vpn-dl-bar">
      <button type="button" class="btn btn-primary btn-xs" data-action="vpn-dl-prov" data-prov="${escHtml(prov)}" data-fmt="csv">Download CSV</button>
      <button type="button" class="btn btn-xs" data-action="builder-quick-op" data-op="add" data-key="vpn:${escHtml(slug)}" title="Include ${escHtml(prov)} in List Builder">+ Builder</button>
      <button type="button" class="btn btn-xs btn-int" data-action="builder-quick-op" data-op="int" data-key="vpn:${escHtml(slug)}" title="Intersect List Builder with ${escHtml(prov)}">∩ Int</button>
      <button type="button" class="btn btn-xs btn-sub" data-action="builder-quick-op" data-op="sub" data-key="vpn:${escHtml(slug)}" title="Subtract ${escHtml(prov)} from List Builder">− Sub</button>
      <button type="button" class="btn btn-xs" data-action="vpn-dl-prov" data-prov="${escHtml(prov)}" data-fmt="json">Download JSON</button>
      <button type="button" class="btn btn-xs" data-action="vpn-copy-ips" data-prov="${escHtml(prov)}" data-fam="${isV6 ? "ipv6" : "ipv4"}">Copy ${isV6 ? "IPv6" : "IPv4"} IPs</button>
      <a class="btn btn-xs btn-link-xs" href="${escHtml(provV4File)}" target="_blank" rel="noopener noreferrer" title="View ${escHtml(prov)} IPv4 list in browser">View IPv4 ↗</a>
      <a class="btn btn-xs btn-link-xs" href="${escHtml(provV6File)}" target="_blank" rel="noopener noreferrer" title="View ${escHtml(prov)} IPv6 list in browser">View IPv6 ↗</a>
      <a class="btn btn-xs btn-link-xs" href="${escHtml(provV4File)}" download="${escHtml(slug)}_ipv4.txt">Download IPv4 .txt</a>
      <a class="btn btn-xs btn-link-xs" href="${escHtml(provV6File)}" download="${escHtml(slug)}_ipv6.txt">Download IPv6 .txt</a>
      <button type="button" class="btn btn-xs" data-action="vpn-provider-analysis" data-prov="${escHtml(prov)}">Analysis</button>
      <button type="button" class="btn btn-xs" data-action="vpn-hosts-browser" data-prov="${escHtml(prov)}">Browse All VPNs</button>
    </div>`;
    body += `<div id="vpn-prov-anl-box" class="muted-xs" style="margin:6px 0 10px;padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--surface);">Loading ASN &amp; country summary for <b>${escHtml(prov)}</b>…</div>`;
    body += `<div class="group-label" style="margin:6px 0 4px;">Hostnames &amp; Resolved IPs${renderHelpTip("tip-modal-vpn-prov-hosts", "Help for provider hostnames and resolved IPs", `Resolved every 3h via multi-resolver DoH (A + AAAA + strided ECS GeoDNS). <b>First / Last Seen</b> shows rolling observation history; any safe missed IP automatically queues into <code>Probe_Learned</code> and merges into <code>ultimate_vpn_*</code> on the next refresh.`)}</div>
      <div id="vpn-prov-hosts-status" class="muted-sm" style="margin-bottom:6px;">Loading <b>${escHtml(prov)}</b> hostnames and resolved IPs from <code>host_inventory.json</code>…</div>
      <div id="vpn-prov-hosts-browser"></div>`;
    if (Array.isArray(st.dead_hosts) && st.dead_hosts.length > 0) {
      body += `<div class="group-label" style="margin:12px 0 4px;">Sample Unresolved Hostnames (${st.dead_hosts.length}${(st.hosts_failed || 0) > st.dead_hosts.length ? ` of ${st.hosts_failed}` : ""})</div>
      <div class="mono muted-xs" style="line-height:1.6;">${st.dead_hosts.map(h => escHtml(h)).join(", ")}</div>`;
    }
  } else {
    body += `<div class="muted" style="font-size:12.5px;">Matched <b>${st.hits}</b> of <b>${st.resolved}</b> resolved gateway IPs (<b>${pct}%</b>). Per-IP breakdown will appear automatically after the next scheduled/manual GitHub Actions refresh completes.</div>`;
  }

  openDetailModal(
    `${prov} — ${isFullInv ? `Full ${isV6 ? "IPv6 " : ""}VPN Inventory` : `Live ${isV6 ? "IPv6 " : ""}VPN Spot-Check`}`,
    isDead ? `0 endpoints resolved against ${fileLabel} (stale probe hostnames)` : `${st.hits}/${st.resolved} resolved endpoints matched (${pct}%) against ${fileLabel}`,
    isDead ? `<span class="tag tag-warn">DEAD PROBE</span>` : `<span class="tag ${pct >= 80 ? "tag-good" : "tag-warn"}">${pct}% RECALL</span>`,
    body
  );
  const seq = MODAL_RENDER_SEQ;
  setModalDeepLink(listName && listName !== "ultimate_vpn_ipv4" ? { vpn: prov, vlist: listName } : { vpn: prov });

  if (isFullInv) {
    loadVpnHostsAnalytics().then(anl => {
      if (seq !== MODAL_RENDER_SEQ) return;
      const box = document.getElementById("vpn-prov-anl-box");
      if (!box) return;
      const p = anl.byProvider.get(prov);
      if (!p) { box.style.display = "none"; return; }
      const topAsns = p.topAsns.slice(0, 4).map(a => `<button type="button" class="asn-link mono" data-action="lookup-asn" data-asn="${escHtml(a.asn)}">${escHtml(a.asn)}</button> <span class="muted">(${a.ips.toLocaleString()})</span>`).join(" · ") || "—";
      const topCcs = p.topCountries.slice(0, 5).map(c => `<button type="button" class="asn-link" data-action="country-analysis" data-cc="${escHtml(c.code)}">${escHtml(countryDisplayName(c.code))} (${escHtml(c.code)})</button> <span class="muted">${c.ips.toLocaleString()}</span>`).join(" · ") || "—";
      box.innerHTML = `<div style="margin-bottom:4px;"><b>Provider Summary</b></div>
        <div style="line-height:1.6;"><b>Top ASNs:</b> ${topAsns}</div>
        <div style="line-height:1.6;"><b>Top Countries:</b> ${topCcs}</div>
        <div style="line-height:1.6;"><b>Shared IPs with other VPNs:</b> ${p.sharedCount.toLocaleString()} · <b>In-list:</b> ${p.inUltV4.toLocaleString()}/${p.uniqueV4.toLocaleString()} v4${p.uniqueV6 ? ` · ${p.inUltV6.toLocaleString()}/${p.uniqueV6.toLocaleString()} v6` : ""}</div>`;
    }).catch(() => {
      if (seq !== MODAL_RENDER_SEQ) return;
      const box = document.getElementById("vpn-prov-anl-box");
      if (box) box.style.display = "none";
    });
    Promise.all([loadVpnHostInventory(), loadVpnIpHistory().catch(() => null)]).then(([inv, hist]) => {
      if (seq !== MODAL_RENDER_SEQ) return;
      const statusEl = document.getElementById("vpn-prov-hosts-status");
      const wrapEl = document.getElementById("vpn-prov-hosts-browser");
      if (!statusEl || !wrapEl) return;
      if (!hasOwn(inv.providers, prov)) {
        statusEl.textContent = `No detailed host entries found for ${prov} in host_inventory.json.`;
        return;
      }
      const pSt = inv.providers[prov]?.stats || {};
      const ch = hist?.per_provider_churn && hasOwn(hist.per_provider_churn, prov) ? hist.per_provider_churn[prov] : null;
      const churnTxt = ch ? ` · Δ +${ch.added_v4 || 0}/-${ch.removed_v4 || 0} v4${(ch.added_v6 || ch.removed_v6) ? ` · +${ch.added_v6 || 0}/-${ch.removed_v6 || 0} v6` : ""}` : "";
      statusEl.innerHTML = `Showing <b>${(pSt.hosts_attempted || 0).toLocaleString()}</b> hostnames (${(pSt.hosts_resolved || 0).toLocaleString()} resolved, ${(pSt.unique_ipv4 || 0).toLocaleString()} IPv4, ${(pSt.unique_ipv6 || 0).toLocaleString()} IPv6${churnTxt}).`;
      mountVpnHostBrowser("vpn-prov-hosts-browser", inv, {
        fixedProvider: prov,
        familyFilter: isV6 ? "ipv6" : "all",
        hist,
        pageSize: 150,
        ariaLabel: `${prov} hostnames and resolved IP addresses`,
      });
    }).catch(err => {
      if (seq !== MODAL_RENDER_SEQ) return;
      const statusEl = document.getElementById("vpn-prov-hosts-status");
      if (statusEl) {
        statusEl.innerHTML = `Could not load <code>host_inventory.json</code> (${escHtml(err.message)}). Download directly: <a href="${escHtml(provV4File)}" download="${escHtml(slug)}_ipv4.txt">${escHtml(slug)}_ipv4.txt</a> · <a href="./lists/vpn_intel/host_inventory.json" download="host_inventory.json">host_inventory.json</a>.`;
      }
    });
  }
}

function showDcTierModal(tierKey, focusProvider = "") {
  const dcTiers = { ...(MANIFEST.scorecard?.datacenter_tiers || {}), ...(MANIFEST.scorecard?.datacenter_tiers_v6 || {}) };
  const data = hasOwn(dcTiers, tierKey) ? dcTiers[tierKey] : null;
  if (!data) return;
  const info = META_INFO[tierKey] || { label: tierKey, posture: "warn" };
  const desc = LIST_DESCRIPTIONS[tierKey] || "";

  const rows = (data.providers || []).map(p => {
    const highlight = focusProvider && p.provider === focusProvider ? ' style="background:var(--surface-2);"' : "";
    const leakText = p.leaked_into?.length ? p.leaked_into.map(k => META_INFO[k]?.label || k).join(", ") : "None (0 leaks)";
    const matchedSub = (p.in_expected && Array.isArray(p.matched_in) && p.matched_in.length && !p.matched_in.includes(tierKey))
      ? `<div class="muted-xs" style="margin-top:2px;">via ${escHtml(p.matched_in.map(k => META_INFO[k]?.label || k).join(", "))}</div>`
      : "";
    return `<tr${highlight}>
      <td class="wrap-sub"><b>${escHtml(p.provider)}</b></td>
      <td class="mono wrap-sub">${escHtml(p.ip)}</td>
      <td><span class="tag ${p.in_expected ? "tag-good" : "tag-bad"}">${p.in_expected ? "YES" : "NO"}</span>${matchedSub}</td>
      <td class="muted wrap-sub">${escHtml(leakText)}</td>
      <td><span class="tag ${p.passed ? "tag-good" : "tag-bad"}">${p.passed ? "PASS" : "FAIL"}</span></td>
      <td class="cell-actions"><button type="button" class="btn btn-xs" data-action="lookup-modal" data-ip="${escHtml(p.ip)}">Check IP</button></td>
    </tr>`;
  }).join("");

  let extraHtml = "";
  if (Array.isArray(data.upstream_feeds) && data.upstream_feeds.length) {
    const feedRows = data.upstream_feeds.map(f => {
      const href = safeUrl(f.url);
      const nameHtml = href
        ? `<a href="${escHtml(href)}" target="_blank" rel="noopener noreferrer" class="mono">${escHtml(f.name)} ↗</a>`
        : `<span class="mono">${escHtml(f.name)}</span>`;
      const recallHtml = (typeof f.eligible_cidrs === "number" && f.eligible_cidrs > 0)
        ? `<span class="mono">${(Number(f.covered_cidrs) || 0).toLocaleString()}/${f.eligible_cidrs.toLocaleString()} (${f.recall_pct ?? 0}%)</span>`
        : `<span class="muted">${f.ok ? "Verified in build" : "Run --live-probes"}</span>`;
      return `<tr>
        <td>${nameHtml}</td>
        <td><span class="tag ${f.ok ? "tag-good" : "tag-bad"}">${f.ok ? "OK" : "FAIL"}</span></td>
        <td class="mono">${(Number(f.raw_entries) || 0).toLocaleString()}</td>
        <td>${recallHtml}</td>
      </tr>`;
    }).join("");
    extraHtml += `<div style="margin-top:14px;">
      <div class="group-label" style="margin-bottom:6px;">Tier 3 Upstream Feed Coverage</div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table>
          <thead><tr><th>Upstream Feed</th><th>Status</th><th>Raw Entries</th><th>Live Recall</th></tr></thead>
          <tbody>${feedRows}</tbody>
        </table>
      </div>
    </div>`;
  }

  if (data.bleed_audit) {
    const ba = data.bleed_audit;
    const checks = [
      ["Tier 1 Cloud/CDN Overlap", `${(Number(ba.tier1_overlap_ips) || 0).toLocaleString()} IPs`, (ba.tier1_overlap_ips || 0) === 0],
      ["Tier 2 VPS Overlap", `${(Number(ba.tier2_overlap_ips) || 0).toLocaleString()} IPs`, (ba.tier2_overlap_ips || 0) === 0],
      ["Good Bots Overlap", `${(Number(ba.good_bots_overlap_ips) || 0).toLocaleString()} IPs`, (ba.good_bots_overlap_ips || 0) === 0],
      ["Bogon Overlap", `${(Number(ba.bogon_overlap_ips) || 0).toLocaleString()} IPs`, (ba.bogon_overlap_ips || 0) === 0],
      ["never_block.txt Overlap", `${(Number(ba.never_block_overlap_ips) || 0).toLocaleString()} IPs`, (ba.never_block_overlap_ips || 0) === 0],
      [
        "Protected Tier 1 & Tier 2 Anchors",
        `${(Number(ba.protected_checked) || 0) - (Number(ba.protected_leaked) || 0)}/${Number(ba.protected_checked) || 0} clean` +
          (Array.isArray(ba.leaked_providers) && ba.leaked_providers.length ? ` (leaked: ${ba.leaked_providers.map(p => typeof p === "object" && p ? (p.provider || p.ip || "?") : String(p)).join(", ")})` : ""),
        (ba.protected_leaked || 0) === 0,
      ],
    ];
    const baRows = checks.map(([lbl, val, ok]) => `<tr>
      <td><b>${escHtml(lbl)}</b></td>
      <td class="mono muted wrap-cell">${escHtml(val)}</td>
      <td><span class="tag ${ok ? "tag-good" : "tag-bad"}">${ok ? "PASS" : "FAIL"}</span></td>
    </tr>`).join("");
    extraHtml += `<div style="margin-top:14px;">
      <div class="group-label" style="margin-bottom:6px;">Cross-Tier Bleed Audit</div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table>
          <thead><tr><th>Check</th><th>Measurement</th><th>Result</th></tr></thead>
          <tbody>${baRows}</tbody>
        </table>
      </div>
    </div>`;
  }

  const body = `<div class="modal-explain">
    <div>${escHtml(desc)}</div>
    <div style="margin-top:6px;"><button type="button" class="btn btn-xs" data-action="show-list" data-key="${escHtml(tierKey)}">View Upstream Sources for ${escHtml(info.label)} ↗</button></div>
  </div>
  <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
    <table>
      <thead><tr><th>Provider / Network</th><th>Tested IP</th><th>In Tier</th><th>Cross-Tier Leaks</th><th>Result</th><th>Lookup</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>${extraHtml}`;

  openDetailModal(
    `${info.label} — Tier Accuracy Spot-Check`,
    `${data.passed}/${data.total} providers accurately placed (${data.accuracy_pct}%)`,
    postureTag(tierKey),
    body
  );
  setModalDeepLink(focusProvider ? { dc: tierKey, provider: focusProvider } : { dc: tierKey });
}

function _renderVpnProbeRow(prov, st, listName) {
  const ROTATING_DNS_PROVIDERS = new Set([
    "Hide.me", "Surfshark", "CyberGhost", "PureVPN", "ExpressVPN",
    "AzireVPN", "FrootVPN", "Xeovo", "CryptoStorm", "VPNTunnel",
  ]);
  const isDead = (st.resolved || 0) === 0;
  const pct = st.recall_pct ?? 0;
  const isRotating = ROTATING_DNS_PROVIDERS.has(prov);
  const tip = isRotating
    ? `${prov} uses TTL=0 round-robin DNS; low single-probe recall is expected. Click to view probed hostnames & resolved IPs.`
    : `Click to view probed hostnames & resolved IPs for ${prov}`;
  const provHtml = isRotating
    ? `<span>${escHtml(prov)} <span class="muted-xs" title="TTL=0 round-robin DNS pool">↻</span></span>`
    : `<span>${escHtml(prov)}</span>`;
  const rightHtml = isDead
    ? `<span class="tag tag-warn vpn-metric" style="justify-self:end;">DEAD (0/0)</span>`
    : `<span class="mono muted vpn-metric">${st.hits}/${st.resolved} (${pct}%)</span>`;
  return `<div class="vpn-row clickable" data-action="vpn-provider" data-list="${escHtml(listName)}" data-prov="${escHtml(prov)}" tabindex="0" role="button" title="${escHtml(tip)}">
    ${provHtml}
    <div class="bar-track"><div class="bar-val ${isDead || pct < 80 ? "mid" : ""}" style="width:${isDead ? 0 : pct}%"></div></div>
    ${rightHtml}
  </div>`;
}

function renderVpnProbeRows(provsMap, listName, maxSlots = 0) {
  const entries = Object.entries(provsMap || {});
  const isV4Cap = maxSlots === 24 && entries.length > 23;
  const isOtherCap = maxSlots > 0 && maxSlots !== 24 && entries.length > maxSlots;
  if (isV4Cap || isOtherCap) {
    const visibleCount = maxSlots - 1;
    const shown = entries.slice(0, visibleCount);
    const hiddenCount = entries.length - visibleCount;
    const rowsHtml = shown.map(([prov, st]) => _renderVpnProbeRow(prov, st, listName)).join("");
    const moreBtn = `<button type="button" class="vpn-show-more" data-action="vpn-show-more" data-list="${escHtml(listName)}" data-offset="${visibleCount}" title="View the remaining ${hiddenCount} provider${hiddenCount === 1 ? "" : "s"}">
      <span>Show more (+${hiddenCount})</span>
      <span class="mono">${entries.length} total ↗</span>
    </button>`;
    return rowsHtml + moreBtn;
  }
  return entries.map(([prov, st]) => _renderVpnProbeRow(prov, st, listName)).join("");
}

function showVpnMoreModal(listName = "ultimate_vpn_ipv4", offset = 23) {
  const probes = MANIFEST.scorecard?.live_dns_probes;
  const vpns = hasOwn(probes, listName) ? probes[listName] : {};
  const entries = Object.entries(vpns || {});
  if (!entries.length) return;
  const safeOffset = Math.max(0, Math.min(Number(offset) || 0, entries.length));
  const restEntries = entries.slice(safeOffset);
  const isV6 = listName.includes("ipv6");
  const fileLabel = isV6 ? `ipv6/${listName}.txt` : `${listName}.txt`;
  let showAll = false;

  const body = `<div class="modal-explain">Additional live DNS spot-checked VPN providers tested against <code>${escHtml(fileLabel)}</code>. Click any provider row to inspect its probed hostnames and resolved IPs.</div>
  <div class="vpn-more-controls">
    <input type="search" id="vpn-more-filter" placeholder="Filter providers…" aria-label="Filter VPN providers" autocomplete="off">
    <button type="button" class="btn btn-xs" id="vpn-more-toggle" aria-pressed="false">Show all (${entries.length})</button>
  </div>
  <div id="vpn-more-grid" class="vpn-more-list"></div>
  <div id="vpn-more-empty" class="muted-sm" style="display:none;padding:10px 0;">No providers match that filter.</div>`;

  openDetailModal(
    `More Live ${isV6 ? "IPv6 " : ""}VPN Spot-Checks`,
    `${restEntries.length} additional provider${restEntries.length === 1 ? "" : "s"} beyond the ${safeOffset} shown inline (${entries.length} total)`,
    `<span class="tag tag-neutral">${entries.length} PROVIDERS</span>`,
    body
  );
  setModalDeepLink({ modal: isV6 ? "vpn-more-v6" : "vpn-more" });

  const grid = document.getElementById("vpn-more-grid");
  const empty = document.getElementById("vpn-more-empty");
  const inp = document.getElementById("vpn-more-filter");
  const toggleBtn = document.getElementById("vpn-more-toggle");

  const renderGrid = () => {
    const q = (inp?.value || "").trim().toLowerCase();
    const base = (showAll || q) ? entries : restEntries;
    const filtered = q ? base.filter(([prov]) => prov.toLowerCase().includes(q)) : base;
    if (grid) grid.innerHTML = filtered.map(([prov, st]) => _renderVpnProbeRow(prov, st, listName)).join("");
    if (empty) empty.style.display = filtered.length === 0 ? "block" : "none";
    if (toggleBtn) {
      toggleBtn.textContent = showAll ? `Show remaining (${restEntries.length})` : `Show all (${entries.length})`;
      toggleBtn.setAttribute("aria-pressed", showAll ? "true" : "false");
    }
  };

  inp?.addEventListener("input", renderGrid);
  toggleBtn?.addEventListener("click", () => { showAll = !showAll; renderGrid(); });
  renderGrid();
}

function renderScorecard() {
  const sc = MANIFEST.scorecard || {};
  const all = [...Object.values(MANIFEST.lists || {}), ...Object.values(MANIFEST.ipv6_lists || {})];
  const bloat = all.reduce((a, m) => a + (m.bloat || 0), 0);
  const bogons = all.reduce((a, m) => a + (m.bogon_overlap || 0), 0);
  const ex = MANIFEST.exclusivity || [];
  const exOk = ex.filter(e => e.passed).length;
  const cb = (MANIFEST.circuit_breakers_tripped || []).length;
  const missing = MANIFEST.missing_lists || [];
  const overlaps = MANIFEST.allow_block_overlaps || [];
  const deadProbes = Array.isArray(sc.dead_probes) ? sc.dead_probes : [];
  const degradedProbes = Array.isArray(sc.degraded_probes) ? sc.degraded_probes : [];
  const ov = MANIFEST.overrides || null;

  const t1Broad = Array.isArray(MANIFEST.tier1_broad_overlaps) ? MANIFEST.tier1_broad_overlaps : [];
  const critDom = sc.critical_domains || null;
  const srcAnom = Array.isArray(MANIFEST.source_anomalies) ? MANIFEST.source_anomalies : [];

  const checks = [
    ["overblock", "Overblock (False Positives)", (sc.overblock_fps ?? 0) === 0 ? "PASS" : "FAIL", (sc.overblock_fps ?? 0) === 0 ? "tag-good" : "tag-bad", `${sc.overblock_fps ?? 0}/${sc.overblock_checks ?? 0} (${sc.overblock_fp_pct ?? 0}%) — IPv4 & IPv6 DNS, CDNs, GitHub, Apple, Relay, WARP, Bots, Bogons`],
    ["recall", "Reference Anchor Recall", (sc.recall_pct ?? 100) === 100 ? "PASS" : "FAIL", (sc.recall_pct ?? 100) === 100 ? "tag-good" : "tag-bad", `${sc.recall_hits ?? 0}/${sc.recall_checks ?? 0} (${sc.recall_pct ?? 100}%) — Cloud, Bots, Scanners, Relay, WARP (IPv4 & IPv6)`],
    ["bloat", "CIDR Consolidation (0% Bloat)", bloat === 0 ? "PASS" : "FAIL", bloat === 0 ? "tag-good" : "tag-bad", `${bloat} collapsible/duplicate entries across ${all.length} lists`],
    ["bogons", "Zero-Bogon Hygiene", bogons === 0 ? "PASS" : "FAIL", bogons === 0 ? "tag-good" : "tag-bad", `${bogons} RFC1918 / CGNAT / ULA / Link-Local / Reserved leaks`],
    ["exclusivity", "Cross-List Mutual Exclusivity", exOk === ex.length ? "PASS" : "FAIL", exOk === ex.length ? "tag-good" : "tag-bad", `${exOk}/${ex.length} protected IPv4 & IPv6 pairs have 0 overlapping IPs`],
    ["breakers", "Anti-Poisoning Circuit Breakers", cb === 0 ? "PASS" : "FAIL", cb === 0 ? "tag-good" : "tag-bad", `${cb} tripped (entry + IP-count delta guards; 0 unsafe overwrites promoted)`],
    ["tier1_guard", "Tier 1 Broad-Prefix Guard", t1Broad.length === 0 ? "PASS" : "FAIL", t1Broad.length === 0 ? "tag-good" : "tag-bad", `${t1Broad.length} guarded blocklist CIDR(s) </24 (v4) or </48 (v6) inside Tier 1`],
  ];
  if (critDom) {
    const cdOk = (critDom.fps || 0) === 0;
    checks.push(["critical_domains", "Critical Domain Collateral", cdOk ? "PASS" : "FAIL", cdOk ? "tag-good" : "tag-bad", `${critDom.domains_resolved || 0}/${critDom.domains_checked || 0} high-value domains resolved · ${critDom.fps || 0} collateral hits`]);
  }
  if (srcAnom.length > 0) {
    checks.push(["source_anomalies", "Upstream Source Anomalies", `${srcAnom.length} WARN`, "tag-warn", `${srcAnom.map(a => `${a.source} (${a.kind})`).slice(0, 4).join(", ")}${srcAnom.length > 4 ? "…" : ""}`]);
  }
  if (sc.vpn_test_suite) {
    const vts = sc.vpn_test_suite;
    const api = vts.api_full_inventory || {};
    const fl = vts.hostname_fleet_sweep || {};
    const sf = vts.safety_invariants || {};
    const badgeCls = vts.status === "PASS" ? "tag-good" : vts.status === "FAIL" ? "tag-bad" : "tag-warn";
    checks.push(["vpn_test_suite", "Full VPN Test Suite", vts.status || "PASS", badgeCls, `API: ${(api.hits || 0).toLocaleString()}/${(api.total_ips || 0).toLocaleString()} (${api.recall_pct ?? 0}%) · Fleet: ${(fl.hosts_tested || 0).toLocaleString()} hosts (${fl.recall_pct ?? 0}%) · Safety: ${sf.passed ? "0 leaks" : "FAIL"}`]);
  }
  if (deadProbes.length > 0) {
    checks.push(["dead_probes", "Dead VPN Probes", `${deadProbes.length} WARN`, "tag-warn", `${deadProbes.map(d => d.provider).join(", ")} resolved 0 IPs — click for stale hostnames`]);
  }
  if (degradedProbes.length > 0) {
    const totDead = degradedProbes.reduce((a, d) => a + ((d.dead_hosts || []).length), 0);
    checks.push(["degraded_probes", "Unresolved VPN Hostnames", `${totDead} INFO`, "tag-neutral", `${degradedProbes.map(d => d.provider).slice(0, 4).join(", ")}${degradedProbes.length > 4 ? "…" : ""} have stale individual hostnames — click to inspect`]);
  }
  if (ov) {
    const nbCount = (ov.never_block || []).length;
    const fbCount = (ov.force_block || []).length;
    checks.push(["overrides", "Manual Overrides", "INFO", "tag-neutral", `${nbCount} never_block · ${fbCount} force_block entries — click to view`]);
  }
  if (missing.length > 0) {
    checks.push(["missing", "Expected Feed Coverage", `${missing.length} OMITTED`, "tag-warn", `${missing.map(m => m.name).join(", ")} — click to see upstream explanation`]);
  }
  if (overlaps.length > 0) {
    checks.push(["overlaps", "Allow vs Block Precedence", "INFO", "tag-neutral", `${overlaps.length} allow/block pairs measured (expected by design — click for breakdown)`]);
  }
  document.getElementById("scorecard-tbody").innerHTML = checks.map(([kind, name, badge, cls, desc]) =>
    `<tr class="click-row" data-action="scorecard-detail" data-kind="${escHtml(kind)}" tabindex="0" role="button" title="Click to inspect full details">
      <td><b>${escHtml(name)}</b> <span class="muted-xs">↗</span></td>
      <td><span class="tag ${cls}">${escHtml(badge)}</span></td>
      <td class="wrap-cell muted">${escHtml(desc)}</td>
    </tr>`
  ).join("");

  const brSec = document.getElementById("blast-radius-section");
  const brBody = document.getElementById("blast-radius-tbody");
  const brRows = Array.isArray(MANIFEST.blast_radius) ? MANIFEST.blast_radius : [];
  if (brSec && brBody) {
    if (brRows.length > 0) {
      brSec.style.display = "block";
      brBody.innerHTML = brRows.map(r => {
        const asnTxt = (r.top_asns || []).slice(0, 3).map(a => `AS${a.asn}${a.org ? ` ${a.org.split(/\s+/)[0]}` : ""}`).join(", ") || (r.list === "unannounced_ranges_ipv4" ? "unrouted" : "—");
        const t1Label = r.tier1_broad_hits > 0
          ? `<span class="tag tag-bad">${r.tier1_broad_hits} &lt;/24</span>`
          : `<span class="mono">${(r.tier1_overlap_ips || 0).toLocaleString()}</span>`;
        return `<tr class="click-row" data-action="show-list" data-key="${escHtml(r.list)}" tabindex="0" role="button" title="Inspect ${escHtml(r.list)}">
          <td><b>${escHtml(META_INFO[r.list]?.label || r.list)}</b><div class="mono muted-xs">${escHtml(r.list)}</div></td>
          <td class="mono">${(r.unique_ipv4 || 0).toLocaleString()}</td>
          <td class="mono">${Number(r.pct_ipv4 || 0).toFixed(3)}%</td>
          <td class="mono">${escHtml(r.broadest_cidr || "n/a")}</td>
          <td>${t1Label}</td>
          <td class="wrap-cell muted-sm">${escHtml(asnTxt)}</td>
        </tr>`;
      }).join("");
    } else {
      brSec.style.display = "none";
    }
  }

  const hasFullInv = Number(sc.host_inventory?.totals?.unique_hostnames || 0) > 0;
  const vpnBulkBar = document.getElementById("vpn-bulk-bar");
  if (vpnBulkBar) vpnBulkBar.style.display = hasFullInv ? "flex" : "none";
  const invHostsTxt = hasFullInv ? ` · ${Number(sc.host_inventory.totals.unique_hostnames).toLocaleString()} hosts` : "";
  const vpns = (sc.live_dns_probes || {}).ultimate_vpn_ipv4 || {};
  const vpnCount = Object.keys(vpns).length;
  document.getElementById("vpn-spot-title").textContent = hasFullInv
    ? `Full VPN Host Inventory (${vpnCount} Providers)`
    : `Live VPN Endpoint Spot-Check (${vpnCount} Providers)`;
  const v4Sub = document.getElementById("vpn-spot-sub");
  if (v4Sub) {
    v4Sub.innerHTML = hasFullInv
      ? `All known server hostnames tested against <code>ultimate_vpn_ipv4.txt</code>${escHtml(invHostsTxt)}`
      : `Tested against <code>ultimate_vpn_ipv4.txt</code> (VPNs)`;
  }
  document.getElementById("vpn-bars").innerHTML = renderVpnProbeRows(vpns, "ultimate_vpn_ipv4", 24);

  const vpnsV6 = (sc.live_dns_probes || {}).ultimate_vpn_ipv6 || {};
  const vpnV6Count = Object.keys(vpnsV6).length;
  const vpnV6Wrap = document.getElementById("vpn-v6-wrap");
  if (vpnV6Wrap) {
    if (vpnV6Count > 0) {
      vpnV6Wrap.style.display = "block";
      document.getElementById("vpn-v6-title").textContent = hasFullInv
        ? `Full IPv6 VPN Inventory (${vpnV6Count} Providers)`
        : `Live IPv6 VPN Spot-Check (${vpnV6Count} Providers)`;
      const v6Sub = document.getElementById("vpn-v6-sub");
      if (v6Sub) {
        v6Sub.innerHTML = hasFullInv
          ? `AAAA inventory tested against <code>ipv6/ultimate_vpn_ipv6.txt</code>`
          : `AAAA probes against <code>ipv6/ultimate_vpn_ipv6.txt</code>`;
      }
      document.getElementById("vpn-v6-bars").innerHTML = renderVpnProbeRows(vpnsV6, "ultimate_vpn_ipv6", 12);
    } else {
      vpnV6Wrap.style.display = "none";
    }
  }
  if (typeof renderVpnMiniSparklines === "function") {
    renderVpnMiniSparklines(sc);
  }

  // Datacenter Tier Accuracy Spot-Check (Tier 1 / Tier 2 / Tier 3)
  const dcTiers = sc.datacenter_tiers || {};
  const dcSec = document.getElementById("dc-tier-section");
  const dcGrid = document.getElementById("dc-tier-grid");
  const tierMeta = [
    { key: "dc_tier1_high_credibility", title: "Tier 1 — High-Credibility Cloud/CDN", posture: "good" },
    { key: "dc_tier2_medium_questionable", title: "Tier 2 — VPS & Unmanaged Hosting", posture: "warn" },
    { key: "dc_tier3_low_reputability", title: "Tier 3 + Unannounced — High-Risk / DROP", posture: "bad" },
  ];
  const shortFeedLabel = {
    Spamhaus_DROP_v4: "Spamhaus DROP",
    SANS_DShield_Top20: "DShield Top 20",
    ET_Firewall_Block_IPs: "ET Block",
  };
  if (Object.keys(dcTiers).length > 0 && dcSec && dcGrid) {
    dcSec.style.display = "block";
    dcGrid.innerHTML = tierMeta.map(tm => {
      const data = dcTiers[tm.key];
      if (!data) return "";
      const chips = (data.providers || []).map(p => {
        const failHint = !p.passed && tm.key === "dc_tier3_low_reputability"
          ? " — not matched in Tier 3 or Unannounced (may have rotated out of Spamhaus DROP upstream). Click to inspect."
          : "";
        return `<button type="button" class="src-chip" style="cursor:pointer;" data-action="dc-tier" data-tier="${tm.key}" data-provider="${escHtml(p.provider)}" title="${escHtml(`Click to inspect ${p.provider} (${p.ip})${failHint}`)}"><i class="dot ${p.passed ? "dot-good" : "dot-bad"}"></i>${escHtml(p.provider)}</button>`;
      }).join("");
      let tier3Extra = "";
      if (tm.key === "dc_tier3_low_reputability" && (Array.isArray(data.upstream_feeds) || data.bleed_audit)) {
        const extraChips = [];
        for (const f of (data.upstream_feeds || [])) {
          const dotCls = !f.ok ? "dot-bad" : (typeof f.recall_pct === "number" && f.recall_pct < 50 ? "dot-warn" : "dot-good");
          const lbl = shortFeedLabel[f.name] || String(f.name || "").replace(/_/g, " ");
          const tip = typeof f.recall_pct === "number" ? `${f.name}: ${f.covered_cidrs}/${f.eligible_cidrs} (${f.recall_pct}%)` : `${f.name}: ${f.ok ? "OK" : "FAIL"} (${(f.raw_entries || 0).toLocaleString()} raw)`;
          extraChips.push(`<span class="src-chip" title="${escHtml(tip)}"><i class="dot ${dotCls}"></i>${escHtml(lbl)}</span>`);
        }
        if (data.bleed_audit) {
          const ok = Boolean(data.bleed_audit.passed);
          const lbl = ok ? "0 Bleed" : "Bleed Detected";
          const tip = `Protected Tier 1 & 2 anchors: ${(data.bleed_audit.protected_checked || 0) - (data.bleed_audit.protected_leaked || 0)}/${data.bleed_audit.protected_checked || 0} clean`;
          extraChips.push(`<span class="src-chip" title="${escHtml(tip)}"><i class="dot ${ok ? "dot-good" : "dot-bad"}"></i>${escHtml(lbl)}</span>`);
        }
        if (extraChips.length) {
          tier3Extra = `<div class="src-chip-list" style="margin-top:6px;padding-top:6px;border-top:1px dashed var(--border);">${extraChips.join("")}</div>`;
        }
      }
      return `<div class="dc-tier-card posture-${tm.posture}" style="cursor:pointer;" data-action="dc-tier" data-tier="${tm.key}" tabindex="0" role="button" title="Click to inspect all tested IPs for ${escHtml(tm.title)}">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;">
          <b style="font-size:12px;">${escHtml(tm.title)} <span class="muted" style="font-weight:400;">↗</span></b>
          <span class="tag ${data.passed === data.total ? "tag-good" : "tag-warn"}">${data.passed}/${data.total} (${data.accuracy_pct}%)</span>
        </div>
        <div class="src-chip-list" style="margin-top:4px;">${chips}</div>${tier3Extra}
      </div>`;
    }).join("");
  } else if (dcSec) {
    dcSec.style.display = "none";
  }

  const dcTiersV6 = sc.datacenter_tiers_v6 || {};
  const dcV6Wrap = document.getElementById("dc-tier-v6-wrap");
  const dcV6Grid = document.getElementById("dc-tier-grid-v6");
  const tierMetaV6 = [
    { key: "dc_tier1_high_credibility_ipv6", title: "Tier 1 v6 — Cloud/CDN", posture: "good" },
    { key: "dc_tier2_medium_questionable_ipv6", title: "Tier 2 v6 — VPS & Hosting", posture: "warn" },
    { key: "dc_tier3_low_reputability_ipv6", title: "Tier 3 + Unannounced v6 — DROPv6", posture: "bad" },
  ];
  if (Object.keys(dcTiersV6).length > 0 && dcV6Wrap && dcV6Grid) {
    if (dcSec) dcSec.style.display = "block";
    dcV6Wrap.style.display = "block";
    dcV6Grid.innerHTML = tierMetaV6.map(tm => {
      const data = dcTiersV6[tm.key];
      if (!data) return "";
      const chips = (data.providers || []).map(p =>
        `<button type="button" class="src-chip" style="cursor:pointer;" data-action="dc-tier" data-tier="${tm.key}" data-provider="${escHtml(p.provider)}" title="Click to inspect ${escHtml(p.provider)} (${escHtml(p.ip)})"><i class="dot ${p.passed ? "dot-good" : "dot-bad"}"></i>${escHtml(p.provider)}</button>`
      ).join("");
      let tier3ExtraV6 = "";
      if (tm.key === "dc_tier3_low_reputability_ipv6" && (Array.isArray(data.upstream_feeds) || data.bleed_audit)) {
        const extraChips = [];
        for (const f of (data.upstream_feeds || [])) {
          const dotCls = !f.ok ? "dot-bad" : (typeof f.recall_pct === "number" && f.recall_pct < 50 ? "dot-warn" : "dot-good");
          const lbl = f.name === "Spamhaus_DROP_v6" ? "Spamhaus DROPv6" : String(f.name || "").replace(/_/g, " ");
          const tip = typeof f.recall_pct === "number" ? `${f.name}: ${f.covered_cidrs}/${f.eligible_cidrs} (${f.recall_pct}%)` : `${f.name}: ${f.ok ? "OK" : "FAIL"} (${(f.raw_entries || 0).toLocaleString()} raw)`;
          extraChips.push(`<span class="src-chip" title="${escHtml(tip)}"><i class="dot ${dotCls}"></i>${escHtml(lbl)}</span>`);
        }
        if (data.bleed_audit) {
          const ok = Boolean(data.bleed_audit.passed);
          const lbl = ok ? "0 Bleed" : "Bleed Detected";
          const tip = `Protected Tier 1 & 2 v6 anchors: ${(data.bleed_audit.protected_checked || 0) - (data.bleed_audit.protected_leaked || 0)}/${data.bleed_audit.protected_checked || 0} clean`;
          extraChips.push(`<span class="src-chip" title="${escHtml(tip)}"><i class="dot ${ok ? "dot-good" : "dot-bad"}"></i>${escHtml(lbl)}</span>`);
        }
        if (extraChips.length) {
          tier3ExtraV6 = `<div class="src-chip-list" style="margin-top:6px;padding-top:6px;border-top:1px dashed var(--border);">${extraChips.join("")}</div>`;
        }
      }
      return `<div class="dc-tier-card posture-${tm.posture}" style="cursor:pointer;" data-action="dc-tier" data-tier="${tm.key}" tabindex="0" role="button" title="Click to inspect all tested IPv6 addresses for ${escHtml(tm.title)}">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;">
          <b style="font-size:12px;">${escHtml(tm.title)} <span class="muted" style="font-weight:400;">↗</span></b>
          <span class="tag ${data.passed === data.total ? "tag-good" : "tag-warn"}">${data.passed}/${data.total} (${data.accuracy_pct}%)</span>
        </div>
        <div class="src-chip-list" style="margin-top:4px;">${chips}</div>${tier3ExtraV6}
      </div>`;
    }).join("");
  } else if (dcV6Wrap) {
    dcV6Wrap.style.display = "none";
  }

  renderExternalRecallSection(sc);
  renderSourcesHealthTable();
}

function _sourceIpRank(s) {
  if (typeof s.unique_ipv4 === "number") return { group: 0, val: BigInt(Math.round(s.unique_ipv4)) };
  if (typeof s.unique_ipv6 === "string" && /^\d+$/.test(s.unique_ipv6)) return { group: 1, val: BigInt(s.unique_ipv6) };
  return { group: 2, val: 0n };
}

function fmtSourceIpCount(s) {
  if (typeof s.unique_ipv4 === "number") {
    return s.unique_ipv4.toLocaleString();
  }
  if (typeof s.unique_ipv6 === "string" && /^\d+$/.test(s.unique_ipv6)) {
    const v = BigInt(s.unique_ipv6);
    const s64 = v >> 64n;
    return s64 > 0n ? `${s64.toLocaleString()} /64s` : `${v.toLocaleString()} IPs`;
  }
  return "—";
}

let SOURCES_SORT = { col: "fails", dir: "desc" };
const SOURCES_SORT_COLS = [
  { key: "name", label: "Source", first: "asc", type: "text", get: s => String(s.name || "") },
  { key: "target", label: "Target List(s)", first: "asc", type: "text", get: s => (SOURCE_TO_LISTS[s.name] || []).join(",") },
  { key: "status", label: "Status", first: "asc", type: "num", get: s => Number(s.consecutive_failures || 0) >= 3 ? 0 : (s.ok ? 2 : 1) },
  { key: "raw", label: "Raw Entries", first: "desc", type: "num", align: "right", get: s => Number(s.raw_entries || 0) },
  { key: "ips", label: "IP Count", first: "desc", type: "custom", align: "right", get: s => s, cmp: (a, b, dir) => {
    const ra = _sourceIpRank(a), rb = _sourceIpRank(b);
    // Keep missing (—) rows at the bottom regardless of sort direction; group IPv4 before IPv6.
    if (ra.group !== rb.group) return ra.group - rb.group;
    if (ra.val === rb.val) return 0;
    const base = ra.val < rb.val ? -1 : 1;
    return dir === "desc" ? -base : base;
  } },
  { key: "fails", label: "Failures", first: "desc", type: "num", align: "right", get: s => Number(s.consecutive_failures || 0) },
];

function sortSourcesTable(colKey) {
  const col = SOURCES_SORT_COLS.find(c => c.key === colKey);
  if (!col) return;
  if (SOURCES_SORT.col === colKey) {
    SOURCES_SORT = { col: colKey, dir: SOURCES_SORT.dir === "desc" ? "asc" : "desc" };
  } else {
    SOURCES_SORT = { col: colKey, dir: col.first };
  }
  renderSourcesHealthTable();
}

function renderSourcesHealthTable() {
  const srcs = Array.isArray(MANIFEST?.sources) ? MANIFEST.sources : [];
  const okSrc = srcs.filter(s => s.ok).length;
  const sumEl = document.getElementById("sources-summary");
  if (sumEl) sumEl.textContent = `Upstream Source Health (${okSrc}/${srcs.length} healthy)`;

  const thead = document.getElementById("sources-thead");
  if (thead) {
    thead.innerHTML = `<tr>` + SOURCES_SORT_COLS.map(col => {
      const active = SOURCES_SORT.col === col.key;
      const ariaSort = active ? ` aria-sort="${SOURCES_SORT.dir === "desc" ? "descending" : "ascending"}"` : "";
      const ind = active ? (SOURCES_SORT.dir === "desc" ? "▼" : "▲") : "";
      const style = col.align === "right" ? ` style="text-align:right;white-space:nowrap;"` : "";
      const btnStyle = col.align === "right" ? ` style="justify-content:flex-end;width:100%;"` : "";
      return `<th${ariaSort}${style}><button type="button" class="sort-btn"${btnStyle} data-action="sources-sort" data-col="${col.key}">${escHtml(col.label)}<span class="sort-ind" aria-hidden="true">${ind}</span></button></th>`;
    }).join("") + `</tr>`;
  }

  const col = SOURCES_SORT_COLS.find(c => c.key === SOURCES_SORT.col) || SOURCES_SORT_COLS[0];
  const sorted = srcs.slice().sort((a, b) => {
    if (col.cmp) {
      const cmp = col.cmp(a, b, SOURCES_SORT.dir);
      if (cmp !== 0) return cmp;
    } else {
      const va = col.get(a), vb = col.get(b);
      const cmp = col.type === "text" ? String(va).localeCompare(String(vb)) : va - vb;
      if (cmp !== 0) return SOURCES_SORT.dir === "desc" ? -cmp : cmp;
    }
    return String(a.name || "").localeCompare(String(b.name || ""));
  });

  const tbody = document.getElementById("sources-tbody");
  if (!tbody) return;
  tbody.innerHTML = sorted.map(s => {
    const isProbeSrc = s.name === "Probe_Learned" || s.name === "Probe_Learned_v6";
    const isProbeV6 = s.name === "Probe_Learned_v6";
    const probeAllFile = isProbeV6 ? "./lists/vpn_intel/probe_learned_all_ipv6.txt" : "./lists/vpn_intel/probe_learned_all_ipv4.txt";
    const probeDeltaFile = isProbeV6 ? "./lists/vpn_intel/probe_learned_ipv6.txt" : "./lists/vpn_intel/probe_learned_ipv4.txt";
    const href = isProbeSrc ? probeAllFile : safeUrl(s.url);
    const nameHtml = href
      ? `<a href="${escHtml(href)}" target="_blank" rel="noopener noreferrer" class="mono">${escHtml(s.name)} ↗</a>`
      : `<span class="mono">${escHtml(s.name)}</span>`;
    const probeNoteHtml = isProbeSrc
      ? `<div class="muted-xs" style="white-space:normal;">Full cache: <a href="${escHtml(probeAllFile)}" target="_blank" rel="noopener noreferrer">all .txt ↗</a> · Unmerged queue: <a href="${escHtml(probeDeltaFile)}" target="_blank" rel="noopener noreferrer">pending delta .txt ↗</a></div>`
      : "";
    const errHtml = !s.ok && s.error
      ? `<div class="muted-xs" style="white-space:normal;color:var(--warn);">${escHtml(s.error)}</div>`
      : "";
    const targets = SOURCE_TO_LISTS[s.name] || [];
    const targetHtml = targets.length
      ? targets.map(tk => {
          const ti = META_INFO[tk] || { label: tk, posture: "warn" };
          return `<button type="button" class="tag tag-${ti.posture}" style="cursor:pointer;margin-right:4px;" data-action="show-list" data-key="${escHtml(tk)}" title="View all sources for ${escHtml(ti.label)}">${escHtml(ti.label)}</button>`;
        }).join("")
      : `<span class="muted">—</span>`;
    const fails = Number(s.consecutive_failures || 0);
    const cacheRuns = Number(s.cache_fallback_runs || 0);
    const statusBadge = fails >= 3
      ? `<span class="tag tag-bad">3+ FAILS (${fails})</span>`
      : cacheRuns >= 3
        ? `<span class="tag tag-warn">CACHED (${cacheRuns})</span>`
        : `<span class="tag ${s.ok ? "tag-good" : "tag-warn"}">${s.ok ? "OK" : "WARN"}</span>`;
    const failCell = fails >= 3
      ? `<span class="tag tag-bad">${fails}</span>`
      : fails > 0
        ? `<span class="tag tag-warn">${fails}</span>`
        : `<span class="mono muted">0</span>`;
    const ipTitle = typeof s.unique_ipv4 === "number"
      ? "Exact unique IPv4 addresses parsed from this source (after collapsing overlaps within the source)"
      : typeof s.unique_ipv6 === "string"
        ? "Unique IPv6 space parsed from this source (/64 blocks, or exact host IPs if < /64)"
        : "Not yet populated or source failed";
    return `<tr>
      <td>${nameHtml}${probeNoteHtml}${errHtml}</td>
      <td>${targetHtml}</td>
      <td>${statusBadge}</td>
      <td class="mono" style="text-align:right;white-space:nowrap;"${isProbeSrc ? ` title="Full 14d sticky cache fed into ultimate_vpn_*; matches probe_learned_all_*.txt."` : ""}>${(s.raw_entries || 0).toLocaleString()}${isProbeSrc ? `<div class="muted-xs" style="font-weight:400;">full cache</div>` : ""}</td>
      <td class="mono" style="text-align:right;white-space:nowrap;" title="${escHtml(ipTitle)}">${escHtml(fmtSourceIpCount(s))}</td>
      <td style="text-align:right;white-space:nowrap;">${failCell}</td>
    </tr>`;
  }).join("");

  const footEl = document.getElementById("sources-ip-footnote");
  if (footEl) {
    const hasAnyIps = srcs.some(s => typeof s.unique_ipv4 === "number" || (typeof s.unique_ipv6 === "string" && /^\d+$/.test(s.unique_ipv6)));
    footEl.textContent = hasAnyIps
      ? "IP Count shows exact unique IPv4 addresses (or /64 blocks / host IPs for IPv6) covered by each source after collapsing internal overlaps."
      : "IP counts populate on the next scheduled list build (failed sources show —).";
  }
}

function renderSetup(key) {
  activeSetupTab = key;
  document.getElementById("setup-content").innerHTML = getSetupSnippet(key);
}

