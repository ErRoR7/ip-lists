# Development & Customization Guide

Practical, copy-paste recipes for modifying **ErRoR7/ip-lists** cleanly without tripping CI or circuit breakers. For system architecture and directory layout, see [`docs/ARCHITECTURE.md`](ARCHITECTURE.md).

---

## 1. Add a Permanent Allow or Block Override

Use `config/` rather than hand-editing files under `lists/` (which are overwritten every 3 hours):

- **Never block a range (highest priority):** append an IP/CIDR with an explanatory `# comment` to [`config/never_block.txt`](../config/never_block.txt). Every blocklist subtracts it during build, and `validate_and_score.py` trips a circuit breaker if any overlap ever slips through.
- **Always block a range:** append an IP/CIDR to [`config/force_block.txt`](../config/force_block.txt). It is merged into threat lists (`malware_threats_*` and derived block bundles). If the same range appears in both files, `never_block.txt` wins.
- **Add a regression anchor:** add an entry to [`config/reference_ips.json`](../config/reference_ips.json) (`must_be_in` and/or `must_not_be_in`) so every CI run verifies your placement never regresses.

Verify locally:
```bash
python3 scripts/validate_and_score.py --target lists --no-delta --strict-ci
```

---

## 2. Add a New Upstream Feed to an Existing List

1. **Pick the matching builder** in `scripts/`:
   - Threat / Bot / Good Bot / AI Bot (IPv4): `scripts/build_threat_and_bot_lists.py`
   - Datacenter Tiers (IPv4): `scripts/build_datacenter_tiers.py`
   - VPNs (IPv4): `scripts/build_ultimate_vpn_list.py` (or `scripts/lib/vpn_hosts.py` for host-based/API VPN sources)
   - Scanners / Private Relay / WARP (IPv4): `scripts/build_special_lists.py`
   - Tor (IPv4): `scripts/build_tor_exit_list.py`
   - Residential Proxies (IPv4): `scripts/build_residential_proxy_list.py`
   - Any IPv6 feed: `scripts/build_ipv6_lists.py`
2. **Fetch via `curl_get()`** from `scripts/lib/iputils.py` (handles retries, timeouts, and `.source-cache/` fallback) and record a `SourceStatus(...)` object in the builder's report so upstream health appears in `lists/manifest.json` and the dashboard's **Upstream Source Health** table.
3. **Register the source in `LIST_SOURCE_MAP`** inside `assets/js/core.js`:
   - `tests/check_dashboard.js` fails CI if any source name in `lists/manifest.json` is missing from `LIST_SOURCE_MAP` (`SOURCE_TO_LISTS`).
   - Add `{ name: "<exact SourceStatus name>", url: "<source URL>", note: "<short description>" }` under the target list key(s).
4. **Document attribution** in [`ATTRIBUTIONS.md`](../ATTRIBUTIONS.md) if the feed carries a specific license or notice requirement.
5. **Run checks:**
   ```bash
   python3 -m unittest discover -s tests -v
   node tests/check_dashboard.js
   ```

---

## 3. Add a Brand-New Published List

Adding a new standalone `.txt` list touches five places so validation, the dashboard, and the Worker all stay in sync:

1. **Builder (`scripts/`):** Write sorted, collapsed, zero-bogon CIDRs to `<staging>/<list_name>.txt` (or `<staging>/ipv6/<list_name>.txt`) and call the builder from `scripts/run_all.py`.
2. **Validator (`scripts/validate_and_score.py`):**
   - Add the list key to `LIST_POLICIES` (IPv4) or `LIST_POLICIES_V6` (IPv6) with `min_entries`, `min_prefixlen`, `enforce_never_block`, `max_drop_ratio`, and `max_spike_ratio`.
   - If the list must stay disjoint from other lists (e.g., Allow vs Block, or Tier 1/2/3), add the pair to the exclusivity pairs list.
   - If it is a broad blocklist, consider adding it to `TIER1_GUARDED_LISTS` / `BLAST_RADIUS_LISTS` in `scripts/lib/scorecard.py`.
3. **Dashboard metadata (`assets/js/core.js`):**
   - Add an entry in `META_INFO` (`label`, `posture: "bad"|"warn"|"good"`, `tag`, `kind: "base"|"bundle"`, `action`).
   - Add its upstream sources in `LIST_SOURCE_MAP`.
   - If it belongs in any preset bundle, update `PRESET_BUNDLES` in `assets/js/core.js` and `scripts/build_presets.py` (or `scripts/build_ipv6_lists.py`).
4. **Cloudflare Worker (`cloudflare/lookup-api/worker.js`):**
   - If `/v1/lookup/:ip` should check it automatically, add it to the core lookup list arrays in `worker.js` (note: `/v1/custom?lists=<key>` automatically supports any valid list file in `lists/`).
5. **Service Worker & Tests:**
   - Bump `CACHE_NAME` and `DATA_CACHE` in `sw.js`.
   - Run `python3 -m unittest discover -s tests -v`, `node tests/check_dashboard.js`, and `node tests/test_worker.js`.

---

## 4. Add or Tune a VPN Provider

VPN coverage is driven by **declarative provider metadata** + **multi-method discovery** (see [`lists/vpn_intel/README.md`](../lists/vpn_intel/README.md#vpn-discovery-methods)):

1. **Add hostnames / API specs** in `config/vpn_provider_coverage.json` and/or `scripts/lib/vpn_hosts.py` (`LIVE_API_SPECS`, `EXTRA_HOSTNAME_SPECS`, Gluetun/OpenVPN bundle mappings).
2. **Add a live builder task** in `scripts/build_ultimate_vpn_list.py` (IPv4) and/or `scripts/build_ipv6_lists.py` (IPv6) if the provider exposes a new public JSON/text relay endpoint.
   - Always cap announced BGP prefixes (`filter_max_prefix(..., 18)`), exclude bogons, `never_block.txt`, Tier 1 cloud/CDN, Tor, and Good Bots, and attribute ranges in the provider provenance dictionary.
3. **Automatic safety & learning:**
   - `scripts/build_vpn_host_inventory.py` resolves A + AAAA records for every provider hostname on each refresh (plus day-rotated strided ECS queries for GeoDNS fleets).
   - Any resolved IP missing from `ultimate_vpn_*` that passes hard-exclusion checks is queued into `Probe_Learned` (`lists/vpn_observed_cache.json`, 14-day TTL) and automatically folded into `ultimate_vpn_*` on the next run.
4. **Test locally:**
   ```bash
   python3 -m unittest tests/test_vpn_host_inventory.py -v
   python3 scripts/run_all.py --vpn-only --no-delta
   ```

---

## 5. Add a New Firewall / SIEM Export Format

All 13 export formats are implemented identically in the browser, the Cloudflare Worker, and the CLI:

1. **Browser List Builder:**
   - Add `<option value="<fmt>">Display Name (.ext)</option>` to `#opt-export-format` in `index.html`.
   - Add the formatting branch in `formatExportedList()` inside `assets/js/builder.js` (handle both `isV6 === false` and `isV6 === true`, empty-list safety, and custom `rulesetName`).
2. **Cloudflare Worker (`/v1/custom?fmt=<fmt>`):**
   - Add the matching formatter branch and allowlist entry in `cloudflare/lookup-api/worker.js`.
3. **CLI (`tools/iplists_cli.py`):**
   - Add `<fmt>` to `VALID_CUSTOM_FORMATS`.
4. **Tests & SW cache:**
   - Add `<fmt>` to `allFormats` in `tests/check_dashboard.js` and add assertions in `tests/test_worker.js`.
   - Bump `CACHE_NAME` / `DATA_CACHE` in `sw.js`.

---

## 6. Modify the Web Dashboard UI Without Tripping CI

Because the dashboard runs under a strict `Content-Security-Policy` and has automated static + Playwright checks, follow these four rules:

1. **Zero inline handlers:** Never write `onclick="..."`, `onchange="..."`, or `onsubmit="..."` in `index.html` or JS template strings.
   - For buttons/links: add `data-action="my-action"` and handle it inside the delegated `click` listener in `assets/js/core.js`.
   - For forms/inputs/selects: add a static `id` in `index.html` and handle it inside the delegated `submit`/`change`/`input` block in `assets/js/core.js`.
2. **Escape every dynamic string:** Always pass dynamic data through `escHtml(...)` (or `escXml(...)` for XML) before interpolating into `innerHTML`.
3. **Add accessible help & tooltips:** Use the built-in `.help-tip-btn` + `<div id="tip-..." class="help-tip-popover" popover="hint">` toggletip pattern (styled in `assets/css/styles.css` and wired automatically by `initHelpTooltips()` in `assets/js/core.js`). Always give `.help-tip-btn` an explicit descriptive `aria-label` (never just `"?"`).
4. **Always bump `sw.js` and verify before committing:**
   ```bash
   node tests/check_dashboard.js
   python3 tests/e2e_dashboard.py   # checks 0 console errors & 0 overflow at 1280px and 375px
   ```

---

## 7. Work on the Cloudflare Lookup & Custom List Worker

```bash
# Run the full Worker unit test suite (no Cloudflare account needed)
node tests/test_worker.js

# Run locally with Wrangler dev server
cd cloudflare/lookup-api
npx wrangler dev

# Deploy to your Cloudflare account
npx wrangler deploy
```

> **Note on `caches.default`:** On `*.workers.dev`, Cloudflare's Cache API (`caches.default`) is a platform no-op, so `X-Cache` always reports `MISS` while upstream fetches from GitHub Pages remain edge-cached via `cf: { cacheTtl: 900 }`. Attach a custom Cloudflare domain route to activate `X-Cache: HIT` caching of assembled `/v1/custom` responses.

---

## 8. Common CI Errors & Quick Fixes

| Error | Root Cause & Fix |
| :--- | :--- |
| `Unmapped manifest sources in LIST_SOURCE_MAP` | A builder recorded a new `SourceStatus(name=...)` that isn't listed in `LIST_SOURCE_MAP` inside `assets/js/core.js`. Add the exact source name under its target list key. |
| `Delegated listener IDs missing from index.html` | You added `id === "foo"` inside `core.js`'s delegated listener block without adding `id="foo"` to `index.html` (or adding it to `dynamicListenerIds` in `tests/check_dashboard.js` if dynamically rendered). |
| `Missing getElementById targets` | A JS file calls `document.getElementById("foo")` for an ID that doesn't exist in `index.html` or any JS template. |
| `Stale cadence text found` | CI guards against outdated legacy refresh-interval wording in docs and UI. Always state the current **3-hour** cadence. |
| `Unescaped Jekyll/Liquid syntax` in Markdown | GitHub Pages Jekyll parses double opening curly braces in `.md` files. Avoid consecutive double curly braces in Markdown prose or wrap in raw blocks if ever needed. |
| `Circuit breaker tripped (drop/spike)` during local test | Pass `--no-delta` when intentionally making large structural feed changes locally, then inspect the resulting delta carefully before merging. |
| Dashboard shows old JS/CSS after local edit | Bump `CACHE_NAME` / `DATA_CACHE` in `sw.js` or enable DevTools -> Application -> Service Workers -> **Update on reload**. |
