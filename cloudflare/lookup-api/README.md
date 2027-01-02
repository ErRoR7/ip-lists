# Cloudflare Worker — Lookup & Dynamic Custom List API

Zero-cost serverless edge API backed by [ErRoR7/ip-lists](https://error7.github.io/ip-lists) GitHub Pages.

- **Upstream fetch caching:** Every endpoint fetches GitHub Pages files with `cf: { cacheTtl: 900, cacheEverything: true }` (15-minute edge cache; lists refresh every 3h) and RIPEstat ASNs with `cacheTtl: 21600` (6h cache).
- **Response caching:** `GET /v1/custom` sets `Cache-Control: public, max-age=900`, strong `ETag`, RFC 9110 weak `If-None-Match` (`304 Not Modified`), and bodyless `HEAD`. On a **custom Cloudflare domain**, the Worker also caches assembled `/v1/custom` bodies via `caches.default` (`X-Cache: HIT/MISS`); on `*.workers.dev`, `caches.default` is a platform no-op so `/v1/custom` always returns `X-Cache: MISS` while still benefiting from cached upstream fetches.

**Live URL:** `https://ip-lists-lookup-api.error7.workers.dev`

## Endpoints

| Route | Cache-Control | Description |
|---|---|---|
| `GET /` | `300s` | API index and endpoint reference |
| `GET /v1/custom` | `900s` + `ETag`/`304` | **Auto-updating dynamic custom list** — merges, intersects (`∩`), carves out exclusions (`−`), filters by prefix/size, collapses, and formats any combination of lists, countries, VPN providers, and ASNs at a single static URL (refreshes automatically after every 3h pipeline run, zero GitHub files needed) |
| `GET /v1/lookup/:ip` | `300s` (`no-store` if partial) | Check an IPv4 or IPv6 address against published core lists (`block_strict_perimeter_*`, `malware_threats_*`, `malware_consensus_ipv4`, `internet_scanners_*`, `ultimate_vpn_*`, `tor_exit_nodes_*`, `bad_bots_*`, `icloud_private_relay_*`, `cloudflare_warp_egress_*`, `unannounced_ranges_*`, `good_bots_*`, `ai_bots_*`, `allow_trusted_all_*`, `dc_tier1/2/3_*`) + VPN provider attribution (`?vpn=1` forces attribution; `?res=1` adds `residential_proxies_top100k_ipv4`). Excludes the other composite bundles and full 24h `residential_proxies_ipv4`. |
| `GET /v1/lookup/bulk` | `120s` (`no-store` if partial) | Batch lookup via `?ips=1.1.1.1,23.130.104.129[&vpn=1&res=1]` (up to 100 unique IPs / 200 raw tokens, single-pass per-list & CSV scan) |
| `POST /v1/lookup/bulk` | `no-store` | Batch lookup via JSON body `{ "ips": ["1.1.1.1", "23.130.104.129"], "vpn": true, "res": false }` (max 64 KB body, 100 unique IPs / 200 raw tokens) |
| `GET /v1/vpn` | `300s` | Full per-provider VPN discovery manifest (`providers/index.json`) |
| `GET /v1/vpn/:slug?family=ipv4\|ipv6` | `300s` | Raw IP list for one VPN provider (e.g. `/v1/vpn/mullvad`; strict `[a-z0-9_]{1,48}`, HTTP `400` on invalid chars, `404` on unknown slug) |
| `GET /v1/country` | `3600s` | All 250 countries GeoIP manifest (`countries/index.json`) |
| `GET /v1/country/:cc?family=ipv4\|ipv6` | `3600s` | Raw CIDR list for one ISO-2 country (e.g. `/v1/country/US`; HTTP `400` on invalid code, `404` on unknown code) |

If one or more upstream lists fail during `/v1/lookup/*`, the response includes `"failed_lists": [...]` with `Cache-Control: no-store` (or HTTP `503` if all lists failed). All `4xx`/`5xx` responses return `Cache-Control: no-store`, and `405` includes an `Allow` header. All responses include `X-Content-Type-Options: nosniff`.

## Dynamic Custom List Parameters (`GET /v1/custom`)

| Parameter | Default | Description |
|---|---|---|
| `lists` *(required)* | — | Comma-separated list keys (up to 20): published list names (e.g. `malware_threats_ipv4`, `ultimate_vpn_ipv4`), countries (`country:CN`, `country:US`), individual VPN providers (`vpn:mullvad`, `vpn:airvpn`), or ASNs via RIPEstat (`asn:13335`, 6h edge-cached; valid range `1..4294967295`) |
| `intersect` | — | Comma-separated tokens (up to 20) to intersect (`∩`) with `lists`: keep **only** IPs that also appear in this set (supports lists, `country:CC`, `vpn:slug`, `asn:NNNNN`, or bare IPs/CIDRs) |
| `excl` | — | Comma-separated exclusions to carve out (`−`, up to 100): bare IPs/CIDRs (`198.51.100.0/24`) **or** named list/country/VPN/ASN tokens (`country:US`, `vpn:nordvpn`, `asn:13335`, `allow_trusted_all_ipv4`). Combined unique upstream fetches across `lists`, `intersect`, and `excl` are capped at **40** (leaving headroom under Cloudflare Workers' 50-subrequest free-tier limit). |
| `family` | `ipv4` | `ipv4` or `ipv6` |
| `min_prefix` | — | Drop prefixes broader than `/N` (e.g. `min_prefix=16` skips `</16` supernets) |
| `max_prefix` | — | Drop prefixes narrower than `/N` (e.g. `max_prefix=24` keeps only `≤/24` blocks) |
| `limit` | — | Cap final CIDR count (`1..500000`) for strict hardware firewall table limits (`fmt=stix` and `fmt=paloalto` cap at `50000` entries) |
| `limit_sort` | `asc` | When `limit` is set: `asc` (ascending CIDR order) or `broadest` (keep largest prefixes first, restored to ascending order) |
| `stats` | `0` | Set `stats=1` to return JSON summary metadata with all 16 fields: `family`, `sources`, `intersect`, `excl`, `min_prefix`, `max_prefix`, `limit`, `limit_sort`, `truncated`, `raw_entries`, `pre_filter_entries`, `cidrs`, `unique_ips`, `broadest_prefix`, `posture`, `format` |
| `fmt` | `txt` | `txt`, `mikrotik`, `nftables`, `ipset`, `nginx`, `htaccess`, `cisco`, `juniper`, `cloudflare`, `paloalto`, `pfsense`, `stix`, or `misp` |
| `bare` | `1` | For `fmt=txt`: `1` strips `/32` & `/128` on single host IPs (UniFi-compatible), `0`/`false`/`no` keeps explicit masks |
| `posture` | auto (`allow` if all `lists` are allowlists, else `block`) | `block` or `allow` (affects `nginx` `deny`/`allow`, `htaccess`, `pfsense` `<descr>`, `stix`, `misp`) |
| `name` | `ip_lists_v4` / `ip_lists_v6` | Custom set/list name (`/^[a-zA-Z_][a-zA-Z0-9_-]{0,30}$/`) for `mikrotik`, `nftables`, `ipset`, `cisco`, `juniper`, `paloalto`, `pfsense` (`-` is converted to `_` for `pfsense` aliases) |

`/v1/custom` response headers include `ETag`, `X-IP-Lists-Count`, `X-IP-Lists-Unique-IPs`, `X-IP-Lists-Broadest-Prefix`, `X-IP-Lists-Family`, `X-IP-Lists-Sources`, and `X-Cache` (`HIT`/`MISS`).

## Examples

```bash
# Single IP lookup with VPN provider & hostname attribution
curl -s https://ip-lists-lookup-api.error7.workers.dev/v1/lookup/23.130.104.129

# Batch IP lookup (GET or POST JSON, up to 100 unique IPs)
curl -s -X POST https://ip-lists-lookup-api.error7.workers.dev/v1/lookup/bulk \
  -H "Content-Type: application/json" \
  -d '{"ips":["1.1.1.1","23.130.104.129"],"vpn":true}'

# All VPN exit IPs located in the US (set intersection)
curl -fsSL "https://ip-lists-lookup-api.error7.workers.dev/v1/custom?family=ipv4&lists=ultimate_vpn_ipv4&intersect=country:US"

# Inspect exact counts & broadest prefix without downloading the full list
curl -s "https://ip-lists-lookup-api.error7.workers.dev/v1/custom?family=ipv4&lists=ultimate_vpn_ipv4&intersect=country:US&stats=1"

# All VPNs EXCEPT AirVPN, capped at 10,000 broadest CIDRs, formatted for MikroTik
curl -fsSL "https://ip-lists-lookup-api.error7.workers.dev/v1/custom?family=ipv4&lists=ultimate_vpn_ipv4&excl=vpn:airvpn&min_prefix=16&limit=10000&limit_sort=broadest&fmt=mikrotik&name=blocked_vpns"

# Subtract Cloudflare's announced ASN (AS13335 via RIPEstat) from a threat feed
curl -fsSL "https://ip-lists-lookup-api.error7.workers.dev/v1/custom?family=ipv4&lists=malware_threats_ipv4&excl=asn:13335"
```

## Self-Hosting / Redeploy

```bash
cd cloudflare/lookup-api
npx wrangler deploy
```
