# Cloudflare Worker — Lookup & Dynamic Custom List API

Zero-cost serverless edge API backed by [ErRoR7/ip-lists](https://error7.github.io/ip-lists) GitHub Pages with 15-minute Cloudflare edge caching (`Cache-Control: public, max-age=900`, `ETag`, `If-None-Match` `304`, and `HEAD` support).

**Live URL:** `https://ip-lists-lookup-api.error7.workers.dev`

## Endpoints

| Route | Description |
|---|---|
| `GET /` | API index and endpoint reference |
| `GET /v1/custom` | **Auto-updating dynamic custom list** — merges, intersects (`∩`), carves out exclusions (`−`), filters by prefix/size, collapses, and formats any combination of lists, countries, VPN providers, and ASNs at a single static URL (refreshes automatically after every 3h pipeline run, zero GitHub files needed) |
| `GET /v1/lookup/:ip` | Check an IPv4 or IPv6 address against all published block/VPN/WARP/Private Relay/unannounced/bot/DC/allow lists + VPN provider attribution (`?vpn=1` forces attribution; `?res=1` adds Top 100k residential proxies) |
| `GET /v1/lookup/bulk` | Batch lookup via `?ips=1.1.1.1,23.130.104.129[&vpn=1&res=1]` (up to 100 IPs, single-pass CSV attribution) |
| `POST /v1/lookup/bulk` | Batch lookup via JSON body `{ "ips": ["1.1.1.1", "23.130.104.129"], "vpn": true, "res": false }` (up to 100 IPs) |
| `GET /v1/vpn` | Full per-provider VPN discovery manifest (`providers/index.json`) |
| `GET /v1/vpn/:slug?family=ipv4\|ipv6` | Raw IP list for one VPN provider (e.g. `/v1/vpn/mullvad`; returns HTTP `404` on unknown slug) |
| `GET /v1/country` | All 250 countries GeoIP manifest (`countries/index.json`) |
| `GET /v1/country/:cc?family=ipv4\|ipv6` | Raw CIDR list for one ISO-2 country (e.g. `/v1/country/US`; returns HTTP `404` on unknown code) |

## Dynamic Custom List Parameters (`GET /v1/custom`)

| Parameter | Default | Description |
|---|---|---|
| `lists` *(required)* | — | Comma-separated list keys (up to 20): published list names (e.g. `malware_threats_ipv4`, `ultimate_vpn_ipv4`), countries (`country:CN`, `country:US`), individual VPN providers (`vpn:mullvad`, `vpn:airvpn`), or ASNs via RIPEstat (`asn:13335`, 6h edge-cached) |
| `intersect` | — | Comma-separated tokens (up to 20) to intersect (`∩`) with `lists`: keep **only** IPs that also appear in this set (supports lists, `country:CC`, `vpn:slug`, `asn:NNNNN`, or bare IPs/CIDRs) |
| `excl` | — | Comma-separated exclusions to carve out (`−`, up to 100): bare IPs/CIDRs (`198.51.100.0/24`) **or** named list/country/VPN/ASN tokens (`country:US`, `vpn:nordvpn`, `asn:13335`, `allow_trusted_all_ipv4`) |
| `family` | `ipv4` | `ipv4` or `ipv6` |
| `min_prefix` | — | Drop prefixes broader than `/N` (e.g. `min_prefix=16` skips `</16` supernets) |
| `max_prefix` | — | Drop prefixes narrower than `/N` (e.g. `max_prefix=24` keeps only `≤/24` blocks) |
| `limit` | — | Cap final CIDR count (`1..500000`) for strict hardware firewall table limits |
| `limit_sort` | `asc` | When `limit` is set: `asc` (ascending CIDR order) or `broadest` (keep largest prefixes first, restored to ascending order) |
| `stats` | `0` | Set `stats=1` to return JSON summary metadata (`cidrs`, `unique_ips`, `broadest_prefix`, `truncated`, `raw_entries`) without downloading the full list |
| `fmt` | `txt` | `txt`, `mikrotik`, `nftables`, `ipset`, `nginx`, `htaccess`, `cisco`, `juniper`, `cloudflare`, `paloalto`, `pfsense`, `stix`, or `misp` |
| `bare` | `1` | For `fmt=txt`: `1` strips `/32` & `/128` on single host IPs (UniFi-compatible), `0` keeps explicit masks |
| `posture` | `block` | `block` or `allow` (affects `nginx` `deny`/`allow`, `htaccess`, `stix`, `misp`) |
| `name` | `ip_lists_v4` / `ip_lists_v6` | Custom set/list name (`[a-zA-Z0-9_-]{1,40}`) for `mikrotik`, `nftables`, `ipset`, `cisco`, `juniper`, `paloalto`, `pfsense` |

Response headers include `ETag`, `X-IP-Lists-Count`, `X-IP-Lists-Unique-IPs`, `X-IP-Lists-Broadest-Prefix`, `X-IP-Lists-Family`, `X-IP-Lists-Sources`, and `X-Cache` (`HIT`/`MISS`).

## Examples

```bash
# Single IP lookup with VPN provider & hostname attribution
curl -s https://ip-lists-lookup-api.error7.workers.dev/v1/lookup/23.130.104.129

# Batch IP lookup (GET or POST JSON, up to 100 IPs)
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
