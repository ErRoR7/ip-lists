# Cloudflare Worker — Lookup & Dynamic Custom List API

Zero-cost serverless edge API backed by [ErRoR7/ip-lists](https://error7.github.io/ip-lists) GitHub Pages with 15-minute Cloudflare edge caching (`Cache-Control: public, max-age=900`, `ETag`, `If-None-Match` `304`, and `HEAD` support).

**Live URL:** `https://ip-lists-lookup-api.error7.workers.dev`

## Endpoints

| Route | Description |
|---|---|
| `GET /` | API index and endpoint reference |
| `GET /v1/custom` | **Auto-updating dynamic custom list** — merges, collapses, carves out exclusions, and formats any combination of lists, countries, and VPN providers at a single static URL (refreshes automatically after every 3h pipeline run, zero GitHub files needed) |
| `GET /v1/lookup/:ip` | Check an IPv4 or IPv6 address against published block/VPN/bot/DC lists + VPN provider attribution |
| `GET /v1/vpn` | Full per-provider VPN discovery manifest (`providers/index.json`) |
| `GET /v1/vpn/:slug?family=ipv4\|ipv6` | Raw IP list for one VPN provider (e.g. `/v1/vpn/mullvad`) |
| `GET /v1/country` | All 250 countries GeoIP manifest (`countries/index.json`) |
| `GET /v1/country/:cc?family=ipv4\|ipv6` | Raw CIDR list for one ISO-2 country (e.g. `/v1/country/US`) |

## Dynamic Custom List Parameters (`GET /v1/custom`)

| Parameter | Default | Description |
|---|---|---|
| `lists` *(required)* | — | Comma-separated list keys (up to 20): published list names (e.g. `malware_threats_ipv4`, `ultimate_vpn_ipv4`), countries (`country:CN`, `country:US`), or individual VPN providers (`vpn:mullvad`, `vpn:airvpn`) |
| `family` | `ipv4` | `ipv4` or `ipv6` |
| `excl` | — | Comma-separated exclusions to carve out (up to 100): bare IPs/CIDRs (`198.51.100.0/24`) **or** named list/country/VPN tokens (`country:US`, `vpn:nordvpn`, `allow_trusted_all_ipv4`) |
| `fmt` | `txt` | `txt`, `mikrotik`, `nftables`, `ipset`, `nginx`, `htaccess`, `cisco`, `juniper`, `cloudflare`, `paloalto`, `pfsense`, `stix`, or `misp` |
| `bare` | `1` | For `fmt=txt`: `1` strips `/32` & `/128` on single host IPs (UniFi-compatible), `0` keeps explicit masks |
| `posture` | `block` | `block` or `allow` (affects `nginx` `deny`/`allow`, `htaccess`, `stix`, `misp`) |
| `name` | `ip_lists_v4` / `ip_lists_v6` | Custom set/list name (`[a-zA-Z0-9_-]{1,40}`) for `mikrotik`, `nftables`, `ipset`, `cisco`, `juniper`, `paloalto`, `pfsense` |

Response headers include `ETag`, `X-IP-Lists-Count`, `X-IP-Lists-Family`, `X-IP-Lists-Sources`, and `X-Cache` (`HIT`/`MISS`).

## Examples

```bash
# Single IP lookup with VPN provider & hostname attribution
curl -s https://ip-lists-lookup-api.error7.workers.dev/v1/lookup/23.130.104.129

# Auto-updating custom firewall EDL: Malware + Tor + China, excluding your office range
curl -fsSL "https://ip-lists-lookup-api.error7.workers.dev/v1/custom?family=ipv4&lists=malware_threats_ipv4,tor_exit_nodes_ipv4,country:CN&excl=198.51.100.0/24"

# All VPNs EXCEPT AirVPN, formatted directly for MikroTik RouterOS
curl -fsSL "https://ip-lists-lookup-api.error7.workers.dev/v1/custom?family=ipv4&lists=ultimate_vpn_ipv4&excl=vpn:airvpn&fmt=mikrotik&name=blocked_vpns"

# IPv6 Tor + AirVPN as an nftables set
curl -fsSL "https://ip-lists-lookup-api.error7.workers.dev/v1/custom?family=ipv6&lists=tor_exit_nodes_ipv6,vpn:airvpn&fmt=nftables"
```

## Self-Hosting / Redeploy

```bash
cd cloudflare/lookup-api
npx wrangler deploy
```
