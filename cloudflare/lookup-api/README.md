# Cloudflare Worker — Lightweight Lookup API

Zero-cost serverless edge API backed by [ErRoR7/ip-lists](https://error7.github.io/ip-lists) GitHub Pages with 15-minute Cloudflare edge caching.

**Live URL:** `https://ip-lists-lookup-api.error7.workers.dev`

## Endpoints

| Route | Description |
|---|---|
| `GET /v1/lookup/:ip` | Check an IPv4 or IPv6 address against published block/VPN/bot/DC lists + VPN provider attribution |
| `GET /v1/vpn` | Full per-provider VPN discovery manifest (`providers/index.json`) |
| `GET /v1/vpn/:slug?family=ipv4\|ipv6` | Raw IP list for one VPN provider (e.g. `/v1/vpn/mullvad`) |
| `GET /v1/country` | All 250 countries GeoIP manifest (`countries/index.json`) |
| `GET /v1/country/:cc?family=ipv4\|ipv6` | Raw CIDR list for one ISO-2 country (e.g. `/v1/country/US`) |

## Deploy (Free Tier)

```bash
cd cloudflare/lookup-api
npx wrangler deploy
```

Example:

```bash
curl -s https://ip-lists-lookup-api.<your-subdomain>.workers.dev/v1/lookup/185.159.157.1
```
