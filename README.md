# ip-lists

Automated, pre-collapsed, zero-bogon IPv4 blocklists and allowlists formatted for direct ingestion by firewalls, EDLs (Palo Alto PAN-OS, UniFi, OPNsense/pfSense), WAFs, and SIEMs.

All lists are pure IPv4 CIDRs (no comments, no blank lines, no IPv6, 0% overlap/bloat) and refresh automatically every 6 hours via GitHub Actions.

## Direct Raw Feed URLs (`main`)

| List | Raw URL | Recommended Action |
| :--- | :--- | :--- |
| **Pure VPNs** | `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ultimate_vpn_ipv4.txt` | Block or step-up (zero cloud/CDN collateral) |
| **Datacenter Tier 1 (High Credibility)** | `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/dc_tier1_high_credibility.txt` | **Do not block** — allowlist / SIEM tagging (AWS, Azure, GCP, OCI, Cloudflare, Fastly, Akamai, GitHub, Apple, Public DNS) |
| **Datacenter Tier 2 (Medium / Questionable)** | `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/dc_tier2_medium_questionable.txt` | Inbound blacklist candidate / WAF challenge (non-Tier-1 VPS, bare-metal, permissive hosting) |
| **Datacenter Tier 3 (Low Reputability)** | `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/dc_tier3_low_reputability.txt` | **Block on sight** (Spamhaus DROP v4 + FireHOL Level 1 global-only) |
| **Tor Exit Nodes** | `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/tor_exit_nodes_ipv4.txt` | Block or challenge (Tor Project + TorDNSEL + SecOps) |
| **Good Bots** | `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/good_bots_ipv4.txt` | **Allowlist / WAF bypass** (Googlebot, Bingbot, Applebot, OpenAI, Perplexity, Ahrefs, UptimeRobot) |
| **Malware & Active Threats** | `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/malware_threats_ipv4.txt` | **Block on sight** (Feodo, SSLBL, ET Compromised, CINS Army, Blocklist.de, GreenSnow, Binary Defense, IPsum L3+) |
| **Known Bad Bots & Scrapers** | `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/bad_bots_ipv4.txt` | Inbound block / WAF challenge (FireHOL webserver/abusers, StopForumSpam, BotScout, CleanTalk, Avastel 5d) |
| **Residential Proxies** | `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/residential_proxies_ipv4.txt` | **Short-TTL friction / CAPTCHA / SIEM scoring only** (24h verified proxy bots minus all DCs/VPNs/Tor; ~445k entries—exceeds 100k EDL caps) |

## Local Build Order

All scripts use Python 3.11+ standard library only (`curl` required):

```bash
python3 scripts/build_datacenter_tiers.py lists
python3 scripts/build_tor_exit_list.py lists/tor_exit_nodes_ipv4.txt
python3 scripts/build_ultimate_vpn_list.py lists/ultimate_vpn_ipv4.txt
python3 scripts/build_threat_and_bot_lists.py lists
python3 scripts/build_residential_proxy_list.py lists
```
