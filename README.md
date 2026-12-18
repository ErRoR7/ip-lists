# ip-lists

[![Update IP Lists](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml)
[![CI Validation](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml)

Automated, pre-collapsed, zero-bogon IPv4 & IPv6 blocklists and allowlists formatted for direct ingestion by firewalls, EDLs (Palo Alto PAN-OS, UniFi, OPNsense/pfSense, FortiGate), WAFs, and SIEMs (Exabeam, Microsoft Sentinel, Splunk, Elastic).

- **Setup Guides (UniFi, Palo Alto, OPNsense, FortiGate, Exabeam, Sentinel, Splunk):** [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md)
- **License & Upstream Attributions:** [`LICENSE`](LICENSE) (MIT) · [`ATTRIBUTIONS.md`](ATTRIBUTIONS.md)

All lists are pure CIDRs (no comments, no blank lines, 0% CIDR overlap/bloat), protected by anti-poisoning circuit breakers, and refreshed automatically every 6 hours via GitHub Actions (with residential proxies refreshed daily at 00:00 UTC to keep git history lean).

<!-- AUTOGEN:START -->
> **Last Updated:** `2026-12-18 19:06 UTC` · **Pipeline Status:** ✅ All Checks Passing · **Lists:** `14 IPv4 + 10 IPv6` · **CIDR Bloat:** `0` · **Bogon Leaks:** `0` · **Overblock FPs:** `0/216`

## Direct Raw Feed URLs — IPv4 (`main`)

| List | Entries (CIDRs) | Unique IPv4s | Size | EDL Cap | Raw URL | Recommended Action |
| :--- | ---: | ---: | ---: | :---: | :--- | :--- |
| **High-Confidence Combined Block** | `34,012` | `10,986,904` | 571.7 KB | ✅ ≤50k | [`block_high_confidence_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/block_high_confidence_ipv4.txt) | **Block on sight** (Preset: Tier 3 + Malware + Tor — single `<=50k` EDL) |
| **Malware & Active Threats** | `33,363` | `47,862` | 563.3 KB | ✅ ≤50k | [`malware_threats_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/malware_threats_ipv4.txt) | **Block on sight** (SSLBL, ET Compromised, DShield, CINS, Blocklist.de, GreenSnow, Binary Defense, IPsum L3+) |
| **Datacenter Tier 3 (Low Reputability)** | `1,648` | `10,943,235` | 25.3 KB | ✅ ≤50k | [`dc_tier3_low_reputability.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/dc_tier3_low_reputability.txt) | **Block on sight** (Spamhaus DROP v4 + SANS DShield + ET Block-IPs) |
| **Tor Exit Nodes** | `780` | `1,389` | 13.1 KB | ✅ ≤50k | [`tor_exit_nodes_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/tor_exit_nodes_ipv4.txt) | Block or challenge (Tor Project Bulk + TorDNSEL + SecOps) |
| **Pure VPNs** | `27,389` | `3,276,871` | 453.6 KB | ✅ ≤50k | [`ultimate_vpn_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ultimate_vpn_ipv4.txt) | Block or step-up (X4BNet + Gluetun 23 providers + Live APIs + Cloudflare WARP; zero cloud/CDN collateral) |
| **Known Bad Bots & Scrapers** | `19,785` | `178,303` | 333.9 KB | ✅ ≤50k | [`bad_bots_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/bad_bots_ipv4.txt) | Inbound block / WAF challenge (FireHOL webserver/abusers, StopForumSpam, BotScout, CleanTalk, Avastel 5d) |
| **Internet-Wide Scanners** | `24,337` | `75,738` | 407.3 KB | ✅ ≤50k | [`internet_scanners_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/internet_scanners_ipv4.txt) | Firewall log-noise reduction / SIEM tagging (Shodan, Censys, Shadowserver, BinaryEdge, LeakIX, etc.) |
| **Datacenter Tier 2 (Medium / Questionable)** | `89,853` | `182,087,098` | 1.41 MB | ✅ ≤100k | [`dc_tier2_medium_questionable.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/dc_tier2_medium_questionable.txt) | Inbound blacklist candidate / WAF challenge (non-Tier-1 VPS & hosting; 0% overlap with VPNs/Good Bots) |
| **Datacenter Tier 1 (High Credibility)** | `3,743` | `226,437,825` | 56.4 KB | ✅ ≤50k | [`dc_tier1_high_credibility.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/dc_tier1_high_credibility.txt) | **Do not block** — allowlist / SIEM tagging (AWS, Azure, GCP, OCI, Cloudflare, Fastly, Akamai, GitHub, Apple, DNS) |
| **Good Bots (Search & Monitoring)** | `866` | `47,419` | 14.1 KB | ✅ ≤50k | [`good_bots_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/good_bots_ipv4.txt) | **Allowlist / WAF bypass** (Googlebot, Bingbot, Applebot, DuckDuckBot, Ahrefs, UptimeRobot) |
| **AI Bots & Crawlers** | `405` | `11,398` | 6.7 KB | ✅ ≤50k | [`ai_bots_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ai_bots_ipv4.txt) | Allowlist or govern independently (OpenAI, Anthropic ClaudeBot, PerplexityBot, Mistral) |
| **Apple iCloud Private Relay** | `3,381` | `105,777` | 56.2 KB | ✅ ≤50k | [`icloud_private_relay_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/icloud_private_relay_ipv4.txt) | WAF step-up / SIEM tagging only (official Apple egress CSV; do not blindly block) |
| **Residential Proxies (Top 100k EDL)** | `99,999` | `104,059` | 1.59 MB | ✅ ≤100k | [`residential_proxies_top100k_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/residential_proxies_top100k_ipv4.txt) | **Short-TTL friction / CAPTCHA** (EDL-cap-safe `<=100k` subset prioritizing 30m–1h live-verified proxies) |
| **Residential Proxies (Full 24h)** | `445,570` | `449,642` | 7.33 MB | ⚠️ >100k | [`residential_proxies_ipv4.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/residential_proxies_ipv4.txt) | **Short-TTL friction / SIEM scoring** (Full 24h verified proxy bots minus DCs/VPNs/Tor/Bots; exceeds 100k EDL caps) |

## Direct Raw Feed URLs — IPv6 (`main`)

Kept strictly separate from IPv4 for clean ingestion by UniFi, OPNsense/pfSense, Palo Alto EDLs, AWS WAF, and `nftables`:

| List | Entries (CIDRs) | Broadest | Size | EDL Cap | Raw URL | Recommended Action |
| :--- | ---: | :---: | ---: | :---: | :--- | :--- |
| **High-Confidence Combined Block (IPv6)** | `999` | `/29` | 29.9 KB | ✅ ≤50k | [`block_high_confidence_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/block_high_confidence_ipv6.txt) | **Block on sight** (Preset: Tier 3 + Malware + Tor — single `<=50k` EDL) |
| **Malware & Active Threats (IPv6)** | `368` | `/128` | 13.6 KB | ✅ ≤50k | [`malware_threats_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/malware_threats_ipv6.txt) | **Block on sight** (Blocklist.de IPv6 active attackers + `force_block.txt`) |
| **Datacenter Tier 3 (Low Reputability)** | `85` | `/29` | 1.4 KB | ✅ ≤50k | [`dc_tier3_low_reputability_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/dc_tier3_low_reputability_ipv6.txt) | **Block on sight** (Spamhaus DROP v6) |
| **Tor Exit Nodes (IPv6)** | `551` | `/124` | 15.0 KB | ✅ ≤50k | [`tor_exit_nodes_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/tor_exit_nodes_ipv6.txt) | Block or challenge (SecOps IPv6 Tor exits) |
| **Pure VPNs (IPv6)** | `2,745` | `/29` | 72.6 KB | ✅ ≤50k | [`ultimate_vpn_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/ultimate_vpn_ipv6.txt) | Block or step-up (X4BNet VPN v6 + Mullvad + IVPN + AirVPN + Cloudflare WARP v6; zero cloud/CDN collateral) |
| **Internet-Wide Scanners (IPv6)** | `5,423` | `/29` | 174.9 KB | ✅ ≤50k | [`internet_scanners_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/internet_scanners_ipv6.txt) | Firewall log-noise reduction / SIEM tagging (OpenFilters IPv6 scanners) |
| **Datacenter Tier 2 (Medium / Questionable)** | `148,023` | `/24` | 3.80 MB | ⚠️ >100k | [`dc_tier2_medium_questionable_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/dc_tier2_medium_questionable_ipv6.txt) | Inbound blacklist candidate / WAF challenge (X4BNet Datacenter v6; 0% overlap with Tier 1/3, VPNs, Good Bots) |
| **Datacenter Tier 1 (High Credibility)** | `3,880` | `/29` | 79.1 KB | ✅ ≤50k | [`dc_tier1_high_credibility_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/dc_tier1_high_credibility_ipv6.txt) | **Do not block** — allowlist / SIEM tagging (AWS, Google/GCP, OCI, Cloudflare, Fastly, GitHub, Apple, Public DNS) |
| **Good Bots (Search & Monitoring)** | `272` | `/59` | 6.8 KB | ✅ ≤50k | [`good_bots_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/good_bots_ipv6.txt) | **Allowlist / WAF bypass** (Googlebot, Bingbot, Applebot, Ahrefs, UptimeRobot IPv6) |
| **Apple iCloud Private Relay (IPv6)** | `10,582` | `/34` | 252.4 KB | ✅ ≤50k | [`icloud_private_relay_ipv6.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ipv6/icloud_private_relay_ipv6.txt) | WAF step-up / SIEM tagging only (official Apple IPv6 egress CSV; do not blindly block) |

> **Note on IPv6 coverage:** `ai_bots_ipv6` publishes automatically as soon as upstream AI vendors publish IPv6 prefixes. `bad_bots` and `residential_proxies` remain IPv4-only because consumer IPv6 `/128` addresses rotate continuously via SLAAC/privacy extensions.

### SIEM & Integrity Feeds

- **Unified SIEM Enrichment CSV (IPv4):** [`siem_enrichment_ipv4.csv`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/siem_enrichment_ipv4.csv) (`cidr,category,risk,recommended_action,list_name`)
- **Unified SIEM Enrichment CSV (IPv6):** [`siem_enrichment_ipv6.csv`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/siem_enrichment_ipv6.csv) (`cidr,category,risk,recommended_action,list_name`)
- **SHA-256 Checksums:** [`SHA256SUMS.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/SHA256SUMS.txt)
- **Machine-Readable Manifest:** [`manifest.json`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/manifest.json)

## Automated Accuracy & Safety Scorecard

Every automated run validates all IPv4 and IPv6 lists against [`config/reference_ips.json`](config/reference_ips.json) before publishing:

| Check | Result | Details |
| :--- | :---: | :--- |
| **Overblocking (False Positives)** | ✅ PASS | `0/216` (0.0%) — IPv4 & IPv6 DNS, CDNs, GitHub, Apple, Good Bots, Bogons |
| **Reference Anchor Recall** | ✅ PASS | `18/18` (100.0%) — Cloud, Bots, WARP v4/v6, Scanners |
| **CIDR Consolidation (0% Bloat)** | ✅ PASS | `0` collapsible/duplicate entries across `24` lists |
| **Zero-Bogon Hygiene** | ✅ PASS | `0` IPv4/IPv6 private, CGNAT, ULA, link-local, or reserved leaks |
| **Cross-List Mutual Exclusivity** | ✅ PASS | `26/26` protected list pairs have `0` overlapping IPs |
| **Anti-Poisoning Circuit Breakers** | ✅ PASS | `0` tripped (`0` unsafe overwrites promoted) |

### Live VPN Endpoint Spot-Check (`ultimate_vpn_ipv4.txt`)

| Provider | Caught / Resolved | Recall |
| :--- | :---: | ---: |
| ExpressVPN | `12/15` | `80.0%` |
| IPVanish | `2/3` | `66.7%` |
| Windscribe | `91/91` | `100.0%` |
| PrivateVPN | `20/20` | `100.0%` |
| TorGuard | `59/59` | `100.0%` |
| NordVPN | `5/5` | `100.0%` |
| Mullvad | `5/5` | `100.0%` |
| Surfshark | `6/8` | `75.0%` |
| ProtonVPN | `5/5` | `100.0%` |
| CyberGhost | `44/50` | `88.0%` |
| IVPN | `5/5` | `100.0%` |
| AirVPN | `5/5` | `100.0%` |
| PureVPN | `3/5` | `60.0%` |

<details><summary><strong>Upstream Source Health (83/83 healthy)</strong></summary>

| Source | Status | Raw Entries |
| :--- | :---: | ---: |
| `jhassine_datacenters` | ✅ | `56,839` |
| `AWS_official` | ✅ | `10,894` |
| `Google_services` | ✅ | `132` |
| `Google_GCP` | ✅ | `1,074` |
| `Oracle_OCI` | ✅ | `1,121` |
| `Cloudflare_CDN` | ✅ | `15` |
| `Fastly_CDN` | ✅ | `21` |
| `GitHub_official` | ✅ | `6,109` |
| `Spamhaus_DROP_v4` | ✅ | `1,763` |
| `SANS_DShield_Top20` | ✅ | `20` |
| `ET_Firewall_Block_IPs` | ✅ | `1,777` |
| `X4BNet_datacenter` | ✅ | `46,204` |
| `AWS_official_v6` | ✅ | `7,090` |
| `Google_services_v6` | ✅ | `16` |
| `Google_GCP_v6` | ✅ | `95` |
| `Oracle_OCI_v6` | ✅ | `0` |
| `Cloudflare_CDN_v6` | ✅ | `7` |
| `Fastly_CDN_v6` | ✅ | `3` |
| `GitHub_official_v6` | ✅ | `1,697` |
| `Spamhaus_DROP_v6` | ✅ | `91` |
| `Googlebot_v6` | ✅ | `147` |
| `Google_Special_v6` | ✅ | `136` |
| `Google_UTF_v6` | ✅ | `548` |
| `Bingbot_v6` | ✅ | `0` |
| `Applebot_v6` | ✅ | `0` |
| `Ahrefs_v6` | ✅ | `0` |
| `UptimeRobot_v6` | ✅ | `103` |
| `OpenAI_GPTBot_v6` | ✅ | `0` |
| `OpenAI_SearchBot_v6` | ✅ | `0` |
| `OpenAI_ChatGPT_v6` | ✅ | `0` |
| `Anthropic_ClaudeBot_v6` | ✅ | `0` |
| `PerplexityBot_v6` | ✅ | `0` |
| `Apple_iCloud_Private_Relay_v6` | ✅ | `243,365` |
| `SecOps_tor_exit_nodes_v6` | ✅ | `997` |
| `Blocklist.de_v6` | ✅ | `368` |
| `X4BNet_vpn_v6` | ✅ | `752` |
| `Live_Mullvad_v6` | ✅ | `566` |
| `Live_IVPN_v6` | ✅ | `85` |
| `Live_AirVPN_v6` | ✅ | `1,004` |
| `X4BNet_datacenter_v6` | ✅ | `8,554` |
| `OpenFilters_scanners_v6` | ✅ | `5,449` |
| `Apple_iCloud_Private_Relay` | ✅ | `41,864` |
| `OpenFilters_internet_scanners` | ✅ | `25,904` |
| `Googlebot` | ✅ | `170` |
| `Google_Special` | ✅ | `136` |
| `Google_UTF` | ✅ | `548` |
| `Bingbot` | ✅ | `29` |
| `Applebot` | ✅ | `24` |
| `DuckDuckBot` | ✅ | `486` |
| `Ahrefs` | ✅ | `81` |
| `UptimeRobot` | ✅ | `103` |
| `OpenAI_GPTBot` | ✅ | `18` |
| `OpenAI_SearchBot` | ✅ | `39` |
| `OpenAI_ChatGPT` | ✅ | `363` |
| `Anthropic_ClaudeBot` | ✅ | `15` |
| `PerplexityBot` | ✅ | `21` |
| `Mistral_AI` | ✅ | `4` |
| `abuse.ch_SSLBL` | ✅ | `0` |
| `ET_Compromised` | ✅ | `1,790` |
| `CINS_Army` | ✅ | `15,000` |
| `Blocklist.de` | ✅ | `25,760` |
| `GreenSnow` | ✅ | `2,865` |
| `BinaryDefense` | ✅ | `1,892` |
| `IPsum_Level3+` | ✅ | `20,268` |
| `abuse.ch_Feodo` | ✅ | `5` |
| `FireHOL_webserver` | ✅ | `975` |
| `FireHOL_abusers_1d` | ✅ | `3,630` |
| `StopForumSpam_7d` | ✅ | `10,408` |
| `BotScout_7d` | ✅ | `608` |
| `CleanTalk_7d` | ✅ | `9,233` |
| `Avastel_5d_bots` | ✅ | `300` |
| `TorProject_bulkexitlist` | ✅ | `1,349` |
| `TorProject_exit_addresses` | ✅ | `1,349` |
| `SecOps_tor_exit_nodes` | ✅ | `1,310` |
| `X4BNet_vpn` | ✅ | `11,420` |
| `az0_vpn_ip` | ✅ | `15,308` |
| `Gluetun_23_VPNs` | ✅ | `22,337` |
| `Live_NordVPN` | ✅ | `6,825` |
| `Live_Mullvad` | ✅ | `576` |
| `Live_PIA` | ✅ | `1,597` |
| `Live_IVPN` | ✅ | `176` |
| `Live_AirVPN` | ✅ | `1,004` |
| `Live_Surfshark` | ✅ | `279` |

</details>
<!-- AUTOGEN:END -->

## Safety & Anti-Poisoning Guardrails

Every automated run builds into an isolated staging directory before touching `lists/`:

1. **Zero-Bogon & Critical Infrastructure Shield:** Strips all IANA bogons, RFC1918, CGNAT (`100.64.0.0/10`), multicast/reserved (`224.0.0.0/3`), public DNS resolvers, major CDNs (Cloudflare, Fastly, Akamai), GitHub, Apple, and verified Good Bots from blocklists.
2. **Max-Prefix Sanity Caps:** Automatically rejects overly broad CIDRs from third-party feeds (e.g., `< /16` on Tier 3, `< /18` on VPNs, `< /20` on Malware) so a poisoned upstream feed can never sneak in `0.0.0.0/0` or a `/8`.
3. **Delta Circuit Breakers with Automatic Rollback:** If a rebuilt list drops sharply or spikes abnormally compared to the last known-good version, or fails any integrity check, the pipeline **keeps the previous known-good file** instead of overwriting it and opens a GitHub Issue alert.
4. **Maximal CIDR Consolidation (0% Bloat):** Adjacent/overlapping prefixes (e.g., two contiguous `/24`s -> `/23`) are always collapsed and strictly sorted before publishing.
5. **Machine-Readable Manifest:** [`lists/manifest.json`](lists/manifest.json) publishes SHA-256 checksums, entry counts, source health, and full scorecard output for SIEM/automation pipelines.

## Manual Overrides

You can permanently allowlist or denylist any IPv4 address or CIDR without editing code:

- **[`config/never_block.txt`](config/never_block.txt):** Strictly subtracted from every blocklist on every run.
- **[`config/force_block.txt`](config/force_block.txt):** Merged into `malware_threats_ipv4.txt` and `block_high_confidence_ipv4.txt` (still respecting bogons and `never_block.txt`).
- **[`config/reference_ips.json`](config/reference_ips.json):** Reference anchors and live DNS probes evaluated by the automated accuracy scorecard.

## Local Build & Testing

All scripts use Python 3.11+ standard library only (`curl` required):

```bash
# Run the full staged build, circuit-breaker validation, scorecard, and README update
python3 scripts/run_all.py

# Validate existing lists and run the static accuracy scorecard offline
python3 scripts/validate_and_score.py --target lists --no-delta

# Run unit tests
python3 -m unittest discover -s tests -v
```
