# ip-lists

[![Update IP Lists](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml)
[![CI Validation](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml)

**🌐 Interactive Dashboard, List Builder & Live Scorecard:** **[https://error7.github.io/ip-lists/](https://error7.github.io/ip-lists/)**

Automated, pre-collapsed, zero-bogon IPv4 & IPv6 blocklists, allowlists, firewall bundles, and SIEM enrichment feeds—refreshed every 6 hours via GitHub Actions and protected by anti-poisoning circuit breakers.

<!-- AUTOGEN:START -->
> **Last Updated:** `2026-12-18 20:04 UTC` · **Status:** ✅ All Checks Passing · **Feeds:** `19 IPv4 + 14 IPv6` · **Sources:** `83/83` · **Overblock FPs:** `0/252` · **CIDR Bloat / Bogons:** `0 / 0` · **Exclusivity:** `26/26`

## Quick-Start Auto-Updating Bundles

Paste any single URL into **UniFi**, **Palo Alto EDL**, **OPNsense/pfSense**, or **FortiGate** (all auto-refresh every 6 hours). For all individual lists, custom browser-side CIDR merging, and the full 13-provider VPN scorecard, use the **[Live Web Dashboard & List Builder](https://error7.github.io/ip-lists/)**.

| Bundle | CIDRs | EDL Cap | Auto-Updating URL | Contents |
| :--- | ---: | :---: | :--- | :--- |
| **High-Confidence Block (IPv4)** | `34,020` | ✅ ≤50k | [`block_high_confidence_ipv4.txt`](https://error7.github.io/ip-lists/lists/block_high_confidence_ipv4.txt) | Tier 3 + Malware + Tor — block on sight (`≤50k` EDL) |
| **Strict Perimeter (IPv4)** | `52,995` | ✅ ≤100k | [`block_strict_perimeter_ipv4.txt`](https://error7.github.io/ip-lists/lists/block_strict_perimeter_ipv4.txt) | Tier 3 + Malware + Tor + Bad Bots (`≤100k` UniFi/EDL) |
| **Perimeter + Pure VPNs (IPv4)** | `77,716` | ✅ ≤100k | [`block_perimeter_plus_vpn_ipv4.txt`](https://error7.github.io/ip-lists/lists/block_perimeter_plus_vpn_ipv4.txt) | Strict Perimeter + Commercial VPNs & WARP (`≤100k`) |
| **Perimeter + Scanners (IPv4)** | `69,633` | ✅ ≤100k | [`block_perimeter_plus_scanners_ipv4.txt`](https://error7.github.io/ip-lists/lists/block_perimeter_plus_scanners_ipv4.txt) | Strict Perimeter + Shodan/Censys/Scanners (`≤100k`) |
| **Challenge / Tag Tier (IPv4)** | `66,295` | ✅ ≤100k | [`challenge_tag_all_ipv4.txt`](https://error7.github.io/ip-lists/lists/challenge_tag_all_ipv4.txt) | Amber tier — Pure VPNs + Tier 2 VPS + Scanners + Private Relay + AI Bots (WAF/SIEM) |
| **Trusted Allowlist (IPv4)** | `3,903` | ✅ ≤50k | [`allow_trusted_all_ipv4.txt`](https://error7.github.io/ip-lists/lists/allow_trusted_all_ipv4.txt) | Tier 1 Hyperscalers/CDNs + Good Bots (do not block) |
| **High-Confidence Block (IPv6)** | `996` | ✅ ≤50k | [`block_high_confidence_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/block_high_confidence_ipv6.txt) | Tier 3 + Malware + Tor (IPv6) |
| **Perimeter + Pure VPNs (IPv6)** | `2,811` | ✅ ≤50k | [`block_perimeter_plus_vpn_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/block_perimeter_plus_vpn_ipv6.txt) | High-Confidence + VPNs & WARP (IPv6) |
| **Challenge / Tag Tier (IPv6)** | `24,206` | ✅ ≤50k | [`challenge_tag_all_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/challenge_tag_all_ipv6.txt) | Amber tier — Pure VPNs + Tier 2 VPS + Scanners + Private Relay (IPv6) |
| **Trusted Allowlist (IPv6)** | `3,958` | ✅ ≤50k | [`allow_trusted_all_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/allow_trusted_all_ipv6.txt) | Tier 1 Hyperscalers/CDNs + Good Bots (IPv6) |

**SIEM & Integrity Feeds:** [`siem_enrichment_ipv4.csv`](https://error7.github.io/ip-lists/lists/siem_enrichment_ipv4.csv) · [`siem_enrichment_ipv6.csv`](https://error7.github.io/ip-lists/lists/siem_enrichment_ipv6.csv) · [`SHA256SUMS.txt`](https://error7.github.io/ip-lists/lists/SHA256SUMS.txt) · [`manifest.json`](https://error7.github.io/ip-lists/lists/manifest.json)
<!-- AUTOGEN:END -->

## Documentation & Overrides

- **Interactive Web Dashboard & Custom CIDR Merger:** [https://error7.github.io/ip-lists/](https://error7.github.io/ip-lists/)
- **Setup Guides (UniFi, Palo Alto, OPNsense/pfSense, FortiGate, Exabeam, Sentinel, Splunk):** [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md)
- **Permanent Overrides:** [`config/never_block.txt`](config/never_block.txt) · [`config/force_block.txt`](config/force_block.txt) · [`config/reference_ips.json`](config/reference_ips.json)
- **License & Upstream Attributions:** [`LICENSE`](LICENSE) (MIT) · [`ATTRIBUTIONS.md`](ATTRIBUTIONS.md)

## Local Build & Testing

Python 3.11+ standard library only (`curl` required):

```bash
python3 scripts/run_all.py                                           # Full staged build, validation, scorecard & README update
python3 scripts/validate_and_score.py --target lists --no-delta      # Validate lists & run static scorecard offline
python3 -m unittest discover -s tests -v                             # Run unit tests
```
