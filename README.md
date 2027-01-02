# ip-lists

[![Update IP Lists](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml)
[![CI Validation](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml)

**🌐 Interactive Dashboard, List Builder & Live Scorecard:** **[https://error7.github.io/ip-lists/](https://error7.github.io/ip-lists/)**

Automated, pre-collapsed, zero-bogon IPv4 & IPv6 blocklists, allowlists, firewall bundles, and SIEM enrichment feeds—refreshed every 3 hours via GitHub Actions (triggered on time by a Cloudflare Cron Worker) and protected by anti-poisoning circuit breakers.

<!-- AUTOGEN:START -->
> **Last Updated:** `2027-01-02 19:05 UTC` · **Status:** ✅ All Checks Passing · **Feeds:** `22 IPv4 + 20 IPv6` · **Sources:** `146/146` · **Overblock FPs:** `0/495` · **CIDR Bloat / Bogons:** `0 / 0` · **Exclusivity:** `43/43`

## Quick-Start Auto-Updating Bundles

Paste any single URL into **UniFi**, **Palo Alto EDL**, **OPNsense/pfSense**, or **FortiGate** (all auto-refresh every 3 hours). For all individual lists, custom browser-side CIDR merging, and the full 46 IPv4 + 11 IPv6 provider VPN scorecard, use the **[Live Web Dashboard & List Builder](https://error7.github.io/ip-lists/)**.

| Bundle | CIDRs | EDL Cap | Auto-Updating URL | Contents |
| :--- | ---: | :---: | :--- | :--- |
| **High-Confidence Block (IPv4)** | `38,418` | ✅ ≤50k | [`block_high_confidence_ipv4.txt`](https://error7.github.io/ip-lists/lists/block_high_confidence_ipv4.txt) | Tier 3 + Unannounced + Malware + Tor — block on sight (`≤50k` EDL) |
| **Malware Consensus 2+ (IPv4)** | `12,974` | ✅ ≤50k | [`malware_consensus_ipv4.txt`](https://error7.github.io/ip-lists/lists/malware_consensus_ipv4.txt) | Ultra-low-FP — IPs corroborated by `≥2` independent threat feeds |
| **Strict Perimeter (IPv4)** | `56,621` | ✅ ≤100k | [`block_strict_perimeter_ipv4.txt`](https://error7.github.io/ip-lists/lists/block_strict_perimeter_ipv4.txt) | Tier 3 + Unannounced + Malware + Tor + Bad Bots (`≤100k` UniFi/EDL) |
| **Perimeter + VPNs (IPv4)** | `85,096` | ✅ ≤100k | [`block_perimeter_plus_vpn_ipv4.txt`](https://error7.github.io/ip-lists/lists/block_perimeter_plus_vpn_ipv4.txt) | Strict Perimeter + VPNs (`≤100k`) |
| **Perimeter + Scanners (IPv4)** | `68,172` | ✅ ≤100k | [`block_perimeter_plus_scanners_ipv4.txt`](https://error7.github.io/ip-lists/lists/block_perimeter_plus_scanners_ipv4.txt) | Strict Perimeter + Shodan/Censys/Scanners (`≤100k`) |
| **Challenge / Tag Tier (IPv4)** | `60,425` | ✅ ≤100k | [`challenge_tag_all_ipv4.txt`](https://error7.github.io/ip-lists/lists/challenge_tag_all_ipv4.txt) | Amber tier — VPNs + Tier 2 VPS + Scanners + Private Relay + AI Bots (WAF/SIEM) |
| **Apple iCloud Private Relay (IPv4)** | `3,381` | ✅ ≤50k | [`icloud_private_relay_ipv4.txt`](https://error7.github.io/ip-lists/lists/icloud_private_relay_ipv4.txt) | Amber/Tag — Official Apple Safari Private Relay egress (carved out of VPNs) |
| **Cloudflare WARP Egress (IPv4)** | `2,382` | ✅ ≤50k | [`cloudflare_warp_egress_ipv4.txt`](https://error7.github.io/ip-lists/lists/cloudflare_warp_egress_ipv4.txt) | Amber/Optional — CF geofeed minus CF CDN & Apple Private Relay (also includes Zero Trust/Gateway) |
| **Trusted Allowlist (IPv4)** | `3,849` | ✅ ≤50k | [`allow_trusted_all_ipv4.txt`](https://error7.github.io/ip-lists/lists/allow_trusted_all_ipv4.txt) | Tier 1 Hyperscalers/CDNs + Good Bots (do not block) |
| **High-Confidence Block (IPv6)** | `988` | ✅ ≤50k | [`block_high_confidence_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/block_high_confidence_ipv6.txt) | Tier 3 + Unannounced + Malware + Tor (IPv6) |
| **Strict Perimeter (IPv6)** | `2,173` | ✅ ≤50k | [`block_strict_perimeter_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/block_strict_perimeter_ipv6.txt) | High-Confidence + Bad Bots (IPv6) |
| **Perimeter + VPNs (IPv6)** | `5,653` | ✅ ≤50k | [`block_perimeter_plus_vpn_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/block_perimeter_plus_vpn_ipv6.txt) | Strict Perimeter + VPNs (IPv6) |
| **Perimeter + Scanners (IPv6)** | `7,536` | ✅ ≤50k | [`block_perimeter_plus_scanners_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/block_perimeter_plus_scanners_ipv6.txt) | Strict Perimeter + Internet Scanners (IPv6) |
| **Challenge / Tag Tier (IPv6)** | `25,436` | ✅ ≤50k | [`challenge_tag_all_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/challenge_tag_all_ipv6.txt) | Amber tier — VPNs + Tier 2 VPS + Scanners + Private Relay + AI Bots (IPv6) |
| **Apple iCloud Private Relay (IPv6)** | `10,582` | ✅ ≤50k | [`icloud_private_relay_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/icloud_private_relay_ipv6.txt) | Amber/Tag — Official Apple Safari Private Relay egress (IPv6) |
| **Cloudflare WARP Egress (IPv6)** | `27,965` | ✅ ≤50k | [`cloudflare_warp_egress_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/cloudflare_warp_egress_ipv6.txt) | Amber/Optional — CF geofeed minus CF CDN & Apple Private Relay (IPv6) |
| **Trusted Allowlist (IPv6)** | `3,760` | ✅ ≤50k | [`allow_trusted_all_ipv6.txt`](https://error7.github.io/ip-lists/lists/ipv6/allow_trusted_all_ipv6.txt) | Tier 1 Hyperscalers/CDNs + Good Bots (IPv6) |

**SIEM & Integrity Feeds:** [`siem_enrichment_ipv4.csv`](https://error7.github.io/ip-lists/lists/siem_enrichment_ipv4.csv) · [`siem_enrichment_ipv6.csv`](https://error7.github.io/ip-lists/lists/siem_enrichment_ipv6.csv) · [`SHA256SUMS.txt`](https://error7.github.io/ip-lists/lists/SHA256SUMS.txt) · [`manifest.json`](https://error7.github.io/ip-lists/lists/manifest.json)
<!-- AUTOGEN:END -->

> **⚠️ Firewall rule ordering (`allow_trusted_all_*` vs. block presets):** Some block-list entries (e.g., compromised cloud VMs inside AWS/Azure/GCP) overlap `allow_trusted_all_*` ranges by design. Apply **most-specific-match** or place **block rules above broad allowlists** (never put an allow-first rule over a full cloud `/8`–`/12` if you expect high-confidence blocks inside cloud space to trigger). See `allow_block_overlaps` in [`lists/manifest.json`](lists/manifest.json) for exact counts.

## Documentation & Overrides

- **Architecture & Developer Handbook (start here to explore or fork):** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — system overview, repo map, pipeline DAG, circuit breakers, frontend CSP/module layout, GitHub Actions workflows, and self-hosting checklist.
- **Development & Customization Guide:** [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) — step-by-step recipes for adding feeds, new lists, VPN providers, export formats, UI tweaks, Worker changes, and troubleshooting CI.
- **Interactive Web Dashboard & Custom CIDR Merger:** [https://error7.github.io/ip-lists/](https://error7.github.io/ip-lists/)
- **Live Lookup & Dynamic Custom List API (Cloudflare Worker):** [`cloudflare/lookup-api/README.md`](cloudflare/lookup-api/README.md) — `GET /v1/lookup/:ip`, `POST /v1/lookup/bulk`, `GET /v1/custom` (union/intersect/subtract/13 formats at one auto-updating URL), `GET /v1/vpn/*`, `GET /v1/country/*`.
- **Setup Guides (UniFi, Palo Alto, OPNsense/pfSense, FortiGate, nftables/ipset, MikroTik, Cloudflare WAF, Exabeam, Sentinel, Splunk):** [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md)
- **Dashboard Deep Links:** [`docs/INTEGRATIONS.md#20-siem-analyst-pivot-deep-links`](docs/INTEGRATIONS.md#20-siem-analyst-pivot-deep-links) — shareable URLs for lookups, tools, tabs, and modals.
- **Manifest schema (v3):** [`docs/MANIFEST_SCHEMA.md`](docs/MANIFEST_SCHEMA.md) — every field in `lists/manifest.json` and sidecars, plus how to pin a list to an immutable commit-SHA URL.
- **VPN Intelligence Exports & Discovery Methods:** [`lists/vpn_intel/README.md`](lists/vpn_intel/README.md) — full VPN host inventory (`host_inventory.json`: every known server hostname per provider resolved A+AAAA each refresh, per-provider IP lists under `lists/vpn_intel/providers/`, coverage matrix), [discovery methods table](lists/vpn_intel/README.md#vpn-discovery-methods) (APIs, Gluetun/OpenVPN bundles, Surfshark `AS209854` BGP, Certspotter CT, non-residential VPN Gate, ECS GeoDNS, and `Probe_Learned` sticky cache), truly-net-new feeder exports (`curated_live_new_*`, `probe_learned_*`), plus strictly disjoint Tier A/B/C novel-IP exports (checksummed in `SHA256SUMS.txt`).
- **On-Time Scheduling & Weekly Reports:** [`cloudflare/cron-trigger/`](cloudflare/cron-trigger/README.md) triggers refreshes every 3h via `workflow_dispatch`; `.github/workflows/weekly-gap-report.yml` opens a weekly coverage-gap summary issue.
- **Change notifications:** subscribe to the [Atom feed](https://error7.github.io/ip-lists/lists/feed.xml) (one entry per refresh, summarizing which lists changed and by how much) or read [`CHANGELOG.md`](CHANGELOG.md), which is generated from the same per-run diff data.
- **Permanent Overrides:** [`config/never_block.txt`](config/never_block.txt) · [`config/force_block.txt`](config/force_block.txt) · [`config/reference_ips.json`](config/reference_ips.json)
- **License & Upstream Attributions:** [`LICENSE`](LICENSE) (MIT) · [`ATTRIBUTIONS.md`](ATTRIBUTIONS.md)
- **Security policy:** [`SECURITY.md`](SECURITY.md) · **Contributing:** [`CONTRIBUTING.md`](CONTRIBUTING.md)

### Verified Sync & Build Attestation

Prefer atomic SHA-256 verification over bare `curl`:

```bash
./scripts/sync_verified.sh --out-dir /etc/ip-lists \
  --reload-cmd "systemctl reload nginx" \
  block_high_confidence_ipv4.txt ipv6/block_high_confidence_ipv6.txt

# Optional: verify GitHub Actions build-provenance attestation on SHA256SUMS.txt
gh attestation verify lists/SHA256SUMS.txt --repo ErRoR7/ip-lists
```

### Override semantics: `force_block.txt` vs `never_block.txt`

Both files live in `config/` and hold one IPv4/IPv6 address or CIDR per line (`#` comments allowed).

- **`force_block.txt`** — ranges that are *always* merged into the threat-side lists (malware threats and every block bundle built from it), even if no upstream source currently lists them. Use it to pin a range you never want to lose when an upstream feed drops it. It is **not** a standalone published list; it only takes effect through the lists that consume it.
- **`never_block.txt`** — ranges that are *always* subtracted from block lists during the build, and re-checked by the validator (any overlap trips the circuit breaker and the new list is rejected). It wins over everything, including `force_block.txt`: if a range appears in both files, `never_block.txt` takes precedence and the range will not be blocked. Core DNS, major CDN, and other critical-infrastructure ranges belong here.

### Coverage notes

- **Residential proxies are IPv4-only.** The upstream residential-proxy aggregators publish IPv4 addresses only, so there is no `residential_proxies_ipv6` list and none is planned until an upstream publishes IPv6 data. This is a data-availability limit, not an oversight.
- **`ai_bots_ipv6` currently covers Common Crawl (`CCBot`) and `Google-Agent`.** OpenAI, Anthropic, Perplexity, and Mistral still publish IPv4-only crawler ranges; `ai_bots_ipv6` automatically picks up additional IPv6 prefixes as other AI providers publish them.

## IP Enrichment (ASN / Org / Country)

Every list in `lists/manifest.json` carries an `enrichment` block: the top 10 ASNs and top 10 registered countries covering its ranges (ranked by entry count, with covered address counts alongside — the two rankings diverge sharply), the share of entries with an origin ASN, and, for the ultimate VPN lists, the top VPN providers from the builders' own provenance records (`lists/provenance/`). The dashboard's per-list detail modal renders the same data. Two caveats:

- **Country is the *registered* (registry) country** of the covering announced range — not the physical location of a server or user. Anycast and VPN space in particular will look "wrong" if read as location (e.g. Cloudflare's 1.1.1.0/24 registers as AU).
- Ranges that are allocated but not announced have a registry country but **no origin ASN**; they count against the ASN match rate rather than being attributed to a wrong network.

Data: [DB-IP Lite](https://db-ip.com/db/lite) (free), republished as CSV by [sapics/ip-location-db](https://github.com/sapics/ip-location-db), licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) — IP Geolocation by DB-IP (see `ATTRIBUTIONS.md`). Downloads are pinned by SHA-256 in `config/dbip_lite.json` and verified against the publisher's checksum release on every fetch; the active dataset is recorded in the manifest's `enrichment_dataset` block.

**Full sidecar:** a weekly GitHub Release tagged `enrichment-YYYY-Www` (e.g. `enrichment-2026-W51`) publishes `ip-enrichment.csv.gz` — one row per unique CIDR across all lists with its ASN, org, registered country, list memberships, and VPN provider where provenance exists (~820k rows, ~5 MB gzipped). Browse them under [Releases](https://github.com/ErRoR7/ip-lists/releases?q=enrichment-). The list files themselves stay plain CIDRs — enrichment is always a sidecar, never inline, so firewall/EDL consumers are unaffected.

## Local Build, CLI & Testing

Python 3.11+ standard library only (`curl` required for live pipeline runs; Node.js 20+ for dashboard & Worker tests):

```bash
# Serve the web dashboard locally (open http://localhost:8000/index.html)
python3 -m http.server 8000

# Zero-dependency CLI (works against local lists/, .mmdb, or live Pages/API)
python3 tools/iplists_cli.py lookup 1.1.1.1 --json
python3 tools/iplists_cli.py custom --lists ultimate_vpn_ipv4 --intersect country:US --stats

# Pipeline runs
python3 scripts/run_all.py --skip-residential --skip-siem --no-live-probes  # Fast local dry-run
python3 scripts/run_all.py --vpn-only                                       # Rebuild VPN feeds & intel only
python3 scripts/run_all.py                                                  # Full staged build, scorecard & README update

# Verification suite (matches CI)
python3 -m unittest discover -s tests -v                                    # Python unit tests
python3 scripts/validate_and_score.py --target lists --no-delta --strict-ci # Offline strict list & scorecard check
node tests/check_dashboard.js                                               # Dashboard JS, CSP, DOM & SW checks
node tests/test_worker.js                                                   # Cloudflare Lookup/Custom API tests
python3 tests/e2e_dashboard.py                                              # Optional Playwright E2E + mobile overflow
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full repo map and [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) for step-by-step modification recipes.
