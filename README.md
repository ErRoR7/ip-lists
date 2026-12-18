# ip-lists

[![Update IP Lists](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml)
[![CI Validation](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml)

Automated, pre-collapsed, zero-bogon IPv4 blocklists and allowlists formatted for direct ingestion by firewalls, EDLs (Palo Alto PAN-OS, UniFi, OPNsense/pfSense), WAFs, and SIEMs.

All lists are pure IPv4 CIDRs (no comments, no blank lines, no IPv6, 0% CIDR overlap/bloat), protected by anti-poisoning circuit breakers, and refreshed automatically every 6 hours via GitHub Actions (with residential proxies refreshed daily at 00:00 UTC to keep git history lean).

<!-- AUTOGEN:START -->
> **Last Updated:** `pending first automated build`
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
