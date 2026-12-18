# ip-lists

[![Update IP Lists](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/update-lists.yml)
[![CI Validation](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml/badge.svg)](https://github.com/ErRoR7/ip-lists/actions/workflows/ci.yml)

**🌐 Interactive Dashboard, List Builder & Live Scorecard:** **[https://error7.github.io/ip-lists/](https://error7.github.io/ip-lists/)**

Automated, pre-collapsed, zero-bogon IPv4 & IPv6 blocklists, allowlists, firewall bundles, and SIEM enrichment feeds—refreshed every 6 hours via GitHub Actions and protected by anti-poisoning circuit breakers.

<!-- AUTOGEN:START -->
> **Last Updated:** `pending refresh`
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
