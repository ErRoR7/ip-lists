#!/usr/bin/env python3
"""
scripts/update_readme.py
Keeps README.md concise and readable by updating only the live status bar and
recommended quick-start bundle table between AUTOGEN markers. Full interactive
catalog, custom CIDR merger, scorecard, and source health live on GitHub Pages
(https://error7.github.io/ip-lists/).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

PAGES_BASE = "https://error7.github.io/ip-lists/lists"

QUICK_BUNDLES_V4 = [
    ("block_high_confidence_ipv4", "**High-Confidence Block (IPv4)**", "Tier 3 + Unannounced + Malware + Tor — block on sight (`≤50k` EDL)"),
    ("malware_consensus_ipv4", "**Malware Consensus 2+ (IPv4)**", "Ultra-low-FP — IPs corroborated by `≥2` independent threat feeds"),
    ("block_strict_perimeter_ipv4", "**Strict Perimeter (IPv4)**", "Tier 3 + Unannounced + Malware + Tor + Bad Bots (`≤100k` UniFi/EDL)"),
    ("block_perimeter_plus_vpn_ipv4", "**Perimeter + VPNs (IPv4)**", "Strict Perimeter + VPNs (`≤100k`)"),
    ("block_perimeter_plus_scanners_ipv4", "**Perimeter + Scanners (IPv4)**", "Strict Perimeter + Shodan/Censys/Scanners (`≤100k`)"),
    ("challenge_tag_all_ipv4", "**Challenge / Tag Tier (IPv4)**", "Amber tier — VPNs + Tier 2 VPS + Scanners + Private Relay + AI Bots (WAF/SIEM)"),
    ("icloud_private_relay_ipv4", "**Apple iCloud Private Relay (IPv4)**", "Amber/Tag — Official Apple Safari Private Relay egress (carved out of VPNs)"),
    ("cloudflare_warp_egress_ipv4", "**Cloudflare WARP Egress (IPv4)**", "Amber/Optional — CF geofeed minus CF CDN & Apple Private Relay (also includes Zero Trust/Gateway)"),
    ("allow_trusted_all_ipv4", "**Trusted Allowlist (IPv4)**", "Tier 1 Hyperscalers/CDNs + Good Bots (do not block)"),
]

QUICK_BUNDLES_V6 = [
    ("block_high_confidence_ipv6", "**High-Confidence Block (IPv6)**", "Tier 3 + Unannounced + Malware + Tor (IPv6)"),
    ("block_strict_perimeter_ipv6", "**Strict Perimeter (IPv6)**", "High-Confidence + Bad Bots (IPv6)"),
    ("block_perimeter_plus_vpn_ipv6", "**Perimeter + VPNs (IPv6)**", "Strict Perimeter + VPNs (IPv6)"),
    ("block_perimeter_plus_scanners_ipv6", "**Perimeter + Scanners (IPv6)**", "Strict Perimeter + Internet Scanners (IPv6)"),
    ("challenge_tag_all_ipv6", "**Challenge / Tag Tier (IPv6)**", "Amber tier — VPNs + Tier 2 VPS + Scanners + Private Relay + AI Bots (IPv6)"),
    ("icloud_private_relay_ipv6", "**Apple iCloud Private Relay (IPv6)**", "Amber/Tag — Official Apple Safari Private Relay egress (IPv6)"),
    ("cloudflare_warp_egress_ipv6", "**Cloudflare WARP Egress (IPv6)**", "Amber/Optional — CF geofeed minus CF CDN & Apple Private Relay (IPv6)"),
    ("allow_trusted_all_ipv6", "**Trusted Allowlist (IPv6)**", "Tier 1 Hyperscalers/CDNs + Good Bots (IPv6)"),
]


def edl_icon(cap: str) -> str:
    if cap == "<=50k":
        return "✅ ≤50k"
    if cap == "<=100k":
        return "✅ ≤100k"
    return "⚠️ >100k"


def render_autogen_block(manifest: dict) -> str:
    updated = manifest.get("updated_utc", "unknown")
    v4 = manifest.get("lists", {})
    v6 = manifest.get("ipv6_lists", {})
    sc = manifest.get("scorecard", {})
    ex = manifest.get("exclusivity", [])
    srcs = manifest.get("sources", [])
    breakers = manifest.get("circuit_breakers_tripped", [])

    all_meta = list(v4.values()) + list(v6.values())
    bloat = sum(m.get("bloat", 0) for m in all_meta)
    bogons = sum(m.get("bogon_overlap", 0) for m in all_meta)
    ex_pass = sum(1 for e in ex if e.get("passed"))
    src_ok = sum(1 for s in srcs if s.get("ok"))
    missing = manifest.get("missing_lists", [])
    failed_builders = manifest.get("failed_builders", [])
    status_pill = (
        "✅ All Checks Passing"
        if (
            not breakers
            and not missing
            and not failed_builders
            and not manifest.get("tier1_broad_overlaps")
            and not sc.get("dead_probes")
            and bloat == 0
            and bogons == 0
            and sc.get("overblock_fps", 0) == 0
            and src_ok == len(srcs)
            and srcs
            and ex_pass == len(ex)
        )
        else "⚠️ Attention Needed"
    )

    live_probes = sc.get("live_dns_probes") or {}
    v4_prov = len(live_probes.get("ultimate_vpn_ipv4") or {})
    v6_prov = len(live_probes.get("ultimate_vpn_ipv6") or {})
    vpn_label = f"{v4_prov} IPv4 + {v6_prov} IPv6 provider" if (v4_prov or v6_prov) else "live"

    lines: list[str] = [
        f"> **Last Updated:** `{updated}` · **Status:** {status_pill} · **Feeds:** `{len(v4)} IPv4 + {len(v6)} IPv6` · "
        f"**Sources:** `{src_ok}/{len(srcs)}` · **Overblock FPs:** `{sc.get('overblock_fps', 0)}/{sc.get('overblock_checks', 0)}` · "
        f"**CIDR Bloat / Bogons:** `{bloat} / {bogons}` · **Exclusivity:** `{ex_pass}/{len(ex)}`",
        "",
        "## Quick-Start Auto-Updating Bundles",
        "",
        f"Paste any single URL into **UniFi**, **Palo Alto EDL**, **OPNsense/pfSense**, or **FortiGate** (all auto-refresh every 3 hours). For all individual lists, custom browser-side CIDR merging, and the full {vpn_label} VPN scorecard, use the **[Live Web Dashboard & List Builder](https://error7.github.io/ip-lists/)**.",
        "",
        "| Bundle | CIDRs | EDL Cap | Auto-Updating URL | Contents |",
        "| :--- | ---: | :---: | :--- | :--- |",
    ]

    for key, label, desc in QUICK_BUNDLES_V4:
        m = v4.get(key)
        if not m:
            continue
        url = f"{PAGES_BASE}/{m['file']}"
        lines.append(f"| {label} | `{m['entries']:,}` | {edl_icon(m['edl_cap'])} | [`{m['file']}`]({url}) | {desc} |")

    for key, label, desc in QUICK_BUNDLES_V6:
        m = v6.get(key)
        if not m:
            continue
        url = f"{PAGES_BASE}/{m['file']}"
        fname = os.path.basename(m["file"])
        lines.append(f"| {label} | `{m['entries']:,}` | {edl_icon(m['edl_cap'])} | [`{fname}`]({url}) | {desc} |")

    lines.extend([
        "",
        "**SIEM & Integrity Feeds:** "
        f"[`siem_enrichment_ipv4.csv`]({PAGES_BASE}/siem_enrichment_ipv4.csv) · "
        f"[`siem_enrichment_ipv6.csv`]({PAGES_BASE}/siem_enrichment_ipv6.csv) · "
        f"[`SHA256SUMS.txt`]({PAGES_BASE}/SHA256SUMS.txt) · "
        f"[`manifest.json`]({PAGES_BASE}/manifest.json)",
    ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Update concise README.md from lists/manifest.json.")
    parser.add_argument("--manifest", default="lists/manifest.json")
    parser.add_argument("--readme", default="README.md")
    args = parser.parse_args()

    if not os.path.exists(args.manifest):
        print(f"[ERROR] Manifest not found: {args.manifest}", file=sys.stderr)
        sys.exit(1)

    with open(args.manifest, encoding="utf-8") as f:
        manifest = json.load(f)

    with open(args.readme, encoding="utf-8") as f:
        readme = f.read()

    start_marker = "<!-- AUTOGEN:START -->"
    end_marker = "<!-- AUTOGEN:END -->"
    if start_marker not in readme or end_marker not in readme:
        print(f"[ERROR] Missing {start_marker} / {end_marker} markers in {args.readme}", file=sys.stderr)
        sys.exit(1)

    block = f"{start_marker}\n{render_autogen_block(manifest)}\n{end_marker}"
    updated, count = re.subn(
        rf"{re.escape(start_marker)}.*?{re.escape(end_marker)}",
        lambda _: block,
        readme,
        flags=re.DOTALL,
    )
    if count != 1:
        print(
            f"[ERROR] Expected exactly 1 {start_marker}..{end_marker} block in {args.readme}, matched {count}",
            file=sys.stderr,
        )
        sys.exit(1)

    tmp_readme = f"{args.readme}.tmp.{os.getpid()}"
    try:
        with open(tmp_readme, "w", encoding="utf-8", newline="\n") as f:
            f.write(updated)
        os.replace(tmp_readme, args.readme)
    except Exception:
        if os.path.exists(tmp_readme):
            os.remove(tmp_readme)
        raise
    print(f"Updated {args.readme} from {args.manifest}")


if __name__ == "__main__":
    main()
