#!/usr/bin/env python3
"""
build_presets.py
1. Runs the final cross-list hygiene pass on dc_tier2_medium_questionable.txt
   so it has 0% overlap with Tier 1, Tier 3, VPNs, Good Bots, AI Bots,
   and iCloud Private Relay.
2. Builds pre-merged, pre-collapsed auto-updating firewall/EDL preset bundles:
   - block_high_confidence_ipv4.txt      (Tier 3 + Malware + Tor)
   - block_strict_perimeter_ipv4.txt     (Tier 3 + Malware + Tor + Bad Bots)
   - block_perimeter_plus_vpn_ipv4.txt   (Tier 3 + Malware + Tor + Bad Bots + VPNs)
   - block_perimeter_plus_scanners_ipv4.txt (Tier 3 + Malware + Tor + Bad Bots + Internet Scanners)
   - allow_trusted_all_ipv4.txt          (Tier 1 Critical Infra + Good Bots)
3. Builds lists/siem_enrichment_ipv4.csv for single-table SIEM lookups.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS,
    NEVER_BLOCK_STATIC,
    TOTAL_IPV4,
    atomic_write_list,
    collapse_nets,
    fetch_cdn_and_infra_guard,
    load_list_file,
    load_overrides,
    overlap_count,
    subtract_intervals,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run final cross-list hygiene pass and build presets.")
    parser.add_argument("out_dir", nargs="?", default="lists")
    parser.add_argument("--skip-siem", action="store_true", help="Skip rebuilding siem_enrichment_ipv4.csv")
    args = parser.parse_args()

    out_dir = args.out_dir
    never_block = load_overrides("never_block.txt")
    force_block = load_overrides("force_block.txt")

    tier1 = load_list_file(os.path.join(out_dir, "dc_tier1_high_credibility.txt"))
    tier2 = load_list_file(os.path.join(out_dir, "dc_tier2_medium_questionable.txt"))
    tier3 = load_list_file(os.path.join(out_dir, "dc_tier3_low_reputability.txt"))
    unannounced = load_list_file(os.path.join(out_dir, "unannounced_ranges_ipv4.txt"))
    vpns = load_list_file(os.path.join(out_dir, "ultimate_vpn_ipv4.txt"))
    tor = load_list_file(os.path.join(out_dir, "tor_exit_nodes_ipv4.txt"))
    good_bots = load_list_file(os.path.join(out_dir, "good_bots_ipv4.txt"))
    ai_bots = load_list_file(os.path.join(out_dir, "ai_bots_ipv4.txt"))
    malware = load_list_file(os.path.join(out_dir, "malware_threats_ipv4.txt"))
    bad_bots = load_list_file(os.path.join(out_dir, "bad_bots_ipv4.txt"))
    scanners = load_list_file(os.path.join(out_dir, "internet_scanners_ipv4.txt"))
    private_relay = load_list_file(os.path.join(out_dir, "icloud_private_relay_ipv4.txt"))

    # 0. Carve Apple iCloud Private Relay out of ultimate_vpn_ipv4 so blocking VPNs
    #    does not hit Safari Private Relay consumer traffic.
    if vpns and private_relay:
        clean_vpns = subtract_intervals(vpns, private_relay)
        if not clean_vpns:
            raise RuntimeError("ultimate_vpn_ipv4 Private Relay carve-out produced an empty list")
        if clean_vpns != vpns:
            atomic_write_list(os.path.join(out_dir, "ultimate_vpn_ipv4.txt"), clean_vpns)
            print(
                f"[HYGIENE] ultimate_vpn_ipv4.txt: "
                f"{len(vpns):,} -> {len(clean_vpns):,} CIDRs "
                f"(carved out icloud_private_relay_ipv4)"
            )
            vpns = clean_vpns
            # Keep VPN provenance sidecars consistent with the Private Relay carve-out
            prov_dir = os.path.join(out_dir, "provenance")
            for p_fname, p_key in (
                ("ultimate_vpn_ipv4_providers.json", "providers"),
                ("ultimate_vpn_ipv4_sources.json", "sources"),
            ):
                p_path = os.path.join(prov_dir, p_fname)
                if not os.path.exists(p_path):
                    continue
                try:
                    with open(p_path, encoding="utf-8") as pf:
                        p_doc = json.load(pf)
                    raw_map = p_doc.get(p_key) or {}
                    new_map: dict[str, list[str]] = {}
                    for k, cidrs in raw_map.items():
                        pnets = []
                        for c in cidrs:
                            try:
                                pnets.append(ipaddress.IPv4Network(c, strict=False))
                            except ValueError:
                                pass
                        kept = subtract_intervals(pnets, private_relay)
                        if kept:
                            new_map[k] = [str(n.network_address) if n.prefixlen == 32 else str(n) for n in kept]
                    p_doc[p_key] = new_map
                    p_tmp = f"{p_path}.tmp.{os.getpid()}"
                    with open(p_tmp, "w", encoding="utf-8") as pf:
                        json.dump(p_doc, pf, separators=(",", ":"), sort_keys=True)
                    os.replace(p_tmp, p_path)
                except Exception as e:
                    print(f"[WARN] Could not prune Private Relay from {p_fname}: {e}", file=sys.stderr)

    # 1. Final Tier 2 hygiene pass: ensure 0% overlap with Tier 1, Tier 3, Unannounced, VPNs, Bots, Private Relay
    if tier2:
        clean_tier2 = subtract_intervals(
            tier2,
            BOGONS + NEVER_BLOCK_STATIC + never_block + tier1 + tier3 + unannounced + vpns + good_bots + ai_bots + private_relay,
        )
        if not clean_tier2:
            raise RuntimeError("Tier 2 hygiene pass produced an empty list")
        atomic_write_list(os.path.join(out_dir, "dc_tier2_medium_questionable.txt"), clean_tier2)
        print(
            f"[HYGIENE] dc_tier2_medium_questionable.txt: "
            f"{len(tier2):,} -> {len(clean_tier2):,} CIDRs "
            f"(0 overlap with Tier1/Tier3/Unannounced/VPN/Bots/PrivateRelay)"
        )
        tier2 = clean_tier2

    # 2. Pre-built Auto-Updating Firewall Bundles (IPv4)
    # Use full CDN/infra guard (Cloudflare, Fastly, GitHub + static Apple/Akamai/DNS)
    # for IPv4/IPv6 parity; falls back cleanly to .source-cache or NEVER_BLOCK_STATIC.
    cdn_guard = fetch_cdn_and_infra_guard()
    block_guard = BOGONS + cdn_guard + never_block + good_bots

    bundles = [
        (
            "block_high_confidence_ipv4.txt",
            "High-Confidence Block (Tier 3 + Unannounced + Malware + Tor)",
            subtract_intervals(collapse_nets(tier3 + unannounced + malware + tor + force_block), block_guard),
        ),
        (
            "block_strict_perimeter_ipv4.txt",
            "Strict Perimeter (Tier 3 + Unannounced + Malware + Tor + Bad Bots)",
            subtract_intervals(collapse_nets(tier3 + unannounced + malware + tor + bad_bots + force_block), block_guard),
        ),
        (
            "block_perimeter_plus_vpn_ipv4.txt",
            "Strict Perimeter + VPNs",
            subtract_intervals(collapse_nets(tier3 + unannounced + malware + tor + bad_bots + vpns + force_block), block_guard),
        ),
        (
            "block_perimeter_plus_scanners_ipv4.txt",
            "Strict Perimeter + Internet Scanners",
            subtract_intervals(collapse_nets(tier3 + unannounced + malware + tor + bad_bots + scanners + force_block), block_guard),
        ),
        (
            "challenge_tag_all_ipv4.txt",
            "Challenge / Tag Tier (VPNs + Tier 2 VPS + Scanners + Private Relay + AI Bots)",
            subtract_intervals(
                collapse_nets(vpns + tier2 + scanners + private_relay + ai_bots),
                block_guard,
            ),
        ),
        (
            "allow_trusted_all_ipv4.txt",
            "Trusted Allowlist (Tier 1 + Good Bots)",
            subtract_intervals(collapse_nets(tier1 + good_bots), BOGONS),
        ),
    ]

    print("\n=== PRE-BUILT IPv4 BUNDLES ===")
    for fname, label, nets in bundles:
        if not nets:
            raise RuntimeError(f"Refusing to write empty bundle: {fname}")
        path = os.path.join(out_dir, fname)
        atomic_write_list(path, nets)
        ips = sum(n.num_addresses for n in nets)
        print(f"  {fname:40} entries={len(nets):7,} ips={ips:11,} ({os.path.getsize(path) / 1024:,.1f} KB)")

    # 3. Build unified SIEM enrichment CSV (single-table lookup for Sentinel/Splunk/Exabeam/Elastic)
    if args.skip_siem:
        print("\n=== SIEM ENRICHMENT CSV ===\n  Skipped (--skip-siem; existing siem_enrichment_ipv4.csv preserved)")
        return
    siem_specs = [
        ("malware_threats_ipv4.txt", "malware_c2", "critical", "block", "malware_threats_ipv4"),
        ("malware_consensus_ipv4.txt", "malware_consensus", "critical", "block", "malware_consensus_ipv4"),
        ("dc_tier3_low_reputability.txt", "bulletproof_hosting", "critical", "block", "dc_tier3_low_reputability"),
        ("unannounced_ranges_ipv4.txt", "unannounced_space", "critical", "block", "unannounced_ranges_ipv4"),
        ("tor_exit_nodes_ipv4.txt", "tor_exit", "high", "block_or_challenge", "tor_exit_nodes_ipv4"),
        ("bad_bots_ipv4.txt", "bad_bot", "high", "block_or_challenge", "bad_bots_ipv4"),
        ("ultimate_vpn_ipv4.txt", "vpn", "medium", "step_up_or_block", "ultimate_vpn_ipv4"),
        ("internet_scanners_ipv4.txt", "internet_scanner", "low", "tag_or_suppress", "internet_scanners_ipv4"),
        ("dc_tier2_medium_questionable.txt", "datacenter_tier2", "medium", "challenge_or_tag", "dc_tier2_medium_questionable"),
        ("icloud_private_relay_ipv4.txt", "privacy_relay", "low", "tag_or_step_up", "icloud_private_relay_ipv4"),
        ("cloudflare_warp_egress_ipv4.txt", "warp_egress", "low", "tag_or_challenge", "cloudflare_warp_egress_ipv4"),
        ("ai_bots_ipv4.txt", "ai_crawler", "info", "govern", "ai_bots_ipv4"),
        ("good_bots_ipv4.txt", "good_bot", "benign", "allow", "good_bots_ipv4"),
        ("dc_tier1_high_credibility.txt", "datacenter_tier1", "benign", "allow_or_tag", "dc_tier1_high_credibility"),
    ]
    siem_path = os.path.join(out_dir, "siem_enrichment_ipv4.csv")
    siem_tmp = f"{siem_path}.tmp.{os.getpid()}"
    row_count = 0
    with open(siem_tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write("cidr,category,risk,recommended_action,list_name\n")
        for fname, category, risk, action, list_name in siem_specs:
            fpath = os.path.join(out_dir, fname)
            if not os.path.exists(fpath):
                continue
            with open(fpath, encoding="utf-8") as src:
                for line in src:
                    cidr = line.strip()
                    if cidr:
                        if "/" not in cidr:
                            cidr = f"{cidr}/32"
                        f.write(f"{cidr},{category},{risk},{action},{list_name}\n")
                        row_count += 1
    os.replace(siem_tmp, siem_path)
    print(f"\n=== SIEM ENRICHMENT CSV ===\n  File: siem_enrichment_ipv4.csv ({row_count:,} rows, {os.path.getsize(siem_path) / (1024 * 1024):.2f} MB)")


if __name__ == "__main__":
    main()
