#!/usr/bin/env python3
"""
build_presets.py
1. Runs the final cross-list hygiene pass on dc_tier2_medium_questionable.txt
   so it has 0% overlap with Tier 1, Tier 3, Pure VPNs, Good Bots, AI Bots,
   and iCloud Private Relay.
2. Builds pre-merged, pre-collapsed firewall/EDL preset lists:
   - block_high_confidence_ipv4.txt:
       Union of dc_tier3_low_reputability + malware_threats + tor_exit_nodes
       + config/force_block.txt, strictly minus BOGONS, NEVER_BLOCK_STATIC,
       good_bots_ipv4, and config/never_block.txt.
       Designed to fit cleanly inside a single 50k EDL cap.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS,
    NEVER_BLOCK_STATIC,
    TOTAL_IPV4,
    atomic_write_list,
    collapse_nets,
    load_list_file,
    load_overrides,
    overlap_count,
    subtract_intervals,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run final cross-list hygiene pass and build presets.")
    parser.add_argument("out_dir", nargs="?", default="lists")
    args = parser.parse_args()

    out_dir = args.out_dir
    never_block = load_overrides("never_block.txt")
    force_block = load_overrides("force_block.txt")

    tier1 = load_list_file(os.path.join(out_dir, "dc_tier1_high_credibility.txt"))
    tier2 = load_list_file(os.path.join(out_dir, "dc_tier2_medium_questionable.txt"))
    tier3 = load_list_file(os.path.join(out_dir, "dc_tier3_low_reputability.txt"))
    vpns = load_list_file(os.path.join(out_dir, "ultimate_vpn_ipv4.txt"))
    tor = load_list_file(os.path.join(out_dir, "tor_exit_nodes_ipv4.txt"))
    good_bots = load_list_file(os.path.join(out_dir, "good_bots_ipv4.txt"))
    ai_bots = load_list_file(os.path.join(out_dir, "ai_bots_ipv4.txt"))
    malware = load_list_file(os.path.join(out_dir, "malware_threats_ipv4.txt"))
    private_relay = load_list_file(os.path.join(out_dir, "icloud_private_relay_ipv4.txt"))

    # 1. Final Tier 2 hygiene pass: ensure 0% overlap with Tier 1, Tier 3, VPNs, Bots, Private Relay
    if tier2:
        clean_tier2 = subtract_intervals(
            tier2,
            BOGONS + NEVER_BLOCK_STATIC + never_block + tier1 + tier3 + vpns + good_bots + ai_bots + private_relay,
        )
        if not clean_tier2:
            raise RuntimeError("Tier 2 hygiene pass produced an empty list")
        atomic_write_list(os.path.join(out_dir, "dc_tier2_medium_questionable.txt"), clean_tier2)
        print(
            f"[HYGIENE] dc_tier2_medium_questionable.txt: "
            f"{len(tier2):,} -> {len(clean_tier2):,} CIDRs "
            f"(0 overlap with Tier1/Tier3/VPN/Bots/PrivateRelay)"
        )

    # 2. Build block_high_confidence_ipv4.txt (Tier 3 + Malware + Tor + force_block)
    hc_raw = collapse_nets(tier3 + malware + tor + force_block)
    hc_clean = subtract_intervals(
        hc_raw,
        BOGONS + NEVER_BLOCK_STATIC + never_block + good_bots,
    )
    if not hc_clean:
        raise RuntimeError("Refusing to write empty block_high_confidence_ipv4.txt")

    hc_path = os.path.join(out_dir, "block_high_confidence_ipv4.txt")
    atomic_write_list(hc_path, hc_clean)
    hc_ips = sum(n.num_addresses for n in hc_clean)
    print("\n=== PRESET: BLOCK HIGH CONFIDENCE ===")
    print(f"  File:         {os.path.basename(hc_path)} ({os.path.getsize(hc_path) / 1024:,.1f} KB)")
    print(f"  Entries:      {len(hc_clean):,} (0.0% bloat)")
    print(f"  Unique IPv4s: {hc_ips:,} ({hc_ips / TOTAL_IPV4 * 100:.4f}% of IPv4)")
    print(f"  Good-bot ov:  {overlap_count(hc_clean, good_bots):,} IPs")

    # 3. Build unified SIEM enrichment CSV (single-table lookup for Sentinel/Splunk/Elastic)
    siem_specs = [
        ("malware_threats_ipv4.txt", "malware_c2", "critical", "block", "malware_threats_ipv4"),
        ("dc_tier3_low_reputability.txt", "bulletproof_hosting", "critical", "block", "dc_tier3_low_reputability"),
        ("tor_exit_nodes_ipv4.txt", "tor_exit", "high", "block_or_challenge", "tor_exit_nodes_ipv4"),
        ("bad_bots_ipv4.txt", "bad_bot", "high", "block_or_challenge", "bad_bots_ipv4"),
        ("ultimate_vpn_ipv4.txt", "vpn", "medium", "step_up_or_block", "ultimate_vpn_ipv4"),
        ("internet_scanners_ipv4.txt", "internet_scanner", "low", "tag_or_suppress", "internet_scanners_ipv4"),
        ("dc_tier2_medium_questionable.txt", "datacenter_tier2", "medium", "challenge_or_tag", "dc_tier2_medium_questionable"),
        ("icloud_private_relay_ipv4.txt", "privacy_relay", "low", "tag_or_step_up", "icloud_private_relay_ipv4"),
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
                        f.write(f"{cidr},{category},{risk},{action},{list_name}\n")
                        row_count += 1
    os.replace(siem_tmp, siem_path)
    print(f"\n=== SIEM ENRICHMENT CSV ===\n  File: siem_enrichment_ipv4.csv ({row_count:,} rows, {os.path.getsize(siem_path) / (1024 * 1024):.2f} MB)")


if __name__ == "__main__":
    main()
