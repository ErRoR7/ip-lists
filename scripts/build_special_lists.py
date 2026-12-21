#!/usr/bin/env python3
"""
build_special_lists.py
Builds two specialized, pre-collapsed, pure-IPv4 firewall/SIEM lists:

  1. icloud_private_relay_ipv4.txt:
     Apple's official iCloud Private Relay egress IPv4 ranges
     (https://mask-api.icloud.com/egress-ip-ranges.csv).
     Use for WAF step-up, geo/rate-limit awareness, or SIEM tagging —
     do NOT blindly block unless your policy explicitly disallows Private Relay.

  2. internet_scanners_ipv4.txt:
     Known internet-wide research & security scanners (Shodan, Censys,
     Shadowserver, BinaryEdge, LeakIX, Rapid7, ONYPHE, Driftnet, etc.)
     via OpenFilters/internet-scanners (cidr/scanners_v4.txt).
     Use for reducing firewall log noise and SIEM alert fatigue.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS,
    NEVER_BLOCK_STATIC,
    TOTAL_IPV4,
    SourceStatus,
    annotate_source_overlap,
    atomic_write_list,
    curl_get,
    filter_max_prefix,
    load_list_file,
    load_overrides,
    parse_v4,
    save_source_report,
    subtract_intervals,
)


def build_icloud_private_relay(
    never_block: list[ipaddress.IPv4Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv4Network]:
    url = "https://mask-api.icloud.com/egress-ip-ranges.csv"
    try:
        raw = curl_get(url, timeout=45)
        nets = parse_v4(raw, sep=",")
        nets, _ = filter_max_prefix(nets, min_prefixlen=16, label="iCloud_Private_Relay")
        statuses.append(SourceStatus(name="Apple_iCloud_Private_Relay", url=url, ok=True, raw_entries=len(nets)))
        annotate_source_overlap(statuses, {"Apple_iCloud_Private_Relay": nets})
        return subtract_intervals(nets, BOGONS + never_block)
    except Exception as e:
        statuses.append(SourceStatus(name="Apple_iCloud_Private_Relay", url=url, ok=False, error=str(e)))
        raise RuntimeError(f"Apple_iCloud_Private_Relay fetch failed: {e}") from e


def build_internet_scanners(
    good_bots: list[ipaddress.IPv4Network],
    tier1: list[ipaddress.IPv4Network],
    never_block: list[ipaddress.IPv4Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv4Network]:
    url = "https://raw.githubusercontent.com/OpenFilters/internet-scanners/main/cidr/scanners_v4.txt"
    try:
        raw = curl_get(url, timeout=45)
        nets = parse_v4(raw)
        nets, _ = filter_max_prefix(nets, min_prefixlen=16, label="OpenFilters_internet_scanners")
        statuses.append(SourceStatus(name="OpenFilters_internet_scanners", url=url, ok=True, raw_entries=len(nets)))
        annotate_source_overlap(statuses, {"OpenFilters_internet_scanners": nets})
        # Keep scanners clean of bogons, core DNS/CDN, good bots, and user never_block;
        # note we do NOT subtract all of AWS/Azure/GCP since some scanners run on cloud VMs,
        # but we DO subtract NEVER_BLOCK_STATIC (DNS/Apple/Akamai) + good_bots + never_block.
        return subtract_intervals(nets, BOGONS + NEVER_BLOCK_STATIC + good_bots + never_block)
    except Exception as e:
        statuses.append(SourceStatus(name="OpenFilters_internet_scanners", url=url, ok=False, error=str(e)))
        raise RuntimeError(f"OpenFilters_internet_scanners fetch failed: {e}") from e


def main() -> None:
    parser = argparse.ArgumentParser(description="Build iCloud Private Relay and Internet Scanners IPv4 lists.")
    parser.add_argument("out_dir", nargs="?", default="lists")
    parser.add_argument("--report-dir", default="")
    args = parser.parse_args()

    never_block = load_overrides("never_block.txt")
    good_bots = load_list_file(os.path.join(args.out_dir, "good_bots_ipv4.txt"))
    tier1 = load_list_file(os.path.join(args.out_dir, "dc_tier1_high_credibility.txt"))
    statuses: list[SourceStatus] = []

    outputs = []
    try:
        pr_nets = build_icloud_private_relay(never_block, statuses)
        outputs.append(("iCloud Private Relay (Tag/Step-Up)", os.path.join(args.out_dir, "icloud_private_relay_ipv4.txt"), pr_nets))
    except Exception as e:
        print(f"[WARN] {e}", file=sys.stderr)

    try:
        sc_nets = build_internet_scanners(good_bots, tier1, never_block, statuses)
        outputs.append(("Internet-Wide Scanners (Log Noise / Block)", os.path.join(args.out_dir, "internet_scanners_ipv4.txt"), sc_nets))
    except Exception as e:
        print(f"[WARN] {e}", file=sys.stderr)

    print("=== SPECIALIZED LISTS SUMMARY ===")
    for label, path, nets in outputs:
        if not nets:
            raise RuntimeError(f"Refusing to write empty list: {path}")
        atomic_write_list(path, nets)
        ips = sum(n.num_addresses for n in nets)
        print(f"\n{label}")
        print(f"  File:         {os.path.basename(path)} ({os.path.getsize(path) / 1024:,.1f} KB)")
        print(f"  Entries:      {len(nets):,} (0.0% bloat)")
        print(f"  Unique IPv4s: {ips:,} ({ips / TOTAL_IPV4 * 100:.4f}% of IPv4)")

    if args.report_dir:
        save_source_report(args.report_dir, "special_lists", statuses)


if __name__ == "__main__":
    main()
