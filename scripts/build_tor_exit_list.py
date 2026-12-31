#!/usr/bin/env python3
"""
build_tor_exit_list.py
Builds a pre-collapsed, pure-IPv4, firewall/EDL-ready Tor exit node blocklist
by aggregating authoritative Tor Project feeds and SecOps-Institute's hourly list.

Sources:
  1. Tor Project Official Bulk Exit List (check.torproject.org/torbulkexitlist)
  2. Tor Project Exit Addresses / TorDNSEL (check.torproject.org/exit-addresses)
  3. SecOps-Institute/Tor-IP-Addresses (tor-exit-nodes.lst, IPv4 only)
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS,
    CORE_DNS_AND_APPLE,
    IntervalIndex,
    SourceStatus,
    annotate_int_source_overlap,
    atomic_write_list,
    collapse_int_ips,
    curl_get,
    fetch_cdn_and_infra_guard,
    load_list_file,
    load_overrides,
    nets_content_sha256,
    save_source_provenance,
    save_source_report,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Tor exit node IPv4 list.")
    parser.add_argument("out_path", nargs="?", default="lists/tor_exit_nodes_ipv4.txt")
    parser.add_argument("--report-dir", default="")
    args = parser.parse_args()

    out_dir = os.path.dirname(os.path.abspath(args.out_path))
    good_bots = load_list_file(os.path.join(out_dir, "good_bots_ipv4.txt"))
    cdn_guard = fetch_cdn_and_infra_guard()
    exclusions = IntervalIndex(BOGONS + cdn_guard + good_bots + load_overrides("never_block.txt"))
    per_source: dict[str, set[int]] = {}
    statuses: list[SourceStatus] = []

    def try_parse_ip(raw_ip: str) -> int | None:
        if not raw_ip or ":" in raw_ip:
            return None
        try:
            ip_int = int(ipaddress.IPv4Address(raw_ip))
            return None if exclusions.contains_int(ip_int) else ip_int
        except ValueError:
            return None

    # 1. Tor Project official bulk exit list
    url = "https://check.torproject.org/torbulkexitlist"
    try:
        ips: set[int] = set()
        for line in curl_get(url, timeout=25).splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            val = try_parse_ip(s)
            if val is not None:
                ips.add(val)
        if not ips:
            raise RuntimeError("0 IPv4 exits parsed")
        per_source["TorProject_bulkexitlist"] = ips
        statuses.append(
            SourceStatus(
                name="TorProject_bulkexitlist",
                url=url,
                ok=True,
                raw_entries=len(ips),
                content_sha256=nets_content_sha256(collapse_int_ips(ips)),
            )
        )
    except Exception as e:
        statuses.append(SourceStatus(name="TorProject_bulkexitlist", url=url, ok=False, error=str(e)))
        print(f"[WARN] TorProject bulkexitlist failed: {e}", file=sys.stderr)

    # 2. Tor Project exit-addresses (TorDNSEL)
    url = "https://check.torproject.org/exit-addresses"
    try:
        ips = set()
        for line in curl_get(url, timeout=25).splitlines():
            if line.startswith("ExitAddress "):
                parts = line.split()
                if len(parts) >= 2:
                    val = try_parse_ip(parts[1])
                    if val is not None:
                        ips.add(val)
        if not ips:
            raise RuntimeError("0 IPv4 exits parsed")
        per_source["TorProject_exit_addresses"] = ips
        statuses.append(
            SourceStatus(
                name="TorProject_exit_addresses",
                url=url,
                ok=True,
                raw_entries=len(ips),
                content_sha256=nets_content_sha256(collapse_int_ips(ips)),
            )
        )
    except Exception as e:
        statuses.append(SourceStatus(name="TorProject_exit_addresses", url=url, ok=False, error=str(e)))
        print(f"[WARN] TorProject exit-addresses failed: {e}", file=sys.stderr)

    # 3. SecOps-Institute hourly Tor exit list (IPv4 only)
    url = "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst"
    try:
        ips = set()
        for line in curl_get(url, timeout=25).splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            val = try_parse_ip(s)
            if val is not None:
                ips.add(val)
        if not ips:
            raise RuntimeError("0 IPv4 exits parsed")
        per_source["SecOps_tor_exit_nodes"] = ips
        statuses.append(
            SourceStatus(
                name="SecOps_tor_exit_nodes",
                url=url,
                ok=True,
                raw_entries=len(ips),
                content_sha256=nets_content_sha256(collapse_int_ips(ips)),
            )
        )
    except Exception as e:
        statuses.append(SourceStatus(name="SecOps_tor_exit_nodes", url=url, ok=False, error=str(e)))
        print(f"[WARN] SecOps tor-exit-nodes failed: {e}", file=sys.stderr)

    all_ips = set().union(*per_source.values()) if per_source else set()
    if not all_ips:
        raise RuntimeError("Refusing to write empty Tor exit node list: all upstream sources failed")

    collapsed = collapse_int_ips(all_ips)
    atomic_write_list(args.out_path, collapsed)

    print("=== TOR EXIT NODE SOURCES ===")
    for name, s in per_source.items():
        print(f"  {name:28}: {len(s):,} IPv4s")

    total_ips = sum(n.num_addresses for n in collapsed)
    print("\n=== FINAL TOR EXIT LIST ===")
    print(f"  Output file:       {args.out_path}")
    print(f"  Unique IPv4s:      {total_ips:,}")
    print(f"  Collapsed entries: {len(collapsed):,} (saved {(1 - len(collapsed) / total_ips) * 100:.1f}% vs raw /32s)")
    print(f"  File size:         {os.path.getsize(args.out_path) / 1024:.1f} KB")

    annotate_int_source_overlap(statuses, per_source)
    save_source_provenance(os.path.dirname(os.path.abspath(args.out_path)), "tor_exit_nodes_ipv4", per_source, allowed_nets=collapsed)
    if args.report_dir:
        save_source_report(args.report_dir, "tor_exit_list", statuses)


if __name__ == "__main__":
    main()
