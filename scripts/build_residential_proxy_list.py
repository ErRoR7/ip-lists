#!/usr/bin/env python3
"""
build_residential_proxy_list.py
Builds two pre-collapsed, pure-IPv4 residential & mobile proxy IP lists by
aggregating fresh live-verified proxy feeds and strictly subtracting all known
datacenter, cloud, VPN, Tor, Good/AI Bot, iCloud Private Relay, and bogon ranges:

  1. residential_proxies_ipv4.txt:
     Full 24h collapsed residential proxy set (~445k entries).
  2. residential_proxies_top100k_ipv4.txt:
     EDL-cap-safe 100,000-entry subset (fits Palo Alto / UniFi / OPNsense 100k
     caps), prioritizing live-verified Monosans, IPLocate, and Proxifly
     (GPL-3.0) endpoints first, then highest-density collapsed Avastel ranges.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS,
    TOTAL_IPV4,
    IntervalIndex,
    SourceStatus,
    annotate_int_source_overlap,
    atomic_write_list,
    collapse_int_ips,
    collapse_nets,
    curl_get,
    load_list_file,
    load_overrides,
    save_source_report,
    subtract_intervals,
)

HOSTING_ASN_REGEX = re.compile(
    r"\b("
    r"hosting|datacenter|data\s*center|cloud|vps|server|colocation|colo|"
    r"digitalocean|hetzner|ovh|linode|vultr|choopa|m247|datacamp|leaseweb|"
    r"contabo|oracle|amazon|aws|google|microsoft|azure|cloudflare|akamai|"
    r"fastly|alibaba|aliyun|tencent|huawei\s*cloud|scaleway|upcloud|kamatera|"
    r"zenlayer|psychz|quadranet|rackspace|softlayer|ibm|cogent|tzulo|"
    r"hostroyale|limestone|performive|frantech|buyvm|bunny|cdn77|packethub"
    r")\b",
    re.IGNORECASE,
)

EDL_CAP = 100_000


def load_exclusion_nets(list_dir: str) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = [*BOGONS, *load_overrides("never_block.txt")]
    for fname in (
        "dc_tier1_high_credibility.txt",
        "dc_tier2_medium_questionable.txt",
        "dc_tier3_low_reputability.txt",
        "unannounced_ranges_ipv4.txt",
        "ultimate_vpn_ipv4.txt",
        "tor_exit_nodes_ipv4.txt",
        "good_bots_ipv4.txt",
        "ai_bots_ipv4.txt",
        "icloud_private_relay_ipv4.txt",
    ):
        nets.extend(load_list_file(os.path.join(list_dir, fname)))
    return nets


def load_exclusion_index(list_dir: str) -> IntervalIndex:
    return IntervalIndex(load_exclusion_nets(list_dir))


def reapply_exclusions_file(
    path: str,
    excl_nets: list[ipaddress.IPv4Network],
    *,
    max_entries: int | None = None,
) -> tuple[int, int]:
    """Re-subtract current exclusion CIDRs from an existing residential list.

    Returns (removed_ips, final_entries). Writes atomically when at least one
    address was removed or an entry-cap trim was required, preventing pointless
    churn on clean runs while keeping capped EDL lists within max_entries even
    when carving an IP splits a collapsed subnet.
    """
    if not os.path.exists(path):
        return 0, 0
    existing = collapse_nets(load_list_file(path))
    if not existing:
        return 0, 0
    cleaned = subtract_intervals(existing, excl_nets)
    trimmed = False
    if max_entries is not None and len(cleaned) > max_entries:
        cleaned.sort(key=lambda n: (n.prefixlen, int(n.network_address)))
        cleaned = collapse_nets(cleaned[:max_entries])
        trimmed = True
    before_ips = sum(n.num_addresses for n in existing)
    after_ips = sum(n.num_addresses for n in cleaned)
    removed_ips = before_ips - after_ips
    if (removed_ips > 0 or trimmed) and cleaned:
        atomic_write_list(path, cleaned)
    return removed_ips, len(cleaned)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build residential proxy IPv4 lists.")
    parser.add_argument("out_dir", nargs="?", default="lists")
    parser.add_argument("--report-dir", default="")
    parser.add_argument(
        "--reapply-exclusions",
        action="store_true",
        help="Skip upstream downloads and only re-subtract current exclusions from existing lists",
    )
    args = parser.parse_args()

    out_full = os.path.join(args.out_dir, "residential_proxies_ipv4.txt")
    out_top100k = os.path.join(args.out_dir, "residential_proxies_top100k_ipv4.txt")

    if args.reapply_exclusions:
        excl_nets = load_exclusion_nets(args.out_dir)
        print("=== RESIDENTIAL PROXY EXCLUSION RE-APPLY (offline) ===")
        for label, p, cap in (("full", out_full, None), ("top100k", out_top100k, EDL_CAP)):
            removed_ips, final_cnt = reapply_exclusions_file(p, excl_nets, max_entries=cap)
            print(f"  {label:8}: removed {removed_ips:,} newly excluded IP(s) -> {final_cnt:,} entries")
        return

    exclusions = load_exclusion_index(args.out_dir)
    statuses: list[SourceStatus] = []

    raw_counts: dict[str, int] = {}
    kept_counts: dict[str, int] = {}
    per_source: dict[str, set[int]] = {}
    priority_ips: set[int] = set()  # Monosans + IPLocate + Proxifly (live-verified within 5m-60m)
    avastel_ips: set[int] = set()
    dropped_dc_or_vpn = 0
    dropped_asn_kw = 0

    def try_add(ip_str: str, target: set[int], asn_org: str = "", src_set: set[int] | None = None) -> bool:
        nonlocal dropped_dc_or_vpn, dropped_asn_kw
        if ":" in ip_str:
            return False
        try:
            ip_int = int(ipaddress.IPv4Address(ip_str))
        except ValueError:
            return False
        if exclusions.contains_int(ip_int):
            dropped_dc_or_vpn += 1
            return False
        if asn_org and HOSTING_ASN_REGEX.search(asn_org):
            dropped_asn_kw += 1
            return False
        target.add(ip_int)
        if src_set is not None:
            src_set.add(ip_int)
        return True

    # 1. antoinevastel/avastel-bot-ips-lists (1-day live proxy bot IPs)
    url = "https://raw.githubusercontent.com/antoinevastel/avastel-bot-ips-lists/master/avastel-proxy-bot-ips-1day.txt"
    try:
        txt = curl_get(url, timeout=90)
        r_cnt = k_cnt = 0
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("ip_address"):
                continue
            parts = s.split(";", 1)
            ip_s = parts[0].strip()
            org = parts[1].strip() if len(parts) > 1 else ""
            r_cnt += 1
            if try_add(ip_s, avastel_ips, org):
                k_cnt += 1
        if r_cnt == 0 or not avastel_ips:
            raise RuntimeError("0 valid IPv4 entries parsed from Avastel_1day_proxy_bots")
        raw_counts["Avastel_1day_proxy_bots"] = r_cnt
        kept_counts["Avastel_1day_proxy_bots"] = k_cnt
        per_source["Avastel_1day_proxy_bots"] = avastel_ips
        statuses.append(SourceStatus(name="Avastel_1day_proxy_bots", url=url, ok=True, raw_entries=r_cnt))
    except Exception as e:
        statuses.append(SourceStatus(name="Avastel_1day_proxy_bots", url=url, ok=False, error=str(e)))
        print(f"[WARN] Avastel failed: {e}", file=sys.stderr)

    # 2. monosans/proxy-list (hourly verified, JSON with exit_ip & ASN)
    url = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json"
    try:
        data = json.loads(curl_get(url, timeout=60))
        r_cnt = k_cnt = 0
        mono_ips: set[int] = set()
        for row in data:
            org = (row.get("asn") or {}).get("autonomous_system_organization") or ""
            for key in ("exit_ip", "host"):
                ip_s = row.get(key)
                if ip_s:
                    r_cnt += 1
                    if try_add(ip_s, priority_ips, org, src_set=mono_ips):
                        k_cnt += 1
        if r_cnt == 0 or not mono_ips:
            raise RuntimeError("0 valid IPv4 entries parsed from Monosans_hourly_proxies")
        raw_counts["Monosans_hourly_proxies"] = r_cnt
        kept_counts["Monosans_hourly_proxies"] = k_cnt
        per_source["Monosans_hourly_proxies"] = mono_ips
        statuses.append(SourceStatus(name="Monosans_hourly_proxies", url=url, ok=True, raw_entries=r_cnt))
    except Exception as e:
        statuses.append(SourceStatus(name="Monosans_hourly_proxies", url=url, ok=False, error=str(e)))
        print(f"[WARN] Monosans failed: {e}", file=sys.stderr)

    # 3. iplocate/free-proxy-list (30-min verified anonymizing proxies)
    url = "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/all-proxies.txt"
    try:
        txt = curl_get(url, timeout=60)
        r_cnt = k_cnt = 0
        ipl_ips: set[int] = set()
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if "://" in s:
                s = s.split("://", 1)[1]
            ip_s = s.split(":", 1)[0]
            r_cnt += 1
            if try_add(ip_s, priority_ips, src_set=ipl_ips):
                k_cnt += 1
        if r_cnt == 0 or not ipl_ips:
            raise RuntimeError("0 valid IPv4 entries parsed from IPLocate_30m_proxies")
        raw_counts["IPLocate_30m_proxies"] = r_cnt
        kept_counts["IPLocate_30m_proxies"] = k_cnt
        per_source["IPLocate_30m_proxies"] = ipl_ips
        statuses.append(SourceStatus(name="IPLocate_30m_proxies", url=url, ok=True, raw_entries=r_cnt))
    except Exception as e:
        statuses.append(SourceStatus(name="IPLocate_30m_proxies", url=url, ok=False, error=str(e)))
        print(f"[WARN] IPLocate failed: {e}", file=sys.stderr)

    # 4. proxifly/free-proxy-list (5-min verified HTTP/HTTPS/SOCKS4/SOCKS5 proxies; GPL-3.0)
    url = "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/all/data.txt"
    try:
        txt = curl_get(url, timeout=60)
        r_cnt = k_cnt = 0
        pfx_ips: set[int] = set()
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if "://" in s:
                s = s.split("://", 1)[1]
            ip_s = s.split(":", 1)[0]
            r_cnt += 1
            if try_add(ip_s, priority_ips, src_set=pfx_ips):
                k_cnt += 1
        if r_cnt == 0 or not pfx_ips:
            raise RuntimeError("0 valid IPv4 entries parsed from Proxifly_5m_proxies")
        raw_counts["Proxifly_5m_proxies"] = r_cnt
        kept_counts["Proxifly_5m_proxies"] = k_cnt
        per_source["Proxifly_5m_proxies"] = pfx_ips
        statuses.append(SourceStatus(name="Proxifly_5m_proxies", url=url, ok=True, raw_entries=r_cnt))
    except Exception as e:
        statuses.append(SourceStatus(name="Proxifly_5m_proxies", url=url, ok=False, error=str(e)))
        print(f"[WARN] Proxifly failed: {e}", file=sys.stderr)

    all_ips = priority_ips | avastel_ips
    if not all_ips:
        raise RuntimeError("Refusing to write empty residential_proxies_ipv4.txt: all sources failed")

    collapsed = collapse_int_ips(all_ips)

    # Build EDL-cap-safe top-100k subset before writing either file so a failure
    # never leaves out_full and out_top100k out of sync.
    if len(collapsed) <= EDL_CAP:
        top100k = collapsed
    else:
        prio_collapsed = collapse_int_ips(priority_ips)
        rem_collapsed = collapse_int_ips(avastel_ips - priority_ips)
        rem_collapsed.sort(key=lambda n: (n.prefixlen, int(n.network_address)))
        budget = max(0, EDL_CAP - len(prio_collapsed))
        top100k = sorted(collapse_nets(prio_collapsed + rem_collapsed[:budget]), key=lambda n: (n.prefixlen, int(n.network_address)))
        if len(top100k) > EDL_CAP:
            top100k = sorted(top100k[:EDL_CAP], key=lambda n: (int(n.network_address), n.prefixlen))
        else:
            top100k = collapse_nets(top100k)
    atomic_write_list(out_full, collapsed)
    atomic_write_list(out_top100k, top100k)

    total_ips = len(all_ips)
    print("=== RESIDENTIAL PROXY SOURCES ===")
    for k in raw_counts:
        print(f"  {k:26}: {raw_counts[k]:7,} raw -> {kept_counts[k]:7,} residential kept")

    print("\n=== FILTERING AUDIT ===")
    print(f"  Dropped (DC/VPN/Tor/Bogon): {dropped_dc_or_vpn:,}")
    print(f"  Dropped (Hosting ASN kw):   {dropped_asn_kw:,}")
    print(f"  Final unique IPv4s:         {total_ips:,} ({total_ips / TOTAL_IPV4 * 100:.4f}% of IPv4)")
    print(f"  Collapsed CIDR entries:     {len(collapsed):,} ({(1 - len(collapsed) / total_ips) * 100:.1f}% reduction)")
    print(f"  EDL-safe top100k entries:   {len(top100k):,} ({sum(n.num_addresses for n in top100k):,} IPs)")
    print(f"  Full file size:             {os.path.getsize(out_full) / (1024 * 1024):.2f} MB")

    annotate_int_source_overlap(statuses, per_source)
    if args.report_dir:
        save_source_report(args.report_dir, "residential_proxies", statuses)
        os.makedirs(args.report_dir, exist_ok=True)
        src_dump = {
            name: [str(n) for n in collapse_int_ips(ip_set)]
            for name, ip_set in per_source.items()
        }
        src_path = os.path.join(args.report_dir, "residential_sources.json")
        with open(src_path, "w", encoding="utf-8") as sf:
            json.dump({"sources": src_dump, "raw_counts": raw_counts, "kept_counts": kept_counts}, sf)


if __name__ == "__main__":
    main()
