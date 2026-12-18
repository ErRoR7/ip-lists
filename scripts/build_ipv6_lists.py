#!/usr/bin/env python3
"""
scripts/build_ipv6_lists.py
Builds 8 high-value, pre-collapsed, zero-bogon IPv6 lists into <out_dir>/ipv6/:
  1. dc_tier1_high_credibility_ipv6.txt
  2. dc_tier3_low_reputability_ipv6.txt (Spamhaus DROP v6)
  3. good_bots_ipv6.txt
  4. ai_bots_ipv6.txt
  5. icloud_private_relay_ipv6.txt
  6. tor_exit_nodes_ipv6.txt
  7. ultimate_vpn_ipv6.txt
  8. internet_scanners_ipv6.txt
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS_V6,
    CLOUDFLARE_WARP_V6,
    CORE_DNS_V6,
    SourceStatus,
    atomic_write_list,
    curl_get,
    filter_max_prefix_v6,
    parse_v6,
    save_source_report,
    subtract_intervals_v6,
)


def parse_json_prefixes_v6(raw: str) -> list[ipaddress.IPv6Network]:
    data = json.loads(raw)
    nets: list[ipaddress.IPv6Network] = []
    for p in data.get("prefixes", []):
        if isinstance(p, str):
            c = p
        elif isinstance(p, dict):
            c = p.get("ipv6Prefix") or p.get("ipv6_prefix") or p.get("cidr")
        else:
            c = None
        if c and ":" in c:
            try:
                nets.append(ipaddress.IPv6Network(c, strict=False))
            except ValueError:
                pass
    for p in data.get("ipv6_prefixes", []):
        if isinstance(p, dict) and p.get("ipv6_prefix"):
            try:
                nets.append(ipaddress.IPv6Network(p["ipv6_prefix"], strict=False))
            except ValueError:
                pass
    for p in data.get("ips", []):
        c = p if isinstance(p, str) else (p.get("ip_address") if isinstance(p, dict) else None)
        if c and ":" in c:
            try:
                nets.append(ipaddress.IPv6Network(c, strict=False))
            except ValueError:
                pass
    return nets


def build_tier1_v6(statuses: list[SourceStatus]) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = list(CORE_DNS_V6)

    for name, url in [
        ("AWS_official_v6", "https://ip-ranges.amazonaws.com/ip-ranges.json"),
        ("Google_services_v6", "https://www.gstatic.com/ipranges/goog.json"),
        ("Google_GCP_v6", "https://www.gstatic.com/ipranges/cloud.json"),
    ]:
        try:
            s_nets = parse_json_prefixes_v6(curl_get(url))
            nets.extend(s_nets)
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
            print(f"[WARN] {name} failed: {e}", file=sys.stderr)

    # Cloudflare IPv6
    url = "https://www.cloudflare.com/ips-v6"
    try:
        s_nets = parse_v6(curl_get(url))
        nets.extend(s_nets)
        statuses.append(SourceStatus(name="Cloudflare_CDN_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="Cloudflare_CDN_v6", url=url, ok=False, error=str(e)))

    # Fastly IPv6
    url = "https://api.fastly.com/public-ip-list"
    try:
        f_json = json.loads(curl_get(url))
        s_nets = [ipaddress.IPv6Network(c, strict=False) for c in f_json.get("ipv6_addresses", []) if ":" in c]
        nets.extend(s_nets)
        statuses.append(SourceStatus(name="Fastly_CDN_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="Fastly_CDN_v6", url=url, ok=False, error=str(e)))

    # GitHub IPv6
    url = "https://api.github.com/meta"
    try:
        gh_json = json.loads(curl_get(url))
        s_nets = []
        for k in ("hooks", "web", "api", "git", "packages", "pages", "actions"):
            for c in gh_json.get(k, []):
                if ":" in c:
                    try:
                        s_nets.append(ipaddress.IPv6Network(c, strict=False))
                    except ValueError:
                        pass
        nets.extend(s_nets)
        statuses.append(SourceStatus(name="GitHub_official_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="GitHub_official_v6", url=url, ok=False, error=str(e)))

    return subtract_intervals_v6(nets, BOGONS_V6)


def build_tier3_v6(
    tier1_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv6Network]:
    url = "https://www.spamhaus.org/drop/drop_v6.json"
    nets: list[ipaddress.IPv6Network] = []
    try:
        for line in curl_get(url).splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if "cidr" in obj and ":" in obj["cidr"]:
                nets.append(ipaddress.IPv6Network(obj["cidr"], strict=False))
        statuses.append(SourceStatus(name="Spamhaus_DROP_v6", url=url, ok=True, raw_entries=len(nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="Spamhaus_DROP_v6", url=url, ok=False, error=str(e)))
        print(f"[WARN] Spamhaus_DROP_v6 failed: {e}", file=sys.stderr)
    nets, _ = filter_max_prefix_v6(nets, min_prefixlen=24, label="dc_tier3_low_reputability_ipv6")
    return subtract_intervals_v6(nets, BOGONS_V6 + tier1_v6)


def build_good_bots_v6(statuses: list[SourceStatus]) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = []
    for name, url in [
        ("Googlebot_v6", "https://developers.google.com/static/search/apis/ipranges/googlebot.json"),
        ("Google_Special_v6", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json"),
        ("Google_UTF_v6", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json"),
        ("Bingbot_v6", "https://www.bing.com/toolbox/bingbot.json"),
        ("Applebot_v6", "https://search.developer.apple.com/applebot.json"),
        ("Ahrefs_v6", "https://api.ahrefs.com/v3/public/crawler-ip-ranges"),
    ]:
        try:
            s_nets = parse_json_prefixes_v6(curl_get(url))
            nets.extend(s_nets)
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))

    url = "https://uptimerobot.com/inc/files/ips/IPv6.txt"
    try:
        s_nets = parse_v6(curl_get(url))
        nets.extend(s_nets)
        statuses.append(SourceStatus(name="UptimeRobot_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="UptimeRobot_v6", url=url, ok=False, error=str(e)))

    return subtract_intervals_v6(nets, BOGONS_V6)


def build_ai_bots_v6(
    good_bots_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = []
    for name, url in [
        ("OpenAI_GPTBot_v6", "https://openai.com/gptbot.json"),
        ("OpenAI_SearchBot_v6", "https://openai.com/searchbot.json"),
        ("OpenAI_ChatGPT_v6", "https://openai.com/chatgpt-user.json"),
        ("Anthropic_ClaudeBot_v6", "https://claude.com/crawling/bots.json"),
        ("PerplexityBot_v6", "https://www.perplexity.ai/perplexitybot.json"),
    ]:
        try:
            s_nets = parse_json_prefixes_v6(curl_get(url))
            nets.extend(s_nets)
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
    return subtract_intervals_v6(nets, BOGONS_V6 + good_bots_v6)


def build_private_relay_v6(statuses: list[SourceStatus]) -> list[ipaddress.IPv6Network]:
    url = "https://mask-api.icloud.com/egress-ip-ranges.csv"
    try:
        nets = parse_v6(curl_get(url, timeout=45), sep=",")
        statuses.append(SourceStatus(name="Apple_iCloud_Private_Relay_v6", url=url, ok=True, raw_entries=len(nets)))
        return subtract_intervals_v6(nets, BOGONS_V6)
    except Exception as e:
        statuses.append(SourceStatus(name="Apple_iCloud_Private_Relay_v6", url=url, ok=False, error=str(e)))
        return []


def build_tor_v6(statuses: list[SourceStatus]) -> list[ipaddress.IPv6Network]:
    url = "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst"
    try:
        nets = parse_v6(curl_get(url, timeout=25))
        statuses.append(SourceStatus(name="SecOps_tor_exit_nodes_v6", url=url, ok=True, raw_entries=len(nets)))
        return subtract_intervals_v6(nets, BOGONS_V6 + CORE_DNS_V6)
    except Exception as e:
        statuses.append(SourceStatus(name="SecOps_tor_exit_nodes_v6", url=url, ok=False, error=str(e)))
        return []


def build_vpn_v6(
    tier1_v6: list[ipaddress.IPv6Network],
    tor_v6: list[ipaddress.IPv6Network],
    good_bots_v6: list[ipaddress.IPv6Network],
    ai_bots_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = list(CLOUDFLARE_WARP_V6)

    url = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt"
    try:
        s_nets = parse_v6(curl_get(url))
        s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=28, label="X4BNet_vpn_v6")
        nets.extend(s_nets)
        statuses.append(SourceStatus(name="X4BNet_vpn_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="X4BNet_vpn_v6", url=url, ok=False, error=str(e)))

    url = "https://api.mullvad.net/www/relays/all/"
    try:
        d = json.loads(curl_get(url))
        s_nets = []
        for r in d:
            ip6 = r.get("ipv6_addr_in")
            if ip6 and ":" in ip6:
                try:
                    s_nets.append(ipaddress.IPv6Network(f"{ip6}/128"))
                except ValueError:
                    pass
        nets.extend(s_nets)
        statuses.append(SourceStatus(name="Live_Mullvad_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_Mullvad_v6", url=url, ok=False, error=str(e)))

    hard_excl = subtract_intervals_v6(
        BOGONS_V6 + tier1_v6 + tor_v6 + good_bots_v6 + ai_bots_v6,
        CLOUDFLARE_WARP_V6,
    )
    return subtract_intervals_v6(nets, hard_excl)


def build_scanners_v6(
    good_bots_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv6Network]:
    url = "https://raw.githubusercontent.com/OpenFilters/internet-scanners/main/cidr/scanners_v6.txt"
    try:
        nets = parse_v6(curl_get(url, timeout=45))
        nets, _ = filter_max_prefix_v6(nets, min_prefixlen=28, label="OpenFilters_scanners_v6")
        statuses.append(SourceStatus(name="OpenFilters_scanners_v6", url=url, ok=True, raw_entries=len(nets)))
        return subtract_intervals_v6(nets, BOGONS_V6 + CORE_DNS_V6 + good_bots_v6)
    except Exception as e:
        statuses.append(SourceStatus(name="OpenFilters_scanners_v6", url=url, ok=False, error=str(e)))
        return []


def main() -> None:
    parser = argparse.ArgumentParser(description="Build 8 high-value IPv6 lists.")
    parser.add_argument("out_dir", nargs="?", default="lists")
    parser.add_argument("--report-dir", default="")
    args = parser.parse_args()

    v6_dir = os.path.join(args.out_dir, "ipv6")
    os.makedirs(v6_dir, exist_ok=True)
    statuses: list[SourceStatus] = []

    tier1_v6 = build_tier1_v6(statuses)
    tier3_v6 = build_tier3_v6(tier1_v6, statuses)
    good_bots_v6 = build_good_bots_v6(statuses)
    ai_bots_v6 = build_ai_bots_v6(good_bots_v6, statuses)
    private_relay_v6 = build_private_relay_v6(statuses)
    tor_v6 = build_tor_v6(statuses)
    vpn_v6 = build_vpn_v6(tier1_v6, tor_v6, good_bots_v6, ai_bots_v6, statuses)
    scanners_v6 = build_scanners_v6(good_bots_v6, statuses)

    outputs = [
        ("dc_tier1_high_credibility_ipv6.txt", tier1_v6),
        ("dc_tier3_low_reputability_ipv6.txt", tier3_v6),
        ("good_bots_ipv6.txt", good_bots_v6),
        ("ai_bots_ipv6.txt", ai_bots_v6),
        ("icloud_private_relay_ipv6.txt", private_relay_v6),
        ("tor_exit_nodes_ipv6.txt", tor_v6),
        ("ultimate_vpn_ipv6.txt", vpn_v6),
        ("internet_scanners_ipv6.txt", scanners_v6),
    ]

    print("=== IPv6 LISTS SUMMARY ===")
    for fname, nets in outputs:
        if not nets:
            print(f"  [SKIP] {fname}: 0 entries fetched", file=sys.stderr)
            continue
        path = os.path.join(v6_dir, fname)
        atomic_write_list(path, nets)
        print(f"  {fname:38} entries={len(nets):6,} ({os.path.getsize(path) / 1024:,.1f} KB)")

    if args.report_dir:
        save_source_report(args.report_dir, "ipv6_lists", statuses)


if __name__ == "__main__":
    main()
