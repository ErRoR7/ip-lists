#!/usr/bin/env python3
"""
build_datacenter_tiers.py
Builds three mutually exclusive, pre-collapsed, firewall/EDL-ready IPv4
datacenter lists segmented by credibility and risk:

  - dc_tier1_high_credibility.txt:
      Critical internet infrastructure & Tier-1 hyperscalers/CDNs
      (AWS, Microsoft Azure, Google/GCP, Oracle Cloud, Cloudflare, Fastly,
      Akamai core CDN, GitHub, Apple 17/8, major Public DNS).
      Use for allowlisting / SIEM tagging — do NOT block.

  - dc_tier3_low_reputability.txt:
      High-risk / bulletproof / cybercrime-controlled netblocks
      (Spamhaus DROP v4 + FireHOL Level 1 global/routable entries only,
      with all IANA bogons/multicast/reserved and Tier 1 strictly subtracted).
      Safe to block on sight.

  - dc_tier2_medium_questionable.txt:
      General, budget VPS, bare-metal, and questionable hosting datacenters
      (X4BNet/datacenter + NazgulCoder/IPLists minus Tier 1, Tier 3, and bogons).
      Candidate for inbound blacklisting, WAF challenge, or bot friction.

Guarantees:
  - 0% overlap between Tier 1, Tier 2, and Tier 3.
  - 0% internal CIDR bloat (maximally collapsed, strictly sorted).
  - 0 RFC1918 / CGNAT / multicast / reserved / bogon ranges (including 224.0.0.0/3).
  - Pure IPv4 CIDR format (no comments/blank lines) for direct EDL/firewall import.
"""

import csv
import io
import ipaddress
import json
import os
import subprocess
import sys

UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)
TOTAL_IPV4 = 2**32

# Explicit IANA bogon / non-routable / multicast / reserved ranges
BOGONS = [
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/3"),  # Multicast (224/4) + Class E Reserved (240/4)
]

# Major Akamai CDN core allocations (critical infrastructure)
AKAMAI_CORE = [
    ipaddress.IPv4Network("2.16.0.0/13"),
    ipaddress.IPv4Network("23.0.0.0/12"),
    ipaddress.IPv4Network("23.32.0.0/11"),
    ipaddress.IPv4Network("23.192.0.0/11"),
    ipaddress.IPv4Network("104.64.0.0/10"),
    ipaddress.IPv4Network("184.24.0.0/13"),
    ipaddress.IPv4Network("184.50.0.0/15"),
    ipaddress.IPv4Network("184.84.0.0/14"),
]


def curl_get(url: str, timeout: int = 35) -> str:
    cmd = ["curl", "-fsSL", "--retry", "3", "-A", UA, url]
    return subprocess.check_output(cmd, timeout=timeout).decode("utf-8", errors="replace")


def parse_v4(text: str) -> list[ipaddress.IPv4Network]:
    nets = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        s = s.split()[0]
        if ":" in s:
            continue
        try:
            nets.append(ipaddress.IPv4Network(s, strict=False))
        except Exception:
            pass
    return nets


def subtract_intervals(
    base_nets: list[ipaddress.IPv4Network],
    exclude_nets: list[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    base = list(ipaddress.collapse_addresses(base_nets))
    excl = list(ipaddress.collapse_addresses(exclude_nets))
    if not excl:
        return base

    e_int = [(int(n.network_address), int(n.broadcast_address)) for n in excl]
    result = []
    j = 0
    for b in base:
        b_lo, b_hi = int(b.network_address), int(b.broadcast_address)
        while j < len(e_int) and e_int[j][1] < b_lo:
            j += 1
        cur_lo = b_lo
        k = j
        while k < len(e_int) and e_int[k][0] <= b_hi:
            e_lo, e_hi = e_int[k]
            if e_lo > cur_lo:
                result.extend(
                    ipaddress.summarize_address_range(
                        ipaddress.IPv4Address(cur_lo),
                        ipaddress.IPv4Address(e_lo - 1),
                    )
                )
            cur_lo = max(cur_lo, e_hi + 1)
            if cur_lo > b_hi:
                break
            k += 1
        if cur_lo <= b_hi:
            result.extend(
                ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(cur_lo),
                    ipaddress.IPv4Address(b_hi),
                )
            )
    return list(ipaddress.collapse_addresses(result))


def overlap_count(
    a_nets: list[ipaddress.IPv4Network],
    b_nets: list[ipaddress.IPv4Network],
) -> int:
    a_int = [(int(n.network_address), int(n.broadcast_address)) for n in a_nets]
    b_int = [(int(n.network_address), int(n.broadcast_address)) for n in b_nets]
    i = j = ov = 0
    while i < len(a_int) and j < len(b_int):
        lo = max(a_int[i][0], b_int[j][0])
        hi = min(a_int[i][1], b_int[j][1])
        if lo <= hi:
            ov += hi - lo + 1
        if a_int[i][1] < b_int[j][1]:
            i += 1
        else:
            j += 1
    return ov


def build_tier1() -> list[ipaddress.IPv4Network]:
    """Tier 1: Critical Infrastructure, Hyperscalers & Major CDNs."""
    nets: list[ipaddress.IPv4Network] = [
        ipaddress.IPv4Network("17.0.0.0/8"),         # Apple
        ipaddress.IPv4Network("1.1.1.1/32"),         # Cloudflare DNS
        ipaddress.IPv4Network("1.0.0.1/32"),
        ipaddress.IPv4Network("8.8.8.8/32"),         # Google DNS
        ipaddress.IPv4Network("8.8.4.4/32"),
        ipaddress.IPv4Network("9.9.9.9/32"),         # Quad9
        ipaddress.IPv4Network("149.112.112.112/32"),
        ipaddress.IPv4Network("208.67.222.222/32"),  # OpenDNS
        ipaddress.IPv4Network("208.67.220.220/32"),
        ipaddress.IPv4Network("76.76.2.0/24"),       # Control D
        ipaddress.IPv4Network("45.90.28.0/24"),      # NextDNS
        ipaddress.IPv4Network("45.90.30.0/24"),
        *AKAMAI_CORE,
    ]

    # Azure, AWS, GCP, Cloudflare from jhassine/server-ip-addresses
    jh_csv = curl_get(
        "https://raw.githubusercontent.com/jhassine/server-ip-addresses/master/data/datacenters.csv"
    )
    for row in csv.DictReader(io.StringIO(jh_csv)):
        c = (row.get("cidr") or "").strip()
        if c and ":" not in c:
            nets.append(ipaddress.IPv4Network(c, strict=False))

    # Official AWS
    aws = json.loads(curl_get("https://ip-ranges.amazonaws.com/ip-ranges.json"))
    for p in aws.get("prefixes", []):
        if "ip_prefix" in p:
            nets.append(ipaddress.IPv4Network(p["ip_prefix"], strict=False))

    # Official Google (services + GCP)
    for url in (
        "https://www.gstatic.com/ipranges/goog.json",
        "https://www.gstatic.com/ipranges/cloud.json",
    ):
        g = json.loads(curl_get(url))
        for p in g.get("prefixes", []):
            if "ipv4Prefix" in p:
                nets.append(ipaddress.IPv4Network(p["ipv4Prefix"], strict=False))

    # Official Oracle Cloud (OCI)
    try:
        oci = json.loads(
            curl_get("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json")
        )
        for reg in oci.get("regions", []):
            for c in reg.get("cidrs", []):
                cidr = c.get("cidr", "")
                if cidr and ":" not in cidr:
                    nets.append(ipaddress.IPv4Network(cidr, strict=False))
    except Exception as e:
        print(f"[WARN] Oracle Cloud fetch failed: {e}", file=sys.stderr)

    # Official Cloudflare proxy
    nets.extend(parse_v4(curl_get("https://www.cloudflare.com/ips-v4")))

    # Official Fastly CDN
    f_json = json.loads(curl_get("https://api.fastly.com/public-ip-list"))
    for c in f_json.get("addresses", []):
        if ":" not in c:
            nets.append(ipaddress.IPv4Network(c, strict=False))

    # Official GitHub
    gh_json = json.loads(curl_get("https://api.github.com/meta"))
    for k in ("hooks", "web", "api", "git", "packages", "pages", "actions"):
        for c in gh_json.get(k, []):
            if ":" not in c:
                nets.append(ipaddress.IPv4Network(c, strict=False))

    return subtract_intervals(nets, BOGONS)


def build_tier3(tier1: list[ipaddress.IPv4Network]) -> list[ipaddress.IPv4Network]:
    """Tier 3: Low Reputability / High-Risk & Bulletproof Netblocks (Block for sure)."""
    nets: list[ipaddress.IPv4Network] = []

    # Spamhaus DROP v4 (hijacked / cybercrime-controlled netblocks)
    drop_raw = curl_get("https://www.spamhaus.org/drop/drop_v4.json")
    for line in drop_raw.splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if "cidr" in obj:
            nets.append(ipaddress.IPv4Network(obj["cidr"], strict=False))

    # FireHOL Level 1 (global/routable only after explicit BOGONS subtraction)
    fh1 = curl_get(
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
    )
    nets.extend(parse_v4(fh1))

    return subtract_intervals(nets, BOGONS + tier1)


def build_tier2(
    tier1: list[ipaddress.IPv4Network],
    tier3: list[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    """Tier 2: Medium Credibility / General & Questionable Datacenters (VPS/Bare-Metal)."""
    nets: list[ipaddress.IPv4Network] = []

    nets.extend(
        parse_v4(
            curl_get(
                "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt"
            )
        )
    )
    nets.extend(
        parse_v4(
            curl_get(
                "https://raw.githubusercontent.com/NazgulCoder/IPLists/main/output/vpn-ipv4.txt"
            )
        )
    )

    return subtract_intervals(nets, BOGONS + tier1 + tier3)


def write_list(path: str, nets: list[ipaddress.IPv4Network]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for n in nets:
            f.write(f"{n}\n")


def main() -> None:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "."

    tier1 = build_tier1()
    tier3 = build_tier3(tier1)
    tier2 = build_tier2(tier1, tier3)

    paths = {
        "Tier 1 (High Credibility / Critical Infra)": (
            os.path.join(out_dir, "dc_tier1_high_credibility.txt"),
            tier1,
        ),
        "Tier 2 (Medium / Questionable Datacenters)": (
            os.path.join(out_dir, "dc_tier2_medium_questionable.txt"),
            tier2,
        ),
        "Tier 3 (Low Reputability / High-Risk Block)": (
            os.path.join(out_dir, "dc_tier3_low_reputability.txt"),
            tier3,
        ),
    }

    print("=== 3-TIER DATACENTER LISTS SUMMARY ===")
    for label, (path, nets) in paths.items():
        write_list(path, nets)
        ips = sum(n.num_addresses for n in nets)
        size_kb = os.path.getsize(path) / 1024
        largest = sorted(nets, key=lambda n: n.num_addresses, reverse=True)[:3]
        print(f"\n{label}")
        print(f"  File:         {os.path.basename(path)} ({size_kb:,.1f} KB)")
        print(f"  Entries:      {len(nets):,} (0.0% bloat)")
        print(f"  Unique IPv4s: {ips:,} ({ips / TOTAL_IPV4 * 100:.2f}% of IPv4)")
        print(f"  IPs / entry:  {ips / len(nets):,.1f}")
        print(f"  Bogon overlap:{overlap_count(nets, BOGONS):,} IPs")
        print(f"  Top 3 CIDRs:  {[(str(n), n.num_addresses) for n in largest]}")

    print("\n=== MUTUAL EXCLUSIVITY CHECK ===")
    print(f"  Tier 1 <-> Tier 2 overlap: {overlap_count(tier1, tier2):,} IPs")
    print(f"  Tier 1 <-> Tier 3 overlap: {overlap_count(tier1, tier3):,} IPs")
    print(f"  Tier 2 <-> Tier 3 overlap: {overlap_count(tier2, tier3):,} IPs")


if __name__ == "__main__":
    main()
