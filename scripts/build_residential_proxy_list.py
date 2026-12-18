#!/usr/bin/env python3
"""
build_residential_proxy_list.py
Builds a pre-collapsed, pure-IPv4 residential & mobile proxy IP list by
aggregating fresh live-verified proxy feeds and strictly subtracting all known
datacenter, cloud, VPN, Tor, and bogon ranges.

Sources:
  1. antoinevastel/avastel-bot-ips-lists (avastel-proxy-bot-ips-1day.txt —
     500k verified proxy bot IPs observed in the last 24h, with ASN metadata)
  2. monosans/proxy-list (proxies.json — hourly live-verified proxies, both
     host and exit_ip, with ASN metadata)
  3. iplocate/free-proxy-list (all-proxies.txt — validated every 30 min)

Residential Isolation Guardrails:
  - Strictly subtracts Tier 1/2/3 Datacenters, Pure-VPN list, Tor Exits,
    and all IANA bogons/RFC1918/224.0.0.0/3.
  - Drops any entry whose ASN organization name matches hosting/cloud/datacenter
    keywords (catches unmapped hosting ASNs).
  - Outputs 100% collapsed, strictly sorted, pure IPv4 CIDRs (no comments).

Operational Warning:
  Residential proxy IPs belong to consumer/mobile ISPs (DHCP / CGNAT) and
  rotate rapidly (hours to days). Use for short-TTL WAF friction, login
  step-up/CAPTCHA, SIEM risk scoring, or high-frequency (<= 24h) EDL refresh—
  not long-lived static deny rules.
"""

import bisect
import ipaddress
import json
import os
import random
import re
import subprocess
import sys

UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)
TOTAL_IPV4 = 2**32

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
    ipaddress.IPv4Network("224.0.0.0/3"),
]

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


def curl_get(url: str, timeout: int = 60) -> str:
    cmd = ["curl", "-fsSL", "--retry", "3", "-A", UA, url]
    return subprocess.check_output(cmd, timeout=timeout).decode("utf-8", errors="replace")


def load_exclusion_intervals(list_dir: str) -> tuple[list[int], list[int]]:
    nets: list[ipaddress.IPv4Network] = list(BOGONS)
    for fname in (
        "dc_tier1_high_credibility.txt",
        "dc_tier2_medium_questionable.txt",
        "dc_tier3_low_reputability.txt",
        "ultimate_vpn_ipv4.txt",
        "tor_exit_nodes_ipv4.txt",
    ):
        fpath = os.path.join(list_dir, fname)
        if os.path.exists(fpath):
            with open(fpath, encoding="utf-8") as f:
                for line in f:
                    s = line.strip()
                    if s and ":" not in s:
                        nets.append(ipaddress.IPv4Network(s, strict=False))
    collapsed = list(ipaddress.collapse_addresses(nets))
    return (
        [int(n.network_address) for n in collapsed],
        [int(n.broadcast_address) for n in collapsed],
    )


def in_intervals(ip_int: int, starts: list[int], ends: list[int]) -> bool:
    i = bisect.bisect_right(starts, ip_int) - 1
    return i >= 0 and starts[i] <= ip_int <= ends[i]


def main() -> None:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "."
    out_path = os.path.join(out_dir, "residential_proxies_ipv4.txt")

    ex_starts, ex_ends = load_exclusion_intervals(out_dir)

    raw_counts: dict[str, int] = {}
    kept_counts: dict[str, int] = {}
    res_ips: set[int] = set()
    dropped_dc_or_vpn = 0
    dropped_asn_kw = 0

    def try_add(ip_str: str, asn_org: str = "") -> bool:
        nonlocal dropped_dc_or_vpn, dropped_asn_kw
        if ":" in ip_str:
            return False
        try:
            ip_int = int(ipaddress.IPv4Address(ip_str))
        except Exception:
            return False
        if in_intervals(ip_int, ex_starts, ex_ends):
            dropped_dc_or_vpn += 1
            return False
        if asn_org and HOSTING_ASN_REGEX.search(asn_org):
            dropped_asn_kw += 1
            return False
        res_ips.add(ip_int)
        return True

    # 1. antoinevastel/avastel-bot-ips-lists (1-day live proxy bot IPs)
    try:
        txt = curl_get(
            "https://raw.githubusercontent.com/antoinevastel/avastel-bot-ips-lists/master/avastel-proxy-bot-ips-1day.txt",
            timeout=90,
        )
        r_cnt = k_cnt = 0
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("ip_address"):
                continue
            parts = s.split(";", 1)
            ip_s = parts[0].strip()
            org = parts[1].strip() if len(parts) > 1 else ""
            r_cnt += 1
            if try_add(ip_s, org):
                k_cnt += 1
        raw_counts["Avastel_1day_proxy_bots"] = r_cnt
        kept_counts["Avastel_1day_proxy_bots"] = k_cnt
    except Exception as e:
        print(f"[WARN] Avastel failed: {e}", file=sys.stderr)

    # 2. monosans/proxy-list (hourly verified, JSON with exit_ip & ASN)
    try:
        data = json.loads(
            curl_get("https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json")
        )
        r_cnt = k_cnt = 0
        for row in data:
            org = (row.get("asn") or {}).get("autonomous_system_organization") or ""
            for key in ("exit_ip", "host"):
                ip_s = row.get(key)
                if ip_s:
                    r_cnt += 1
                    if try_add(ip_s, org):
                        k_cnt += 1
        raw_counts["Monosans_hourly_proxies"] = r_cnt
        kept_counts["Monosans_hourly_proxies"] = k_cnt
    except Exception as e:
        print(f"[WARN] Monosans failed: {e}", file=sys.stderr)

    # 3. iplocate/free-proxy-list (30-min verified anonymizing proxies)
    try:
        txt = curl_get(
            "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/all-proxies.txt"
        )
        r_cnt = k_cnt = 0
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            # Format: proto://ip:port
            if "://" in s:
                s = s.split("://", 1)[1]
            ip_s = s.split(":", 1)[0]
            r_cnt += 1
            if try_add(ip_s):
                k_cnt += 1
        raw_counts["IPLocate_30m_proxies"] = r_cnt
        kept_counts["IPLocate_30m_proxies"] = k_cnt
    except Exception as e:
        print(f"[WARN] IPLocate failed: {e}", file=sys.stderr)

    sorted_ints = sorted(res_ips)
    # Collapse contiguous integer runs into minimal CIDRs cleanly & fast
    collapsed: list[ipaddress.IPv4Network] = []
    if sorted_ints:
        run_start = run_prev = sorted_ints[0]
        for v in sorted_ints[1:]:
            if v == run_prev + 1:
                run_prev = v
            else:
                collapsed.extend(
                    ipaddress.summarize_address_range(
                        ipaddress.IPv4Address(run_start),
                        ipaddress.IPv4Address(run_prev),
                    )
                )
                run_start = run_prev = v
        collapsed.extend(
            ipaddress.summarize_address_range(
                ipaddress.IPv4Address(run_start),
                ipaddress.IPv4Address(run_prev),
            )
        )

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        for n in collapsed:
            f.write(f"{n}\n")

    total_ips = len(sorted_ints)
    print("=== RESIDENTIAL PROXY SOURCES ===")
    for k in raw_counts:
        print(f"  {k:26}: {raw_counts[k]:7,} raw -> {kept_counts[k]:7,} residential kept")

    print("\n=== FILTERING AUDIT ===")
    print(f"  Dropped (DC/VPN/Tor/Bogon): {dropped_dc_or_vpn:,}")
    print(f"  Dropped (Hosting ASN kw):   {dropped_asn_kw:,}")
    print(f"  Final unique IPv4s:         {total_ips:,} ({total_ips / TOTAL_IPV4 * 100:.4f}% of IPv4)")
    print(f"  Collapsed CIDR entries:     {len(collapsed):,} ({(1 - len(collapsed)/total_ips)*100:.1f}% reduction vs raw /32s)")
    print(f"  File size:                  {os.path.getsize(out_path) / (1024*1024):.2f} MB")

    # Independent Purity Audit via ip-api.com batch on 30 random IPs!
    rng = random.Random(42)
    sample_ips = [str(ipaddress.IPv4Address(v)) for v in rng.sample(sorted_ints, min(30, total_ips))]
    try:
        req_body = json.dumps(
            [{"query": ip, "fields": "query,isp,org,as,mobile,proxy,hosting,countryCode"} for ip in sample_ips]
        )
        resp = subprocess.check_output(
            ["curl", "-fsSL", "-A", UA, "-H", "Content-Type: application/json", "-d", req_body, "http://ip-api.com/batch"],
            timeout=20,
        ).decode("utf-8")
        rows = json.loads(resp)
        hosting_n = sum(1 for r in rows if r.get("hosting"))
        mobile_n = sum(1 for r in rows if r.get("mobile"))
        proxy_n = sum(1 for r in rows if r.get("proxy"))
        eyeball_n = len(rows) - hosting_n
        print(f"\n=== 30-IP RANDOM PURITY AUDIT (via ip-api.com) ===")
        print(f"  Non-hosting (Residential/Mobile ISP): {eyeball_n}/{len(rows)} ({eyeball_n/len(rows)*100:.1f}%)")
        print(f"  Flagged Mobile carrier:               {mobile_n}/{len(rows)} ({mobile_n/len(rows)*100:.1f}%)")
        print(f"  Flagged Hosting (residual):           {hosting_n}/{len(rows)} ({hosting_n/len(rows)*100:.1f}%)")
        print(f"  Flagged Proxy by ip-api:              {proxy_n}/{len(rows)} ({proxy_n/len(rows)*100:.1f}%)")
        print("  Sample residential hits:")
        for r in [x for x in rows if not x.get("hosting")][:5]:
            print(f"    {r['query']:15} | {r.get('countryCode','?'):2} | mobile={str(r.get('mobile')):5} | {r.get('isp','?')}")
    except Exception as e:
        print(f"[WARN] Purity audit err: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()
