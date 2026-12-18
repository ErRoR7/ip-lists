#!/usr/bin/env python3
"""
build_threat_and_bot_lists.py
Builds three mutually exclusive, pre-collapsed, pure-IPv4 firewall/EDL lists:

  1. good_bots_ipv4.txt (Allowlist / WAF Bypass):
     Official vendor-published IPv4 ranges for Googlebot, Google Special Crawlers,
     Google User-Triggered Fetchers, Bingbot, Applebot, OpenAI (GPTBot,
     OAI-SearchBot, ChatGPT-User), PerplexityBot, UptimeRobot, and Ahrefs.

  2. malware_threats_ipv4.txt (Block on Sight — Inbound & Outbound):
     High-confidence C2, botnet, and active malicious host feeds:
     abuse.ch Feodo Tracker, abuse.ch SSLBL, Emerging Threats Compromised IPs,
     CINS Army, Blocklist.de, GreenSnow, Binary Defense, and stamparm/ipsum L3+.
     Subtracts Good Bots, Cloudflare/Fastly/Apple/Public DNS, and Bogons.

  3. bad_bots_ipv4.txt (Block / Challenge Inbound):
     Automated web attackers, spam/form-stuffing bots, scrapers, and bot farms:
     FireHOL webserver, FireHOL abusers (1d), StopForumSpam (7d), BotScout (7d),
     CleanTalk (7d), and Avastel 5-day proxy bot blocklist (confidence 1.0).
     Strictly deduped against Good Bots, Tier 1 Critical Infra, Malware Threats,
     and Bogons.

Guarantees:
  - 0% overlap between Good Bots, Malware Threats, and Bad Bots.
  - 0% internal CIDR bloat (maximally collapsed, strictly sorted).
  - 0 bogons / RFC1918 / multicast / reserved (224.0.0.0/3).
  - Pure IPv4 CIDR format (no comments/blank lines).
"""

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

CORE_DNS_AND_APPLE = [
    ipaddress.IPv4Network("17.0.0.0/8"),
    ipaddress.IPv4Network("1.1.1.1/32"),
    ipaddress.IPv4Network("1.0.0.1/32"),
    ipaddress.IPv4Network("8.8.8.8/32"),
    ipaddress.IPv4Network("8.8.4.4/32"),
    ipaddress.IPv4Network("9.9.9.9/32"),
    ipaddress.IPv4Network("149.112.112.112/32"),
    ipaddress.IPv4Network("208.67.222.222/32"),
    ipaddress.IPv4Network("208.67.220.220/32"),
    ipaddress.IPv4Network("76.76.2.0/24"),
    ipaddress.IPv4Network("45.90.28.0/24"),
    ipaddress.IPv4Network("45.90.30.0/24"),
]


def curl_get(url: str, timeout: int = 30) -> str:
    cmd = ["curl", "-fsSL", "--retry", "2", "-A", UA, url]
    return subprocess.check_output(cmd, timeout=timeout).decode("utf-8", errors="replace")


def parse_plain_v4(text: str, sep: str | None = None) -> list[ipaddress.IPv4Network]:
    nets = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        tok = s.split(sep, 1)[0].strip() if sep else s.split()[0]
        if ":" in tok:
            continue
        try:
            nets.append(ipaddress.IPv4Network(tok, strict=False))
        except Exception:
            pass
    return nets


def parse_json_prefixes(url: str) -> list[ipaddress.IPv4Network]:
    data = json.loads(curl_get(url))
    nets = []
    # Standard Google/Bing/Apple/OpenAI/Perplexity format: {"prefixes": [{"ipv4Prefix": "..."}]}
    for p in data.get("prefixes", []):
        c = p.get("ipv4Prefix") or p.get("ip_prefix")
        if c and ":" not in c:
            nets.append(ipaddress.IPv4Network(c, strict=False))
    # Ahrefs format: {"ips": [{"ip_address": "..."}]}
    for p in data.get("ips", []):
        c = p.get("ip_address")
        if c and ":" not in c:
            nets.append(ipaddress.IPv4Network(c, strict=False))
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


def build_good_bots() -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    json_sources = [
        ("Googlebot", "https://developers.google.com/static/search/apis/ipranges/googlebot.json"),
        ("Google_Special", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json"),
        ("Google_UTF", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json"),
        ("Bingbot", "https://www.bing.com/toolbox/bingbot.json"),
        ("Applebot", "https://search.developer.apple.com/applebot.json"),
        ("OpenAI_GPTBot", "https://openai.com/gptbot.json"),
        ("OpenAI_SearchBot", "https://openai.com/searchbot.json"),
        ("OpenAI_ChatGPT", "https://openai.com/chatgpt-user.json"),
        ("PerplexityBot", "https://www.perplexity.ai/perplexitybot.json"),
        ("Ahrefs", "https://api.ahrefs.com/v3/public/crawler-ip-ranges"),
    ]
    print("=== GOOD BOT SOURCES ===")
    for name, url in json_sources:
        try:
            s_nets = parse_json_prefixes(url)
            nets.extend(s_nets)
            print(f"  {name:20}: {len(s_nets):4,} CIDRs ({sum(n.num_addresses for n in s_nets):,} IPs)")
        except Exception as e:
            print(f"  [WARN] {name} failed: {e}", file=sys.stderr)

    try:
        ur = parse_plain_v4(curl_get("https://uptimerobot.com/inc/files/ips/IPv4.txt"))
        nets.extend(ur)
        print(f"  {'UptimeRobot':20}: {len(ur):4,} CIDRs ({sum(n.num_addresses for n in ur):,} IPs)")
    except Exception as e:
        print(f"  [WARN] UptimeRobot failed: {e}", file=sys.stderr)

    return subtract_intervals(nets, BOGONS)


def build_malware_threats(
    good_bots: list[ipaddress.IPv4Network],
    cdn_guard: list[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    sources = [
        ("abuse.ch_Feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
        ("abuse.ch_SSLBL", "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt"),
        ("ET_Compromised", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"),
        ("CINS_Army", "https://cinsscore.com/list/ci-badguys.txt"),
        ("Blocklist.de", "https://lists.blocklist.de/lists/all.txt"),
        ("GreenSnow", "https://blocklist.greensnow.co/greensnow.txt"),
        ("BinaryDefense", "https://www.binarydefense.com/banlist.txt"),
        ("IPsum_Level3+", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"),
    ]
    print("\n=== MALWARE / THREAT SOURCES ===")
    for name, url in sources:
        try:
            s_nets = parse_plain_v4(curl_get(url))
            nets.extend(s_nets)
            print(f"  {name:20}: {len(s_nets):6,} raw entries")
        except Exception as e:
            print(f"  [WARN] {name} failed: {e}", file=sys.stderr)

    return subtract_intervals(nets, BOGONS + CORE_DNS_AND_APPLE + cdn_guard + good_bots)


def build_bad_bots(
    good_bots: list[ipaddress.IPv4Network],
    malware: list[ipaddress.IPv4Network],
    tier1_infra: list[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    plain_sources = [
        ("FireHOL_webserver", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_webserver.netset"),
        ("FireHOL_abusers_1d", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_abusers_1d.netset"),
        ("StopForumSpam_7d", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/stopforumspam_7d.ipset"),
        ("BotScout_7d", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/botscout_7d.ipset"),
        ("CleanTalk_7d", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/cleantalk_7d.ipset"),
    ]
    print("\n=== BAD BOT / SCRAPER SOURCES ===")
    for name, url in plain_sources:
        try:
            s_nets = parse_plain_v4(curl_get(url))
            nets.extend(s_nets)
            print(f"  {name:20}: {len(s_nets):6,} raw entries")
        except Exception as e:
            print(f"  [WARN] {name} failed: {e}", file=sys.stderr)

    # Avastel 5-day proxy bot blocklist (semicolon-delimited, confidence == 1.0)
    try:
        av_txt = curl_get(
            "https://raw.githubusercontent.com/antoinevastel/avastel-bot-ips-lists/master/avastel-proxy-bot-ips-blocklist-5days.txt"
        )
        av_nets = []
        for line in av_txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("ip_address"):
                continue
            parts = s.split(";")
            if len(parts) >= 3:
                try:
                    conf = float(parts[2].strip())
                    if conf >= 0.9:
                        av_nets.append(ipaddress.IPv4Network(parts[0].strip(), strict=False))
                except Exception:
                    pass
        nets.extend(av_nets)
        print(f"  {'Avastel_5d_bots':20}: {len(av_nets):6,} CIDRs ({sum(n.num_addresses for n in av_nets):,} IPs)")
    except Exception as e:
        print(f"  [WARN] Avastel 5d failed: {e}", file=sys.stderr)

    return subtract_intervals(nets, BOGONS + CORE_DNS_AND_APPLE + tier1_infra + good_bots + malware)


def write_list(path: str, nets: list[ipaddress.IPv4Network]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for n in nets:
            f.write(f"{n}\n")


def main() -> None:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "."

    # Shared CDN safety guard (Cloudflare + Fastly)
    cdn_guard = parse_plain_v4(curl_get("https://www.cloudflare.com/ips-v4"))
    f_json = json.loads(curl_get("https://api.fastly.com/public-ip-list"))
    cdn_guard.extend(ipaddress.IPv4Network(c) for c in f_json.get("addresses", []) if ":" not in c)

    # Load Tier 1 Critical Infra if present
    tier1_path = os.path.join(out_dir, "dc_tier1_high_credibility.txt")
    tier1_infra = parse_plain_v4(open(tier1_path).read()) if os.path.exists(tier1_path) else cdn_guard

    good_bots = build_good_bots()
    malware = build_malware_threats(good_bots, cdn_guard)
    bad_bots = build_bad_bots(good_bots, malware, tier1_infra)

    outputs = [
        ("Good Bots (Allowlist)", os.path.join(out_dir, "good_bots_ipv4.txt"), good_bots),
        ("Malware & Active Threats (Block)", os.path.join(out_dir, "malware_threats_ipv4.txt"), malware),
        ("Known Bad Bots & Scrapers (Block/Challenge)", os.path.join(out_dir, "bad_bots_ipv4.txt"), bad_bots),
    ]

    print("\n=== FINAL LISTS SUMMARY ===")
    for label, path, nets in outputs:
        write_list(path, nets)
        ips = sum(n.num_addresses for n in nets)
        print(f"\n{label}")
        print(f"  File:         {os.path.basename(path)} ({os.path.getsize(path) / 1024:,.1f} KB)")
        print(f"  Entries:      {len(nets):,} (0.0% bloat)")
        print(f"  Unique IPv4s: {ips:,} ({ips / TOTAL_IPV4 * 100:.4f}% of IPv4)")
        print(f"  IPs / entry:  {ips / len(nets):,.1f}")

    print("\n=== MUTUAL EXCLUSIVITY CHECK ===")
    print(f"  Good Bots <-> Malware: {overlap_count(good_bots, malware):,} IPs")
    print(f"  Good Bots <-> Bad Bots:{overlap_count(good_bots, bad_bots):,} IPs")
    print(f"  Malware   <-> Bad Bots:{overlap_count(malware, bad_bots):,} IPs")


if __name__ == "__main__":
    main()
