#!/usr/bin/env python3
"""
build_threat_and_bot_lists.py
Builds four mutually exclusive, pre-collapsed, pure-IPv4 firewall/EDL lists:

  1. good_bots_ipv4.txt (Allowlist / WAF Bypass):
     Official vendor-published IPv4 ranges for search engines & monitoring:
     Googlebot, Google Special Crawlers, Google User-Triggered Fetchers,
     Bingbot, Applebot, DuckDuckBot, Ahrefs, and UptimeRobot.

  2. ai_bots_ipv4.txt (AI Crawlers & User-Triggered AI Fetchers):
     Official vendor-published IPv4 ranges for OpenAI (GPTBot, OAI-SearchBot,
     ChatGPT-User), Anthropic (ClaudeBot / Claude-User), PerplexityBot, and
     Mistral — separated from good_bots_ipv4.txt so teams can allowlist search
     engines while independently governing AI crawlers.

  3. malware_threats_ipv4.txt (Block on Sight — Inbound & Outbound):
     High-confidence C2, botnet, and active malicious host feeds:
     Emerging Threats Compromised IPs, SANS DShield Top 20,
     CINS Army, Blocklist.de, GreenSnow, Binary Defense, stamparm/ipsum L3+,
     optional abuse.ch Feodo Tracker, and config/force_block.txt.
     Subtracts Good Bots, AI Bots, CDN/Core Infra guard (Cloudflare, Fastly,
     Akamai, GitHub, Apple, Public DNS), config/never_block.txt, and Bogons.

  4. bad_bots_ipv4.txt (Block / Challenge Inbound):
     Automated web attackers, spam/form-stuffing bots, scrapers, and bot farms:
     FireHOL webserver, FireHOL abusers (1d), StopForumSpam (7d), BotScout (7d),
     CleanTalk (7d), and Avastel 5-day proxy bot blocklist (confidence >= 0.9).
     Strictly deduped against Good Bots, AI Bots, Tier 1 Critical Infra,
     Malware Threats, config/never_block.txt, and Bogons.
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
    TOTAL_IPV4,
    SourceStatus,
    collapse_nets,
    annotate_source_overlap,
    atomic_write_list,
    curl_get,
    fetch_cdn_and_infra_guard,
    filter_max_prefix,
    load_list_file,
    load_overrides,
    nets_content_sha256,
    overlap_count,
    parse_v4,
    save_source_provenance,
    save_source_report,
    subtract_intervals,
)


def parse_json_prefixes(raw: str) -> list[ipaddress.IPv4Network]:
    data = json.loads(raw)
    nets: list[ipaddress.IPv4Network] = []
    # Standard Google/Bing/Apple/OpenAI/Anthropic/Perplexity/DuckDuckGo/Mistral format
    for p in data.get("prefixes", []):
        if isinstance(p, str):
            c = p
        elif isinstance(p, dict):
            c = p.get("ipv4Prefix") or p.get("ip_prefix") or p.get("cidr")
        else:
            c = None
        if c and ":" not in c:
            try:
                nets.append(ipaddress.IPv4Network(c, strict=False))
            except ValueError:
                pass
    # Ahrefs format: {"ips": [{"ip_address": "..."}]} or list of strings
    for p in data.get("ips", []):
        c = p if isinstance(p, str) else (p.get("ip_address") if isinstance(p, dict) else None)
        if c and ":" not in c:
            try:
                nets.append(ipaddress.IPv4Network(c, strict=False))
            except ValueError:
                pass
    return nets


def build_good_bots(
    statuses: list[SourceStatus],
    *,
    out_per_source: dict[str, list[ipaddress.IPv4Network]] | None = None,
) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    ok_count = 0
    json_sources = [
        ("Googlebot", "https://developers.google.com/static/search/apis/ipranges/googlebot.json"),
        ("Google_Special", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json"),
        ("Google_UTF", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json"),
        ("Google_UTF_Google", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json"),
        ("Bingbot", "https://www.bing.com/toolbox/bingbot.json"),
        ("Applebot", "https://search.developer.apple.com/applebot.json"),
        ("DuckDuckBot", "https://duckduckgo.com/duckduckbot.json"),
        ("Ahrefs", "https://api.ahrefs.com/v3/public/crawler-ip-ranges"),
    ]
    print("=== GOOD BOT SOURCES ===")
    for name, url in json_sources:
        try:
            s_nets = parse_json_prefixes(curl_get(url, timeout=60))
            # Reject abnormally broad prefixes (< /17) in bot allowlists
            s_nets, _ = filter_max_prefix(s_nets, min_prefixlen=17, label=name)
            if not s_nets:
                raise RuntimeError(f"0 valid IPv4 prefixes parsed from {name}")
            nets.extend(s_nets)
            per_source[name] = s_nets
            ok_count += 1
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
            print(f"  {name:20}: {len(s_nets):4,} CIDRs ({sum(n.num_addresses for n in s_nets):,} IPs)")
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
            print(f"  [WARN] {name} failed: {e}", file=sys.stderr)

    # Stripe official webhook source IPs
    stripe_url = "https://stripe.com/files/ips/ips_webhooks.json"
    try:
        st_data = json.loads(curl_get(stripe_url))
        st_nets = []
        for ip_str in st_data.get("WEBHOOKS", []):
            if isinstance(ip_str, str) and ":" not in ip_str:
                try:
                    st_nets.append(ipaddress.IPv4Network(ip_str.strip(), strict=False))
                except ValueError:
                    pass
        st_nets, _ = filter_max_prefix(st_nets, min_prefixlen=17, label="Stripe_Webhooks")
        if not st_nets:
            raise RuntimeError("0 IPv4 prefixes parsed from Stripe_Webhooks")
        nets.extend(st_nets)
        per_source["Stripe_Webhooks"] = st_nets
        ok_count += 1
        statuses.append(SourceStatus(name="Stripe_Webhooks", url=stripe_url, ok=True, raw_entries=len(st_nets)))
        print(f"  {'Stripe_Webhooks':20}: {len(st_nets):4,} CIDRs ({sum(n.num_addresses for n in st_nets):,} IPs)")
    except Exception as e:
        statuses.append(SourceStatus(name="Stripe_Webhooks", url=stripe_url, ok=False, error=str(e)))
        print(f"  [WARN] Stripe_Webhooks failed: {e}", file=sys.stderr)

    url = "https://uptimerobot.com/inc/files/ips/IPv4.txt"
    try:
        ur = parse_v4(curl_get(url))
        ur, _ = filter_max_prefix(ur, min_prefixlen=17, label="UptimeRobot")
        if not ur:
            raise RuntimeError("0 IPv4 prefixes parsed from UptimeRobot")
        nets.extend(ur)
        per_source["UptimeRobot"] = ur
        ok_count += 1
        statuses.append(SourceStatus(name="UptimeRobot", url=url, ok=True, raw_entries=len(ur)))
        print(f"  {'UptimeRobot':20}: {len(ur):4,} CIDRs ({sum(n.num_addresses for n in ur):,} IPs)")
    except Exception as e:
        statuses.append(SourceStatus(name="UptimeRobot", url=url, ok=False, error=str(e)))
        print(f"  [WARN] UptimeRobot failed: {e}", file=sys.stderr)

    if ok_count < 2:
        raise RuntimeError(f"Good Bots quorum not met: only {ok_count} sources succeeded")

    annotate_source_overlap(statuses, per_source)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals(nets, BOGONS)


def parse_claude_sail_v4(toml_text: str) -> list[ipaddress.IPv4Network]:
    """Parse deduplicated IPv4 prefixes from Anthropic's .well-known/sail TOML."""
    import tomllib

    data = tomllib.loads(toml_text)
    seen: set[str] = set()
    nets: list[ipaddress.IPv4Network] = []
    for pset in data.get("prefix_sets", []):
        if not isinstance(pset, dict):
            continue
        for pref in pset.get("ipv4_prefixes", []):
            if not isinstance(pref, str):
                continue
            p = pref.strip()
            if not p or p in seen or ":" in p:
                continue
            try:
                nets.append(ipaddress.IPv4Network(p, strict=False))
                seen.add(p)
            except ValueError:
                pass
    return nets


def build_ai_bots(
    good_bots: list[ipaddress.IPv4Network],
    statuses: list[SourceStatus],
    *,
    out_per_source: dict[str, list[ipaddress.IPv4Network]] | None = None,
) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    ok_count = 0
    json_sources = [
        ("OpenAI_GPTBot", "https://openai.com/gptbot.json", 17),
        ("OpenAI_SearchBot", "https://openai.com/searchbot.json", 17),
        ("OpenAI_ChatGPT", "https://openai.com/chatgpt-user.json", 17),
        ("OpenAI_AdsBot", "https://openai.com/adsbot.json", 17),
        ("Anthropic_ClaudeBot", "https://claude.com/crawling/bots.json", 17),
        ("PerplexityBot", "https://www.perplexity.ai/perplexitybot.json", 17),
        ("Perplexity_User", "https://www.perplexity.ai/perplexity-user.json", 17),
        ("Mistral_AI", "https://mistral.ai/mistralai-user-ips.json", 17),
        ("MistralAI_Index", "https://mistral.ai/mistralai-index-ips.json", 17),
        # Official Google-Agent list currently includes 136.122.0.0/16.
        ("Google_Agent", "https://developers.google.com/static/search/apis/ipranges/user-triggered-agents.json", 16),
        ("CommonCrawl_CCBot", "https://index.commoncrawl.org/ccbot.json", 17),
    ]
    print("\n=== AI BOT SOURCES ===")
    for name, url, min_pl in json_sources:
        try:
            s_nets = parse_json_prefixes(curl_get(url))
            s_nets, _ = filter_max_prefix(s_nets, min_prefixlen=min_pl, label=name)
            if not s_nets:
                raise RuntimeError(f"0 valid IPv4 prefixes parsed from {name}")
            nets.extend(s_nets)
            per_source[name] = s_nets
            ok_count += 1
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
            print(f"  {name:22}: {len(s_nets):4,} CIDRs ({sum(n.num_addresses for n in s_nets):,} IPs)")
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
            print(f"  [WARN] {name} failed: {e}", file=sys.stderr)

    # Anthropic Claude-Agent / SAIL TOML manifest (includes agentic-browser-use IPs)
    sail_url = "https://claude.com/.well-known/sail"
    try:
        s_nets = parse_claude_sail_v4(curl_get(sail_url))
        s_nets, _ = filter_max_prefix(s_nets, min_prefixlen=17, label="Anthropic_ClaudeAgent")
        if not s_nets:
            raise RuntimeError("0 valid IPv4 prefixes parsed from Anthropic_ClaudeAgent")
        nets.extend(s_nets)
        per_source["Anthropic_ClaudeAgent"] = s_nets
        ok_count += 1
        statuses.append(SourceStatus(name="Anthropic_ClaudeAgent", url=sail_url, ok=True, raw_entries=len(s_nets)))
        print(f"  {'Anthropic_ClaudeAgent':22}: {len(s_nets):4,} CIDRs ({sum(n.num_addresses for n in s_nets):,} IPs)")
    except Exception as e:
        statuses.append(SourceStatus(name="Anthropic_ClaudeAgent", url=sail_url, ok=False, error=str(e)))
        print(f"  [WARN] Anthropic_ClaudeAgent failed: {e}", file=sys.stderr)

    if ok_count < 1:
        raise RuntimeError("AI Bots quorum not met: 0 sources succeeded")

    annotate_source_overlap(statuses, per_source)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals(nets, BOGONS + good_bots)


def build_malware_consensus(
    per_source: dict[str, list[ipaddress.IPv4Network]],
    exclude_nets: list[ipaddress.IPv4Network],
    min_sources: int = 2,
) -> list[ipaddress.IPv4Network]:
    """Return maximally collapsed IPv4 CIDRs reported by >= min_sources independent feeds."""
    events: list[tuple[int, int]] = []
    for s_nets in per_source.values():
        # Collapse within each source first so a duplicate inside one feed never counts twice.
        for n in collapse_nets(s_nets):
            events.append((int(n.network_address), 1))
            events.append((int(n.broadcast_address) + 1, -1))
    if not events:
        return []
    events.sort()
    consensus: list[ipaddress.IPv4Network] = []
    active = 0
    seg_start: int | None = None
    i = 0
    n_ev = len(events)
    while i < n_ev:
        pos = events[i][0]
        if seg_start is not None and active >= min_sources and pos > seg_start:
            consensus.extend(
                ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(seg_start),
                    ipaddress.IPv4Address(pos - 1),
                )
            )
        while i < n_ev and events[i][0] == pos:
            active += events[i][1]
            i += 1
        seg_start = pos
    if not consensus:
        return []
    return subtract_intervals(consensus, exclude_nets)


def build_malware_threats(
    good_bots: list[ipaddress.IPv4Network],
    ai_bots: list[ipaddress.IPv4Network],
    cdn_guard: list[ipaddress.IPv4Network],
    never_block: list[ipaddress.IPv4Network],
    force_block: list[ipaddress.IPv4Network],
    statuses: list[SourceStatus],
    out_per_source: dict[str, list[ipaddress.IPv4Network]] | None = None,
) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = list(force_block)
    per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    ok_count = 0
    sources = [
        ("ET_Compromised", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", None),
        ("CINS_Army", "https://cinsscore.com/list/ci-badguys.txt", None),
        ("Blocklist.de", "https://lists.blocklist.de/lists/all.txt", None),
        ("GreenSnow", "https://blocklist.greensnow.co/greensnow.txt", None),
        ("Binary Defense", "https://www.binarydefense.com/banlist.txt", None),
        ("IPsum_Level3+", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", None),
        ("abuse.ch_Feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", None),
        ("BruteForceBlocker", "https://danger.rulez.sk/projects/bruteforceblocker/blist.php", None),
        ("Turris_Sentinel", "https://view.sentinel.turris.cz/greylist-data/greylist-latest.csv", ","),
        ("Botvrij_IP_dst", "https://www.botvrij.eu/data/ioclist.ip-dst.raw", None),
    ]
    print("\n=== MALWARE / THREAT SOURCES ===")
    for name, url, sep in sources:
        try:
            s_nets = parse_v4(curl_get(url), sep=sep)
            s_nets, _ = filter_max_prefix(s_nets, min_prefixlen=20, label=name)
            if not s_nets:
                raise RuntimeError(f"0 valid IPv4 prefixes parsed from {name}")
            nets.extend(s_nets)
            per_source[name] = s_nets
            ok_count += 1
            statuses.append(
                SourceStatus(
                    name=name,
                    url=url,
                    ok=True,
                    raw_entries=len(s_nets),
                    content_sha256=nets_content_sha256(s_nets),
                )
            )
            print(f"  {name:20}: {len(s_nets):6,} raw entries")
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
            print(f"  [WARN] {name} failed: {e}", file=sys.stderr)

    if ok_count < 2:
        raise RuntimeError(f"Malware Threats quorum not met: only {ok_count} sources succeeded")

    annotate_source_overlap(statuses, per_source)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals(nets, BOGONS + cdn_guard + good_bots + ai_bots + never_block)


def build_bad_bots(
    good_bots: list[ipaddress.IPv4Network],
    ai_bots: list[ipaddress.IPv4Network],
    malware: list[ipaddress.IPv4Network],
    tier1_infra: list[ipaddress.IPv4Network],
    cdn_guard: list[ipaddress.IPv4Network],
    never_block: list[ipaddress.IPv4Network],
    statuses: list[SourceStatus],
    *,
    out_per_source: dict[str, list[ipaddress.IPv4Network]] | None = None,
) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    ok_count = 0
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
            s_nets = parse_v4(curl_get(url))
            s_nets, _ = filter_max_prefix(s_nets, min_prefixlen=19, label=name)
            if not s_nets:
                raise RuntimeError(f"0 valid IPv4 prefixes parsed from {name}")
            nets.extend(s_nets)
            per_source[name] = s_nets
            ok_count += 1
            statuses.append(
                SourceStatus(
                    name=name,
                    url=url,
                    ok=True,
                    raw_entries=len(s_nets),
                    content_sha256=nets_content_sha256(s_nets),
                )
            )
            print(f"  {name:20}: {len(s_nets):6,} raw entries")
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
            print(f"  [WARN] {name} failed: {e}", file=sys.stderr)

    # Avastel 5-day proxy bot blocklist (semicolon-delimited, confidence >= 0.9)
    url = "https://raw.githubusercontent.com/antoinevastel/avastel-bot-ips-lists/master/avastel-proxy-bot-ips-blocklist-5days.txt"
    try:
        av_txt = curl_get(url)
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
                except ValueError:
                    pass
        av_nets, _ = filter_max_prefix(av_nets, min_prefixlen=24, label="Avastel_5d_bots")
        if not av_nets:
            raise RuntimeError("0 IPv4 prefixes parsed from Avastel_5d_bots")
        nets.extend(av_nets)
        per_source["Avastel_5d_bots"] = av_nets
        ok_count += 1
        statuses.append(SourceStatus(name="Avastel_5d_bots", url=url, ok=True, raw_entries=len(av_nets)))
        print(f"  {'Avastel_5d_bots':20}: {len(av_nets):6,} CIDRs ({sum(n.num_addresses for n in av_nets):,} IPs)")
    except Exception as e:
        statuses.append(SourceStatus(name="Avastel_5d_bots", url=url, ok=False, error=str(e)))
        print(f"  [WARN] Avastel 5d failed: {e}", file=sys.stderr)

    if ok_count < 2:
        raise RuntimeError(f"Bad Bots quorum not met: only {ok_count} sources succeeded")

    annotate_source_overlap(statuses, per_source)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals(
        nets,
        BOGONS + cdn_guard + tier1_infra + good_bots + ai_bots + malware + never_block,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Good Bots, AI Bots, Malware Threats, and Bad Bots lists.")
    parser.add_argument("out_dir", nargs="?", default="lists")
    parser.add_argument("--report-dir", default="")
    args = parser.parse_args()

    never_block = load_overrides("never_block.txt")
    force_block = load_overrides("force_block.txt")
    statuses: list[SourceStatus] = []

    cdn_guard = fetch_cdn_and_infra_guard()
    tier1_path = os.path.join(args.out_dir, "dc_tier1_high_credibility.txt")
    tier1_infra = load_list_file(tier1_path) or cdn_guard

    good_per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    ai_per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    malware_per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    bad_per_source: dict[str, list[ipaddress.IPv4Network]] = {}

    good_bots = build_good_bots(statuses, out_per_source=good_per_source)
    ai_bots = build_ai_bots(good_bots, statuses, out_per_source=ai_per_source)
    malware = build_malware_threats(
        good_bots, ai_bots, cdn_guard, never_block, force_block, statuses, out_per_source=malware_per_source
    )
    malware_consensus = build_malware_consensus(
        malware_per_source,
        BOGONS + cdn_guard + good_bots + ai_bots + never_block,
        min_sources=2,
    )
    bad_bots = build_bad_bots(
        good_bots, ai_bots, malware, tier1_infra, cdn_guard, never_block, statuses, out_per_source=bad_per_source
    )

    outputs = [
        ("Good Bots (Allowlist)", os.path.join(args.out_dir, "good_bots_ipv4.txt"), good_bots),
        ("AI Bots & Crawlers (Allow/Govern)", os.path.join(args.out_dir, "ai_bots_ipv4.txt"), ai_bots),
        ("Malware & Active Threats (Block)", os.path.join(args.out_dir, "malware_threats_ipv4.txt"), malware),
        ("Malware Consensus 2+ Sources (Ultra-High Confidence)", os.path.join(args.out_dir, "malware_consensus_ipv4.txt"), malware_consensus),
        ("Known Bad Bots & Scrapers (Block/Challenge)", os.path.join(args.out_dir, "bad_bots_ipv4.txt"), bad_bots),
    ]

    print("\n=== FINAL LISTS SUMMARY ===")
    for _label, path, nets in outputs:
        if not nets:
            raise RuntimeError(f"Refusing to write empty list: {path}")
    for label, path, nets in outputs:
        atomic_write_list(path, nets)
        ips = sum(n.num_addresses for n in nets)
        print(f"\n{label}")
        print(f"  File:         {os.path.basename(path)} ({os.path.getsize(path) / 1024:,.1f} KB)")
        print(f"  Entries:      {len(nets):,} (0.0% bloat)")
        print(f"  Unique IPv4s: {ips:,} ({ips / TOTAL_IPV4 * 100:.4f}% of IPv4)")
        print(f"  IPs / entry:  {ips / len(nets):,.1f}")

    print("\n=== MUTUAL EXCLUSIVITY CHECK ===")
    print(f"  Good Bots <-> AI Bots:  {overlap_count(good_bots, ai_bots):,} IPs")
    print(f"  Good Bots <-> Malware:  {overlap_count(good_bots, malware):,} IPs")
    print(f"  Good Bots <-> Bad Bots: {overlap_count(good_bots, bad_bots):,} IPs")
    print(f"  AI Bots   <-> Malware:  {overlap_count(ai_bots, malware):,} IPs")
    print(f"  Malware   <-> Bad Bots: {overlap_count(malware, bad_bots):,} IPs")

    save_source_provenance(args.out_dir, "good_bots_ipv4", good_per_source, allowed_nets=good_bots)
    save_source_provenance(args.out_dir, "ai_bots_ipv4", ai_per_source, allowed_nets=ai_bots)
    save_source_provenance(args.out_dir, "malware_threats_ipv4", malware_per_source, allowed_nets=malware)
    save_source_provenance(args.out_dir, "bad_bots_ipv4", bad_per_source, allowed_nets=bad_bots)

    if args.report_dir:
        save_source_report(args.report_dir, "threat_and_bot_lists", statuses)


if __name__ == "__main__":
    main()
