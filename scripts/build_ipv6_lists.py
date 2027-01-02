#!/usr/bin/env python3
"""
scripts/build_ipv6_lists.py
Builds pre-collapsed, zero-bogon IPv6 lists at full parity with IPv4 into <out_dir>/ipv6/:
  1. block_high_confidence_ipv6.txt  (Preset: Tier 3 + Malware + Tor + force_block)
  2. malware_threats_ipv6.txt        (Blocklist.de + Turris Sentinel IPv6 + force_block)
  3. dc_tier3_low_reputability_ipv6.txt (Spamhaus DROP v6)
  4. tor_exit_nodes_ipv6.txt         (Official Tor Onionoo + SecOps IPv6 Tor exits)
  5. ultimate_vpn_ipv6.txt           (X4BNet VPN v6 + Mullvad, AirVPN, ProtonVPN, Hide.me, AzireVPN, FrootVPN, Xeovo, CryptoStorm, VPNTunnel, Surfshark, NordVPN, PureVPN)
  6. internet_scanners_ipv6.txt      (OpenFilters IPv6 scanners)
  7. dc_tier2_medium_questionable_ipv6.txt (X4BNet Datacenter v6, 0% overlap with Tier 1/3/VPN/Bots)
  7b. dc_tier2_medium_questionable_top100k_ipv6.txt (100k-EDL-safe broadest subset of Tier 2 v6)
  8. dc_tier1_high_credibility_ipv6.txt (AWS, Azure, Google/GCP, OCI, Cloudflare, Fastly, Akamai, GitHub, Atlassian, Microsoft 365, Apple, DNS)
  9. good_bots_ipv6.txt              (Googlebot, Google UTF/UTF-Google, Bingbot, Applebot, Ahrefs, UptimeRobot v6)
 10. ai_bots_ipv6.txt                (OpenAI, Anthropic, Perplexity, Mistral/MistralAI-Index, Google-Agent, Common Crawl CCBot)
 11. icloud_private_relay_ipv6.txt   (Official Apple IPv6 egress CSV)
 12. cloudflare_warp_egress_ipv6.txt (Cloudflare RFC 8805 geofeed minus CF CDN & Apple Private Relay)
 13. bad_bots_ipv6.txt               (StopForumSpam listed IPv6, 7-day window — parity with bad_bots_ipv4)
 14. block_strict_perimeter_ipv6.txt (Preset: Tier 3 + Malware + Tor + Bad Bots + force_block — parity
                                      with block_strict_perimeter_ipv4)
Plus <out_dir>/siem_enrichment_ipv6.csv for single-table SIEM lookups.
Every intended output (written or skipped-empty) is recorded in
<report_dir>/build_outputs_ipv6.json so the validator can surface a
wired-but-missing list instead of it failing silently.
"""

from __future__ import annotations

import argparse
import io
import ipaddress
import json
import os
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    AZURE_SERVICE_TAGS_PAGE,
    BOGONS_V6,
    CORE_DNS_V6,
    SourceStatus,
    annotate_source_overlap,
    atomic_write_json,
    atomic_write_list,
    collapse_nets_v6,
    curl_get,
    curl_get_bytes,
    fetch_azure_service_tags,
    filter_max_prefix_v6,
    load_overrides_v6,
    load_source_cache,
    multi_resolve_host,
    nets_content_sha256,
    parse_v6,
    read_zip_member_bounded,
    repo_root,
    save_source_cache,
    save_source_provenance,
    save_source_report,
    shared_cache_has_family,
    subtract_intervals_v6,
)
from lib.vpn_cache import load_vpn_cache, update_rotating_source_cache

APPLE_V6 = [
    ipaddress.IPv6Network("2620:149::/32"),
    ipaddress.IPv6Network("2a01:b740::/32"),
]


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


def build_tier1_v6(
    statuses: list[SourceStatus],
    *,
    out_per_source: dict[str, list[ipaddress.IPv6Network]] | None = None,
    min_ok_sources: int = 3,
) -> tuple[list[ipaddress.IPv6Network], list[ipaddress.IPv6Network]]:
    """Returns (tier1_v6, cdn_core_v6_guard)."""
    nets: list[ipaddress.IPv6Network] = [*CORE_DNS_V6, *APPLE_V6]
    cdn_guard: list[ipaddress.IPv6Network] = [*CORE_DNS_V6, *APPLE_V6]
    per_source: dict[str, list[ipaddress.IPv6Network]] = {}
    ok_count = 0

    def fetch_cached_v6(name: str, url: str, cache_name: str, parser_fn, *, add_to_cdn: bool = True) -> None:
        nonlocal ok_count
        try:
            raw = curl_get(url)
            s_nets, _ = filter_max_prefix_v6(parser_fn(raw), min_prefixlen=24, label=name)
            if not s_nets:
                raise RuntimeError(f"0 valid IPv6 prefixes parsed from {name}")
            save_source_cache(
                cache_name,
                raw,
                preserve_if=lambda payload, cn=cache_name: shared_cache_has_family(cn, payload, "v4"),
            )
            nets.extend(s_nets)
            if add_to_cdn:
                cdn_guard.extend(s_nets)
            per_source[name] = s_nets
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
            ok_count += 1
        except Exception as e:
            cached_raw = load_source_cache(cache_name)
            if cached_raw:
                try:
                    c_nets, _ = filter_max_prefix_v6(parser_fn(cached_raw), min_prefixlen=24, label=name)
                    if c_nets:
                        nets.extend(c_nets)
                        if add_to_cdn:
                            cdn_guard.extend(c_nets)
                        per_source[name] = c_nets
                        statuses.append(
                            SourceStatus(
                                name=name,
                                url=url,
                                ok=True,
                                raw_entries=len(c_nets),
                                error=f"used cache after: {e}",
                            )
                        )
                        ok_count += 1
                        print(f"[WARN] {name} failed ({e}); reused {len(c_nets)} cached IPv6 prefixes", file=sys.stderr)
                        return
                except Exception:
                    pass
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
            print(f"[WARN] {name} failed: {e}", file=sys.stderr)

    for name, url, cache_name in [
        ("AWS_official_v6", "https://ip-ranges.amazonaws.com/ip-ranges.json", "aws_ip_ranges.json"),
        ("Google_services_v6", "https://www.gstatic.com/ipranges/goog.json", "google_goog.json"),
        ("Google_GCP_v6", "https://www.gstatic.com/ipranges/cloud.json", "google_cloud.json"),
    ]:
        fetch_cached_v6(name, url, cache_name, parse_json_prefixes_v6, add_to_cdn=False)

    # Official Microsoft Azure ServiceTags IPv6
    try:
        az_url, _az_v4, s_nets = fetch_azure_service_tags(timeout=60)
        s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=24, label="Azure_official_v6")
        if not s_nets:
            raise RuntimeError("0 IPv6 prefixes returned")
        nets.extend(s_nets)
        per_source["Azure_official_v6"] = s_nets
        statuses.append(SourceStatus(name="Azure_official_v6", url=az_url, ok=True, raw_entries=len(s_nets)))
        ok_count += 1
    except Exception as e:
        statuses.append(SourceStatus(name="Azure_official_v6", url=AZURE_SERVICE_TAGS_PAGE, ok=False, error=str(e)))
        print(f"[WARN] Azure_official_v6 failed: {e}", file=sys.stderr)

    # Oracle Cloud OCI IPv6 (AS31898) & Akamai IPv6 (AS20940) via RIPEstat
    # (Oracle's public_ip_ranges.json currently publishes IPv4-only CIDRs.)
    # Persist last known-good JSON in .source-cache/ (cached in CI) so a
    # transient RIPEstat timeout never dumps Tier 1 ranges into Tier 2.
    for name, asn, add_to_cdn in [
        ("Oracle_OCI_v6", "AS31898", False),
        ("Akamai_v6", "AS20940", True),
    ]:
        url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
        cache_name = f"{name}.json"
        try:
            raw_json = curl_get(url, timeout=35)
            data = json.loads(raw_json)
            s_nets = []
            for p in data.get("data", {}).get("prefixes", []):
                pref = p.get("prefix", "")
                if ":" not in pref:
                    continue
                net = ipaddress.IPv6Network(pref, strict=False)
                if net.prefixlen >= 24:
                    s_nets.append(net)
            if not s_nets:
                raise RuntimeError("0 IPv6 prefixes returned")
            save_source_cache(cache_name, raw_json)
            nets.extend(s_nets)
            per_source[name] = s_nets
            if add_to_cdn:
                cdn_guard.extend(s_nets)
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
            ok_count += 1
        except Exception as e:
            cached_nets = []
            cached_raw = load_source_cache(cache_name)
            if cached_raw:
                try:
                    data = json.loads(cached_raw)
                    for p in data.get("data", {}).get("prefixes", []):
                        pref = p.get("prefix", "")
                        if ":" in pref:
                            net = ipaddress.IPv6Network(pref, strict=False)
                            if net.prefixlen >= 24:
                                cached_nets.append(net)
                except Exception:
                    cached_nets = []
            if cached_nets:
                nets.extend(cached_nets)
                per_source[name] = cached_nets
                if add_to_cdn:
                    cdn_guard.extend(cached_nets)
                statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(cached_nets), error=f"used cache after: {e}"))
                ok_count += 1
                print(f"[WARN] {name} failed ({e}); reused {len(cached_nets)} cached IPv6 prefixes", file=sys.stderr)
            else:
                statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
                print(f"[WARN] {name} failed (no fresh cache): {e}", file=sys.stderr)

    # Cloudflare IPv6
    fetch_cached_v6(
        "Cloudflare_CDN_v6",
        "https://www.cloudflare.com/ips-v6",
        "cloudflare_ips_v6.txt",
        parse_v6,
    )

    # Fastly IPv6 (shared cache with Fastly_CDN)
    fetch_cached_v6(
        "Fastly_CDN_v6",
        "https://api.fastly.com/public-ip-list",
        "fastly_public_ip_list.json",
        lambda raw: [
            ipaddress.IPv6Network(c, strict=False)
            for c in json.loads(raw).get("ipv6_addresses", [])
            if ":" in c
        ],
    )

    # GitHub IPv6 (shared cache with GitHub_official)
    def _parse_github_v6(raw: str) -> list[ipaddress.IPv6Network]:
        gh_json = json.loads(raw)
        out = []
        for k in ("hooks", "web", "api", "git", "packages", "pages", "actions"):
            for c in gh_json.get(k, []):
                if ":" in c:
                    try:
                        out.append(ipaddress.IPv6Network(c, strict=False))
                    except ValueError:
                        pass
        return out

    fetch_cached_v6(
        "GitHub_official_v6",
        "https://api.github.com/meta",
        "github_meta.json",
        _parse_github_v6,
    )

    # Atlassian Cloud IPv6 (shared cache with Atlassian_Cloud)
    def _parse_atlassian_v6(raw: str) -> list[ipaddress.IPv6Network]:
        out = []
        for item in json.loads(raw).get("items", []):
            cidr = (item.get("cidr") or "").strip() if isinstance(item, dict) else ""
            if cidr and ":" in cidr:
                try:
                    out.append(ipaddress.IPv6Network(cidr, strict=False))
                except ValueError:
                    pass
        return out

    fetch_cached_v6(
        "Atlassian_Cloud_v6",
        "https://ip-ranges.atlassian.com/",
        "atlassian_ip_ranges.json",
        _parse_atlassian_v6,
    )

    # Microsoft 365 Worldwide Endpoints IPv6 (shared cache with Microsoft_365)
    def _parse_m365_v6(raw: str) -> list[ipaddress.IPv6Network]:
        out = []
        seen_m365: set[str] = set()
        for entry in json.loads(raw):
            for ip_tok in entry.get("ips", []) if isinstance(entry, dict) else []:
                if isinstance(ip_tok, str) and ":" in ip_tok and ip_tok not in seen_m365:
                    seen_m365.add(ip_tok)
                    try:
                        out.append(ipaddress.IPv6Network(ip_tok, strict=False))
                    except ValueError:
                        pass
        return out

    fetch_cached_v6(
        "Microsoft_365_v6",
        "https://endpoints.office.com/endpoints/worldwide?clientrequestid=b10c5ed1-bad1-445f-b386-b919946339a7",
        "m365_worldwide.json",
        _parse_m365_v6,
    )

    if ok_count < min_ok_sources:
        raise RuntimeError(
            f"Tier 1 IPv6 quorum not met: only {ok_count} upstream sources succeeded (need {min_ok_sources})"
        )

    annotate_source_overlap(statuses, per_source, is_v6=True)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals_v6(nets, BOGONS_V6), subtract_intervals_v6(cdn_guard, BOGONS_V6)


def build_tier3_v6(
    tier1_v6: list[ipaddress.IPv6Network],
    never_block_v6: list[ipaddress.IPv6Network],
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
        if not nets:
            raise RuntimeError("0 IPv6 prefixes parsed from Spamhaus_DROP_v6")
        statuses.append(SourceStatus(name="Spamhaus_DROP_v6", url=url, ok=True, raw_entries=len(nets)))
        annotate_source_overlap(statuses, {"Spamhaus_DROP_v6": nets}, is_v6=True)
    except Exception as e:
        statuses.append(SourceStatus(name="Spamhaus_DROP_v6", url=url, ok=False, error=str(e)))
        print(f"[WARN] Spamhaus_DROP_v6 failed: {e}", file=sys.stderr)
    nets, _ = filter_max_prefix_v6(nets, min_prefixlen=24, label="dc_tier3_low_reputability_ipv6")
    return subtract_intervals_v6(nets, BOGONS_V6 + tier1_v6 + never_block_v6)


def build_good_bots_v6(
    statuses: list[SourceStatus],
    *,
    out_per_source: dict[str, list[ipaddress.IPv6Network]] | None = None,
) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = []
    per_source: dict[str, list[ipaddress.IPv6Network]] = {}
    for name, url in [
        ("Googlebot_v6", "https://developers.google.com/static/search/apis/ipranges/googlebot.json"),
        ("Google_Special_v6", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json"),
        ("Google_UTF_v6", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json"),
        ("Google_UTF_Google_v6", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json"),
        ("Bingbot_v6", "https://www.bing.com/toolbox/bingbot.json"),
        ("Applebot_v6", "https://search.developer.apple.com/applebot.json"),
        ("Ahrefs_v6", "https://api.ahrefs.com/v3/public/crawler-ip-ranges"),
    ]:
        try:
            s_nets = parse_json_prefixes_v6(curl_get(url))
            s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=24, label=name)
            nets.extend(s_nets)
            per_source[name] = s_nets
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))

    url = "https://uptimerobot.com/inc/files/ips/IPv6.txt"
    try:
        s_nets = parse_v6(curl_get(url))
        s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=24, label="UptimeRobot_v6")
        if not s_nets:
            raise RuntimeError("0 valid IPv6 prefixes parsed from UptimeRobot_v6")
        nets.extend(s_nets)
        per_source["UptimeRobot_v6"] = s_nets
        statuses.append(SourceStatus(name="UptimeRobot_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="UptimeRobot_v6", url=url, ok=False, error=str(e)))

    annotate_source_overlap(statuses, per_source, is_v6=True)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals_v6(nets, BOGONS_V6)


def build_ai_bots_v6(
    good_bots_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
    *,
    out_per_source: dict[str, list[ipaddress.IPv6Network]] | None = None,
) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = []
    per_source: dict[str, list[ipaddress.IPv6Network]] = {}
    for name, url in [
        ("OpenAI_GPTBot_v6", "https://openai.com/gptbot.json"),
        ("OpenAI_SearchBot_v6", "https://openai.com/searchbot.json"),
        ("OpenAI_ChatGPT_v6", "https://openai.com/chatgpt-user.json"),
        ("OpenAI_AdsBot_v6", "https://openai.com/adsbot.json"),
        ("Anthropic_ClaudeBot_v6", "https://claude.com/crawling/bots.json"),
        ("PerplexityBot_v6", "https://www.perplexity.ai/perplexitybot.json"),
        ("Perplexity_User_v6", "https://www.perplexity.ai/perplexity-user.json"),
        ("Mistral_AI_v6", "https://mistral.ai/mistralai-user-ips.json"),
        ("MistralAI_Index_v6", "https://mistral.ai/mistralai-index-ips.json"),
        ("Google_Agent_v6", "https://developers.google.com/static/search/apis/ipranges/user-triggered-agents.json"),
        ("CommonCrawl_CCBot_v6", "https://index.commoncrawl.org/ccbot.json"),
    ]:
        try:
            s_nets = parse_json_prefixes_v6(curl_get(url))
            s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=24, label=name)
            nets.extend(s_nets)
            per_source[name] = s_nets
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
    annotate_source_overlap(statuses, per_source, is_v6=True)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals_v6(nets, BOGONS_V6 + good_bots_v6)


def build_private_relay_v6(
    never_block_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv6Network]:
    url = "https://mask-api.icloud.com/egress-ip-ranges.csv"
    try:
        nets = parse_v6(curl_get(url, timeout=45), sep=",")
        nets, _ = filter_max_prefix_v6(nets, min_prefixlen=24, label="Apple_iCloud_Private_Relay_v6")
        if not nets:
            raise RuntimeError("0 valid IPv6 prefixes parsed from Apple_iCloud_Private_Relay_v6")
        statuses.append(SourceStatus(name="Apple_iCloud_Private_Relay_v6", url=url, ok=True, raw_entries=len(nets)))
        annotate_source_overlap(statuses, {"Apple_iCloud_Private_Relay_v6": nets}, is_v6=True)
        return subtract_intervals_v6(nets, BOGONS_V6 + never_block_v6)
    except Exception as e:
        statuses.append(SourceStatus(name="Apple_iCloud_Private_Relay_v6", url=url, ok=False, error=str(e)))
        return []


def carve_cloudflare_warp_v6(
    geofeed_nets: list[ipaddress.IPv6Network],
    cf_cdn_nets: list[ipaddress.IPv6Network],
    private_relay_nets: list[ipaddress.IPv6Network],
    never_block_v6: list[ipaddress.IPv6Network],
) -> list[ipaddress.IPv6Network]:
    """Return IPv6 geofeed minus Cloudflare CDN, Apple Private Relay, bogons, and never_block."""
    return subtract_intervals_v6(
        geofeed_nets,
        BOGONS_V6 + cf_cdn_nets + private_relay_nets + never_block_v6,
    )


def build_cloudflare_warp_egress_v6(
    private_relay_v6: list[ipaddress.IPv6Network],
    never_block_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
    cf_cdn_v6: list[ipaddress.IPv6Network] | None = None,
) -> list[ipaddress.IPv6Network]:
    geofeed_url = "https://api.cloudflare.com/local-ip-ranges.csv"
    cdn_url = "https://www.cloudflare.com/ips-v6"
    if not private_relay_v6:
        statuses.append(
            SourceStatus(
                name="Cloudflare_Geofeed_WARP_v6",
                url=geofeed_url,
                ok=False,
                error="Apple Private Relay v6 empty; refusing to emit uncarved WARP egress",
            )
        )
        return []
    try:
        geofeed_nets = parse_v6(curl_get(geofeed_url, timeout=60), sep=",")
        geofeed_nets, _ = filter_max_prefix_v6(geofeed_nets, min_prefixlen=24, label="Cloudflare_Geofeed_WARP_v6")
        if not geofeed_nets:
            raise RuntimeError("0 IPv6 prefixes parsed from Cloudflare geofeed")
        cf_cdn_nets = cf_cdn_v6 if cf_cdn_v6 else parse_v6(curl_get(cdn_url, timeout=30))
        if not cf_cdn_nets:
            raise RuntimeError("0 IPv6 prefixes parsed from Cloudflare ips-v6")
        statuses.append(SourceStatus(name="Cloudflare_Geofeed_WARP_v6", url=geofeed_url, ok=True, raw_entries=len(geofeed_nets)))
        annotate_source_overlap(statuses, {"Cloudflare_Geofeed_WARP_v6": geofeed_nets}, is_v6=True)
        return carve_cloudflare_warp_v6(geofeed_nets, cf_cdn_nets, private_relay_v6, never_block_v6)
    except Exception as e:
        statuses.append(SourceStatus(name="Cloudflare_Geofeed_WARP_v6", url=geofeed_url, ok=False, error=str(e)))
        print(f"[WARN] Cloudflare_Geofeed_WARP_v6 failed: {e}", file=sys.stderr)
        return []


def parse_onionoo_v6_exits(data: dict) -> list[ipaddress.IPv6Network]:
    """Extract unique IPv6 exit addresses from Tor Onionoo summary JSON."""
    seen: set[str] = set()
    nets: list[ipaddress.IPv6Network] = []
    for relay in data.get("relays", []):
        if not isinstance(relay, dict) or not relay.get("r", True):
            continue
        for raw_addr in relay.get("a", []):
            if not isinstance(raw_addr, str) or ":" not in raw_addr:
                continue
            addr = raw_addr.strip().strip("[]").split("%")[0]
            if not addr or addr in seen:
                continue
            try:
                net = ipaddress.IPv6Network(f"{addr}/128", strict=False)
                seen.add(addr)
                nets.append(net)
            except ValueError:
                pass
    return nets


def build_tor_v6(
    never_block_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
    *,
    cdn_guard_v6: list[ipaddress.IPv6Network] | None = None,
    good_bots_v6: list[ipaddress.IPv6Network] | None = None,
    out_per_source: dict[str, list[ipaddress.IPv6Network]] | None = None,
) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = []
    per_source: dict[str, list[ipaddress.IPv6Network]] = {}

    # 1. Official Tor Project Onionoo Exit summary (running relays with Exit flag)
    onionoo_url = "https://onionoo.torproject.org/summary?running=true&flag=Exit"
    try:
        o_data = json.loads(curl_get(onionoo_url, timeout=35))
        s_nets = parse_onionoo_v6_exits(o_data)
        s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=48, label="TorProject_Onionoo_v6")
        if not s_nets:
            raise RuntimeError("0 valid IPv6 exits parsed from TorProject_Onionoo_v6")
        nets.extend(s_nets)
        per_source["TorProject_Onionoo_v6"] = s_nets
        statuses.append(SourceStatus(name="TorProject_Onionoo_v6", url=onionoo_url, ok=True, raw_entries=len(s_nets), content_sha256=nets_content_sha256(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="TorProject_Onionoo_v6", url=onionoo_url, ok=False, error=str(e)))
        print(f"[WARN] TorProject_Onionoo_v6 failed: {e}", file=sys.stderr)

    # 2. SecOps Institute Tor exit node mirror (IPv6)
    secops_url = "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst"
    try:
        s_nets = parse_v6(curl_get(secops_url, timeout=25))
        s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=48, label="SecOps_tor_exit_nodes_v6")
        if not s_nets:
            raise RuntimeError("0 valid IPv6 exits parsed from SecOps_tor_exit_nodes_v6")
        nets.extend(s_nets)
        per_source["SecOps_tor_exit_nodes_v6"] = s_nets
        statuses.append(SourceStatus(name="SecOps_tor_exit_nodes_v6", url=secops_url, ok=True, raw_entries=len(s_nets), content_sha256=nets_content_sha256(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="SecOps_tor_exit_nodes_v6", url=secops_url, ok=False, error=str(e)))
        print(f"[WARN] SecOps_tor_exit_nodes_v6 failed: {e}", file=sys.stderr)

    annotate_source_overlap(statuses, per_source, is_v6=True)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals_v6(
        nets,
        BOGONS_V6 + CORE_DNS_V6 + (cdn_guard_v6 or []) + (good_bots_v6 or []) + never_block_v6,
    )


def build_malware_v6(
    cdn_guard_v6: list[ipaddress.IPv6Network],
    good_bots_v6: list[ipaddress.IPv6Network],
    ai_bots_v6: list[ipaddress.IPv6Network],
    never_block_v6: list[ipaddress.IPv6Network],
    force_block_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
    *,
    out_per_source: dict[str, list[ipaddress.IPv6Network]] | None = None,
) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = list(force_block_v6)
    per_source: dict[str, list[ipaddress.IPv6Network]] = {}
    for name, url, sep in [
        ("Blocklist.de_v6", "https://lists.blocklist.de/lists/all.txt", None),
        ("Turris_Sentinel_v6", "https://view.sentinel.turris.cz/greylist-data/greylist-latest.csv", ","),
    ]:
        try:
            s_nets = parse_v6(curl_get(url, timeout=35), sep=sep)
            s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=48, label=name)
            if not s_nets:
                raise RuntimeError(f"0 valid IPv6 prefixes parsed from {name}")
            nets.extend(s_nets)
            per_source[name] = s_nets
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets), content_sha256=nets_content_sha256(s_nets)))
        except Exception as e:
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
            print(f"[WARN] {name} failed: {e}", file=sys.stderr)
    annotate_source_overlap(statuses, per_source, is_v6=True)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals_v6(nets, BOGONS_V6 + cdn_guard_v6 + good_bots_v6 + ai_bots_v6 + never_block_v6)


def build_bad_bots_v6(
    tier1_v6: list[ipaddress.IPv6Network],
    cdn_guard_v6: list[ipaddress.IPv6Network],
    good_bots_v6: list[ipaddress.IPv6Network],
    ai_bots_v6: list[ipaddress.IPv6Network],
    malware_v6: list[ipaddress.IPv6Network],
    never_block_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv6Network]:
    """IPv6 bad bots at parity with bad_bots_ipv4's FireHOL StopForumSpam_7d
    source: StopForumSpam's own 7-day listed-IPv6 download. It is only
    published as a .zip (the .txt URL 404s), so it is fetched as bytes and
    extracted with the stdlib. Entries are bare addresses (host /128s)."""
    nets: list[ipaddress.IPv6Network] = []
    url = "https://www.stopforumspam.com/downloads/listed_ip_7_ipv6.zip"
    try:
        raw = curl_get_bytes(url, timeout=45)
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            info = next((i for i in zf.infolist() if not i.is_dir() and i.filename.endswith(".txt")), None)
            if info is None:
                raise ValueError("no .txt member in StopForumSpam IPv6 zip")
            member_bytes = read_zip_member_bounded(zf, info, per_file_cap=32 * 1024 * 1024, remaining_budget=64 * 1024 * 1024)
            text = member_bytes.decode("utf-8", errors="replace")
        s_nets = parse_v6(text)
        s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=64, label="StopForumSpam_7d_v6")
        if not s_nets:
            raise RuntimeError("0 valid IPv6 entries parsed from StopForumSpam_7d_v6")
        nets.extend(s_nets)
        statuses.append(SourceStatus(name="StopForumSpam_7d_v6", url=url, ok=True, raw_entries=len(s_nets), content_sha256=nets_content_sha256(s_nets)))
        annotate_source_overlap(statuses, {"StopForumSpam_7d_v6": s_nets}, is_v6=True)
    except Exception as e:
        statuses.append(SourceStatus(name="StopForumSpam_7d_v6", url=url, ok=False, error=str(e)))
        print(f"[WARN] StopForumSpam_7d_v6 failed: {e}", file=sys.stderr)
    return subtract_intervals_v6(
        nets, BOGONS_V6 + cdn_guard_v6 + tier1_v6 + good_bots_v6 + ai_bots_v6 + malware_v6 + never_block_v6
    )


def extract_hideme_v6_hosts(data: object) -> list[str]:
    """Extract *-v6.hideservers.net hostnames from Hide.me's free network API JSON."""
    hosts: set[str] = set()

    def _walk(obj: object) -> None:
        if isinstance(obj, dict):
            hn = obj.get("hostname")
            if isinstance(hn, str):
                h = hn.strip().rstrip(".").lower()
                if h.endswith("-v4.hideservers.net"):
                    hosts.add(h[:-len("-v4.hideservers.net")] + "-v6.hideservers.net")
                elif h.endswith("-v6.hideservers.net"):
                    hosts.add(h)
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for x in obj:
                _walk(x)

    _walk(data)
    return sorted(hosts)


def extract_azirevpn_pools(data: object) -> list[str]:
    """Extract pool hostnames from https://api.azirevpn.com/v3/locations."""
    pools: set[str] = set()
    if isinstance(data, dict):
        for loc in data.get("locations", []):
            if isinstance(loc, dict):
                pool = loc.get("pool")
                if isinstance(pool, str) and pool.strip():
                    pools.add(pool.strip().rstrip(".").lower())
    return sorted(pools)


def _resolve_aaaa_nets(
    hosts: list[str],
    *,
    passes: int = 1,
    workers: int = 16,
    use_doh: bool = True,
) -> list[ipaddress.IPv6Network]:
    """Resolve AAAA records for hostnames into global IPv6 /128 networks using
    system DNS plus public DoH resolvers (on pass 1) to capture rotating pools."""
    if not hosts:
        return []

    found: set[ipaddress.IPv6Address] = set()
    for p_idx in range(max(1, passes)):
        if p_idx > 0:
            time.sleep(0.15)
        # DoH on the first pass avoids redundant HTTPS calls while still capturing
        # extra round-robin records across Cloudflare + Google resolvers.
        do_doh = use_doh and p_idx == 0

        def _lookup(h: str, _doh: bool = do_doh) -> set[str]:
            return multi_resolve_host(h, "AAAA", use_doh=_doh, timeout=5)

        with ThreadPoolExecutor(max_workers=workers) as ex:
            for addrs in ex.map(_lookup, hosts):
                for a in addrs:
                    try:
                        ip = ipaddress.IPv6Address(a)
                        if ip.is_global:
                            found.add(ip)
                    except ValueError:
                        pass
    return [ipaddress.IPv6Network(f"{ip}/128") for ip in sorted(found)]


FROOTVPN_V6_HOSTS = [
    f"{cc}.frootvpn.com"
    for cc in ("se", "nl", "dk", "ch", "pl", "cz", "de", "uk", "fr", "es", "no", "fi", "us", "ca", "ro", "bg", "at")
]

XEOVO_V6_HOSTS = [
    f"{cc}.gw.xeovo.com"
    for cc in ("us", "ca", "uk", "gb", "nl", "de", "se", "no", "fi", "ch", "fr", "es", "it", "pl", "ro", "bg", "at", "be", "cz", "dk", "jp", "sg", "au", "hk", "lu", "lv", "is", "md")
]

CRYPTOSTORM_V6_HOSTS = [
    f"{node}.cstorm.is"
    for node in (
        "newyork", "chicago", "atlanta", "miami", "losangeles", "seattle", "dallas",
        "montreal", "toronto", "london", "amsterdam", "frankfurt", "paris", "zurich",
        "sweden", "finland", "norway", "denmark", "romania", "poland", "spain",
        "italy", "austria", "czech", "tokyo", "singapore", "sydney",
    )
]

VPNTUNNEL_V6_HOSTS = [
    f"{node}.vpntunnel.com"
    for node in (
        "se", "nl", "ch", "pl", "de", "uk", "fr", "es", "no", "fi",
        "dk", "cz", "ro", "bg", "at", "au", "ca", "us", "us-ny", "us-la",
        "us-mia", "us-chi", "us-dal", "jp", "sg", "it", "be", "ie", "pt",
        "hu", "sk", "hr", "lv", "lt", "ee", "lu", "is",
    )
]


def build_vpn_v6(
    tier1_v6: list[ipaddress.IPv6Network],
    tor_v6: list[ipaddress.IPv6Network],
    good_bots_v6: list[ipaddress.IPv6Network],
    ai_bots_v6: list[ipaddress.IPv6Network],
    never_block_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
    *,
    private_relay_v6: list[ipaddress.IPv6Network] | None = None,
    cache_out_dir: str | None = None,
    out_per_source: dict[str, list[ipaddress.IPv6Network]] | None = None,
) -> tuple[list[ipaddress.IPv6Network], dict[str, list[ipaddress.IPv6Network]]]:
    """Returns (final VPN v6 nets, per-provider provenance nets).

    The X4BNet feed is an aggregate, not a provider, and is not attributed;
    the live per-provider sources (Mullvad, AirVPN, Proton VPN, Hide.me,
    FrootVPN, AzireVPN, Xeovo, CryptoStorm, VPNTunnel, Surfshark, NordVPN,
    PureVPN) are tracked separately so main() can persist provider provenance
    before the merge discards the labels (same pattern as
    build_ultimate_vpn_list.py).
    """
    nets: list[ipaddress.IPv6Network] = []
    per_source: dict[str, list[ipaddress.IPv6Network]] = {}
    per_provider: dict[str, list[ipaddress.IPv6Network]] = {}
    statuses_start = len(statuses)

    url = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt"
    try:
        s_nets = parse_v6(curl_get(url))
        s_nets, _ = filter_max_prefix_v6(s_nets, min_prefixlen=28, label="X4BNet_vpn_v6")
        if not s_nets:
            raise RuntimeError("0 valid IPv6 prefixes parsed from X4BNet_vpn_v6")
        nets.extend(s_nets)
        per_source["X4BNet_vpn_v6"] = s_nets
        statuses.append(SourceStatus(name="X4BNet_vpn_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="X4BNet_vpn_v6", url=url, ok=False, error=str(e)))

    # Live Mullvad IPv6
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
        if not s_nets:
            raise RuntimeError("0 valid IPv6 relays parsed from Live_Mullvad_v6")
        nets.extend(s_nets)
        per_provider["Mullvad"] = s_nets
        per_source["Live_Mullvad_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_Mullvad_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_Mullvad_v6", url=url, ok=False, error=str(e)))

    # Live AirVPN IPv6
    url = "https://airvpn.org/api/status/"
    try:
        d = json.loads(curl_get(url))
        s_nets = []
        for s in d.get("servers", []):
            for k, v in s.items():
                if k.startswith("ip_v6_") and isinstance(v, str) and ":" in v:
                    try:
                        s_nets.append(ipaddress.IPv6Network(f"{v}/128"))
                    except ValueError:
                        pass
        if not s_nets:
            raise RuntimeError("0 valid IPv6 endpoints parsed from Live_AirVPN_v6")
        nets.extend(s_nets)
        per_provider["AirVPN"] = s_nets
        per_source["Live_AirVPN_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_AirVPN_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_AirVPN_v6", url=url, ok=False, error=str(e)))

    # Live ProtonVPN IPv6 (tn3w/ProtonVPN-IPs entry IPv6 feed)
    url = "https://raw.githubusercontent.com/tn3w/ProtonVPN-IPs/master/protonvpn_entry_ips.txt"
    try:
        s_nets = [n for n in parse_v6(curl_get(url)) if n.is_global and n.prefixlen >= 32]
        if not s_nets:
            raise RuntimeError("0 valid IPv6 entries parsed from Live_ProtonVPN_v6")
        nets.extend(s_nets)
        per_provider["Proton VPN"] = s_nets
        if s_nets:
            per_source["Live_ProtonVPN_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_ProtonVPN_v6", url=url, ok=len(s_nets) > 0, raw_entries=len(s_nets), error="" if s_nets else "0 IPv6 entries"))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_ProtonVPN_v6", url=url, ok=False, error=str(e)))

    # Live Hide.me IPv6 (multi-pass AAAA resolution across *-v6.hideservers.net)
    url = "https://api.hide.me/v1/network/free/en"
    try:
        hm_data = json.loads(curl_get(url))
        hm_hosts = extract_hideme_v6_hosts(hm_data)
        s_nets = _resolve_aaaa_nets(hm_hosts, passes=5, workers=20)
        nets.extend(s_nets)
        per_provider["Hide.me"] = s_nets
        if s_nets:
            per_source["Live_HideMe_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_HideMe_v6", url=url, ok=len(s_nets) > 0, raw_entries=len(s_nets), error="" if s_nets else "0 IPv6 resolved"))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_HideMe_v6", url=url, ok=False, error=str(e)))

    # Live AzireVPN IPv6 (pool hostnames from public v3/locations API)
    url = "https://api.azirevpn.com/v3/locations"
    try:
        az_data = json.loads(curl_get(url))
        az_pools = extract_azirevpn_pools(az_data)
        s_nets = _resolve_aaaa_nets(az_pools, passes=1, workers=16)
        nets.extend(s_nets)
        if s_nets:
            per_provider["AzireVPN"] = s_nets
            per_source["Live_AzireVPN_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_AzireVPN_v6", url=url, ok=len(s_nets) > 0, raw_entries=len(s_nets), error="" if s_nets else "0 IPv6 resolved"))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_AzireVPN_v6", url=url, ok=False, error=str(e)))

    # Live FrootVPN IPv6 (<cc>.frootvpn.com AAAA gateways)
    url = "https://frootvpn.com"
    try:
        s_nets = _resolve_aaaa_nets(FROOTVPN_V6_HOSTS, passes=2, workers=12)
        nets.extend(s_nets)
        if s_nets:
            per_provider["FrootVPN"] = s_nets
            per_source["Live_FrootVPN_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_FrootVPN_v6", url=url, ok=len(s_nets) > 0, raw_entries=len(s_nets), error="" if s_nets else "0 IPv6 resolved"))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_FrootVPN_v6", url=url, ok=False, error=str(e)))

    # Live Xeovo IPv6 (<cc>.gw.xeovo.com AAAA gateways)
    url = "https://xeovo.com"
    try:
        s_nets = _resolve_aaaa_nets(XEOVO_V6_HOSTS, passes=2, workers=16)
        nets.extend(s_nets)
        if s_nets:
            per_provider["Xeovo"] = s_nets
            per_source["Live_Xeovo_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_Xeovo_v6", url=url, ok=len(s_nets) > 0, raw_entries=len(s_nets), error="" if s_nets else "0 IPv6 resolved"))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_Xeovo_v6", url=url, ok=False, error=str(e)))

    # Live CryptoStorm IPv6 (*.cstorm.is AAAA gateways)
    url = "https://cryptostorm.is"
    try:
        s_nets = _resolve_aaaa_nets(CRYPTOSTORM_V6_HOSTS, passes=2, workers=16)
        nets.extend(s_nets)
        if s_nets:
            per_provider["CryptoStorm"] = s_nets
            per_source["Live_CryptoStorm_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_CryptoStorm_v6", url=url, ok=len(s_nets) > 0, raw_entries=len(s_nets), error="" if s_nets else "0 IPv6 resolved"))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_CryptoStorm_v6", url=url, ok=False, error=str(e)))

    # Live VPNTunnel IPv6 (*.vpntunnel.com AAAA gateways)
    url = "https://vpntunnel.com"
    try:
        s_nets = _resolve_aaaa_nets(VPNTUNNEL_V6_HOSTS, passes=2, workers=16)
        nets.extend(s_nets)
        if s_nets:
            per_provider["VPNTunnel"] = s_nets
            per_source["Live_VPNTunnel_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_VPNTunnel_v6", url=url, ok=len(s_nets) > 0, raw_entries=len(s_nets), error="" if s_nets else "0 IPv6 resolved"))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_VPNTunnel_v6", url=url, ok=False, error=str(e)))

    # Live NymVPN IPv6 (exit gateways only: exit_ipr / exit_nr from public validator API)
    url = "https://validator.nymtech.net/api/v1/nym-nodes/described"
    try:
        nym_data = json.loads(curl_get(url, timeout=35))
        nym_items = nym_data.get("data", nym_data) if isinstance(nym_data, dict) else nym_data
        nym_v6_ips: set[str] = set()
        if isinstance(nym_items, list):
            for it in nym_items:
                if not isinstance(it, dict):
                    continue
                desc = it.get("description") or {}
                role = desc.get("declared_role") if isinstance(desc, dict) else None
                if not (isinstance(role, dict) and (role.get("exit_ipr") or role.get("exit_nr"))):
                    continue
                hi = desc.get("host_information") or {}
                for raw_ip in (hi.get("ip_address") if isinstance(hi, dict) else None) or []:
                    try:
                        addr = ipaddress.IPv6Address(str(raw_ip).strip())
                        if addr.is_global:
                            nym_v6_ips.add(str(addr))
                    except ValueError:
                        pass
        s_nets = [ipaddress.IPv6Network(f"{ip}/128") for ip in sorted(nym_v6_ips)]
        if not s_nets:
            raise RuntimeError("0 valid IPv6 exit gateways parsed from Live_NymVPN_v6")
        nets.extend(s_nets)
        per_provider["NymVPN"] = s_nets
        per_source["Live_NymVPN_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_NymVPN_v6", url=url, ok=True, raw_entries=len(s_nets)))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_NymVPN_v6", url=url, ok=False, error=str(e)))

    # Live ProtonVPN AAAA resolution across Gluetun's protonvpn.json hostname fleet
    # (~580/1,013 hosts resolve public IPv6 — adds ~276 net-new exits beyond tn3w).
    url = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json"
    try:
        pv_data = json.loads(curl_get(url, timeout=20))
        pv_hosts = sorted({
            str(s.get("hostname") or "").strip().rstrip(".")
            for s in (pv_data.get("servers") or [])
            if isinstance(s, dict) and s.get("hostname")
        })
        s_nets = _resolve_aaaa_nets(pv_hosts, passes=1, workers=32, use_doh=False)
        nets.extend(s_nets)
        if s_nets:
            per_provider["ProtonVPN"] = list(collapse_nets_v6(per_provider.get("ProtonVPN", []) + s_nets))
            per_source["Live_ProtonVPN_DNS_v6"] = s_nets
        statuses.append(SourceStatus(name="Live_ProtonVPN_DNS_v6", url=url, ok=len(s_nets) > 0, raw_entries=len(s_nets), error="" if s_nets else "0 IPv6 resolved"))
    except Exception as e:
        statuses.append(SourceStatus(name="Live_ProtonVPN_DNS_v6", url=url, ok=False, error=str(e)))

    # Dedicated first-party commercial VPN ASNs announcing public IPv6 prefixes
    # (verified zero Tier 1, Apple Private Relay, and public-DNS resolver overlap).
    asn_v6_specs = [
        ("Live_Surfshark_v6", "Surfshark", "AS209854"),  # Cyberzone S.A. (Surfshark sole VPN ASN)
        ("Live_NordVPN_v6", "NordVPN", "AS136787"),      # PacketHub S.A. / TEFINCOM S.A. (NordVPN)
        ("Live_PureVPN_v6", "PureVPN", "AS206264"),      # Amarutu Technology Ltd (PureVPN / Ivacy VPN)
    ]
    for src_name, prov_name, asn in asn_v6_specs:
        url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
        cache_name = f"ripestat_announced_{asn.lower()}.json"
        try:
            raw_json = curl_get(url, timeout=20)
            save_source_cache(cache_name, raw_json)
            data = json.loads(raw_json)
            raw_v6 = []
            for p in (data.get("data") or {}).get("prefixes") or []:
                pref = str(p.get("prefix") or "").strip()
                if ":" not in pref:
                    continue
                try:
                    n = ipaddress.IPv6Network(pref, strict=False)
                    if n.is_global:
                        raw_v6.append(n)
                except ValueError:
                    continue
            s_nets, _ = filter_max_prefix_v6(collapse_nets_v6(raw_v6), min_prefixlen=29, label=src_name)
            nets.extend(s_nets)
            if s_nets:
                per_provider[prov_name] = list(collapse_nets_v6(per_provider.get(prov_name, []) + s_nets))
                per_source[src_name] = s_nets
            statuses.append(SourceStatus(name=src_name, url=url, ok=len(s_nets) > 0, raw_entries=len(s_nets), error="" if s_nets else "0 IPv6 prefixes"))
        except Exception as e:
            cached = load_source_cache(cache_name, ttl_sec=72 * 3600)
            if cached:
                try:
                    data = json.loads(cached)
                    raw_v6 = []
                    for p in (data.get("data") or {}).get("prefixes") or []:
                        pref = str(p.get("prefix") or "").strip()
                        if ":" in pref:
                            try:
                                n = ipaddress.IPv6Network(pref, strict=False)
                                if n.is_global:
                                    raw_v6.append(n)
                            except ValueError:
                                continue
                    s_nets, _ = filter_max_prefix_v6(collapse_nets_v6(raw_v6), min_prefixlen=29, label=src_name)
                    if s_nets:
                        nets.extend(s_nets)
                        per_provider[prov_name] = list(collapse_nets_v6(per_provider.get(prov_name, []) + s_nets))
                        per_source[src_name] = s_nets
                        statuses.append(SourceStatus(name=src_name, url=url, ok=True, raw_entries=len(s_nets), error=f"used cache after: {e}"))
                        continue
                except Exception:
                    pass
            statuses.append(SourceStatus(name=src_name, url=url, ok=False, error=str(e)))

    # Sticky Seen-IP Cache (TTL decay for rotating-DNS IPv6 VPN providers).
    # Keeps recently observed AAAA endpoints across runs while preserving
    # source status raw_entries strictly as fresh observations.
    v6_source_to_provider = {
        "Live_HideMe_v6": "Hide.me",
        "Live_AzireVPN_v6": "AzireVPN",
        "Live_FrootVPN_v6": "FrootVPN",
        "Live_Xeovo_v6": "Xeovo",
        "Live_CryptoStorm_v6": "CryptoStorm",
        "Live_VPNTunnel_v6": "VPNTunnel",
        "Live_ProtonVPN_DNS_v6": "Proton VPN",
    }
    base_cache_path = os.path.join(repo_root(), "lists", "vpn_observed_cache.json")
    prior_cache = load_vpn_cache(base_cache_path)
    updated_v6_cache, merged_rotating_v6, cache_stats_v6 = update_rotating_source_cache(
        prior_cache.get("ipv6", {}),
        per_source,
        family="ipv6",
        exclude_nets=list(BOGONS_V6) + list(CORE_DNS_V6) + list(never_block_v6),
    )
    for src_name, nets_merged in merged_rotating_v6.items():
        if nets_merged:
            per_source[src_name] = nets_merged
            nets.extend(nets_merged)
            if src_name == "Probe_Learned_v6":
                statuses.append(
                    SourceStatus(
                        name="Probe_Learned_v6",
                        url="https://error7.github.io/ip-lists/lists/vpn_intel/probe_learned_all_ipv6.txt",
                        ok=True,
                        raw_entries=len(nets_merged),
                    )
                )
            prov_name = v6_source_to_provider.get(src_name)
            if prov_name:
                per_provider[prov_name] = list(collapse_nets_v6(per_provider.get(prov_name, []) + nets_merged))
    # Preserve per-IP provider attribution stored on Probe_Learned_v6 sticky-cache entries.
    for ip_s, meta in (updated_v6_cache.get("Probe_Learned_v6") or {}).items():
        if not isinstance(meta, dict):
            continue
        provs = meta.get("providers")
        if not isinstance(provs, list) or not provs:
            continue
        try:
            net = ipaddress.IPv6Network(f"{ip_s}/128")
        except ValueError:
            continue
        for prov in provs:
            p_str = str(prov or "").strip()
            if p_str:
                per_provider.setdefault(p_str, []).append(net)
    total_ret = sum(s["cached_retained"] for s in cache_stats_v6.values())
    total_exp = sum(s["expired"] for s in cache_stats_v6.values())
    print(f"  Sticky DNS cache (v6):  +{total_ret:,} retained, -{total_exp:,} expired across {len(cache_stats_v6)} rotating sources")
    if cache_out_dir:
        os.makedirs(cache_out_dir, exist_ok=True)
        cache_v6_path = os.path.join(cache_out_dir, "vpn_observed_cache_v6.json")
        atomic_write_json(cache_v6_path, {"ipv6": updated_v6_cache, "stats": cache_stats_v6}, indent=2, sort_keys=True)

    annotate_source_overlap(statuses, per_source, is_v6=True)
    if out_per_source is not None:
        out_per_source.update(per_source)

    fresh_vpn_ok = sum(1 for s in statuses[statuses_start:] if s.ok and s.name != "Probe_Learned_v6")
    if fresh_vpn_ok < 2:
        print(
            f"[WARN] Ultimate VPN IPv6 quorum not met ({fresh_vpn_ok} fresh upstream source(s) succeeded); refusing cache-only build",
            file=sys.stderr,
        )
        return [], {}

    hard_excl = list(BOGONS_V6) + list(CORE_DNS_V6) + list(tier1_v6) + list(tor_v6) + list(good_bots_v6) + list(ai_bots_v6) + list(never_block_v6)
    if private_relay_v6:
        hard_excl.extend(private_relay_v6)
    final = subtract_intervals_v6(nets, hard_excl)
    # Provenance: each provider's ranges that survived into the final list
    # (a ∩ b via double subtraction, as in the IPv4 builder).
    provenance: dict[str, list[ipaddress.IPv6Network]] = {}
    for prov, pnets in sorted(per_provider.items()):
        cleaned = subtract_intervals_v6(collapse_nets_v6(pnets), hard_excl)
        kept = subtract_intervals_v6(cleaned, subtract_intervals_v6(cleaned, final))
        if kept:
            provenance[prov] = kept
    # Exclusive Tier A / Tier B IPv6 sets vs X4BNet_vpn_v6 and vs each other.
    if cache_out_dir:
        from lib.vpn_cache import ROTATING_DNS_SOURCES_V6, SOURCE_CONFIDENCE_TIERS

        tier_a_v6_raw = [
            n
            for sname, snets in per_source.items()
            if SOURCE_CONFIDENCE_TIERS.get(sname) == "tier_a_verified"
            for n in snets
        ]
        tier_b_v6_raw = [
            n for sname, snets in per_source.items() if sname in ROTATING_DNS_SOURCES_V6 for n in snets
        ]
        agg_v6 = collapse_nets_v6(per_source.get("X4BNet_vpn_v6", []))
        ta_c = subtract_intervals_v6(collapse_nets_v6(tier_a_v6_raw), hard_excl)
        ta_c = subtract_intervals_v6(ta_c, subtract_intervals_v6(ta_c, final))
        tb_c = subtract_intervals_v6(collapse_nets_v6(tier_b_v6_raw), hard_excl)
        tb_c = subtract_intervals_v6(tb_c, subtract_intervals_v6(tb_c, final))
        tier_a_v6_excl = subtract_intervals_v6(ta_c, agg_v6 + tb_c)
        tier_b_v6_excl = subtract_intervals_v6(tb_c, agg_v6 + ta_c)
        tier_excl_v6_path = os.path.join(cache_out_dir, "vpn_tier_exclusive_v6.json")
        atomic_write_json(
            tier_excl_v6_path,
            {
                "basis": "vs_aggregates_and_other_lists",
                "tier_a": [str(n) for n in tier_a_v6_excl],
                "tier_b": [str(n) for n in tier_b_v6_excl],
                "curated_live_new": [str(n) for n in tier_b_v6_excl],
            },
            indent=2,
        )
        print(f"  Exclusive vs aggs (v6): Tier A={len(tier_a_v6_excl):,}, Tier B={len(tier_b_v6_excl):,}")

    return final, provenance


def build_tier2_v6(
    tier1_v6: list[ipaddress.IPv6Network],
    tier3_v6: list[ipaddress.IPv6Network],
    vpn_v6: list[ipaddress.IPv6Network],
    good_bots_v6: list[ipaddress.IPv6Network],
    ai_bots_v6: list[ipaddress.IPv6Network],
    private_relay_v6: list[ipaddress.IPv6Network],
    never_block_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv6Network]:
    url = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt"
    try:
        nets = parse_v6(curl_get(url))
        nets, _ = filter_max_prefix_v6(nets, min_prefixlen=24, label="X4BNet_datacenter_v6")
        if not nets:
            raise RuntimeError("0 valid IPv6 prefixes parsed from X4BNet_datacenter_v6")
        statuses.append(SourceStatus(name="X4BNet_datacenter_v6", url=url, ok=True, raw_entries=len(nets)))
        annotate_source_overlap(statuses, {"X4BNet_datacenter_v6": nets}, is_v6=True)
        return subtract_intervals_v6(
            nets,
            BOGONS_V6 + tier1_v6 + tier3_v6 + vpn_v6 + good_bots_v6 + ai_bots_v6 + private_relay_v6 + never_block_v6,
        )
    except Exception as e:
        statuses.append(SourceStatus(name="X4BNet_datacenter_v6", url=url, ok=False, error=str(e)))
        return []


def build_top100k_v6(
    nets: list[ipaddress.IPv6Network], cap: int = 100_000
) -> list[ipaddress.IPv6Network]:
    """Return an EDL-safe (<= cap entries) collapsed IPv6 subset prioritizing broadest prefixes."""
    collapsed = collapse_nets_v6(nets)
    if len(collapsed) <= cap:
        return collapsed
    ranked = sorted(collapsed, key=lambda n: (n.prefixlen, int(n.network_address)))
    return collapse_nets_v6(ranked[:cap])


def build_scanners_v6(
    good_bots_v6: list[ipaddress.IPv6Network],
    never_block_v6: list[ipaddress.IPv6Network],
    statuses: list[SourceStatus],
    *,
    cdn_guard_v6: list[ipaddress.IPv6Network] | None = None,
) -> list[ipaddress.IPv6Network]:
    url = "https://raw.githubusercontent.com/OpenFilters/internet-scanners/main/cidr/scanners_v6.txt"
    try:
        nets = parse_v6(curl_get(url, timeout=45))
        nets, _ = filter_max_prefix_v6(nets, min_prefixlen=28, label="OpenFilters_scanners_v6")
        if not nets:
            raise RuntimeError("0 valid IPv6 prefixes parsed from OpenFilters_scanners_v6")
        statuses.append(SourceStatus(name="OpenFilters_scanners_v6", url=url, ok=True, raw_entries=len(nets)))
        annotate_source_overlap(statuses, {"OpenFilters_scanners_v6": nets}, is_v6=True)
        return subtract_intervals_v6(
            nets,
            BOGONS_V6 + CORE_DNS_V6 + (cdn_guard_v6 or []) + good_bots_v6 + never_block_v6,
        )
    except Exception as e:
        statuses.append(SourceStatus(name="OpenFilters_scanners_v6", url=url, ok=False, error=str(e)))
        return []


def main() -> None:
    parser = argparse.ArgumentParser(description="Build IPv6 lists at parity with IPv4.")
    parser.add_argument("out_dir", nargs="?", default="lists")
    parser.add_argument("--report-dir", default="")
    parser.add_argument("--skip-siem", action="store_true", help="Skip rebuilding siem_enrichment_ipv6.csv")
    parser.add_argument("--vpn-only", action="store_true", help="Rebuild only ultimate_vpn_ipv6 and VPN-dependent IPv6 presets from seeded lists")
    args = parser.parse_args()

    v6_dir = os.path.join(args.out_dir, "ipv6")
    os.makedirs(v6_dir, exist_ok=True)
    never_block_v6 = load_overrides_v6("never_block.txt")
    force_block_v6 = load_overrides_v6("force_block.txt")
    statuses: list[SourceStatus] = []

    tier1_v6_src: dict[str, list[ipaddress.IPv6Network]] = {}
    good_v6_src: dict[str, list[ipaddress.IPv6Network]] = {}
    ai_v6_src: dict[str, list[ipaddress.IPv6Network]] = {}
    tor_v6_src: dict[str, list[ipaddress.IPv6Network]] = {}
    malware_v6_src: dict[str, list[ipaddress.IPv6Network]] = {}
    vpn_v6_src: dict[str, list[ipaddress.IPv6Network]] = {}

    def _load_seeded_v6(fname: str) -> list[ipaddress.IPv6Network]:
        p = os.path.join(v6_dir, fname)
        if not os.path.exists(p):
            return []
        try:
            with open(p, encoding="utf-8") as sf:
                return collapse_nets_v6(parse_v6(sf.read()))
        except OSError:
            return []

    if args.vpn_only:
        tier1_v6 = _load_seeded_v6("dc_tier1_high_credibility_ipv6.txt")
        if not tier1_v6:
            raise RuntimeError("Missing seeded dc_tier1_high_credibility_ipv6.txt for --vpn-only mode")
        eff_good_bots_v6 = _load_seeded_v6("good_bots_ipv6.txt")
        eff_ai_bots_v6 = _load_seeded_v6("ai_bots_ipv6.txt")
        eff_private_relay_v6 = _load_seeded_v6("icloud_private_relay_ipv6.txt")
        eff_tor_v6 = _load_seeded_v6("tor_exit_nodes_ipv6.txt")
        eff_malware_v6 = _load_seeded_v6("malware_threats_ipv6.txt")
        eff_tier3_v6 = _load_seeded_v6("dc_tier3_low_reputability_ipv6.txt")
        eff_unann_v6 = _load_seeded_v6("unannounced_ranges_ipv6.txt")
        eff_bad_bots_v6 = _load_seeded_v6("bad_bots_ipv6.txt")
        eff_scanners_v6 = _load_seeded_v6("internet_scanners_ipv6.txt")
        seeded_tier2_v6 = _load_seeded_v6("dc_tier2_medium_questionable_ipv6.txt")
        # Build narrow cdn_guard_v6 from core DNS + Cloudflare/Fastly/GitHub caches (not full tier1_v6)
        cdn_guard_parts: list[ipaddress.IPv6Network] = list(CORE_DNS_V6)
        cf_cached = load_source_cache("cloudflare_ips_v6.txt", ttl_sec=720 * 3600)
        if cf_cached:
            cdn_guard_parts.extend(parse_v6(cf_cached))
        fastly_cached = load_source_cache("fastly_public_ip_list.json", ttl_sec=720 * 3600)
        if fastly_cached:
            try:
                cdn_guard_parts.extend(
                    ipaddress.IPv6Network(c, strict=False)
                    for c in json.loads(fastly_cached).get("ipv6_addresses", [])
                    if ":" in c
                )
            except Exception:
                pass
        gh_cached = load_source_cache("github_meta.json", ttl_sec=720 * 3600)
        if gh_cached:
            try:
                ghj = json.loads(gh_cached)
                for val in ghj.values():
                    if isinstance(val, list):
                        for item in val:
                            if isinstance(item, str) and ":" in item:
                                try:
                                    cdn_guard_parts.append(ipaddress.IPv6Network(item, strict=False))
                                except ValueError:
                                    pass
            except Exception:
                pass
        cdn_guard_v6 = collapse_nets_v6(cdn_guard_parts)
        vpn_v6, vpn_v6_provenance = build_vpn_v6(
            tier1_v6,
            eff_tor_v6,
            eff_good_bots_v6,
            eff_ai_bots_v6,
            never_block_v6,
            statuses,
            private_relay_v6=eff_private_relay_v6,
            cache_out_dir=args.report_dir or args.out_dir,
            out_per_source=vpn_v6_src,
        )
        eff_vpn_v6 = vpn_v6 or _load_seeded_v6("ultimate_vpn_ipv6.txt")
        tier2_v6 = subtract_intervals_v6(
            seeded_tier2_v6,
            BOGONS_V6 + tier1_v6 + eff_tier3_v6 + eff_unann_v6 + eff_vpn_v6 + eff_good_bots_v6 + eff_ai_bots_v6 + eff_private_relay_v6 + never_block_v6,
        )
        block_guard_v6 = BOGONS_V6 + cdn_guard_v6 + eff_good_bots_v6 + never_block_v6
        perim_vpn_v6 = subtract_intervals_v6(
            collapse_nets_v6(eff_tier3_v6 + eff_unann_v6 + eff_malware_v6 + eff_tor_v6 + eff_bad_bots_v6 + eff_vpn_v6 + force_block_v6),
            block_guard_v6,
        )
        challenge_tag_v6 = subtract_intervals_v6(
            collapse_nets_v6(eff_vpn_v6 + (tier2_v6 or seeded_tier2_v6) + eff_scanners_v6 + eff_private_relay_v6 + eff_ai_bots_v6),
            block_guard_v6,
        )
        outputs = [
            ("ultimate_vpn_ipv6.txt", vpn_v6),
            ("dc_tier2_medium_questionable_ipv6.txt", tier2_v6),
            ("dc_tier2_medium_questionable_top100k_ipv6.txt", build_top100k_v6(tier2_v6)),
            ("block_perimeter_plus_vpn_ipv6.txt", perim_vpn_v6),
            ("challenge_tag_all_ipv6.txt", challenge_tag_v6),
        ]
        print("=== IPv6 VPN-ONLY SUMMARY ===")
        outputs_report: dict[str, dict] = {}
        for fname, nets in outputs:
            outputs_report[fname[: -len(".txt")]] = {"entries": len(nets), "written": bool(nets)}
            if not nets:
                print(f"  [EMPTY] {fname}: 0 entries — nothing written", file=sys.stderr)
                continue
            path = os.path.join(v6_dir, fname)
            atomic_write_list(path, nets)
            print(f"  {fname:38} entries={len(nets):6,} ({os.path.getsize(path) / 1024:,.1f} KB)")
        prov_dir = os.path.join(args.out_dir, "provenance")
        os.makedirs(prov_dir, exist_ok=True)
        prov_path = os.path.join(prov_dir, "ultimate_vpn_ipv6_providers.json")
        prov_tmp = f"{prov_path}.tmp.{os.getpid()}"
        with open(prov_tmp, "w", encoding="utf-8") as pf:
            json.dump(
                {
                    "list": "ultimate_vpn_ipv6",
                    "providers": {k: [str(n) for n in v] for k, v in vpn_v6_provenance.items()},
                },
                pf,
                indent=2,
                sort_keys=True,
            )
        os.replace(prov_tmp, prov_path)
        save_source_provenance(args.out_dir, "ultimate_vpn_ipv6", vpn_v6_src, is_v6=True, allowed_nets=vpn_v6)
        if args.report_dir:
            save_source_report(args.report_dir, "ipv6_lists", statuses)
            os.makedirs(args.report_dir, exist_ok=True)
            with open(os.path.join(args.report_dir, "build_outputs_ipv6.json"), "w", encoding="utf-8") as f:
                json.dump({"builder": "build_ipv6_lists", "outputs": outputs_report}, f, indent=2)
        return

    tier1_v6, cdn_guard_v6 = build_tier1_v6(statuses, out_per_source=tier1_v6_src)
    tier3_v6 = build_tier3_v6(tier1_v6, never_block_v6, statuses)
    good_bots_v6 = build_good_bots_v6(statuses, out_per_source=good_v6_src)
    eff_good_bots_v6 = good_bots_v6 or _load_seeded_v6("good_bots_ipv6.txt")
    ai_bots_v6 = build_ai_bots_v6(eff_good_bots_v6, statuses, out_per_source=ai_v6_src)
    eff_ai_bots_v6 = ai_bots_v6 or _load_seeded_v6("ai_bots_ipv6.txt")
    private_relay_v6 = build_private_relay_v6(never_block_v6, statuses)
    eff_private_relay_v6 = private_relay_v6 or _load_seeded_v6("icloud_private_relay_ipv6.txt")
    warp_v6 = build_cloudflare_warp_egress_v6(
        eff_private_relay_v6,
        never_block_v6,
        statuses,
        cf_cdn_v6=tier1_v6_src.get("Cloudflare_CDN_v6"),
    )
    tor_v6 = build_tor_v6(
        never_block_v6,
        statuses,
        cdn_guard_v6=cdn_guard_v6,
        good_bots_v6=eff_good_bots_v6,
        out_per_source=tor_v6_src,
    )
    eff_tor_v6 = tor_v6 or _load_seeded_v6("tor_exit_nodes_ipv6.txt")
    malware_v6 = build_malware_v6(
        cdn_guard_v6, eff_good_bots_v6, eff_ai_bots_v6, never_block_v6, force_block_v6, statuses, out_per_source=malware_v6_src
    )
    eff_malware_v6 = malware_v6 or _load_seeded_v6("malware_threats_ipv6.txt")
    vpn_v6, vpn_v6_provenance = build_vpn_v6(
        tier1_v6,
        eff_tor_v6,
        eff_good_bots_v6,
        eff_ai_bots_v6,
        never_block_v6,
        statuses,
        private_relay_v6=eff_private_relay_v6,
        cache_out_dir=args.report_dir or args.out_dir,
        out_per_source=vpn_v6_src,
    )
    eff_vpn_v6 = vpn_v6 or _load_seeded_v6("ultimate_vpn_ipv6.txt")
    eff_tier3_v6 = tier3_v6 or _load_seeded_v6("dc_tier3_low_reputability_ipv6.txt")
    tier2_v6 = build_tier2_v6(
        tier1_v6, eff_tier3_v6, eff_vpn_v6, eff_good_bots_v6, eff_ai_bots_v6, eff_private_relay_v6, never_block_v6, statuses
    )
    eff_tier2_v6 = tier2_v6 or _load_seeded_v6("dc_tier2_medium_questionable_ipv6.txt")
    scanners_v6 = build_scanners_v6(eff_good_bots_v6, never_block_v6, statuses, cdn_guard_v6=cdn_guard_v6)
    eff_scanners_v6 = scanners_v6 or _load_seeded_v6("internet_scanners_ipv6.txt")
    bad_bots_v6 = build_bad_bots_v6(
        tier1_v6, cdn_guard_v6, eff_good_bots_v6, eff_ai_bots_v6, eff_malware_v6, never_block_v6, statuses
    )
    eff_bad_bots_v6 = bad_bots_v6 or _load_seeded_v6("bad_bots_ipv6.txt")

    block_guard_v6 = BOGONS_V6 + cdn_guard_v6 + eff_good_bots_v6 + never_block_v6

    hc_v6 = subtract_intervals_v6(
        collapse_nets_v6(eff_tier3_v6 + eff_malware_v6 + eff_tor_v6 + force_block_v6),
        block_guard_v6,
    )
    strict_v6 = subtract_intervals_v6(
        collapse_nets_v6(eff_tier3_v6 + eff_malware_v6 + eff_tor_v6 + eff_bad_bots_v6 + force_block_v6),
        block_guard_v6,
    )
    perim_vpn_v6 = subtract_intervals_v6(
        collapse_nets_v6(eff_tier3_v6 + eff_malware_v6 + eff_tor_v6 + eff_bad_bots_v6 + eff_vpn_v6 + force_block_v6),
        block_guard_v6,
    )
    perim_scanners_v6 = subtract_intervals_v6(
        collapse_nets_v6(eff_tier3_v6 + eff_malware_v6 + eff_tor_v6 + eff_bad_bots_v6 + eff_scanners_v6 + force_block_v6),
        block_guard_v6,
    )
    challenge_tag_v6 = subtract_intervals_v6(
        collapse_nets_v6(eff_vpn_v6 + eff_tier2_v6 + eff_scanners_v6 + eff_private_relay_v6 + eff_ai_bots_v6),
        block_guard_v6,
    )
    allow_trusted_v6 = subtract_intervals_v6(
        collapse_nets_v6(tier1_v6 + eff_good_bots_v6),
        BOGONS_V6,
    )

    outputs = [
        ("block_high_confidence_ipv6.txt", hc_v6),
        ("block_strict_perimeter_ipv6.txt", strict_v6),
        ("block_perimeter_plus_vpn_ipv6.txt", perim_vpn_v6),
        ("block_perimeter_plus_scanners_ipv6.txt", perim_scanners_v6),
        ("challenge_tag_all_ipv6.txt", challenge_tag_v6),
        ("allow_trusted_all_ipv6.txt", allow_trusted_v6),
        ("malware_threats_ipv6.txt", malware_v6),
        ("bad_bots_ipv6.txt", bad_bots_v6),
        ("dc_tier3_low_reputability_ipv6.txt", tier3_v6),
        ("tor_exit_nodes_ipv6.txt", tor_v6),
        ("ultimate_vpn_ipv6.txt", vpn_v6),
        ("internet_scanners_ipv6.txt", scanners_v6),
        ("dc_tier2_medium_questionable_ipv6.txt", tier2_v6),
        ("dc_tier2_medium_questionable_top100k_ipv6.txt", build_top100k_v6(tier2_v6)),
        ("dc_tier1_high_credibility_ipv6.txt", tier1_v6),
        ("good_bots_ipv6.txt", good_bots_v6),
        ("ai_bots_ipv6.txt", ai_bots_v6),
        ("icloud_private_relay_ipv6.txt", private_relay_v6),
        ("cloudflare_warp_egress_ipv6.txt", warp_v6),
    ]

    print("=== IPv6 LISTS SUMMARY ===")
    outputs_report: dict[str, dict] = {}
    for fname, nets in outputs:
        outputs_report[fname[: -len(".txt")]] = {"entries": len(nets), "written": bool(nets)}
        if not nets:
            # NOT silent: recorded in build_outputs_ipv6.json below and
            # surfaced by the validator as a manifest missing_lists warning.
            print(
                f"  [EMPTY] {fname}: 0 entries — nothing written; recorded in the "
                "build outputs report for the validator to surface",
                file=sys.stderr,
            )
            continue
        path = os.path.join(v6_dir, fname)
        atomic_write_list(path, nets)
        print(f"  {fname:38} entries={len(nets):6,} ({os.path.getsize(path) / 1024:,.1f} KB)")

    # Unified SIEM Enrichment CSV for IPv6
    if args.skip_siem:
        print("  siem_enrichment_ipv6.csv               skipped (--skip-siem; existing preserved)")
    else:
        siem_specs_v6 = [
            ("malware_threats_ipv6.txt", "malware_c2", "critical", "block", "malware_threats_ipv6"),
            ("dc_tier3_low_reputability_ipv6.txt", "bulletproof_hosting", "critical", "block", "dc_tier3_low_reputability_ipv6"),
            ("tor_exit_nodes_ipv6.txt", "tor_exit", "high", "block_or_challenge", "tor_exit_nodes_ipv6"),
            ("bad_bots_ipv6.txt", "bad_bot", "high", "block", "bad_bots_ipv6"),
            ("ultimate_vpn_ipv6.txt", "vpn", "medium", "step_up_or_block", "ultimate_vpn_ipv6"),
            ("internet_scanners_ipv6.txt", "internet_scanner", "low", "tag_or_suppress", "internet_scanners_ipv6"),
            ("dc_tier2_medium_questionable_ipv6.txt", "datacenter_tier2", "medium", "challenge_or_tag", "dc_tier2_medium_questionable_ipv6"),
            ("icloud_private_relay_ipv6.txt", "privacy_relay", "low", "tag_or_step_up", "icloud_private_relay_ipv6"),
            ("cloudflare_warp_egress_ipv6.txt", "warp_egress", "low", "tag_or_challenge", "cloudflare_warp_egress_ipv6"),
            ("ai_bots_ipv6.txt", "ai_crawler", "info", "govern", "ai_bots_ipv6"),
            ("good_bots_ipv6.txt", "good_bot", "benign", "allow", "good_bots_ipv6"),
            ("dc_tier1_high_credibility_ipv6.txt", "datacenter_tier1", "benign", "allow_or_tag", "dc_tier1_high_credibility_ipv6"),
        ]
        siem_v6_path = os.path.join(args.out_dir, "siem_enrichment_ipv6.csv")
        siem_tmp = f"{siem_v6_path}.tmp.{os.getpid()}"
        rows = 0
        with open(siem_tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write("cidr,category,risk,recommended_action,list_name\n")
            for fname, category, risk, action, list_name in siem_specs_v6:
                fpath = os.path.join(v6_dir, fname)
                if not os.path.exists(fpath):
                    continue
                with open(fpath, encoding="utf-8") as src:
                    for line in src:
                        cidr = line.strip()
                        if cidr:
                            if "/" not in cidr:
                                cidr = f"{cidr}/128"
                            f.write(f"{cidr},{category},{risk},{action},{list_name}\n")
                            rows += 1
        os.replace(siem_tmp, siem_v6_path)
        print(f"  siem_enrichment_ipv6.csv               rows={rows:7,} ({os.path.getsize(siem_v6_path) / 1024:,.1f} KB)")

    # Per-provider VPN provenance (see build_vpn_v6): persisted next to the
    # lists — staging under run_all; validate_and_score.py promotes it into
    # lists/provenance/. Consumed by build_enrichment.py.
    prov_dir = os.path.join(args.out_dir, "provenance")
    os.makedirs(prov_dir, exist_ok=True)
    prov_path = os.path.join(prov_dir, "ultimate_vpn_ipv6_providers.json")
    prov_tmp = f"{prov_path}.tmp.{os.getpid()}"
    with open(prov_tmp, "w", encoding="utf-8") as pf:
        json.dump(
            {
                "list": "ultimate_vpn_ipv6",
                "providers": {k: [str(n) for n in v] for k, v in vpn_v6_provenance.items()},
            },
            pf,
            indent=2,
            sort_keys=True,
        )
    os.replace(prov_tmp, prov_path)
    print(f"  ultimate_vpn_ipv6 provenance: {len(vpn_v6_provenance)} providers -> {prov_path}")

    save_source_provenance(args.out_dir, "dc_tier1_high_credibility_ipv6", tier1_v6_src, is_v6=True, allowed_nets=tier1_v6)
    save_source_provenance(args.out_dir, "good_bots_ipv6", good_v6_src, is_v6=True, allowed_nets=good_bots_v6)
    save_source_provenance(args.out_dir, "ai_bots_ipv6", ai_v6_src, is_v6=True, allowed_nets=ai_bots_v6)
    save_source_provenance(args.out_dir, "tor_exit_nodes_ipv6", tor_v6_src, is_v6=True, allowed_nets=tor_v6)
    save_source_provenance(args.out_dir, "malware_threats_ipv6", malware_v6_src, is_v6=True, allowed_nets=malware_v6)
    save_source_provenance(args.out_dir, "ultimate_vpn_ipv6", vpn_v6_src, is_v6=True, allowed_nets=vpn_v6)

    if args.report_dir:
        save_source_report(args.report_dir, "ipv6_lists", statuses)
        os.makedirs(args.report_dir, exist_ok=True)
        with open(os.path.join(args.report_dir, "build_outputs_ipv6.json"), "w", encoding="utf-8") as f:
            json.dump({"builder": "build_ipv6_lists", "outputs": outputs_report}, f, indent=2)


if __name__ == "__main__":
    main()
