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
      (Spamhaus DROP v4 + SANS DShield Top 20 + Proofpoint ET Block-IPs,
      with max-prefix cap </16 rejected, and BOGONS + Tier 1 + never_block subtracted).
      Safe to block on sight without stale fullbogons collateral.

  - dc_tier2_medium_questionable.txt:
      General, budget VPS, bare-metal, and questionable hosting datacenters
      (X4BNet/datacenter with max-prefix cap </13 rejected, minus Tier 1, Tier 3,
      BOGONS, and never_block; build_presets.py also subtracts VPNs, Good/AI Bots,
      and iCloud Private Relay in the final hygiene pass).
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    AKAMAI_CORE,
    AZURE_SERVICE_TAGS_PAGE,
    BOGONS,
    CORE_DNS_AND_APPLE,
    TOTAL_IPV4,
    SourceStatus,
    annotate_source_overlap,
    atomic_write_list,
    curl_get,
    fetch_azure_service_tags,
    filter_max_prefix,
    load_overrides,
    load_source_cache,
    nets_content_sha256,
    overlap_count,
    parse_v4,
    save_source_cache,
    save_source_provenance,
    save_source_report,
    shared_cache_has_family,
    subtract_intervals,
)


def parse_dshield_block(text: str) -> list[ipaddress.IPv4Network]:
    """Parse SANS DShield block.txt (tab-separated start_ip, end_ip, prefixlen)."""
    nets: list[ipaddress.IPv4Network] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.lower().startswith("start"):
            continue
        parts = s.split()
        if len(parts) >= 3:
            try:
                nets.append(ipaddress.IPv4Network(f"{parts[0]}/{parts[2]}", strict=False))
            except ValueError:
                pass
    return nets


def build_tier1(
    statuses: list[SourceStatus],
    *,
    out_per_source: dict[str, list[ipaddress.IPv4Network]] | None = None,
) -> list[ipaddress.IPv4Network]:
    """Tier 1: Critical Infrastructure, Hyperscalers & Major CDNs."""
    nets: list[ipaddress.IPv4Network] = [*CORE_DNS_AND_APPLE, *AKAMAI_CORE]
    per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    ok_count = 0

    def record(name: str, url: str, fetched: list[ipaddress.IPv4Network], error: str = "") -> None:
        nonlocal ok_count
        fetched, _ = filter_max_prefix(fetched, min_prefixlen=8, label=name)
        if not fetched:
            raise RuntimeError(f"0 valid IPv4 prefixes parsed from {name}")
        nets.extend(fetched)
        per_source[name] = fetched
        statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(fetched), error=error))
        ok_count += 1

    def fetch_cached(name: str, url: str, cache_name: str, parser_fn) -> None:
        try:
            raw = curl_get(url)
            s_nets = parser_fn(raw)
            s_nets, _ = filter_max_prefix(s_nets, min_prefixlen=8, label=name)
            if not s_nets:
                raise RuntimeError(f"0 valid IPv4 prefixes parsed from {name}")
            save_source_cache(
                cache_name,
                raw,
                preserve_if=lambda payload, cn=cache_name: shared_cache_has_family(cn, payload, "v6"),
            )
            nets.extend(s_nets)
            per_source[name] = s_nets
            statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(s_nets)))
            nonlocal ok_count
            ok_count += 1
        except Exception as e:
            cached_raw = load_source_cache(cache_name)
            if cached_raw:
                try:
                    c_nets = parser_fn(cached_raw)
                    c_nets, _ = filter_max_prefix(c_nets, min_prefixlen=8, label=name)
                    if c_nets:
                        nets.extend(c_nets)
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
                        print(f"[WARN] {name} failed ({e}); reused {len(c_nets)} cached IPv4 prefixes", file=sys.stderr)
                        return
                except Exception:
                    pass
            statuses.append(SourceStatus(name=name, url=url, ok=False, error=str(e)))
            print(f"[WARN] {name} failed: {e}", file=sys.stderr)

    # 1. jhassine/server-ip-addresses (Azure, AWS, GCP, Cloudflare, OCI)
    url = "https://raw.githubusercontent.com/jhassine/server-ip-addresses/master/data/datacenters.csv"
    try:
        jh_csv = curl_get(url)
        s_nets = []
        for row in csv.DictReader(io.StringIO(jh_csv)):
            c = (row.get("cidr") or "").strip()
            if c and ":" not in c:
                try:
                    s_nets.append(ipaddress.IPv4Network(c, strict=False))
                except ValueError:
                    pass
        record("jhassine_datacenters", url, s_nets)
    except Exception as e:
        statuses.append(SourceStatus(name="jhassine_datacenters", url=url, ok=False, error=str(e)))
        print(f"[WARN] jhassine_datacenters failed: {e}", file=sys.stderr)

    # 2. Official AWS
    fetch_cached(
        "AWS_official",
        "https://ip-ranges.amazonaws.com/ip-ranges.json",
        "aws_ip_ranges.json",
        lambda raw: [
            ipaddress.IPv4Network(p["ip_prefix"], strict=False)
            for p in json.loads(raw).get("prefixes", [])
            if "ip_prefix" in p
        ],
    )

    # 2b. Official Microsoft Azure ServiceTags
    try:
        az_url, s_nets, _az_v6 = fetch_azure_service_tags(timeout=60)
        if not s_nets:
            raise RuntimeError("0 IPv4 prefixes returned")
        record("Azure_official", az_url, s_nets)
    except Exception as e:
        statuses.append(SourceStatus(name="Azure_official", url=AZURE_SERVICE_TAGS_PAGE, ok=False, error=str(e)))
        print(f"[WARN] Azure_official failed: {e}", file=sys.stderr)

    # 3. Official Google (services + GCP)
    for name, url, cache_name in (
        ("Google_services", "https://www.gstatic.com/ipranges/goog.json", "google_goog.json"),
        ("Google_GCP", "https://www.gstatic.com/ipranges/cloud.json", "google_cloud.json"),
    ):
        fetch_cached(
            name,
            url,
            cache_name,
            lambda raw: [
                ipaddress.IPv4Network(p["ipv4Prefix"], strict=False)
                for p in json.loads(raw).get("prefixes", [])
                if "ipv4Prefix" in p
            ],
        )

    # 4. Official Oracle Cloud (OCI)
    fetch_cached(
        "Oracle_OCI",
        "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
        "oracle_oci_ipv4.json",
        lambda raw: [
            ipaddress.IPv4Network(c["cidr"], strict=False)
            for reg in json.loads(raw).get("regions", [])
            for c in reg.get("cidrs", [])
            if c.get("cidr") and ":" not in c["cidr"]
        ],
    )

    # 5. Official Cloudflare
    fetch_cached(
        "Cloudflare_CDN",
        "https://www.cloudflare.com/ips-v4",
        "cloudflare_ips_v4.txt",
        parse_v4,
    )

    # 6. Official Fastly CDN (shared cache with Fastly_CDN_v6 & guard fallback)
    fetch_cached(
        "Fastly_CDN",
        "https://api.fastly.com/public-ip-list",
        "fastly_public_ip_list.json",
        lambda raw: [
            ipaddress.IPv4Network(c, strict=False)
            for c in json.loads(raw).get("addresses", [])
            if ":" not in c
        ],
    )

    # 7. Official GitHub (uses GITHUB_TOKEN automatically via curl_get; shared cache)
    fetch_cached(
        "GitHub_official",
        "https://api.github.com/meta",
        "github_meta.json",
        lambda raw: [
            ipaddress.IPv4Network(c, strict=False)
            for k in ("hooks", "web", "api", "git", "packages", "pages", "actions")
            for c in json.loads(raw).get(k, [])
            if ":" not in c
        ],
    )

    # 8. Official Atlassian Cloud IP ranges (shared cache with Atlassian_Cloud_v6)
    def _parse_atlassian_v4(raw: str) -> list[ipaddress.IPv4Network]:
        out = []
        for item in json.loads(raw).get("items", []):
            cidr = (item.get("cidr") or "").strip() if isinstance(item, dict) else ""
            if cidr and ":" not in cidr:
                try:
                    out.append(ipaddress.IPv4Network(cidr, strict=False))
                except ValueError:
                    pass
        return out

    fetch_cached(
        "Atlassian_Cloud",
        "https://ip-ranges.atlassian.com/",
        "atlassian_ip_ranges.json",
        _parse_atlassian_v4,
    )

    # 9. Official Microsoft 365 Worldwide Endpoints (shared cache with Microsoft_365_v6)
    def _parse_m365_v4(raw: str) -> list[ipaddress.IPv4Network]:
        out = []
        seen: set[str] = set()
        for entry in json.loads(raw):
            for ip_tok in entry.get("ips", []) if isinstance(entry, dict) else []:
                if isinstance(ip_tok, str) and ":" not in ip_tok and ip_tok not in seen:
                    seen.add(ip_tok)
                    try:
                        out.append(ipaddress.IPv4Network(ip_tok, strict=False))
                    except ValueError:
                        pass
        return out

    fetch_cached(
        "Microsoft_365",
        "https://endpoints.office.com/endpoints/worldwide?clientrequestid=b10c5ed1-bad1-445f-b386-b919946339a7",
        "m365_worldwide.json",
        _parse_m365_v4,
    )

    if ok_count < 3:
        raise RuntimeError(f"Tier 1 quorum not met: only {ok_count} upstream sources succeeded")

    annotate_source_overlap(statuses, per_source)
    if out_per_source is not None:
        out_per_source.update(per_source)
    return subtract_intervals(nets, BOGONS)


def build_tier3(
    tier1: list[ipaddress.IPv4Network],
    never_block: list[ipaddress.IPv4Network],
    statuses: list[SourceStatus],
    *,
    out_per_source: dict[str, list[ipaddress.IPv4Network]] | None = None,
) -> list[ipaddress.IPv4Network]:
    """Tier 3: Low Reputability / High-Risk & Bulletproof Netblocks (Block on sight)."""
    nets: list[ipaddress.IPv4Network] = []
    per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    ok_count = 0

    # 1. Spamhaus DROP v4 (hijacked / cybercrime-controlled netblocks; includes legacy EDROP)
    url = "https://www.spamhaus.org/drop/drop_v4.json"
    try:
        drop_raw = curl_get(url)
        s_nets = []
        for line in drop_raw.splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if "cidr" in obj:
                s_nets.append(ipaddress.IPv4Network(obj["cidr"], strict=False))
        if not s_nets:
            raise RuntimeError("0 IPv4 prefixes parsed from Spamhaus_DROP_v4")
        nets.extend(s_nets)
        per_source["Spamhaus_DROP_v4"] = s_nets
        statuses.append(SourceStatus(name="Spamhaus_DROP_v4", url=url, ok=True, raw_entries=len(s_nets)))
        ok_count += 1
    except Exception as e:
        statuses.append(SourceStatus(name="Spamhaus_DROP_v4", url=url, ok=False, error=str(e)))
        print(f"[WARN] Spamhaus_DROP_v4 failed: {e}", file=sys.stderr)

    # 2. SANS DShield Top 20 attacking /24 subnets
    url = "https://feeds.dshield.org/block.txt"
    try:
        s_nets = parse_dshield_block(curl_get(url))
        if not s_nets:
            raise RuntimeError("0 IPv4 prefixes parsed from SANS_DShield_Top20")
        nets.extend(s_nets)
        per_source["SANS_DShield_Top20"] = s_nets
        statuses.append(
            SourceStatus(
                name="SANS_DShield_Top20",
                url=url,
                ok=True,
                raw_entries=len(s_nets),
                content_sha256=nets_content_sha256(s_nets),
            )
        )
        ok_count += 1
    except Exception as e:
        statuses.append(SourceStatus(name="SANS_DShield_Top20", url=url, ok=False, error=str(e)))
        print(f"[WARN] SANS_DShield_Top20 failed: {e}", file=sys.stderr)

    # 3. Proofpoint Emerging Threats Firewall Block IPs (Spamhaus + DShield + abuse.ch — no stale fullbogons)
    url = "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt"
    try:
        s_nets = parse_v4(curl_get(url))
        if not s_nets:
            raise RuntimeError("0 IPv4 prefixes parsed from ET_Firewall_Block_IPs")
        nets.extend(s_nets)
        per_source["ET_Firewall_Block_IPs"] = s_nets
        statuses.append(SourceStatus(name="ET_Firewall_Block_IPs", url=url, ok=True, raw_entries=len(s_nets)))
        ok_count += 1
    except Exception as e:
        statuses.append(SourceStatus(name="ET_Firewall_Block_IPs", url=url, ok=False, error=str(e)))
        print(f"[WARN] ET_Firewall_Block_IPs failed: {e}", file=sys.stderr)

    if ok_count < 1:
        raise RuntimeError("Tier 3 quorum not met: 0 upstream sources succeeded")

    annotate_source_overlap(statuses, per_source)
    if out_per_source is not None:
        out_per_source.update(per_source)
    # Guardrail: reject overly broad prefixes (< /16) from Tier 3 block-on-sight list
    nets, _ = filter_max_prefix(nets, min_prefixlen=16, label="dc_tier3_low_reputability")
    return subtract_intervals(nets, BOGONS + tier1 + never_block)


def build_tier2(
    tier1: list[ipaddress.IPv4Network],
    tier3: list[ipaddress.IPv4Network],
    never_block: list[ipaddress.IPv4Network],
    statuses: list[SourceStatus],
) -> list[ipaddress.IPv4Network]:
    """Tier 2: Medium Credibility / General & Questionable Datacenters (VPS/Bare-Metal)."""
    nets: list[ipaddress.IPv4Network] = []
    per_source: dict[str, list[ipaddress.IPv4Network]] = {}
    ok_count = 0

    url = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt"
    try:
        s_nets = parse_v4(curl_get(url))
        if not s_nets:
            raise RuntimeError("0 IPv4 prefixes parsed from X4BNet_datacenter")
        nets.extend(s_nets)
        per_source["X4BNet_datacenter"] = s_nets
        statuses.append(SourceStatus(name="X4BNet_datacenter", url=url, ok=True, raw_entries=len(s_nets)))
        ok_count += 1
    except Exception as e:
        statuses.append(SourceStatus(name="X4BNet_datacenter", url=url, ok=False, error=str(e)))
        print(f"[WARN] X4BNet_datacenter failed: {e}", file=sys.stderr)

    if ok_count < 1:
        raise RuntimeError("Tier 2 quorum not met: X4BNet_datacenter failed")

    annotate_source_overlap(statuses, per_source)
    # Guardrail: reject overly broad prefixes (< /13) to avoid massive ISP/legacy blocks
    nets, _ = filter_max_prefix(nets, min_prefixlen=13, label="dc_tier2_medium_questionable")
    return subtract_intervals(nets, BOGONS + tier1 + tier3 + never_block)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build 3-tier datacenter IPv4 lists.")
    parser.add_argument("out_dir", nargs="?", default="lists", help="Output directory")
    parser.add_argument("--report-dir", default="", help="Optional directory to write source status JSON")
    args = parser.parse_args()

    never_block = load_overrides("never_block.txt")
    statuses: list[SourceStatus] = []

    tier1_src: dict[str, list[ipaddress.IPv4Network]] = {}
    tier3_src: dict[str, list[ipaddress.IPv4Network]] = {}
    tier1 = build_tier1(statuses, out_per_source=tier1_src)
    tier3 = build_tier3(tier1, never_block, statuses, out_per_source=tier3_src)
    tier2 = build_tier2(tier1, tier3, never_block, statuses)

    paths = {
        "Tier 1 (High Credibility / Critical Infra)": (
            os.path.join(args.out_dir, "dc_tier1_high_credibility.txt"),
            tier1,
        ),
        "Tier 2 (Medium / Questionable Datacenters)": (
            os.path.join(args.out_dir, "dc_tier2_medium_questionable.txt"),
            tier2,
        ),
        "Tier 3 (Low Reputability / High-Risk Block)": (
            os.path.join(args.out_dir, "dc_tier3_low_reputability.txt"),
            tier3,
        ),
    }

    print("=== 3-TIER DATACENTER LISTS SUMMARY ===")
    for label, (path, nets) in paths.items():
        if not nets:
            raise RuntimeError(f"Refusing to write empty list: {path}")
        atomic_write_list(path, nets)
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

    save_source_provenance(args.out_dir, "dc_tier1_high_credibility", tier1_src, allowed_nets=tier1)
    save_source_provenance(args.out_dir, "dc_tier3_low_reputability", tier3_src, allowed_nets=tier3)
    if args.report_dir:
        save_source_report(args.report_dir, "datacenter_tiers", statuses)


if __name__ == "__main__":
    main()
