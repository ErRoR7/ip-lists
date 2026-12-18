#!/usr/bin/env python3
"""
scripts/validate_and_score.py
1. Validates every IPv4 and IPv6 list (strict CIDR format, strict sorting, 0%
   CIDR bloat, 0 bogons, never_block compliance, max-prefix cap, and delta
   circuit breakers vs previous committed lists).
2. Promotes only validated lists from --staging into --target (keeping the last
   known-good file in --target if a circuit breaker trips).
3. Runs the Reference IP Accuracy Scorecard (IPv4 + IPv6 static anchors +
   optional live DNS probes).
4. Tracks consecutive source failures across runs, writes lists/SHA256SUMS.txt,
   and writes lists/manifest.json.
"""

from __future__ import annotations

import argparse
import glob
import ipaddress
import json
import os
import shutil
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS,
    BOGONS_V6,
    TOTAL_IPV4,
    IntervalIndex,
    IntervalIndexV6,
    collapse_nets,
    collapse_nets_v6,
    config_path,
    count_overlapping_entries,
    count_overlapping_entries_v6,
    load_overrides,
    load_overrides_v6,
    overlap_count,
    overlap_count_v6,
    sha256_file,
)

LIST_POLICIES: dict[str, dict] = {
    "dc_tier1_high_credibility": {
        "min_entries": 500,
        "min_prefixlen": 8,
        "enforce_never_block": False,
        "max_drop_ratio": 0.40,
        "max_spike_ratio": 2.5,
    },
    "dc_tier2_medium_questionable": {
        "min_entries": 1000,
        "min_prefixlen": 13,
        "enforce_never_block": True,
        "max_drop_ratio": 0.50,
        "max_spike_ratio": 2.5,
    },
    "dc_tier3_low_reputability": {
        "min_entries": 100,
        "min_prefixlen": 14,
        "enforce_never_block": True,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 3.0,
    },
    "ultimate_vpn_ipv4": {
        "min_entries": 500,
        "min_prefixlen": 18,
        "enforce_never_block": True,
        "max_drop_ratio": 0.50,
        "max_spike_ratio": 2.5,
    },
    "tor_exit_nodes_ipv4": {
        "min_entries": 100,
        "min_prefixlen": 20,
        "enforce_never_block": True,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 3.0,
    },
    "good_bots_ipv4": {
        "min_entries": 50,
        "min_prefixlen": 17,
        "enforce_never_block": False,
        "max_drop_ratio": 0.50,
        "max_spike_ratio": 3.0,
    },
    "ai_bots_ipv4": {
        "min_entries": 10,
        "min_prefixlen": 17,
        "enforce_never_block": False,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 4.0,
    },
    "icloud_private_relay_ipv4": {
        "min_entries": 50,
        "min_prefixlen": 16,
        "enforce_never_block": True,
        "max_drop_ratio": 0.50,
        "max_spike_ratio": 3.0,
    },
    "internet_scanners_ipv4": {
        "min_entries": 50,
        "min_prefixlen": 16,
        "enforce_never_block": True,
        "max_drop_ratio": 0.50,
        "max_spike_ratio": 3.0,
    },
    "malware_threats_ipv4": {
        "min_entries": 500,
        "min_prefixlen": 20,
        "enforce_never_block": True,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 3.0,
    },
    "bad_bots_ipv4": {
        "min_entries": 500,
        "min_prefixlen": 19,
        "enforce_never_block": True,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 3.0,
    },
    "residential_proxies_ipv4": {
        "min_entries": 1000,
        "min_prefixlen": 22,
        "enforce_never_block": True,
        "max_drop_ratio": 0.70,
        "max_spike_ratio": 3.5,
    },
    "residential_proxies_top100k_ipv4": {
        "min_entries": 1000,
        "min_prefixlen": 22,
        "enforce_never_block": True,
        "max_drop_ratio": 0.70,
        "max_spike_ratio": 3.5,
        "max_entries": 100_000,
    },
    "block_high_confidence_ipv4": {
        "min_entries": 500,
        "min_prefixlen": 14,
        "enforce_never_block": True,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 3.0,
    },
    "block_strict_perimeter_ipv4": {
        "min_entries": 1000,
        "min_prefixlen": 14,
        "enforce_never_block": True,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 3.0,
    },
    "block_perimeter_plus_vpn_ipv4": {
        "min_entries": 1000,
        "min_prefixlen": 14,
        "enforce_never_block": True,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 3.0,
    },
    "block_perimeter_plus_scanners_ipv4": {
        "min_entries": 1000,
        "min_prefixlen": 14,
        "enforce_never_block": True,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 3.0,
    },
    "challenge_tag_all_ipv4": {
        "min_entries": 1000,
        "min_prefixlen": 13,
        "enforce_never_block": True,
        "max_drop_ratio": 0.50,
        "max_spike_ratio": 2.5,
    },
    "allow_trusted_all_ipv4": {
        "min_entries": 500,
        "min_prefixlen": 8,
        "enforce_never_block": False,
        "max_drop_ratio": 0.40,
        "max_spike_ratio": 2.5,
    },
}

EXCLUSIVITY_PAIRS: list[tuple[str, str]] = [
    ("dc_tier1_high_credibility", "dc_tier2_medium_questionable"),
    ("dc_tier1_high_credibility", "dc_tier3_low_reputability"),
    ("dc_tier2_medium_questionable", "dc_tier3_low_reputability"),
    ("dc_tier2_medium_questionable", "ultimate_vpn_ipv4"),
    ("dc_tier2_medium_questionable", "good_bots_ipv4"),
    ("dc_tier2_medium_questionable", "ai_bots_ipv4"),
    ("good_bots_ipv4", "ai_bots_ipv4"),
    ("good_bots_ipv4", "malware_threats_ipv4"),
    ("good_bots_ipv4", "bad_bots_ipv4"),
    ("good_bots_ipv4", "block_high_confidence_ipv4"),
    ("malware_threats_ipv4", "bad_bots_ipv4"),
    ("ultimate_vpn_ipv4", "tor_exit_nodes_ipv4"),
    ("residential_proxies_ipv4", "dc_tier1_high_credibility"),
    ("residential_proxies_ipv4", "dc_tier2_medium_questionable"),
    ("residential_proxies_ipv4", "dc_tier3_low_reputability"),
    ("residential_proxies_ipv4", "ultimate_vpn_ipv4"),
    ("residential_proxies_ipv4", "tor_exit_nodes_ipv4"),
    ("residential_proxies_ipv4", "good_bots_ipv4"),
]

EXCLUSIVITY_PAIRS_V6: list[tuple[str, str]] = [
    ("dc_tier1_high_credibility_ipv6", "dc_tier2_medium_questionable_ipv6"),
    ("dc_tier1_high_credibility_ipv6", "dc_tier3_low_reputability_ipv6"),
    ("dc_tier2_medium_questionable_ipv6", "dc_tier3_low_reputability_ipv6"),
    ("dc_tier2_medium_questionable_ipv6", "ultimate_vpn_ipv6"),
    ("dc_tier2_medium_questionable_ipv6", "good_bots_ipv6"),
    ("good_bots_ipv6", "malware_threats_ipv6"),
    ("good_bots_ipv6", "block_high_confidence_ipv6"),
    ("ultimate_vpn_ipv6", "tor_exit_nodes_ipv6"),
]

# Allow-vs-block overlap is REPORTED, not required to be zero: the trusted
# allowlist intentionally contains whole hyperscaler/CDN ranges, and block
# lists legitimately contain individual malicious IPs inside those ranges.
# The intended precedence is that the specific block entry carves out of the
# broad allow range (see docs/INTEGRATIONS.md, "List Precedence"). These
# pairs exist so the overlap is measured and visible in the manifest on
# every run instead of silently growing.
ALLOW_BLOCK_PAIRS: list[tuple[str, str]] = [
    ("allow_trusted_all_ipv4", "block_high_confidence_ipv4"),
    ("allow_trusted_all_ipv4", "block_strict_perimeter_ipv4"),
    ("allow_trusted_all_ipv4", "block_perimeter_plus_vpn_ipv4"),
    ("allow_trusted_all_ipv4", "block_perimeter_plus_scanners_ipv4"),
    ("allow_trusted_all_ipv4", "challenge_tag_all_ipv4"),
    ("allow_trusted_all_ipv4", "malware_threats_ipv4"),
    ("allow_trusted_all_ipv4", "tor_exit_nodes_ipv4"),
    ("allow_trusted_all_ipv4", "ultimate_vpn_ipv4"),
    ("allow_trusted_all_ipv4", "internet_scanners_ipv4"),
    ("allow_trusted_all_ipv4", "bad_bots_ipv4"),
    ("allow_trusted_all_ipv4", "dc_tier2_medium_questionable"),
    ("allow_trusted_all_ipv4", "dc_tier3_low_reputability"),
]

ALLOW_BLOCK_PAIRS_V6: list[tuple[str, str]] = [
    ("allow_trusted_all_ipv6", "block_high_confidence_ipv6"),
    ("allow_trusted_all_ipv6", "block_perimeter_plus_vpn_ipv6"),
    ("allow_trusted_all_ipv6", "block_perimeter_plus_scanners_ipv6"),
    ("allow_trusted_all_ipv6", "challenge_tag_all_ipv6"),
    ("allow_trusted_all_ipv6", "malware_threats_ipv6"),
    ("allow_trusted_all_ipv6", "tor_exit_nodes_ipv6"),
    ("allow_trusted_all_ipv6", "ultimate_vpn_ipv6"),
    ("allow_trusted_all_ipv6", "internet_scanners_ipv6"),
    ("allow_trusted_all_ipv6", "dc_tier2_medium_questionable_ipv6"),
    ("allow_trusted_all_ipv6", "dc_tier3_low_reputability_ipv6"),
]


def parse_strict_list(path: str) -> tuple[list[ipaddress.IPv4Network], int]:
    nets: list[ipaddress.IPv4Network] = []
    bad_lines = 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.rstrip("\r\n")
            if not s or s != s.strip() or "#" in s or ":" in s:
                bad_lines += 1
                continue
            try:
                nets.append(ipaddress.IPv4Network(s, strict=True))
            except ValueError:
                bad_lines += 1
    return nets, bad_lines


def parse_strict_list_v6(path: str) -> tuple[list[ipaddress.IPv6Network], int]:
    nets: list[ipaddress.IPv6Network] = []
    bad_lines = 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.rstrip("\r\n")
            if not s or s != s.strip() or "#" in s or ":" not in s:
                bad_lines += 1
                continue
            try:
                nets.append(ipaddress.IPv6Network(s, strict=True))
            except ValueError:
                bad_lines += 1
    return nets, bad_lines


def edl_badge(entries: int) -> str:
    if entries <= 50_000:
        return "<=50k"
    if entries <= 100_000:
        return "<=100k"
    return ">100k"


def validate_single_list(
    name: str,
    path: str,
    prev_path: str | None,
    never_block: list[ipaddress.IPv4Network],
    check_delta: bool = True,
) -> tuple[bool, list[str], dict, list[ipaddress.IPv4Network]]:
    policy = LIST_POLICIES.get(
        name,
        {
            "min_entries": 1,
            "min_prefixlen": 8,
            "enforce_never_block": True,
            "max_drop_ratio": 0.60,
            "max_spike_ratio": 3.0,
        },
    )
    errors: list[str] = []
    nets, bad_lines = parse_strict_list(path)
    if bad_lines > 0:
        errors.append(f"{bad_lines} malformed/non-strict line(s)")

    if len(nets) < policy["min_entries"]:
        errors.append(f"entry count {len(nets):,} < min {policy['min_entries']:,}")

    if "max_entries" in policy and len(nets) > policy["max_entries"]:
        errors.append(f"entry count {len(nets):,} > max {policy['max_entries']:,}")

    is_sorted = all(nets[i] < nets[i + 1] for i in range(len(nets) - 1)) if len(nets) > 1 else True
    if not is_sorted:
        errors.append("list is not strictly sorted")

    collapsed = collapse_nets(nets) if nets else []
    bloat = len(nets) - len(collapsed)
    if bloat != 0:
        errors.append(f"CIDR bloat detected: {bloat:,} redundant/collapsible entries")

    bogon_ov = overlap_count(collapsed, BOGONS) if collapsed else 0
    if bogon_ov > 0:
        errors.append(f"bogon overlap detected: {bogon_ov:,} IPs")

    nb_ov = 0
    if policy["enforce_never_block"] and never_block and collapsed:
        nb_ov = overlap_count(collapsed, never_block)
        if nb_ov > 0:
            errors.append(f"never_block overlap detected: {nb_ov:,} IPs")

    min_pl = min((n.prefixlen for n in collapsed), default=32)
    if collapsed and min_pl < policy["min_prefixlen"]:
        errors.append(f"overly broad CIDR /{min_pl} < allowed /{policy['min_prefixlen']}")

    if check_delta and prev_path and os.path.exists(prev_path) and nets:
        prev_nets, _ = parse_strict_list(prev_path)
        prev_n = len(prev_nets)
        if prev_n >= policy["min_entries"]:
            drop_ratio = (prev_n - len(nets)) / prev_n
            spike_ratio = len(nets) / prev_n
            if drop_ratio > policy["max_drop_ratio"]:
                errors.append(
                    f"circuit breaker: entries dropped {drop_ratio * 100:.1f}% "
                    f"({prev_n:,} -> {len(nets):,}, max allowed {policy['max_drop_ratio'] * 100:.0f}%)"
                )
            if spike_ratio > policy["max_spike_ratio"]:
                errors.append(
                    f"circuit breaker: entries spiked {spike_ratio:.2f}x "
                    f"({prev_n:,} -> {len(nets):,}, max allowed {policy['max_spike_ratio']:.1f}x)"
                )

    ips = sum(n.num_addresses for n in collapsed)
    meta = {
        "file": os.path.basename(path),
        "entries": len(nets),
        "unique_ipv4": ips,
        "pct_ipv4": round(ips / TOTAL_IPV4 * 100, 4),
        "size_bytes": os.path.getsize(path),
        "sha256": sha256_file(path),
        "broadest_cidr": f"/{min_pl}" if collapsed else "n/a",
        "bloat": bloat,
        "bogon_overlap": bogon_ov,
        "never_block_overlap": nb_ov,
        "edl_cap": edl_badge(len(nets)),
        "valid": len(errors) == 0,
        "errors": errors,
    }
    return len(errors) == 0, errors, meta, collapsed


def validate_single_list_v6(
    name: str,
    path: str,
    prev_path: str | None,
    check_delta: bool = True,
) -> tuple[bool, list[str], dict, list[ipaddress.IPv6Network]]:
    errors: list[str] = []
    nets, bad_lines = parse_strict_list_v6(path)
    if bad_lines > 0:
        errors.append(f"{bad_lines} malformed/non-strict IPv6 line(s)")
    if not nets:
        errors.append("empty IPv6 list")

    is_sorted = all(nets[i] < nets[i + 1] for i in range(len(nets) - 1)) if len(nets) > 1 else True
    if not is_sorted:
        errors.append("IPv6 list is not strictly sorted")

    collapsed = collapse_nets_v6(nets) if nets else []
    bloat = len(nets) - len(collapsed)
    if bloat != 0:
        errors.append(f"IPv6 CIDR bloat detected: {bloat:,}")

    bogon_ov = overlap_count_v6(collapsed, BOGONS_V6) if collapsed else 0
    if bogon_ov > 0:
        errors.append(f"IPv6 bogon overlap detected: {bogon_ov} addresses")

    min_pl = min((n.prefixlen for n in collapsed), default=128)
    if check_delta and prev_path and os.path.exists(prev_path) and nets:
        prev_nets, _ = parse_strict_list_v6(prev_path)
        prev_n = len(prev_nets)
        if prev_n >= 10:
            drop_ratio = (prev_n - len(nets)) / prev_n
            spike_ratio = len(nets) / prev_n
            if drop_ratio > 0.65:
                errors.append(f"IPv6 circuit breaker: dropped {drop_ratio * 100:.1f}% ({prev_n:,} -> {len(nets):,})")
            if spike_ratio > 3.5:
                errors.append(f"IPv6 circuit breaker: spiked {spike_ratio:.2f}x ({prev_n:,} -> {len(nets):,})")

    meta = {
        "file": f"ipv6/{os.path.basename(path)}",
        "entries": len(nets),
        "size_bytes": os.path.getsize(path),
        "sha256": sha256_file(path),
        "broadest_cidr": f"/{min_pl}" if collapsed else "n/a",
        "bloat": bloat,
        "bogon_overlap": bogon_ov,
        "edl_cap": edl_badge(len(nets)),
        "valid": len(errors) == 0,
        "errors": errors,
    }
    return len(errors) == 0, errors, meta, collapsed


def run_scorecard(
    loaded_lists: dict[str, list[ipaddress.IPv4Network]],
    loaded_v6: dict[str, list[ipaddress.IPv6Network]],
    live_probes: bool = False,
) -> dict:
    ref_path = config_path("reference_ips.json")
    with open(ref_path, encoding="utf-8") as f:
        ref = json.load(f)

    indices = {name: IntervalIndex(nets) for name, nets in loaded_lists.items()}
    all_list_names = sorted(indices.keys())

    indices_v6 = {name: IntervalIndexV6(nets) for name, nets in loaded_v6.items()}
    all_v6_names = sorted(indices_v6.keys())

    anchor_results = []
    fp_checks = fp_hits = tp_checks = tp_hits = 0

    for anchor in ref.get("static_anchors", []):
        ip = anchor["ip"]
        must_be_in = [n for n in anchor.get("must_be_in", []) if n in indices]
        raw_not_in = anchor.get("must_not_be_in", [])
        must_not_be_in = all_list_names if raw_not_in == ["*"] else [n for n in raw_not_in if n in indices]

        missed = [n for n in must_be_in if not indices[n].contains(ip)]
        overblocked = [n for n in must_not_be_in if indices[n].contains(ip)]

        tp_checks += len(must_be_in)
        tp_hits += len(must_be_in) - len(missed)
        fp_checks += len(must_not_be_in)
        fp_hits += len(overblocked)

        anchor_results.append(
            {
                "name": anchor["name"],
                "ip": ip,
                "category": anchor["category"],
                "must_be_in": must_be_in,
                "checked_not_in": len(must_not_be_in),
                "passed": len(missed) == 0 and len(overblocked) == 0,
                "missed": missed,
                "overblocked": overblocked,
            }
        )

    if indices_v6:
        for anchor in ref.get("static_anchors_v6", []):
            ip = anchor["ip"]
            must_be_in = [n for n in anchor.get("must_be_in", []) if n in indices_v6]
            raw_not_in = anchor.get("must_not_be_in", [])
            must_not_be_in = all_v6_names if raw_not_in == ["*"] else [n for n in raw_not_in if n in indices_v6]

            missed = [n for n in must_be_in if not indices_v6[n].contains(ip)]
            overblocked = [n for n in must_not_be_in if indices_v6[n].contains(ip)]

            tp_checks += len(must_be_in)
            tp_hits += len(must_be_in) - len(missed)
            fp_checks += len(must_not_be_in)
            fp_hits += len(overblocked)

            anchor_results.append(
                {
                    "name": anchor["name"],
                    "ip": ip,
                    "category": anchor["category"],
                    "must_be_in": must_be_in,
                    "checked_not_in": len(must_not_be_in),
                    "passed": len(missed) == 0 and len(overblocked) == 0,
                    "missed": missed,
                    "overblocked": overblocked,
                }
            )

    live_results: dict[str, dict] = {}
    if live_probes:
        for list_name, providers in ref.get("live_dns_probes", {}).items():
            if list_name not in indices:
                continue
            idx = indices[list_name]
            prov_scores = {}

            def resolve_host(h: str) -> tuple[str, list[str]]:
                try:
                    ips = sorted({info[4][0] for info in socket.getaddrinfo(h, None, socket.AF_INET)})
                    return h, ips
                except Exception:
                    return h, []

            for prov, hosts in providers.items():
                resolved: set[str] = set()
                host_details = []
                with ThreadPoolExecutor(max_workers=8) as ex:
                    for h, ips in ex.map(resolve_host, hosts):
                        resolved.update(ips)
                        host_details.append(
                            {
                                "host": h,
                                "ips": [{"ip": ip, "hit": idx.contains(ip)} for ip in ips],
                            }
                        )
                hits = sum(1 for ip in resolved if idx.contains(ip))
                prov_scores[prov] = {
                    "hits": hits,
                    "resolved": len(resolved),
                    "recall_pct": round(hits / len(resolved) * 100, 1) if resolved else None,
                    "probes": host_details,
                }
            live_results[list_name] = prov_scores

    dc_tier_results: dict[str, dict] = {}
    dc_tier_names = [
        "dc_tier1_high_credibility",
        "dc_tier2_medium_questionable",
        "dc_tier3_low_reputability",
    ]
    for tier_list, checks in ref.get("datacenter_tier_checks", {}).items():
        if tier_list not in indices:
            continue
        other_tiers = [t for t in dc_tier_names if t != tier_list and t in indices]
        items = []
        passed_cnt = 0
        for item in checks:
            ip = item["ip"]
            in_expected = indices[tier_list].contains(ip)
            leaked_into = [t for t in other_tiers if indices[t].contains(ip)]
            ok = in_expected and len(leaked_into) == 0
            if ok:
                passed_cnt += 1
            items.append(
                {
                    "provider": item["provider"],
                    "ip": ip,
                    "passed": ok,
                    "in_expected": in_expected,
                    "leaked_into": leaked_into,
                }
            )
        total_cnt = len(items)
        dc_tier_results[tier_list] = {
            "passed": passed_cnt,
            "total": total_cnt,
            "accuracy_pct": round(passed_cnt / total_cnt * 100, 1) if total_cnt else 100.0,
            "providers": items,
        }

    return {
        "static_anchors_total": len(anchor_results),
        "static_anchors_passed": sum(1 for a in anchor_results if a["passed"]),
        "recall_checks": tp_checks,
        "recall_hits": tp_hits,
        "recall_pct": round(tp_hits / tp_checks * 100, 1) if tp_checks else 100.0,
        "overblock_checks": fp_checks,
        "overblock_fps": fp_hits,
        "overblock_fp_pct": round(fp_hits / fp_checks * 100, 2) if fp_checks else 0.0,
        "anchors": anchor_results,
        "live_dns_probes": live_results,
        "datacenter_tiers": dc_tier_results,
    }


def load_source_reports(report_dir: str, prev_manifest_path: str) -> tuple[list[dict], list[dict]]:
    prev_sources: list[dict] = []
    prev_streaks: dict[str, int] = {}
    if os.path.exists(prev_manifest_path):
        try:
            prev = json.load(open(prev_manifest_path, encoding="utf-8"))
            prev_sources = prev.get("sources", [])
            for s in prev_sources:
                prev_streaks[s["name"]] = int(s.get("consecutive_failures", 0))
        except Exception:
            pass

    if not report_dir or not os.path.isdir(report_dir):
        return prev_sources, [s for s in prev_sources if int(s.get("consecutive_failures", 0)) >= 3]

    sources: list[dict] = []
    persistent: list[dict] = []
    for p in sorted(glob.glob(os.path.join(report_dir, "*.json"))):
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    for s in data:
                        streak = 0 if s.get("ok") else prev_streaks.get(s["name"], 0) + 1
                        s["consecutive_failures"] = streak
                        sources.append(s)
                        if streak >= 3:
                            persistent.append(s)
        except Exception as e:
            print(f"[WARN] Could not read report {p}: {e}", file=sys.stderr)
    return sources, persistent


def write_sha256sums(target_dir: str) -> None:
    entries: list[tuple[str, str]] = []
    for p in sorted(glob.glob(os.path.join(target_dir, "*.txt"))):
        fname = os.path.basename(p)
        if fname == "SHA256SUMS.txt":
            continue
        entries.append((sha256_file(p), fname))
    for csv_name in ("siem_enrichment_ipv4.csv", "siem_enrichment_ipv6.csv"):
        csv_path = os.path.join(target_dir, csv_name)
        if os.path.exists(csv_path):
            entries.append((sha256_file(csv_path), csv_name))
    for p in sorted(glob.glob(os.path.join(target_dir, "ipv6", "*.txt"))):
        entries.append((sha256_file(p), f"ipv6/{os.path.basename(p)}"))
    out = os.path.join(target_dir, "SHA256SUMS.txt")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for digest, rel in entries:
            f.write(f"{digest}  {rel}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate IPv4/IPv6 lists, enforce circuit breakers, and run scorecard.")
    parser.add_argument("--staging", default="", help="Staging directory of newly built lists")
    parser.add_argument("--target", default="lists", help="Target directory of committed lists")
    parser.add_argument("--report-dir", default="", help="Directory containing source health JSONs")
    parser.add_argument("--promote", action="store_true", help="Promote validated lists from --staging into --target")
    parser.add_argument("--live-probes", action="store_true", help="Run live DNS recall probes in scorecard")
    parser.add_argument("--no-delta", action="store_true", help="Skip delta circuit-breaker checks")
    parser.add_argument("--strict-ci", action="store_true", help="Exit non-zero if any validation or scorecard check fails")
    args = parser.parse_args()

    never_block = load_overrides("never_block.txt")
    src_dir = args.staging if args.staging else args.target

    list_files = [
        p for p in sorted(glob.glob(os.path.join(src_dir, "*.txt")))
        if os.path.basename(p) != "SHA256SUMS.txt"
    ]
    if not list_files:
        print(f"[ERROR] No .txt list files found in {src_dir}", file=sys.stderr)
        sys.exit(1)

    manifest_lists: dict[str, dict] = {}
    loaded_final: dict[str, list[ipaddress.IPv4Network]] = {}
    breakers_tripped: list[str] = []

    print("=== IPv4 VALIDATION & CIRCUIT-BREAKER AUDIT ===")
    for path in list_files:
        fname = os.path.basename(path)
        name = fname.replace(".txt", "")
        prev_path = os.path.join(args.target, fname) if args.staging else None

        ok, errors, meta, collapsed = validate_single_list(
            name=name,
            path=path,
            prev_path=prev_path,
            never_block=never_block,
            check_delta=(not args.no_delta and bool(args.staging)),
        )

        if args.promote and args.staging:
            dest_path = os.path.join(args.target, fname)
            if ok:
                os.makedirs(args.target, exist_ok=True)
                shutil.copy2(path, dest_path)
                meta["circuit_breaker"] = "ok"
                loaded_final[name] = collapsed
                print(f"  [PASS] {fname:38} entries={meta['entries']:7,} ips={meta['unique_ipv4']:11,} bloat=0")
            else:
                breakers_tripped.append(f"{fname}: {'; '.join(errors)}")
                print(f"  [TRIP] {fname:38} -> {'; '.join(errors)}", file=sys.stderr)
                if os.path.exists(dest_path):
                    _, _, prev_meta, prev_collapsed = validate_single_list(
                        name=name, path=dest_path, prev_path=None, never_block=never_block, check_delta=False
                    )
                    prev_meta["circuit_breaker"] = "tripped_kept_previous"
                    prev_meta["breaker_reason"] = "; ".join(errors)
                    meta = prev_meta
                    loaded_final[name] = prev_collapsed
                else:
                    meta["circuit_breaker"] = "tripped_no_previous"
                    loaded_final[name] = collapsed
        else:
            meta["circuit_breaker"] = "ok" if ok else "failed"
            loaded_final[name] = collapsed
            tag = "PASS" if ok else "FAIL"
            print(f"  [{tag}] {fname:38} entries={meta['entries']:7,} ips={meta['unique_ipv4']:11,} bloat={meta['bloat']}")
            if not ok:
                breakers_tripped.append(f"{fname}: {'; '.join(errors)}")

        manifest_lists[name] = meta

    # Promote SIEM CSVs if present in staging
    if args.promote and args.staging:
        for csv_name in ("siem_enrichment_ipv4.csv", "siem_enrichment_ipv6.csv"):
            siem_src = os.path.join(args.staging, csv_name)
            if os.path.exists(siem_src):
                shutil.copy2(siem_src, os.path.join(args.target, csv_name))

    # IPv6 Validation & Promotion
    manifest_v6: dict[str, dict] = {}
    loaded_v6: dict[str, list[ipaddress.IPv6Network]] = {}
    v6_files = sorted(glob.glob(os.path.join(src_dir, "ipv6", "*.txt")))
    if v6_files:
        print("\n=== IPv6 VALIDATION & CIRCUIT-BREAKER AUDIT ===")
        for path in v6_files:
            fname = os.path.basename(path)
            name = fname.replace(".txt", "")
            prev_path = os.path.join(args.target, "ipv6", fname) if args.staging else None

            ok, errors, meta, collapsed_v6 = validate_single_list_v6(
                name=name,
                path=path,
                prev_path=prev_path,
                check_delta=(not args.no_delta and bool(args.staging)),
            )

            if args.promote and args.staging:
                dest_dir = os.path.join(args.target, "ipv6")
                os.makedirs(dest_dir, exist_ok=True)
                dest_path = os.path.join(dest_dir, fname)
                if ok:
                    shutil.copy2(path, dest_path)
                    meta["circuit_breaker"] = "ok"
                    loaded_v6[name] = collapsed_v6
                    print(f"  [PASS] ipv6/{fname:34} entries={meta['entries']:6,} bloat=0")
                else:
                    breakers_tripped.append(f"ipv6/{fname}: {'; '.join(errors)}")
                    print(f"  [TRIP] ipv6/{fname:34} -> {'; '.join(errors)}", file=sys.stderr)
                    if os.path.exists(dest_path):
                        _, _, prev_meta, prev_c = validate_single_list_v6(
                            name=name, path=dest_path, prev_path=None, check_delta=False
                        )
                        prev_meta["circuit_breaker"] = "tripped_kept_previous"
                        prev_meta["breaker_reason"] = "; ".join(errors)
                        meta = prev_meta
                        loaded_v6[name] = prev_c
                    else:
                        meta["circuit_breaker"] = "tripped_no_previous"
                        loaded_v6[name] = collapsed_v6
            else:
                meta["circuit_breaker"] = "ok" if ok else "failed"
                loaded_v6[name] = collapsed_v6
                tag = "PASS" if ok else "FAIL"
                print(f"  [{tag}] ipv6/{fname:34} entries={meta['entries']:6,} bloat={meta['bloat']}")
                if not ok:
                    breakers_tripped.append(f"ipv6/{fname}: {'; '.join(errors)}")

            manifest_v6[name] = meta

    # Cross-list mutual exclusivity audit (IPv4 + IPv6)
    print("\n=== CROSS-LIST EXCLUSIVITY AUDIT ===")
    exclusivity: list[dict] = []
    for a, b in EXCLUSIVITY_PAIRS:
        if a in loaded_final and b in loaded_final:
            ov = overlap_count(loaded_final[a], loaded_final[b])
            exclusivity.append({"a": a, "b": b, "overlap_ips": ov, "passed": ov == 0})
            if ov > 0:
                print(f"  [WARN] {a} <-> {b}: {ov:,} overlapping IPs", file=sys.stderr)
    for a, b in EXCLUSIVITY_PAIRS_V6:
        if a in loaded_v6 and b in loaded_v6:
            ov = overlap_count_v6(loaded_v6[a], loaded_v6[b])
            exclusivity.append({"a": a, "b": b, "overlap_ips": ov, "passed": ov == 0})
            if ov > 0:
                print(f"  [WARN] {a} <-> {b}: {ov:,} overlapping IPv6 addresses", file=sys.stderr)
    passed_ex = sum(1 for e in exclusivity if e["passed"])
    print(f"  Mutual exclusivity pairs passed: {passed_ex}/{len(exclusivity)}")

    # Allow-vs-block overlap audit (informational — see ALLOW_BLOCK_PAIRS).
    # Overlap here is expected by design; this makes it measured and visible
    # in the manifest instead of a blind spot. It never trips strict CI.
    print("\n=== ALLOW vs BLOCK OVERLAP (informational) ===")
    allow_block_overlaps: list[dict] = []
    for a, b in ALLOW_BLOCK_PAIRS:
        if a in loaded_final and b in loaded_final:
            entries = count_overlapping_entries(loaded_final[a], loaded_final[b])
            ips = overlap_count(loaded_final[a], loaded_final[b])
            allow_block_overlaps.append(
                {"allow": a, "block": b, "overlapping_entries": entries, "overlapping_ips": ips}
            )
            print(f"  {b}: {entries:,} block entries inside {a} ranges ({ips:,} IPs)")
    for a, b in ALLOW_BLOCK_PAIRS_V6:
        if a in loaded_v6 and b in loaded_v6:
            entries = count_overlapping_entries_v6(loaded_v6[a], loaded_v6[b])
            # No overlapping_ips for IPv6: a single /56 scanner range inside a
            # trusted range makes the address count astronomically large and
            # meaningless as a published figure. Entries are the useful metric.
            allow_block_overlaps.append(
                {"allow": a, "block": b, "overlapping_entries": entries}
            )
            print(f"  {b}: {entries:,} block entries inside {a} ranges")

    # Reference IP Accuracy Scorecard (IPv4 + IPv6)
    scorecard = run_scorecard(loaded_final, loaded_v6, live_probes=args.live_probes)
    print("\n=== REFERENCE IP ACCURACY SCORECARD ===")
    print(f"  Static anchors:   {scorecard['static_anchors_passed']}/{scorecard['static_anchors_total']} passed")
    print(f"  Anchor recall:    {scorecard['recall_hits']}/{scorecard['recall_checks']} ({scorecard['recall_pct']}%)")
    print(f"  Overblock FPs:    {scorecard['overblock_fps']}/{scorecard['overblock_checks']} ({scorecard['overblock_fp_pct']}%)")
    for a in scorecard["anchors"]:
        if not a["passed"]:
            print(f"  [MISS/FP] {a['name']} ({a['ip']}): missed={a['missed']} overblocked={a['overblocked']}", file=sys.stderr)

    manifest_path = os.path.join(args.target, "manifest.json")
    sources, persistent_failures = load_source_reports(args.report_dir, manifest_path)

    # Attach 6h entry-count deltas & rolling 14-run history from previous manifest
    prev_manifest: dict = {}
    if os.path.exists(manifest_path):
        try:
            with open(manifest_path, encoding="utf-8") as pf:
                prev_manifest = json.load(pf)
        except Exception:
            prev_manifest = {}

    if not args.live_probes and not scorecard.get("live_dns_probes"):
        prev_probes = prev_manifest.get("scorecard", {}).get("live_dns_probes")
        if prev_probes:
            scorecard["live_dns_probes"] = prev_probes

    for section_key, cur_map in (("lists", manifest_lists), ("ipv6_lists", manifest_v6)):
        prev_map = prev_manifest.get(section_key, {})
        for name, meta in cur_map.items():
            prev_meta = prev_map.get(name, {})
            prev_entries = prev_meta.get("entries")
            cur_entries = meta.get("entries", 0)
            meta["delta_entries"] = (cur_entries - prev_entries) if isinstance(prev_entries, int) else 0
            hist = list(prev_meta.get("history", []))
            if not hist and isinstance(prev_entries, int):
                hist = [prev_entries]
            hist.append(cur_entries)
            meta["history"] = hist[-14:]

    if args.promote:
        write_sha256sums(args.target)

    manifest = {
        "schema_version": 3,
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "lists": manifest_lists,
        "ipv6_lists": manifest_v6,
        "exclusivity": exclusivity,
        "allow_block_overlaps": allow_block_overlaps,
        "scorecard": scorecard,
        "sources": sources,
        "persistent_source_failures": [s["name"] for s in persistent_failures],
        "circuit_breakers_tripped": breakers_tripped,
    }

    os.makedirs(args.target, exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print(f"\nWrote {manifest_path}")

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"circuit_breaker_tripped={'true' if breakers_tripped else 'false'}\n")
            f.write(f"persistent_source_failures={'true' if persistent_failures else 'false'}\n")
            f.write(f"overblock_fps={scorecard['overblock_fps']}\n")

    if args.strict_ci:
        if breakers_tripped or scorecard["overblock_fps"] > 0:
            sys.exit(1)


if __name__ == "__main__":
    main()
