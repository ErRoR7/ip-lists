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
5. Records per-list freshness (updated_utc = when the content last changed)
   and run-to-run added/removed entry counts in the manifest, maintains the
   manifest's recent_changes log, and regenerates lists/feed.xml (Atom) and
   CHANGELOG.md from it.
6. Surfaces wired-but-missing expected lists (LIST_POLICIES / LIST_POLICIES_V6
   keys with no produced file) as warnings and in manifest["missing_lists"].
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
from xml.sax.saxutils import escape as xml_escape

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS,
    BOGONS_V6,
    CORE_DNS_V6,
    NEVER_BLOCK_STATIC,
    TOTAL_IPV4,
    IntervalIndex,
    IntervalIndexV6,
    atomic_copy,
    atomic_write_json,
    atomic_write_text,
    collapse_nets,
    collapse_nets_v6,
    config_path,
    is_collapsed_sorted,
    is_collapsed_sorted_v6,
    count_overlapping_entries,
    count_overlapping_entries_v6,
    curl_get,
    filter_max_prefix,
    filter_max_prefix_v6,
    load_overrides,
    load_overrides_v6,
    multi_resolve_host,
    overlap_count,
    overlap_count_v6,
    parse_v4,
    sha256_file,
)
from lib.scorecard import (
    BLAST_RADIUS_LISTS,
    MAX_VPN_RECALL_HISTORY,
    STALE_DYNAMIC_SOURCES,
    STALE_RUN_THRESHOLD,
    TIER1_GUARDED_LISTS,
    TIER1_GUARDED_LISTS_V6,
    TIER3_FEED_SPECS,
    _next_external_recall_history,
    _next_vpn_recall_history,
    _parse_dshield_block_txt,
    _summarize_vpn_probes,
    annotate_source_anomalies,
    build_vpn_test_suite,
    check_tier1_block_prefixes,
    check_tier1_block_prefixes_v6,
    compute_blast_radius,
    compute_tier3_audit,
    compute_tier3_audit_v6,
    detect_external_recall_regressions,
    detect_vpn_regressions,
    run_dynamic_api_probes,
    run_external_recall_benchmarks,
    run_rotating_hostname_probes,
    summarize_tier1_guard,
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
    "unannounced_ranges_ipv4": {
        "min_entries": 100,
        "min_prefixlen": 14,
        "enforce_never_block": True,
        "max_drop_ratio": 0.60,
        "max_spike_ratio": 3.0,
    },
    "ultimate_vpn_ipv4": {
        "min_entries": 500,
        # Third-party CIDR feeds remain individually capped at /18 in build_ultimate_vpn_list.py;
        # the collapsed merged list allows /16 so 256 contiguous verified /24s from a dedicated
        # VPN ASN (e.g. Surfshark AS209854 172.216.0.0/16) collapse cleanly without tripping.
        "min_prefixlen": 16,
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
        "min_prefixlen": 16,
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
    "cloudflare_warp_egress_ipv4": {
        "min_entries": 200,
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
        "max_ip_drop_ratio": 0.70,
        "max_ip_spike_ratio": 3.5,
    },
    "malware_consensus_ipv4": {
        "min_entries": 100,
        "min_prefixlen": 20,
        "enforce_never_block": True,
        "max_drop_ratio": 0.70,
        "max_spike_ratio": 4.0,
        "max_ip_drop_ratio": 0.75,
        "max_ip_spike_ratio": 4.5,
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
    ("dc_tier1_high_credibility", "unannounced_ranges_ipv4"),
    ("dc_tier2_medium_questionable", "dc_tier3_low_reputability"),
    ("dc_tier2_medium_questionable", "unannounced_ranges_ipv4"),
    ("dc_tier3_low_reputability", "unannounced_ranges_ipv4"),
    ("dc_tier2_medium_questionable", "ultimate_vpn_ipv4"),
    ("dc_tier2_medium_questionable", "good_bots_ipv4"),
    ("dc_tier2_medium_questionable", "ai_bots_ipv4"),
    ("good_bots_ipv4", "ai_bots_ipv4"),
    ("good_bots_ipv4", "malware_threats_ipv4"),
    ("good_bots_ipv4", "bad_bots_ipv4"),
    ("good_bots_ipv4", "block_high_confidence_ipv4"),
    ("tor_exit_nodes_ipv4", "good_bots_ipv4"),
    ("malware_threats_ipv4", "bad_bots_ipv4"),
    ("ultimate_vpn_ipv4", "tor_exit_nodes_ipv4"),
    ("ultimate_vpn_ipv4", "icloud_private_relay_ipv4"),
    ("cloudflare_warp_egress_ipv4", "icloud_private_relay_ipv4"),
    ("residential_proxies_ipv4", "dc_tier1_high_credibility"),
    ("residential_proxies_ipv4", "dc_tier2_medium_questionable"),
    ("residential_proxies_ipv4", "dc_tier3_low_reputability"),
    ("residential_proxies_ipv4", "unannounced_ranges_ipv4"),
    ("residential_proxies_ipv4", "ultimate_vpn_ipv4"),
    ("residential_proxies_ipv4", "tor_exit_nodes_ipv4"),
    ("residential_proxies_ipv4", "good_bots_ipv4"),
]

EXCLUSIVITY_PAIRS_V6: list[tuple[str, str]] = [
    ("dc_tier1_high_credibility_ipv6", "dc_tier2_medium_questionable_ipv6"),
    ("dc_tier1_high_credibility_ipv6", "dc_tier3_low_reputability_ipv6"),
    ("dc_tier1_high_credibility_ipv6", "unannounced_ranges_ipv6"),
    ("dc_tier2_medium_questionable_ipv6", "dc_tier3_low_reputability_ipv6"),
    ("dc_tier2_medium_questionable_ipv6", "unannounced_ranges_ipv6"),
    ("dc_tier3_low_reputability_ipv6", "unannounced_ranges_ipv6"),
    ("dc_tier2_medium_questionable_ipv6", "ultimate_vpn_ipv6"),
    ("dc_tier2_medium_questionable_ipv6", "good_bots_ipv6"),
    ("dc_tier2_medium_questionable_ipv6", "ai_bots_ipv6"),
    ("good_bots_ipv6", "ai_bots_ipv6"),
    ("good_bots_ipv6", "malware_threats_ipv6"),
    ("good_bots_ipv6", "bad_bots_ipv6"),
    ("tor_exit_nodes_ipv6", "good_bots_ipv6"),
    ("malware_threats_ipv6", "bad_bots_ipv6"),
    ("good_bots_ipv6", "block_high_confidence_ipv6"),
    ("ultimate_vpn_ipv6", "tor_exit_nodes_ipv6"),
    ("ultimate_vpn_ipv6", "icloud_private_relay_ipv6"),
    ("cloudflare_warp_egress_ipv6", "icloud_private_relay_ipv6"),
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
    ("allow_trusted_all_ipv4", "unannounced_ranges_ipv4"),
]

ALLOW_BLOCK_PAIRS_V6: list[tuple[str, str]] = [
    ("allow_trusted_all_ipv6", "block_high_confidence_ipv6"),
    ("allow_trusted_all_ipv6", "block_strict_perimeter_ipv6"),
    ("allow_trusted_all_ipv6", "bad_bots_ipv6"),
    ("allow_trusted_all_ipv6", "block_perimeter_plus_vpn_ipv6"),
    ("allow_trusted_all_ipv6", "block_perimeter_plus_scanners_ipv6"),
    ("allow_trusted_all_ipv6", "challenge_tag_all_ipv6"),
    ("allow_trusted_all_ipv6", "malware_threats_ipv6"),
    ("allow_trusted_all_ipv6", "tor_exit_nodes_ipv6"),
    ("allow_trusted_all_ipv6", "ultimate_vpn_ipv6"),
    ("allow_trusted_all_ipv6", "internet_scanners_ipv6"),
    ("allow_trusted_all_ipv6", "dc_tier2_medium_questionable_ipv6"),
    ("allow_trusted_all_ipv6", "dc_tier3_low_reputability_ipv6"),
    ("allow_trusted_all_ipv6", "unannounced_ranges_ipv6"),
]


# IPv6 counterpart of LIST_POLICIES. Before this existed, v6 lists were
# validated against hardcoded thresholds with no per-list minimums, so a
# wired-but-empty (or silently missing) v6 feed was invisible. The keys of
# this dict are also the EXPECTED v6 lists: any key absent from the built
# output is surfaced in the manifest's "missing_lists" (see main()).
# min_prefixlen values sit at or below each list's current broadest CIDR so
# they guard against future over-broadening without false-tripping today.
LIST_POLICIES_V6: dict[str, dict] = {
    "allow_trusted_all_ipv6": {"min_entries": 500, "min_prefixlen": 24, "max_drop_ratio": 0.40, "max_spike_ratio": 2.5},
    "block_high_confidence_ipv6": {"min_entries": 100, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "block_strict_perimeter_ipv6": {"min_entries": 100, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "block_perimeter_plus_vpn_ipv6": {"min_entries": 100, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "block_perimeter_plus_scanners_ipv6": {"min_entries": 500, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "challenge_tag_all_ipv6": {"min_entries": 1000, "min_prefixlen": 20, "max_drop_ratio": 0.50, "max_spike_ratio": 2.5},
    "dc_tier1_high_credibility_ipv6": {"min_entries": 500, "min_prefixlen": 24, "max_drop_ratio": 0.40, "max_spike_ratio": 2.5},
    "dc_tier2_medium_questionable_ipv6": {"min_entries": 1000, "min_prefixlen": 20, "max_drop_ratio": 0.50, "max_spike_ratio": 2.5},
    "dc_tier2_medium_questionable_top100k_ipv6": {"min_entries": 1000, "max_entries": 100_000, "min_prefixlen": 20, "max_drop_ratio": 0.50, "max_spike_ratio": 2.5},
    "dc_tier3_low_reputability_ipv6": {"min_entries": 10, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "unannounced_ranges_ipv6": {"min_entries": 10, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "good_bots_ipv6": {"min_entries": 50, "min_prefixlen": 48, "max_drop_ratio": 0.50, "max_spike_ratio": 3.0},
    "ai_bots_ipv6": {"min_entries": 1, "min_prefixlen": 48, "max_drop_ratio": 0.60, "max_spike_ratio": 4.0},
    "icloud_private_relay_ipv6": {"min_entries": 100, "min_prefixlen": 29, "max_drop_ratio": 0.50, "max_spike_ratio": 3.0},
    "cloudflare_warp_egress_ipv6": {"min_entries": 1000, "min_prefixlen": 28, "max_drop_ratio": 0.50, "max_spike_ratio": 3.0},
    "internet_scanners_ipv6": {"min_entries": 100, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "malware_threats_ipv6": {"min_entries": 50, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "bad_bots_ipv6": {"min_entries": 50, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "tor_exit_nodes_ipv6": {"min_entries": 100, "min_prefixlen": 24, "max_drop_ratio": 0.60, "max_spike_ratio": 3.0},
    "ultimate_vpn_ipv6": {"min_entries": 100, "min_prefixlen": 24, "max_drop_ratio": 0.50, "max_spike_ratio": 3.0},
}

# How many refreshes of history to keep in manifest["recent_changes"]
# (drives lists/feed.xml and CHANGELOG.md).
RECENT_CHANGES_CAP = 40


def read_entry_set(path: str) -> set[str]:
    """Return the set of non-comment, non-blank lines in a list file."""
    entries: set[str] = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s and not s.startswith("#"):
                entries.add(s)
    return entries


def compute_entry_diff(prev_path: str | None, cur_path: str) -> tuple[int, int]:
    """(added, removed) entry counts of cur vs prev. With no previous file,
    every current entry counts as added."""
    cur = read_entry_set(cur_path)
    if not prev_path or not os.path.exists(prev_path):
        return len(cur), 0
    prev = read_entry_set(prev_path)
    return len(cur - prev), len(prev - cur)


def compute_entry_diff_sample(
    prev_path: str | None, cur_path: str, limit: int = 25
) -> tuple[int, int, list[str], list[str]]:
    """Return (added_count, removed_count, added_sample, removed_sample) with
    bounded deterministic samples (<= limit each) for changelog inspection."""
    cur = read_entry_set(cur_path)
    if not prev_path or not os.path.exists(prev_path):
        added = sorted(cur)
        return len(added), 0, added[:limit], []
    prev = read_entry_set(prev_path)
    added = sorted(cur - prev)
    removed = sorted(prev - cur)
    return len(added), len(removed), added[:limit], removed[:limit]


def resolve_updated_utc(prev_meta: dict, prev_global_utc: str | None, cur_sha256: str, now_utc: str) -> str:
    """Per-list freshness: the timestamp of the run in which the list's
    content last CHANGED. If the sha256 matches the previous manifest, the
    previous per-list timestamp carries forward (falling back to the previous
    global manifest timestamp for manifests written before per-list
    timestamps existed); otherwise the content changed in this run."""
    if prev_meta.get("sha256") == cur_sha256:
        if prev_meta.get("updated_utc"):
            return prev_meta["updated_utc"]
        if prev_global_utc:
            return prev_global_utc
    return now_utc


def _is_initial_snapshot(prev_manifest: dict) -> bool:
    """An "initial snapshot" recent_changes entry is only meaningful for the
    very first recorded run — a previous manifest with no per-list entries at
    all. Once any list metadata exists, a run is a normal refresh and only
    lists whose content actually changed belong in changed_lists."""
    return not prev_manifest.get("lists") and not prev_manifest.get("ipv6_lists")


def _next_history(prev_meta: dict, cur_entries: int, *, promote: bool) -> list[int]:
    """Rolling per-list entry-count history (up to the last 14 runs). Only
    promote runs (real refreshes) append; validation-only runs carry the
    recorded history forward untouched, so re-validating the same files can
    neither duplicate the last value nor shift the series."""
    hist = list(prev_meta.get("history", []))
    if not hist and isinstance(prev_meta.get("entries"), int):
        hist = [prev_meta["entries"]]
    if promote:
        hist.append(cur_entries)
    return hist[-14:]


def _next_history_runs(
    prev_meta: dict,
    cur_entries: int,
    run_utc: str,
    *,
    unique_ipv4: int | None = None,
    promote: bool,
) -> list[dict]:
    """Rolling per-list structured run history (up to the last 14 runs),
    recording run_utc, entries, and (for IPv4) unique_ipv4."""
    runs = [dict(r) for r in prev_meta.get("history_runs", []) if isinstance(r, dict)]
    if not runs and isinstance(prev_meta.get("entries"), int) and prev_meta.get("updated_utc"):
        seed: dict = {"run_utc": prev_meta["updated_utc"], "entries": prev_meta["entries"]}
        if isinstance(prev_meta.get("unique_ipv4"), int):
            seed["unique_ipv4"] = prev_meta["unique_ipv4"]
        runs = [seed]
    if promote:
        point: dict = {"run_utc": run_utc, "entries": cur_entries}
        if unique_ipv4 is not None:
            point["unique_ipv4"] = int(unique_ipv4)
        runs.append(point)
    return runs[-14:]


def _counted(n: int, singular: str) -> str:
    """'1 list' / '35 lists' — generated copy knows the count, so pluralize."""
    return f"{n} {singular}" if n == 1 else f"{n} {singular}s"


def _run_utc_to_iso(run_utc: str) -> str:
    """'2026-12-18 22:47 UTC' -> '2026-12-18T22:47:00Z' (Atom timestamps)."""
    try:
        dt = datetime.strptime(run_utc, "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _change_line(c: dict) -> str:
    return (
        f"{c['name']}: {c['entries']:,} entries "
        f"(+{c.get('added_entries', 0):,} / -{c.get('removed_entries', 0):,})"
    )


def _feed_stamp(run_utc: str) -> str:
    """'2026-12-18 22:54 UTC' -> '20261218T225400Z' (Atom entry-id suffix)."""
    try:
        dt = datetime.strptime(run_utc, "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
        return dt.strftime("%Y%m%dT%H%M%SZ")
    except ValueError:
        return run_utc.replace(" ", "T").replace(" UTC", "Z").replace(":", "").replace("-", "")


def render_feed_xml(target_dir: str, recent_changes: list[dict]) -> None:
    """Write lists/feed.xml: an Atom feed with one entry per refresh,
    summarizing which lists changed. Served by GitHub Pages next to the
    lists so consumers can subscribe instead of polling."""
    if not recent_changes:
        return
    base = "https://error7.github.io/ip-lists"
    latest_iso = _run_utc_to_iso(recent_changes[0]["run_utc"])
    parts = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<feed xmlns="http://www.w3.org/2005/Atom">',
        "  <title>ErRoR7/ip-lists — list refreshes</title>",
        f'  <link href="{base}/lists/feed.xml" rel="self"/>',
        f'  <link href="{base}/"/>',
        f"  <id>{base}/lists/feed.xml</id>",
        f"  <updated>{latest_iso}</updated>",
        # RFC 4287 §4.1.1: a feed-level author is required when entries
        # carry none of their own.
        "  <author><name>ErRoR7</name></author>",
    ]
    for run in recent_changes:
        changed = run.get("changed_lists", [])
        iso = _run_utc_to_iso(run["run_utc"])
        stamp = _feed_stamp(run["run_utc"])
        suffix = " (initial snapshot)" if run.get("initial_snapshot") else ""
        title = f"IP list refresh {run['run_utc']} — {_counted(len(changed), 'list')} changed{suffix}"
        if changed:
            # XHTML summary with one <div> per list: several readers collapse
            # newlines in a text summary into a single run-on paragraph.
            lines = "".join(f"<div>{xml_escape(_change_line(c))}</div>" for c in changed)
            summary = (
                f'<summary type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">'
                f"{lines}</div></summary>"
            )
        else:
            summary = '<summary type="text">No list content changed.</summary>'
        parts += [
            "  <entry>",
            f"    <title>{xml_escape(title)}</title>",
            # Entries link at the manifest — the machine-readable record of
            # the refresh — rather than the bare homepage.
            f'    <link href="{base}/lists/manifest.json"/>',
            f"    <id>tag:error7.github.io,2026:ip-lists/refresh-{stamp}</id>",
            f"    <updated>{iso}</updated>",
            f"    <published>{iso}</published>",
            f"    {summary}",
            "  </entry>",
        ]
    parts.append("</feed>")
    with open(os.path.join(target_dir, "feed.xml"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(parts) + "\n")


def render_changelog(repo_root: str, recent_changes: list[dict]) -> None:
    """Regenerate CHANGELOG.md (repo root) from the same recent_changes data
    as the Atom feed. Fully generated — do not hand-edit."""
    if not recent_changes:
        return
    lines = [
        "# Changelog",
        "",
        "All notable changes to the published IP lists, generated automatically",
        "by `scripts/validate_and_score.py` on every refresh from the run-to-run",
        "entry diffs recorded in `lists/manifest.json` (`recent_changes`).",
        f"Newest first; only the {RECENT_CHANGES_CAP} most recent refreshes are kept.",
        "",
    ]
    for run in recent_changes:
        changed = run.get("changed_lists", [])
        suffix = " (initial snapshot)" if run.get("initial_snapshot") else ""
        lines.append(f"## {run['run_utc']} — {_counted(len(changed), 'list')} changed{suffix}")
        lines.append("")
        for c in changed:
            lines.append(f"- `{c['name']}`: {_change_line(c).split(': ', 1)[1]}")
        lines.append("")
    with open(os.path.join(repo_root, "CHANGELOG.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))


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


MIN_ABS_ENTRY_DELTA_V4 = 25
MIN_ABS_ENTRY_DELTA_V6 = 15
MIN_ABS_IP_DELTA_V4 = 512


def effective_delta_thresholds(
    prev_n: int,
    policy: dict,
    *,
    is_v6: bool = False,
) -> tuple[float, float, int]:
    """Scale drop/spike ratio limits smoothly for smaller lists and enforce an
    absolute delta floor so tiny counts (e.g. 2->1 or 12->5) don't false-trip."""
    base_drop = float(policy.get("max_drop_ratio", 0.65 if is_v6 else 0.60))
    base_spike = float(policy.get("max_spike_ratio", 3.5 if is_v6 else 3.0))
    min_abs = MIN_ABS_ENTRY_DELTA_V6 if is_v6 else MIN_ABS_ENTRY_DELTA_V4
    if prev_n < 50:
        return min(0.85, base_drop + 0.20), min(6.0, base_spike + 1.5), min_abs
    if prev_n < 250:
        return min(0.80, base_drop + 0.10), min(5.0, base_spike + 0.5), min_abs
    return base_drop, base_spike, min_abs


def validate_single_list(
    name: str,
    path: str,
    prev_path: str | None,
    never_block: list[ipaddress.IPv4Network],
    check_delta: bool = True,
    has_failed_source: bool = False,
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

    if is_sorted and is_collapsed_sorted(nets):
        collapsed = nets
    else:
        collapsed = collapse_nets(nets) if nets else []
    bloat = len(nets) - len(collapsed)
    if bloat != 0:
        errors.append(f"CIDR bloat detected: {bloat:,} redundant/collapsible entries")

    bogon_ov = overlap_count(collapsed, BOGONS) if collapsed else 0
    if bogon_ov > 0:
        errors.append(f"bogon overlap detected: {bogon_ov:,} IPs")

    nb_ov = 0
    if policy["enforce_never_block"]:
        effective_nb = collapse_nets(list(never_block) + list(NEVER_BLOCK_STATIC))
        if not never_block:
            errors.append("never_block.txt is empty or missing (fail-closed)")
        if effective_nb and collapsed:
            nb_ov = overlap_count(collapsed, effective_nb)
            if nb_ov > 0:
                errors.append(f"never_block overlap detected: {nb_ov:,} IPs")

    min_pl = min((n.prefixlen for n in collapsed), default=32)
    if collapsed and min_pl < policy["min_prefixlen"]:
        errors.append(f"overly broad CIDR /{min_pl} < allowed /{policy['min_prefixlen']}")

    ips = sum(n.num_addresses for n in collapsed)
    if check_delta and prev_path and os.path.exists(prev_path) and nets:
        prev_n = 0
        prev_ips = 0
        with open(prev_path, encoding="utf-8") as pf:
            for raw_l in pf:
                s = raw_l.strip()
                if not s or s.startswith("#"):
                    continue
                prev_n += 1
                slash = s.find("/")
                if slash >= 0:
                    try:
                        pl = int(s[slash + 1:])
                        prev_ips += 1 << (32 - pl) if 0 <= pl <= 32 else 0
                    except ValueError:
                        pass
                else:
                    prev_ips += 1
        eff_drop, eff_spike, min_abs = effective_delta_thresholds(prev_n, policy, is_v6=False)
        ip_delta_ratio = (abs(ips - prev_ips) / prev_ips) if prev_ips > 0 else 1.0
        # Pure CIDR consolidation shrinks entry counts while preserving IP coverage.
        # Only widen entry-drop tolerance when no upstream source for this list failed.
        if not has_failed_source and prev_ips > 0 and ip_delta_ratio < 0.02:
            eff_drop = min(0.85, eff_drop + 0.30)

        abs_entry_delta = abs(len(nets) - prev_n)
        if prev_n >= policy["min_entries"] and abs_entry_delta >= min_abs:
            drop_ratio = (prev_n - len(nets)) / prev_n
            spike_ratio = len(nets) / prev_n
            if drop_ratio > eff_drop:
                errors.append(
                    f"circuit breaker: entries dropped {drop_ratio * 100:.1f}% "
                    f"({prev_n:,} -> {len(nets):,}, max allowed {eff_drop * 100:.0f}%)"
                )
            if spike_ratio > eff_spike:
                errors.append(
                    f"circuit breaker: entries spiked {spike_ratio:.2f}x "
                    f"({prev_n:,} -> {len(nets):,}, max allowed {eff_spike:.1f}x)"
                )
        max_ip_drop = float(policy.get("max_ip_drop_ratio", 0.70))
        max_ip_spike = float(policy.get("max_ip_spike_ratio", 3.5))
        abs_ip_delta = abs(ips - prev_ips)
        if prev_ips >= 256 and abs_ip_delta >= MIN_ABS_IP_DELTA_V4:
            ip_drop_ratio = (prev_ips - ips) / prev_ips
            ip_spike_ratio = ips / prev_ips
            if ip_drop_ratio > max_ip_drop:
                errors.append(
                    f"circuit breaker: unique IPs dropped {ip_drop_ratio * 100:.1f}% "
                    f"({prev_ips:,} -> {ips:,}, max allowed {max_ip_drop * 100:.0f}%)"
                )
            if ip_spike_ratio > max_ip_spike:
                errors.append(
                    f"circuit breaker: unique IPs spiked {ip_spike_ratio:.2f}x "
                    f"({prev_ips:,} -> {ips:,}, max allowed {max_ip_spike:.1f}x)"
                )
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


ALLOW_OR_BOT_V6 = {
    "dc_tier1_high_credibility_ipv6",
    "allow_trusted_all_ipv6",
    "good_bots_ipv6",
    "ai_bots_ipv6",
}


def validate_single_list_v6(
    name: str,
    path: str,
    prev_path: str | None,
    check_delta: bool = True,
    never_block_v6: list[ipaddress.IPv6Network] | None = None,
) -> tuple[bool, list[str], dict, list[ipaddress.IPv6Network]]:
    policy = LIST_POLICIES_V6.get(
        name,
        {"min_entries": 1, "min_prefixlen": 24, "max_drop_ratio": 0.65, "max_spike_ratio": 3.5},
    )
    errors: list[str] = []
    nets, bad_lines = parse_strict_list_v6(path)
    if bad_lines > 0:
        errors.append(f"{bad_lines} malformed/non-strict IPv6 line(s)")
    if not nets:
        errors.append("empty IPv6 list")
    if len(nets) < policy["min_entries"]:
        errors.append(f"IPv6 entry count {len(nets):,} < min {policy['min_entries']:,}")
    if "max_entries" in policy and len(nets) > policy["max_entries"]:
        errors.append(f"IPv6 entry count {len(nets):,} > max {policy['max_entries']:,}")

    is_sorted = all(nets[i] < nets[i + 1] for i in range(len(nets) - 1)) if len(nets) > 1 else True
    if not is_sorted:
        errors.append("IPv6 list is not strictly sorted")

    if is_sorted and is_collapsed_sorted_v6(nets):
        collapsed = nets
    else:
        collapsed = collapse_nets_v6(nets) if nets else []
    bloat = len(nets) - len(collapsed)
    if bloat != 0:
        errors.append(f"IPv6 CIDR bloat detected: {bloat:,}")

    bogon_ov = overlap_count_v6(collapsed, BOGONS_V6) if collapsed else 0
    if bogon_ov > 0:
        errors.append(f"IPv6 bogon overlap detected: {bogon_ov} addresses")

    nb_ov = 0
    if name not in ALLOW_OR_BOT_V6:
        effective_nb_v6 = collapse_nets_v6(list(never_block_v6 or []) + list(CORE_DNS_V6))
        if not never_block_v6:
            errors.append("IPv6 never_block.txt is empty or missing (fail-closed)")
        if effective_nb_v6 and collapsed:
            nb_ov = overlap_count_v6(collapsed, effective_nb_v6)
            if nb_ov > 0:
                errors.append(f"IPv6 never_block overlap detected: {nb_ov} addresses")

    min_pl = min((n.prefixlen for n in collapsed), default=128)
    if collapsed and min_pl < policy["min_prefixlen"]:
        errors.append(f"overly broad IPv6 CIDR /{min_pl} < allowed /{policy['min_prefixlen']}")

    if check_delta and prev_path and os.path.exists(prev_path) and nets:
        prev_n = 0
        with open(prev_path, encoding="utf-8") as pf:
            for raw_l in pf:
                s = raw_l.strip()
                if s and not s.startswith("#"):
                    prev_n += 1
        eff_drop, eff_spike, min_abs = effective_delta_thresholds(prev_n, policy, is_v6=True)
        abs_entry_delta = abs(len(nets) - prev_n)
        if prev_n >= max(10, policy["min_entries"]) and abs_entry_delta >= min_abs:
            drop_ratio = (prev_n - len(nets)) / prev_n
            spike_ratio = len(nets) / prev_n
            if drop_ratio > eff_drop:
                errors.append(
                    f"IPv6 circuit breaker: dropped {drop_ratio * 100:.1f}% "
                    f"({prev_n:,} -> {len(nets):,}, max allowed {eff_drop * 100:.0f}%)"
                )
            if spike_ratio > eff_spike:
                errors.append(
                    f"IPv6 circuit breaker: spiked {spike_ratio:.2f}x "
                    f"({prev_n:,} -> {len(nets):,}, max allowed {eff_spike:.1f}x)"
                )

    meta = {
        "file": f"ipv6/{os.path.basename(path)}",
        "entries": len(nets),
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


def run_scorecard(
    loaded_lists: dict[str, list[ipaddress.IPv4Network]],
    loaded_v6: dict[str, list[ipaddress.IPv6Network]],
    live_probes: bool = False,
    *,
    learned_out: dict | None = None,
    inventory_summary: dict | None = None,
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
    dead_probes: list[dict] = []
    degraded_probes: list[dict] = []
    learned_v4: set[str] = set()
    learned_v6: set[str] = set()
    seen_v4: set[str] = set()
    seen_v6: set[str] = set()
    inv_ip_provs_v4: dict[str, list[str]] = {}
    inv_ip_provs_v6: dict[str, list[str]] = {}
    fb_ip_provs_v4: dict[str, set[str]] = {}
    fb_ip_provs_v6: dict[str, set[str]] = {}
    learned_by_provider: dict[str, int] = {}
    rot_summary: dict = {}
    if live_probes and inventory_summary:
        # Full-fleet check (build_vpn_host_inventory.py): every known hostname
        # per provider was resolved this run, superseding both the static
        # spot-check hosts and the 12-host rotating sampler. Recall is now
        # over ALL hosts; missed IPs arrive already hard-exclusion filtered
        # and feed the same Probe_Learned 14d sticky cache.
        inv_learned = inventory_summary.get("learned") or {}
        learned_v4.update(inv_learned.get("ipv4") or [])
        learned_v6.update(inv_learned.get("ipv6") or [])
        seen_v4.update(inv_learned.get("seen_ipv4") or [])
        seen_v6.update(inv_learned.get("seen_ipv6") or [])
        inv_ip_provs_v4 = inv_learned.get("ip_providers_v4") if isinstance(inv_learned.get("ip_providers_v4"), dict) else {}
        inv_ip_provs_v6 = inv_learned.get("ip_providers_v6") if isinstance(inv_learned.get("ip_providers_v6"), dict) else {}
        learned_by_provider.update(inv_learned.get("by_provider") or {})
        live_results = {"ultimate_vpn_ipv4": {}, "ultimate_vpn_ipv6": {}}
        by_prov_v4 = inv_learned.get("by_provider_v4")
        by_prov_v6 = inv_learned.get("by_provider_v6")
        by_prov_comb = inv_learned.get("by_provider") or {}
        for prov, st in sorted((inventory_summary.get("providers") or {}).items()):
            failed_hosts = int(st.get("hosts_failed") or 0)
            failed_sample = list(st.get("failed_hosts_sample") or [])[:25]
            total_v4 = int(st.get("hits_v4") or 0) + int(st.get("missed_v4") or 0)
            for fam, list_name in (("v4", "ultimate_vpn_ipv4"), ("v6", "ultimate_vpn_ipv6")):
                hits = int(st.get(f"hits_{fam}") or 0)
                missed = int(st.get(f"missed_{fam}") or 0)
                resolved = hits + missed
                if not resolved and not st.get("hosts_attempted"):
                    continue
                # IPv4-only providers legitimately resolve 0 IPv6 addresses;
                # do not misreport them as dead IPv6 probes.
                if fam == "v6" and resolved == 0 and total_v4 > 0:
                    continue
                if fam == "v4":
                    prov_l = int(by_prov_v4.get(prov, 0)) if isinstance(by_prov_v4, dict) else int(by_prov_comb.get(f"{prov} (full)", 0))
                else:
                    prov_l = int(by_prov_v6.get(prov, 0)) if isinstance(by_prov_v6, dict) else 0
                live_results[list_name][prov] = {
                    "slug": st.get("slug", ""),
                    "hits": hits,
                    "resolved": resolved,
                    "recall_pct": st.get(f"recall_{fam}_pct"),
                    "missed_count": missed,
                    "missed_ips": list(st.get(f"missed_{fam}_sample") or [])[:25],
                    "learned_new": prov_l,
                    "hosts_attempted": int(st.get("hosts_attempted") or 0),
                    "hosts_resolved": int(st.get("hosts_resolved") or 0),
                    "hosts_failed": failed_hosts,
                    "dead_host_count": failed_hosts,
                    "dead_hosts": failed_sample,
                    "probe_mode": "full_inventory",
                    "probes": [],
                }
                if resolved == 0 and st.get("hosts_attempted"):
                    dead_probes.append({"list": list_name, "provider": prov,
                                        "hosts": failed_sample or [f"{st['hosts_attempted']} inventory hosts, 0 resolved"]})
                elif fam == "v4" and failed_hosts > 0:
                    degraded_probes.append({
                        "list": list_name,
                        "provider": prov,
                        "dead_hosts": failed_sample or [f"{failed_hosts} unresolved host(s)"],
                        "total_hosts": int(st.get("hosts_attempted") or 0),
                    })
            rot_summary[prov] = {
                "hosts_sampled": int(st.get("hosts_attempted") or 0),
                "fleet_size": int(st.get("hosts_attempted") or 0),
                "hosts_resolved": int(st.get("hosts_resolved") or 0),
                "hosts_failed": failed_hosts,
                "hits": int(st.get("hits_v4") or 0),
                "resolved": int(st.get("hits_v4") or 0) + int(st.get("missed_v4") or 0),
                "recall_pct": st.get("recall_v4_pct"),
                "learned_new": int(by_prov_comb.get(f"{prov} (full)", 0)),
                "full_fleet": True,
            }
    if live_probes and not inventory_summary:
        hard_excl_v4 = IntervalIndex(
            list(BOGONS)
            + list(NEVER_BLOCK_STATIC)
            + list(load_overrides("never_block.txt"))
            + [
                n
                for k in (
                    "allow_trusted_all_ipv4",
                    "dc_tier1_high_credibility",
                    "tor_exit_nodes_ipv4",
                    "good_bots_ipv4",
                    "ai_bots_ipv4",
                    "icloud_private_relay_ipv4",
                )
                for n in loaded_lists.get(k, [])
            ]
        )
        hard_excl_v6 = IntervalIndexV6(
            list(BOGONS_V6)
            + list(CORE_DNS_V6)
            + list(load_overrides_v6("never_block.txt"))
            + [
                n
                for k in (
                    "dc_tier1_high_credibility_ipv6",
                    "tor_exit_nodes_ipv6",
                    "good_bots_ipv6",
                    "ai_bots_ipv6",
                    "icloud_private_relay_ipv6",
                )
                for n in loaded_v6.get(k, [])
            ]
        )
        for list_name, providers in ref.get("live_dns_probes", {}).items():
            if list_name in indices:
                idx = indices[list_name]
                rtype = "A"
                is_v6 = False
            elif list_name in indices_v6:
                idx = indices_v6[list_name]
                rtype = "AAAA"
                is_v6 = True
            else:
                continue
            prov_scores = {}

            def resolve_host(h: str, _rtype: str = rtype) -> tuple[str, list[str]]:
                try:
                    ips = sorted(multi_resolve_host(h, _rtype, use_doh=True, timeout=5))
                    return h, ips
                except Exception:
                    return h, []

            for prov, hosts in providers.items():
                resolved: set[str] = set()
                host_details = []
                with ThreadPoolExecutor(max_workers=12) as ex:
                    for h, ips in ex.map(resolve_host, hosts):
                        resolved.update(ips)
                        host_details.append(
                            {
                                "host": h,
                                "ips": [{"ip": ip, "hit": idx.contains(ip)} for ip in ips],
                            }
                        )
                missed_ips = sorted(ip for ip in resolved if not idx.contains(ip))
                hits = len(resolved) - len(missed_ips)
                for rip in resolved:
                    try:
                        addr = ipaddress.IPv6Address(rip) if is_v6 else ipaddress.IPv4Address(rip)
                        if not addr.is_global:
                            continue
                        if is_v6:
                            if not hard_excl_v6.contains(str(addr)):
                                seen_v6.add(str(addr))
                                fb_ip_provs_v6.setdefault(str(addr), set()).add(prov)
                        else:
                            if not hard_excl_v4.contains_int(int(addr)):
                                seen_v4.add(str(addr))
                                fb_ip_provs_v4.setdefault(str(addr), set()).add(prov)
                    except ValueError:
                        continue
                prov_learned = 0
                for mip in missed_ips:
                    try:
                        addr = ipaddress.IPv6Address(mip) if is_v6 else ipaddress.IPv4Address(mip)
                        if not addr.is_global:
                            continue
                        if is_v6:
                            if not hard_excl_v6.contains(str(addr)):
                                learned_v6.add(str(addr))
                                prov_learned += 1
                        else:
                            if not hard_excl_v4.contains_int(int(addr)):
                                learned_v4.add(str(addr))
                                prov_learned += 1
                    except ValueError:
                        continue
                if prov_learned:
                    learned_by_provider[f"{prov} ({'v6' if is_v6 else 'v4'})"] = prov_learned
                dead_hosts = [pr["host"] for pr in host_details if not pr["ips"]]
                prov_scores[prov] = {
                    "hits": hits,
                    "resolved": len(resolved),
                    "recall_pct": round(hits / len(resolved) * 100, 1) if resolved else None,
                    "missed_count": len(missed_ips),
                    "missed_ips": missed_ips[:25],
                    "learned_new": prov_learned,
                    "dead_host_count": len(dead_hosts),
                    "dead_hosts": dead_hosts,
                    "probes": host_details,
                }
                if len(resolved) == 0:
                    dead_probes.append({"list": list_name, "provider": prov, "hosts": list(hosts)})
                elif dead_hosts:
                    degraded_probes.append({
                        "list": list_name,
                        "provider": prov,
                        "dead_hosts": dead_hosts,
                        "total_hosts": len(hosts),
                    })
            live_results[list_name] = prov_scores

        rot_seen_v4: set[str] = set()
        rot_ip_provs_v4: dict[str, set[str]] = {}
        rot_summary, rot_learned_v4, rot_learned_by_prov = run_rotating_hostname_probes(
            indices.get("ultimate_vpn_ipv4"),
            hard_excl_v4=hard_excl_v4,
            resolved_out=rot_seen_v4,
            ip_providers_out=rot_ip_provs_v4,
        )
        for rip in rot_seen_v4:
            try:
                addr = ipaddress.IPv4Address(rip)
                if addr.is_global and not hard_excl_v4.contains_int(int(addr)):
                    seen_v4.add(str(addr))
                    if rip in rot_ip_provs_v4:
                        fb_ip_provs_v4.setdefault(str(addr), set()).update(rot_ip_provs_v4[rip])
            except ValueError:
                continue
        learned_v4.update(rot_learned_v4)
        for k, v in rot_learned_by_prov.items():
            learned_by_provider[k] = v
    probe_learned_summary = {
        "ipv4_count": len(learned_v4),
        "ipv6_count": len(learned_v6),
        "by_provider": dict(sorted(learned_by_provider.items())),
    }
    if learned_out is not None and (learned_v4 or learned_v6 or seen_v4 or seen_v6):
        learned_out["ipv4"] = sorted(learned_v4)
        learned_out["ipv6"] = sorted(learned_v6)
        learned_out["seen_ipv4"] = sorted(seen_v4)
        learned_out["seen_ipv6"] = sorted(seen_v6)
        learned_out["by_provider"] = probe_learned_summary["by_provider"]
        if live_probes and inventory_summary:
            if inv_ip_provs_v4:
                learned_out["ip_providers_v4"] = inv_ip_provs_v4
            if inv_ip_provs_v6:
                learned_out["ip_providers_v6"] = inv_ip_provs_v6
        elif live_probes:
            if fb_ip_provs_v4:
                learned_out["ip_providers_v4"] = {k: sorted(v) for k, v in sorted(fb_ip_provs_v4.items())}
            if fb_ip_provs_v6:
                learned_out["ip_providers_v6"] = {k: sorted(v) for k, v in sorted(fb_ip_provs_v6.items())}

    def _score_dc_tiers(
        tier_checks: dict[str, list[dict]],
        tier_names: list[str],
        idx_map: dict,
        extra_expected: dict[str, list[str]] | None = None,
    ) -> dict[str, dict]:
        out: dict[str, dict] = {}
        extra_map = extra_expected or {}
        for tier_list, checks in tier_checks.items():
            if tier_list not in idx_map:
                continue
            expected_lists = [tier_list] + [e for e in extra_map.get(tier_list, []) if e in idx_map]
            expected_set = set(expected_lists)
            other_tiers = [t for t in tier_names if t not in expected_set and t in idx_map]
            items = []
            passed_cnt = 0
            for item in checks:
                ip = item["ip"]
                matched_in = [t for t in expected_lists if idx_map[t].contains(ip)]
                in_expected = len(matched_in) > 0
                leaked_into = [t for t in other_tiers if idx_map[t].contains(ip)]
                ok = in_expected and len(leaked_into) == 0
                if ok:
                    passed_cnt += 1
                items.append(
                    {
                        "provider": item["provider"],
                        "ip": ip,
                        "passed": ok,
                        "in_expected": in_expected,
                        "matched_in": matched_in,
                        "leaked_into": leaked_into,
                    }
                )
            total_cnt = len(items)
            out[tier_list] = {
                "passed": passed_cnt,
                "total": total_cnt,
                "accuracy_pct": round(passed_cnt / total_cnt * 100, 1) if total_cnt else 100.0,
                "providers": items,
            }
        return out

    dc_tier_results = _score_dc_tiers(
        ref.get("datacenter_tier_checks", {}),
        [
            "dc_tier1_high_credibility",
            "dc_tier2_medium_questionable",
            "dc_tier3_low_reputability",
        ],
        indices,
        extra_expected={"dc_tier3_low_reputability": ["unannounced_ranges_ipv4"]},
    )
    dc_tier_results_v6 = (
        _score_dc_tiers(
            ref.get("datacenter_tier_checks_v6", {}),
            [
                "dc_tier1_high_credibility_ipv6",
                "dc_tier2_medium_questionable_ipv6",
                "dc_tier3_low_reputability_ipv6",
            ],
            indices_v6,
            extra_expected={"dc_tier3_low_reputability_ipv6": ["unannounced_ranges_ipv6"]},
        )
        if indices_v6
        else {}
    )

    # Live critical-infrastructure domain collateral check (banks, registries, cloud, OS updates).
    critical_domain_results: dict | None = None
    crit_domains = ref.get("critical_domains", [])
    if live_probes and crit_domains:
        guard_v4 = [
            n for n in (
                "block_high_confidence_ipv4",
                "block_strict_perimeter_ipv4",
                "dc_tier3_low_reputability",
                "unannounced_ranges_ipv4",
            )
            if n in indices
        ]
        guard_v6 = [
            n for n in (
                "block_high_confidence_ipv6",
                "block_strict_perimeter_ipv6",
                "dc_tier3_low_reputability_ipv6",
                "unannounced_ranges_ipv6",
            )
            if n in indices_v6
        ]
        dom_fps: list[dict] = []
        dom_checked_rows: list[dict] = []
        dom_checked = 0
        dom_resolved = 0

        def _filter_global(ips: set[str] | list[str]) -> list[str]:
            out: set[str] = set()
            for raw in ips:
                try:
                    if ipaddress.ip_address(raw).is_global:
                        out.add(raw)
                except ValueError:
                    continue
            return sorted(out)

        def _resolve_crit(entry: dict) -> tuple[dict, list[str], list[str]]:
            host = entry.get("domain", "")
            v4_ips: list[str] = []
            v6_ips: list[str] = []
            try:
                v4_ips = _filter_global({i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET)})
            except Exception:
                pass
            if not v4_ips:
                try:
                    v4_ips = _filter_global(multi_resolve_host(host, "A", use_doh=True, timeout=5))
                except Exception:
                    pass
            try:
                v6_ips = _filter_global({i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET6)})
            except Exception:
                pass
            if not v6_ips:
                try:
                    v6_ips = _filter_global(multi_resolve_host(host, "AAAA", use_doh=True, timeout=5))
                except Exception:
                    pass
            return entry, v4_ips, v6_ips

        with ThreadPoolExecutor(max_workers=8) as ex:
            for entry, v4_ips, v6_ips in ex.map(_resolve_crit, crit_domains):
                dom_checked += 1
                host = entry.get("domain", "")
                dom_hit_cnt = 0
                if v4_ips or v6_ips:
                    dom_resolved += 1
                for ip in v4_ips:
                    fp_checks += 1
                    hit_lists = [ln for ln in guard_v4 if indices[ln].contains(ip)]
                    if hit_lists:
                        fp_hits += 1
                        dom_hit_cnt += 1
                        dom_fps.append({"domain": host, "ip": ip, "family": "ipv4", "lists": hit_lists})
                for ip in v6_ips:
                    fp_checks += 1
                    hit_lists = [ln for ln in guard_v6 if indices_v6[ln].contains(ip)]
                    if hit_lists:
                        fp_hits += 1
                        dom_hit_cnt += 1
                        dom_fps.append({"domain": host, "ip": ip, "family": "ipv6", "lists": hit_lists})
                dom_checked_rows.append(
                    {
                        "domain": host,
                        "category": entry.get("category", ""),
                        "ipv4": v4_ips,
                        "ipv6": v6_ips,
                        "resolved": bool(v4_ips or v6_ips),
                        "fps": dom_hit_cnt,
                    }
                )

        critical_domain_results = {
            "domains_checked": dom_checked,
            "domains_resolved": dom_resolved,
            "fps": len(dom_fps),
            "hits": dom_fps,
            "guarded_lists": guard_v4 + guard_v6,
            "checked": dom_checked_rows,
        }

    out_sc = {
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
        "dead_probes": dead_probes,
        "degraded_probes": degraded_probes,
        "datacenter_tiers": dc_tier_results,
        "datacenter_tiers_v6": dc_tier_results_v6,
    }
    if critical_domain_results is not None:
        out_sc["critical_domains"] = critical_domain_results
    if live_probes:
        dyn_probes = run_dynamic_api_probes(
            indices.get("ultimate_vpn_ipv4"),
            indices_v6.get("ultimate_vpn_ipv6"),
            prefetched_api_ips=(inventory_summary or {}).get("api_listed_ips"),
        )
        if dyn_probes:
            out_sc["dynamic_api_probes"] = dyn_probes
        out_sc["probe_learned"] = probe_learned_summary
        if inventory_summary:
            out_sc["host_inventory"] = {
                "generated_utc": inventory_summary.get("generated_utc"),
                "totals": inventory_summary.get("totals") or {},
                "providers": {
                    prov: {k: st.get(k) for k in (
                        "slug", "hosts_attempted", "hosts_resolved", "hosts_failed",
                        "unique_ipv4", "unique_ipv6", "recall_v4_pct", "recall_v6_pct")}
                    for prov, st in sorted((inventory_summary.get("providers") or {}).items())
                },
            }
        if rot_summary:
            out_sc["rotating_hostname_probes"] = rot_summary
        vpn_v4 = loaded_lists.get("ultimate_vpn_ipv4", [])
        vpn_v6 = loaded_v6.get("ultimate_vpn_ipv6", [])
        safety_counts = {
            "tier1_overlap_v4": overlap_count(vpn_v4, loaded_lists.get("dc_tier1_high_credibility", [])),
            "tier1_overlap_v6": overlap_count_v6(vpn_v6, loaded_v6.get("dc_tier1_high_credibility_ipv6", [])),
            "bogon_overlap_v4": overlap_count(vpn_v4, list(BOGONS)),
            "bogon_overlap_v6": overlap_count_v6(vpn_v6, list(BOGONS_V6)),
            "never_block_overlap_v4": overlap_count(vpn_v4, list(load_overrides("never_block.txt"))),
            "never_block_overlap_v6": overlap_count_v6(vpn_v6, list(load_overrides_v6("never_block.txt"))),
            "private_relay_overlap_v4": overlap_count(vpn_v4, loaded_lists.get("icloud_private_relay_ipv4", [])),
            "private_relay_overlap_v6": overlap_count_v6(vpn_v6, loaded_v6.get("icloud_private_relay_ipv6", [])),
            "bloat_v4": max(0, len(vpn_v4) - len(collapse_nets(vpn_v4))),
            "bloat_v6": max(0, len(vpn_v6) - len(collapse_nets_v6(vpn_v6))),
        }
        out_sc["vpn_test_suite"] = build_vpn_test_suite(
            live_results,
            dyn_probes,
            rot_summary,
            dead_probes,
            degraded_probes,
            safety_counts,
        )
        ext_recall = run_external_recall_benchmarks(indices)
        if ext_recall:
            out_sc["external_recall"] = ext_recall
    return out_sc


def load_source_reports(report_dir: str, prev_manifest_path: str) -> tuple[list[dict], list[dict]]:
    prev_sources: list[dict] = []
    prev_streaks: dict[str, int] = {}
    prev_cache_streaks: dict[str, int] = {}
    if os.path.exists(prev_manifest_path):
        try:
            with open(prev_manifest_path, encoding="utf-8") as f:
                prev = json.load(f)
            prev_sources = prev.get("sources", [])
            for s in prev_sources:
                prev_streaks[s["name"]] = int(s.get("consecutive_failures", 0))
                prev_cache_streaks[s["name"]] = int(s.get("cache_fallback_runs", 0))
        except Exception:
            pass

    if not report_dir or not os.path.isdir(report_dir):
        return prev_sources, [
            s for s in prev_sources
            if int(s.get("consecutive_failures", 0)) >= 3 or int(s.get("cache_fallback_runs", 0)) >= 3
        ]

    sources: list[dict] = []
    persistent: list[dict] = []
    seen_names: set[str] = set()
    for p in sorted(glob.glob(os.path.join(report_dir, "*.json"))):
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    for s in data:
                        if not isinstance(s, dict) or not s.get("name"):
                            continue
                        ok = bool(s.get("ok"))
                        used_cache = ok and str(s.get("error") or "").startswith("used cache after:")
                        streak = 0 if ok else prev_streaks.get(s["name"], 0) + 1
                        cache_streak = (prev_cache_streaks.get(s["name"], 0) + 1) if used_cache else 0
                        s["consecutive_failures"] = streak
                        s["cache_fallback_runs"] = cache_streak
                        seen_names.add(s["name"])
                        sources.append(s)
                        if streak >= 3 or cache_streak >= 3:
                            persistent.append(s)
        except Exception as e:
            print(f"[WARN] Could not read report {p}: {e}", file=sys.stderr)
    # Carry forward sources from skipped/crashed builders (e.g. --skip-residential)
    # so failure streaks and rolling raw_history survive across skipped runs.
    for prev_s in prev_sources:
        if not isinstance(prev_s, dict):
            continue
        pname = prev_s.get("name")
        if pname and pname not in seen_names:
            carried = dict(prev_s)
            carried["_carried_forward"] = True
            sources.append(carried)
            if int(carried.get("consecutive_failures", 0)) >= 3 or int(carried.get("cache_fallback_runs", 0)) >= 3:
                persistent.append(carried)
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
    for p in sorted(glob.glob(os.path.join(target_dir, "countries", "*.txt"))):
        entries.append((sha256_file(p), f"countries/{os.path.basename(p)}"))
    c_idx = os.path.join(target_dir, "countries", "index.json")
    if os.path.exists(c_idx):
        entries.append((sha256_file(c_idx), "countries/index.json"))
    for p in sorted(glob.glob(os.path.join(target_dir, "vpn_intel", "*.txt"))):
        entries.append((sha256_file(p), f"vpn_intel/{os.path.basename(p)}"))
    for p in sorted(glob.glob(os.path.join(target_dir, "vpn_intel", "providers", "*.txt"))):
        entries.append((sha256_file(p), f"vpn_intel/providers/{os.path.basename(p)}"))
    for rel_name in ("host_inventory.json", "coverage_matrix.json", "ip_history.json", "all_hosts.csv"):
        p = os.path.join(target_dir, "vpn_intel", rel_name)
        if os.path.exists(p):
            entries.append((sha256_file(p), f"vpn_intel/{rel_name}"))
    p_idx = os.path.join(target_dir, "vpn_intel", "providers", "index.json")
    if os.path.exists(p_idx):
        entries.append((sha256_file(p_idx), "vpn_intel/providers/index.json"))
    out = os.path.join(target_dir, "SHA256SUMS.txt")
    atomic_write_text(out, "".join(f"{digest}  {rel}\n" for digest, rel in entries))


def load_override_summary() -> dict[str, list[str]]:
    """Read-only snapshot of active manual override entries from config/."""
    summary: dict[str, list[str]] = {}
    for key, filename in (("never_block", "never_block.txt"), ("force_block", "force_block.txt")):
        path = config_path(filename)
        entries: list[str] = []
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                for line in f:
                    s = line.strip()
                    if s and not s.startswith("#"):
                        entries.append(s)
        summary[key] = entries
    return summary


SCRIPT_TO_LISTS: dict[str, set[str]] = {
    "build_datacenter_tiers.py": {
        "dc_tier1_high_credibility",
        "dc_tier2_medium_questionable",
        "dc_tier3_low_reputability",
    },
    "build_tor_exit_list.py": {"tor_exit_nodes_ipv4"},
    "build_threat_and_bot_lists.py": {
        "good_bots_ipv4",
        "ai_bots_ipv4",
        "malware_threats_ipv4",
        "malware_consensus_ipv4",
        "bad_bots_ipv4",
    },
    "build_ultimate_vpn_list.py": {"ultimate_vpn_ipv4"},
    "build_special_lists.py": {
        "icloud_private_relay_ipv4",
        "cloudflare_warp_egress_ipv4",
        "internet_scanners_ipv4",
    },
    "build_ipv6_lists.py": set(LIST_POLICIES_V6.keys()),
    "split_unannounced.py": {
        "dc_tier3_low_reputability",
        "unannounced_ranges_ipv4",
        "dc_tier3_low_reputability_ipv6",
        "unannounced_ranges_ipv6",
    },
    "build_presets.py": {
        "ultimate_vpn_ipv4",
        "dc_tier2_medium_questionable",
        "block_high_confidence_ipv4",
        "block_strict_perimeter_ipv4",
        "block_perimeter_plus_vpn_ipv4",
        "block_perimeter_plus_scanners_ipv4",
        "challenge_tag_all_ipv4",
        "allow_trusted_all_ipv4",
    },
    "build_residential_proxy_list.py": {
        "residential_proxies_ipv4",
        "residential_proxies_top100k_ipv4",
    },
}


def _reconcile_mixed_vintage_exclusivity(
    *,
    pairs: list[tuple[str, str]],
    loaded: dict[str, list],
    manifest_map: dict[str, dict],
    pending_promote: dict[str, tuple[str, str]],
    stale_names: set[str],
    breakers_tripped: list[str],
    overlap_fn,
    validate_prev_fn,
    file_prefix: str = "",
) -> None:
    """Roll back the fresh half of an exclusivity pair when the other half kept its previous vintage.

    When one list in a mutually exclusive pair kept its previous committed file
    (circuit breaker trip, empty v6 output, or failed builder) and its freshly
    built counterpart overlaps it, rolling the counterpart back to its own
    previous vintage restores 0-overlap consistency (verified before rolling
    back) without masking genuine carving bugs where both sides were fresh.
    """
    changed = True
    while changed:
        changed = False
        for a, b in pairs:
            if a not in loaded or b not in loaded:
                continue
            ov = overlap_fn(loaded[a], loaded[b])
            if ov == 0:
                continue
            a_stale = a in stale_names
            b_stale = b in stale_names
            if a_stale == b_stale:
                continue
            stale_name, fresh_name = (a, b) if a_stale else (b, a)
            if fresh_name not in pending_promote:
                continue
            _src_path, dest_path = pending_promote[fresh_name]
            if not os.path.exists(dest_path):
                continue
            _ok, _errs, prev_meta, prev_nets = validate_prev_fn(fresh_name, dest_path)
            if overlap_fn(loaded[stale_name], prev_nets) != 0:
                continue
            reason = (
                f"mixed-vintage exclusivity rollback ({ov:,} overlapping addrs "
                f"with kept-previous {stale_name})"
            )
            prev_meta["circuit_breaker"] = "tripped_kept_previous"
            prev_meta["breaker_reason"] = reason
            manifest_map[fresh_name] = prev_meta
            loaded[fresh_name] = prev_nets
            del pending_promote[fresh_name]
            stale_names.add(fresh_name)
            breakers_tripped.append(f"{file_prefix}{fresh_name}.txt: {reason}")
            print(
                f"  [ROLLBACK] {file_prefix}{fresh_name}.txt -> {reason}",
                file=sys.stderr,
            )
            changed = True


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate IPv4/IPv6 lists, enforce circuit breakers, and run scorecard.")
    parser.add_argument("--staging", default="", help="Staging directory of newly built lists")
    parser.add_argument("--target", default="lists", help="Target directory of committed lists")
    parser.add_argument("--report-dir", default="", help="Directory containing source health JSONs")
    parser.add_argument("--promote", action="store_true", help="Promote validated lists from --staging into --target")
    parser.add_argument("--live-probes", action="store_true", help="Run live DNS probes in scorecard")
    parser.add_argument("--no-delta", action="store_true", help="Skip delta circuit-breaker checks")
    parser.add_argument("--strict-invariants", action="store_true", help="Exit non-zero on cross-list/safety invariant failures (exclusivity, Tier-1 broad overlaps, missing lists, overblock FPs)")
    parser.add_argument("--strict-ci", action="store_true", help="Exit non-zero if any validation or scorecard check fails")
    parser.add_argument("--refresh-sums-only", action="store_true", help="Regenerate SHA256SUMS.txt (including ipv6/ and vpn_intel/) and exit")
    args = parser.parse_args()

    if args.refresh_sums_only:
        write_sha256sums(args.target)
        print(f"Refreshed {os.path.join(args.target, 'SHA256SUMS.txt')}")
        return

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
    pending_promote_v4: dict[str, tuple[str, str]] = {}
    stale_v4: set[str] = set()
    # (added, removed) entry counts + bounded samples vs the previous committed
    # file, captured BEFORE promotion overwrites it. Promote mode only.
    entry_diffs: dict[str, tuple[int, int]] = {}
    entry_diff_samples: dict[str, tuple[list[str], list[str]]] = {}

    # Read failed builder report (written by run_all.py) and v6 empty-output
    # report early so mixed-vintage exclusivity rollback knows which lists
    # retained their seeded previous vintage.
    failed_builders: list[dict] = []
    failed_builder_lists: set[str] = set()
    build_outputs_v6: dict = {}
    if args.report_dir and os.path.isdir(args.report_dir):
        bf_path = os.path.join(args.report_dir, "build_failures.json")
        if os.path.exists(bf_path):
            try:
                with open(bf_path, encoding="utf-8") as bf:
                    bf_data = json.load(bf)
                if isinstance(bf_data, dict):
                    failed_builders = list(bf_data.get("failed_builders", []))
                elif isinstance(bf_data, list):
                    failed_builders = list(bf_data)
                for fb in failed_builders:
                    if isinstance(fb, dict):
                        failed_builder_lists.update(SCRIPT_TO_LISTS.get(fb.get("script", ""), set()))
            except Exception as e:
                print(f"[WARN] Could not read {bf_path}: {e}", file=sys.stderr)
        outputs_path = os.path.join(args.report_dir, "build_outputs_ipv6.json")
        if os.path.exists(outputs_path):
            try:
                with open(outputs_path, encoding="utf-8") as f:
                    build_outputs_v6 = json.load(f).get("outputs", {})
            except Exception as e:
                print(f"[WARN] Could not read {outputs_path}: {e}", file=sys.stderr)

    if failed_builders:
        print("=== FAILED BUILDER STEPS ===", file=sys.stderr)
        for fb in failed_builders:
            print(
                f"  [WARN] Builder failed (exit {fb.get('exit_code', '?')}): "
                f"{fb.get('script', '?')} — {fb.get('step', '')}",
                file=sys.stderr,
            )

    # Check per-builder source reports so consolidation-aware entry-drop
    # tolerance never masks a timed-out upstream feed (e.g. DuckDuckBot).
    LIST_REPORT_GROUP = {
        "good_bots_ipv4": "threat_and_bot_lists",
        "ai_bots_ipv4": "threat_and_bot_lists",
        "malware_threats_ipv4": "threat_and_bot_lists",
        "malware_consensus_ipv4": "threat_and_bot_lists",
        "bad_bots_ipv4": "threat_and_bot_lists",
        "dc_tier1_high_credibility": "datacenter_tiers",
        "dc_tier2_medium_questionable": "datacenter_tiers",
        "dc_tier3_low_reputability": "datacenter_tiers",
        "unannounced_ranges_ipv4": "datacenter_tiers",
        "ultimate_vpn_ipv4": "ultimate_vpn",
        "tor_exit_nodes_ipv4": "tor_exit_list",
        "internet_scanners_ipv4": "special_lists",
        "icloud_private_relay_ipv4": "special_lists",
        "cloudflare_warp_egress_ipv4": "special_lists",
        "residential_proxies_ipv4": "residential_proxies",
        "residential_proxies_top100k_ipv4": "residential_proxies",
    }
    group_has_failure: dict[str, bool] = {}
    if args.report_dir and os.path.isdir(args.report_dir):
        known_groups = set(LIST_REPORT_GROUP.values())
        for grp in known_groups:
            for rname in (f"{grp}.json", f"sources_{grp}.json"):
                rpath = os.path.join(args.report_dir, rname)
                if not os.path.exists(rpath):
                    continue
                try:
                    with open(rpath, encoding="utf-8") as rf:
                        rows = json.load(rf)
                    if isinstance(rows, list):
                        group_has_failure[grp] = group_has_failure.get(grp, False) or any(
                            isinstance(s, dict) and not s.get("ok", True) for s in rows
                        )
                except Exception:
                    pass

    print("=== IPv4 VALIDATION & CIRCUIT-BREAKER AUDIT ===")
    for path in list_files:
        fname = os.path.basename(path)
        name = fname.replace(".txt", "")
        prev_path = os.path.join(args.target, fname) if args.staging else None
        grp = LIST_REPORT_GROUP.get(name)
        has_fail = group_has_failure.get(grp, False) if grp else False

        ok, errors, meta, collapsed = validate_single_list(
            name=name,
            path=path,
            prev_path=prev_path,
            never_block=never_block,
            check_delta=(not args.no_delta and bool(args.staging)),
            has_failed_source=has_fail,
        )
        if args.promote and args.staging and name in failed_builder_lists:
            ok = False
            errors = list(errors) + ["builder step failed"]

        if args.promote and args.staging:
            a_cnt, r_cnt, a_smp, r_smp = compute_entry_diff_sample(prev_path, path, limit=25)
            entry_diffs[name] = (a_cnt, r_cnt)
            entry_diff_samples[name] = (a_smp, r_smp)

        if args.promote and args.staging:
            dest_path = os.path.join(args.target, fname)
            if ok:
                pending_promote_v4[name] = (path, dest_path)
                meta["circuit_breaker"] = "ok"
                loaded_final[name] = collapsed
                print(f"  [PASS] {fname:38} entries={meta['entries']:7,} ips={meta['unique_ipv4']:11,} bloat=0")
                manifest_lists[name] = meta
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
                    stale_v4.add(name)
                    manifest_lists[name] = meta
                else:
                    # Do not advertise a nonexistent unpromoted file in manifest.json;
                    # missing_lists will surface it cleanly.
                    meta["circuit_breaker"] = "tripped_no_previous"
        else:
            meta["circuit_breaker"] = "ok" if ok else "failed"
            loaded_final[name] = collapsed
            tag = "PASS" if ok else "FAIL"
            print(f"  [{tag}] {fname:38} entries={meta['entries']:7,} ips={meta['unique_ipv4']:11,} bloat={meta['bloat']}")
            if not ok:
                breakers_tripped.append(f"{fname}: {'; '.join(errors)}")
            manifest_lists[name] = meta

    # IPv6 Validation (staged prior to mixed-vintage reconciliation & commit)
    manifest_v6: dict[str, dict] = {}
    loaded_v6: dict[str, list[ipaddress.IPv6Network]] = {}
    pending_promote_v6: dict[str, tuple[str, str]] = {}
    stale_v6: set[str] = set()
    never_block_v6: list[ipaddress.IPv6Network] = []
    v6_files = sorted(glob.glob(os.path.join(src_dir, "ipv6", "*.txt")))
    if v6_files:
        never_block_v6 = load_overrides_v6("never_block.txt")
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
                never_block_v6=never_block_v6,
            )
            out_rec = build_outputs_v6.get(name)
            if args.promote and args.staging:
                if name in failed_builder_lists:
                    ok = False
                    errors = list(errors) + ["builder step failed"]
                elif out_rec is not None and out_rec.get("entries", 0) == 0:
                    ok = False
                    errors = list(errors) + ["builder produced 0 entries"]

            if args.promote and args.staging:
                a_cnt, r_cnt, a_smp, r_smp = compute_entry_diff_sample(prev_path, path, limit=25)
                entry_diffs[name] = (a_cnt, r_cnt)
                entry_diff_samples[name] = (a_smp, r_smp)

            if args.promote and args.staging:
                dest_dir = os.path.join(args.target, "ipv6")
                dest_path = os.path.join(dest_dir, fname)
                if ok:
                    pending_promote_v6[name] = (path, dest_path)
                    meta["circuit_breaker"] = "ok"
                    loaded_v6[name] = collapsed_v6
                    print(f"  [PASS] ipv6/{fname:34} entries={meta['entries']:6,} bloat=0")
                    manifest_v6[name] = meta
                else:
                    breakers_tripped.append(f"ipv6/{fname}: {'; '.join(errors)}")
                    print(f"  [TRIP] ipv6/{fname:34} -> {'; '.join(errors)}", file=sys.stderr)
                    if os.path.exists(dest_path):
                        _, _, prev_meta, prev_c = validate_single_list_v6(
                            name=name, path=dest_path, prev_path=None, check_delta=False, never_block_v6=never_block_v6
                        )
                        prev_meta["circuit_breaker"] = "tripped_kept_previous"
                        prev_meta["breaker_reason"] = "; ".join(errors)
                        meta = prev_meta
                        loaded_v6[name] = prev_c
                        stale_v6.add(name)
                        manifest_v6[name] = meta
                    else:
                        meta["circuit_breaker"] = "tripped_no_previous"
            else:
                meta["circuit_breaker"] = "ok" if ok else "failed"
                loaded_v6[name] = collapsed_v6
                tag = "PASS" if ok else "FAIL"
                print(f"  [{tag}] ipv6/{fname:34} entries={meta['entries']:6,} bloat={meta['bloat']}")
                if not ok:
                    breakers_tripped.append(f"ipv6/{fname}: {'; '.join(errors)}")
                manifest_v6[name] = meta

    # Reconcile mixed-vintage exclusivity collisions before committing staged files
    # so a single tripped breaker or empty upstream output rolls back its exclusive
    # counterpart cleanly instead of freezing the entire publish job.
    if args.promote and args.staging:
        if stale_v4:
            _reconcile_mixed_vintage_exclusivity(
                pairs=EXCLUSIVITY_PAIRS,
                loaded=loaded_final,
                manifest_map=manifest_lists,
                pending_promote=pending_promote_v4,
                stale_names=stale_v4,
                breakers_tripped=breakers_tripped,
                overlap_fn=overlap_count,
                validate_prev_fn=lambda nm, dp: validate_single_list(
                    name=nm, path=dp, prev_path=None, never_block=never_block, check_delta=False
                ),
            )
        if stale_v6:
            _reconcile_mixed_vintage_exclusivity(
                pairs=EXCLUSIVITY_PAIRS_V6,
                loaded=loaded_v6,
                manifest_map=manifest_v6,
                pending_promote=pending_promote_v6,
                stale_names=stale_v6,
                breakers_tripped=breakers_tripped,
                overlap_fn=overlap_count_v6,
                validate_prev_fn=lambda nm, dp: validate_single_list_v6(
                    name=nm, path=dp, prev_path=None, check_delta=False, never_block_v6=never_block_v6
                ),
                file_prefix="ipv6/",
            )

    # Run Tier 1 broad-prefix guard + rollback BEFORE exclusivity audit,
    # allow_block_overlaps, and run_scorecard() so any rolled-back list's
    # overblock FP is never left stale inside scorecard["overblock_fps"].
    tier1_broad_overlaps = check_tier1_block_prefixes(loaded_final) + check_tier1_block_prefixes_v6(loaded_v6)
    if args.promote and args.staging and tier1_broad_overlaps:
        rolled_back_any = False
        for hit in list(tier1_broad_overlaps):
            h_list = hit.get("list", "")
            is_v6_hit = hit.get("family") == "ipv6" or h_list in pending_promote_v6
            pending_map = pending_promote_v6 if is_v6_hit else pending_promote_v4
            if h_list not in pending_map:
                continue
            _, dest_path = pending_map[h_list]
            if not os.path.exists(dest_path):
                continue
            detail = f"{hit['overlap_ips']:,} Tier 1 IPs" if "overlap_ips" in hit else "IPv6 Tier 1 overlap"
            reason = f"Tier 1 broad overlap rollback: {hit['cidr']} ({detail})"
            pending_map.pop(h_list, None)
            if is_v6_hit:
                _, _, prev_meta, prev_c = validate_single_list_v6(
                    name=h_list, path=dest_path, prev_path=None, check_delta=False, never_block_v6=never_block_v6
                )
                prev_meta["circuit_breaker"] = "tripped_kept_previous"
                prev_meta["breaker_reason"] = reason
                manifest_v6[h_list] = prev_meta
                loaded_v6[h_list] = prev_c
                stale_v6.add(h_list)
                breakers_tripped.append(f"ipv6/{h_list}.txt: {reason}")
            else:
                _, _, prev_meta, prev_c = validate_single_list(
                    name=h_list, path=dest_path, prev_path=None, never_block=never_block, check_delta=False
                )
                prev_meta["circuit_breaker"] = "tripped_kept_previous"
                prev_meta["breaker_reason"] = reason
                manifest_lists[h_list] = prev_meta
                loaded_final[h_list] = prev_c
                stale_v4.add(h_list)
                breakers_tripped.append(f"{h_list}.txt: {reason}")
            print(f"  [ROLLBACK] {h_list} -> {reason}", file=sys.stderr)
            rolled_back_any = True
        if rolled_back_any:
            if stale_v4:
                _reconcile_mixed_vintage_exclusivity(
                    pairs=EXCLUSIVITY_PAIRS,
                    loaded=loaded_final,
                    manifest_map=manifest_lists,
                    pending_promote=pending_promote_v4,
                    stale_names=stale_v4,
                    breakers_tripped=breakers_tripped,
                    overlap_fn=overlap_count,
                    validate_prev_fn=lambda nm, dp: validate_single_list(
                        name=nm, path=dp, prev_path=None, never_block=never_block, check_delta=False
                    ),
                )
            if stale_v6:
                _reconcile_mixed_vintage_exclusivity(
                    pairs=EXCLUSIVITY_PAIRS_V6,
                    loaded=loaded_v6,
                    manifest_map=manifest_v6,
                    pending_promote=pending_promote_v6,
                    stale_names=stale_v6,
                    breakers_tripped=breakers_tripped,
                    overlap_fn=overlap_count_v6,
                    validate_prev_fn=lambda nm, dp: validate_single_list_v6(
                        name=nm, path=dp, prev_path=None, check_delta=False, never_block_v6=never_block_v6
                    ),
                    file_prefix="ipv6/",
                )
            tier1_broad_overlaps = check_tier1_block_prefixes(loaded_final) + check_tier1_block_prefixes_v6(loaded_v6)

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
    probe_learned: dict = {}
    inventory_summary = None
    if args.live_probes and args.report_dir:
        inv_path = os.path.join(args.report_dir, "host_inventory_summary.json")
        if os.path.exists(inv_path):
            try:
                with open(inv_path, encoding="utf-8") as inv_f:
                    inventory_summary = json.load(inv_f)
                print(f"  Full host inventory: {inventory_summary.get('totals', {}).get('providers', '?')} providers, "
                      f"{inventory_summary.get('totals', {}).get('unique_hostnames', '?')} hosts (spot check superseded)")
            except Exception as e:
                print(f"[WARN] Could not read {inv_path}: {e}; falling back to spot-check probes", file=sys.stderr)
    scorecard = run_scorecard(loaded_final, loaded_v6, live_probes=args.live_probes,
                              learned_out=probe_learned, inventory_summary=inventory_summary)
    if args.promote and args.live_probes and args.report_dir and (
        probe_learned.get("ipv4")
        or probe_learned.get("ipv6")
        or probe_learned.get("seen_ipv4")
        or probe_learned.get("seen_ipv6")
    ):
        os.makedirs(args.report_dir, exist_ok=True)
        pl_path = os.path.join(args.report_dir, "vpn_probe_learned.json")
        pl_tmp = f"{pl_path}.tmp.{os.getpid()}"
        with open(pl_tmp, "w", encoding="utf-8") as plf:
            json.dump(probe_learned, plf, indent=2, sort_keys=True)
        os.replace(pl_tmp, pl_path)
    print("\n=== REFERENCE IP ACCURACY SCORECARD ===")
    print(f"  Static anchors:   {scorecard['static_anchors_passed']}/{scorecard['static_anchors_total']} passed")
    print(f"  Anchor recall:    {scorecard['recall_hits']}/{scorecard['recall_checks']} ({scorecard['recall_pct']}%)")
    print(f"  Overblock FPs:    {scorecard['overblock_fps']}/{scorecard['overblock_checks']} ({scorecard['overblock_fp_pct']}%)")
    pl_sum = scorecard.get("probe_learned") or {}
    if pl_sum.get("ipv4_count") or pl_sum.get("ipv6_count"):
        print(
            f"  Probe learned:    +{pl_sum.get('ipv4_count', 0)} v4, +{pl_sum.get('ipv6_count', 0)} v6 "
            f"queued for Probe_Learned sticky cache ({', '.join(f'{k}={v}' for k, v in (pl_sum.get('by_provider') or {}).items())})"
        )
    for a in scorecard["anchors"]:
        if not a["passed"]:
            print(f"  [MISS/FP] {a['name']} ({a['ip']}): missed={a['missed']} overblocked={a['overblocked']}", file=sys.stderr)
    if scorecard.get("dead_probes"):
        print(f"  [WARN] Dead VPN probes ({len(scorecard['dead_probes'])}):", file=sys.stderr)
        for dp in scorecard["dead_probes"]:
            print(f"    - {dp['list']} / {dp['provider']}: 0 resolved ({', '.join(dp['hosts'])})", file=sys.stderr)
    if scorecard.get("degraded_probes"):
        print(f"  [INFO] Degraded VPN probe hostnames ({len(scorecard['degraded_probes'])} provider(s)):")
        for dp in scorecard["degraded_probes"]:
            print(f"    - {dp['list']} / {dp['provider']}: {len(dp['dead_hosts'])}/{dp['total_hosts']} dead ({', '.join(dp['dead_hosts'])})")

    manifest_path = os.path.join(args.target, "manifest.json")
    sources, persistent_failures = load_source_reports(args.report_dir, manifest_path)

    # Attach 3h entry-count deltas & rolling 14-run history from previous manifest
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
        prev_dead = prev_manifest.get("scorecard", {}).get("dead_probes")
        if prev_dead is not None:
            scorecard["dead_probes"] = prev_dead
        prev_deg = prev_manifest.get("scorecard", {}).get("degraded_probes")
        if prev_deg is not None:
            scorecard["degraded_probes"] = prev_deg
    if not args.live_probes and "critical_domains" not in scorecard:
        prev_crit = prev_manifest.get("scorecard", {}).get("critical_domains")
        if prev_crit:
            scorecard["critical_domains"] = prev_crit
    if not args.live_probes and "dynamic_api_probes" not in scorecard:
        prev_dyn = prev_manifest.get("scorecard", {}).get("dynamic_api_probes")
        if prev_dyn:
            scorecard["dynamic_api_probes"] = prev_dyn
    if not args.live_probes and "vpn_regression_alerts" not in scorecard:
        prev_alerts = prev_manifest.get("scorecard", {}).get("vpn_regression_alerts")
        if prev_alerts is not None:
            scorecard["vpn_regression_alerts"] = prev_alerts
    if not args.live_probes and "external_recall" not in scorecard:
        prev_ext = prev_manifest.get("scorecard", {}).get("external_recall")
        if prev_ext:
            scorecard["external_recall"] = prev_ext
    if not args.live_probes and "external_recall_alerts" not in scorecard:
        prev_ext_alerts = prev_manifest.get("scorecard", {}).get("external_recall_alerts")
        if prev_ext_alerts is not None:
            scorecard["external_recall_alerts"] = prev_ext_alerts
    if not args.live_probes and "rotating_hostname_probes" not in scorecard:
        prev_rot = prev_manifest.get("scorecard", {}).get("rotating_hostname_probes")
        if prev_rot:
            scorecard["rotating_hostname_probes"] = prev_rot
    if not args.live_probes and "host_inventory" not in scorecard:
        prev_inv = prev_manifest.get("scorecard", {}).get("host_inventory")
        if prev_inv:
            scorecard["host_inventory"] = prev_inv
    if not args.live_probes and "vpn_test_suite" not in scorecard:
        prev_suite = prev_manifest.get("scorecard", {}).get("vpn_test_suite")
        if prev_suite:
            scorecard["vpn_test_suite"] = prev_suite
    if args.live_probes and scorecard.get("vpn_test_suite"):
        vts = scorecard["vpn_test_suite"]
        api_s = vts["api_full_inventory"]
        fl_s = vts["hostname_fleet_sweep"]
        st_s = vts["static_dns_anchors"]
        sf_s = vts["safety_invariants"]
        safe_txt = "PASS" if sf_s["passed"] else f"FAIL({sf_s['violations']})"
        print(
            f"  FULL VPN TEST SUITE [{vts['status']}]: "
            f"API={api_s['hits']}/{api_s['total_ips']} ({api_s['recall_pct']}%, {api_s['providers_tested']} APIs) | "
            f"Fleet={fl_s['hits']}/{fl_s['resolved_ips']} ({fl_s['recall_pct']}%, {fl_s['hosts_tested']}/{fl_s['fleet_total']} hosts) | "
            f"Static={st_s['hits']}/{st_s['resolved']} ({st_s['recall_pct']}%, dead={st_s['dead_providers']}, degraded={st_s['degraded_providers']}) | "
            f"Safety={safe_txt}"
        )
    if not args.live_probes and "probe_learned" not in scorecard:
        prev_pl = prev_manifest.get("scorecard", {}).get("probe_learned")
        if prev_pl:
            scorecard["probe_learned"] = prev_pl
    if args.live_probes and scorecard.get("rotating_hostname_probes"):
        rot = scorecard["rotating_hostname_probes"]
        tot_h = sum(int(v.get("hosts_sampled", 0)) for v in rot.values())
        tot_r = sum(int(v.get("resolved", 0)) for v in rot.values())
        tot_hits = sum(int(v.get("hits", 0)) for v in rot.values())
        tot_l = sum(int(v.get("learned_new", 0)) for v in rot.values())
        pct = round(tot_hits / tot_r * 100.0, 1) if tot_r else 100.0
        print(f"  Rotating hostname sampler: {len(rot)} providers, {tot_h} hosts -> {tot_hits}/{tot_r} ({pct}%), +{tot_l} learned")
    if args.live_probes and scorecard.get("external_recall"):
        print("  External threat recall (read-only):")
        for fid, fd in sorted(scorecard["external_recall"].items()):
            if fd.get("ok"):
                print(
                    f"    - {fd['label']:22}: core={fd['core_pct']}% "
                    f"(non-cloud={fd['blockable_core_pct']}%) | any={fd['any_block_pct']}% | "
                    f"dc2={fd['dc_tier2_pct']}% | unlisted={fd['unlisted_pct']}% ({fd['total']:,} IPs)"
                )
            else:
                print(f"    - {fd['label']:22}: skipped ({fd.get('error', 'error')})")

    scorecard["tier1_guard"] = summarize_tier1_guard(loaded_final, loaded_v6, tier1_broad_overlaps)
    if tier1_broad_overlaps:
        print("\n=== TIER 1 BROAD-PREFIX GUARD (</24 v4 · </48 v6) ===", file=sys.stderr)
        for hit in tier1_broad_overlaps:
            detail = f"{hit['overlap_ips']:,} Tier 1 IPs" if "overlap_ips" in hit else "IPv6 Tier 1 overlap"
            msg = f"Tier 1 broad overlap in {hit['list']}: {hit['cidr']} ({detail})"
            print(f"  [TRIP] {msg}", file=sys.stderr)
            breakers_tripped.append(msg)
    else:
        print("  Tier 1 guard:     PASS (0 blocklist CIDRs </24 v4 or </48 v6 in Tier 1)")

    source_anomalies = annotate_source_anomalies(sources, prev_manifest, promote=bool(args.promote))
    if source_anomalies:
        print("\n=== SOURCE ANOMALIES ===")
        for an in source_anomalies:
            if an["kind"] == "spike":
                print(f"  [WARN] Spike in {an['source']}: {an['raw_entries']:,} ({an['ratio']}x median {an['median']:,.0f})", file=sys.stderr)
            else:
                print(f"  [WARN] Stale dynamic feed {an['source']}: unchanged for {an['unchanged_runs']} runs", file=sys.stderr)

    if "dc_tier3_low_reputability" in scorecard.get("datacenter_tiers", {}):
        ref_path = config_path("reference_ips.json")
        with open(ref_path, encoding="utf-8") as rf:
            ref_cfg = json.load(rf)
        prev_t3 = prev_manifest.get("scorecard", {}).get("datacenter_tiers", {}).get("dc_tier3_low_reputability")
        t3_audit = compute_tier3_audit(
            loaded_final,
            ref_cfg,
            never_block,
            sources,
            live_probes=args.live_probes,
            prev_tier3=prev_t3,
        )
        scorecard["datacenter_tiers"]["dc_tier3_low_reputability"].update(t3_audit)
        ba = t3_audit["bleed_audit"]
        print(
            f"  Tier 3 bleed:     {'PASS' if ba['passed'] else 'FAIL'} "
            f"({ba['protected_checked'] - ba['protected_leaked']}/{ba['protected_checked']} protected anchors clean)"
        )

    if "dc_tier3_low_reputability_ipv6" in scorecard.get("datacenter_tiers_v6", {}):
        ref_path = config_path("reference_ips.json")
        with open(ref_path, encoding="utf-8") as rf:
            ref_cfg = json.load(rf)
        never_block_v6 = load_overrides_v6("never_block.txt")
        prev_t3_v6 = (
            prev_manifest.get("scorecard", {})
            .get("datacenter_tiers_v6", {})
            .get("dc_tier3_low_reputability_ipv6")
        )
        t3_audit_v6 = compute_tier3_audit_v6(
            loaded_v6,
            ref_cfg,
            never_block_v6,
            sources,
            live_probes=args.live_probes,
            prev_tier3_v6=prev_t3_v6,
        )
        scorecard["datacenter_tiers_v6"]["dc_tier3_low_reputability_ipv6"].update(t3_audit_v6)
        ba6 = t3_audit_v6["bleed_audit"]
        print(
            f"  Tier 3 v6 bleed:  {'PASS' if ba6['passed'] else 'FAIL'} "
            f"({ba6['protected_checked'] - ba6['protected_leaked']}/{ba6['protected_checked']} protected anchors clean)"
        )

    # Enrichment aggregates (build_enrichment.py -> <report-dir>/enrichment.json).
    # Attached to a list only when the report's sha256 matches the list's
    # final file hash (so a circuit-breaker run that kept the previous file
    # never gets the rejected build's aggregates); otherwise the previous
    # manifest's enrichment is carried forward — the same pattern as
    # live_dns_probes above. Purely additive metadata.
    enrichment_report: dict = {}
    if args.report_dir:
        enr_path = os.path.join(args.report_dir, "enrichment.json")
        if os.path.exists(enr_path):
            try:
                with open(enr_path, encoding="utf-8") as f:
                    enrichment_report = json.load(f)
            except Exception as e:
                print(f"[WARN] Could not read {enr_path}: {e}", file=sys.stderr)

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    prev_global_utc = prev_manifest.get("updated_utc")

    history_path = os.path.join(args.target, "history.json")
    prev_history_doc: dict = {}
    if os.path.exists(history_path):
        try:
            with open(history_path, encoding="utf-8") as hf:
                prev_history_doc = json.load(hf)
        except Exception:
            prev_history_doc = {}
    history_doc: dict = {"schema_version": 1, "lists": {}, "ipv6_lists": {}}

    for section_key, cur_map in (("lists", manifest_lists), ("ipv6_lists", manifest_v6)):
        prev_map = prev_manifest.get(section_key, {})
        prev_hist_map = prev_history_doc.get(section_key, {})
        for name, meta in cur_map.items():
            prev_meta = prev_map.get(name, {})
            cur_entries = meta.get("entries", 0)
            meta["history"] = _next_history(prev_meta, cur_entries, promote=bool(args.promote))
            seed_prev = dict(prev_meta)
            if name in prev_hist_map:
                seed_prev["history_runs"] = prev_hist_map[name]
            history_doc[section_key][name] = _next_history_runs(
                seed_prev,
                cur_entries,
                now_str,
                unique_ipv4=meta.get("unique_ipv4") if section_key == "lists" else None,
                promote=bool(args.promote),
            )
            # Per-list freshness: when this list's content last changed.
            meta["updated_utc"] = resolve_updated_utc(prev_meta, prev_global_utc, meta.get("sha256", ""), now_str)
            meta["status"] = "ok"
            # Run-to-run entry diff. Promote mode computed it against the
            # pre-promotion file; a tripped breaker kept the previous file,
            # so its content diff is 0/0 by definition. Other runs (CI
            # validation, promote without a staged build) carry the previous
            # manifest's recorded diff forward.
            if str(meta.get("circuit_breaker", "")).startswith("tripped"):
                meta["added_entries"] = 0
                meta["removed_entries"] = 0
            elif name in entry_diffs:
                meta["added_entries"], meta["removed_entries"] = entry_diffs[name]
            else:
                meta["added_entries"] = int(prev_meta.get("added_entries", 0))
                meta["removed_entries"] = int(prev_meta.get("removed_entries", 0))
            # delta_entries is DEFINED as added - removed (see
            # docs/MANIFEST_SCHEMA.md). Deriving it from the resolved diff —
            # not from the previous manifest's entry count — keeps that
            # invariant true even when the two disagree.
            meta["delta_entries"] = meta["added_entries"] - meta["removed_entries"]
            # Enrichment (see above): fresh aggregates only on a hash match
            # with the enrichment report; else carry the previous ones.
            rep_entry = enrichment_report.get(section_key, {}).get(name, {})
            if (
                rep_entry
                and rep_entry.get("sha256") == meta.get("sha256")
                and rep_entry.get("enrichment")
            ):
                meta["enrichment"] = rep_entry["enrichment"]
            elif prev_meta.get("enrichment"):
                meta["enrichment"] = prev_meta["enrichment"]

    if args.live_probes and scorecard.get("live_dns_probes"):
        reg_alerts = detect_vpn_regressions(
            scorecard["live_dns_probes"],
            prev_history_doc.get("vpn_recall", []),
        )
        scorecard["vpn_regression_alerts"] = reg_alerts
        if reg_alerts:
            print(f"  [WARN] VPN recall regressions/low scores ({len(reg_alerts)}):", file=sys.stderr)
            for al in reg_alerts:
                print(
                    f"    - {al['family']} / {al['provider']}: {al['recall_pct']}% "
                    f"({al['hits']}/{al['resolved']}) — {', '.join(al['reasons'])}",
                    file=sys.stderr,
                )

    history_doc["vpn_recall"] = _next_vpn_recall_history(
        prev_history_doc,
        scorecard.get("live_dns_probes", {}),
        now_str,
        record=bool(args.promote and args.live_probes),
    )

    if args.live_probes and scorecard.get("external_recall"):
        ext_alerts = detect_external_recall_regressions(
            scorecard["external_recall"],
            prev_history_doc.get("external_recall", []),
        )
        scorecard["external_recall_alerts"] = ext_alerts
        if ext_alerts:
            print(f"  [WARN] External threat recall regressions ({len(ext_alerts)}):", file=sys.stderr)
            for al in ext_alerts:
                print(
                    f"    - {al['label']}: {al['blockable_core_pct']}% non-cloud core "
                    f"— {', '.join(al['reasons'])}",
                    file=sys.stderr,
                )

    history_doc["external_recall"] = _next_external_recall_history(
        prev_history_doc,
        scorecard.get("external_recall", {}),
        now_str,
        record=bool(args.promote and args.live_probes),
    )

    # Run-to-run change log (promote runs only): which lists' content changed
    # in this refresh. Drives lists/feed.xml and CHANGELOG.md. Only a true
    # first run (previous manifest has no per-list entries at all) seeds an
    # "initial snapshot" entry, and even then it covers only lists with no
    # previous manifest entry — never lists that merely predate the
    # recent_changes feature.
    recent_changes_path = os.path.join(args.target, "recent_changes.json")
    is_initial_snapshot = bool(args.promote) and _is_initial_snapshot(prev_manifest)
    recent_changes: list[dict] = []
    if os.path.exists(recent_changes_path):
        try:
            with open(recent_changes_path, encoding="utf-8") as rcf:
                rc_doc = json.load(rcf)
            if isinstance(rc_doc, dict):
                recent_changes = list(rc_doc.get("runs", []))
            elif isinstance(rc_doc, list):
                recent_changes = list(rc_doc)
        except Exception as exc:
            print(f"[WARN] Could not read {recent_changes_path}: {exc}", file=sys.stderr)
            recent_changes = list(prev_manifest.get("recent_changes", []))
    else:
        recent_changes = list(prev_manifest.get("recent_changes", []))
    if args.promote:
        changed_lists: list[dict] = []
        for section_key, cur_map in (("lists", manifest_lists), ("ipv6_lists", manifest_v6)):
            prev_map = prev_manifest.get(section_key, {})
            for name, meta in cur_map.items():
                prev_meta = prev_map.get(name, {})
                if is_initial_snapshot and name not in prev_map:
                    changed_lists.append(
                        {
                            "name": name,
                            "family": "ipv6" if section_key == "ipv6_lists" else "ipv4",
                            "entries": meta.get("entries", 0),
                            "added_entries": meta.get("entries", 0),
                            "removed_entries": 0,
                        }
                    )
                elif prev_meta.get("sha256") != meta.get("sha256"):
                    chg_entry: dict = {
                        "name": name,
                        "family": "ipv6" if section_key == "ipv6_lists" else "ipv4",
                        "entries": meta.get("entries", 0),
                        "added_entries": meta.get("added_entries", 0),
                        "removed_entries": meta.get("removed_entries", 0),
                    }
                    if name in entry_diff_samples:
                        a_smp, r_smp = entry_diff_samples[name]
                        if a_smp:
                            chg_entry["added_sample"] = a_smp
                        if r_smp:
                            chg_entry["removed_sample"] = r_smp
                    changed_lists.append(chg_entry)
        if changed_lists:
            recent_changes.insert(
                0,
                {"run_utc": now_str, "initial_snapshot": is_initial_snapshot, "changed_lists": changed_lists},
            )
            recent_changes = recent_changes[:RECENT_CHANGES_CAP]

    # Wired-but-missing lists: an expected list (LIST_POLICIES /
    # LIST_POLICIES_V6 key) that the pipeline did not produce must be LOUD —
    # in this output and in the manifest — never a silent skip. build_outputs_v6
    # was loaded earlier from <report-dir>/build_outputs_ipv6.json.

    # Known empty-output explanations: the reason field is what a machine
    # consumer reads, so it must carry the actual explanation, not a
    # restatement of what missing_lists means.
    empty_output_reasons = {
        "ai_bots_ipv6": (
            "builder ran but produced 0 entries — OpenAI, Anthropic, Perplexity, "
            "and Mistral publish IPv4-only ranges, and Common Crawl (CCBot) returned "
            "no usable IPv6 prefixes in this run (see README 'Coverage notes')"
        ),
    }
    generic_missing_reason = "expected list was not produced by the pipeline"
    missing_lists: list[dict] = []
    for name in LIST_POLICIES:
        if name not in manifest_lists:
            missing_lists.append({"name": name, "family": "ipv4", "reason": generic_missing_reason})
    for name in LIST_POLICIES_V6:
        if name not in manifest_v6:
            out = build_outputs_v6.get(name)
            if out is not None and out.get("entries", 0) == 0:
                reason = empty_output_reasons.get(
                    name, "builder ran but produced 0 entries (upstream published no usable IPv6 ranges)"
                )
            elif out is not None:
                reason = "builder wrote the output but it was not promoted (validation rejected it or promotion was skipped)"
            else:
                reason = generic_missing_reason
            missing_lists.append({"name": name, "family": "ipv6", "reason": reason})
    # Runs without a builder report (CI validation) cannot re-derive the
    # specific reason; carry the previous manifest's explanation forward
    # instead of degrading it to the generic one.
    prev_missing_reasons = {
        m.get("name"): m.get("reason", "")
        for m in prev_manifest.get("missing_lists", [])
        if isinstance(m, dict)
    }
    for m in missing_lists:
        if m["reason"] == generic_missing_reason:
            prev_reason = prev_missing_reasons.get(m["name"])
            if prev_reason and prev_reason != generic_missing_reason:
                m["reason"] = prev_reason
    if missing_lists:
        print("\n=== MISSING EXPECTED LISTS ===")
        for m in missing_lists:
            print(f"  [WARN] MISSING LIST {m['name']} ({m['family']}): {m['reason']}", file=sys.stderr)

    failed_exclusivity = [e for e in exclusivity if not e.get("passed")]
    invariant_failed = bool(
        scorecard["overblock_fps"] > 0 or failed_exclusivity or tier1_broad_overlaps or missing_lists
    )

    manifest_failed_builders = (
        failed_builders if args.report_dir else list(prev_manifest.get("failed_builders", []))
    )

    # Emit GitHub Actions outputs before any strict-invariant early abort so the
    # alert job always sees the exact flags that failed.
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"circuit_breaker_tripped={'true' if breakers_tripped else 'false'}\n")
            f.write(f"failed_builders={'true' if manifest_failed_builders else 'false'}\n")
            f.write(f"persistent_source_failures={'true' if persistent_failures else 'false'}\n")
            f.write(f"dead_probes={'true' if scorecard.get('dead_probes') else 'false'}\n")
            f.write(f"overblock_fps={scorecard['overblock_fps']}\n")
            f.write(f"missing_lists={'true' if missing_lists else 'false'}\n")
            f.write(f"tier1_broad_overlaps={'true' if tier1_broad_overlaps else 'false'}\n")
            f.write(f"source_anomalies={'true' if source_anomalies else 'false'}\n")
            f.write(f"vpn_regression_alerts={'true' if scorecard.get('vpn_regression_alerts') else 'false'}\n")
            f.write(f"external_recall_alerts={'true' if scorecard.get('external_recall_alerts') else 'false'}\n")

    if args.strict_invariants and invariant_failed:
        print(
            "[ERROR] Cross-list/safety invariant check failed under --strict-invariants "
            f"(overblock_fps={scorecard['overblock_fps']}, failed_exclusivity={len(failed_exclusivity)}, "
            f"tier1_broad_overlaps={len(tier1_broad_overlaps)}, missing_lists={len(missing_lists)})",
            file=sys.stderr,
        )
        sys.exit(1)

    # Commit surviving promoted lists, SIEM CSVs, and provenance ONLY AFTER all
    # safety invariants pass. Derived artifacts are gated per-family/per-list so
    # rejected staging outputs never leak into production lists/.
    siem_promoted = False
    if args.promote and args.staging:
        if pending_promote_v4:
            os.makedirs(args.target, exist_ok=True)
            for src_path, dest_path in pending_promote_v4.values():
                atomic_copy(src_path, dest_path)
        if pending_promote_v6:
            os.makedirs(os.path.join(args.target, "ipv6"), exist_ok=True)
            for src_path, dest_path in pending_promote_v6.values():
                atomic_copy(src_path, dest_path)

        v4_had_trip = bool(stale_v4) or any(
            str(m.get("circuit_breaker", "")).startswith("tripped") for m in manifest_lists.values()
        )
        v6_had_trip = bool(stale_v6) or any(
            str(m.get("circuit_breaker", "")).startswith("tripped") for m in manifest_v6.values()
        )
        for csv_name, fam_tripped in (
            ("siem_enrichment_ipv4.csv", v4_had_trip),
            ("siem_enrichment_ipv6.csv", v6_had_trip),
        ):
            siem_src = os.path.join(args.staging, csv_name)
            if os.path.exists(siem_src):
                if fam_tripped:
                    print(f"[WARN] Skipping promotion of {csv_name}: family had a tripped/rolled-back list", file=sys.stderr)
                else:
                    os.makedirs(args.target, exist_ok=True)
                    atomic_copy(siem_src, os.path.join(args.target, csv_name))
                    siem_promoted = True

        prov_src_dir = os.path.join(args.staging, "provenance")
        if os.path.isdir(prov_src_dir):
            promoted_names = set(pending_promote_v4.keys()) | set(pending_promote_v6.keys())
            prov_dest_dir = os.path.join(args.target, "provenance")
            os.makedirs(prov_dest_dir, exist_ok=True)
            for prov_file in sorted(glob.glob(os.path.join(prov_src_dir, "*.json"))):
                bname = os.path.basename(prov_file)
                list_key = None
                for suffix in ("_sources.json", "_providers.json"):
                    if bname.endswith(suffix):
                        list_key = bname[: -len(suffix)]
                        break
                if list_key is not None and list_key not in promoted_names:
                    print(f"[WARN] Skipping promotion of provenance/{bname}: {list_key} was not promoted", file=sys.stderr)
                    continue
                atomic_copy(prov_file, os.path.join(prov_dest_dir, bname))

        # Promote full VPN host inventory artifacts only when this run's inventory
        # summary exists AND neither ultimate_vpn_ipv4 nor ultimate_vpn_ipv6 tripped/rolled back.
        vpn_tripped = (
            "ultimate_vpn_ipv4" in stale_v4
            or "ultimate_vpn_ipv6" in stale_v6
            or str(manifest_lists.get("ultimate_vpn_ipv4", {}).get("circuit_breaker", "")).startswith("tripped")
            or str(manifest_v6.get("ultimate_vpn_ipv6", {}).get("circuit_breaker", "")).startswith("tripped")
        )
        if args.report_dir and os.path.exists(
            os.path.join(args.report_dir, "host_inventory_summary.json")
        ):
            if vpn_tripped:
                print("[WARN] Skipping promotion of vpn_intel host inventory: ultimate_vpn tripped/rolled back", file=sys.stderr)
            else:
                inv_src = os.path.join(args.staging, "vpn_intel")
                inv_dest = os.path.join(args.target, "vpn_intel")
                if os.path.isdir(inv_src):
                    os.makedirs(os.path.join(inv_dest, "providers"), exist_ok=True)
                    for fname in ("host_inventory.json", "coverage_matrix.json", "ip_history.json",
                                  "all_hosts.csv", "all_providers_ipv4.txt", "all_providers_ipv6.txt"):
                        src_f = os.path.join(inv_src, fname)
                        if os.path.exists(src_f):
                            atomic_copy(src_f, os.path.join(inv_dest, fname))
                    promoted_prov_names: set[str] = set()
                    for src_f in sorted(glob.glob(os.path.join(inv_src, "providers", "*.txt"))):
                        bname = os.path.basename(src_f)
                        promoted_prov_names.add(bname)
                        atomic_copy(src_f, os.path.join(inv_dest, "providers", bname))
                    pidx_src = os.path.join(inv_src, "providers", "index.json")
                    if os.path.exists(pidx_src):
                        atomic_copy(pidx_src, os.path.join(inv_dest, "providers", "index.json"))
                    for existing_f in glob.glob(os.path.join(inv_dest, "providers", "*.txt")):
                        if os.path.basename(existing_f) not in promoted_prov_names:
                            try:
                                os.remove(existing_f)
                            except OSError:
                                pass

    if args.promote:
        write_sha256sums(args.target)

    res_src_names = {"Avastel_1day_proxy_bots", "Monosans_hourly_proxies", "IPLocate_30m_proxies", "Proxifly_5m_proxies"}
    res_built_ok = any(
        s.get("name") in res_src_names and s.get("ok") and not s.get("_carried_forward")
        for s in sources
    )
    res_promoted = (not args.staging) or ("residential_proxies_ipv4" in pending_promote_v4)
    res_refreshed_utc = (
        now_str
        if (args.promote and res_built_ok and res_promoted)
        else (
            prev_manifest.get("residential_refreshed_utc")
            or manifest_lists.get("residential_proxies_ipv4", {}).get("updated_utc")
            or ""
        )
    )
    siem_refreshed_utc = (
        now_str
        if (args.promote and siem_promoted)
        else (prev_manifest.get("siem_refreshed_utc") or prev_global_utc or "")
    )

    # Strip internal _carried_forward marker before serializing manifest.json
    clean_sources = [{k: v for k, v in s.items() if k != "_carried_forward"} for s in sources]

    blast_radius = compute_blast_radius(loaded_final, manifest_lists, tier1_broad_overlaps)

    manifest = {
        "schema_version": 3,
        # One run, one timestamp: updated_utc records when the last refresh
        # (promote run) completed. Validation-only runs carry it forward so
        # the manifest, feed, changelog, and README never disagree about
        # which run they describe.
        "updated_utc": now_str if args.promote else (prev_global_utc or now_str),
        "residential_refreshed_utc": res_refreshed_utc,
        "siem_refreshed_utc": siem_refreshed_utc,
        "lists": manifest_lists,
        "ipv6_lists": manifest_v6,
        "exclusivity": exclusivity,
        "allow_block_overlaps": allow_block_overlaps,
        "tier1_broad_overlaps": tier1_broad_overlaps,
        "blast_radius": blast_radius,
        "source_anomalies": source_anomalies,
        "scorecard": scorecard,
        "sources": clean_sources,
        "persistent_source_failures": [s["name"] for s in persistent_failures],
        "circuit_breakers_tripped": breakers_tripped,
        "failed_builders": manifest_failed_builders,
        "recent_changes_file": "recent_changes.json",
        "recent_changes_count": len(recent_changes),
        "missing_lists": missing_lists,
        "enrichment_dataset": enrichment_report.get("dataset")
        or prev_manifest.get("enrichment_dataset"),
        "overrides": load_override_summary(),
    }

    recent_changes_doc = {
        "schema_version": 1,
        "updated_utc": now_str if args.promote else (prev_global_utc or now_str),
        "runs": recent_changes,
    }

    os.makedirs(args.target, exist_ok=True)
    atomic_write_json(manifest_path, manifest, indent=2)
    atomic_write_json(history_path, history_doc, indent=2)
    atomic_write_json(recent_changes_path, recent_changes_doc, indent=None)
    print(f"\nWrote {manifest_path}, {history_path}, and {recent_changes_path}")
    if args.promote and args.report_dir:
        asn_src = os.path.join(args.report_dir, "asn_breakdown.json")
        if os.path.exists(asn_src):
            any_tripped = bool(stale_v4 or stale_v6) or any(
                str(m.get("circuit_breaker", "")).startswith("tripped")
                for section in (manifest_lists, manifest_v6)
                for m in section.values()
            )
            if any_tripped:
                print("[WARN] Skipping promotion of asn_breakdown.json: one or more lists tripped/rolled back", file=sys.stderr)
            else:
                asn_dst = os.path.join(args.target, "asn_breakdown.json")
                asn_tmp = f"{asn_dst}.tmp.{os.getpid()}"
                shutil.copy2(asn_src, asn_tmp)
                os.replace(asn_tmp, asn_dst)
                print(f"Promoted {asn_dst} ({os.path.getsize(asn_dst) / 1024:,.1f} KB)")
    enriched_count = sum(
        1
        for section in (manifest_lists, manifest_v6)
        for m in section.values()
        if m.get("enrichment")
    )
    print(
        f"Enrichment: {enriched_count} lists carry ASN/org/country aggregates "
        f"({'fresh report' if enrichment_report else 'carried forward / none'})"
    )

    # Change-notification artifacts, regenerated from recent_changes on every
    # run so they stay consistent with the manifest: the Atom feed lives next
    # to the lists (Pages serves it) and CHANGELOG.md at the repo root (the
    # refresh workflow's commit step stages both paths).
    render_feed_xml(args.target, recent_changes)
    render_changelog(os.path.dirname(os.path.abspath(args.target)), recent_changes)

    if args.strict_ci:
        if breakers_tripped or invariant_failed:
            sys.exit(1)


if __name__ == "__main__":
    main()
