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
    TOTAL_IPV4,
    IntervalIndex,
    IntervalIndexV6,
    collapse_nets,
    collapse_nets_v6,
    config_path,
    count_overlapping_entries,
    count_overlapping_entries_v6,
    curl_get,
    filter_max_prefix,
    filter_max_prefix_v6,
    load_overrides,
    load_overrides_v6,
    overlap_count,
    overlap_count_v6,
    parse_v4,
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
    "unannounced_ranges_ipv4": {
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
    "dc_tier2_medium_questionable_top100k_ipv6": {"min_entries": 1000, "min_prefixlen": 20, "max_drop_ratio": 0.50, "max_spike_ratio": 2.5},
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


MAX_VPN_RECALL_HISTORY = 60


def _summarize_vpn_probes(provider_map: dict) -> dict | None:
    """Aggregate per-provider live DNS probe results into overall recall metrics
    plus a compact per-provider map for regression detection and modal breakdown."""
    if not isinstance(provider_map, dict) or not provider_map:
        return None
    hits = 0
    resolved = 0
    providers = 0
    by_provider: dict[str, dict] = {}
    for prov, data in sorted(provider_map.items()):
        if not isinstance(data, dict):
            continue
        providers += 1
        ph = int(data.get("hits", 0))
        pr = int(data.get("resolved", 0))
        hits += ph
        resolved += pr
        if pr > 0:
            by_provider[prov] = {
                "hits": ph,
                "resolved": pr,
                "recall_pct": round((ph / pr) * 100, 1),
            }
    if resolved <= 0:
        return None
    return {
        "hits": hits,
        "resolved": resolved,
        "recall_pct": round((hits / resolved) * 100, 1),
        "providers": providers,
        "by_provider": by_provider,
    }


def detect_vpn_regressions(
    live_dns_probes: dict,
    prev_vpn_history: list[dict],
    *,
    min_recall_pct: float = 50.0,
    max_drop_pts: float = 25.0,
) -> list[dict]:
    """Flag VPN providers whose recall is below min_recall_pct or dropped by
    more than max_drop_pts vs the most recent prior run in vpn_recall."""
    alerts: list[dict] = []
    prev_point = prev_vpn_history[-1] if prev_vpn_history else {}
    for list_name, fam in (("ultimate_vpn_ipv4", "ipv4"), ("ultimate_vpn_ipv6", "ipv6")):
        prov_map = (live_dns_probes or {}).get(list_name, {})
        prev_by_p = (prev_point.get(fam) or {}).get("by_provider") or {}
        if not isinstance(prov_map, dict):
            continue
        for prov, data in sorted(prov_map.items()):
            if not isinstance(data, dict):
                continue
            pr = int(data.get("resolved", 0))
            ph = int(data.get("hits", 0))
            if pr <= 0:
                continue
            pct = round((ph / pr) * 100, 1)
            prev_pct = (prev_by_p.get(prov) or {}).get("recall_pct")
            drop = round(prev_pct - pct, 1) if isinstance(prev_pct, (int, float)) else None
            reasons = []
            if pct < min_recall_pct:
                reasons.append(f"below {min_recall_pct:.0f}% threshold")
            if drop is not None and drop > max_drop_pts:
                reasons.append(f"dropped {drop:.1f} pts vs prior run")
            if reasons:
                alerts.append(
                    {
                        "list": list_name,
                        "family": fam,
                        "provider": prov,
                        "hits": ph,
                        "resolved": pr,
                        "recall_pct": pct,
                        "prev_recall_pct": prev_pct,
                        "drop_pts": drop,
                        "reasons": reasons,
                    }
                )
    return alerts


def run_dynamic_api_probes(
    idx_v4: IntervalIndex | None,
    idx_v6: IntervalIndexV6 | None,
    *,
    sample_per_provider: int = 8,
    timeout: int = 10,
) -> dict:
    """Sample relays directly from live VPN APIs (unbiased complement to static
    reference hostnames). Fail-open per provider so transient API errors never
    break validation or refreshes."""
    import random
    import urllib.request

    rng = random.Random(int(datetime.now(timezone.utc).strftime("%Y%m%d%H")))
    out: dict[str, dict] = {"ultimate_vpn_ipv4": {}, "ultimate_vpn_ipv6": {}}

    def _fetch_json(url: str) -> object:
        req = urllib.request.Request(url, headers={"User-Agent": "ErRoR7-ip-lists/2.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    def _sample(ips: list[str]) -> list[str]:
        uniq = sorted(set(ips))
        if len(uniq) <= sample_per_provider:
            return uniq
        return sorted(rng.sample(uniq, sample_per_provider))

    def _record(list_name: str, prov: str, ips: list[str], idx) -> None:
        if not ips or idx is None:
            return
        hits = sum(1 for ip in ips if idx.contains(ip))
        out[list_name][prov] = {
            "hits": hits,
            "resolved": len(ips),
            "recall_pct": round(hits / len(ips) * 100, 1),
        }

    # Mullvad (v4 + v6)
    try:
        data = _fetch_json("https://api.mullvad.net/www/relays/all/")
        if isinstance(data, list):
            v4 = [r["ipv4_addr_in"] for r in data if isinstance(r, dict) and r.get("ipv4_addr_in")]
            v6 = [r["ipv6_addr_in"] for r in data if isinstance(r, dict) and r.get("ipv6_addr_in")]
            _record("ultimate_vpn_ipv4", "Mullvad", _sample(v4), idx_v4)
            _record("ultimate_vpn_ipv6", "Mullvad", _sample(v6), idx_v6)
    except Exception:
        pass

    # NordVPN (v4)
    try:
        data = _fetch_json("https://api.nordvpn.com/v1/servers?limit=250")
        if isinstance(data, list):
            v4 = [r["station"] for r in data if isinstance(r, dict) and r.get("station")]
            _record("ultimate_vpn_ipv4", "NordVPN", _sample(v4), idx_v4)
    except Exception:
        pass

    # IVPN (v4)
    try:
        data = _fetch_json("https://api.ivpn.net/v5/servers.json")
        if isinstance(data, dict):
            v4 = []
            for key in ("wireguard", "openvpn"):
                for r in data.get(key) or []:
                    if isinstance(r, dict):
                        for h in r.get("hosts") or []:
                            if isinstance(h, dict) and h.get("host"):
                                v4.append(h["host"])
            _record("ultimate_vpn_ipv4", "IVPN", _sample(v4), idx_v4)
    except Exception:
        pass

    # AirVPN (v4 + v6)
    try:
        data = _fetch_json("https://airvpn.org/api/status/")
        if isinstance(data, dict):
            v4, v6 = [], []
            for s in data.get("servers") or []:
                if not isinstance(s, dict):
                    continue
                for k, v in s.items():
                    if k.startswith("ip_v4_") and isinstance(v, str) and v:
                        v4.append(v)
                    elif k.startswith("ip_v6_") and isinstance(v, str) and ":" in v:
                        v6.append(v)
            _record("ultimate_vpn_ipv4", "AirVPN", _sample(v4), idx_v4)
            _record("ultimate_vpn_ipv6", "AirVPN", _sample(v6), idx_v6)
    except Exception:
        pass

    # Drop empty sections cleanly
    return {k: v for k, v in out.items() if v}


def _next_vpn_recall_history(
    prev_history_doc: dict,
    live_dns_probes: dict,
    run_utc: str,
    *,
    record: bool,
) -> list[dict]:
    """Rolling overall VPN live-probe recall history (up to the last 60 runs).
    Only appends when `record` is True (promote runs that executed fresh live
    DNS probes); validation-only runs carry the existing series forward."""
    runs = [dict(r) for r in prev_history_doc.get("vpn_recall", []) if isinstance(r, dict)]
    if record and isinstance(live_dns_probes, dict):
        v4 = _summarize_vpn_probes(live_dns_probes.get("ultimate_vpn_ipv4", {}))
        v6 = _summarize_vpn_probes(live_dns_probes.get("ultimate_vpn_ipv6", {}))
        if v4 or v6:
            point: dict = {"run_utc": run_utc}
            if v4:
                point["ipv4"] = v4
            if v6:
                point["ipv6"] = v6
            if runs and runs[-1].get("run_utc") == run_utc:
                runs[-1] = point
            else:
                runs.append(point)
    return runs[-MAX_VPN_RECALL_HISTORY:]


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

    ips = sum(n.num_addresses for n in collapsed)
    if check_delta and prev_path and os.path.exists(prev_path) and nets:
        prev_nets, _ = parse_strict_list(prev_path)
        prev_n = len(prev_nets)
        prev_ips = sum(n.num_addresses for n in prev_nets)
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
        {"min_entries": 1, "min_prefixlen": 0, "max_drop_ratio": 0.65, "max_spike_ratio": 3.5},
    )
    errors: list[str] = []
    nets, bad_lines = parse_strict_list_v6(path)
    if bad_lines > 0:
        errors.append(f"{bad_lines} malformed/non-strict IPv6 line(s)")
    if not nets:
        errors.append("empty IPv6 list")
    if len(nets) < policy["min_entries"]:
        errors.append(f"IPv6 entry count {len(nets):,} < min {policy['min_entries']:,}")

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

    nb_ov = 0
    if name not in ALLOW_OR_BOT_V6 and never_block_v6 and collapsed:
        nb_ov = overlap_count_v6(collapsed, never_block_v6)
        if nb_ov > 0:
            errors.append(f"IPv6 never_block overlap detected: {nb_ov} addresses")

    min_pl = min((n.prefixlen for n in collapsed), default=128)
    if collapsed and min_pl < policy["min_prefixlen"]:
        errors.append(f"overly broad IPv6 CIDR /{min_pl} < allowed /{policy['min_prefixlen']}")

    if check_delta and prev_path and os.path.exists(prev_path) and nets:
        prev_nets, _ = parse_strict_list_v6(prev_path)
        prev_n = len(prev_nets)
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
    if live_probes:
        for list_name, providers in ref.get("live_dns_probes", {}).items():
            if list_name in indices:
                idx = indices[list_name]
                af = socket.AF_INET
            elif list_name in indices_v6:
                idx = indices_v6[list_name]
                af = socket.AF_INET6
            else:
                continue
            prov_scores = {}

            def resolve_host(h: str, _af: int = af) -> tuple[str, list[str]]:
                try:
                    ips = sorted({info[4][0] for info in socket.getaddrinfo(h, None, _af)})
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
                if len(resolved) == 0:
                    dead_probes.append({"list": list_name, "provider": prov, "hosts": list(hosts)})
            live_results[list_name] = prov_scores

    def _score_dc_tiers(
        tier_checks: dict[str, list[dict]],
        tier_names: list[str],
        idx_map: dict,
    ) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for tier_list, checks in tier_checks.items():
            if tier_list not in idx_map:
                continue
            other_tiers = [t for t in tier_names if t != tier_list and t in idx_map]
            items = []
            passed_cnt = 0
            for item in checks:
                ip = item["ip"]
                in_expected = idx_map[tier_list].contains(ip)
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
        dom_checked = 0
        dom_resolved = 0

        def _resolve_crit(entry: dict) -> tuple[dict, list[str], list[str]]:
            host = entry.get("domain", "")
            v4_ips: list[str] = []
            v6_ips: list[str] = []
            try:
                v4_ips = sorted({i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET)})
            except Exception:
                pass
            try:
                v6_ips = sorted({i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET6)})
            except Exception:
                pass
            return entry, v4_ips, v6_ips

        with ThreadPoolExecutor(max_workers=8) as ex:
            for entry, v4_ips, v6_ips in ex.map(_resolve_crit, crit_domains):
                dom_checked += 1
                host = entry.get("domain", "")
                if v4_ips or v6_ips:
                    dom_resolved += 1
                for ip in v4_ips:
                    fp_checks += 1
                    hit_lists = [ln for ln in guard_v4 if indices[ln].contains(ip)]
                    if hit_lists:
                        fp_hits += 1
                        dom_fps.append({"domain": host, "ip": ip, "family": "ipv4", "lists": hit_lists})
                for ip in v6_ips:
                    fp_checks += 1
                    hit_lists = [ln for ln in guard_v6 if indices_v6[ln].contains(ip)]
                    if hit_lists:
                        fp_hits += 1
                        dom_fps.append({"domain": host, "ip": ip, "family": "ipv6", "lists": hit_lists})

        critical_domain_results = {
            "domains_checked": dom_checked,
            "domains_resolved": dom_resolved,
            "fps": len(dom_fps),
            "hits": dom_fps,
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
        "datacenter_tiers": dc_tier_results,
        "datacenter_tiers_v6": dc_tier_results_v6,
    }
    if critical_domain_results is not None:
        out_sc["critical_domains"] = critical_domain_results
    if live_probes:
        dyn_probes = run_dynamic_api_probes(
            indices.get("ultimate_vpn_ipv4"),
            indices_v6.get("ultimate_vpn_ipv6"),
        )
        if dyn_probes:
            out_sc["dynamic_api_probes"] = dyn_probes
    return out_sc


TIER1_GUARDED_LISTS = [
    "malware_threats_ipv4",
    "malware_consensus_ipv4",
    "bad_bots_ipv4",
    "tor_exit_nodes_ipv4",
    "dc_tier3_low_reputability",
    "unannounced_ranges_ipv4",
    "ultimate_vpn_ipv4",
    "block_high_confidence_ipv4",
    "block_strict_perimeter_ipv4",
]

BLAST_RADIUS_LISTS = [
    "block_high_confidence_ipv4",
    "malware_consensus_ipv4",
    "block_strict_perimeter_ipv4",
    "block_perimeter_plus_vpn_ipv4",
    "malware_threats_ipv4",
    "dc_tier3_low_reputability",
    "unannounced_ranges_ipv4",
    "bad_bots_ipv4",
    "tor_exit_nodes_ipv4",
    "ultimate_vpn_ipv4",
]

STALE_DYNAMIC_SOURCES = {
    "Blocklist.de",
    "Blocklist.de_v6",
    "CINS_Army",
    "GreenSnow",
    "Binary Defense",
    "BruteForceBlocker",
    "ET_Compromised",
    "Turris_Sentinel",
    "Turris_Sentinel_v6",
    "IPsum_Level3+",
    "abuse.ch_SSLBL",
    "abuse.ch_Feodo",
    "FireHOL_webserver",
    "FireHOL_abusers_1d",
    "StopForumSpam_7d",
    "StopForumSpam_7d_v6",
    "TorProject_bulkexitlist",
    "TorProject_exit_addresses",
    "TorProject_Onionoo_v6",
    "SecOps_tor_exit_nodes",
    "SecOps_tor_exit_nodes_v6",
    "SANS_DShield_Top20",
}

STALE_RUN_THRESHOLD = 56  # ~7 days at 3h cadence


def check_tier1_block_prefixes(
    loaded_lists: dict[str, list[ipaddress.IPv4Network]],
    max_allowed_prefixlen: int = 24,
) -> list[dict]:
    """Flag any blocklist CIDR broader than /max_allowed_prefixlen overlapping dc_tier1_high_credibility."""
    tier1 = loaded_lists.get("dc_tier1_high_credibility", [])
    if not tier1:
        return []
    hits: list[dict] = []
    for name in TIER1_GUARDED_LISTS:
        nets = loaded_lists.get(name, [])
        for n in nets:
            if n.prefixlen < max_allowed_prefixlen:
                ov = overlap_count([n], tier1)
                if ov > 0:
                    hits.append({"list": name, "cidr": str(n), "overlap_ips": ov, "family": "ipv4"})
    return hits


TIER1_GUARDED_LISTS_V6 = [
    "malware_threats_ipv6",
    "bad_bots_ipv6",
    "tor_exit_nodes_ipv6",
    "dc_tier3_low_reputability_ipv6",
    "unannounced_ranges_ipv6",
    "ultimate_vpn_ipv6",
    "block_high_confidence_ipv6",
    "block_strict_perimeter_ipv6",
]


def check_tier1_block_prefixes_v6(
    loaded_v6: dict[str, list[ipaddress.IPv6Network]],
    max_allowed_prefixlen: int = 48,
) -> list[dict]:
    """Flag any IPv6 blocklist CIDR broader than /max_allowed_prefixlen overlapping dc_tier1_high_credibility_ipv6."""
    tier1 = loaded_v6.get("dc_tier1_high_credibility_ipv6", [])
    if not tier1:
        return []
    hits: list[dict] = []
    for name in TIER1_GUARDED_LISTS_V6:
        nets = loaded_v6.get(name, [])
        for n in nets:
            if n.prefixlen < max_allowed_prefixlen and overlap_count_v6([n], tier1) > 0:
                hits.append({"list": name, "cidr": str(n), "family": "ipv6"})
    return hits


def annotate_source_anomalies(
    sources: list[dict],
    prev_manifest: dict,
    *,
    promote: bool = False,
) -> list[dict]:
    """Track rolling raw_entries history and unchanged streaks; surface spikes and stale dynamic feeds."""
    prev_map = {s.get("name"): s for s in prev_manifest.get("sources", []) if isinstance(s, dict) and s.get("name")}
    anomalies: list[dict] = []
    for s in sources:
        name = s.get("name", "")
        prev_s = prev_map.get(name, {})
        prev_hist = [int(x) for x in prev_s.get("raw_history", []) if isinstance(x, (int, float)) and x > 0]
        cur_raw = int(s.get("raw_entries") or 0)
        ok = bool(s.get("ok"))

        # Check spike against previous rolling median BEFORE appending current value
        if ok and cur_raw >= 500 and len(prev_hist) >= 5:
            sorted_h = sorted(prev_hist)
            mid = len(sorted_h) // 2
            median = sorted_h[mid] if len(sorted_h) % 2 == 1 else (sorted_h[mid - 1] + sorted_h[mid]) / 2.0
            if median >= 100 and cur_raw > 3.5 * median:
                ratio = round(cur_raw / median, 2)
                s["spike_warning"] = f"{cur_raw:,} raw entries ({ratio}x median {median:,.0f})"
                anomalies.append({"source": name, "kind": "spike", "raw_entries": cur_raw, "median": round(median, 1), "ratio": ratio})

        if promote and ok and cur_raw > 0:
            s["raw_history"] = (prev_hist + [cur_raw])[-14:]
        else:
            s["raw_history"] = prev_hist[-14:]

        prev_unchanged = int(prev_s.get("unchanged_runs", 0))
        prev_last_raw = int(prev_s.get("last_raw_entries", prev_s.get("raw_entries", 0)) or 0)
        if promote and ok:
            if cur_raw == prev_last_raw and cur_raw > 0:
                unchanged = prev_unchanged + 1
            else:
                unchanged = 0
            s["last_raw_entries"] = cur_raw
        else:
            unchanged = prev_unchanged
            if prev_last_raw:
                s["last_raw_entries"] = prev_last_raw
        s["unchanged_runs"] = unchanged

        if name in STALE_DYNAMIC_SOURCES and unchanged >= STALE_RUN_THRESHOLD:
            s["stale_warning"] = f"unchanged for {unchanged} consecutive runs"
            anomalies.append({"source": name, "kind": "stale", "unchanged_runs": unchanged, "raw_entries": cur_raw})
    return anomalies


def compute_blast_radius(
    loaded_lists: dict[str, list[ipaddress.IPv4Network]],
    manifest_lists: dict[str, dict],
    tier1_broad_hits: list[dict],
) -> list[dict]:
    """Build concise blast-radius transparency metrics for key IPv4 blocklists."""
    tier1 = loaded_lists.get("dc_tier1_high_credibility", [])
    broad_by_list: dict[str, int] = {}
    for h in tier1_broad_hits:
        broad_by_list[h["list"]] = broad_by_list.get(h["list"], 0) + 1
    out: list[dict] = []
    for name in BLAST_RADIUS_LISTS:
        meta = manifest_lists.get(name)
        nets = loaded_lists.get(name)
        if not meta or nets is None:
            continue
        t1_ov = overlap_count(nets, tier1) if tier1 else 0
        enr = meta.get("enrichment") or {}
        top_asns = []
        for a in (enr.get("top_asns") or [])[:5]:
            top_asns.append({"asn": a.get("asn"), "org": a.get("org") or a.get("name") or "", "pct": a.get("pct")})
        out.append(
            {
                "list": name,
                "entries": meta.get("entries", len(nets)),
                "unique_ipv4": meta.get("unique_ipv4", 0),
                "pct_ipv4": meta.get("pct_ipv4", 0),
                "broadest_cidr": meta.get("broadest_cidr", "n/a"),
                "tier1_overlap_ips": t1_ov,
                "tier1_broad_hits": broad_by_list.get(name, 0),
                "top_asns": top_asns,
            }
        )
    return out


TIER3_FEED_SPECS = [
    ("Spamhaus_DROP_v4", "https://www.spamhaus.org/drop/drop_v4.json", "spamhaus_json"),
    ("SANS_DShield_Top20", "https://feeds.dshield.org/block.txt", "dshield_txt"),
    ("ET_Firewall_Block_IPs", "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt", "cidr_txt"),
]


def _parse_dshield_block_txt(text: str) -> list[ipaddress.IPv4Network]:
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


def compute_tier3_audit(
    loaded_lists: dict[str, list[ipaddress.IPv4Network]],
    ref: dict,
    never_block: list[ipaddress.IPv4Network],
    sources: list[dict],
    live_probes: bool = False,
    prev_tier3: dict | None = None,
) -> dict:
    """Audit dc_tier3_low_reputability (+ unannounced_ranges_ipv4) for cross-tier bleed and upstream feed coverage."""
    tier3 = collapse_nets(
        loaded_lists.get("dc_tier3_low_reputability", [])
        + loaded_lists.get("unannounced_ranges_ipv4", [])
    )
    tier1 = loaded_lists.get("dc_tier1_high_credibility", [])
    tier2 = loaded_lists.get("dc_tier2_medium_questionable", [])
    good_bots = loaded_lists.get("good_bots_ipv4", [])

    tier1_ov = overlap_count(tier3, tier1) if tier3 and tier1 else 0
    tier2_ov = overlap_count(tier3, tier2) if tier3 and tier2 else 0
    good_bots_ov = overlap_count(tier3, good_bots) if tier3 and good_bots else 0
    bogon_ov = overlap_count(tier3, BOGONS) if tier3 else 0
    nb_ov = overlap_count(tier3, never_block) if tier3 and never_block else 0

    tier3_idx = IntervalIndex(tier3)
    dc_checks = ref.get("datacenter_tier_checks", {})
    protected_providers = []
    for src_tier in ("dc_tier1_high_credibility", "dc_tier2_medium_questionable"):
        for item in dc_checks.get(src_tier, []):
            protected_providers.append((src_tier, item["provider"], item["ip"]))

    leaked_providers = []
    for src_tier, prov, ip in protected_providers:
        if tier3_idx.contains(ip):
            leaked_providers.append({"provider": prov, "ip": ip, "tier": src_tier})

    bleed_audit = {
        "tier1_overlap_ips": tier1_ov,
        "tier2_overlap_ips": tier2_ov,
        "good_bots_overlap_ips": good_bots_ov,
        "bogon_overlap_ips": bogon_ov,
        "never_block_overlap_ips": nb_ov,
        "protected_checked": len(protected_providers),
        "protected_leaked": len(leaked_providers),
        "leaked_providers": leaked_providers,
        "passed": (
            tier1_ov == 0
            and tier2_ov == 0
            and good_bots_ov == 0
            and bogon_ov == 0
            and nb_ov == 0
            and len(leaked_providers) == 0
        ),
    }

    src_by_name = {s["name"]: s for s in sources if isinstance(s, dict) and s.get("name")}
    prev_feeds_by_name = {
        f["name"]: f
        for f in (prev_tier3 or {}).get("upstream_feeds", [])
        if isinstance(f, dict) and f.get("name")
    }
    excl_guard = collapse_nets(BOGONS + tier1 + never_block)
    upstream_feeds = []

    for name, default_url, fmt in TIER3_FEED_SPECS:
        src = src_by_name.get(name, {})
        url = src.get("url") or default_url
        entry: dict = {
            "name": name,
            "url": url,
            "ok": bool(src.get("ok", True)) if src else None,
            "raw_entries": int(src.get("raw_entries", 0)) if src else 0,
        }
        prev_feed = prev_feeds_by_name.get(name, {})
        if live_probes and tier3:
            try:
                raw_text = curl_get(url)
                if fmt == "spamhaus_json":
                    s_nets = []
                    for line in raw_text.splitlines():
                        if not line.strip():
                            continue
                        obj = json.loads(line)
                        if "cidr" in obj:
                            s_nets.append(ipaddress.IPv4Network(obj["cidr"], strict=False))
                elif fmt == "dshield_txt":
                    s_nets = _parse_dshield_block_txt(raw_text)
                else:
                    s_nets = parse_v4(raw_text)
                kept, _ = filter_max_prefix(s_nets, min_prefixlen=16)
                eligible_cnt = 0
                covered = 0
                for n in kept:
                    guard_ov = overlap_count([n], excl_guard)
                    if guard_ov >= n.num_addresses:
                        continue
                    eligible_cnt += 1
                    if overlap_count([n], tier3) >= n.num_addresses - guard_ov:
                        covered += 1
                entry["eligible_cidrs"] = eligible_cnt
                entry["covered_cidrs"] = covered
                entry["recall_pct"] = round(covered / eligible_cnt * 100, 1) if eligible_cnt else 100.0
                entry["raw_entries"] = len(s_nets)
                entry["ok"] = True
            except Exception as e:
                print(f"[WARN] Tier 3 coverage probe failed for {name}: {e}", file=sys.stderr)
                for k in ("eligible_cidrs", "covered_cidrs", "recall_pct"):
                    if k in prev_feed:
                        entry[k] = prev_feed[k]
        else:
            for k in ("eligible_cidrs", "covered_cidrs", "recall_pct"):
                if k in prev_feed:
                    entry[k] = prev_feed[k]
        upstream_feeds.append(entry)

    return {"bleed_audit": bleed_audit, "upstream_feeds": upstream_feeds}


def compute_tier3_audit_v6(
    loaded_v6: dict[str, list[ipaddress.IPv6Network]],
    ref: dict,
    never_block_v6: list[ipaddress.IPv6Network],
    sources: list[dict],
    live_probes: bool = False,
    prev_tier3_v6: dict | None = None,
) -> dict:
    """Audit dc_tier3_low_reputability_ipv6 (+ unannounced_ranges_ipv6) for cross-tier bleed and Spamhaus DROPv6 coverage."""
    tier3 = collapse_nets_v6(
        loaded_v6.get("dc_tier3_low_reputability_ipv6", [])
        + loaded_v6.get("unannounced_ranges_ipv6", [])
    )
    tier1 = loaded_v6.get("dc_tier1_high_credibility_ipv6", [])
    tier2 = loaded_v6.get("dc_tier2_medium_questionable_ipv6", [])
    good_bots = loaded_v6.get("good_bots_ipv6", [])

    tier1_ov = overlap_count_v6(tier3, tier1) if tier3 and tier1 else 0
    tier2_ov = overlap_count_v6(tier3, tier2) if tier3 and tier2 else 0
    good_bots_ov = overlap_count_v6(tier3, good_bots) if tier3 and good_bots else 0
    bogon_ov = overlap_count_v6(tier3, BOGONS_V6) if tier3 else 0
    nb_ov = overlap_count_v6(tier3, never_block_v6) if tier3 and never_block_v6 else 0

    tier3_idx = IntervalIndexV6(tier3)
    dc_checks = ref.get("datacenter_tier_checks_v6", {})
    protected_providers = []
    for src_tier in ("dc_tier1_high_credibility_ipv6", "dc_tier2_medium_questionable_ipv6"):
        for item in dc_checks.get(src_tier, []):
            protected_providers.append((src_tier, item["provider"], item["ip"]))

    leaked_providers = []
    for src_tier, prov, ip in protected_providers:
        if tier3_idx.contains(ip):
            leaked_providers.append({"provider": prov, "ip": ip, "tier": src_tier})

    bleed_audit = {
        "tier1_overlap_ips": tier1_ov,
        "tier2_overlap_ips": tier2_ov,
        "good_bots_overlap_ips": good_bots_ov,
        "bogon_overlap_ips": bogon_ov,
        "never_block_overlap_ips": nb_ov,
        "protected_checked": len(protected_providers),
        "protected_leaked": len(leaked_providers),
        "leaked_providers": leaked_providers,
        "passed": (
            tier1_ov == 0
            and tier2_ov == 0
            and good_bots_ov == 0
            and bogon_ov == 0
            and nb_ov == 0
            and len(leaked_providers) == 0
        ),
    }

    src_by_name = {s["name"]: s for s in sources if isinstance(s, dict) and s.get("name")}
    prev_feeds_by_name = {
        f["name"]: f
        for f in (prev_tier3_v6 or {}).get("upstream_feeds", [])
        if isinstance(f, dict) and f.get("name")
    }
    excl_guard = collapse_nets_v6(BOGONS_V6 + tier1 + never_block_v6)
    url_default = "https://www.spamhaus.org/drop/drop_v6.json"
    src = src_by_name.get("Spamhaus_DROP_v6", {})
    url = src.get("url") or url_default
    entry: dict = {
        "name": "Spamhaus_DROP_v6",
        "url": url,
        "ok": bool(src.get("ok", True)) if src else None,
        "raw_entries": int(src.get("raw_entries", 0)) if src else 0,
    }
    prev_feed = prev_feeds_by_name.get("Spamhaus_DROP_v6", {})
    if live_probes and tier3:
        try:
            raw_text = curl_get(url)
            s_nets: list[ipaddress.IPv6Network] = []
            for line in raw_text.splitlines():
                if not line.strip():
                    continue
                obj = json.loads(line)
                if "cidr" in obj and ":" in obj["cidr"]:
                    s_nets.append(ipaddress.IPv6Network(obj["cidr"], strict=False))
            kept, _ = filter_max_prefix_v6(s_nets, min_prefixlen=24)
            eligible_cnt = 0
            covered = 0
            for n in kept:
                guard_ov = overlap_count_v6([n], excl_guard)
                if guard_ov >= n.num_addresses:
                    continue
                eligible_cnt += 1
                if overlap_count_v6([n], tier3) >= n.num_addresses - guard_ov:
                    covered += 1
            entry["eligible_cidrs"] = eligible_cnt
            entry["covered_cidrs"] = covered
            entry["recall_pct"] = round(covered / eligible_cnt * 100, 1) if eligible_cnt else 100.0
            entry["raw_entries"] = len(s_nets)
            entry["ok"] = True
        except Exception as e:
            print(f"[WARN] Tier 3 IPv6 coverage probe failed for Spamhaus_DROP_v6: {e}", file=sys.stderr)
            for k in ("eligible_cidrs", "covered_cidrs", "recall_pct"):
                if k in prev_feed:
                    entry[k] = prev_feed[k]
    else:
        for k in ("eligible_cidrs", "covered_cidrs", "recall_pct"):
            if k in prev_feed:
                entry[k] = prev_feed[k]

    return {"bleed_audit": bleed_audit, "upstream_feeds": [entry]}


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
    # (added, removed) entry counts + bounded samples vs the previous committed
    # file, captured BEFORE promotion overwrites it. Promote mode only.
    entry_diffs: dict[str, tuple[int, int]] = {}
    entry_diff_samples: dict[str, tuple[list[str], list[str]]] = {}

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
        for rname in os.listdir(args.report_dir):
            if rname.startswith("sources_") and rname.endswith(".json"):
                grp = rname.removeprefix("sources_").removesuffix(".json")
                try:
                    with open(os.path.join(args.report_dir, rname), encoding="utf-8") as rf:
                        rows = json.load(rf)
                    group_has_failure[grp] = any(isinstance(s, dict) and not s.get("ok", True) for s in rows)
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

        if args.promote and args.staging:
            a_cnt, r_cnt, a_smp, r_smp = compute_entry_diff_sample(prev_path, path, limit=25)
            entry_diffs[name] = (a_cnt, r_cnt)
            entry_diff_samples[name] = (a_smp, r_smp)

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

    # Promote VPN provider provenance artifacts (written by the VPN
    # builders into <staging>/provenance/; consumed by build_enrichment.py
    # and published for consumers under lists/provenance/).
    if args.promote and args.staging:
        prov_src_dir = os.path.join(args.staging, "provenance")
        if os.path.isdir(prov_src_dir):
            prov_dest_dir = os.path.join(args.target, "provenance")
            os.makedirs(prov_dest_dir, exist_ok=True)
            for prov_file in sorted(glob.glob(os.path.join(prov_src_dir, "*.json"))):
                shutil.copy2(prov_file, os.path.join(prov_dest_dir, os.path.basename(prov_file)))

    # IPv6 Validation & Promotion
    manifest_v6: dict[str, dict] = {}
    loaded_v6: dict[str, list[ipaddress.IPv6Network]] = {}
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

            if args.promote and args.staging:
                a_cnt, r_cnt, a_smp, r_smp = compute_entry_diff_sample(prev_path, path, limit=25)
                entry_diffs[name] = (a_cnt, r_cnt)
                entry_diff_samples[name] = (a_smp, r_smp)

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
                            name=name, path=dest_path, prev_path=None, check_delta=False, never_block_v6=never_block_v6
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
    if scorecard.get("dead_probes"):
        print(f"  [WARN] Dead VPN probes ({len(scorecard['dead_probes'])}):", file=sys.stderr)
        for dp in scorecard["dead_probes"]:
            print(f"    - {dp['list']} / {dp['provider']}: 0 resolved ({', '.join(dp['hosts'])})", file=sys.stderr)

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

    tier1_broad_overlaps = check_tier1_block_prefixes(loaded_final) + check_tier1_block_prefixes_v6(loaded_v6)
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

    # Run-to-run change log (promote runs only): which lists' content changed
    # in this refresh. Drives lists/feed.xml and CHANGELOG.md. Only a true
    # first run (previous manifest has no per-list entries at all) seeds an
    # "initial snapshot" entry, and even then it covers only lists with no
    # previous manifest entry — never lists that merely predate the
    # recent_changes feature.
    is_initial_snapshot = bool(args.promote) and _is_initial_snapshot(prev_manifest)
    recent_changes: list[dict] = list(prev_manifest.get("recent_changes", []))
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
    # in this output and in the manifest — never a silent skip. The v6
    # builder's per-output report (build_outputs_ipv6.json in --report-dir)
    # explains the common case: the builder ran but upstream published no
    # usable ranges, so it wrote nothing.
    build_outputs_v6: dict = {}
    if args.report_dir:
        outputs_path = os.path.join(args.report_dir, "build_outputs_ipv6.json")
        if os.path.exists(outputs_path):
            try:
                with open(outputs_path, encoding="utf-8") as f:
                    build_outputs_v6 = json.load(f).get("outputs", {})
            except Exception as e:
                print(f"[WARN] Could not read {outputs_path}: {e}", file=sys.stderr)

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

    if args.promote:
        write_sha256sums(args.target)

    res_src_names = {"Avastel_1day_proxy_bots", "Monosans_hourly_proxies", "IPLocate_30m_proxies"}
    res_built_ok = any(s.get("name") in res_src_names and s.get("ok") for s in sources)
    res_refreshed_utc = (
        now_str
        if (args.promote and res_built_ok)
        else (
            prev_manifest.get("residential_refreshed_utc")
            or manifest_lists.get("residential_proxies_ipv4", {}).get("updated_utc")
            or ""
        )
    )

    blast_radius = compute_blast_radius(loaded_final, manifest_lists, tier1_broad_overlaps)

    manifest = {
        "schema_version": 3,
        # One run, one timestamp: updated_utc records when the last refresh
        # (promote run) completed. Validation-only runs carry it forward so
        # the manifest, feed, changelog, and README never disagree about
        # which run they describe.
        "updated_utc": now_str if args.promote else (prev_global_utc or now_str),
        "residential_refreshed_utc": res_refreshed_utc,
        "lists": manifest_lists,
        "ipv6_lists": manifest_v6,
        "exclusivity": exclusivity,
        "allow_block_overlaps": allow_block_overlaps,
        "tier1_broad_overlaps": tier1_broad_overlaps,
        "blast_radius": blast_radius,
        "source_anomalies": source_anomalies,
        "scorecard": scorecard,
        "sources": sources,
        "persistent_source_failures": [s["name"] for s in persistent_failures],
        "circuit_breakers_tripped": breakers_tripped,
        "recent_changes": recent_changes,
        "missing_lists": missing_lists,
        "enrichment_dataset": enrichment_report.get("dataset")
        or prev_manifest.get("enrichment_dataset"),
        "overrides": load_override_summary(),
    }

    os.makedirs(args.target, exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    with open(history_path, "w", encoding="utf-8") as hf:
        json.dump(history_doc, hf, indent=2)
    print(f"\nWrote {manifest_path} and {history_path}")
    if args.promote and args.report_dir:
        asn_src = os.path.join(args.report_dir, "asn_breakdown.json")
        if os.path.exists(asn_src):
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

    failed_exclusivity = [e for e in exclusivity if not e.get("passed")]
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"circuit_breaker_tripped={'true' if breakers_tripped else 'false'}\n")
            f.write(f"persistent_source_failures={'true' if persistent_failures else 'false'}\n")
            f.write(f"dead_probes={'true' if scorecard.get('dead_probes') else 'false'}\n")
            f.write(f"overblock_fps={scorecard['overblock_fps']}\n")
            f.write(f"missing_lists={'true' if missing_lists else 'false'}\n")
            f.write(f"tier1_broad_overlaps={'true' if tier1_broad_overlaps else 'false'}\n")
            f.write(f"source_anomalies={'true' if source_anomalies else 'false'}\n")
            f.write(f"vpn_regression_alerts={'true' if scorecard.get('vpn_regression_alerts') else 'false'}\n")
            f.write(f"enrichment_report={'true' if enrichment_report else 'false'}\n")

    if args.strict_ci:
        if breakers_tripped or scorecard["overblock_fps"] > 0 or failed_exclusivity or tier1_broad_overlaps or missing_lists:
            sys.exit(1)


if __name__ == "__main__":
    main()
