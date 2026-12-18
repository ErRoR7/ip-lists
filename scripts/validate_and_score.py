#!/usr/bin/env python3
"""
scripts/validate_and_score.py
1. Validates every IPv4 list (format, strict sorting, 0% CIDR bloat, 0 bogons,
   never_block compliance, max-prefix cap, and delta circuit breakers vs previous
   committed lists).
2. Promotes only validated lists from --staging into --target (keeping the last
   known-good file in --target if a circuit breaker trips).
3. Runs the Reference IP Accuracy Scorecard (static overblock/underblock anchors
   plus optional live DNS probes).
4. Writes lists/manifest.json with checksums, stats, source health, and scorecard.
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
    TOTAL_IPV4,
    IntervalIndex,
    collapse_nets,
    config_path,
    load_overrides,
    overlap_count,
    sha256_file,
)

# Per-list safety policies:
#   min_entries: minimum allowed CIDR count (prevents empty/truncated overwrites)
#   min_prefixlen: broadest allowed CIDR prefix (e.g., 16 rejects /15../0)
#   enforce_never_block: must have 0 overlap with config/never_block.txt
#   max_drop_ratio: max allowed fractional drop vs previous list (e.g., 0.50 = 50% drop)
#   max_spike_ratio: max allowed multiplier vs previous list (e.g., 3.0 = 3x entries)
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


def parse_strict_list(path: str) -> tuple[list[ipaddress.IPv4Network], int]:
    """Parse a list file strictly (no comments, no blank lines, no IPv6, strict CIDR)."""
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

    # Fast check for strict sorting + 0% bloat without redundant full-sort if already sorted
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

    # Delta circuit breaker vs previously committed list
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


def run_scorecard(
    loaded_lists: dict[str, list[ipaddress.IPv4Network]],
    live_probes: bool = False,
) -> dict:
    ref_path = config_path("reference_ips.json")
    with open(ref_path, encoding="utf-8") as f:
        ref = json.load(f)

    indices = {name: IntervalIndex(nets) for name, nets in loaded_lists.items()}
    all_list_names = sorted(indices.keys())

    anchor_results = []
    fp_checks = 0
    fp_hits = 0
    tp_checks = 0
    tp_hits = 0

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

            def resolve_host(h: str) -> list[str]:
                try:
                    return [info[4][0] for info in socket.getaddrinfo(h, None, socket.AF_INET)]
                except Exception:
                    return []

            for prov, hosts in providers.items():
                resolved: set[str] = set()
                with ThreadPoolExecutor(max_workers=8) as ex:
                    for ips in ex.map(resolve_host, hosts):
                        resolved.update(ips)
                hits = sum(1 for ip in resolved if idx.contains(ip))
                prov_scores[prov] = {
                    "hits": hits,
                    "resolved": len(resolved),
                    "recall_pct": round(hits / len(resolved) * 100, 1) if resolved else None,
                }
            live_results[list_name] = prov_scores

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
    }


def load_source_reports(report_dir: str) -> list[dict]:
    if not report_dir or not os.path.isdir(report_dir):
        return []
    sources: list[dict] = []
    for p in sorted(glob.glob(os.path.join(report_dir, "*.json"))):
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    sources.extend(data)
        except Exception as e:
            print(f"[WARN] Could not read report {p}: {e}", file=sys.stderr)
    return sources


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate IP lists, enforce circuit breakers, and run scorecard.")
    parser.add_argument("--staging", default="", help="Staging directory of newly built lists to validate & promote")
    parser.add_argument("--target", default="lists", help="Target directory of committed lists")
    parser.add_argument("--report-dir", default="", help="Directory containing per-script source health JSONs")
    parser.add_argument("--promote", action="store_true", help="Promote validated lists from --staging into --target")
    parser.add_argument("--live-probes", action="store_true", help="Run live DNS recall probes in scorecard")
    parser.add_argument("--no-delta", action="store_true", help="Skip delta circuit-breaker checks (e.g., first v2 migration)")
    parser.add_argument("--strict-ci", action="store_true", help="Exit non-zero if any validation or scorecard check fails")
    args = parser.parse_args()

    never_block = load_overrides("never_block.txt")
    src_dir = args.staging if args.staging else args.target

    list_files = sorted(glob.glob(os.path.join(src_dir, "*.txt")))
    if not list_files:
        print(f"[ERROR] No .txt list files found in {src_dir}", file=sys.stderr)
        sys.exit(1)

    manifest_lists: dict[str, dict] = {}
    loaded_final: dict[str, list[ipaddress.IPv4Network]] = {}
    breakers_tripped: list[str] = []

    print("=== VALIDATION & CIRCUIT-BREAKER AUDIT ===")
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
                    # Keep previous known-good file and compute its metadata
                    _, _, prev_meta, prev_collapsed = validate_single_list(
                        name=name,
                        path=dest_path,
                        prev_path=None,
                        never_block=never_block,
                        check_delta=False,
                    )
                    prev_meta["circuit_breaker"] = "tripped_kept_previous"
                    prev_meta["breaker_reason"] = "; ".join(errors)
                    meta = prev_meta
                    loaded_final[name] = prev_collapsed
                    print(f"         Kept previous known-good {fname} ({prev_meta['entries']:,} entries)", file=sys.stderr)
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

    # Cross-list mutual exclusivity audit
    print("\n=== CROSS-LIST EXCLUSIVITY AUDIT ===")
    exclusivity: list[dict] = []
    for a, b in EXCLUSIVITY_PAIRS:
        if a in loaded_final and b in loaded_final:
            ov = overlap_count(loaded_final[a], loaded_final[b])
            exclusivity.append({"a": a, "b": b, "overlap_ips": ov, "passed": ov == 0})
            if ov > 0:
                print(f"  [WARN] {a} <-> {b}: {ov:,} overlapping IPs", file=sys.stderr)
    passed_ex = sum(1 for e in exclusivity if e["passed"])
    print(f"  Mutual exclusivity pairs passed: {passed_ex}/{len(exclusivity)}")

    # Reference IP Accuracy Scorecard
    scorecard = run_scorecard(loaded_final, live_probes=args.live_probes)
    print("\n=== REFERENCE IP ACCURACY SCORECARD ===")
    print(
        f"  Static anchors:   {scorecard['static_anchors_passed']}/{scorecard['static_anchors_total']} passed"
    )
    print(
        f"  Anchor recall:    {scorecard['recall_hits']}/{scorecard['recall_checks']} ({scorecard['recall_pct']}%)"
    )
    print(
        f"  Overblock FPs:    {scorecard['overblock_fps']}/{scorecard['overblock_checks']} ({scorecard['overblock_fp_pct']}%)"
    )
    for a in scorecard["anchors"]:
        if not a["passed"]:
            print(f"  [MISS/FP] {a['name']} ({a['ip']}): missed={a['missed']} overblocked={a['overblocked']}", file=sys.stderr)

    if scorecard["live_dns_probes"]:
        print("\n=== LIVE VPN DNS RECALL PROBES ===")
        for list_name, provs in scorecard["live_dns_probes"].items():
            for prov, st in provs.items():
                pct = f"{st['recall_pct']}%" if st["recall_pct"] is not None else "n/a"
                print(f"  {prov:14}: {st['hits']:2}/{st['resolved']:2} ({pct})")

    sources = load_source_reports(args.report_dir)
    manifest = {
        "schema_version": 2,
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "lists": manifest_lists,
        "exclusivity": exclusivity,
        "scorecard": scorecard,
        "sources": sources,
        "circuit_breakers_tripped": breakers_tripped,
    }

    manifest_path = os.path.join(args.target, "manifest.json")
    os.makedirs(args.target, exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print(f"\nWrote {manifest_path}")

    # Export GitHub Actions output if running in CI
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"circuit_breaker_tripped={'true' if breakers_tripped else 'false'}\n")
            f.write(f"overblock_fps={scorecard['overblock_fps']}\n")

    if args.strict_ci:
        if breakers_tripped or scorecard["overblock_fps"] > 0:
            sys.exit(1)


if __name__ == "__main__":
    main()
