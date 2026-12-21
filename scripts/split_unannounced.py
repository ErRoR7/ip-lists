#!/usr/bin/env python3
"""
scripts/split_unannounced.py
Splits unannounced/unrouted space (prefixes with no origin AS in DB-IP Lite)
out of dc_tier3_low_reputability.txt (IPv4) and
ipv6/dc_tier3_low_reputability_ipv6.txt (IPv6) into dedicated companion lists:

  - unannounced_ranges_ipv4.txt
  - ipv6/unannounced_ranges_ipv6.txt

Both announced Tier 3 and Unannounced Ranges remain combined inside
block_high_confidence_* and the stricter perimeter presets so firewall
consumers keep identical blocking coverage.

Failure policy (fail-open): if DB-IP Lite cannot be loaded, logs a loud
warning and subtracts the previously promoted unannounced_ranges_* files from
the rebuilt Tier 3 files so Tier 3 and Unannounced stay mutually exclusive.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.dbip import DbipTables, ensure_dataset, split_by_announced_asn
from lib.iputils import (
    atomic_write_list,
    collapse_nets,
    collapse_nets_v6,
    load_list_file,
    parse_v6,
    repo_root,
    subtract_intervals,
    subtract_intervals_v6,
)


def _load_list_file_v6(path: str) -> list:
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return parse_v6(f.read())


def _rewrite_siem_v6_categories(staging_dir: str, unannounced_v6: list) -> None:
    """Re-tag unannounced IPv6 CIDRs inside siem_enrichment_ipv6.csv."""
    siem_path = os.path.join(staging_dir, "siem_enrichment_ipv6.csv")
    if not os.path.exists(siem_path) or not unannounced_v6:
        return
    unann_set = {str(n) for n in unannounced_v6}
    tmp_path = f"{siem_path}.tmp.{os.getpid()}"
    retagged = 0
    with open(siem_path, encoding="utf-8") as src, open(tmp_path, "w", encoding="utf-8", newline="\n") as dst:
        for line in src:
            stripped = line.rstrip("\r\n")
            if stripped.endswith(",dc_tier3_low_reputability_ipv6"):
                cidr = stripped.split(",", 1)[0]
                if cidr in unann_set:
                    dst.write(f"{cidr},unannounced_space,critical,block,unannounced_ranges_ipv6\n")
                    retagged += 1
                    continue
            dst.write(f"{stripped}\n")
    os.replace(tmp_path, siem_path)
    print(f"  [SIEM v6] Re-tagged {retagged:,} row(s) as unannounced_ranges_ipv6")


def _split_family(
    *,
    label: str,
    version: int,
    tier3_path: str,
    unann_path: str,
    prev_unann_path: str,
    tables: DbipTables | None,
) -> tuple[list, list]:
    load_fn = _load_list_file_v6 if version == 6 else load_list_file
    collapse_fn = collapse_nets_v6 if version == 6 else collapse_nets
    subtract_fn = subtract_intervals_v6 if version == 6 else subtract_intervals

    tier3 = collapse_fn(load_fn(tier3_path))
    if not tier3:
        print(f"  [SKIP] {label}: {tier3_path} is empty or missing", file=sys.stderr)
        return [], []

    # Always classify only the freshly built Tier 3 pool so prefixes removed
    # by upstream feeds (e.g. Spamhaus DROP removals) are never retained.
    prev_unann = collapse_fn(load_fn(prev_unann_path)) if prev_unann_path else []
    if tables is not None:
        announced, unannounced = split_by_announced_asn(tier3, version, tables)
        announced = collapse_fn(announced)
        unannounced = collapse_fn(unannounced)
    else:
        # Intersect freshly built Tier 3 with prior unannounced (a - (a - b))
        # so removed prefixes still drop out while keeping mutual exclusivity.
        unannounced = subtract_fn(tier3, subtract_fn(tier3, prev_unann)) if prev_unann else []
        announced = subtract_fn(tier3, unannounced) if unannounced else tier3
        print(
            f"  [WARN] {label}: DB-IP unavailable; kept {len(unannounced):,} prior unannounced CIDR(s) "
            f"still present in Tier 3 ({len(announced):,} remaining)",
            file=sys.stderr,
        )

    if not announced:
        raise RuntimeError(f"{label}: split produced empty Tier 3 list; refusing to write")
    if not unannounced:
        raise RuntimeError(f"{label}: split produced empty unannounced list; refusing to write")

    atomic_write_list(tier3_path, announced)
    atomic_write_list(unann_path, unannounced)
    print(
        f"  {label:6}: {len(announced):,} announced (Tier 3) + {len(unannounced):,} unannounced "
        f"= {len(announced) + len(unannounced):,} total"
    )
    return announced, unannounced


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Separate unannounced (no origin AS) ranges from Tier 3 Datacenter lists."
    )
    parser.add_argument("--staging", required=True, help="Staging directory containing built lists")
    parser.add_argument("--target", default="lists", help="Target directory with prior promoted lists")
    parser.add_argument(
        "--cache-dir",
        default=os.path.join(repo_root(), ".dbip-cache"),
        help="DB-IP Lite cache directory",
    )
    parser.add_argument("--offline", action="store_true", help="Do not download DB-IP Lite")
    parser.add_argument(
        "--skip-union-prev",
        action="store_true",
        help="Split only the current staging Tier 3 files without unioning target/unannounced_*",
    )
    parser.add_argument("--skip-v4", action="store_true", help="Skip splitting IPv4 Tier 3 (e.g. builder failed)")
    parser.add_argument("--skip-v6", action="store_true", help="Skip splitting IPv6 Tier 3 (e.g. builder failed)")
    args = parser.parse_args()

    if args.skip_v4 and args.skip_v6:
        print("=== SPLIT UNANNOUNCED RANGES (skipped: both builders failed) ===")
        return

    tables: DbipTables | None = None
    try:
        meta = ensure_dataset(args.cache_dir, offline=args.offline)
        tables = DbipTables(args.cache_dir)
        print(f"=== SPLIT UNANNOUNCED RANGES (DB-IP Lite {meta.get('vintage', 'unknown')}) ===")
    except Exception as e:
        print(f"[UNANNOUNCED] [WARN] Could not load DB-IP Lite dataset: {e}", file=sys.stderr)
        print("=== SPLIT UNANNOUNCED RANGES (FALLBACK: prior unannounced exclusion) ===")

    # IPv4
    if not args.skip_v4:
        _split_family(
            label="IPv4",
            version=4,
            tier3_path=os.path.join(args.staging, "dc_tier3_low_reputability.txt"),
            unann_path=os.path.join(args.staging, "unannounced_ranges_ipv4.txt"),
            prev_unann_path=(
                "" if args.skip_union_prev else os.path.join(args.target, "unannounced_ranges_ipv4.txt")
            ),
            tables=tables,
        )

    # IPv6
    if not args.skip_v6:
        _, unann_v6 = _split_family(
            label="IPv6",
            version=6,
            tier3_path=os.path.join(args.staging, "ipv6", "dc_tier3_low_reputability_ipv6.txt"),
            unann_path=os.path.join(args.staging, "ipv6", "unannounced_ranges_ipv6.txt"),
            prev_unann_path=(
                ""
                if args.skip_union_prev
                else os.path.join(args.target, "ipv6", "unannounced_ranges_ipv6.txt")
            ),
            tables=tables,
        )
        _rewrite_siem_v6_categories(args.staging, unann_v6)


if __name__ == "__main__":
    main()
