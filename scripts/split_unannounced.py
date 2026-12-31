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


def _rewrite_siem_v6_categories(
    staging_dir: str,
    unannounced_v6: list,
    announced_v6: list | None = None,
) -> None:
    """Rewrite Tier 3 / unannounced IPv6 rows inside siem_enrichment_ipv6.csv."""
    siem_path = os.path.join(staging_dir, "siem_enrichment_ipv6.csv")
    if not os.path.exists(siem_path) or not unannounced_v6:
        return
    tmp_path = f"{siem_path}.tmp.{os.getpid()}"
    inserted = False

    def _emit_split_rows(dst) -> None:
        if announced_v6 is not None:
            for n in announced_v6:
                cidr = str(n.network_address) if n.prefixlen == 128 else str(n)
                dst.write(f"{cidr},bulletproof_hosting,critical,block,dc_tier3_low_reputability_ipv6\n")
        for n in unannounced_v6:
            cidr = str(n.network_address) if n.prefixlen == 128 else str(n)
            dst.write(f"{cidr},unannounced_space,critical,block,unannounced_ranges_ipv6\n")

    try:
        with open(siem_path, encoding="utf-8") as src, open(tmp_path, "w", encoding="utf-8", newline="\n") as dst:
            for line in src:
                stripped = line.rstrip("\r\n")
                if stripped.endswith(",dc_tier3_low_reputability_ipv6") or stripped.endswith(",unannounced_ranges_ipv6"):
                    if not inserted:
                        _emit_split_rows(dst)
                        inserted = True
                    continue
                dst.write(f"{stripped}\n")
            if not inserted:
                _emit_split_rows(dst)
        os.replace(tmp_path, siem_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
    print(f"  [SIEM v6] Rewrote Tier 3 / unannounced rows ({len(unannounced_v6):,} unannounced_ranges_ipv6)")


def _compute_split_family(
    *,
    label: str,
    version: int,
    tier3_path: str,
    prev_unann_path: str,
    tables: DbipTables | None,
) -> tuple[list, list, bool]:
    """Compute (announced, unannounced, should_write) without mutating disk."""
    load_fn = _load_list_file_v6 if version == 6 else load_list_file
    collapse_fn = collapse_nets_v6 if version == 6 else collapse_nets
    subtract_fn = subtract_intervals_v6 if version == 6 else subtract_intervals

    tier3 = collapse_fn(load_fn(tier3_path))
    if not tier3:
        print(f"  [SKIP] {label}: {tier3_path} is empty or missing", file=sys.stderr)
        return [], [], False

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
        if not unannounced:
            print(
                f"  [WARN] {label}: DB-IP fallback found 0 overlapping prior unannounced CIDRs; leaving Tier 3 intact",
                file=sys.stderr,
            )
            return announced, [], False

    if not announced:
        raise RuntimeError(f"{label}: split produced empty Tier 3 list; refusing to write")
    if not unannounced:
        raise RuntimeError(f"{label}: split produced empty unannounced list; refusing to write")

    return announced, unannounced, True


def _split_family(
    *,
    label: str,
    version: int,
    tier3_path: str,
    unann_path: str,
    prev_unann_path: str,
    tables: DbipTables | None,
) -> tuple[list, list]:
    announced, unannounced, should_write = _compute_split_family(
        label=label,
        version=version,
        tier3_path=tier3_path,
        prev_unann_path=prev_unann_path,
        tables=tables,
    )
    if should_write:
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

    # Compute & validate both families before mutating any staging files.
    pending_writes: list[tuple[str, str, str, list, list]] = []
    v6_result: tuple[list, list] | None = None

    if not args.skip_v4:
        t3_v4 = os.path.join(args.staging, "dc_tier3_low_reputability.txt")
        un_v4 = os.path.join(args.staging, "unannounced_ranges_ipv4.txt")
        ann4, unann4, ok4 = _compute_split_family(
            label="IPv4",
            version=4,
            tier3_path=t3_v4,
            prev_unann_path=("" if args.skip_union_prev else os.path.join(args.target, "unannounced_ranges_ipv4.txt")),
            tables=tables,
        )
        if ok4:
            pending_writes.append(("IPv4", t3_v4, un_v4, ann4, unann4))

    if not args.skip_v6:
        t3_v6 = os.path.join(args.staging, "ipv6", "dc_tier3_low_reputability_ipv6.txt")
        un_v6 = os.path.join(args.staging, "ipv6", "unannounced_ranges_ipv6.txt")
        ann6, unann6, ok6 = _compute_split_family(
            label="IPv6",
            version=6,
            tier3_path=t3_v6,
            prev_unann_path=(
                "" if args.skip_union_prev else os.path.join(args.target, "ipv6", "unannounced_ranges_ipv6.txt")
            ),
            tables=tables,
        )
        if ok6:
            pending_writes.append(("IPv6", t3_v6, un_v6, ann6, unann6))
            v6_result = (ann6, unann6)

    for label, tier3_path, unann_path, announced, unannounced in pending_writes:
        atomic_write_list(tier3_path, announced)
        atomic_write_list(unann_path, unannounced)
        print(
            f"  {label:6}: {len(announced):,} announced (Tier 3) + {len(unannounced):,} unannounced "
            f"= {len(announced) + len(unannounced):,} total"
        )

    if v6_result is not None:
        _rewrite_siem_v6_categories(args.staging, v6_result[1], v6_result[0])


if __name__ == "__main__":
    main()
