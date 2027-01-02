#!/usr/bin/env python3
"""
scripts/analyze_all_lists.py
Generates compact, per-list deep analytics for every published IPv4 and IPv6
list in lists/manifest.json:

  1. Churn & persistence decay (1d / 3d / 7d / 14d) via deterministic
     consistent-hash cohort bitmasks stored in lists/list_cohorts.json.
     Uses exact IP-level cohorts for narrow IPv4 lists (<=500k IPs, >=/24)
     and CIDR-entry-level cohorts for broad IPv4/IPv6 lists so runtime and
     git size stay tiny.
  2. Prefix distribution, dense /24 gateway-risk clusters (IPv4) or /48
     clusters (IPv6), and dominant-ASN mobile/CGNAT risk flagging.
  3. Cross-list overlap check against all sibling lists of the same family
     (exact IPv4 address overlaps; overlapping entry counts for IPv6).
  4. Network class breakdown (Broadband ISP / Mobile / Hosting / Edu-Gov-Ent /
     Unmatched) via DB-IP Lite ASN organization names.

Writes lists/list_analysis.json (compact JSON) and lists/list_cohorts.json.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import ipaddress
import json
import os
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze_residential_proxies import (
    DENSE_24_THRESHOLD,
    MAX_COHORT_SNAPSHOTS,
    _parse_run_utc,
    classify_asn_org,
)
from lib.dbip import DbipTables, ensure_dataset
from lib.iputils import IntervalIndexV6, load_list_file, overlap_count, repo_root

TARGET_COHORT_SIZE = 250
COHORT_WARN_BYTES = 750 * 1024
MAX_OVERLAP_ROWS = 12
TOP_CLUSTERS_24_48 = 10
TOP_CLUSTERS_16_32 = 5

CLASS_ORDER = [
    ("broadband_isp", "Broadband / Consumer ISP"),
    ("mobile", "Mobile / Cellular Carrier (CGNAT Risk)"),
    ("hosting", "Hosting / Cloud / VPS"),
    ("edu_gov_enterprise", "Education / Gov / Enterprise"),
    ("other", "Other / Unclassified ASN"),
    ("unmatched", "Unannounced / Unmatched"),
]


def _hash_u16(key_bytes: bytes) -> int:
    return int.from_bytes(hashlib.blake2b(key_bytes, digest_size=2).digest(), "big")


def _cohort_threshold_for_size(est_size: int) -> int:
    if est_size <= TARGET_COHORT_SIZE:
        return 65536
    return max(1, min(65535, int(65536 * TARGET_COHORT_SIZE / est_size)))


def _update_single_cohort(
    prev_entry: dict,
    items: list[tuple[str, bytes]],
    run_utc: str,
    unit: str,
    manifest_meta: dict,
) -> tuple[dict, dict]:
    """Update a single list's consistent-hash cohort and return (new_cohort_entry, churn_summary)."""
    est_size = len(items)
    if prev_entry.get("unit") and prev_entry.get("unit") != unit:
        # Unit flipped between IPs and CIDRs (incompatible key spaces); reset cleanly.
        prev_entry = {}
    threshold = int(prev_entry.get("threshold") or _cohort_threshold_for_size(est_size))
    # Cap stored items safely if a list grew massively since threshold was seeded
    cur_sample = {k for k, b in items if _hash_u16(b) < threshold}
    if len(cur_sample) > TARGET_COHORT_SIZE * 2:
        # Rare extreme growth case: tighten threshold and restart cohort cleanly
        threshold = _cohort_threshold_for_size(est_size)
        cur_sample = {k for k, b in items if _hash_u16(b) < threshold}
        prev_entry = {}

    run_utcs: list[str] = list(prev_entry.get("run_utcs") or [])
    masks: dict[str, int] = {str(k): int(m) for k, m in (prev_entry.get("bitmasks") or [])}

    day_key = run_utc[:10]
    same_day = bool(run_utcs) and run_utcs[-1][:10] == day_key
    if same_day:
        for k in cur_sample:
            masks[k] = masks.get(k, 0) | 1
        run_utcs[-1] = run_utc
    else:
        run_utcs.append(run_utc)
        keep_mask = (1 << MAX_COHORT_SNAPSHOTS) - 1
        new_masks: dict[str, int] = {}
        for k, m in masks.items():
            shifted = (m << 1) & keep_mask
            if shifted:
                new_masks[k] = shifted
        for k in cur_sample:
            new_masks[k] = new_masks.get(k, 0) | 1
        masks = new_masks
        if len(run_utcs) > MAX_COHORT_SNAPSHOTS:
            run_utcs = run_utcs[-MAX_COHORT_SNAPSHOTS:]

    now_dt = _parse_run_utc(run_utc)
    n_snaps = len(run_utcs)
    horizons: list[dict] = []
    for days in (1, 3, 7, 14):
        best_bit = None
        best_age = None
        if now_dt is not None:
            for offset in range(1, n_snaps):
                snap_dt = _parse_run_utc(run_utcs[n_snaps - 1 - offset])
                if snap_dt is None:
                    continue
                age_days = (now_dt - snap_dt).total_seconds() / 86400.0
                if age_days >= days - 0.35:
                    best_bit = offset
                    best_age = round(age_days, 1)
                    break
        if best_bit is None:
            horizons.append({"days": days, "available": False, "retention_pct": None, "cohort_size": None, "retained": None, "age_days": None})
            continue
        bit_flag = 1 << best_bit
        cohort_size = sum(1 for m in masks.values() if m & bit_flag)
        retained = sum(1 for m in masks.values() if (m & bit_flag) and (m & 1))
        ret_pct = round(retained / cohort_size * 100, 1) if cohort_size else None
        horizons.append({
            "days": days,
            "available": True,
            "retention_pct": ret_pct,
            "cohort_size": cohort_size,
            "retained": retained,
            "age_days": best_age,
        })

    new_entry = {
        "unit": unit,
        "threshold": threshold,
        "run_utcs": run_utcs,
        "bitmasks": [[k, m] for k, m in sorted(masks.items())],
    }
    churn = {
        "cohort_unit": unit,
        "cohort_sample_size": len(cur_sample),
        "cohort_sample_rate_pct": round(threshold / 65536 * 100, 2),
        "snapshots_collected": len(run_utcs),
        "oldest_snapshot_utc": run_utcs[0] if run_utcs else run_utc,
        "latest_snapshot_utc": run_utcs[-1] if run_utcs else run_utc,
        "latest_added_entries": int(manifest_meta.get("added_entries", 0)),
        "latest_removed_entries": int(manifest_meta.get("removed_entries", 0)),
        "horizons": horizons,
    }
    return new_entry, churn


def _analyze_v4_list(
    name: str,
    nets: list[ipaddress.IPv4Network],
    all_v4: dict[str, list[ipaddress.IPv4Network]],
    tables: DbipTables | None,
    prev_cohort: dict,
    run_utc: str,
    manifest_meta: dict,
    precomputed_overlaps: dict[str, int] | None = None,
) -> tuple[dict, dict]:
    total_ips = sum(n.num_addresses for n in nets)
    prefix_counts = Counter(n.prefixlen for n in nets)
    c24: Counter[int] = Counter()
    c16: Counter[int] = Counter()
    c24_asn: dict[int, Counter[tuple[int | None, str, str]]] = defaultdict(Counter)
    c16_asn: dict[int, Counter[tuple[int | None, str, str]]] = defaultdict(Counter)
    cat_ips: Counter[str] = Counter()
    cat_asns: dict[str, Counter[tuple[int, str]]] = defaultdict(Counter)

    broad_count = 0
    for n in nets:
        s = int(n.network_address)
        cnt = n.num_addresses
        asn_info = tables.lookup_asn(4, s) if tables is not None else None
        cc_info = tables.lookup_country(4, s) if tables is not None else None
        asn = asn_info[0] if asn_info else None
        org = asn_info[1] if asn_info else ""
        cc = cc_info if isinstance(cc_info, str) else ""
        cls = classify_asn_org(org) if tables is not None else "unmatched"
        meta = (asn, org, cc)

        if tables is not None:
            cat_ips[cls] += cnt
            if asn is not None:
                cat_asns[cls][(asn, org)] += cnt

        if n.prefixlen >= 24:
            k24 = s >> 8
            k16 = s >> 16
            c24[k24] += cnt
            c16[k16] += cnt
            c24_asn[k24][meta] += cnt
            c16_asn[k16][meta] += cnt
        elif n.prefixlen >= 16:
            broad_count += 1
            k16 = s >> 16
            c16[k16] += cnt
            c16_asn[k16][meta] += cnt
        else:
            broad_count += 1
            first_16 = s >> 16
            last_16 = (s + cnt - 1) >> 16
            for k16 in range(first_16, last_16 + 1):
                c16[k16] += 65536
                c16_asn[k16][meta] += 65536

    dense_24_count = sum(1 for v in c24.values() if v >= DENSE_24_THRESHOLD)
    dense_24_ips = sum(v for v in c24.values() if v >= DENSE_24_THRESHOLD)

    def _dom(cmap: dict[int, Counter], k: int) -> tuple[int | None, str, str]:
        mc = cmap.get(k)
        return mc.most_common(1)[0][0] if mc else (None, "", "")

    top_24s = []
    for k, cnt in c24.most_common(TOP_CLUSTERS_24_48):
        asn, org, cc = _dom(c24_asn, k)
        cls = classify_asn_org(org)
        top_24s.append({
            "cidr": f"{ipaddress.IPv4Address(k << 8)}/24",
            "ips": cnt,
            "gateway_risk": cnt >= DENSE_24_THRESHOLD,
            "cgnat_risk": cls == "mobile",
            "asn": asn,
            "org": org,
            "country": cc,
            "network_type": cls,
        })

    top_16s = []
    for k, cnt in c16.most_common(TOP_CLUSTERS_16_32):
        asn, org, cc = _dom(c16_asn, k)
        cls = classify_asn_org(org)
        top_16s.append({
            "cidr": f"{ipaddress.IPv4Address(k << 16)}/16",
            "ips": cnt,
            "cgnat_risk": cls == "mobile",
            "asn": asn,
            "org": org,
            "country": cc,
            "network_type": cls,
        })

    use_ip_cohort = broad_count == 0 and total_ips <= 500_000 and name != "residential_proxies_ipv4"
    if use_ip_cohort:
        items = []
        for n in nets:
            start = int(n.network_address)
            for ip_int in range(start, start + n.num_addresses):
                items.append((str(ip_int), ip_int.to_bytes(4, "big")))
        unit = "IPs"
    else:
        items = [(str(n), str(n).encode("ascii")) for n in nets]
        unit = "CIDRs"

    new_cohort, churn = _update_single_cohort(prev_cohort, items, run_utc, unit, manifest_meta)

    overlaps = []
    if precomputed_overlaps is not None:
        for other_name, ov in precomputed_overlaps.items():
            if ov > 0:
                overlaps.append({
                    "list": other_name,
                    "overlap_ips": ov,
                    "share_pct": round(ov / total_ips * 100, 3) if total_ips else 0.0,
                })
    else:
        for other_name, other_nets in sorted(all_v4.items()):
            if other_name == name or not other_nets:
                continue
            ov = overlap_count(nets, other_nets)
            if ov > 0:
                overlaps.append({
                    "list": other_name,
                    "overlap_ips": ov,
                    "share_pct": round(ov / total_ips * 100, 3) if total_ips else 0.0,
                })
    overlaps.sort(key=lambda r: (-r["overlap_ips"], r["list"]))

    categories = []
    if tables is not None:
        for key, label in CLASS_ORDER:
            ips = cat_ips.get(key, 0)
            categories.append({
                "key": key,
                "label": label,
                "count": ips,
                "share_pct": round(ips / total_ips * 100, 2) if total_ips else 0.0,
                "top_asns": [{"asn": a, "org": o, "count": c} for (a, o), c in cat_asns[key].most_common(3)],
            })

    analysis = {
        "family": "ipv4",
        "unit": "IPs",
        "churn": churn,
        "density": {
            "total_cidrs": len(nets),
            "total_ips": total_ips,
            "unique_24s": len(c24),
            "unique_16s": len(c16),
            "broad_cidrs_lt24": broad_count,
            "mean_ips_per_24": round(sum(c24.values()) / len(c24), 2) if c24 else 0.0,
            "dense_24_threshold": DENSE_24_THRESHOLD,
            "dense_24_count": dense_24_count,
            "dense_24_ips": dense_24_ips,
            "dense_24_share_pct": round(dense_24_ips / total_ips * 100, 2) if total_ips else 0.0,
            "prefix_distribution": {f"/{p}": prefix_counts[p] for p in sorted(prefix_counts)},
            "top_24s": top_24s,
            "top_16s": top_16s,
        },
        "cross_list_overlap": overlaps[:MAX_OVERLAP_ROWS],
        "asn_classification": {
            "available": tables is not None,
            "unit": "IPs",
            "categories": categories,
        },
    }
    return new_cohort, analysis


def _load_v6_file(path: str) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                nets.append(ipaddress.IPv6Network(s, strict=False))
            except ValueError:
                pass
    return nets


def _analyze_v6_list(
    name: str,
    nets: list[ipaddress.IPv6Network],
    all_v6_idx: dict[str, IntervalIndexV6],
    tables: DbipTables | None,
    prev_cohort: dict,
    run_utc: str,
    manifest_meta: dict,
    precomputed_overlaps: dict[str, int] | None = None,
) -> tuple[dict, dict]:
    total_entries = len(nets)
    prefix_counts = Counter(n.prefixlen for n in nets)
    c48: Counter[int] = Counter()
    c32: Counter[int] = Counter()
    c48_asn: dict[int, Counter[tuple[int | None, str, str]]] = defaultdict(Counter)
    c32_asn: dict[int, Counter[tuple[int | None, str, str]]] = defaultdict(Counter)
    cat_entries: Counter[str] = Counter()
    cat_asns: dict[str, Counter[tuple[int, str]]] = defaultdict(Counter)

    for n in nets:
        s = int(n.network_address)
        asn_info = tables.lookup_asn(6, s) if tables is not None else None
        cc_info = tables.lookup_country(6, s) if tables is not None else None
        asn = asn_info[0] if asn_info else None
        org = asn_info[1] if asn_info else ""
        cc = cc_info if isinstance(cc_info, str) else ""
        cls = classify_asn_org(org) if tables is not None else "unmatched"
        meta = (asn, org, cc)

        if tables is not None:
            cat_entries[cls] += 1
            if asn is not None:
                cat_asns[cls][(asn, org)] += 1

        k32 = s >> 96
        c32[k32] += 1
        c32_asn[k32][meta] += 1
        if n.prefixlen >= 48:
            k48 = s >> 80
            c48[k48] += 1
            c48_asn[k48][meta] += 1

    def _dom(cmap: dict[int, Counter], k: int) -> tuple[int | None, str, str]:
        mc = cmap.get(k)
        return mc.most_common(1)[0][0] if mc else (None, "", "")

    top_48s = []
    for k, cnt in c48.most_common(TOP_CLUSTERS_24_48):
        asn, org, cc = _dom(c48_asn, k)
        cls = classify_asn_org(org)
        top_48s.append({
            "cidr": f"{ipaddress.IPv6Address(k << 80)}/48",
            "ips": cnt,
            "gateway_risk": cnt >= DENSE_24_THRESHOLD,
            "cgnat_risk": cls == "mobile",
            "asn": asn,
            "org": org,
            "country": cc,
            "network_type": cls,
        })

    top_32s = []
    for k, cnt in c32.most_common(TOP_CLUSTERS_16_32):
        asn, org, cc = _dom(c32_asn, k)
        cls = classify_asn_org(org)
        top_32s.append({
            "cidr": f"{ipaddress.IPv6Address(k << 96)}/32",
            "ips": cnt,
            "cgnat_risk": cls == "mobile",
            "asn": asn,
            "org": org,
            "country": cc,
            "network_type": cls,
        })

    items = [(str(n), str(n).encode("ascii")) for n in nets]
    new_cohort, churn = _update_single_cohort(prev_cohort, items, run_utc, "CIDRs", manifest_meta)

    overlaps = []
    if precomputed_overlaps is not None:
        for other_name, ov in precomputed_overlaps.items():
            if ov > 0:
                overlaps.append({
                    "list": other_name,
                    "overlap_entries": ov,
                    "share_pct": round(ov / total_entries * 100, 3) if total_entries else 0.0,
                })
    else:
        for other_name, other_idx in sorted(all_v6_idx.items()):
            if other_name == name:
                continue
            ov = 0
            for n in nets:
                s = int(n.network_address)
                e = int(n.broadcast_address)
                i = bisect.bisect_right(other_idx.starts, s) - 1
                if (i >= 0 and other_idx.ends[i] >= s) or (i + 1 < len(other_idx.starts) and other_idx.starts[i + 1] <= e):
                    ov += 1
            if ov > 0:
                overlaps.append({
                    "list": other_name,
                    "overlap_entries": ov,
                    "share_pct": round(ov / total_entries * 100, 3) if total_entries else 0.0,
                })
    overlaps.sort(key=lambda r: (-r["overlap_entries"], r["list"]))

    categories = []
    if tables is not None:
        for key, label in CLASS_ORDER:
            cnt = cat_entries.get(key, 0)
            categories.append({
                "key": key,
                "label": label,
                "count": cnt,
                "share_pct": round(cnt / total_entries * 100, 2) if total_entries else 0.0,
                "top_asns": [{"asn": a, "org": o, "count": c} for (a, o), c in cat_asns[key].most_common(3)],
            })

    analysis = {
        "family": "ipv6",
        "unit": "CIDRs",
        "churn": churn,
        "density": {
            "total_cidrs": total_entries,
            "unique_48s": len(c48),
            "unique_32s": len(c32),
            "mean_entries_per_48": round(sum(c48.values()) / len(c48), 2) if c48 else 0.0,
            "dense_48_count": sum(1 for v in c48.values() if v >= DENSE_24_THRESHOLD),
            "prefix_distribution": {f"/{p}": prefix_counts[p] for p in sorted(prefix_counts)},
            "top_48s": top_48s,
            "top_32s": top_32s,
        },
        "cross_list_overlap": overlaps[:MAX_OVERLAP_ROWS],
        "asn_classification": {
            "available": tables is not None,
            "unit": "CIDRs",
            "categories": categories,
        },
    }
    return new_cohort, analysis


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze all published IPv4 and IPv6 lists.")
    parser.add_argument("--lists-dir", default="lists")
    parser.add_argument("--dataset-dir", default="")
    parser.add_argument("--offline-dbip", action="store_true")
    parser.add_argument("--no-cohort-write", action="store_true")
    args = parser.parse_args()

    t0 = time.monotonic()
    manifest_path = os.path.join(args.lists_dir, "manifest.json")
    with open(manifest_path, encoding="utf-8") as mf:
        manifest = json.load(mf)

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    ds_dir = args.dataset_dir or os.path.join(repo_root(), ".dbip-cache")
    tables: DbipTables | None = None
    dataset_vintage = None
    try:
        ds = ensure_dataset(ds_dir, offline=args.offline_dbip)
        tables = DbipTables(ds_dir)
        dataset_vintage = ds.get("vintage")
    except Exception as e:
        print(f"[ALL-ANALYSIS] [WARN] DB-IP Lite unavailable ({e}); proceeding without ASN classification", file=sys.stderr)

    cohorts_path = os.path.join(args.lists_dir, "list_cohorts.json")
    prev_cohorts: dict = {}
    if os.path.exists(cohorts_path):
        try:
            with open(cohorts_path, encoding="utf-8") as cf:
                prev_cohorts = json.load(cf).get("lists") or {}
        except Exception:
            prev_cohorts = {}

    # Load all IPv4 and IPv6 lists once
    v4_lists: dict[str, list[ipaddress.IPv4Network]] = {}
    for name, meta in sorted((manifest.get("lists") or {}).items()):
        p = os.path.join(args.lists_dir, meta["file"])
        if os.path.exists(p):
            v4_lists[name] = load_list_file(p)

    v6_lists: dict[str, list[ipaddress.IPv6Network]] = {}
    v6_idx: dict[str, IntervalIndexV6] = {}
    for name, meta in sorted((manifest.get("ipv6_lists") or {}).items()):
        p = os.path.join(args.lists_dir, meta["file"])
        if os.path.exists(p):
            nets = _load_v6_file(p)
            v6_lists[name] = nets
            v6_idx[name] = IntervalIndexV6(nets)

    def _to_sorted_intervals_v6(nets: list[ipaddress.IPv6Network]) -> list[tuple[int, int]]:
        raw = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets)
        merged: list[tuple[int, int]] = []
        for s, e in raw:
            if merged and s <= merged[-1][1] + 1:
                if e > merged[-1][1]:
                    merged[-1] = (merged[-1][0], e)
            else:
                merged.append((s, e))
        return merged

    def _count_v6_entry_hits(src_ivs: list[tuple[int, int]], tgt_ivs: list[tuple[int, int]]) -> int:
        # Both src_ivs (sorted by start) and tgt_ivs (merged & sorted) -> O(N + M) full interval overlap.
        hits = j = 0
        m = len(tgt_ivs)
        for s, e in src_ivs:
            while j < m and tgt_ivs[j][1] < s:
                j += 1
            if j < m and tgt_ivs[j][0] <= e:
                hits += 1
        return hits

    v6_names = [n for n, nets in sorted(v6_lists.items()) if nets]
    v6_entry_ivs = {
        n: sorted((int(x.network_address), int(x.broadcast_address)) for x in v6_lists[n])
        for n in v6_names
    }
    v6_ivs = {n: _to_sorted_intervals_v6(v6_lists[n]) for n in v6_names}
    v6_overlaps: dict[str, dict[str, int]] = {n: {} for n in v6_names}
    for a in v6_names:
        sa = v6_entry_ivs[a]
        for b in v6_names:
            if a == b:
                continue
            ov = _count_v6_entry_hits(sa, v6_ivs[b])
            if ov > 0:
                v6_overlaps[a][b] = ov

    # Precompute sorted (start, end) integer intervals once for fast symmetric overlaps.
    def _to_sorted_intervals(nets: list[ipaddress.IPv4Network]) -> list[tuple[int, int]]:
        raw = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets)
        merged: list[tuple[int, int]] = []
        for s, e in raw:
            if merged and s <= merged[-1][1] + 1:
                if e > merged[-1][1]:
                    merged[-1] = (merged[-1][0], e)
            else:
                merged.append((s, e))
        return merged

    def _iv_overlap(a: list[tuple[int, int]], b: list[tuple[int, int]]) -> int:
        i = j = ov = 0
        la, lb = len(a), len(b)
        while i < la and j < lb:
            lo = a[i][0] if a[i][0] > b[j][0] else b[j][0]
            hi = a[i][1] if a[i][1] < b[j][1] else b[j][1]
            if lo <= hi:
                ov += hi - lo + 1
            if a[i][1] < b[j][1]:
                i += 1
            else:
                j += 1
        return ov

    v4_names = [n for n, nets in sorted(v4_lists.items()) if nets]
    v4_ivs = {n: _to_sorted_intervals(v4_lists[n]) for n in v4_names}
    v4_overlaps: dict[str, dict[str, int]] = {n: {} for n in v4_names}
    for i in range(len(v4_names)):
        a = v4_names[i]
        iva = v4_ivs[a]
        for j in range(i + 1, len(v4_names)):
            b = v4_names[j]
            ov = _iv_overlap(iva, v4_ivs[b])
            if ov > 0:
                v4_overlaps[a][b] = ov
                v4_overlaps[b][a] = ov

    out_lists: dict[str, dict] = {}
    new_cohorts: dict[str, dict] = {}

    for name in v4_names:
        # residential_proxies_ipv4 has its own richer modal + 4,521-IP cohort in
        # residential_analysis.json; skip recomputing 445k entries a second time.
        if name == "residential_proxies_ipv4":
            continue
        meta = manifest["lists"][name]
        ch, an = _analyze_v4_list(
            name,
            v4_lists[name],
            v4_lists,
            tables,
            prev_cohorts.get(name, {}),
            now_str,
            meta,
            precomputed_overlaps=v4_overlaps[name],
        )
        out_lists[name] = an
        new_cohorts[name] = ch

    for name in v6_names:
        meta = manifest["ipv6_lists"][name]
        ch, an = _analyze_v6_list(
            name,
            v6_lists[name],
            v6_idx,
            tables,
            prev_cohorts.get(name, {}),
            now_str,
            meta,
            precomputed_overlaps=v6_overlaps[name],
        )
        out_lists[name] = an
        new_cohorts[name] = ch

    if not args.no_cohort_write:
        tmp_c = f"{cohorts_path}.tmp.{os.getpid()}"
        with open(tmp_c, "w", encoding="utf-8") as cf:
            json.dump({"schema_version": 1, "lists": new_cohorts}, cf, separators=(",", ":"))
        os.replace(tmp_c, cohorts_path)

    out_path = os.path.join(args.lists_dir, "list_analysis.json")
    tmp_o = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp_o, "w", encoding="utf-8") as of:
        json.dump(
            {
                "schema_version": 1,
                "updated_utc": now_str,
                "dbip_vintage": dataset_vintage,
                "list_count": len(out_lists),
                "lists": out_lists,
            },
            of,
            separators=(",", ":"),
        )
    os.replace(tmp_o, out_path)
    elapsed = time.monotonic() - t0
    cohorts_bytes = os.path.getsize(cohorts_path) if os.path.exists(cohorts_path) else 0
    if cohorts_bytes > COHORT_WARN_BYTES:
        print(
            f"[ALL-ANALYSIS] [WARN] {cohorts_path} is {cohorts_bytes / 1024:.1f} KB "
            f"(exceeds {COHORT_WARN_BYTES // 1024} KB watch threshold); consider lowering TARGET_COHORT_SIZE",
            file=sys.stderr,
        )
    print(
        f"[ALL-ANALYSIS] Wrote {out_path} ({os.path.getsize(out_path) / 1024:.1f} KB) "
        f"and {cohorts_path} ({cohorts_bytes / 1024:.1f} KB) | "
        f"{len(out_lists)} lists in {elapsed:.1f}s"
    )


if __name__ == "__main__":
    main()
