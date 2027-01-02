#!/usr/bin/env python3
"""
scripts/analyze_countries.py
Precomputes compact, List-Analysis-parity analytics for every ISO-2 country
in lists/countries/index.json and writes lists/countries/analysis.json:

  1. Network Class Breakdown (DB-IP Lite): Broadband ISP, Mobile / Cellular
     (CGNAT Risk), Hosting / Cloud / VPS, Education / Gov / Enterprise, and
     Unannounced / Unmatched — computed via a single O(N+M) two-pointer sweep
     across dbip-country-ipv4.csv x dbip-asn-ipv4.csv (~2s for all 250 countries).
  2. Top 8 ASNs per country (by IPv4 address space).
  3. Cross-List Overlap Check: exact IPv4 address overlap between each country
     and our curated published lists (ultimate_vpn_ipv4, block_strict_perimeter_ipv4,
     malware_threats_ipv4, internet_scanners_ipv4, residential_proxies_ipv4,
     tor_exit_nodes_ipv4, bad_bots_ipv4, good_bots_ipv4, ai_bots_ipv4,
     dc_tier1_high_credibility, dc_tier2_medium_questionable,
     dc_tier3_low_reputability) via single O(N+M) sweeps.

Fail-open by design: if DB-IP ASN CSV is unavailable, still computes cross-list
overlaps cleanly from lists/countries/*_ipv4.txt.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze_residential_proxies import classify_asn_org
from lib.dbip import ensure_dataset
from lib.iputils import BOGONS, IntervalIndex, load_list_file, repo_root

ISO2_RE = re.compile(r"^[A-Z]{2}$")
SKIP_CODES = {"ZZ"}
TOP_ASNS_PER_COUNTRY = 8
OVERLAP_LISTS = (
    "block_strict_perimeter_ipv4",
    "malware_threats_ipv4",
    "internet_scanners_ipv4",
    "ultimate_vpn_ipv4",
    "residential_proxies_ipv4",
    "tor_exit_nodes_ipv4",
    "bad_bots_ipv4",
    "good_bots_ipv4",
    "ai_bots_ipv4",
    "dc_tier1_high_credibility",
    "dc_tier2_medium_questionable",
    "dc_tier3_low_reputability",
)
CLASS_KEYS = ("broadband_isp", "mobile", "hosting", "edu_gov_enterprise", "other", "unmatched")


def _load_country_intervals(dbip_dir: str, countries_dir: str) -> list[tuple[int, int, str]]:
    """Return sorted disjoint (start_int, end_int, cc) IPv4 intervals (bogons stripped)."""
    v4_csv = os.path.join(dbip_dir, "dbip-country-ipv4.csv")
    bogon_idx = IntervalIndex(list(BOGONS))
    intervals: list[tuple[int, int, str]] = []
    if os.path.exists(v4_csv):
        with open(v4_csv, encoding="utf-8", errors="replace", newline="") as f:
            for row in csv.reader(f):
                if len(row) < 3:
                    continue
                cc = row[2].strip().upper()
                if not ISO2_RE.match(cc) or cc in SKIP_CODES:
                    continue
                try:
                    s = int(ipaddress.IPv4Address(row[0].strip()))
                    e = int(ipaddress.IPv4Address(row[1].strip()))
                    if s <= e:
                        # Clip out bogons so country stats match published lists
                        if bogon_idx.contains_int(s) and bogon_idx.contains_int(e) and (e - s) < 16777216:
                            continue
                        intervals.append((s, e, cc))
                except ValueError:
                    continue
    elif os.path.isdir(countries_dir):
        for fname in sorted(os.listdir(countries_dir)):
            if not fname.endswith("_ipv4.txt"):
                continue
            cc = fname[:-9].upper()
            if not ISO2_RE.match(cc):
                continue
            for net in load_list_file(os.path.join(countries_dir, fname)):
                intervals.append((int(net.network_address), int(net.broadcast_address), cc))
    intervals.sort(key=lambda x: x[0])
    return intervals


def _load_asn_intervals(dbip_dir: str) -> list[tuple[int, int, int, str]]:
    """Return sorted (start_int, end_int, asn_int, org) IPv4 intervals."""
    asn_csv = os.path.join(dbip_dir, "dbip-asn-ipv4.csv")
    out: list[tuple[int, int, int, str]] = []
    if not os.path.exists(asn_csv):
        return out
    with open(asn_csv, encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.reader(f):
            if len(row) < 4:
                continue
            try:
                s = int(ipaddress.IPv4Address(row[0].strip()))
                e = int(ipaddress.IPv4Address(row[1].strip()))
                asn = int(row[2].strip().upper().removeprefix("AS"))
                org = row[3].strip()
                if s <= e:
                    out.append((s, e, asn, org))
            except ValueError:
                continue
    out.sort(key=lambda x: x[0])
    return out


def _sweep_country_asns(
    cc_intervals: list[tuple[int, int, str]],
    asn_intervals: list[tuple[int, int, int, str]],
) -> tuple[dict[str, dict[str, int]], dict[str, list[dict]]]:
    """Single O(N+M) sweep computing per-country network class IP counts & top ASNs."""
    cls_counts: dict[str, dict[str, int]] = defaultdict(lambda: {k: 0 for k in CLASS_KEYS})
    asn_ips: dict[str, dict[int, int]] = defaultdict(lambda: defaultdict(int))
    asn_meta: dict[int, tuple[str, str]] = {}

    i = j = 0
    nc, na = len(cc_intervals), len(asn_intervals)
    while i < nc:
        cs, ce, cc = cc_intervals[i]
        cur = cs
        while j < na and asn_intervals[j][1] < cs:
            j += 1
        k = j
        while k < na and asn_intervals[k][0] <= ce:
            as_, ae, asn, org = asn_intervals[k]
            if as_ > cur:
                cls_counts[cc]["unmatched"] += as_ - cur
            ov_s = max(cur, as_)
            ov_e = min(ce, ae)
            if ov_e >= ov_s:
                cnt = ov_e - ov_s + 1
                meta = asn_meta.get(asn)
                if meta is None:
                    meta = (org, classify_asn_org(org))
                    asn_meta[asn] = meta
                cls_counts[cc][meta[1]] += cnt
                asn_ips[cc][asn] += cnt
                cur = ov_e + 1
            if ae <= ce:
                k += 1
            else:
                break
        if cur <= ce:
            cls_counts[cc]["unmatched"] += ce - cur + 1
        i += 1

    top_asns: dict[str, list[dict]] = {}
    for cc, amap in asn_ips.items():
        top = sorted(amap.items(), key=lambda x: (-x[1], x[0]))[:TOP_ASNS_PER_COUNTRY]
        top_asns[cc] = [
            {
                "asn": asn,
                "org": asn_meta[asn][0],
                "ips": ips,
                "cls": asn_meta[asn][1],
            }
            for asn, ips in top
        ]
    return cls_counts, top_asns


def _sweep_country_list_overlap(
    cc_intervals: list[tuple[int, int, str]],
    list_intervals: list[tuple[int, int]],
) -> dict[str, int]:
    """Single O(N+M) sweep returning {cc: overlap_ipv4_count}."""
    overlaps: dict[str, int] = defaultdict(int)
    i = j = 0
    nc, nl = len(cc_intervals), len(list_intervals)
    while i < nc and j < nl:
        cs, ce, cc = cc_intervals[i]
        ls, le = list_intervals[j]
        if ce < ls:
            i += 1
        elif le < cs:
            j += 1
        else:
            ov = min(ce, le) - max(cs, ls) + 1
            if ov > 0:
                overlaps[cc] += ov
            if ce <= le:
                i += 1
            else:
                j += 1
    return overlaps


def analyze_countries(
    lists_dir: str,
    dbip_dir: str,
    out_path: str,
    *,
    vintage: str = "",
) -> dict:
    t0 = time.time()
    countries_dir = os.path.join(lists_dir, "countries")
    cc_intervals = _load_country_intervals(dbip_dir, countries_dir)
    if not cc_intervals:
        raise FileNotFoundError(f"No country IPv4 intervals found in {dbip_dir} or {countries_dir}")

    cc_totals: dict[str, int] = defaultdict(int)
    for s, e, cc in cc_intervals:
        cc_totals[cc] += e - s + 1

    asn_intervals = _load_asn_intervals(dbip_dir)
    has_asn = bool(asn_intervals)
    cls_counts, top_asns = _sweep_country_asns(cc_intervals, asn_intervals) if has_asn else ({}, {})

    overlaps_by_cc: dict[str, list[dict]] = defaultdict(list)
    for list_key in OVERLAP_LISTS:
        fpath = os.path.join(lists_dir, f"{list_key}.txt")
        if not os.path.exists(fpath):
            continue
        nets = load_list_file(fpath)
        if not nets:
            continue
        l_ints = sorted((int(n.network_address), int(n.broadcast_address)) for n in nets)
        ov_map = _sweep_country_list_overlap(cc_intervals, l_ints)
        for cc, cnt in ov_map.items():
            if cnt > 0:
                tot = cc_totals.get(cc) or 1
                overlaps_by_cc[cc].append({
                    "list": list_key,
                    "overlap_ips": cnt,
                    "share_pct": round(cnt / tot * 100.0, 4),
                })

    countries_out: dict[str, dict] = {}
    for cc in sorted(cc_totals):
        tot = cc_totals[cc]
        entry: dict = {"ipv4_ips": tot}
        if has_asn and cc in cls_counts:
            cdict = cls_counts[cc]
            entry["asn_classes"] = {
                k: {"ips": cdict[k], "pct": round(cdict[k] / tot * 100.0, 2) if tot else 0.0}
                for k in CLASS_KEYS
                if cdict[k] > 0
            }
            entry["top_asns"] = top_asns.get(cc, [])
        ov_list = sorted(overlaps_by_cc.get(cc, []), key=lambda r: -r["overlap_ips"])
        entry["cross_list_overlap"] = ov_list
        countries_out[cc] = entry

    doc = {
        "schema_version": 1,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dbip_vintage": vintage,
        "asn_available": has_asn,
        "country_count": len(countries_out),
        "runtime_seconds": round(time.time() - t0, 2),
        "countries": countries_out,
    }
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    tmp = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, separators=(",", ":"), sort_keys=True)
    os.replace(tmp, out_path)
    return doc


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze per-country GeoIP lists (DB-IP network classes + cross-list overlap).")
    ap.add_argument("--lists-dir", default="lists", help="Directory holding published lists and countries/")
    ap.add_argument("--dbip-dir", default=os.path.join(repo_root(), ".dbip-cache"),
                    help="Directory holding DB-IP Lite CSVs")
    ap.add_argument("--out", default="", help="Output path (default: <lists-dir>/countries/analysis.json)")
    ap.add_argument("--offline", action="store_true", help="Do not download DB-IP Lite dataset if missing")
    args = ap.parse_args()

    lists_dir = os.path.abspath(args.lists_dir)
    out_path = os.path.abspath(args.out) if args.out else os.path.join(lists_dir, "countries", "analysis.json")
    vintage = ""
    try:
        ds = ensure_dataset(args.dbip_dir, offline=args.offline)
        vintage = str(ds.get("vintage") or "")
    except Exception as exc:  # noqa: BLE001
        print(f"[WARN] DB-IP dataset unavailable ({exc}); computing overlaps from lists/countries/*_ipv4.txt", file=sys.stderr)

    doc = analyze_countries(lists_dir, args.dbip_dir, out_path, vintage=vintage)
    print(f"[COUNTRY-ANL] Done in {doc['runtime_seconds']}s: {doc['country_count']} countries "
          f"(asn_available={doc['asn_available']}) -> {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
