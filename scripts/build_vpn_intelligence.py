#!/usr/bin/env python3
"""
scripts/build_vpn_intelligence.py
Merges per-family sticky rotating-DNS VPN caches into lists/vpn_observed_cache.json
and emits lists/vpn_intelligence.json with:
  1. Confidence-tier summary (Tier A Verified API/Config vs Tier B Observed DNS/Aggregates)
  2. Sticky rotating-DNS cache health & age statistics
  3. Dedicated-VPN vs shared-hosting ASN classification (via DB-IP Lite when cached)
  4. Review-only Tier C dense /24 (IPv4) and /48 (IPv6) cluster candidates (NOT auto-blocked)
  5. Per-provider recall & gap matrix combining live DNS probes + dynamic API probes
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import date, datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.dbip import DbipTables, ensure_dataset
from lib.iputils import repo_root
from lib.vpn_cache import (
    DEFAULT_TTL_DAYS,
    ROTATING_DNS_SOURCES_V4,
    ROTATING_DNS_SOURCES_V6,
    SOURCE_CONFIDENCE_TIERS,
    classify_vpn_asn_org,
    merge_vpn_cache_files,
    save_vpn_cache,
)

MAX_ASN_ROWS = 15
MAX_CLUSTER_ROWS = 15
MIN_CLUSTER_HITS = 4


def _load_json(path: str) -> dict:
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _summarize_cache_section(section: dict, today: date) -> dict:
    by_source: list[dict] = []
    total_ips = 0
    for src in sorted(section.keys()):
        entries = section.get(src)
        if not isinstance(entries, dict) or not entries:
            continue
        ages: list[int] = []
        multi_hit = 0
        oldest_first = ""
        for meta in entries.values():
            if not isinstance(meta, dict):
                continue
            fs = str(meta.get("first_seen") or "")
            ls = str(meta.get("last_seen") or "")
            hits = int(meta.get("hits") or 1)
            if hits > 1:
                multi_hit += 1
            if fs and (not oldest_first or fs < oldest_first):
                oldest_first = fs
            try:
                ages.append(max(0, (today - date.fromisoformat(ls[:10])).days))
            except ValueError:
                ages.append(0)
        ages.sort()
        med_age = ages[len(ages) // 2] if ages else 0
        max_age = ages[-1] if ages else 0
        cnt = len(entries)
        total_ips += cnt
        by_source.append(
            {
                "source": src,
                "cached_ips": cnt,
                "multi_hit_ips": multi_hit,
                "median_age_days": med_age,
                "max_age_days": max_age,
                "oldest_first_seen": oldest_first,
            }
        )
    return {"total_cached_ips": total_ips, "sources": by_source}


def _summarize_confidence_tiers(manifest: dict) -> dict:
    tiers: dict[str, dict] = {
        "tier_a_verified": {
            "label": "Tier A — Verified API / Config",
            "description": "Official provider APIs, direct entry/exit inventories (near-0 false-positive risk).",
            "sources": 0,
            "ok": 0,
            "raw_entries": 0,
            "unique_entries": 0,
            "source_names": [],
        },
        "tier_b_observed": {
            "label": "Tier B — Observed DNS / Sticky Cache / Aggregates",
            "description": "Multi-resolver rotating DNS with 14-day TTL cache plus third-party VPN aggregates.",
            "sources": 0,
            "ok": 0,
            "raw_entries": 0,
            "unique_entries": 0,
            "source_names": [],
        },
    }
    for s in manifest.get("sources", []):
        if not isinstance(s, dict):
            continue
        name = s.get("name", "")
        tier_key = SOURCE_CONFIDENCE_TIERS.get(name)
        if not tier_key:
            continue
        t = tiers[tier_key]
        t["sources"] += 1
        if s.get("ok"):
            t["ok"] += 1
        t["raw_entries"] += int(s.get("raw_entries") or 0)
        t["unique_entries"] += int(s.get("unique_entries") or 0)
        t["source_names"].append(name)
    return tiers


def _analyze_provider_asns_and_clusters(
    prov_v4: dict,
    prov_v6: dict,
    tables: DbipTables | None,
) -> tuple[dict, dict]:
    """Classify VPN ASNs as dedicated_vpn vs shared_hosting and produce
    review-only Tier C dense /24 (v4) and /48 (v6) cluster candidates."""
    class_counts_v4: Counter[str] = Counter()
    asn_ips_v4: Counter[int] = Counter()
    asn_orgs: dict[int, str] = {}
    asn_providers: dict[int, set[str]] = defaultdict(set)
    c24_counts: Counter[str] = Counter()
    c24_providers: dict[str, set[str]] = defaultdict(set)
    c24_asns: dict[str, Counter[int]] = defaultdict(Counter)

    seen_v4_ints: set[int] = set()
    for prov, cidrs in (prov_v4.get("providers") or {}).items():
        for c in cidrs:
            try:
                net = ipaddress.IPv4Network(c, strict=False)
            except ValueError:
                continue
            # Sample representative IP per /24 chunk for large subnets so runtime stays <1s
            prefix_ips = net.num_addresses
            ip_int = int(net.network_address)
            c24 = f"{ipaddress.IPv4Address(ip_int & 0xFFFFFF00)}/24"
            c24_counts[c24] += min(prefix_ips, 256)
            c24_providers[c24].add(prov)
            if tables is not None and ip_int not in seen_v4_ints:
                seen_v4_ints.add(ip_int)
                res = tables.lookup_asn(4, ip_int)
                if res:
                    asn_num, org = res
                    asn_ips_v4[asn_num] += prefix_ips
                    asn_orgs[asn_num] = org
                    asn_providers[asn_num].add(prov)
                    c24_asns[c24][asn_num] += min(prefix_ips, 256)
                    class_counts_v4[classify_vpn_asn_org(org)] += prefix_ips
                else:
                    class_counts_v4["unknown"] += prefix_ips

    total_v4_classified = sum(class_counts_v4.values())
    asn_breakdown = {
        "dbip_available": tables is not None,
        "v4_class_shares": [
            {
                "class": cls,
                "ips": cnt,
                "share_pct": round(cnt / total_v4_classified * 100, 2) if total_v4_classified else 0.0,
            }
            for cls, cnt in class_counts_v4.most_common()
        ],
        "top_dedicated_asns": [],
        "top_shared_hosting_asns": [],
    }
    for asn_num, ips in asn_ips_v4.most_common():
        org = asn_orgs.get(asn_num, "")
        cls = classify_vpn_asn_org(org)
        row = {
            "asn": asn_num,
            "org": org,
            "ips": ips,
            "providers": sorted(asn_providers[asn_num])[:6],
            "provider_count": len(asn_providers[asn_num]),
            "classification": cls,
            "subnet_expansion_safe": cls == "dedicated_vpn",
        }
        if cls == "dedicated_vpn" and len(asn_breakdown["top_dedicated_asns"]) < MAX_ASN_ROWS:
            asn_breakdown["top_dedicated_asns"].append(row)
        elif cls == "shared_hosting" and len(asn_breakdown["top_shared_hosting_asns"]) < MAX_ASN_ROWS:
            asn_breakdown["top_shared_hosting_asns"].append(row)

    # IPv6 /48 clustering
    c48_counts: Counter[str] = Counter()
    c48_providers: dict[str, set[str]] = defaultdict(set)
    c48_asns: dict[str, Counter[int]] = defaultdict(Counter)
    for prov, cidrs in (prov_v6.get("providers") or {}).items():
        for c in cidrs:
            try:
                net6 = ipaddress.IPv6Network(c, strict=False)
            except ValueError:
                continue
            super48 = str(net6.supernet(new_prefix=48)) if net6.prefixlen >= 48 else str(net6)
            c48_counts[super48] += 1
            c48_providers[super48].add(prov)
            if tables is not None:
                res = tables.lookup_asn(6, int(net6.network_address))
                if res:
                    asn_num, org = res
                    asn_orgs[asn_num] = org
                    c48_asns[super48][asn_num] += 1

    tier_c_v4: list[dict] = []
    for c24, cnt in c24_counts.most_common(MAX_CLUSTER_ROWS * 3):
        if cnt < MIN_CLUSTER_HITS:
            break
        dom_asn = c24_asns[c24].most_common(1)[0][0] if c24_asns[c24] else None
        org = asn_orgs.get(dom_asn, "") if dom_asn else ""
        cls = classify_vpn_asn_org(org) if dom_asn else "unknown"
        tier_c_v4.append(
            {
                "cidr": c24,
                "observed_ips": cnt,
                "providers": sorted(c24_providers[c24])[:5],
                "provider_count": len(c24_providers[c24]),
                "asn": dom_asn,
                "org": org,
                "classification": cls,
                "risk": "low" if cls == "dedicated_vpn" else "high_shared_hosting",
                "not_auto_blocked": True,
            }
        )
        if len(tier_c_v4) >= MAX_CLUSTER_ROWS:
            break

    tier_c_v6: list[dict] = []
    for c48, cnt in c48_counts.most_common(MAX_CLUSTER_ROWS * 3):
        if cnt < MIN_CLUSTER_HITS:
            break
        dom_asn = c48_asns[c48].most_common(1)[0][0] if c48_asns[c48] else None
        org = asn_orgs.get(dom_asn, "") if dom_asn else ""
        cls = classify_vpn_asn_org(org) if dom_asn else "unknown"
        tier_c_v6.append(
            {
                "cidr": c48,
                "observed_entries": cnt,
                "providers": sorted(c48_providers[c48])[:5],
                "provider_count": len(c48_providers[c48]),
                "asn": dom_asn,
                "org": org,
                "classification": cls,
                "risk": "low" if cls == "dedicated_vpn" else "high_shared_hosting",
                "not_auto_blocked": True,
            }
        )
        if len(tier_c_v6) >= MAX_CLUSTER_ROWS:
            break

    tier_c = {
        "review_only": True,
        "not_auto_blocked": True,
        "note": "Dense /24 (IPv4) and /48 (IPv6) clusters containing >=4 observed VPN exits. Never auto-added to ultimate_vpn_*; shared_hosting ASNs carry collateral risk.",
        "ipv4_candidates": tier_c_v4,
        "ipv6_candidates": tier_c_v6,
    }
    return asn_breakdown, tier_c


def _build_provider_gap_matrix(manifest: dict) -> list[dict]:
    sc = manifest.get("scorecard") or {}
    live = sc.get("live_dns_probes") or {}
    dyn = sc.get("dynamic_api_probes") or {}
    rows: list[dict] = []
    for fam, list_key in (("ipv4", "ultimate_vpn_ipv4"), ("ipv6", "ultimate_vpn_ipv6")):
        pmap = live.get(list_key) or {}
        dmap = dyn.get(list_key) or {}
        all_provs = sorted(set(pmap.keys()) | set(dmap.keys()))
        for prov in all_provs:
            lp = pmap.get(prov) or {}
            dp = dmap.get(prov) or {}
            hits = int(lp.get("hits") or 0)
            resolved = int(lp.get("resolved") or 0)
            recall = lp.get("recall_pct")
            missed_hosts = [
                p.get("host")
                for p in (lp.get("probes") or [])
                if isinstance(p, dict) and any(not ip.get("hit") for ip in (p.get("ips") or []))
            ]
            # Check if this provider maps to a rotating DNS source
            norm = prov.lower().replace(".", "").replace(" ", "")
            uses_sticky = any(
                norm in s.lower().replace("_", "").replace("v6", "")
                for s in (ROTATING_DNS_SOURCES_V6 if fam == "ipv6" else ROTATING_DNS_SOURCES_V4)
            )
            rows.append(
                {
                    "family": fam,
                    "provider": prov,
                    "dns_hits": hits,
                    "dns_resolved": resolved,
                    "dns_recall_pct": recall,
                    "api_hits": dp.get("hits"),
                    "api_resolved": dp.get("resolved"),
                    "api_recall_pct": dp.get("recall_pct"),
                    "uses_sticky_cache": uses_sticky,
                    "missed_sample": missed_hosts[:5],
                }
            )
    rows.sort(key=lambda r: (0 if r["dns_recall_pct"] is not None and r["dns_recall_pct"] < 100 else 1, r["dns_recall_pct"] if r["dns_recall_pct"] is not None else 101, r["family"], r["provider"]))
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description="Merge sticky VPN cache and emit lists/vpn_intelligence.json")
    ap.add_argument("--lists-dir", default="lists")
    ap.add_argument("--report-dir", default="")
    ap.add_argument("--dbip-dir", default=".dbip-cache")
    ap.add_argument("--offline", action="store_true", help="Do not download DB-IP Lite dataset")
    args = ap.parse_args()

    lists_dir = os.path.abspath(args.lists_dir)
    cache_path = os.path.join(lists_dir, "vpn_observed_cache.json")
    v4_part = os.path.join(args.report_dir, "vpn_observed_cache_v4.json") if args.report_dir else os.path.join(lists_dir, "vpn_observed_cache_v4.json")
    v6_part = os.path.join(args.report_dir, "vpn_observed_cache_v6.json") if args.report_dir else os.path.join(lists_dir, "vpn_observed_cache_v6.json")

    merged_cache = merge_vpn_cache_files(cache_path, v4_part, v6_part, ttl_days=DEFAULT_TTL_DAYS)
    save_vpn_cache(cache_path, merged_cache)

    manifest = _load_json(os.path.join(lists_dir, "manifest.json"))
    prov_v4 = _load_json(os.path.join(lists_dir, "provenance", "ultimate_vpn_ipv4_providers.json"))
    prov_v6 = _load_json(os.path.join(lists_dir, "provenance", "ultimate_vpn_ipv6_providers.json"))

    tables: DbipTables | None = None
    dbip_vintage = ""
    try:
        ds_dir = os.path.abspath(args.dbip_dir)
        if os.path.isdir(ds_dir) and not args.offline:
            ensure_dataset(ds_dir, offline=True)
        if os.path.isdir(ds_dir) and os.path.exists(os.path.join(ds_dir, "dbip-asn-ipv4.csv")):
            tables = DbipTables(ds_dir)
            meta_p = os.path.join(ds_dir, "metadata.json")
            if os.path.exists(meta_p):
                dbip_vintage = str(_load_json(meta_p).get("vintage") or "")
    except Exception as e:
        print(f"[VPN-INTEL] [WARN] DB-IP Lite unavailable, skipping ASN classification: {e}", file=sys.stderr)

    today = datetime.now(timezone.utc).date()
    asn_breakdown, tier_c = _analyze_provider_asns_and_clusters(prov_v4, prov_v6, tables)
    doc = {
        "schema_version": 1,
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "dbip_vintage": dbip_vintage,
        "confidence_tiers": _summarize_confidence_tiers(manifest),
        "sticky_cache": {
            "ttl_days": int(merged_cache.get("ttl_days") or DEFAULT_TTL_DAYS),
            "ipv4": _summarize_cache_section(merged_cache.get("ipv4") or {}, today),
            "ipv6": _summarize_cache_section(merged_cache.get("ipv6") or {}, today),
        },
        "asn_classification": asn_breakdown,
        "tier_c_candidates": tier_c,
        "provider_gap_matrix": _build_provider_gap_matrix(manifest),
    }

    out_path = os.path.join(lists_dir, "vpn_intelligence.json")
    tmp = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    os.replace(tmp, out_path)
    print(
        f"[VPN-INTEL] Wrote {out_path} ({os.path.getsize(out_path) / 1024:.1f} KB) | "
        f"cache v4={doc['sticky_cache']['ipv4']['total_cached_ips']}, "
        f"v6={doc['sticky_cache']['ipv6']['total_cached_ips']}, "
        f"providers={len(doc['provider_gap_matrix'])}, "
        f"dbip={'yes' if tables else 'no'}"
    )


if __name__ == "__main__":
    main()
