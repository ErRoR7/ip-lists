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
from lib.iputils import (
    BOGONS,
    BOGONS_V6,
    CORE_DNS_V6,
    NEVER_BLOCK_STATIC,
    atomic_write_list,
    collapse_nets,
    collapse_nets_v6,
    load_list_file,
    load_overrides,
    load_overrides_v6,
    parse_v6,
    repo_root,
    sha256_file,
)
from lib.vpn_cache import (
    DEFAULT_TTL_DAYS,
    ROTATING_DNS_SOURCES_V4,
    ROTATING_DNS_SOURCES_V6,
    SOURCE_CONFIDENCE_TIERS,
    classify_vpn_asn_org,
    merge_vpn_cache_files,
    save_vpn_cache,
    update_rotating_source_cache,
)

MAX_ASN_ROWS = 15
MAX_CLUSTER_ROWS = 15
MIN_CLUSTER_HITS = 4

# Fallback-only provider classification when vpn_tier_exclusive_*.json is absent.
# Deterministic IPv6 ASN sources (Surfshark, NordVPN, PureVPN) are tier_a_verified;
# Proton VPN has both Tier A (API) and Tier B (Gluetun AAAA DNS) feeds separated upstream.
TIER_B_PROVIDERS_V4 = frozenset({
    "Hide.me", "Surfshark", "AzireVPN", "FrootVPN", "Xeovo", "CyberGhost",
    "PureVPN", "ExpressVPN", "CryptoStorm", "VPNTunnel", "TunnelBear", "VPN Gate",
})
TIER_B_PROVIDERS_V6 = frozenset({"Hide.me", "AzireVPN", "FrootVPN", "Xeovo", "CryptoStorm", "VPNTunnel"})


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

    # Deduplicate overlapping CIDRs across providers so multi-provider overlap
    # cannot inflate c24_counts, asn_ips_v4, or class_counts_v4, and iterate
    # over every /24 chunk of prefixes broader than /24.
    all_v4_nets: list[ipaddress.IPv4Network] = []
    for prov, cidrs in (prov_v4.get("providers") or {}).items():
        for c in cidrs:
            try:
                net = ipaddress.IPv4Network(c, strict=False)
            except ValueError:
                continue
            all_v4_nets.append(net)
            first_c24 = int(net.network_address) & 0xFFFFFF00
            last_c24 = int(net.broadcast_address) & 0xFFFFFF00
            c24_cursor = first_c24
            while c24_cursor <= last_c24:
                c24 = f"{ipaddress.IPv4Address(c24_cursor)}/24"
                c24_providers[c24].add(prov)
                if tables is not None:
                    res = tables.lookup_asn(4, c24_cursor if net.prefixlen <= 24 else int(net.network_address))
                    if res:
                        asn_providers[res[0]].add(prov)
                c24_cursor += 256

    for net in collapse_nets(all_v4_nets):
        start_int = int(net.network_address)
        end_int = int(net.broadcast_address)
        first_c24 = start_int & 0xFFFFFF00
        last_c24 = end_int & 0xFFFFFF00
        c24_cursor = first_c24
        while c24_cursor <= last_c24:
            seg_lo = max(start_int, c24_cursor)
            seg_hi = min(end_int, c24_cursor + 255)
            seg_ips = seg_hi - seg_lo + 1
            c24 = f"{ipaddress.IPv4Address(c24_cursor)}/24"
            c24_counts[c24] += seg_ips
            if tables is not None:
                res = tables.lookup_asn(4, seg_lo)
                if res:
                    asn_num, org = res
                    c24_asns[c24][asn_num] += seg_ips
                    asn_ips_v4[asn_num] += seg_ips
                    asn_orgs[asn_num] = org
                    class_counts_v4[classify_vpn_asn_org(org)] += seg_ips
                else:
                    class_counts_v4["unknown"] += seg_ips
            c24_cursor += 256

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
            if not missed_hosts:
                missed_hosts = list(lp.get("missed_ips") or lp.get("dead_hosts") or [])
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


def _load_v6_list(path: str) -> list[ipaddress.IPv6Network]:
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as f:
            return parse_v6(f.read())
    except Exception:
        return []


def _write_export(
    out_dir: str,
    filename: str,
    nets: list,
    *,
    key: str,
    label: str,
    family: str,
    basis: str,
    note: str,
) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, filename)
    atomic_write_list(path, nets, bare_host=True)
    rel_path = f"lists/vpn_intel/{filename}"
    ips_cnt = sum(n.num_addresses for n in nets) if family == "ipv4" else None
    return {
        "key": key,
        "label": label,
        "family": family,
        "file": rel_path,
        "entries": len(nets),
        "ips": ips_cnt,
        "size_bytes": os.path.getsize(path) if os.path.exists(path) else 0,
        "sha256": sha256_file(path) if os.path.exists(path) else "",
        "basis": basis,
        "note": note,
    }


def _merge_iv(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not intervals:
        return []
    intervals.sort()
    merged = [intervals[0]]
    for lo, hi in intervals[1:]:
        plo, phi = merged[-1]
        if lo <= phi + 1:
            if hi > phi:
                merged[-1] = (plo, hi)
        else:
            merged.append((lo, hi))
    return merged


def _subtract_nets_by_iv(
    base_nets: list,
    excl_iv: list[tuple[int, int]],
    *,
    is_v6: bool = False,
) -> list:
    """Subtract pre-merged integer intervals from base_nets via bisect without
    ever re-collapsing or summarizing the large exclusion union."""
    import bisect

    if not base_nets:
        return []
    if not excl_iv:
        return (collapse_nets_v6 if is_v6 else collapse_nets)(base_nets)
    addr_cls = ipaddress.IPv6Address if is_v6 else ipaddress.IPv4Address
    starts = [iv[0] for iv in excl_iv]
    out = []
    base_iv = _merge_iv([(int(n.network_address), int(n.broadcast_address)) for n in base_nets])
    for b_lo, b_hi in base_iv:
        idx = max(0, bisect.bisect_right(starts, b_lo) - 1)
        cur = b_lo
        while idx < len(excl_iv) and excl_iv[idx][0] <= b_hi:
            e_lo, e_hi = excl_iv[idx]
            idx += 1
            if e_hi < cur:
                continue
            if e_lo > cur:
                out.extend(ipaddress.summarize_address_range(addr_cls(cur), addr_cls(e_lo - 1)))
            cur = e_hi + 1
            if cur > b_hi:
                break
        if cur <= b_hi:
            out.extend(ipaddress.summarize_address_range(addr_cls(cur), addr_cls(b_hi)))
    return (collapse_nets_v6 if is_v6 else collapse_nets)(out)


def _nets_to_iv(nets: list) -> list[tuple[int, int]]:
    return [(int(n.network_address), int(n.broadcast_address)) for n in nets]


def _provenance_intervals(lists_dir: str, prov: dict, *, is_v6: bool = False) -> list[tuple[int, int]]:
    """Coverage intervals from per-provider provenance AND per-source
    provenance ranges (e.g. Live_PureVPN's 5.254.106.12/30). A bare IP inside
    any containing range here is NOT net-new, even when the range itself was
    collapsed/merged differently in ultimate_vpn_* (Joel, Dec 31, 2026)."""
    cls = ipaddress.IPv6Network if is_v6 else ipaddress.IPv4Network
    iv: list[tuple[int, int]] = []

    def add(cidrs) -> None:
        for c in cidrs or []:
            try:
                n = cls(c, strict=False)
            except ValueError:
                continue
            iv.append((int(n.network_address), int(n.broadcast_address)))

    for cidrs in (prov.get("providers") or {}).values():
        add(cidrs)
    src_name = "ultimate_vpn_ipv6_sources.json" if is_v6 else "ultimate_vpn_ipv4_sources.json"
    src_doc = _load_json(os.path.join(lists_dir, "provenance", src_name))
    for cidrs in (src_doc.get("sources") or {}).values():
        add(cidrs)
    return iv


def _build_exclusive_exports(
    lists_dir: str,
    report_dir: str,
    prov_v4: dict,
    prov_v6: dict,
    tier_c: dict,
    *,
    probe_learned_v4_nets: list[ipaddress.IPv4Network] | None = None,
    probe_learned_v6_nets: list[ipaddress.IPv6Network] | None = None,
) -> list[dict]:
    """Write novel/exclusive Tier A, Tier B, and Tier C IP/CIDR lists to lists/vpn_intel/.

    - Tier A / Tier B exclusive: VPN IPs detected by our Tier A (APIs) or Tier B
      (rotating DNS + sticky cache) pipelines that are NOT in third-party VPN
      aggregates (when staging vpn_tier_exclusive_*.json is present), NOT in the
      opposite tier, and NOT in any other published non-VPN list.
    - Tier C dedicated / shared (IPv4): Unlisted neighbor IPs inside dense
      Tier C /24 clusters minus ultimate_vpn_ipv4 and EVERY other published
      list, bogon, and never_block.txt.
    - Tier C clusters (IPv6): Candidate /48 cluster prefixes (never exploded).
    """
    out_dir = os.path.join(lists_dir, "vpn_intel")
    os.makedirs(out_dir, exist_ok=True)

    # Skip derived bundle/subset files whose members are already present as base lists.
    skip_derived_v4 = {
        "block_high_confidence_ipv4.txt",
        "block_strict_perimeter_ipv4.txt",
        "block_perimeter_plus_scanners_ipv4.txt",
        "block_perimeter_plus_vpn_ipv4.txt",
        "challenge_tag_all_ipv4.txt",
        "allow_trusted_all_ipv4.txt",
        "residential_proxies_top100k_ipv4.txt",
        "malware_consensus_ipv4.txt",
        "SHA256SUMS.txt",
    }
    skip_derived_v6 = {
        "block_high_confidence_ipv6.txt",
        "block_strict_perimeter_ipv6.txt",
        "block_perimeter_plus_scanners_ipv6.txt",
        "block_perimeter_plus_vpn_ipv6.txt",
        "challenge_tag_all_ipv6.txt",
        "allow_trusted_all_ipv6.txt",
        "dc_tier2_medium_questionable_top100k_ipv6.txt",
    }

    # Build integer interval unions for IPv4 (fast even with 449k residential IPs)
    probe_hard_names_v4 = {
        "dc_tier1_high_credibility.txt",
        "tor_exit_nodes_ipv4.txt",
        "good_bots_ipv4.txt",
        "ai_bots_ipv4.txt",
    }
    other_iv_v4: list[tuple[int, int]] = []
    vpn_iv_v4: list[tuple[int, int]] = []
    probe_hard_iv_v4: list[tuple[int, int]] = []
    for fname in sorted(os.listdir(lists_dir)):
        if not fname.endswith(".txt") or fname in skip_derived_v4:
            continue
        fpath = os.path.join(lists_dir, fname)
        if not os.path.isfile(fpath):
            continue
        nets = load_list_file(fpath)
        iv = _nets_to_iv(nets)
        if fname == "ultimate_vpn_ipv4.txt":
            vpn_iv_v4.extend(iv)
        else:
            other_iv_v4.extend(iv)
            if fname in probe_hard_names_v4:
                probe_hard_iv_v4.extend(iv)

    never_v4 = load_overrides("never_block.txt")
    never_v6 = load_overrides_v6("never_block.txt")
    base_excl_v4 = _nets_to_iv(list(BOGONS) + list(never_v4))
    prov_iv_v4 = _provenance_intervals(lists_dir, prov_v4)
    other_excl_iv_v4 = _merge_iv(other_iv_v4 + base_excl_v4)
    # "Already covered anywhere" = every other list + ultimate_vpn_ipv4 +
    # per-provider/per-source provenance ranges (containing CIDRs count).
    all_excl_iv_v4 = _merge_iv(other_excl_iv_v4 + vpn_iv_v4 + prov_iv_v4)
    # Probe-learned exports reflect every IP queued to feed ultimate_vpn_ipv4:
    # exclude ultimate_vpn_ipv4, its provenance ranges, and its actual hard
    # exclusions (bogons, never_block, Tier 1, Tor, Good/AI Bots) — NOT
    # dc_tier2/dc_tier3 VPS ranges (e.g. TunnelBear exits on Zenlayer/DO/Linode).
    probe_hard_only_iv_v4 = _merge_iv(base_excl_v4 + probe_hard_iv_v4)
    probe_excl_iv_v4 = _merge_iv(probe_hard_only_iv_v4 + vpn_iv_v4 + prov_iv_v4)

    # Build integer interval unions for IPv6 (including ultimate_vpn_ipv6)
    probe_hard_names_v6 = {
        "dc_tier1_high_credibility_ipv6.txt",
        "tor_exit_nodes_ipv6.txt",
        "good_bots_ipv6.txt",
        "ai_bots_ipv6.txt",
    }
    v6_dir = os.path.join(lists_dir, "ipv6")
    other_iv_v6: list[tuple[int, int]] = []
    vpn_iv_v6: list[tuple[int, int]] = []
    probe_hard_iv_v6: list[tuple[int, int]] = []
    if os.path.isdir(v6_dir):
        for fname in sorted(os.listdir(v6_dir)):
            if not fname.endswith(".txt") or fname in skip_derived_v6:
                continue
            fpath = os.path.join(v6_dir, fname)
            if not os.path.isfile(fpath):
                continue
            iv6 = _nets_to_iv(_load_v6_list(fpath))
            if fname == "ultimate_vpn_ipv6.txt":
                vpn_iv_v6.extend(iv6)
            else:
                other_iv_v6.extend(iv6)
                if fname in probe_hard_names_v6:
                    probe_hard_iv_v6.extend(iv6)
    base_excl_v6 = _nets_to_iv(list(BOGONS_V6) + list(never_v6))
    prov_iv_v6 = _provenance_intervals(lists_dir, prov_v6, is_v6=True)
    other_excl_iv_v6 = _merge_iv(other_iv_v6 + base_excl_v6)
    all_excl_iv_v6 = _merge_iv(other_excl_iv_v6 + vpn_iv_v6 + prov_iv_v6)
    probe_hard_only_iv_v6 = _merge_iv(base_excl_v6 + probe_hard_iv_v6)
    probe_excl_iv_v6 = _merge_iv(probe_hard_only_iv_v6 + vpn_iv_v6 + prov_iv_v6)

    # Tier A & B IPv4 novel (strictly NOT in ultimate_vpn_ipv4 or ANY other list)
    cand_v4 = os.path.join(report_dir, "vpn_tier_exclusive_v4.json") if report_dir else os.path.join(lists_dir, "vpn_tier_exclusive_v4.json")
    ex_v4 = _load_json(cand_v4)
    if ex_v4 and isinstance(ex_v4.get("tier_a"), list) and isinstance(ex_v4.get("tier_b"), list):
        ta_v4_raw = [ipaddress.IPv4Network(c, strict=False) for c in ex_v4["tier_a"]]
        tb_v4_raw = [ipaddress.IPv4Network(c, strict=False) for c in ex_v4["tier_b"]]
    else:
        ta_v4_raw = []
        tb_v4_raw = []
        for prov, cidrs in (prov_v4.get("providers") or {}).items():
            target = tb_v4_raw if prov in TIER_B_PROVIDERS_V4 else ta_v4_raw
            for c in cidrs:
                try:
                    target.append(ipaddress.IPv4Network(c, strict=False))
                except ValueError:
                    pass
    ta_v4_final = _subtract_nets_by_iv(ta_v4_raw, all_excl_iv_v4)
    tb_v4_final = _subtract_nets_by_iv(tb_v4_raw, all_excl_iv_v4)
    # Truly net-new live rotating-DNS + sticky-cache IPs: subtract coverage
    # from EVERY other list, ultimate_vpn_ipv4, and provider/source
    # provenance ranges — an IP inside a containing CIDR anywhere (e.g.
    # 5.254.106.12 inside Live_PureVPN's 5.254.106.12/30) is not net-new
    # (Joel, Dec 31, 2026). Survivors feed ultimate_vpn_ipv4 next run via
    # the sticky cache and then drop out of this export once merged.
    curated_raw_v4: list[ipaddress.IPv4Network] = []
    if ex_v4 and isinstance(ex_v4.get("curated_live_new"), list):
        curated_raw_v4 = [ipaddress.IPv4Network(c, strict=False) for c in ex_v4["curated_live_new"]]
    elif ex_v4 and isinstance(ex_v4.get("tier_b"), list):
        curated_raw_v4 = list(tb_v4_raw)
    if probe_learned_v4_nets:
        curated_raw_v4.extend(probe_learned_v4_nets)
    curated_live_new_v4 = _subtract_nets_by_iv(curated_raw_v4, all_excl_iv_v4) if curated_raw_v4 else []
    basis_v4 = "novel_not_in_any_list"
    note_v4 = "Strictly absent from ultimate_vpn_ipv4 and ALL existing lists (0 when already merged into ultimate_vpn_ipv4)."

    # Tier C IPv4 neighbor IPs inside dense /24 clusters minus ALL published lists
    ded_c_nets: list[ipaddress.IPv4Network] = []
    shr_c_nets: list[ipaddress.IPv4Network] = []
    for row in tier_c.get("ipv4_candidates") or []:
        try:
            cnet = ipaddress.IPv4Network(row["cidr"], strict=False)
        except Exception:
            continue
        if row.get("classification") == "dedicated_vpn":
            ded_c_nets.append(cnet)
        else:
            shr_c_nets.append(cnet)
    tc_ded_v4 = _subtract_nets_by_iv(ded_c_nets, all_excl_iv_v4) if ded_c_nets else []
    tc_shr_v4 = _subtract_nets_by_iv(shr_c_nets, all_excl_iv_v4) if shr_c_nets else []

    # Tier A & B IPv6 novel (strictly NOT in ultimate_vpn_ipv6 or ANY other list)
    cand_v6 = os.path.join(report_dir, "vpn_tier_exclusive_v6.json") if report_dir else os.path.join(lists_dir, "vpn_tier_exclusive_v6.json")
    ex_v6 = _load_json(cand_v6)
    if ex_v6 and isinstance(ex_v6.get("tier_a"), list) and isinstance(ex_v6.get("tier_b"), list):
        ta_v6_raw = [ipaddress.IPv6Network(c, strict=False) for c in ex_v6["tier_a"]]
        tb_v6_raw = [ipaddress.IPv6Network(c, strict=False) for c in ex_v6["tier_b"]]
    else:
        ta_v6_raw = []
        tb_v6_raw = []
        for prov, cidrs in (prov_v6.get("providers") or {}).items():
            target = tb_v6_raw if prov in TIER_B_PROVIDERS_V6 else ta_v6_raw
            for c in cidrs:
                try:
                    target.append(ipaddress.IPv6Network(c, strict=False))
                except ValueError:
                    pass
    ta_v6_final = _subtract_nets_by_iv(ta_v6_raw, all_excl_iv_v6, is_v6=True)
    tb_v6_final = _subtract_nets_by_iv(tb_v6_raw, all_excl_iv_v6, is_v6=True)
    # Truly net-new IPv6 exits: same containing-range rule as IPv4 above.
    curated_raw_v6: list[ipaddress.IPv6Network] = []
    if ex_v6 and isinstance(ex_v6.get("curated_live_new"), list):
        curated_raw_v6 = [ipaddress.IPv6Network(c, strict=False) for c in ex_v6["curated_live_new"]]
    elif ex_v6 and isinstance(ex_v6.get("tier_b"), list):
        curated_raw_v6 = list(tb_v6_raw)
    if probe_learned_v6_nets:
        curated_raw_v6.extend(probe_learned_v6_nets)
    curated_live_new_v6 = _subtract_nets_by_iv(curated_raw_v6, all_excl_iv_v6, is_v6=True) if curated_raw_v6 else []
    basis_v6 = "novel_not_in_any_list"
    note_v6 = "Strictly absent from ultimate_vpn_ipv6 and ALL existing IPv6 lists (0 when already merged into ultimate_vpn_ipv6)."

    def _preserve_existing_export(
        filename: str,
        *,
        key: str,
        label: str,
        family: str,
        basis: str,
        note: str,
    ) -> dict | None:
        path = os.path.join(out_dir, filename)
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            return None
        existing_nets = _load_v6_list(path) if family == "ipv6" else load_list_file(path)
        if not existing_nets:
            return None
        # Even the preserve-existing fallback obeys the containing-range
        # rule: rewrite the file minus anything already covered anywhere.
        excl = all_excl_iv_v6 if family == "ipv6" else all_excl_iv_v4
        filtered = _subtract_nets_by_iv(existing_nets, excl, is_v6=(family == "ipv6"))
        if sum(n.num_addresses for n in filtered) != sum(n.num_addresses for n in existing_nets):
            atomic_write_list(path, filtered, bare_host=True)
            existing_nets = filtered
        print(
            f"[VPN-INTEL] [WARN] Staging vpn_tier_exclusive file missing; preserving existing {filename} ({len(existing_nets)} entries).",
            file=sys.stderr,
        )
        return {
            "key": key,
            "label": label,
            "family": family,
            "file": f"lists/vpn_intel/{filename}",
            "entries": len(existing_nets),
            "ips": sum(n.num_addresses for n in existing_nets) if family == "ipv4" else None,
            "size_bytes": os.path.getsize(path),
            "sha256": sha256_file(path),
            "basis": basis,
            "note": note,
        }

    # Tier C IPv6 candidate /48 clusters carved cleanly against ALL existing IPv6 lists
    tc_v6_rows = sorted(
        tier_c.get("ipv6_candidates") or [],
        key=lambda r: (0 if r.get("classification") == "dedicated_vpn" else 1, -int(r.get("observed_entries") or 0)),
    )
    tc_v6_nets: list[ipaddress.IPv6Network] = []
    for row in tc_v6_rows:
        try:
            tc_v6_nets.append(ipaddress.IPv6Network(row["cidr"], strict=False))
        except Exception:
            continue
    tc_v6_final = _subtract_nets_by_iv(tc_v6_nets, all_excl_iv_v6, is_v6=True) if tc_v6_nets else []

    # Probe-learned full cache exports contain every IP currently held in the
    # 14d sticky cache (hard-exclusion guarded only), matching the count shown
    # under Probe_Learned / Probe_Learned_v6 in Source Health.
    probe_learned_all_v4_final = (
        _subtract_nets_by_iv(list(probe_learned_v4_nets), probe_hard_only_iv_v4)
        if probe_learned_v4_nets
        else []
    )
    probe_learned_all_v6_final = (
        _subtract_nets_by_iv(list(probe_learned_v6_nets), probe_hard_only_iv_v6, is_v6=True)
        if probe_learned_v6_nets
        else []
    )
    # Probe-learned delta exports reflect only IPs queued to feed ultimate_vpn_*
    # on the next build: exclude ultimate_vpn_*, its provenance ranges, and its
    # actual hard exclusions (bogons, never_block, Tier 1, Tor, Good/AI Bots),
    # while keeping VPS-hosted exits that overlap dc_tier2/dc_tier3.
    probe_learned_v4_final = (
        _subtract_nets_by_iv(list(probe_learned_v4_nets), probe_excl_iv_v4)
        if probe_learned_v4_nets
        else []
    )
    probe_learned_v6_final = (
        _subtract_nets_by_iv(list(probe_learned_v6_nets), probe_excl_iv_v6, is_v6=True)
        if probe_learned_v6_nets
        else []
    )

    curated_v4_meta = (
        None
        if ex_v4
        else _preserve_existing_export(
            "curated_live_new_ipv4.txt",
            key="curated_live_new_ipv4",
            label="Curated Live Net-New (IPv4)",
            family="ipv4",
            basis="net_new_feeds_ultimate_vpn",
            note="Net-new rotating-DNS + 14d sticky-cache VPN exits not in X4BNet, az0, Gluetun, Tier A APIs, or any non-VPN list. Feeds into ultimate_vpn_ipv4.txt.",
        )
    )
    curated_v6_meta = (
        None
        if ex_v6
        else _preserve_existing_export(
            "curated_live_new_ipv6.txt",
            key="curated_live_new_ipv6",
            label="Curated Live Net-New (IPv6)",
            family="ipv6",
            basis="net_new_feeds_ultimate_vpn_v6",
            note="Net-new rotating-DNS + 14d sticky-cache IPv6 VPN exits not in X4BNet_vpn_v6, Tier A APIs, or any non-VPN IPv6 list. Feeds into ultimate_vpn_ipv6.txt.",
        )
    )

    return [
        curated_v4_meta
        or _write_export(
            out_dir,
            "curated_live_new_ipv4.txt",
            curated_live_new_v4,
            key="curated_live_new_ipv4",
            label="Curated Live Net-New (IPv4)",
            family="ipv4",
            basis="net_new_feeds_ultimate_vpn",
            note="Net-new rotating-DNS + 14d sticky-cache VPN exits not in X4BNet, az0, Gluetun, Tier A APIs, or any non-VPN list. Feeds into ultimate_vpn_ipv4.txt.",
        ),
        curated_v6_meta
        or _write_export(
            out_dir,
            "curated_live_new_ipv6.txt",
            curated_live_new_v6,
            key="curated_live_new_ipv6",
            label="Curated Live Net-New (IPv6)",
            family="ipv6",
            basis="net_new_feeds_ultimate_vpn_v6",
            note="Net-new rotating-DNS + 14d sticky-cache IPv6 VPN exits not in X4BNet_vpn_v6, Tier A APIs, or any non-VPN IPv6 list. Feeds into ultimate_vpn_ipv6.txt.",
        ),
        _write_export(
            out_dir,
            "probe_learned_all_ipv4.txt",
            probe_learned_all_v4_final,
            key="probe_learned_all_ipv4",
            label="Probe-Learned Full Cache (IPv4)",
            family="ipv4",
            basis="probe_learned_full_cache",
            note="All IPv4 VPN exits currently retained in the Probe_Learned 14d sticky cache (hard-exclusion guarded; includes IPs already merged into ultimate_vpn_ipv4.txt).",
        ),
        _write_export(
            out_dir,
            "probe_learned_all_ipv6.txt",
            probe_learned_all_v6_final,
            key="probe_learned_all_ipv6",
            label="Probe-Learned Full Cache (IPv6)",
            family="ipv6",
            basis="probe_learned_full_cache",
            note="All IPv6 VPN exits currently retained in the Probe_Learned_v6 14d sticky cache (hard-exclusion guarded; includes IPs already merged into ultimate_vpn_ipv6.txt).",
        ),
        _write_export(
            out_dir,
            "probe_learned_ipv4.txt",
            probe_learned_v4_final,
            key="probe_learned_ipv4",
            label="Probe-Learned Pending Delta (IPv4)",
            family="ipv4",
            basis="probe_learned_feeds_ultimate_vpn",
            note="Unmerged IPv4 VPN exits queued for the next ultimate_vpn_ipv4.txt build (14d TTL, hard-exclusion guarded). Already-merged cache entries live in ultimate_vpn_ipv4.txt and probe_learned_all_ipv4.txt.",
        ),
        _write_export(
            out_dir,
            "probe_learned_ipv6.txt",
            probe_learned_v6_final,
            key="probe_learned_ipv6",
            label="Probe-Learned Pending Delta (IPv6)",
            family="ipv6",
            basis="probe_learned_feeds_ultimate_vpn",
            note="Unmerged IPv6 VPN exits queued for the next ultimate_vpn_ipv6.txt build (14d TTL, hard-exclusion guarded). Already-merged cache entries live in ultimate_vpn_ipv6.txt and probe_learned_all_ipv6.txt.",
        ),
        _write_export(
            out_dir,
            "tier_a_exclusive_ipv4.txt",
            ta_v4_final,
            key="tier_a_exclusive_ipv4",
            label="Tier A Unmerged New (IPv4)",
            family="ipv4",
            basis=basis_v4,
            note=f"Official API / config exits. {note_v4}",
        ),
        _write_export(
            out_dir,
            "tier_b_exclusive_ipv4.txt",
            tb_v4_final,
            key="tier_b_exclusive_ipv4",
            label="Tier B Unmerged New (IPv4)",
            family="ipv4",
            basis=basis_v4,
            note=f"Rotating DNS + sticky 14d cache exits. {note_v4}",
        ),
        _write_export(
            out_dir,
            "tier_c_dedicated_ipv4.txt",
            tc_ded_v4,
            key="tier_c_dedicated_ipv4",
            label="Tier C Dedicated Neighbors (IPv4)",
            family="ipv4",
            basis="novel_unlisted_neighbors",
            note="Unlisted neighbor IPs in dedicated-VPN /24 clusters — strictly absent from ultimate_vpn_ipv4 and ALL existing lists.",
        ),
        _write_export(
            out_dir,
            "tier_c_shared_ipv4.txt",
            tc_shr_v4,
            key="tier_c_shared_ipv4",
            label="Tier C Shared-Hosting Neighbors (IPv4)",
            family="ipv4",
            basis="novel_unlisted_neighbors_high_risk",
            note="Review only — high collateral risk. Unlisted neighbor IPs in shared-hosting /24 clusters, absent from ALL existing lists.",
        ),
        _write_export(
            out_dir,
            "tier_a_exclusive_ipv6.txt",
            ta_v6_final,
            key="tier_a_exclusive_ipv6",
            label="Tier A Unmerged New (IPv6)",
            family="ipv6",
            basis=basis_v6,
            note=f"Official API / config IPv6 exits. {note_v6}",
        ),
        _write_export(
            out_dir,
            "tier_b_exclusive_ipv6.txt",
            tb_v6_final,
            key="tier_b_exclusive_ipv6",
            label="Tier B Unmerged New (IPv6)",
            family="ipv6",
            basis=basis_v6,
            note=f"Rotating DNS + sticky 14d cache IPv6 exits. {note_v6}",
        ),
        _write_export(
            out_dir,
            "tier_c_clusters_ipv6.txt",
            tc_v6_final,
            key="tier_c_clusters_ipv6",
            label="Tier C Carved Cluster Ranges (IPv6)",
            family="ipv6",
            basis="novel_unlisted_clusters",
            note="Review only — uncovered sub-prefixes inside Tier C /48 clusters, strictly disjoint from ultimate_vpn_ipv6 and ALL existing IPv6 lists.",
        ),
    ]


def apply_probe_learned_to_cache(
    merged_cache: dict,
    learned_doc: dict | None,
    *,
    today=None,
    ttl_days: int = DEFAULT_TTL_DAYS,
) -> dict:
    """Merge newly missed VPN probe IPs into Probe_Learned / Probe_Learned_v6 and
    refresh last_seen for already-cached Probe_Learned IPs still seen as hits."""
    doc = learned_doc if isinstance(learned_doc, dict) else {}
    learned_v4_strs = {ip for ip in (doc.get("ipv4") or []) if isinstance(ip, str) and ":" not in ip}
    learned_v6_strs = {ip for ip in (doc.get("ipv6") or []) if isinstance(ip, str) and ":" in ip}
    seen_v4_strs = {ip for ip in (doc.get("seen_ipv4") or []) if isinstance(ip, str) and ":" not in ip}
    seen_v6_strs = {ip for ip in (doc.get("seen_ipv6") or []) if isinstance(ip, str) and ":" in ip}

    existing_v4 = set(((merged_cache.get("ipv4") or {}).get("Probe_Learned") or {}).keys())
    existing_v6 = set(((merged_cache.get("ipv6") or {}).get("Probe_Learned_v6") or {}).keys())

    # Only refresh last_seen for IPs already tracked in Probe_Learned (never flood with all VPN hits).
    refreshed_v4_strs = (seen_v4_strs & existing_v4) - learned_v4_strs
    refreshed_v6_strs = (seen_v6_strs & existing_v6) - learned_v6_strs

    to_update_v4: list[ipaddress.IPv4Network] = []
    for ip_s in sorted(learned_v4_strs | refreshed_v4_strs):
        try:
            to_update_v4.append(ipaddress.IPv4Network(f"{ip_s}/32"))
        except ValueError:
            pass
    to_update_v6: list[ipaddress.IPv6Network] = []
    for ip_s in sorted(learned_v6_strs | refreshed_v6_strs):
        try:
            to_update_v6.append(ipaddress.IPv6Network(f"{ip_s}/128"))
        except ValueError:
            pass

    ip_provs_v4 = doc.get("ip_providers_v4") if isinstance(doc.get("ip_providers_v4"), dict) else {}
    ip_provs_v6 = doc.get("ip_providers_v6") if isinstance(doc.get("ip_providers_v6"), dict) else {}

    if to_update_v4 or (existing_v4 and (existing_v4 & set(ip_provs_v4))):
        excl_v4 = list(BOGONS) + list(NEVER_BLOCK_STATIC) + list(load_overrides("never_block.txt"))
        existing_pl_v4 = (merged_cache.get("ipv4") or {}).get("Probe_Learned") or {}
        upd_v4, _m_v4, _s_v4 = update_rotating_source_cache(
            {"Probe_Learned": existing_pl_v4},
            {"Probe_Learned": to_update_v4},
            family="ipv4",
            today=today,
            ttl_days=ttl_days,
            exclude_nets=excl_v4,
            providers_by_ip={"Probe_Learned": ip_provs_v4} if ip_provs_v4 else None,
        )
        merged_cache.setdefault("ipv4", {})["Probe_Learned"] = upd_v4["Probe_Learned"]
    if to_update_v6 or (existing_v6 and (existing_v6 & set(ip_provs_v6))):
        excl_v6 = list(BOGONS_V6) + list(CORE_DNS_V6) + list(load_overrides_v6("never_block.txt"))
        existing_pl_v6 = (merged_cache.get("ipv6") or {}).get("Probe_Learned_v6") or {}
        upd_v6, _m_v6, _s_v6 = update_rotating_source_cache(
            {"Probe_Learned_v6": existing_pl_v6},
            {"Probe_Learned_v6": to_update_v6},
            family="ipv6",
            today=today,
            ttl_days=ttl_days,
            exclude_nets=excl_v6,
            providers_by_ip={"Probe_Learned_v6": ip_provs_v6} if ip_provs_v6 else None,
        )
        merged_cache.setdefault("ipv6", {})["Probe_Learned_v6"] = upd_v6["Probe_Learned_v6"]

    return {
        "new_v4_this_run": len(learned_v4_strs),
        "new_v6_this_run": len(learned_v6_strs),
        "refreshed_v4_this_run": len(refreshed_v4_strs),
        "refreshed_v6_this_run": len(refreshed_v6_strs),
        "by_provider": doc.get("by_provider") if isinstance(doc.get("by_provider"), dict) else {},
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Merge sticky VPN cache and emit lists/vpn_intelligence.json")
    ap.add_argument("--lists-dir", default="lists")
    ap.add_argument("--report-dir", default="")
    ap.add_argument("--dbip-dir", default=os.path.join(repo_root(), ".dbip-cache"))
    ap.add_argument("--offline", action="store_true", help="Do not download DB-IP Lite dataset")
    args = ap.parse_args()

    lists_dir = os.path.abspath(args.lists_dir)
    cache_path = os.path.join(lists_dir, "vpn_observed_cache.json")
    v4_part = os.path.join(args.report_dir, "vpn_observed_cache_v4.json") if args.report_dir else os.path.join(lists_dir, "vpn_observed_cache_v4.json")
    v6_part = os.path.join(args.report_dir, "vpn_observed_cache_v6.json") if args.report_dir else os.path.join(lists_dir, "vpn_observed_cache_v6.json")

    merged_cache = merge_vpn_cache_files(cache_path, v4_part, v6_part, ttl_days=DEFAULT_TTL_DAYS)
    learned_path = os.path.join(args.report_dir, "vpn_probe_learned.json") if args.report_dir else os.path.join(lists_dir, "vpn_probe_learned.json")
    learned_doc = _load_json(learned_path)
    pl_stats = apply_probe_learned_to_cache(merged_cache, learned_doc, ttl_days=DEFAULT_TTL_DAYS)
    save_vpn_cache(cache_path, merged_cache)
    pl_v4_cached_nets = []
    for ip_s in (merged_cache.get("ipv4") or {}).get("Probe_Learned") or {}:
        try:
            pl_v4_cached_nets.append(ipaddress.IPv4Network(f"{ip_s}/32"))
        except ValueError:
            pass
    pl_v6_cached_nets = []
    for ip_s in (merged_cache.get("ipv6") or {}).get("Probe_Learned_v6") or {}:
        try:
            pl_v6_cached_nets.append(ipaddress.IPv6Network(f"{ip_s}/128"))
        except ValueError:
            pass
    probe_learned_info = {
        **pl_stats,
        "cached_v4": len(pl_v4_cached_nets),
        "cached_v6": len(pl_v6_cached_nets),
    }

    manifest = _load_json(os.path.join(lists_dir, "manifest.json"))
    prov_v4 = _load_json(os.path.join(lists_dir, "provenance", "ultimate_vpn_ipv4_providers.json"))
    prov_v6 = _load_json(os.path.join(lists_dir, "provenance", "ultimate_vpn_ipv6_providers.json"))

    tables: DbipTables | None = None
    dbip_vintage = ""
    try:
        ds_dir = os.path.abspath(args.dbip_dir)
        meta = ensure_dataset(ds_dir, offline=args.offline)
        tables = DbipTables(ds_dir)
        dbip_vintage = str(meta.get("vintage") or "")
    except Exception as e:
        print(f"[VPN-INTEL] [WARN] DB-IP Lite unavailable, skipping ASN classification: {e}", file=sys.stderr)

    today = datetime.now(timezone.utc).date()
    asn_breakdown, tier_c = _analyze_provider_asns_and_clusters(prov_v4, prov_v6, tables)
    exports = _build_exclusive_exports(
        lists_dir,
        args.report_dir,
        prov_v4,
        prov_v6,
        tier_c,
        probe_learned_v4_nets=pl_v4_cached_nets,
        probe_learned_v6_nets=pl_v6_cached_nets,
    )
    doc = {
        "schema_version": 2,
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "dbip_vintage": dbip_vintage,
        "confidence_tiers": _summarize_confidence_tiers(manifest),
        "sticky_cache": {
            "ttl_days": int(merged_cache.get("ttl_days") or DEFAULT_TTL_DAYS),
            "ipv4": _summarize_cache_section(merged_cache.get("ipv4") or {}, today),
            "ipv6": _summarize_cache_section(merged_cache.get("ipv6") or {}, today),
        },
        "probe_learned": probe_learned_info,
        "asn_classification": asn_breakdown,
        "tier_c_candidates": tier_c,
        "exports": exports,
        "provider_gap_matrix": _build_provider_gap_matrix(manifest),
    }

    out_path = os.path.join(lists_dir, "vpn_intelligence.json")
    tmp = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    os.replace(tmp, out_path)
    total_exp_kb = sum(e["size_bytes"] for e in exports) / 1024
    print(
        f"[VPN-INTEL] Wrote {out_path} ({os.path.getsize(out_path) / 1024:.1f} KB) + "
        f"{len(exports)} lists in lists/vpn_intel/ ({total_exp_kb:.1f} KB) | "
        f"cache v4={doc['sticky_cache']['ipv4']['total_cached_ips']}, "
        f"v6={doc['sticky_cache']['ipv6']['total_cached_ips']}, "
        f"providers={len(doc['provider_gap_matrix'])}, "
        f"dbip={'yes' if tables else 'no'}"
    )


if __name__ == "__main__":
    main()
