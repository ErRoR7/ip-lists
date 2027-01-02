#!/usr/bin/env python3
"""
scripts/analyze_residential_proxies.py
Generates compact, auditable analytics for lists/residential_proxies_ipv4.txt:

  1. Churn & persistence decay curve (1d / 3d / 7d / 14d) using a deterministic
     consistent-hash cohort sample (~1%, ~4,500 IPs) stored as compact
     [ip_int, bitmask] pairs in lists/residential_cohort.json.
  2. Dense /24 & mobile/CGNAT risk flagging (gateway-risk /24s with >=20 hits,
     prefix distribution, unique /16s & /24s, mobile-carrier /16s).
  3. Cross-list overlap & datacenter leak check against all major IPv4 lists.
  4. ISP vs. mobile vs. hosting vs. edu/gov/enterprise classification via
     DB-IP Lite ASN organization names.
  5. Feed-by-feed unique contribution, pairwise overlap, threat-corroboration
     rate, and hosting-noise precision proxy across Avastel, Monosans,
     IPLocate, and Proxifly.

Writes lists/residential_analysis.json (and updates lists/residential_cohort.json).
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.dbip import DbipTables, ensure_dataset
from lib.iputils import IntervalIndex, load_list_file, overlap_count, repo_root

# Deterministic ~1% cohort selection (655 / 65536 = 0.999%) -> ~4,500 IPs, ~65 KB bitmask file.
COHORT_HASH_THRESHOLD = 655
MAX_COHORT_SNAPSHOTS = 14
DENSE_24_THRESHOLD = 20

MOBILE_RE = re.compile(
    r"\b(mobile|wireless|cellular|telecom\s*mobile|vodafone|t-?mobile|verizon\s*wireless|"
    r"at&t\s*mobility|jio|airtel|orange\s*mobile|telefonica\s*moviles|tim\s*brasil|"
    r"telcel|claro\s*movil|mtn|sprint|rogers\s*wireless|bell\s*mobility|"
    r"softbank\s*mobile|ntt\s*docomo|kddi|sk\s*telecom|kt\s*corp|china\s*mobile|"
    r"turkcell|avea|o2\b|three\b|ee\s*limited|megafon|beeline|mts\s*pjsc|tele2)\b",
    re.IGNORECASE,
)

HOSTING_RE = re.compile(
    r"\b(hosting|datacenter|data\s*center|cloud|vps|server|colocation|colo|dedicated|"
    r"digitalocean|hetzner|ovh|linode|vultr|choopa|m247|datacamp|leaseweb|contabo|"
    r"oracle|amazon|aws|google|microsoft|azure|cloudflare|akamai|fastly|alibaba|aliyun|"
    r"tencent|huawei\s*cloud|scaleway|upcloud|kamatera|zenlayer|psychz|quadranet|"
    r"rackspace|softlayer|ibm|hostroyale|limestone|performive|frantech|buyvm|cdn77|"
    r"packethub|hostwinds|namecheap|ionos|strato|aruba|gcore|netcup|serverius|"
    r"clouvider|serv\.host|3xk|tzulo|mullvad|stark|"
    r"stark\s*industries|aeza|hosting\s*solutions|web\s*services)\b",
    re.IGNORECASE,
)

EDU_GOV_RE = re.compile(
    r"\b(university|college|school|education|academic|institute|research|hospital|"
    r"medical|government|ministry|federal|municipal|city\s*of|state\s*of|department\s*of|"
    r"defense|military|police|library|museum|bank|financial|insurance)\b",
    re.IGNORECASE,
)

BROADBAND_RE = re.compile(
    r"\b(telecom|telekom|communications|broadband|cable|fiber|fibre|isp|internet|"
    r"comcast|charter|spectrum|cox|verizon|at&t|centurylink|lumen|frontier|mediacom|"
    r"rostelecom|claro|vivo|oi\b|net\s*servicos|vnpt|fpt|viettel|telstra|bt\b|virgin\s*media|"
    r"sky\b|talktalk|free\s*sas|bouygues|sfr|swisscom|kpn|ziggo|telia|telenor|"
    r"proximus|rogers|shaw|telus|bell\s*canada|maroc\s*telecom|te-?as|telecom\s*algeria|"
    r"turk\s*telekom|superonline|indihome|telkom\s*indonesia|ptcl|airtel|bsnl|hathway|"
    r"act\s*fibernet|netcologne|vodafone\s*kabel|unitymedia|deutsche\s*telekom|ntt|kddi|"
    r"china\s*telecom|china\s*unicom|korea\s*telecom|pccw|singtel|starhub|pldt|globe)\b",
    re.IGNORECASE,
)

CROSS_LIST_TARGETS = [
    ("malware_threats_ipv4", "block"),
    ("malware_consensus_ipv4", "block"),
    ("bad_bots_ipv4", "block"),
    ("internet_scanners_ipv4", "tag"),
    ("tor_exit_nodes_ipv4", "block"),
    ("ultimate_vpn_ipv4", "vpn"),
    ("dc_tier1_high_credibility", "tier1"),
    ("dc_tier2_medium_questionable", "tier2"),
    ("dc_tier3_low_reputability", "tier3"),
    ("unannounced_ranges_ipv4", "tier3"),
    ("good_bots_ipv4", "allow"),
    ("ai_bots_ipv4", "allow"),
    ("icloud_private_relay_ipv4", "vpn"),
    ("cloudflare_warp_egress_ipv4", "vpn"),
]


def classify_asn_org(org: str) -> str:
    """Classify an ASN organization string into broadband_isp, mobile, hosting,
    edu_gov_enterprise, other (recognized ASN not matching any heuristic), or
    unmatched (empty/missing ASN org)."""
    if not org:
        return "unmatched"
    if HOSTING_RE.search(org):
        return "hosting"
    if MOBILE_RE.search(org):
        return "mobile"
    if EDU_GOV_RE.search(org):
        return "edu_gov_enterprise"
    if BROADBAND_RE.search(org):
        return "broadband_isp"
    return "other"


def _in_cohort(ip_int: int) -> bool:
    digest = hashlib.blake2b(ip_int.to_bytes(4, "big"), digest_size=2).digest()
    return int.from_bytes(digest, "big") < COHORT_HASH_THRESHOLD


def _iter_ipv4_ints(nets: list[ipaddress.IPv4Network]):
    for n in nets:
        start = int(n.network_address)
        for i in range(n.num_addresses):
            yield start + i


def _parse_run_utc(ts: str) -> datetime | None:
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
    except Exception:
        return None


def update_cohort_and_compute_churn(
    cohort_path: str,
    res_nets: list[ipaddress.IPv4Network],
    run_utc: str,
    *,
    write_cohort: bool = True,
    manifest_res_meta: dict | None = None,
) -> dict:
    """Update the consistent-hash cohort bitmask table and compute 1d/3d/7d/14d retention."""
    cur_sample: set[int] = set()
    for ip_int in _iter_ipv4_ints(res_nets):
        if _in_cohort(ip_int):
            cur_sample.add(ip_int)

    prev_doc: dict = {}
    if os.path.exists(cohort_path):
        try:
            with open(cohort_path, encoding="utf-8") as f:
                prev_doc = json.load(f)
        except Exception:
            prev_doc = {}

    run_utcs: list[str] = list(prev_doc.get("run_utcs") or [])
    ip_masks: dict[int, int] = {int(ip): int(mask) for ip, mask in (prev_doc.get("bitmasks") or [])}

    # Avoid duplicating the same calendar day (UTC) so snapshots span ~14 distinct days.
    day_key = run_utc[:10]
    same_day = bool(run_utcs) and run_utcs[-1][:10] == day_key
    if same_day:
        # Merge into the most recent bit position (bit 0)
        for ip in cur_sample:
            ip_masks[ip] = ip_masks.get(ip, 0) | 1
        run_utcs[-1] = run_utc
    else:
        run_utcs.append(run_utc)
        keep_mask = (1 << MAX_COHORT_SNAPSHOTS) - 1
        new_masks: dict[int, int] = {}
        for ip, m in ip_masks.items():
            shifted = (m << 1) & keep_mask
            if shifted:
                new_masks[ip] = shifted
        for ip in cur_sample:
            new_masks[ip] = new_masks.get(ip, 0) | 1
        ip_masks = new_masks
        if len(run_utcs) > MAX_COHORT_SNAPSHOTS:
            run_utcs = run_utcs[-MAX_COHORT_SNAPSHOTS:]

    if write_cohort:
        os.makedirs(os.path.dirname(os.path.abspath(cohort_path)), exist_ok=True)
        out_doc = {
            "schema_version": 1,
            "sample_rate_pct": round(COHORT_HASH_THRESHOLD / 65536 * 100, 2),
            "run_utcs": run_utcs,
            "bitmasks": [[ip, m] for ip, m in sorted(ip_masks.items())],
        }
        tmp = f"{cohort_path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(out_doc, f, separators=(",", ":"))
        os.replace(tmp, cohort_path)

    # Compute exact retention decay against snapshot 0 (oldest available <= target age).
    now_dt = _parse_run_utc(run_utc)
    horizons: list[dict] = []
    n_snaps = len(run_utcs)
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
        cohort_size = sum(1 for m in ip_masks.values() if m & bit_flag)
        retained = sum(1 for m in ip_masks.values() if (m & bit_flag) and (m & 1))
        ret_pct = round(retained / cohort_size * 100, 1) if cohort_size else None
        horizons.append({
            "days": days,
            "available": True,
            "retention_pct": ret_pct,
            "cohort_size": cohort_size,
            "retained": retained,
            "age_days": best_age,
        })

    return {
        "cohort_sample_size": len(cur_sample),
        "cohort_sample_rate_pct": round(COHORT_HASH_THRESHOLD / 65536 * 100, 2),
        "snapshots_collected": len(run_utcs),
        "oldest_snapshot_utc": run_utcs[0] if run_utcs else run_utc,
        "latest_snapshot_utc": run_utcs[-1] if run_utcs else run_utc,
        "latest_added_entries": int((manifest_res_meta or {}).get("added_entries", 0)),
        "latest_removed_entries": int((manifest_res_meta or {}).get("removed_entries", 0)),
        "horizons": horizons,
    }


def compute_density_and_cgnat(
    res_nets: list[ipaddress.IPv4Network],
    tables: DbipTables | None,
) -> dict:
    """Compute prefix distribution, dense /24 gateway-risk clusters, and mobile/CGNAT /16 flags."""
    prefix_counts = Counter(n.prefixlen for n in res_nets)
    c24: Counter[int] = Counter()
    c16: Counter[int] = Counter()
    c24_asn: dict[int, Counter[tuple[int | None, str, str]]] = defaultdict(Counter)
    c16_asn: dict[int, Counter[tuple[int | None, str, str]]] = defaultdict(Counter)
    total_ips = 0
    for n in res_nets:
        s = int(n.network_address)
        cnt = n.num_addresses
        total_ips += cnt
        asn_info = tables.lookup_asn(4, s) if tables is not None else None
        cc_info = tables.lookup_country(4, s) if tables is not None else None
        meta = (
            asn_info[0] if asn_info else None,
            asn_info[1] if asn_info else "",
            cc_info if isinstance(cc_info, str) else "",
        )
        if n.prefixlen >= 24:
            k24 = s >> 8
            k16 = s >> 16
            c24[k24] += cnt
            c16[k16] += cnt
            c24_asn[k24][meta] += cnt
            c16_asn[k16][meta] += cnt
        else:
            for ip_int in range(s, s + cnt):
                k24 = ip_int >> 8
                k16 = ip_int >> 16
                c24[k24] += 1
                c16[k16] += 1
                c24_asn[k24][meta] += 1
                c16_asn[k16][meta] += 1

    dense_24_count = sum(1 for v in c24.values() if v >= DENSE_24_THRESHOLD)
    dense_24_ips = sum(v for v in c24.values() if v >= DENSE_24_THRESHOLD)

    def _dominant(counter_map: dict[int, Counter], key: int) -> tuple[int | None, str, str]:
        mc = counter_map.get(key)
        if not mc:
            return None, "", ""
        return mc.most_common(1)[0][0]

    top_24 = []
    for k, cnt in c24.most_common(15):
        net_int = k << 8
        cidr = f"{ipaddress.IPv4Address(net_int)}/24"
        asn, org, cc = _dominant(c24_asn, k)
        cls = classify_asn_org(org)
        top_24.append({
            "cidr": cidr,
            "ips": cnt,
            "gateway_risk": cnt >= DENSE_24_THRESHOLD,
            "cgnat_risk": cls == "mobile",
            "asn": asn,
            "org": org,
            "country": cc,
            "network_type": cls,
        })

    top_16 = []
    for k, cnt in c16.most_common(10):
        net_int = k << 16
        cidr = f"{ipaddress.IPv4Address(net_int)}/16"
        asn, org, cc = _dominant(c16_asn, k)
        cls = classify_asn_org(org)
        top_16.append({
            "cidr": cidr,
            "ips": cnt,
            "cgnat_risk": cls == "mobile",
            "asn": asn,
            "org": org,
            "country": cc,
            "network_type": cls,
        })

    return {
        "total_cidrs": len(res_nets),
        "total_ips": total_ips,
        "unique_24s": len(c24),
        "unique_16s": len(c16),
        "mean_ips_per_24": round(total_ips / len(c24), 2) if c24 else 0.0,
        "dense_24_threshold": DENSE_24_THRESHOLD,
        "dense_24_count": dense_24_count,
        "dense_24_ips": dense_24_ips,
        "dense_24_share_pct": round(dense_24_ips / total_ips * 100, 2) if total_ips else 0.0,
        "prefix_distribution": {f"/{p}": prefix_counts[p] for p in sorted(prefix_counts)},
        "top_24s": top_24,
        "top_16s": top_16,
    }


def compute_cross_list_overlap(
    res_nets: list[ipaddress.IPv4Network],
    lists_dir: str,
) -> list[dict]:
    total_ips = sum(n.num_addresses for n in res_nets)
    rows = []
    for name, role in CROSS_LIST_TARGETS:
        p = os.path.join(lists_dir, f"{name}.txt")
        if not os.path.exists(p):
            continue
        other = load_list_file(p)
        ov = overlap_count(res_nets, other) if other else 0
        rows.append({
            "list": name,
            "role": role,
            "overlap_ips": ov,
            "share_pct": round(ov / total_ips * 100, 3) if total_ips else 0.0,
        })
    return rows


def compute_asn_classification(
    res_nets: list[ipaddress.IPv4Network],
    tables: DbipTables | None,
) -> dict:
    if tables is None:
        return {"available": False, "categories": [], "hosting_ips": 0}
    total_ips = 0
    cat_ips: Counter[str] = Counter()
    cat_asns: dict[str, Counter[tuple[int, str]]] = defaultdict(Counter)

    for n in res_nets:
        net_int = int(n.network_address)
        cnt = n.num_addresses
        total_ips += cnt
        info = tables.lookup_asn(4, net_int)
        if not info:
            cat_ips["unmatched"] += cnt
            continue
        asn, org = info[0], info[1] or ""
        cls = classify_asn_org(org)
        cat_ips[cls] += cnt
        cat_asns[cls][(asn, org)] += cnt

    order = [
        ("broadband_isp", "Broadband / Consumer ISP"),
        ("mobile", "Mobile / Cellular Carrier (CGNAT Risk)"),
        ("hosting", "Hosting / Cloud / VPS (Noise Risk)"),
        ("edu_gov_enterprise", "Education / Gov / Enterprise"),
        ("other", "Other / Unclassified ASN"),
        ("unmatched", "Unannounced / Unmatched"),
    ]
    categories = []
    for key, label in order:
        ips = cat_ips.get(key, 0)
        top_ex = [
            {"asn": asn, "org": org, "ips": aips}
            for (asn, org), aips in cat_asns[key].most_common(5)
        ]
        categories.append({
            "key": key,
            "label": label,
            "ips": ips,
            "share_pct": round(ips / total_ips * 100, 2) if total_ips else 0.0,
            "top_asns": top_ex,
        })
    return {
        "available": True,
        "total_ips": total_ips,
        "hosting_ips": cat_ips.get("hosting", 0),
        "mobile_ips": cat_ips.get("mobile", 0),
        "categories": categories,
    }


def _load_feed_ip_sets(
    lists_dir: str,
    sources_json: str,
    fetch_feeds: bool,
) -> tuple[dict[str, set[int]], dict[str, int]]:
    per_source: dict[str, set[int]] = {}
    raw_counts: dict[str, int] = {}

    if sources_json and os.path.exists(sources_json):
        with open(sources_json, encoding="utf-8") as f:
            doc = json.load(f)
        for name, cidrs in (doc.get("sources") or {}).items():
            s: set[int] = set()
            for c in cidrs:
                try:
                    n = ipaddress.IPv4Network(c, strict=False)
                    start = int(n.network_address)
                    s.update(range(start, start + n.num_addresses))
                except ValueError:
                    pass
            per_source[name] = s
        raw_counts = dict(doc.get("raw_counts") or {})
        return per_source, raw_counts

    if fetch_feeds:
        from build_residential_proxy_list import HOSTING_ASN_REGEX, load_exclusion_index
        from lib.iputils import curl_get

        excl = load_exclusion_index(lists_dir)

        def _try(ip_s: str, target: set[int], org: str = "") -> bool:
            if ":" in ip_s:
                return False
            try:
                ip_int = int(ipaddress.IPv4Address(ip_s))
            except ValueError:
                return False
            if excl.contains_int(ip_int):
                return False
            if org and HOSTING_ASN_REGEX.search(org):
                return False
            target.add(ip_int)
            return True

        # Avastel
        try:
            txt = curl_get("https://raw.githubusercontent.com/antoinevastel/avastel-bot-ips-lists/master/avastel-proxy-bot-ips-1day.txt", timeout=90)
            s: set[int] = set()
            r_cnt = 0
            for line in txt.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("ip_address"):
                    continue
                parts = line.split(";", 1)
                r_cnt += 1
                _try(parts[0].strip(), s, parts[1].strip() if len(parts) > 1 else "")
            per_source["Avastel_1day_proxy_bots"] = s
            raw_counts["Avastel_1day_proxy_bots"] = r_cnt
        except Exception as e:
            print(f"[WARN] fetch Avastel failed: {e}", file=sys.stderr)

        # Monosans
        try:
            data = json.loads(curl_get("https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json", timeout=60))
            s = set()
            r_cnt = 0
            for row in data:
                org = (row.get("asn") or {}).get("autonomous_system_organization") or ""
                for key in ("exit_ip", "host"):
                    ip_s = row.get(key)
                    if ip_s:
                        r_cnt += 1
                        _try(ip_s, s, org)
            per_source["Monosans_hourly_proxies"] = s
            raw_counts["Monosans_hourly_proxies"] = r_cnt
        except Exception as e:
            print(f"[WARN] fetch Monosans failed: {e}", file=sys.stderr)

        # IPLocate
        try:
            txt = curl_get("https://raw.githubusercontent.com/iplocate/free-proxy-list/main/all-proxies.txt", timeout=60)
            s = set()
            r_cnt = 0
            for line in txt.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "://" in line:
                    line = line.split("://", 1)[1]
                ip_s = line.split(":", 1)[0]
                r_cnt += 1
                _try(ip_s, s)
            per_source["IPLocate_30m_proxies"] = s
            raw_counts["IPLocate_30m_proxies"] = r_cnt
        except Exception as e:
            print(f"[WARN] fetch IPLocate failed: {e}", file=sys.stderr)

        # Proxifly (5-min verified HTTP/HTTPS/SOCKS4/SOCKS5 proxies; GPL-3.0)
        try:
            txt = curl_get("https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/all/data.txt", timeout=60)
            s = set()
            r_cnt = 0
            for line in txt.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "://" in line:
                    line = line.split("://", 1)[1]
                ip_s = line.split(":", 1)[0]
                r_cnt += 1
                _try(ip_s, s)
            per_source["Proxifly_5m_proxies"] = s
            raw_counts["Proxifly_5m_proxies"] = r_cnt
        except Exception as e:
            print(f"[WARN] fetch Proxifly failed: {e}", file=sys.stderr)

    return per_source, raw_counts


def compute_feed_comparison(
    per_source: dict[str, set[int]],
    raw_counts: dict[str, int],
    lists_dir: str,
    tables: DbipTables | None,
) -> dict:
    if not per_source:
        return {"available": False, "feeds": [], "pairwise": []}

    threat_nets = load_list_file(os.path.join(lists_dir, "malware_threats_ipv4.txt")) + load_list_file(
        os.path.join(lists_dir, "bad_bots_ipv4.txt")
    )
    threat_idx = IntervalIndex(threat_nets) if threat_nets else None

    names = sorted(per_source.keys())
    feeds = []
    for name in names:
        mine = per_source[name]
        others: set[int] = set()
        for other_name, other_set in per_source.items():
            if other_name != name:
                others.update(other_set)
        unique_cnt = len(mine - others)
        shared_cnt = len(mine & others)
        threat_hits = 0
        hosting_hits = 0
        mobile_hits = 0
        if threat_idx or tables:
            for ip_int in mine:
                if threat_idx and threat_idx.contains_int(ip_int):
                    threat_hits += 1
                if tables:
                    info = tables.lookup_asn(4, ip_int)
                    if info and info[1]:
                        cls = classify_asn_org(info[1])
                        if cls == "hosting":
                            hosting_hits += 1
                        elif cls == "mobile":
                            mobile_hits += 1
        n = len(mine)
        threat_pct = round(threat_hits / n * 100, 2) if n else 0.0
        hosting_pct = round(hosting_hits / n * 100, 2) if n else 0.0
        mobile_pct = round(mobile_hits / n * 100, 2) if n else 0.0
        # Simple transparent residential-cleanliness score (higher = fewer hosting/cloud leaks)
        clean_pct = round(max(0.0, 100.0 - hosting_pct), 1)
        feeds.append({
            "name": name,
            "raw_entries": int(raw_counts.get(name, n)),
            "kept_ips": n,
            "unique_ips": unique_cnt,
            "shared_ips": shared_cnt,
            "unique_pct": round(unique_cnt / n * 100, 1) if n else 0.0,
            "threat_corroborated_ips": threat_hits,
            "threat_corroborated_pct": threat_pct,
            "hosting_noise_ips": hosting_hits,
            "hosting_noise_pct": hosting_pct,
            "mobile_cgnat_ips": mobile_hits,
            "mobile_cgnat_pct": mobile_pct,
            "cleanliness_score": clean_pct,
        })

    pairwise = []
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            a, b = names[i], names[j]
            ov = len(per_source[a] & per_source[b])
            denom = min(len(per_source[a]), len(per_source[b]))
            pairwise.append({
                "a": a,
                "b": b,
                "overlap_ips": ov,
                "overlap_of_smaller_pct": round(ov / denom * 100, 2) if denom else 0.0,
            })

    return {"available": True, "feeds": feeds, "pairwise": pairwise}


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze residential_proxies_ipv4.txt.")
    parser.add_argument("--lists-dir", default="lists")
    parser.add_argument("--report-dir", default="")
    parser.add_argument("--dataset-dir", default="")
    parser.add_argument("--offline-dbip", action="store_true")
    parser.add_argument("--fetch-feeds", action="store_true", help="Fetch feeds live if residential_sources.json is absent")
    parser.add_argument("--no-cohort-write", action="store_true")
    args = parser.parse_args()

    res_path = os.path.join(args.lists_dir, "residential_proxies_ipv4.txt")
    res_nets = load_list_file(res_path)
    if not res_nets:
        raise RuntimeError(f"Empty or missing {res_path}")

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    manifest_res_meta = {}
    manifest_path = os.path.join(args.lists_dir, "manifest.json")
    if os.path.exists(manifest_path):
        try:
            with open(manifest_path, encoding="utf-8") as mf:
                manifest_res_meta = json.load(mf).get("lists", {}).get("residential_proxies_ipv4", {})
        except Exception:
            manifest_res_meta = {}

    # Load DB-IP Lite ASN + country tables (fail-open if offline/missing)
    tables: DbipTables | None = None
    dataset_vintage = None
    ds_dir = args.dataset_dir or os.path.join(repo_root(), ".dbip-cache")
    try:
        ds = ensure_dataset(ds_dir, offline=args.offline_dbip)
        tables = DbipTables(ds_dir)
        dataset_vintage = ds.get("vintage")
    except Exception as e:
        print(f"[RES-ANALYSIS] [WARN] DB-IP Lite unavailable ({e}); proceeding without ASN classification", file=sys.stderr)

    cohort_path = os.path.join(args.lists_dir, "residential_cohort.json")
    churn = update_cohort_and_compute_churn(
        cohort_path,
        res_nets,
        now_str,
        write_cohort=not args.no_cohort_write,
        manifest_res_meta=manifest_res_meta,
    )
    density = compute_density_and_cgnat(res_nets, tables)
    cross_overlap = compute_cross_list_overlap(res_nets, args.lists_dir)
    asn_cls = compute_asn_classification(res_nets, tables)

    sources_json = os.path.join(args.report_dir, "residential_sources.json") if args.report_dir else ""
    per_source, raw_counts = _load_feed_ip_sets(args.lists_dir, sources_json, fetch_feeds=args.fetch_feeds)
    feed_comp = compute_feed_comparison(per_source, raw_counts, args.lists_dir, tables)

    # Carry forward previous feed_comparison if this run skipped residential rebuild
    out_path = os.path.join(args.lists_dir, "residential_analysis.json")
    if not feed_comp["available"] and os.path.exists(out_path):
        try:
            with open(out_path, encoding="utf-8") as prev_f:
                prev_fc = json.load(prev_f).get("feed_comparison")
                if prev_fc and prev_fc.get("available"):
                    feed_comp = prev_fc
        except Exception:
            pass

    analysis = {
        "schema_version": 1,
        "updated_utc": now_str,
        "dbip_vintage": dataset_vintage,
        "churn": churn,
        "density": density,
        "cross_list_overlap": cross_overlap,
        "asn_classification": asn_cls,
        "feed_comparison": feed_comp,
    }

    tmp = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(analysis, f, indent=2)
    os.replace(tmp, out_path)
    print(
        f"[RES-ANALYSIS] Wrote {out_path} ({os.path.getsize(out_path) / 1024:.1f} KB) | "
        f"{density['total_ips']:,} IPs | {density['unique_24s']:,} /24s | "
        f"{density['dense_24_count']} dense /24s (>={DENSE_24_THRESHOLD}) | "
        f"feeds={'yes' if feed_comp['available'] else 'carried/none'}"
    )


if __name__ == "__main__":
    main()
