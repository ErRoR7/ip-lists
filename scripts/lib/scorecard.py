"""
scripts/lib/scorecard.py
Scorecard audit, VPN recall history/regression, and blast-radius helpers
extracted from scripts/validate_and_score.py for cleaner modularity.
"""

from __future__ import annotations

import ipaddress
import json
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

from lib.iputils import (
    BOGONS,
    BOGONS_V6,
    IntervalIndex,
    IntervalIndexV6,
    collapse_nets,
    collapse_nets_v6,
    curl_get,
    filter_max_prefix,
    filter_max_prefix_v6,
    overlap_count,
    overlap_count_v6,
    parse_v4,
    parse_v6,
    subtract_intervals,
    subtract_intervals_v6,
)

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
    sample_per_provider: int = 0,
    timeout: int = 12,
    prefetched_api_ips: dict | None = None,
) -> dict:
    """Verify official live VPN API inventories against ultimate_vpn_ipv4/ipv6.
    When ``sample_per_provider <= 0`` (default), tests 100% of every IP returned
    by each API (full inventory test). When ``prefetched_api_ips`` supplies a
    provider's IP list (reused from build_vpn_host_inventory.py), skips the
    redundant HTTP request. Fail-open per provider so transient API errors never
    break validation or refreshes."""
    import random
    import urllib.request

    rng = random.Random(int(datetime.now(timezone.utc).strftime("%Y%m%d%H")))
    out: dict[str, dict] = {"ultimate_vpn_ipv4": {}, "ultimate_vpn_ipv6": {}}
    pre = prefetched_api_ips if isinstance(prefetched_api_ips, dict) else {}

    def _prefetched(list_name: str, prov: str) -> list[str] | None:
        m = pre.get(list_name)
        if isinstance(m, dict) and isinstance(m.get(prov), list) and m[prov]:
            return [str(x).strip() for x in m[prov] if x]
        return None

    def _fetch_json(url: str) -> object:
        return json.loads(curl_get(url, timeout=timeout, retries=2))

    def _sample(ips: list[str]) -> tuple[list[str], int]:
        uniq = sorted(set(ips))
        total = len(uniq)
        if sample_per_provider <= 0 or total <= sample_per_provider:
            return uniq, total
        return sorted(rng.sample(uniq, sample_per_provider)), total

    def _record(list_name: str, prov: str, sampled: tuple[list[str], int], idx) -> None:
        ips, fleet_size = sampled
        if not ips or idx is None:
            return
        missed = [ip for ip in ips if not idx.contains(ip)]
        hits = len(ips) - len(missed)
        out[list_name][prov] = {
            "hits": hits,
            "resolved": len(ips),
            "fleet_size": fleet_size,
            "missed_count": len(missed),
            "missed_ips": missed[:25],
            "mode": "full" if len(ips) == fleet_size else "sample",
            "recall_pct": round(hits / len(ips) * 100, 1),
        }

    # Mullvad (v4 + v6)
    pre_m4, pre_m6 = _prefetched("ultimate_vpn_ipv4", "Mullvad"), _prefetched("ultimate_vpn_ipv6", "Mullvad")
    if pre_m4 is not None and pre_m6 is not None:
        _record("ultimate_vpn_ipv4", "Mullvad", _sample(pre_m4), idx_v4)
        _record("ultimate_vpn_ipv6", "Mullvad", _sample(pre_m6), idx_v6)
    else:
        try:
            data = _fetch_json("https://api.mullvad.net/www/relays/all/")
            if isinstance(data, list):
                v4 = [r["ipv4_addr_in"] for r in data if isinstance(r, dict) and r.get("ipv4_addr_in")]
                v6 = [r["ipv6_addr_in"] for r in data if isinstance(r, dict) and r.get("ipv6_addr_in")]
                _record("ultimate_vpn_ipv4", "Mullvad", _sample(v4), idx_v4)
                _record("ultimate_vpn_ipv6", "Mullvad", _sample(v6), idx_v6)
        except Exception:
            pass

    # NordVPN (v4 — full fleet, not just first 250)
    pre_n4 = _prefetched("ultimate_vpn_ipv4", "NordVPN")
    if pre_n4 is not None:
        _record("ultimate_vpn_ipv4", "NordVPN", _sample(pre_n4), idx_v4)
    else:
        try:
            data = _fetch_json("https://api.nordvpn.com/v1/servers?limit=10000")
            if isinstance(data, list):
                v4 = [r["station"] for r in data if isinstance(r, dict) and r.get("station")]
                _record("ultimate_vpn_ipv4", "NordVPN", _sample(v4), idx_v4)
        except Exception:
            pass

    # PIA (v4)
    pre_p4 = _prefetched("ultimate_vpn_ipv4", "PIA")
    if pre_p4 is not None:
        _record("ultimate_vpn_ipv4", "PIA", _sample(pre_p4), idx_v4)
    else:
        try:
            raw_pia = curl_get("https://serverlist.piaservers.net/vpninfo/servers/v6", timeout=timeout, retries=2)
            pia_doc = json.loads(raw_pia.splitlines()[0]) if raw_pia.strip() else {}
            if isinstance(pia_doc, dict):
                v4 = [
                    str(s["ip"]).strip()
                    for reg in pia_doc.get("regions") or []
                    if isinstance(reg, dict)
                    for srvs in (reg.get("servers") or {}).values()
                    if isinstance(srvs, list)
                    for s in srvs
                    if isinstance(s, dict) and s.get("ip") and ":" not in str(s["ip"])
                ]
                _record("ultimate_vpn_ipv4", "PIA", _sample(v4), idx_v4)
        except Exception:
            pass

    # OVPN (v4)
    pre_o4 = _prefetched("ultimate_vpn_ipv4", "OVPN")
    if pre_o4 is not None:
        _record("ultimate_vpn_ipv4", "OVPN", _sample(pre_o4), idx_v4)
    else:
        try:
            data = _fetch_json("https://www.ovpn.com/v2/api/client/entry")
            v4: list[str] = []

            def _walk_ovpn(node: object) -> None:
                if isinstance(node, dict):
                    for k, v in node.items():
                        if k in ("ip", "ipAddress", "ipv4") and isinstance(v, str) and "." in v and ":" not in v:
                            v4.append(v.strip())
                        else:
                            _walk_ovpn(v)
                elif isinstance(node, list):
                    for item in node:
                        _walk_ovpn(item)

            _walk_ovpn(data)
            _record("ultimate_vpn_ipv4", "OVPN", _sample(v4), idx_v4)
        except Exception:
            pass

    # IVPN (v4)
    pre_i4 = _prefetched("ultimate_vpn_ipv4", "IVPN")
    if pre_i4 is not None:
        _record("ultimate_vpn_ipv4", "IVPN", _sample(pre_i4), idx_v4)
    else:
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
    pre_a4, pre_a6 = _prefetched("ultimate_vpn_ipv4", "AirVPN"), _prefetched("ultimate_vpn_ipv6", "AirVPN")
    if pre_a4 is not None and pre_a6 is not None:
        _record("ultimate_vpn_ipv4", "AirVPN", _sample(pre_a4), idx_v4)
        _record("ultimate_vpn_ipv6", "AirVPN", _sample(pre_a6), idx_v6)
    else:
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

    # RiseupVPN (v4)
    pre_r4 = _prefetched("ultimate_vpn_ipv4", "RiseupVPN")
    if pre_r4 is not None:
        _record("ultimate_vpn_ipv4", "RiseupVPN", _sample(pre_r4), idx_v4)
    else:
        try:
            data = _fetch_json("https://api.black.riseup.net/3/config/eip-service.json")
            if isinstance(data, dict):
                v4 = [
                    str(g.get("ip_address")).strip()
                    for g in data.get("gateways") or []
                    if isinstance(g, dict) and g.get("ip_address") and ":" not in str(g.get("ip_address"))
                ]
                _record("ultimate_vpn_ipv4", "RiseupVPN", _sample(v4), idx_v4)
        except Exception:
            pass

    # NymVPN (v4 + v6, exit gateways only)
    pre_ny4, pre_ny6 = _prefetched("ultimate_vpn_ipv4", "NymVPN"), _prefetched("ultimate_vpn_ipv6", "NymVPN")
    if pre_ny4 is not None and pre_ny6 is not None:
        _record("ultimate_vpn_ipv4", "NymVPN", _sample(pre_ny4), idx_v4)
        _record("ultimate_vpn_ipv6", "NymVPN", _sample(pre_ny6), idx_v6)
    else:
        try:
            data = _fetch_json("https://validator.nymtech.net/api/v1/nym-nodes/described")
            items = data.get("data", data) if isinstance(data, dict) else data
            if isinstance(items, list):
                v4, v6 = [], []
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    desc = it.get("description") or {}
                    role = desc.get("declared_role") if isinstance(desc, dict) else None
                    if not (isinstance(role, dict) and (role.get("exit_ipr") or role.get("exit_nr"))):
                        continue
                    hi = desc.get("host_information") or {}
                    for raw_ip in (hi.get("ip_address") if isinstance(hi, dict) else None) or []:
                        s = str(raw_ip).strip()
                        if not s:
                            continue
                        (v6 if ":" in s else v4).append(s)
                _record("ultimate_vpn_ipv4", "NymVPN", _sample(v4), idx_v4)
                _record("ultimate_vpn_ipv6", "NymVPN", _sample(v6), idx_v6)
        except Exception:
            pass

    # Windscribe (v4)
    pre_w4 = _prefetched("ultimate_vpn_ipv4", "Windscribe")
    if pre_w4 is not None:
        _record("ultimate_vpn_ipv4", "Windscribe", _sample(pre_w4), idx_v4)
    else:
        try:
            data = _fetch_json("https://assets.windscribe.com/serverlist/mob-v2/1/1")
            if isinstance(data, dict):
                v4 = []
                for loc in data.get("data") or []:
                    if not isinstance(loc, dict):
                        continue
                    for grp in loc.get("groups") or []:
                        if not isinstance(grp, dict):
                            continue
                        if grp.get("ping_ip"):
                            v4.append(str(grp["ping_ip"]).strip())
                        for node in grp.get("nodes") or []:
                            if isinstance(node, dict):
                                for k in ("ip", "ip2", "ip3"):
                                    if node.get(k):
                                        v4.append(str(node[k]).strip())
                _record("ultimate_vpn_ipv4", "Windscribe", _sample(v4), idx_v4)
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


def summarize_tier1_guard(
    loaded_v4: dict[str, list[ipaddress.IPv4Network]],
    loaded_v6: dict[str, list[ipaddress.IPv6Network]],
    hits: list[dict],
    *,
    v4_max_prefixlen: int = 24,
    v6_max_prefixlen: int = 48,
) -> dict:
    """Summarize what Tier 1 Broad-Prefix Guard actually inspected (reference
    pool sizes plus per-list total, broad-prefix, and hit counts)."""
    hit_counts: dict[str, int] = {}
    for h in hits:
        ln = h.get("list", "")
        if ln:
            hit_counts[ln] = hit_counts.get(ln, 0) + 1
    rows: list[dict] = []
    for name in TIER1_GUARDED_LISTS:
        nets = loaded_v4.get(name, [])
        if not nets:
            continue
        broad = sum(1 for n in nets if n.prefixlen < v4_max_prefixlen)
        rows.append(
            {
                "list": name,
                "family": "ipv4",
                "total_cidrs": len(nets),
                "broad_cidrs": broad,
                "hits": hit_counts.get(name, 0),
            }
        )
    for name in TIER1_GUARDED_LISTS_V6:
        nets_v6 = loaded_v6.get(name, [])
        if not nets_v6:
            continue
        broad_v6 = sum(1 for n in nets_v6 if n.prefixlen < v6_max_prefixlen)
        rows.append(
            {
                "list": name,
                "family": "ipv6",
                "total_cidrs": len(nets_v6),
                "broad_cidrs": broad_v6,
                "hits": hit_counts.get(name, 0),
            }
        )
    return {
        "ipv4_threshold": v4_max_prefixlen,
        "ipv6_threshold": v6_max_prefixlen,
        "tier1_ipv4_cidrs": len(loaded_v4.get("dc_tier1_high_credibility", [])),
        "tier1_ipv6_cidrs": len(loaded_v6.get("dc_tier1_high_credibility_ipv6", [])),
        "lists": rows,
    }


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
        if s.get("_carried_forward"):
            # Do not append duplicate raw_history entries or increment unchanged_runs
            # for skipped builders (e.g. --skip-residential).
            continue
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
        cur_hash = str(s.get("content_sha256") or "")
        prev_hash = str(prev_s.get("content_sha256") or "")
        if promote and ok:
            if cur_hash:
                # Prefer content fingerprint over raw count so fixed-size/capped
                # feeds (e.g. DShield Top 20, CINS Army 15k) only alert when the
                # actual IP set stops rotating. Reset once when migrating from
                # count-only tracking.
                if prev_hash and cur_hash == prev_hash:
                    unchanged = prev_unchanged + 1
                else:
                    unchanged = 0
                s["content_sha256"] = cur_hash
            elif cur_raw == prev_last_raw and cur_raw > 0:
                unchanged = prev_unchanged + 1
            else:
                unchanged = 0
            s["last_raw_entries"] = cur_raw
        else:
            unchanged = prev_unchanged
            if prev_last_raw:
                s["last_raw_entries"] = prev_last_raw
            if not cur_hash and prev_hash:
                s["content_sha256"] = prev_hash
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
            share = a.get("addresses_share")
            pct = round(float(share) * 100.0, 2) if isinstance(share, (int, float)) else a.get("pct")
            top_asns.append({"asn": a.get("asn"), "org": a.get("org") or a.get("name") or "", "pct": pct})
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


def _build_iv_arrays(nets: Sequence) -> tuple[list[int], list[int]]:
    return [int(n.network_address) for n in nets], [int(n.broadcast_address) for n in nets]


def _range_overlap_count(lo: int, hi: int, starts: list[int], ends: list[int]) -> int:
    """Exact address overlap between [lo, hi] and sorted disjoint intervals (starts, ends) in O(log M + k)."""
    import bisect

    if not starts:
        return 0
    idx = bisect.bisect_right(starts, lo) - 1
    if idx < 0:
        idx = 0
    ov = 0
    n = len(starts)
    while idx < n and starts[idx] <= hi:
        e_hi = ends[idx]
        if e_hi >= lo:
            ov += min(hi, e_hi) - max(lo, starts[idx]) + 1
        idx += 1
    return ov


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
    excl_guard = collapse_nets(
        BOGONS + tier1 + loaded_lists.get("dc_tier2_medium_questionable", [])
        + loaded_lists.get("good_bots_ipv4", []) + never_block
    )
    excl_starts, excl_ends = _build_iv_arrays(excl_guard)
    tier3_starts, tier3_ends = _build_iv_arrays(tier3)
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
                    lo = int(n.network_address)
                    hi = int(n.broadcast_address)
                    guard_ov = _range_overlap_count(lo, hi, excl_starts, excl_ends)
                    if guard_ov >= n.num_addresses:
                        continue
                    eligible_cnt += 1
                    if _range_overlap_count(lo, hi, tier3_starts, tier3_ends) >= n.num_addresses - guard_ov:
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
    excl_guard = collapse_nets_v6(BOGONS_V6 + tier1 + tier2 + good_bots + never_block_v6)
    excl_starts_v6, excl_ends_v6 = _build_iv_arrays(excl_guard)
    tier3_starts_v6, tier3_ends_v6 = _build_iv_arrays(tier3)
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
                lo = int(n.network_address)
                hi = int(n.broadcast_address)
                guard_ov = _range_overlap_count(lo, hi, excl_starts_v6, excl_ends_v6)
                if guard_ov >= n.num_addresses:
                    continue
                eligible_cnt += 1
                if _range_overlap_count(lo, hi, tier3_starts_v6, tier3_ends_v6) >= n.num_addresses - guard_ov:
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


# ---------------------------------------------------------------------------
# Read-only External Threat Recall Benchmarks (never redistributed into lists/)
# ---------------------------------------------------------------------------

MAX_EXTERNAL_RECALL_HISTORY = 60

EXTERNAL_RECALL_CORE_LISTS: tuple[str, ...] = (
    "malware_threats_ipv4",
    "bad_bots_ipv4",
    "internet_scanners_ipv4",
    "tor_exit_nodes_ipv4",
    "dc_tier3_low_reputability",
    "unannounced_ranges_ipv4",
)
EXTERNAL_RECALL_ANY_BLOCK_LISTS: tuple[str, ...] = EXTERNAL_RECALL_CORE_LISTS + (
    "ultimate_vpn_ipv4",
    "residential_proxies_ipv4",
    "cloudflare_warp_egress_ipv4",
)
EXTERNAL_RECALL_ALLOW_LISTS: tuple[str, ...] = (
    "allow_trusted_all_ipv4",
    "good_bots_ipv4",
    "ai_bots_ipv4",
    "icloud_private_relay_ipv4",
)
EXTERNAL_RECALL_TRACKED_LISTS: tuple[str, ...] = (
    "malware_threats_ipv4",
    "malware_consensus_ipv4",
    "bad_bots_ipv4",
    "internet_scanners_ipv4",
    "tor_exit_nodes_ipv4",
    "dc_tier3_low_reputability",
    "unannounced_ranges_ipv4",
    "ultimate_vpn_ipv4",
    "residential_proxies_ipv4",
    "cloudflare_warp_egress_ipv4",
    "dc_tier2_medium_questionable",
    "dc_tier1_high_credibility",
    "allow_trusted_all_ipv4",
    "block_high_confidence_ipv4",
    "block_strict_perimeter_ipv4",
    "block_perimeter_plus_scanners_ipv4",
    "block_perimeter_plus_vpn_ipv4",
)

EXTERNAL_RECALL_FEEDS: tuple[dict, ...] = (
    {
        "id": "sans_isc_top500",
        "label": "SANS ISC Top 500",
        "category": "Active Scanners",
        "role": "canary",
        "parser": "sans_isc",
        "url_template": "https://isc.sans.edu/api/sources/attacks/500/{yesterday_utc}?json",
        "source_page": "https://isc.sans.edu/api/",
        "note": "Prior-day top 500 honeypot attackers (official JSON API; includes DShield Top 20 overlap).",
        "min_core_pct": 70.0,
        "max_drop_pts": 10.0,
    },
    {
        "id": "abuseipdb_s100_1d",
        "label": "AbuseIPDB s100 (1d)",
        "category": "Broad Attackers",
        "role": "canary",
        "parser": "lines",
        "url": "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-1d.ipv4",
        "source_page": "https://github.com/borestad/blocklist-abuseipdb",
        "note": "100%-confidence 24h attackers via third-party mirror. Read-only canary; never redistributed.",
        "min_core_pct": 25.0,
        "max_drop_pts": 10.0,
    },
    {
        "id": "c2intelfeeds_30d",
        "label": "C2IntelFeeds (30d)",
        "category": "Quiet C2",
        "role": "informational",
        "parser": "csv",
        "url": "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv",
        "source_page": "https://github.com/drb-ra/C2IntelFeeds",
        "note": "Suspected Cobalt Strike C2s (CC BY-NC-SA 4.0). Informational blind-spot tracker; never redistributed.",
        "min_core_pct": None,
        "max_drop_pts": None,
    },
)


def _parse_sans_isc_ips(text: str) -> list[int]:
    data = json.loads(text)
    if not isinstance(data, list):
        return []
    seen: set[int] = set()
    out: list[int] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        raw_ip = str(row.get("ip") or "").strip()
        if not raw_ip or ":" in raw_ip:
            continue
        try:
            ip = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            continue
        if not ip.is_global:
            continue
        ip_int = int(ip)
        if ip_int not in seen:
            seen.add(ip_int)
            out.append(ip_int)
    return out


def _parse_external_ipv4_lines(text: str, *, csv_first_col: bool = False) -> list[int]:
    seen: set[int] = set()
    out: list[int] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        token = s.split(",", 1)[0].strip() if csv_first_col else s.split()[0].strip()
        if ":" in token:
            continue
        try:
            ip = ipaddress.IPv4Address(token)
        except ValueError:
            continue
        if not ip.is_global:
            continue
        ip_int = int(ip)
        if ip_int not in seen:
            seen.add(ip_int)
            out.append(ip_int)
    return out


def _extract_feed_updated_hint(text: str, fallback: str = "") -> str:
    for line in text.splitlines()[:15]:
        s = line.strip()
        if not (s.startswith("#") or s.startswith(";")):
            continue
        low = s.lower()
        if "last updated" in low or "updated:" in low or "file date" in low:
            return s.lstrip("#; ").strip()[:80]
    return fallback


def _pct(num: int, den: int) -> float:
    return round((num / den) * 100.0, 1) if den > 0 else 0.0


def evaluate_external_recall_feed(
    spec: dict,
    ip_ints: list[int],
    indices_v4: dict[str, IntervalIndex],
    *,
    resolved_url: str,
    checked_utc: str,
    updated_hint: str = "",
) -> dict:
    """Evaluate a deduplicated list of global IPv4 ints against current list indices."""
    total = len(ip_ints)
    core_idx = [indices_v4[k] for k in EXTERNAL_RECALL_CORE_LISTS if k in indices_v4]
    any_idx = [indices_v4[k] for k in EXTERNAL_RECALL_ANY_BLOCK_LISTS if k in indices_v4]
    allow_idx = [indices_v4[k] for k in EXTERNAL_RECALL_ALLOW_LISTS if k in indices_v4]
    dc2_idx = indices_v4.get("dc_tier2_medium_questionable")
    high_conf_idx = indices_v4.get("block_high_confidence_ipv4")
    tracked_idx = [(k, indices_v4[k]) for k in EXTERNAL_RECALL_TRACKED_LISTS if k in indices_v4]

    hit_counts: Counter[str] = Counter()
    core_hits = 0
    any_hits = 0
    dc2_hits = 0
    allow_excluded = 0
    blockable_core_hits = 0
    blockable_any_hits = 0
    unlisted = 0
    sample_unlisted: list[str] = []

    for v in ip_ints:
        in_core = any(idx.contains_int(v) for idx in core_idx)
        in_any = in_core or any(idx.contains_int(v) for idx in any_idx)
        in_dc2 = bool(dc2_idx and dc2_idx.contains_int(v))
        in_allow = any(idx.contains_int(v) for idx in allow_idx)

        if in_core:
            core_hits += 1
        if in_any:
            any_hits += 1
        if in_dc2:
            dc2_hits += 1
        if in_allow:
            allow_excluded += 1
        else:
            if in_core:
                blockable_core_hits += 1
            if in_any:
                blockable_any_hits += 1
            if not in_any and not in_dc2:
                unlisted += 1
                if len(sample_unlisted) < 8:
                    sample_unlisted.append(str(ipaddress.IPv4Address(v)))

        for k, idx in tracked_idx:
            if idx.contains_int(v):
                hit_counts[k] += 1

    blockable = max(0, total - allow_excluded)
    high_conf_hits = hit_counts.get("block_high_confidence_ipv4", 0) if high_conf_idx else 0
    top_lists = [
        {"list": k, "hits": cnt, "pct": _pct(cnt, total)}
        for k, cnt in sorted(
            ((k, c) for k, c in hit_counts.items() if not k.startswith("block_") and c > 0),
            key=lambda kv: (-kv[1], kv[0]),
        )[:6]
    ]

    return {
        "id": spec["id"],
        "label": spec["label"],
        "category": spec["category"],
        "role": spec["role"],
        "url": resolved_url,
        "source_page": spec.get("source_page", resolved_url),
        "note": spec.get("note", ""),
        "ok": True,
        "checked_utc": checked_utc,
        "updated_hint": updated_hint,
        "total": total,
        "allow_excluded": allow_excluded,
        "allow_excluded_pct": _pct(allow_excluded, total),
        "blockable": blockable,
        "core_hits": core_hits,
        "core_pct": _pct(core_hits, total),
        "blockable_core_hits": blockable_core_hits,
        "blockable_core_pct": _pct(blockable_core_hits, blockable),
        "any_block_hits": any_hits,
        "any_block_pct": _pct(any_hits, total),
        "blockable_any_block_hits": blockable_any_hits,
        "blockable_any_block_pct": _pct(blockable_any_hits, blockable),
        "high_conf_hits": high_conf_hits,
        "high_conf_pct": _pct(high_conf_hits, total),
        "dc_tier2_hits": dc2_hits,
        "dc_tier2_pct": _pct(dc2_hits, total),
        "unlisted": unlisted,
        "unlisted_pct": _pct(unlisted, total),
        "top_lists": top_lists,
        "sample_unlisted": sample_unlisted,
    }


def run_external_recall_benchmarks(
    indices_v4: dict[str, IntervalIndex],
    *,
    now_dt: datetime | None = None,
    fetcher=curl_get,
    timeout: int = 30,
) -> dict[str, dict]:
    """Fetch read-only external threat feeds and measure IPv4 recall (soft-skipping errors)."""
    dt = now_dt or datetime.now(timezone.utc)
    checked_utc = dt.strftime("%Y-%m-%d %H:%M UTC")
    yesterday_utc = (dt - timedelta(days=1)).strftime("%Y-%m-%d")
    results: dict[str, dict] = {}

    for spec in EXTERNAL_RECALL_FEEDS:
        fid = spec["id"]
        url = spec.get("url") or spec["url_template"].format(yesterday_utc=yesterday_utc)
        try:
            text = fetcher(url, timeout=timeout)
            parser = spec.get("parser", "lines")
            if parser == "sans_isc":
                ip_ints = _parse_sans_isc_ips(text)
                hint = f"date={yesterday_utc}"
            elif parser == "csv":
                ip_ints = _parse_external_ipv4_lines(text, csv_first_col=True)
                hint = _extract_feed_updated_hint(text, "")
            else:
                ip_ints = _parse_external_ipv4_lines(text)
                hint = _extract_feed_updated_hint(text, "")
            if not ip_ints:
                raise ValueError("feed returned 0 valid global IPv4 addresses")
            results[fid] = evaluate_external_recall_feed(
                spec,
                ip_ints,
                indices_v4,
                resolved_url=url,
                checked_utc=checked_utc,
                updated_hint=hint,
            )
        except Exception as e:
            print(f"[WARN] External recall benchmark {fid} failed: {e}", file=sys.stderr)
            results[fid] = {
                "id": fid,
                "label": spec["label"],
                "category": spec["category"],
                "role": spec["role"],
                "url": url,
                "source_page": spec.get("source_page", url),
                "note": spec.get("note", ""),
                "ok": False,
                "checked_utc": checked_utc,
                "error": str(e)[:180],
            }

    return results


def detect_external_recall_regressions(
    external_recall: dict[str, dict],
    prev_runs: list[dict],
) -> list[dict]:
    """Flag canary feeds whose non-cloud core recall dropped sharply or fell below floor.
    Informational feeds (e.g. C2IntelFeeds) never trigger alerts."""
    alerts: list[dict] = []
    spec_by_id = {s["id"]: s for s in EXTERNAL_RECALL_FEEDS}
    for fid, data in sorted((external_recall or {}).items()):
        spec = spec_by_id.get(fid)
        if not spec or spec.get("role") != "canary" or not isinstance(data, dict) or not data.get("ok"):
            continue
        cur_pct = data.get("blockable_core_pct")
        if not isinstance(cur_pct, (int, float)):
            continue
        prev_pct = None
        for r in reversed(prev_runs or []):
            if not isinstance(r, dict):
                continue
            pf = (r.get("feeds") or {}).get(fid)
            if isinstance(pf, dict) and isinstance(pf.get("blockable_core_pct"), (int, float)):
                prev_pct = float(pf["blockable_core_pct"])
                break
        drop = round(prev_pct - float(cur_pct), 1) if prev_pct is not None else None
        reasons: list[str] = []
        min_pct = spec.get("min_core_pct")
        max_drop = spec.get("max_drop_pts")
        if min_pct is not None and float(cur_pct) < float(min_pct):
            reasons.append(f"below {float(min_pct):.0f}% floor")
        if max_drop is not None and drop is not None and drop > float(max_drop):
            reasons.append(f"dropped {drop:.1f} pts vs prior run")
        if reasons:
            alerts.append(
                {
                    "id": fid,
                    "label": spec["label"],
                    "blockable_core_pct": float(cur_pct),
                    "prev_blockable_core_pct": prev_pct,
                    "drop_pts": drop,
                    "reasons": reasons,
                }
            )
    return alerts


def _next_external_recall_history(
    prev_history_doc: dict,
    external_recall: dict[str, dict],
    run_utc: str,
    *,
    record: bool,
) -> list[dict]:
    """Rolling external threat recall history (up to MAX_EXTERNAL_RECALL_HISTORY runs)."""
    runs = [dict(r) for r in prev_history_doc.get("external_recall", []) if isinstance(r, dict)]
    if record and isinstance(external_recall, dict):
        feeds_snap: dict[str, dict] = {}
        for fid, data in sorted(external_recall.items()):
            if not isinstance(data, dict) or not data.get("ok"):
                continue
            feeds_snap[fid] = {
                "total": int(data.get("total", 0)),
                "blockable": int(data.get("blockable", 0)),
                "core_pct": float(data.get("core_pct", 0.0)),
                "any_block_pct": float(data.get("any_block_pct", 0.0)),
                "blockable_core_pct": float(data.get("blockable_core_pct", 0.0)),
                "blockable_any_block_pct": float(data.get("blockable_any_block_pct", 0.0)),
                "dc_tier2_pct": float(data.get("dc_tier2_pct", 0.0)),
                "unlisted_pct": float(data.get("unlisted_pct", 0.0)),
            }
        if feeds_snap:
            point = {"run_utc": run_utc, "feeds": feeds_snap}
            if runs and runs[-1].get("run_utc") == run_utc:
                runs[-1] = point
            else:
                runs.append(point)
    return runs[-MAX_EXTERNAL_RECALL_HISTORY:]


# ---------------------------------------------------------------------------
# Rotating Dynamic VPN Hostname Sampler (fleet-wide discovery -> Probe_Learned)
# ---------------------------------------------------------------------------

GLUETUN_SERVERS_BASE = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/"

# All 19 API/Gluetun live-hostname IPv4 providers (HideMyAss excluded: *.hma.rocks returns NXDOMAIN).
ROTATING_HOSTNAME_SPECS: tuple[tuple[str, str, str], ...] = (
    ("Surfshark", "surfshark", "https://api.surfshark.com/v4/server/clusters/all"),
    ("Hide.me", "hideme", "https://api.hide.me/v1/network/free/en"),
    ("NymVPN", "nym", "https://validator.nymtech.net/api/v1/nym-nodes/described"),
    ("CyberGhost", "gluetun", f"{GLUETUN_SERVERS_BASE}cyberghost.json"),
    ("PureVPN", "gluetun", f"{GLUETUN_SERVERS_BASE}purevpn.json"),
    ("ExpressVPN", "gluetun", f"{GLUETUN_SERVERS_BASE}expressvpn.json"),
    ("PIA", "gluetun", f"{GLUETUN_SERVERS_BASE}private%20internet%20access.json"),
    ("PrivateVPN", "gluetun", f"{GLUETUN_SERVERS_BASE}privatevpn.json"),
    ("TorGuard", "gluetun", f"{GLUETUN_SERVERS_BASE}torguard.json"),
    ("VyprVPN", "gluetun", f"{GLUETUN_SERVERS_BASE}vyprvpn.json"),
    ("Windscribe", "gluetun", f"{GLUETUN_SERVERS_BASE}windscribe.json"),
    ("OVPN", "gluetun", f"{GLUETUN_SERVERS_BASE}ovpn.json"),
    ("IPVanish", "gluetun", f"{GLUETUN_SERVERS_BASE}ipvanish.json"),
    ("FastestVPN", "gluetun", f"{GLUETUN_SERVERS_BASE}fastestvpn.json"),
    ("Giganews", "gluetun", f"{GLUETUN_SERVERS_BASE}giganews.json"),
    ("Privado", "gluetun", f"{GLUETUN_SERVERS_BASE}privado.json"),
    ("SlickVPN", "gluetun", f"{GLUETUN_SERVERS_BASE}slickvpn.json"),
    ("VPN Unlimited", "gluetun", f"{GLUETUN_SERVERS_BASE}vpn%20unlimited.json"),
    ("VPNSecure", "gluetun", f"{GLUETUN_SERVERS_BASE}vpnsecure.json"),
)


def _extract_hosts_for_spec(kind: str, data: object) -> list[str]:
    hosts: set[str] = set()
    if kind == "surfshark" and isinstance(data, list):
        for row in data:
            if isinstance(row, dict):
                h = row.get("connectionName")
                if isinstance(h, str) and "." in h:
                    hosts.add(h.strip().lower().rstrip("."))
    elif kind == "hideme":
        def _walk(node: object) -> None:
            if isinstance(node, dict):
                h = node.get("hostname")
                if isinstance(h, str):
                    hc = h.strip().lower().rstrip(".")
                    if hc.endswith(".hideservers.net"):
                        hosts.add(hc)
                for v in node.values():
                    _walk(v)
            elif isinstance(node, list):
                for v in node:
                    _walk(v)
        _walk(data)
    elif kind == "nym":
        items = data.get("data", data) if isinstance(data, dict) else data
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                desc = it.get("description") or {}
                role = desc.get("declared_role") if isinstance(desc, dict) else None
                if not (isinstance(role, dict) and (role.get("exit_ipr") or role.get("exit_nr"))):
                    continue
                hi = desc.get("host_information") or {}
                h = hi.get("hostname") if isinstance(hi, dict) else None
                if isinstance(h, str) and "." in h and " " not in h:
                    hc = h.strip().lower().rstrip(".")
                    try:
                        ipaddress.ip_address(hc)
                    except ValueError:
                        hosts.add(hc)
    elif kind == "gluetun":
        from lib.vpn_hosts import clean_host

        servers = data.get("servers", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        for srv in servers:
            if isinstance(srv, dict):
                hc = clean_host(srv.get("hostname"))
                if hc:
                    hosts.add(hc)
    return sorted(hosts)


def run_rotating_hostname_probes(
    idx_v4: IntervalIndex | None,
    *,
    hard_excl_v4: IntervalIndex | None = None,
    sample_per_provider: int = 250,
    timeout: int = 10,
    now_dt: datetime | None = None,
    fetcher=curl_get,
    resolver=None,
    resolved_out: set[str] | None = None,
    ip_providers_out: dict[str, set[str]] | None = None,
) -> tuple[dict[str, dict], list[str], dict[str, int]]:
    """Test VPN hostname fleets against ultimate_vpn_ipv4. Tests 100% of fleets
    up to ``sample_per_provider`` hosts (default 250, covering most fleets fully)
    and a rotating hourly subset above that cap. Uses DoH for Hide.me and smaller
    pools (<=120 hosts) and runner DNS for larger sweeps to avoid DoH 429s."""
    import random
    from concurrent.futures import ThreadPoolExecutor

    if idx_v4 is None:
        return {}, [], {}
    if resolver is None:
        from lib.iputils import multi_resolve_host as resolver

    dt = now_dt or datetime.now(timezone.utc)
    rng = random.Random(int(dt.strftime("%Y%m%d%H")))
    summary: dict[str, dict] = {}
    learned_all: set[str] = set()
    learned_by_prov: dict[str, int] = {}

    for prov, kind, url in ROTATING_HOSTNAME_SPECS:
        try:
            raw = fetcher(url, timeout=timeout)
            data = json.loads(raw)
            fleet = _extract_hosts_for_spec(kind, data)
            if not fleet:
                continue
            sample = fleet if (sample_per_provider <= 0 or len(fleet) <= sample_per_provider) else sorted(rng.sample(fleet, sample_per_provider))
        except Exception as e:
            print(f"[WARN] Rotating VPN probe fetch failed for {prov}: {e}", file=sys.stderr)
            continue

        resolved: set[str] = set()
        use_doh_for_prov = (prov == "Hide.me") or (len(sample) <= 120)

        def _res(h: str, _doh: bool = use_doh_for_prov) -> set[str]:
            try:
                return resolver(h, "A", use_doh=_doh, timeout=4)
            except Exception:
                return set()

        with ThreadPoolExecutor(max_workers=24) as ex:
            for ips in ex.map(_res, sample):
                for ip_s in ips:
                    try:
                        ip = ipaddress.IPv4Address(ip_s)
                        if ip.is_global:
                            resolved.add(str(ip))
                    except ValueError:
                        pass

        if not resolved:
            continue
        if resolved_out is not None:
            resolved_out.update(resolved)
        if ip_providers_out is not None:
            for ip_s in resolved:
                ip_providers_out.setdefault(ip_s, set()).add(prov)
        hits = sum(1 for ip_s in resolved if idx_v4.contains_int(int(ipaddress.IPv4Address(ip_s))))
        prov_learned = 0
        for ip_s in resolved:
            v = int(ipaddress.IPv4Address(ip_s))
            if idx_v4.contains_int(v):
                continue
            if hard_excl_v4 is not None and hard_excl_v4.contains_int(v):
                continue
            learned_all.add(ip_s)
            prov_learned += 1
        if prov_learned:
            learned_by_prov[f"{prov} (rot)"] = prov_learned
        summary[prov] = {
            "hosts_sampled": len(sample),
            "fleet_size": len(fleet),
            "hits": hits,
            "resolved": len(resolved),
            "recall_pct": round(hits / len(resolved) * 100.0, 1),
            "learned_new": prov_learned,
        }

    return summary, sorted(learned_all), learned_by_prov


def build_vpn_test_suite(
    live_dns_probes: dict,
    dynamic_api_probes: dict,
    rotating_hostname_probes: dict,
    dead_probes: list[dict],
    degraded_probes: list[dict],
    safety_counts: dict,
) -> dict:
    """Aggregate all 4 VPN verification layers into a single PASS/WARN/FAIL test suite."""
    # 1. Full official API inventory test (v4 + v6)
    api_hits = 0
    api_total = 0
    api_providers = 0
    api_below_99: list[str] = []
    for fam, label in (("ultimate_vpn_ipv4", "v4"), ("ultimate_vpn_ipv6", "v6")):
        for prov, st in sorted((dynamic_api_probes or {}).get(fam, {}).items()):
            if not isinstance(st, dict):
                continue
            r = int(st.get("resolved", 0))
            h = int(st.get("hits", 0))
            if r <= 0:
                continue
            api_providers += 1
            api_hits += h
            api_total += r
            pct = float(st.get("recall_pct", round(h / r * 100.0, 1)))
            if pct < 99.0:
                api_below_99.append(f"{prov} ({label}): {h}/{r} ({pct}%)")
    api_pct = round(api_hits / api_total * 100.0, 2) if api_total else 100.0
    api_passed = api_total > 0 and api_pct >= 99.0

    # 2. Full / capped-250 hostname fleet sweep (v4)
    fl_hosts = 0
    fl_fleet = 0
    fl_hits = 0
    fl_res = 0
    fl_learned = 0
    fl_full_count = 0
    fl_provs = 0
    for st in (rotating_hostname_probes or {}).values():
        if not isinstance(st, dict):
            continue
        fl_provs += 1
        hs = int(st.get("hosts_sampled", 0))
        fs = int(st.get("fleet_size", 0))
        fl_hosts += hs
        fl_fleet += fs
        if fs > 0 and hs >= fs:
            fl_full_count += 1
        fl_hits += int(st.get("hits", 0))
        fl_res += int(st.get("resolved", 0))
        fl_learned += int(st.get("learned_new", 0))
    fl_cov_pct = round(fl_hosts / fl_fleet * 100.0, 1) if fl_fleet else 0.0
    fl_pct = round(fl_hits / fl_res * 100.0, 2) if fl_res else 100.0
    fl_passed = fl_res > 0 and fl_pct >= 95.0

    # 3. Curated static DNS anchors (v4 + v6)
    st_hits = 0
    st_res = 0
    st_v4 = len((live_dns_probes or {}).get("ultimate_vpn_ipv4", {}))
    st_v6 = len((live_dns_probes or {}).get("ultimate_vpn_ipv6", {}))
    for fam in ("ultimate_vpn_ipv4", "ultimate_vpn_ipv6"):
        for st in (live_dns_probes or {}).get(fam, {}).values():
            if not isinstance(st, dict):
                continue
            st_hits += int(st.get("hits", 0))
            st_res += int(st.get("resolved", 0))
    st_pct = round(st_hits / st_res * 100.0, 2) if st_res else 100.0
    dead_cnt = len(dead_probes or [])
    deg_cnt = len(degraded_probes or [])
    st_passed = st_res > 0 and dead_cnt == 0 and st_pct >= 95.0

    # 4. Safety invariants (0 leaks / 0 bloat across both VPN lists)
    safe_violations = {k: int(v) for k, v in (safety_counts or {}).items() if int(v) != 0}
    safe_passed = len(safe_violations) == 0

    if not safe_passed or (api_total > 0 and api_pct < 95.0):
        status = "FAIL"
    elif (api_total == 0 and fl_res == 0 and st_res == 0) or (not api_passed and api_total > 0) or (not fl_passed and fl_res > 0) or not st_passed:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "mode": "full",
        "status": status,
        "api_full_inventory": {
            "providers_tested": api_providers,
            "hits": api_hits,
            "total_ips": api_total,
            "missed": api_total - api_hits,
            "recall_pct": api_pct,
            "providers_below_99": api_below_99,
            "passed": api_passed,
        },
        "hostname_fleet_sweep": {
            "providers_tested": fl_provs,
            "full_fleet_providers": fl_full_count,
            "hosts_tested": fl_hosts,
            "fleet_total": fl_fleet,
            "coverage_pct": fl_cov_pct,
            "hits": fl_hits,
            "resolved_ips": fl_res,
            "recall_pct": fl_pct,
            "learned_new": fl_learned,
            "passed": fl_passed,
        },
        "static_dns_anchors": {
            "providers_v4": st_v4,
            "providers_v6": st_v6,
            "hits": st_hits,
            "resolved": st_res,
            "recall_pct": st_pct,
            "dead_providers": dead_cnt,
            "degraded_providers": deg_cnt,
            "passed": st_passed,
        },
        "safety_invariants": {
            "checks": {k: int(v) for k, v in (safety_counts or {}).items()},
            "violations": safe_violations,
            "passed": safe_passed,
        },
    }


