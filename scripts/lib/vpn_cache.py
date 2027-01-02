"""
scripts/lib/vpn_cache.py
Sticky seen-IP cache with TTL decay for rotating-DNS VPN providers, plus
confidence-tier and ASN classification helpers shared by VPN builders and
build_vpn_intelligence.py.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from datetime import date, datetime, timezone
from typing import Iterable

DEFAULT_TTL_DAYS = 14
DEFAULT_MAX_PER_SOURCE = 6000

# Sources whose endpoints are served via TTL=0 / rotating DNS pools and benefit
# from sticky seen-IP retention. Deterministic full-inventory API feeds (NordVPN,
# Mullvad, IVPN, AirVPN, PIA, OVPN) are intentionally excluded so retired IPs
# drop out cleanly instead of lingering.
ROTATING_DNS_SOURCES_V4: frozenset[str] = frozenset(
    {
        "Live_Surfshark",
        "Live_HideMe",
        "Live_AzireVPN",
        "Live_FrootVPN",
        "Live_Xeovo",
        "Live_CryptoStorm",
        "Live_VPNTunnel",
        "Live_CyberGhost",
        "Live_PureVPN",
        "Live_ExpressVPN",
        "Live_TunnelBear",
        "Live_VPNGate",
        "Probe_Learned",
    }
)

ROTATING_DNS_SOURCES_V6: frozenset[str] = frozenset(
    {
        "Live_HideMe_v6",
        "Live_AzireVPN_v6",
        "Live_FrootVPN_v6",
        "Live_Xeovo_v6",
        "Live_CryptoStorm_v6",
        "Live_VPNTunnel_v6",
        "Live_ProtonVPN_DNS_v6",
        "Probe_Learned_v6",
    }
)

# Confidence classification for upstream VPN feeds:
#   tier_a_verified: official provider APIs, direct entry/exit inventories
#   tier_b_observed: rotating DNS + sticky cache + third-party VPN aggregates
SOURCE_CONFIDENCE_TIERS: dict[str, str] = {
    "Live_NordVPN": "tier_a_verified",
    "Live_Mullvad": "tier_a_verified",
    "Live_PIA": "tier_a_verified",
    "Live_IVPN": "tier_a_verified",
    "Live_AirVPN": "tier_a_verified",
    "Live_OVPN": "tier_a_verified",
    "Live_ProtonVPN": "tier_a_verified",
    "Live_Windscribe": "tier_a_verified",
    "Live_RiseupVPN": "tier_a_verified",
    "Live_NymVPN": "tier_a_verified",
    "Live_Surfshark_ASN": "tier_a_verified",
    "Gluetun_23_VPNs": "tier_a_verified",
    "Live_Mullvad_v6": "tier_a_verified",
    "Live_AirVPN_v6": "tier_a_verified",
    "Live_ProtonVPN_v6": "tier_a_verified",
    "Live_Surfshark_v6": "tier_a_verified",
    "Live_NordVPN_v6": "tier_a_verified",
    "Live_PureVPN_v6": "tier_a_verified",
    "Live_NymVPN_v6": "tier_a_verified",
    "Live_Surfshark": "tier_b_observed",
    "Live_HideMe": "tier_b_observed",
    "Live_AzireVPN": "tier_b_observed",
    "Live_FrootVPN": "tier_b_observed",
    "Live_Xeovo": "tier_b_observed",
    "Live_CryptoStorm": "tier_b_observed",
    "Live_VPNTunnel": "tier_b_observed",
    "Live_CyberGhost": "tier_b_observed",
    "Live_PureVPN": "tier_b_observed",
    "Live_ExpressVPN": "tier_b_observed",
    "Live_TunnelBear": "tier_b_observed",
    "Live_VPNGate": "tier_b_observed",
    "Probe_Learned": "tier_b_observed",
    "X4BNet_vpn": "tier_b_observed",
    "az0_vpn_ip": "tier_b_observed",
    "Live_HideMe_v6": "tier_b_observed",
    "Live_AzireVPN_v6": "tier_b_observed",
    "Live_FrootVPN_v6": "tier_b_observed",
    "Live_Xeovo_v6": "tier_b_observed",
    "Live_CryptoStorm_v6": "tier_b_observed",
    "Live_VPNTunnel_v6": "tier_b_observed",
    "Live_ProtonVPN_DNS_v6": "tier_b_observed",
    "Probe_Learned_v6": "tier_b_observed",
    "X4BNet_vpn_v6": "tier_b_observed",
}

DEDICATED_VPN_ORG_RE = re.compile(
    r"\b("
    r"mullvad|proton\s*ag|nordvpn|nord\s*security|ivpn|airvpn|ovpn|azirevpn|"
    r"windscribe|surfshark|private\s+internet\s+access|expressvpn|cyberghost|"
    r"hide\.me|frootvpn|xeovo|cryptostorm|torguard|ipvanish|vyprvpn|purevpn|"
    r"vypr|privado|privatevpn|vpnsecure|vpntunnel|tunnelbear|31173\s*services|packethub|cyberzone"
    r")\b",
    re.I,
)

SHARED_HOSTING_ORG_RE = re.compile(
    r"\b("
    r"datacamp|cdn77|m247|tzulo|leaseweb|ovh|hetzner|digitalocean|linode|"
    r"akamai|vultr|choopa|constant|contabo|clouvider|g-?core|hostroyale|"
    r"psychz|quadranet|serverion|scaleway|frantech|buyvm|hostinger|ionos|"
    r"cogent|zayo|level\s*3|telia|arelion|equinix|colocrossing|kamatera|"
    r"performive|hivelocity|zenlayer|sharktech|melbikomas|aeza|stark\s*ind|"
    r"oracle|amazon|aws|google|microsoft|azure|cloudflare|fastly"
    r")\b",
    re.I,
)


def classify_vpn_asn_org(org: str) -> str:
    """Classify an ASN org string into dedicated_vpn, shared_hosting, or other."""
    text = (org or "").strip()
    if not text:
        return "unknown"
    if DEDICATED_VPN_ORG_RE.search(text):
        return "dedicated_vpn"
    if SHARED_HOSTING_ORG_RE.search(text):
        return "shared_hosting"
    return "other"


def _parse_iso_day(value: object, fallback: date) -> date:
    if isinstance(value, str):
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            pass
    return fallback


def empty_cache(ttl_days: int = DEFAULT_TTL_DAYS) -> dict:
    return {
        "schema_version": 1,
        "ttl_days": int(ttl_days),
        "updated_utc": "",
        "ipv4": {},
        "ipv6": {},
    }


def load_vpn_cache(path: str) -> dict:
    if not path or not os.path.exists(path):
        return empty_cache()
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return empty_cache()
        return {
            "schema_version": 1,
            "ttl_days": int(data.get("ttl_days") or DEFAULT_TTL_DAYS),
            "updated_utc": str(data.get("updated_utc") or ""),
            "ipv4": data.get("ipv4") if isinstance(data.get("ipv4"), dict) else {},
            "ipv6": data.get("ipv6") if isinstance(data.get("ipv6"), dict) else {},
        }
    except Exception:
        return empty_cache()


def save_vpn_cache(path: str, cache: dict) -> None:
    abs_path = os.path.abspath(path)
    os.makedirs(os.path.dirname(abs_path), exist_ok=True)
    cache_out = {
        "schema_version": 1,
        "ttl_days": int(cache.get("ttl_days") or DEFAULT_TTL_DAYS),
        "updated_utc": cache.get("updated_utc") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "ipv4": {k: dict(sorted(v.items())) for k, v in sorted((cache.get("ipv4") or {}).items()) if v},
        "ipv6": {k: dict(sorted(v.items())) for k, v in sorted((cache.get("ipv6") or {}).items()) if v},
    }
    lines = ["{"]
    for fam in ("ipv4", "ipv6"):
        lines.append(f'  "{fam}": {{')
        sources = list(cache_out[fam].items())
        for si, (src, entries) in enumerate(sources):
            lines.append(f"    {json.dumps(src)}: {{")
            items = list(entries.items())
            for ei, (ip_s, meta) in enumerate(items):
                comma = "," if ei < len(items) - 1 else ""
                lines.append(
                    f"      {json.dumps(ip_s)}: "
                    f'{json.dumps(meta, separators=(",", ":"), sort_keys=True)}{comma}'
                )
            scomma = "," if si < len(sources) - 1 else ""
            lines.append(f"    }}{scomma}")
        lines.append("  },")
    lines.append(f'  "schema_version": {cache_out["schema_version"]},')
    lines.append(f'  "ttl_days": {cache_out["ttl_days"]},')
    lines.append(f'  "updated_utc": {json.dumps(cache_out["updated_utc"])}')
    lines.append("}\n")
    from lib.iputils import atomic_write_text

    # One compact IP entry per line cuts file size ~35% and git diff churn ~5x
    # compared to indent=2 while keeping per-IP diffs readable.
    atomic_write_text(abs_path, "\n".join(lines))


def update_rotating_source_cache(
    prior_section: dict,
    fresh_by_source: dict[str, Iterable[ipaddress.IPv4Network] | Iterable[ipaddress.IPv6Network]],
    *,
    family: str,
    today: date | None = None,
    ttl_days: int = DEFAULT_TTL_DAYS,
    max_per_source: int = DEFAULT_MAX_PER_SOURCE,
    exclude_nets: Iterable[ipaddress.IPv4Network] | Iterable[ipaddress.IPv6Network] | None = None,
    providers_by_ip: dict[str, dict[str, Iterable[str]]] | None = None,
) -> tuple[dict, dict[str, list], dict[str, dict]]:
    """Merge fresh rotating-DNS single-host IPs into the prior TTL cache.

    Returns:
        updated_section: {source_name: {ip_str: {first_seen, last_seen, hits[, providers]}}}
        merged_nets:     {source_name: [IPv4Network(/32) | IPv6Network(/128)]}
        stats:           {source_name: {fresh, cached_retained, expired, total}}
    """
    is_v6 = family == "ipv6"
    day = today or datetime.now(timezone.utc).date()
    day_s = day.isoformat()
    net_cls = ipaddress.IPv6Network if is_v6 else ipaddress.IPv4Network
    addr_cls = ipaddress.IPv6Address if is_v6 else ipaddress.IPv4Address
    plen = 128 if is_v6 else 32
    allowed_sources = ROTATING_DNS_SOURCES_V6 if is_v6 else ROTATING_DNS_SOURCES_V4
    from lib.iputils import IntervalIndex, IntervalIndexV6

    excl_list = [n for n in (exclude_nets or ()) if (n.version == 6) == is_v6]
    excl_idx = (IntervalIndexV6(excl_list) if is_v6 else IntervalIndex(excl_list)) if excl_list else None

    def _is_excluded(addr) -> bool:
        return bool(excl_idx is not None and excl_idx.contains(str(addr)))

    def _safe_int(val: object, default: int = 0) -> int:
        try:
            return int(val)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return default

    updated: dict[str, dict[str, dict]] = {}
    merged_nets: dict[str, list] = {}
    stats: dict[str, dict] = {}

    all_sources = sorted(set(prior_section.keys()) | set(fresh_by_source.keys()))
    for src in all_sources:
        if src not in allowed_sources:
            continue
        prev_entries = prior_section.get(src) if isinstance(prior_section.get(src), dict) else {}
        fresh_ips: set[str] = set()
        for n in fresh_by_source.get(src, ()):
            try:
                if isinstance(n, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                    if (n.version == 6) != is_v6 or n.prefixlen != plen or not n.network_address.is_global:
                        continue
                    if _is_excluded(n.network_address):
                        continue
                    fresh_ips.add(str(n.network_address))
                else:
                    addr = addr_cls(str(n))
                    if addr.is_global and not _is_excluded(addr):
                        fresh_ips.add(str(addr))
            except ValueError:
                continue

        src_out: dict[str, dict] = {}
        retained = 0
        expired = 0
        src_prov_map = (providers_by_ip or {}).get(src) or {}

        def _merge_provs(prev_val: object, new_val: object) -> list[str]:
            merged_p: set[str] = set()
            if isinstance(prev_val, list):
                for x in prev_val:
                    s = str(x or "").strip()
                    if s:
                        merged_p.add(s)
            if new_val and not isinstance(new_val, (str, bytes)):
                for x in new_val:  # type: ignore[union-attr]
                    s = str(x or "").strip()
                    if s:
                        merged_p.add(s)
            return sorted(merged_p)[:16]

        # Retain unexpired previously observed IPs
        for ip_raw, meta in prev_entries.items():
            try:
                addr = addr_cls(str(ip_raw))
                if not addr.is_global or _is_excluded(addr):
                    continue
                ip_s = str(addr)
            except ValueError:
                continue
            if not isinstance(meta, dict):
                meta = {}
            raw_last_s = meta.get("last_seen")
            try:
                raw_last = date.fromisoformat(str(raw_last_s).strip()[:10])
            except (TypeError, ValueError):
                # Malformed/missing last_seen expires immediately instead of refreshing TTL forever
                expired += 1
                continue
            if (raw_last - day).days > 1:
                # Reject poisoned future-dated entries instead of refreshing TTL to today.
                expired += 1
                continue
            last_seen = min(raw_last, day)
            age_days = (day - last_seen).days
            provs_list = _merge_provs(meta.get("providers"), src_prov_map.get(ip_s))
            if ip_s in fresh_ips:
                first_seen = min(_parse_iso_day(meta.get("first_seen"), day), day).isoformat()
                prev_hits = max(0, _safe_int(meta.get("hits"), 0))
                rec = {
                    "first_seen": first_seen,
                    "last_seen": day_s,
                    "hits": prev_hits + 1,
                }
                if provs_list:
                    rec["providers"] = provs_list
                src_out[ip_s] = rec
            elif age_days <= ttl_days:
                rec = {
                    "first_seen": min(_parse_iso_day(meta.get("first_seen"), last_seen), last_seen).isoformat(),
                    "last_seen": last_seen.isoformat(),
                    "hits": max(1, _safe_int(meta.get("hits"), 1)),
                }
                if provs_list:
                    rec["providers"] = provs_list
                src_out[ip_s] = rec
                retained += 1
            else:
                expired += 1

        # Add brand-new fresh IPs
        for ip_s in sorted(fresh_ips):
            if ip_s not in src_out:
                rec = {
                    "first_seen": day_s,
                    "last_seen": day_s,
                    "hits": 1,
                }
                provs_list = _merge_provs(None, src_prov_map.get(ip_s))
                if provs_list:
                    rec["providers"] = provs_list
                src_out[ip_s] = rec

        # Cap per-source entries (keep most recently seen, highest hits first)
        if len(src_out) > max_per_source:
            keep = sorted(
                src_out.items(),
                key=lambda kv: (kv[1]["last_seen"], kv[1]["hits"], kv[0]),
                reverse=True,
            )[:max_per_source]
            kept_ips = {k for k, _ in keep}
            dropped_ret = sum(1 for k in src_out if k not in kept_ips and k not in fresh_ips)
            retained = max(0, retained - dropped_ret)
            src_out = dict(sorted(keep))

        updated[src] = src_out
        merged_nets[src] = [net_cls(f"{ip_s}/{plen}") for ip_s in sorted(src_out.keys())]
        stats[src] = {
            "fresh": len(fresh_ips),
            "cached_retained": retained,
            "expired": expired,
            "total": len(src_out),
        }

    return updated, merged_nets, stats


def merge_vpn_cache_files(
    existing_path: str,
    v4_update_path: str | None,
    v6_update_path: str | None,
    *,
    ttl_days: int = DEFAULT_TTL_DAYS,
) -> dict:
    """Combine base cache with optional per-family staging cache outputs."""
    merged = load_vpn_cache(existing_path)
    merged["ttl_days"] = int(ttl_days)
    merged["updated_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    for fam, path in (("ipv4", v4_update_path), ("ipv6", v6_update_path)):
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    part = json.load(f)
                section = part.get(fam) if isinstance(part, dict) else None
                if isinstance(section, dict):
                    merged[fam] = section
            except Exception as e:
                import sys

                print(f"[VPN-CACHE] [WARN] Ignoring unreadable staging cache {path}: {e}", file=sys.stderr)
    return merged
