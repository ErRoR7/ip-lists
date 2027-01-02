#!/usr/bin/env python3
"""
build_ultimate_vpn_list.py (VPN / Zero-Datacenter-Collateral Edition)
Builds a pre-collapsed, firewall/EDL-ready IPv4 VPN-only blocklist without
blocking cloud/datacenter networks or mixing in non-VPN feeds (e.g., Tor).

Sources (strictly VPNs):
  1. X4BNet/lists_vpn (output/vpn/ipv4.txt)
  2. az0/vpn_ip (ip.txt)
  3. qdm12/gluetun-servers (all 23 commercial VPN provider JSONs)
  4. Live provider API scrapes & DNS: NordVPN, Mullvad, PIA, IVPN, AirVPN, Surfshark, Hide.me, OVPN, AzireVPN, FrootVPN, Xeovo, CyberGhost, PureVPN, ExpressVPN

Safety guardrails:
  - Explicit IANA bogon / RFC1918 / CGNAT / multicast / reserved strip.
  - Subtracts full Tier 1 Critical Infra (AWS, Azure, GCP, OCI, Cloudflare CDN,
    Fastly, Akamai, GitHub, Apple, Public DNS), Tor Exit Nodes, Good Bots,
    AI Bots, and config/never_block.txt.
  - Rejects overly broad CIDRs (< /18) from third-party VPN CIDR feeds.
  - Outputs 100% collapsed, strictly sorted, overlap-free IPv4 CIDRs.
"""

from __future__ import annotations

import argparse
import io
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
import zipfile
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS,
    TOTAL_IPV4,
    SourceStatus,
    annotate_source_overlap,
    atomic_write_json,
    atomic_write_list,
    collapse_nets,
    curl_get,
    curl_get_bytes,
    doh_resolve_ecs,
    fetch_cdn_and_infra_guard,
    filter_max_prefix,
    load_list_file,
    load_overrides,
    load_source_cache,
    multi_resolve_host,
    overlap_count,
    parse_v4,
    read_zip_member_bounded,
    repo_root,
    save_source_cache,
    save_source_provenance,
    save_source_report,
    subtract_intervals,
)
from lib.vpn_cache import load_vpn_cache, update_rotating_source_cache

GLUETUN_PROVIDERS = [
    "airvpn.json",
    "cyberghost.json",
    "expressvpn.json",
    "fastestvpn.json",
    "giganews.json",
    "hidemyass.json",
    "ipvanish.json",
    "ivpn.json",
    "mullvad.json",
    "nordvpn.json",
    "ovpn.json",
    "privado.json",
    "private internet access.json",
    "privatevpn.json",
    "protonvpn.json",
    "purevpn.json",
    "slickvpn.json",
    "surfshark.json",
    "torguard.json",
    "vpn unlimited.json",
    "vpnsecure.json",
    "vyprvpn.json",
    "windscribe.json",
]


# Display names for the gluetun provider files above (provenance output).
GLUETUN_PROVIDER_NAMES = {
    "airvpn.json": "AirVPN",
    "cyberghost.json": "CyberGhost",
    "expressvpn.json": "ExpressVPN",
    "fastestvpn.json": "FastestVPN",
    "giganews.json": "Giganews",
    "hidemyass.json": "HideMyAss",
    "ipvanish.json": "IPVanish",
    "ivpn.json": "IVPN",
    "mullvad.json": "Mullvad",
    "nordvpn.json": "NordVPN",
    "ovpn.json": "OVPN",
    "privado.json": "Privado",
    "private internet access.json": "Private Internet Access",
    "privatevpn.json": "PrivateVPN",
    "protonvpn.json": "Proton VPN",
    "purevpn.json": "PureVPN",
    "slickvpn.json": "SlickVPN",
    "surfshark.json": "Surfshark",
    "torguard.json": "TorGuard",
    "vpn unlimited.json": "VPN Unlimited",
    "vpnsecure.json": "VPNSecure",
    "vyprvpn.json": "VyprVPN",
    "windscribe.json": "Windscribe",
}

# Display names for the live-scrape feeds in main() (provenance output).
LIVE_PROVIDER_NAMES = {
    "Live_NordVPN": "NordVPN",
    "Live_Mullvad": "Mullvad",
    "Live_PIA": "Private Internet Access",
    "Live_IVPN": "IVPN",
    "Live_AirVPN": "AirVPN",
    "Live_Surfshark": "Surfshark",
    "Live_HideMe": "Hide.me",
    "Live_OVPN": "OVPN",
    "Live_AzireVPN": "AzireVPN",
    "Live_FrootVPN": "FrootVPN",
    "Live_Xeovo": "Xeovo",
    "Live_CryptoStorm": "CryptoStorm",
    "Live_VPNTunnel": "VPNTunnel",
    "Live_RiseupVPN": "RiseupVPN",
    "Live_NymVPN": "NymVPN",
    "Live_Windscribe": "Windscribe",
    "Live_ProtonVPN": "Proton VPN",
    "Live_CyberGhost": "CyberGhost",
    "Live_PureVPN": "PureVPN",
    "Live_ExpressVPN": "ExpressVPN",
    "Live_TunnelBear": "TunnelBear",
    "Live_Surfshark_ASN": "Surfshark",
    "Live_VPNGate": "VPN Gate",
}

# Gluetun providers whose hostnames front rotating round-robin DNS pools;
# resolving them directly with DoH + 14d sticky cache catches IPs that static
# Gluetun snapshots miss (without depending on third-party NC-SA lists).
GLUETUN_LIVE_DNS_SPECS: tuple[tuple[str, str, str], ...] = (
    ("cyberghost.json", "Live_CyberGhost", "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/cyberghost.json"),
    ("purevpn.json", "Live_PureVPN", "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/purevpn.json"),
    ("expressvpn.json", "Live_ExpressVPN", "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/expressvpn.json"),
)


def _intersect_nets(
    a: list[ipaddress.IPv4Network], b: list[ipaddress.IPv4Network]
) -> list[ipaddress.IPv4Network]:
    """Exact address-set intersection a ∩ b via double subtraction."""
    if not a or not b:
        return []
    return subtract_intervals(a, subtract_intervals(a, b))


FROOTVPN_HOSTS = [
    f"{cc}.frootvpn.com"
    for cc in ("se", "nl", "dk", "ch", "pl", "cz", "de", "uk", "fr", "es", "no", "fi", "us", "ca", "ro", "bg", "at")
]

XEOVO_HOSTS = [
    f"{cc}.gw.xeovo.com"
    for cc in ("us", "ca", "uk", "gb", "nl", "de", "se", "no", "fi", "ch", "fr", "es", "it", "pl", "ro", "bg", "at", "be", "cz", "dk", "jp", "sg", "au", "hk", "lu", "lv", "is", "md")
]

CRYPTOSTORM_HOSTS = [
    f"{node}.cstorm.is"
    for node in (
        "newyork", "chicago", "atlanta", "miami", "losangeles", "seattle", "dallas",
        "montreal", "toronto", "london", "amsterdam", "frankfurt", "paris", "zurich",
        "sweden", "finland", "norway", "denmark", "romania", "poland", "spain",
        "italy", "austria", "czech", "tokyo", "singapore", "sydney",
    )
]

VPNTUNNEL_HOSTS = [
    f"{node}.vpntunnel.com"
    for node in (
        "se", "nl", "ch", "pl", "de", "uk", "fr", "es", "no", "fi",
        "dk", "cz", "ro", "bg", "at", "au", "ca", "us", "us-ny", "us-la",
        "us-mia", "us-chi", "us-dal", "jp", "sg", "it", "be", "ie", "pt",
        "hu", "sk", "hr", "lv", "lt", "ee", "lu", "is",
    )
]


def extract_tunnelbear_hosts(zip_bytes: bytes) -> list[str]:
    """Extract *.lazerpenguin.com hostnames from TunnelBear's official OpenVPN zip."""
    remote_re = re.compile(r"^\s*remote\s+([a-z0-9][a-z0-9.-]*\.lazerpenguin\.com)\b", re.I | re.M)
    hosts: set[str] = {"au.lazerpenguin.com", "us.lazerpenguin.com", "fr.lazerpenguin.com"}
    budget = 64 * 1024 * 1024
    used = 0
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for info in zf.infolist()[:500]:
            if info.is_dir():
                continue
            if not info.filename.lower().endswith(".ovpn"):
                continue
            raw = read_zip_member_bounded(zf, info, per_file_cap=1_000_000, remaining_budget=max(0, budget - used))
            used += len(raw)
            text = raw.decode("utf-8", errors="ignore")
            for m in remote_re.findall(text):
                hosts.add(m.lower().rstrip("."))
    return sorted(hosts)


def extract_riseup_ips(data: object) -> list[str]:
    """Extract global IPv4 gateway addresses from RiseupVPN's LEAP eip-service.json."""
    ips: set[str] = set()
    if isinstance(data, dict):
        for gw in data.get("gateways") or []:
            if not isinstance(gw, dict):
                continue
            raw_ip = str(gw.get("ip_address") or "").strip()
            if not raw_ip or ":" in raw_ip:
                continue
            try:
                addr = ipaddress.IPv4Address(raw_ip)
                if addr.is_global:
                    ips.add(str(addr))
            except ValueError:
                pass
    return sorted(ips)


def extract_nym_exit_ips(data: object, version: int = 4) -> list[str]:
    """Extract global exit-gateway IPs (exit_ipr / exit_nr) from Nym's described nodes API."""
    items = data.get("data", data) if isinstance(data, dict) else data
    if not isinstance(items, list):
        return []
    ips: set[str] = set()
    for it in items:
        if not isinstance(it, dict):
            continue
        desc = it.get("description") or {}
        if not isinstance(desc, dict):
            continue
        role = desc.get("declared_role") or {}
        if not (isinstance(role, dict) and (role.get("exit_ipr") or role.get("exit_nr"))):
            continue
        hi = desc.get("host_information") or {}
        if not isinstance(hi, dict):
            continue
        for raw_ip in hi.get("ip_address") or []:
            try:
                addr = ipaddress.ip_address(str(raw_ip).strip())
                if addr.version == version and addr.is_global:
                    ips.add(str(addr))
            except ValueError:
                pass
    return sorted(ips)


def extract_windscribe_ips(data: object) -> list[str]:
    """Extract global IPv4 endpoints from Windscribe's public mob-v2 serverlist JSON."""
    ips: set[str] = set()
    if not isinstance(data, dict):
        return []
    for loc in data.get("data") or []:
        if not isinstance(loc, dict):
            continue
        for grp in loc.get("groups") or []:
            if not isinstance(grp, dict):
                continue
            raw_candidates: list[object] = [grp.get("ping_ip")]
            for node in grp.get("nodes") or []:
                if isinstance(node, dict):
                    raw_candidates.extend([node.get("ip"), node.get("ip2"), node.get("ip3")])
            for raw_ip in raw_candidates:
                if not raw_ip:
                    continue
                try:
                    addr = ipaddress.IPv4Address(str(raw_ip).strip())
                    if addr.is_global:
                        ips.add(str(addr))
                except ValueError:
                    pass
    return sorted(ips)


def extract_azirevpn_pools(data: object) -> list[str]:
    """Extract pool hostnames from https://api.azirevpn.com/v3/locations."""
    pools: set[str] = set()
    if isinstance(data, dict):
        for loc in data.get("locations", []):
            if isinstance(loc, dict):
                pool = loc.get("pool")
                if isinstance(pool, str) and pool.strip():
                    pools.add(pool.strip().rstrip(".").lower())
    return sorted(pools)


def resolve_ipv4_nets(
    hosts: list[str],
    *,
    passes: int = 1,
    workers: int = 16,
    use_doh: bool = True,
    doh_passes: frozenset[int] | None = None,
    use_ecs: bool = False,
) -> list[ipaddress.IPv4Network]:
    """Resolve A records for hostnames into global IPv4 /32 networks using
    system DNS plus public DoH resolvers (and optional EDNS Client Subnet
    multi-vantage queries on pass 0 when ``use_ecs=True``) to capture
    rotating / GeoDNS pools."""
    if not hosts:
        return []

    found: set[ipaddress.IPv4Address] = set()
    for p_idx in range(max(1, passes)):
        if p_idx > 0:
            time.sleep(0.15)
        do_doh = use_doh and (p_idx in doh_passes if doh_passes is not None else p_idx == 0)
        do_ecs = use_ecs and p_idx == 0

        def _lookup(h: str, _doh: bool = do_doh, _ecs: bool = do_ecs) -> set[str]:
            res = multi_resolve_host(h, "A", use_doh=_doh, timeout=5)
            if _ecs:
                try:
                    res.update(doh_resolve_ecs(h, "A", timeout=4))
                except Exception:
                    pass
            return res

        with ThreadPoolExecutor(max_workers=workers) as ex:
            for addrs in ex.map(_lookup, hosts):
                for a in addrs:
                    try:
                        ip = ipaddress.IPv4Address(a)
                        if ip.is_global:
                            found.add(ip)
                    except ValueError:
                        pass
    return [ipaddress.IPv4Network(f"{ip}/32") for ip in sorted(found)]


def parse_ripestat_v4_prefixes(
    raw_json: str,
    *,
    min_prefixlen: int = 18,
    label: str = "Live_Surfshark_ASN",
) -> list[ipaddress.IPv4Network]:
    """Parse and validate RIPEstat announced-prefixes JSON into global IPv4 networks.

    Requires ``status == 'ok'`` and filters out non-global or overly broad CIDRs
    (individual prefix announcements stay capped at ``/18``, matching third-party
    VPN CIDR feed caps; contiguous /24s from the dedicated ASN may still collapse
    to ``/16`` in the final merged list).
    """
    doc = json.loads(raw_json)
    if not isinstance(doc, dict) or doc.get("status") != "ok":
        raise RuntimeError(f"{label}: RIPEstat status is not 'ok'")
    pfxs = [
        p["prefix"]
        for p in ((doc.get("data") or {}).get("prefixes") or [])
        if isinstance(p, dict) and isinstance(p.get("prefix"), str) and ":" not in p["prefix"]
    ]
    raw_nets = [n for n in parse_v4("\n".join(pfxs)) if n.is_global]
    kept, _ = filter_max_prefix(raw_nets, min_prefixlen=min_prefixlen, label=label)
    return kept


def extract_gluetun_hosts(data: object) -> list[str]:
    """Extract unique dotted hostnames from a Gluetun provider server JSON payload."""
    servers = data.get("servers", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
    hosts: set[str] = set()
    for srv in servers:
        if not isinstance(srv, dict):
            continue
        h = srv.get("hostname")
        if isinstance(h, str):
            h_clean = h.strip().lower().rstrip(".")
            if "." in h_clean and not _valid_ipv4(h_clean):
                hosts.add(h_clean)
    return sorted(hosts)


def fetch_gluetun_ips(
    *,
    out_hosts: dict[str, list[str]] | None = None,
) -> tuple[list[ipaddress.IPv4Network], int, dict[str, list[ipaddress.IPv4Network]]]:
    """Fetches all IPv4 server endpoints from qdm12/gluetun-servers.

    Returns (all nets, unique IP count, per-provider nets). The per-provider
    breakdown is what lets main() persist provider provenance before the
    merged list discards the labels. When ``out_hosts`` is supplied, it is
    populated with unique server hostnames per provider JSON filename so
    rotating-DNS providers can be resolved live without re-fetching.
    """
    base = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/"
    host_targets = {fname for fname, _src, _url in GLUETUN_LIVE_DNS_SPECS}

    def fetch_one(fname: str) -> tuple[str, set[str], list[str]]:
        url = base + urllib.parse.quote(fname)
        ips: set[str] = set()
        hosts: list[str] = []
        try:
            data = json.loads(curl_get(url, timeout=25))
            if out_hosts is not None and fname in host_targets:
                hosts = extract_gluetun_hosts(data)
            servers = data.get("servers", []) if isinstance(data, dict) else data
            for srv in servers:
                if not isinstance(srv, dict):
                    continue
                for ip in srv.get("ips", []) or []:
                    if isinstance(ip, str) and ":" not in ip:
                        ips.add(ip)
                for key in ("ip", "wg_ip", "ovpn_ip"):
                    val = srv.get(key)
                    if isinstance(val, str) and ":" not in val:
                        ips.add(val)
        except Exception as e:
            print(f"[WARN] gluetun {fname} failed: {e}", file=sys.stderr)
        return fname, ips, hosts

    all_ips: set[str] = set()
    per_provider: dict[str, list[ipaddress.IPv4Network]] = {}
    with ThreadPoolExecutor(max_workers=10) as ex:
        for fname, ips, hosts in ex.map(fetch_one, GLUETUN_PROVIDERS):
            all_ips.update(ips)
            if out_hosts is not None and hosts:
                out_hosts[fname] = hosts
            if ips:
                display = GLUETUN_PROVIDER_NAMES.get(fname, fname.removesuffix(".json"))
                per_provider[display] = [
                    ipaddress.IPv4Network(f"{ip}/32")
                    for ip in sorted(ips)
                    if _valid_ipv4(ip)
                ]

    nets = []
    for ip in sorted(all_ips):
        try:
            nets.append(ipaddress.IPv4Network(f"{ip}/32"))
        except ValueError:
            pass
    return nets, len(all_ips), per_provider


def _valid_ipv4(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ValueError:
        return False


def extract_hideme_hosts(data: object) -> list[str]:
    """Recursively extracts unique *.hideservers.net hostnames from Hide.me API JSON."""
    hosts: set[str] = set()

    def walk(node: object) -> None:
        if isinstance(node, dict):
            h = node.get("hostname")
            if isinstance(h, str):
                h_clean = h.strip().lower().rstrip(".")
                if h_clean.endswith(".hideservers.net"):
                    hosts.add(h_clean)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(data)
    return sorted(hosts)


def extract_ovpn_ips(data: object) -> list[str]:
    """Extracts unique valid IPv4 server endpoints from OVPN entry API JSON."""
    if not isinstance(data, dict):
        return []
    ips: set[str] = set()
    for dc in data.get("datacenters", []) or []:
        if not isinstance(dc, dict):
            continue
        for srv in dc.get("servers", []) or []:
            if not isinstance(srv, dict):
                continue
            raw_ip = srv.get("ip")
            if not isinstance(raw_ip, str):
                continue
            cand = raw_ip.strip()
            try:
                ipaddress.IPv4Address(cand)
                ips.add(cand)
            except ValueError:
                continue
    return sorted(ips)


def build_exclusions(
    list_dir: str,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv4Network]]:
    """
    Build hard_exclusions (never allowed in VPN list) and hyperscalers (subtracted
    from broad CIDR feeds).
    """
    hard: list[ipaddress.IPv4Network] = [*BOGONS, *load_overrides("never_block.txt")]

    tier1 = load_list_file(os.path.join(list_dir, "dc_tier1_high_credibility.txt"))
    if tier1:
        hard.extend(tier1)
    else:
        hard.extend(fetch_cdn_and_infra_guard())

    # Ensure 0 overlap with Tor, Good Bots, and AI Bots
    for fname in ("tor_exit_nodes_ipv4.txt", "good_bots_ipv4.txt", "ai_bots_ipv4.txt"):
        hard.extend(load_list_file(os.path.join(list_dir, fname)))

    hard_collapsed = collapse_nets(hard)

    hyperscalers: list[ipaddress.IPv4Network] = []
    try:
        hyperscalers = collapse_nets(
            parse_v4(
                curl_get(
                    "https://raw.githubusercontent.com/jhassine/server-ip-addresses/master/data/datacenters.txt"
                )
            )
        )
    except Exception as e:
        print(f"[WARN] jhassine hyperscaler fetch failed: {e}", file=sys.stderr)
        hyperscalers = tier1

    return hard_collapsed, hyperscalers


def main() -> None:
    parser = argparse.ArgumentParser(description="Build VPN IPv4 blocklist.")
    parser.add_argument("out_path", nargs="?", default="lists/ultimate_vpn_ipv4.txt")
    parser.add_argument("--report-dir", default="")
    args = parser.parse_args()

    list_dir = os.path.dirname(os.path.abspath(args.out_path))
    statuses: list[SourceStatus] = []
    cidr_feeds: dict[str, list[ipaddress.IPv4Network]] = {}
    live_feeds: dict[str, list[ipaddress.IPv4Network]] = {}

    # --- Layer 1: VPN CIDR & Endpoint Feeds ---
    for name, urls in [
        ("X4BNet_vpn", ["https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"]),
        # HTTPS only: a plaintext-HTTP fallback would let a network attacker
        # poison the feed. HTTPS failure = source failure (quorum handles it).
        ("az0_vpn_ip", ["https://az0-vpnip-public.oooninja.com/ip.txt"]),
    ]:
        fetched = None
        last_err = ""
        used_url = urls[0]
        for url in urls:
            used_url = url
            try:
                fetched = parse_v4(curl_get(url))
                break
            except Exception as e:
                last_err = str(e)
        if fetched:
            # Cap broad CIDR feeds at /18 to prevent accidental /16 overblocks
            kept, _ = filter_max_prefix(fetched, min_prefixlen=18, label=name)
            if kept:
                cidr_feeds[name] = kept
                statuses.append(SourceStatus(name=name, url=used_url, ok=True, raw_entries=len(kept)))
            else:
                statuses.append(SourceStatus(name=name, url=used_url, ok=False, error="0 valid IPv4 prefixes after prefix cap"))
                print(f"[WARN] {name} failed: 0 valid IPv4 prefixes after prefix cap", file=sys.stderr)
        else:
            statuses.append(SourceStatus(name=name, url=used_url, ok=False, error=last_err or "0 valid IPv4 prefixes parsed"))
            print(f"[WARN] {name} failed: {last_err or '0 valid IPv4 prefixes parsed'}", file=sys.stderr)

    # --- Layer 2: qdm12/gluetun-servers (23 commercial VPN providers) ---
    gluetun_hosts: dict[str, list[str]] = {}
    gt_nets, gt_count, gt_per_provider = fetch_gluetun_ips(out_hosts=gluetun_hosts)
    live_feeds["Gluetun_23_VPNs"] = gt_nets
    statuses.append(
        SourceStatus(
            name="Gluetun_23_VPNs",
            url="https://github.com/qdm12/gluetun-servers",
            ok=gt_count > 0,
            raw_entries=gt_count,
            error="" if gt_count > 0 else "0 servers fetched",
        )
    )
    print(f"Loaded qdm12/gluetun-servers: {gt_count:,} unique IPv4s across {len(GLUETUN_PROVIDERS)} providers")

    # --- Layer 3: Direct Live Provider API Scrapes & Rotating DNS (concurrent) ---
    # Each task is self-contained and returns (name, url, nets_or_None, error_str, from_cache).
    # Running all ~22 independent providers across an 8-worker pool overlaps HTTP
    # timeouts and multi-pass DoH latency while preserving deterministic output order.
    api_specs = [
        (
            "Live_NordVPN",
            "https://api.nordvpn.com/v1/servers?limit=10000",
            lambda raw: sorted({r["station"] for r in json.loads(raw) if r.get("station")}),
            45,
        ),
        (
            "Live_Mullvad",
            "https://api.mullvad.net/www/relays/all/",
            lambda raw: sorted({r["ipv4_addr_in"] for r in json.loads(raw) if r.get("ipv4_addr_in")}),
            35,
        ),
        (
            "Live_PIA",
            "https://serverlist.piaservers.net/vpninfo/servers/v6",
            lambda raw: sorted(
                {
                    s["ip"]
                    for reg in json.loads(raw.splitlines()[0]).get("regions", [])
                    for srvs in reg.get("servers", {}).values()
                    for s in srvs
                    if s.get("ip")
                }
            ),
            35,
        ),
        (
            "Live_IVPN",
            "https://api.ivpn.net/v5/servers.json",
            lambda raw: sorted(
                {
                    h["host"]
                    for proto in ("wireguard", "openvpn")
                    for s in json.loads(raw).get(proto, [])
                    for h in s.get("hosts", [])
                    if h.get("host")
                }
            ),
            35,
        ),
        (
            "Live_AirVPN",
            "https://airvpn.org/api/status/",
            lambda raw: sorted(
                {
                    v
                    for s in json.loads(raw).get("servers", [])
                    for k, v in s.items()
                    if k.startswith("ip_v4_") and v
                }
            ),
            35,
        ),
    ]

    def _run_simple_api(name: str, url: str, extractor, timeout: int):
        try:
            ips = extractor(curl_get(url, timeout=timeout))
            nets = []
            for ip in ips:
                try:
                    nets.append(ipaddress.IPv4Network(f"{ip}/32"))
                except ValueError:
                    pass
            if not nets:
                raise RuntimeError(f"0 valid IPv4 endpoints parsed from {name}")
            return name, url, nets, "", False
        except Exception as e:
            return name, url, None, str(e), False

    def _run_surfshark():
        url = "https://api.surfshark.com/v4/server/clusters/all"
        try:
            d = json.loads(curl_get(url))
            hosts = sorted({c["connectionName"] for c in d if c.get("connectionName")})
            nets = resolve_ipv4_nets(
                hosts,
                passes=5,
                workers=16,
                use_doh=True,
                doh_passes=frozenset({0, 2, 4}),
            )
            if not nets:
                raise RuntimeError("0 IPv4 endpoints resolved from Surfshark clusters")
            return "Live_Surfshark", url, nets, "", False
        except Exception as e:
            return "Live_Surfshark", url, None, str(e), False

    def _run_hideme():
        hm_url = "https://api.hide.me/v1/network/free/en"
        try:
            hm_data = json.loads(curl_get(hm_url, timeout=30))
            hm_hosts = extract_hideme_hosts(hm_data)
            hm_nets = resolve_ipv4_nets(hm_hosts, passes=5, workers=16, use_doh=True)
            if not hm_nets:
                raise RuntimeError("0 IPv4 endpoints resolved from Hide.me API")
            return "Live_HideMe", hm_url, hm_nets, "", False
        except Exception as e:
            return "Live_HideMe", hm_url, None, str(e), False

    def _run_ovpn():
        ov_url = "https://www.ovpn.com/v2/api/client/entry"
        try:
            ov_data = json.loads(curl_get(ov_url, timeout=30))
            ov_ips = extract_ovpn_ips(ov_data)
            if not ov_ips:
                raise RuntimeError("0 IPv4 endpoints parsed from OVPN API")
            return "Live_OVPN", ov_url, [ipaddress.IPv4Network(f"{ip}/32") for ip in ov_ips], "", False
        except Exception as e:
            return "Live_OVPN", ov_url, None, str(e), False

    def _run_azire():
        az_url = "https://api.azirevpn.com/v3/locations"
        try:
            az_data = json.loads(curl_get(az_url, timeout=30))
            az_pools = extract_azirevpn_pools(az_data)
            az_nets = resolve_ipv4_nets(az_pools, passes=1, workers=16)
            if not az_nets:
                raise RuntimeError("0 IPv4 endpoints resolved from AzireVPN API")
            return "Live_AzireVPN", az_url, az_nets, "", False
        except Exception as e:
            return "Live_AzireVPN", az_url, None, str(e), False

    def _run_static_dns(name: str, url: str, host_list: list[str], passes: int, workers: int, label_desc: str):
        try:
            nets = resolve_ipv4_nets(host_list, passes=passes, workers=workers)
            if not nets:
                raise RuntimeError(f"0 IPv4 endpoints resolved from {label_desc}")
            return name, url, nets, "", False
        except Exception as e:
            return name, url, None, str(e), False

    def _run_riseup():
        rs_url = "https://api.black.riseup.net/3/config/eip-service.json"
        try:
            rs_ips = extract_riseup_ips(json.loads(curl_get(rs_url, timeout=25)))
            if not rs_ips:
                raise RuntimeError("0 IPv4 gateways parsed from RiseupVPN API")
            return "Live_RiseupVPN", rs_url, [ipaddress.IPv4Network(f"{ip}/32") for ip in rs_ips], "", False
        except Exception as e:
            return "Live_RiseupVPN", rs_url, None, str(e), False

    def _run_nym():
        nym_url = "https://validator.nymtech.net/api/v1/nym-nodes/described"
        try:
            nym_ips = extract_nym_exit_ips(json.loads(curl_get(nym_url, timeout=35)), version=4)
            if not nym_ips:
                raise RuntimeError("0 IPv4 exit gateways parsed from NymVPN API")
            return "Live_NymVPN", nym_url, [ipaddress.IPv4Network(f"{ip}/32") for ip in nym_ips], "", False
        except Exception as e:
            return "Live_NymVPN", nym_url, None, str(e), False

    def _run_windscribe():
        ws_url = "https://assets.windscribe.com/serverlist/mob-v2/1/1"
        try:
            ws_ips = extract_windscribe_ips(json.loads(curl_get(ws_url, timeout=30)))
            if not ws_ips:
                raise RuntimeError("0 IPv4 endpoints parsed from Windscribe API")
            return "Live_Windscribe", ws_url, [ipaddress.IPv4Network(f"{ip}/32") for ip in ws_ips], "", False
        except Exception as e:
            return "Live_Windscribe", ws_url, None, str(e), False

    def _run_proton():
        pv_url = "https://raw.githubusercontent.com/tn3w/ProtonVPN-IPs/master/protonvpn_ips.txt"
        try:
            pv_nets, _ = filter_max_prefix(
                [n for n in parse_v4(curl_get(pv_url, timeout=30)) if n.is_global],
                min_prefixlen=18,
                label="Live_ProtonVPN",
            )
            if not pv_nets:
                raise RuntimeError("0 IPv4 entries parsed from ProtonVPN feed")
            return "Live_ProtonVPN", pv_url, pv_nets, "", False
        except Exception as e:
            return "Live_ProtonVPN", pv_url, None, str(e), False

    def _run_gluetun_dns(fname: str, src_name: str, src_url: str):
        hosts = gluetun_hosts.get(fname) or []
        if not hosts:
            return src_name, src_url, None, "0 hostnames from Gluetun JSON", False
        try:
            nets = resolve_ipv4_nets(hosts, passes=2, workers=16, use_doh=True)
            if not nets:
                raise RuntimeError(f"0 IPv4 endpoints resolved from {len(hosts)} hostnames")
            return src_name, src_url, nets, "", False
        except Exception as e:
            return src_name, src_url, None, str(e), False

    def _run_tunnelbear():
        tb_url = "https://s3.amazonaws.com/tunnelbear/linux/openvpn.zip"
        try:
            tb_hosts = extract_tunnelbear_hosts(curl_get_bytes(tb_url, timeout=30))
            tb_nets = resolve_ipv4_nets(tb_hosts, passes=3, workers=16, use_doh=True, use_ecs=True)
            if not tb_nets:
                raise RuntimeError(f"0 IPv4 endpoints resolved from {len(tb_hosts)} TunnelBear hostnames")
            return "Live_TunnelBear", tb_url, tb_nets, "", False
        except Exception as e:
            return "Live_TunnelBear", tb_url, None, str(e), False

    def _run_surfshark_asn():
        ss_asn_url = "https://stat.ripe.net/data/announced-prefixes/data.json?sourceapp=error7-ip-lists&resource=AS209854"
        ss_asn_cache = "ripestat_as209854_v4.json"
        from_cache = False
        try:
            ss_asn_nets: list[ipaddress.IPv4Network] = []
            raw_ss = load_source_cache(ss_asn_cache, ttl_sec=72 * 3600)
            if raw_ss:
                try:
                    ss_asn_nets = parse_ripestat_v4_prefixes(raw_ss, min_prefixlen=18, label="Live_Surfshark_ASN")
                    if ss_asn_nets:
                        from_cache = True
                except Exception:
                    ss_asn_nets = []
            if not ss_asn_nets:
                try:
                    fresh_ss = curl_get(ss_asn_url, timeout=25)
                    ss_asn_nets = parse_ripestat_v4_prefixes(fresh_ss, min_prefixlen=18, label="Live_Surfshark_ASN")
                    if not ss_asn_nets:
                        raise RuntimeError("0 IPv4 prefixes parsed from RIPEstat AS209854")
                    save_source_cache(ss_asn_cache, fresh_ss)
                except Exception:
                    stale_ss = load_source_cache(ss_asn_cache, ttl_sec=30 * 86400)
                    if not stale_ss:
                        raise
                    ss_asn_nets = parse_ripestat_v4_prefixes(stale_ss, min_prefixlen=18, label="Live_Surfshark_ASN")
                    if not ss_asn_nets:
                        raise RuntimeError("0 IPv4 prefixes parsed from stale RIPEstat AS209854 cache")
                    from_cache = True
            return "Live_Surfshark_ASN", ss_asn_url, ss_asn_nets, "", from_cache
        except Exception as e:
            return "Live_Surfshark_ASN", ss_asn_url, None, str(e), False

    def _run_vpngate():
        vg_url = "https://www.vpngate.net/api/iphone/"
        try:
            from lib.vpn_hosts import ProviderHarvest, extract_vpngate_csv

            vg_raw = curl_get(vg_url, timeout=25)
            has_vg_rows = any(
                line.strip() and not line.startswith(("*", "#")) and line.count(",") >= 6
                for line in vg_raw.splitlines()
            )
            vg_dbip = None
            if has_vg_rows:
                try:
                    from lib.dbip import DbipTables, ensure_dataset

                    dbip_cache_dir = os.path.join(repo_root(), ".dbip-cache")
                    if not os.path.isfile(os.path.join(dbip_cache_dir, "dbip-asn-ipv4.csv")):
                        ensure_dataset(dbip_cache_dir, offline=False)
                    if os.path.isfile(os.path.join(dbip_cache_dir, "dbip-asn-ipv4.csv")):
                        vg_dbip = DbipTables(dbip_cache_dir)
                except Exception as db_exc:
                    print(f"[WARN] Live_VPNGate DB-IP Lite unavailable ({db_exc}); failing closed to public-vpn-* relays only", file=sys.stderr)
                    vg_dbip = None
            vg_hv = ProviderHarvest(provider="VPN Gate")
            extract_vpngate_csv(vg_raw, vg_hv, "vpngate_tsukuba_api", dbip_tables=vg_dbip)
            vg_ips = sorted({ip for r in vg_hv.hosts.values() for ip in r.listed_ipv4})
            vg_nets = [ipaddress.IPv4Network(f"{ip}/32") for ip in vg_ips]
            if not vg_nets:
                raise RuntimeError("0 safe hosting/academic IPv4 relays extracted from VPN Gate")
            return "Live_VPNGate", vg_url, vg_nets, "", False
        except Exception as e:
            return "Live_VPNGate", vg_url, None, str(e), False

    live_tasks = [
        *[lambda n=n, u=u, ex=ex, t=t: _run_simple_api(n, u, ex, t) for n, u, ex, t in api_specs],
        _run_surfshark,
        _run_hideme,
        _run_ovpn,
        _run_azire,
        lambda: _run_static_dns("Live_FrootVPN", "https://frootvpn.com", FROOTVPN_HOSTS, 2, 12, "FrootVPN gateways"),
        lambda: _run_static_dns("Live_Xeovo", "https://xeovo.com", XEOVO_HOSTS, 2, 16, "Xeovo gateways"),
        lambda: _run_static_dns("Live_CryptoStorm", "https://cryptostorm.is", CRYPTOSTORM_HOSTS, 2, 16, "CryptoStorm gateways"),
        lambda: _run_static_dns("Live_VPNTunnel", "https://vpntunnel.com", VPNTUNNEL_HOSTS, 2, 16, "VPNTunnel gateways"),
        _run_riseup,
        _run_nym,
        _run_windscribe,
        _run_proton,
        *[lambda fn=fn, sn=sn, su=su: _run_gluetun_dns(fn, sn, su) for fn, sn, su in GLUETUN_LIVE_DNS_SPECS],
        _run_tunnelbear,
        _run_surfshark_asn,
        _run_vpngate,
    ]
    cached_only_sources: set[str] = set()
    with ThreadPoolExecutor(max_workers=8) as ex:
        for name, url, nets, err, from_cache in ex.map(lambda fn: fn(), live_tasks):
            if nets is not None:
                live_feeds[name] = nets
                if from_cache:
                    cached_only_sources.add(name)
                statuses.append(SourceStatus(name=name, url=url, ok=True, raw_entries=len(nets)))
            else:
                statuses.append(SourceStatus(name=name, url=url, ok=False, error=err))
                if err != "0 hostnames from Gluetun JSON":
                    print(f"[WARN] {name} failed: {err}", file=sys.stderr)

    # --- Sticky Seen-IP Cache (TTL decay for rotating-DNS providers) ---
    # Keeps recently observed IPs from TTL=0 round-robin pools across runs
    # while leaving source status counts strictly equal to fresh observations.
    base_cache_path = os.path.join(repo_root(), "lists", "vpn_observed_cache.json")
    prior_cache = load_vpn_cache(base_cache_path)
    never_block = load_overrides("never_block.txt")
    updated_v4_cache, merged_rotating, cache_stats = update_rotating_source_cache(
        prior_cache.get("ipv4", {}),
        live_feeds,
        family="ipv4",
        exclude_nets=list(BOGONS) + list(never_block),
    )
    for src_name, nets_merged in merged_rotating.items():
        if nets_merged:
            live_feeds[src_name] = nets_merged
            if src_name == "Probe_Learned":
                statuses.append(
                    SourceStatus(
                        name="Probe_Learned",
                        url="https://error7.github.io/ip-lists/lists/vpn_intel/probe_learned_all_ipv4.txt",
                        ok=True,
                        raw_entries=len(nets_merged),
                    )
                )
    total_ret = sum(s["cached_retained"] for s in cache_stats.values())
    total_exp = sum(s["expired"] for s in cache_stats.values())
    print(f"  Sticky DNS cache (v4):  +{total_ret:,} retained, -{total_exp:,} expired across {len(cache_stats)} rotating sources")
    cache_out_dir = args.report_dir or list_dir
    os.makedirs(cache_out_dir, exist_ok=True)
    cache_v4_path = os.path.join(cache_out_dir, "vpn_observed_cache_v4.json")
    atomic_write_json(cache_v4_path, {"ipv4": updated_v4_cache, "stats": cache_stats}, indent=2, sort_keys=True)

    # --- Layer 4: Strict Cloud / CDN / DNS / Tor / Good-Bot Guardrails ---
    hard_exclusions, hyperscalers = build_exclusions(list_dir)

    raw_cidr_merged = collapse_nets(n for nets in cidr_feeds.values() for n in nets)
    safe_cidr = subtract_intervals(raw_cidr_merged, hard_exclusions + hyperscalers)

    # Apply hyperscaler guard to Live_ProtonVPN (third-party aggregate feed) and Live_Surfshark_ASN (BGP prefixes)
    for guarded_feed in ("Live_ProtonVPN", "Live_Surfshark_ASN"):
        if guarded_feed in live_feeds:
            live_feeds[guarded_feed] = subtract_intervals(live_feeds[guarded_feed], hyperscalers)

    all_live_nets = [n for nets in live_feeds.values() for n in nets]
    final_nets = subtract_intervals(safe_cidr + all_live_nets, hard_exclusions)

    fresh_ok = sum(1 for s in statuses if s.ok and s.name != "Probe_Learned" and s.name not in cached_only_sources)
    if fresh_ok < 2:
        raise RuntimeError(
            f"Ultimate VPN IPv4 quorum not met: only {fresh_ok} fresh upstream source(s) succeeded (refusing cache-only build)"
        )

    if not final_nets:
        raise RuntimeError("Refusing to write empty ultimate_vpn_ipv4.txt")

    atomic_write_list(args.out_path, final_nets)

    # --- Per-provider provenance -------------------------------------------
    # The merge above discards which provider each range came from; persist
    # that attribution NOW, while it still exists: each provider's ranges
    # that actually survived into the final list (post-exclusion, and
    # intersected with the final address set). Written next to the list —
    # in run_all that is the staging dir, and validate_and_score.py
    # promotes it into lists/provenance/. Consumed by build_enrichment.py
    # for the manifest's top_providers and the weekly sidecar's
    # vpn_provider column. Aggregate feeds (X4BNet, az0) are not providers
    # and are deliberately not attributed.
    provider_sources: dict[str, list[ipaddress.IPv4Network]] = {}
    for prov, nets in gt_per_provider.items():
        provider_sources.setdefault(prov, []).extend(nets)
    for feed_name, prov in LIVE_PROVIDER_NAMES.items():
        if feed_name in live_feeds:
            provider_sources.setdefault(prov, []).extend(live_feeds[feed_name])
    # Preserve per-IP provider attribution stored on Probe_Learned sticky-cache entries.
    for ip_s, meta in (updated_v4_cache.get("Probe_Learned") or {}).items():
        if not isinstance(meta, dict):
            continue
        provs = meta.get("providers")
        if not isinstance(provs, list) or not provs:
            continue
        try:
            net = ipaddress.IPv4Network(f"{ip_s}/32")
        except ValueError:
            continue
        for prov in provs:
            p_str = str(prov or "").strip()
            if p_str:
                provider_sources.setdefault(p_str, []).append(net)
    provenance: dict[str, list[str]] = {}
    for prov, nets in sorted(provider_sources.items()):
        cleaned = subtract_intervals(collapse_nets(nets), hard_exclusions)
        kept = _intersect_nets(cleaned, final_nets)
        if kept:
            provenance[prov] = [str(n) for n in kept]
    prov_dir = os.path.join(list_dir, "provenance")
    os.makedirs(prov_dir, exist_ok=True)
    prov_path = os.path.join(prov_dir, "ultimate_vpn_ipv4_providers.json")
    atomic_write_json(prov_path, {"list": "ultimate_vpn_ipv4", "providers": provenance}, indent=2, sort_keys=True)
    print(f"  Provider provenance:    {len(provenance)} providers -> {prov_path}")

    final_ips = sum(n.num_addresses for n in final_nets)
    print("\n=== VPN ULTIMATE LIST ===")
    print(f"  Total entries:          {len(final_nets):,} (0.0% bloat)")
    print(f"  Unique IPv4s:           {final_ips:,} ({final_ips / TOTAL_IPV4 * 100:.4f}% of IPv4)")
    print(f"  IPs per entry:          {final_ips / len(final_nets):,.1f}")
    print(f"  Hard exclusion overlap: {overlap_count(final_nets, hard_exclusions):,} IPs")

    vpn_per_source: dict[str, list[ipaddress.IPv4Network]] = {
        **cidr_feeds,
        **{k: v for k, v in live_feeds.items() if v},
    }
    # Exclusive Tier A / Tier B sets vs third-party aggregates (X4BNet, az0)
    # and vs each other — persisted for build_vpn_intelligence.py to further
    # subtract all other published non-VPN lists and write lists/vpn_intel/*.txt.
    tier_a_raw = [n for nets in gt_per_provider.values() for n in nets]
    tier_b_raw: list[ipaddress.IPv4Network] = []
    from lib.vpn_cache import SOURCE_CONFIDENCE_TIERS, ROTATING_DNS_SOURCES_V4

    for fname, fnets in live_feeds.items():
        if fname in ROTATING_DNS_SOURCES_V4:
            tier_b_raw.extend(fnets)
        elif SOURCE_CONFIDENCE_TIERS.get(fname) == "tier_a_verified":
            tier_a_raw.extend(fnets)
    agg_v4 = collapse_nets(n for nets in cidr_feeds.values() for n in nets)
    tier_a_clean = _intersect_nets(subtract_intervals(collapse_nets(tier_a_raw), hard_exclusions), final_nets)
    tier_b_clean = _intersect_nets(subtract_intervals(collapse_nets(tier_b_raw), hard_exclusions), final_nets)
    tier_a_excl = subtract_intervals(tier_a_clean, agg_v4 + tier_b_clean)
    tier_b_excl = subtract_intervals(tier_b_clean, agg_v4 + tier_a_clean)
    tier_excl_path = os.path.join(cache_out_dir, "vpn_tier_exclusive_v4.json")
    atomic_write_json(
        tier_excl_path,
        {
            "basis": "vs_aggregates_and_other_lists",
            "tier_a": [str(n) for n in tier_a_excl],
            "tier_b": [str(n) for n in tier_b_excl],
            "curated_live_new": [str(n) for n in tier_b_excl],
        },
        indent=2,
    )
    print(f"  Exclusive vs aggs (v4): Tier A={len(tier_a_excl):,}, Tier B={len(tier_b_excl):,}")

    annotate_source_overlap(statuses, vpn_per_source)
    save_source_provenance(list_dir, "ultimate_vpn_ipv4", vpn_per_source, allowed_nets=final_nets)
    if args.report_dir:
        save_source_report(args.report_dir, "ultimate_vpn", statuses)


if __name__ == "__main__":
    main()
