#!/usr/bin/env python3
"""
scripts/lib/vpn_hosts.py
Full VPN hostname inventory: harvest EVERY known server hostname per provider
from every public source this project already trusts (Gluetun provider JSONs,
live provider APIs, curated gateway lists, reference probe hosts) plus
additional providers with verifiable public server lists, then resolve every
host (A + AAAA) each run.

This replaces the old spot check (8-16 reference hosts/provider and a
12-host/hour rotating sample) with a full-fleet check. Nothing here weakens
existing guardrails: callers filter every learned/published IP through the
same hard exclusions (bogons, never_block, Tier 1, Tor, good/AI bots) used
by validate_and_score.py, and only bare host IPs are ever emitted (no CIDR
expansion, so no broad-prefix risk).

Fetched content is data: hostnames are validated against a strict pattern
and per-provider domain expectations where a source is a generic scrape.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from lib.iputils import curl_get

GLUETUN_BASE = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/"

# filename -> display name (mirrors build_ultimate_vpn_list.GLUETUN_PROVIDER_NAMES;
# duplicated here so this lib has no builder import cycle — a unit test pins
# the two registries together).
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

# Canonical display-name aliases (reference_ips / provenance spellings).
PROVIDER_ALIASES = {
    "PIA": "Private Internet Access",
    "ProtonVPN": "Proton VPN",
    "Proton": "Proton VPN",
}

_HOST_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"
)


def canonical_provider(name: str) -> str:
    return PROVIDER_ALIASES.get(name, name)


def provider_slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", canonical_provider(name).lower()).strip("_")
    return s or "unknown"


def clean_host(raw: object) -> str | None:
    """Return a validated lowercase hostname, or None. Rejects IPs, wildcards,
    underscores, and anything that is not a plain dotted DNS name."""
    if not isinstance(raw, str):
        return None
    h = raw.strip().lower().rstrip(".")
    if not h or "*" in h or "_" in h or " " in h:
        return None
    try:
        ipaddress.ip_address(h)
        return None  # bare IP, not a hostname
    except ValueError:
        pass
    return h if _HOST_RE.match(h) else None


@dataclass
class HostRecord:
    host: str
    sources: set[str] = field(default_factory=set)
    listed_ipv4: set[str] = field(default_factory=set)
    listed_ipv6: set[str] = field(default_factory=set)
    city: str = ""
    country_hint: str = ""
    protocols: set[str] = field(default_factory=set)
    owned: bool | None = None
    multihop: bool = False


@dataclass
class ProviderHarvest:
    provider: str
    hosts: dict[str, HostRecord] = field(default_factory=dict)
    source_status: list[dict] = field(default_factory=list)

    def add(
        self,
        host: object,
        source: str,
        ipv4: object = None,
        ipv6: object = None,
        *,
        city: object = None,
        country_hint: object = None,
        protocols: object = None,
        owned: bool | None = None,
        multihop: bool = False,
    ) -> None:
        h = clean_host(host)
        if h is None:
            return
        rec = self.hosts.setdefault(h, HostRecord(host=h))
        rec.sources.add(source)
        for val, acc, cls in ((ipv4, rec.listed_ipv4, ipaddress.IPv4Address),
                              (ipv6, rec.listed_ipv6, ipaddress.IPv6Address)):
            if isinstance(val, str) and val.strip():
                try:
                    acc.add(str(cls(val.strip())))
                except ValueError:
                    pass
        if isinstance(city, str) and city.strip() and not rec.city:
            rec.city = city.strip()[:64]
        if isinstance(country_hint, str) and country_hint.strip() and not rec.country_hint:
            rec.country_hint = country_hint.strip()[:64]
        if protocols:
            if isinstance(protocols, str):
                protocols = [protocols]
            for pr in protocols:
                p_clean = str(pr or "").strip().lower()
                if p_clean in ("wireguard", "openvpn", "ikev2", "socks5", "shadowsocks", "nordlynx", "stealth", "tcp", "udp"):
                    rec.protocols.add("wireguard" if p_clean == "nordlynx" else p_clean)
        if isinstance(owned, bool) and rec.owned is None:
            rec.owned = owned
        if multihop:
            rec.multihop = True


# ---------------------------------------------------------------------------
# Extractors (pure; unit-tested with fixture payloads)
# ---------------------------------------------------------------------------

def extract_gluetun(data: object, harvest: ProviderHarvest, source: str) -> int:
    servers = data.get("servers", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
    n = 0
    for srv in servers:
        if not isinstance(srv, dict):
            continue
        host = srv.get("hostname")
        if clean_host(host) is None:
            continue
        ips = [i for i in (srv.get("ips") or []) if isinstance(i, str)]
        for key in ("ip", "wg_ip", "ovpn_ip"):
            if isinstance(srv.get(key), str):
                ips.append(srv[key])
        v4 = [i for i in ips if ":" not in i]
        v6 = [i for i in ips if ":" in i]
        protos = []
        vpn_type = str(srv.get("vpn") or "").strip().lower()
        if vpn_type in ("wireguard", "openvpn"):
            protos.append(vpn_type)
        if srv.get("wg_ip") or srv.get("wgpubkey"):
            protos.append("wireguard")
        if srv.get("ovpn_ip") or srv.get("tcp") or srv.get("udp"):
            protos.append("openvpn")
        harvest.add(
            host,
            source,
            ipv4=v4[0] if v4 else None,
            ipv6=v6[0] if v6 else None,
            city=srv.get("city"),
            country_hint=srv.get("country"),
            protocols=protos,
            owned=srv.get("owned") if isinstance(srv.get("owned"), bool) else None,
            multihop=bool(srv.get("multihop") or srv.get("multihop_only")),
        )
        rec = harvest.hosts[clean_host(host)]  # type: ignore[index]
        for i in v4:
            try:
                rec.listed_ipv4.add(str(ipaddress.IPv4Address(i)))
            except ValueError:
                pass
        for i in v6:
            try:
                rec.listed_ipv6.add(str(ipaddress.IPv6Address(i)))
            except ValueError:
                pass
        n += 1
    return n


def extract_nord(data: object, harvest: ProviderHarvest, source: str) -> int:
    n = 0
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict) and clean_host(row.get("hostname")):
                city = None
                country = None
                locs = row.get("locations")
                if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                    c_obj = locs[0].get("country") or {}
                    if isinstance(c_obj, dict):
                        country = c_obj.get("name") or c_obj.get("code")
                        city_obj = c_obj.get("city") or {}
                        if isinstance(city_obj, dict):
                            city = city_obj.get("name")
                protos = []
                for tech in row.get("technologies") or []:
                    if not isinstance(tech, dict):
                        continue
                    ident = str(tech.get("identifier") or "").lower()
                    if "wireguard" in ident or "nordlynx" in ident:
                        protos.append("wireguard")
                    elif "openvpn" in ident:
                        protos.append("openvpn")
                    elif "ikev2" in ident:
                        protos.append("ikev2")
                multihop = any(
                    isinstance(g, dict) and "double" in str(g.get("identifier") or "").lower()
                    for g in (row.get("groups") or [])
                )
                harvest.add(
                    row["hostname"],
                    source,
                    ipv4=row.get("station"),
                    ipv6=row.get("ipv6_station"),
                    city=city,
                    country_hint=country,
                    protocols=protos,
                    multihop=multihop,
                )
                n += 1
    return n


def extract_mullvad(data: object, harvest: ProviderHarvest, source: str) -> int:
    n = 0
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict):
                host = row.get("fqdn") or row.get("hostname")
                if clean_host(host):
                    ptype = str(row.get("type") or "").strip().lower()
                    harvest.add(
                        host,
                        source,
                        ipv4=row.get("ipv4_addr_in"),
                        ipv6=row.get("ipv6_addr_in"),
                        city=row.get("city_name"),
                        country_hint=row.get("country_name") or row.get("country_code"),
                        protocols=[ptype] if ptype else None,
                        owned=row.get("owned") if isinstance(row.get("owned"), bool) else None,
                    )
                    n += 1
                # Intentionally skip row["socks_name"]: Mullvad's *-wg-socks5-*
                # DNS names resolve to internal RFC1918 WireGuard addresses
                # (10.124.x.x), not public exit IPs.
    return n


def extract_pia(raw: str, harvest: ProviderHarvest, source: str) -> int:
    n = 0
    try:
        doc = json.loads(raw.splitlines()[0])
    except Exception:
        return 0
    for reg in doc.get("regions", []) if isinstance(doc, dict) else []:
        if not isinstance(reg, dict):
            continue
        dns = reg.get("dns")
        if clean_host(dns):
            harvest.add(dns, source)
            n += 1
        for srvs in (reg.get("servers") or {}).values():
            for s in srvs or []:
                if isinstance(s, dict) and clean_host(s.get("cn")):
                    harvest.add(s["cn"], source, ipv4=s.get("ip"))
                    n += 1
    return n


def extract_ivpn(data: object, harvest: ProviderHarvest, source: str) -> int:
    n = 0
    if isinstance(data, dict):
        for proto in ("wireguard", "openvpn"):
            for srv in data.get(proto, []) or []:
                if not isinstance(srv, dict):
                    continue
                city = srv.get("city")
                country = srv.get("country") or srv.get("country_code")
                if clean_host(srv.get("gateway")):
                    harvest.add(srv["gateway"], source, city=city, country_hint=country, protocols=[proto])
                    n += 1
                for h in srv.get("hosts", []) or []:
                    if not isinstance(h, dict):
                        continue
                    for key in ("hostname", "dns_name"):
                        if clean_host(h.get(key)):
                            harvest.add(h[key], source, ipv4=h.get("host"), city=city, country_hint=country, protocols=[proto])
                            n += 1
    return n


def extract_airvpn(data: object, harvest: ProviderHarvest, source: str) -> int:
    """AirVPN status API lists entry IPs per named server but no hostname;
    the public DNS names are <cc>.vpn.airdns.org / <cc>.ipv6.vpn.airdns.org
    (already the reference-probe hosts). Harvest those per country_code
    present in the API — derived from API data, not invented — and attach
    the listed entry IPs to a synthetic per-server record keyed by the
    country host so no listed IP is lost."""
    n = 0
    if isinstance(data, dict):
        for srv in data.get("servers", []) or []:
            if not isinstance(srv, dict):
                continue
            cc = str(srv.get("country_code") or "").strip().lower()
            if not re.fullmatch(r"[a-z]{2}", cc):
                continue
            for host in (f"{cc}.vpn.airdns.org", f"{cc}.ipv6.vpn.airdns.org"):
                harvest.add(host, source)
                rec = harvest.hosts[host]
                for k, v in srv.items():
                    if not isinstance(v, str):
                        continue
                    if k.startswith("ip_v4_"):
                        try:
                            rec.listed_ipv4.add(str(ipaddress.IPv4Address(v)))
                        except ValueError:
                            pass
                    elif k.startswith("ip_v6_"):
                        try:
                            rec.listed_ipv6.add(str(ipaddress.IPv6Address(v)))
                        except ValueError:
                            pass
                n += 1
    return n


def extract_surfshark(data: object, harvest: ProviderHarvest, source: str) -> int:
    n = 0
    if isinstance(data, list):
        for row in data:
            if isinstance(row, dict) and clean_host(row.get("connectionName")):
                harvest.add(
                    row["connectionName"],
                    source,
                    city=row.get("location"),
                    country_hint=row.get("country") or row.get("countryCode"),
                    multihop=str(row.get("type") or "").lower() == "double",
                )
                n += 1
    return n


def extract_hideme(data: object, harvest: ProviderHarvest, source: str) -> int:
    n = 0

    def walk(node: object) -> None:
        nonlocal n
        if isinstance(node, dict):
            h = clean_host(node.get("hostname"))
            if h and h.endswith(".hideservers.net"):
                harvest.add(h, source)
                # v4/v6 sibling names are the provider's documented scheme
                # (build_ipv6_lists.extract_hideme_v6_hosts does the same).
                if h.endswith("-v4.hideservers.net"):
                    harvest.add(h[: -len("-v4.hideservers.net")] + "-v6.hideservers.net", source)
                elif h.endswith("-v6.hideservers.net"):
                    harvest.add(h[: -len("-v6.hideservers.net")] + "-v4.hideservers.net", source)
                n += 1
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(data)
    return n


def extract_ovpn(data: object, harvest: ProviderHarvest, source: str) -> int:
    n = 0
    if isinstance(data, dict):
        for dc in data.get("datacenters", []) or []:
            if not isinstance(dc, dict):
                continue
            for pool in dc.get("pools", []) or []:
                if clean_host(pool):
                    harvest.add(pool, source)
                    n += 1
            for srv in dc.get("servers", []) or []:
                if isinstance(srv, dict) and clean_host(srv.get("ptr")):
                    harvest.add(srv["ptr"], source, ipv4=srv.get("ip"))
                    n += 1
    return n


def extract_azire(data: object, harvest: ProviderHarvest, source: str) -> int:
    n = 0
    if isinstance(data, dict):
        for loc in data.get("locations", []) or []:
            if isinstance(loc, dict) and clean_host(loc.get("pool")):
                harvest.add(loc["pool"], source)
                n += 1
    return n


def extract_riseup(data: object, harvest: ProviderHarvest, source: str) -> int:
    """RiseupVPN LEAP eip-service.json: gateways[].host + ip_address."""
    n = 0
    if isinstance(data, dict):
        for gw in data.get("gateways") or []:
            if not isinstance(gw, dict):
                continue
            host = gw.get("host")
            ip_s = str(gw.get("ip_address") or "").strip()
            v4 = ip_s if (ip_s and ":" not in ip_s) else None
            v6 = ip_s if (ip_s and ":" in ip_s) else None
            if clean_host(host):
                harvest.add(host, source, ipv4=v4, ipv6=v6)
                n += 1
    return n


def extract_nym(data: object, harvest: ProviderHarvest, source: str) -> int:
    """Nym validator API: exit gateways only (exit_ipr / exit_nr)."""
    items = data.get("data", data) if isinstance(data, dict) else data
    n = 0
    if not isinstance(items, list):
        return 0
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
        host = hi.get("hostname")
        if not clean_host(host):
            continue
        ips = [str(x).strip() for x in (hi.get("ip_address") or []) if x]
        v4s = [x for x in ips if ":" not in x]
        v6s = [x for x in ips if ":" in x]
        harvest.add(host, source, ipv4=v4s[0] if v4s else None, ipv6=v6s[0] if v6s else None)
        rec = harvest.hosts[clean_host(host)]  # type: ignore[index]
        for x in v4s:
            try:
                rec.listed_ipv4.add(str(ipaddress.IPv4Address(x)))
            except ValueError:
                pass
        for x in v6s:
            try:
                rec.listed_ipv6.add(str(ipaddress.IPv6Address(x)))
            except ValueError:
                pass
        n += 1
    return n


def extract_windscribe(data: object, harvest: ProviderHarvest, source: str) -> int:
    """Windscribe public mob-v2 serverlist JSON."""
    n = 0
    if not isinstance(data, dict):
        return 0
    for loc in data.get("data") or []:
        if not isinstance(loc, dict):
            continue
        for grp in loc.get("groups") or []:
            if not isinstance(grp, dict):
                continue
            ping_ip = grp.get("ping_ip")
            for hkey in ("wg_endpoint", "ovpn_x509"):
                h = grp.get(hkey)
                if clean_host(h):
                    harvest.add(h, source, ipv4=ping_ip if hkey == "ovpn_x509" else None)
                    n += 1
            for node in grp.get("nodes") or []:
                if not isinstance(node, dict):
                    continue
                nh = node.get("hostname")
                if not clean_host(nh):
                    continue
                harvest.add(nh, source, ipv4=node.get("ip"))
                rec = harvest.hosts[clean_host(nh)]  # type: ignore[index]
                for k in ("ip", "ip2", "ip3"):
                    v = node.get(k)
                    if v:
                        try:
                            rec.listed_ipv4.add(str(ipaddress.IPv4Address(str(v).strip())))
                        except ValueError:
                            pass
                n += 1
    return n


def extract_proton_logicals(data: object, harvest: ProviderHarvest, source: str) -> int:
    """ProtonVPN LogicalServers JSON (e.g. tn3w/ProtonVPN-IPs mirror):
    extracts Domain + per-server EntryIP and ExitIP (global addresses only)."""
    srvs = data.get("LogicalServers", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
    if not isinstance(srvs, list):
        return 0
    n = 0
    for srv in srvs:
        if not isinstance(srv, dict):
            continue
        dom = clean_host(srv.get("Domain"))
        if not dom:
            continue
        # ProtonVPN Features bitmask: bit 0 (1) = Secure Core (multihop)
        feats = int(srv.get("Features") or 0) if str(srv.get("Features") or "").isdigit() else 0
        harvest.add(
            dom,
            source,
            city=srv.get("City"),
            country_hint=srv.get("ExitCountry"),
            protocols=["wireguard", "openvpn"],
            multihop=bool(feats & 1),
        )
        rec = harvest.hosts[dom]
        for sv in srv.get("Servers") or []:
            if not isinstance(sv, dict):
                continue
            for key in ("EntryIP", "ExitIP"):
                raw_ip = str(sv.get(key) or "").strip()
                if not raw_ip:
                    continue
                try:
                    addr = ipaddress.ip_address(raw_ip)
                    if not addr.is_global:
                        continue
                    if isinstance(addr, ipaddress.IPv6Address):
                        rec.listed_ipv6.add(str(addr))
                    else:
                        rec.listed_ipv4.add(str(addr))
                except ValueError:
                    pass
        n += 1
    return n


def extract_generic_hosts(data: object, harvest: ProviderHarvest, source: str,
                          *, domain_suffixes: tuple[str, ...] = ()) -> int:
    """Recursively harvest hostname-like string values from a JSON payload.
    When domain_suffixes is given, only hosts under those suffixes count —
    this is the anti-poisoning gate for generic third-party payloads."""
    n = 0

    def walk(node: object) -> None:
        nonlocal n
        if isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
        elif isinstance(node, str):
            h = clean_host(node)
            if h and (not domain_suffixes or any(h == s or h.endswith("." + s) for s in domain_suffixes)):
                if h not in harvest.hosts:
                    n += 1
                harvest.add(h, source)

    walk(data)
    return n


def extract_hosts_from_text(text: str, harvest: ProviderHarvest, source: str,
                            *, domain_suffixes: tuple[str, ...] = ()) -> int:
    """Harvest hostnames from a text/HTML/config payload, suffix-gated."""
    n = 0
    for cand in re.findall(r"\b[a-z0-9][a-z0-9.-]*\.[a-z]{2,24}\b", text.lower()):
        h = clean_host(cand)
        if h and (not domain_suffixes or any(h == s or h.endswith("." + s) for s in domain_suffixes)):
            if h not in harvest.hosts:
                n += 1
            harvest.add(h, source)
    return n


# Curated gateway fleets (mirrors build_ultimate_vpn_list / build_ipv6_lists;
# unit test pins these to the builder constants).
STATIC_HOST_FLEETS: dict[str, list[str]] = {
    "FrootVPN": [f"{cc}.frootvpn.com" for cc in
                 ("se", "nl", "dk", "ch", "pl", "cz", "de", "uk", "fr", "es", "no", "fi", "us", "ca", "ro", "bg", "at")],
    "Xeovo": [f"{cc}.gw.xeovo.com" for cc in
              ("us", "ca", "uk", "gb", "nl", "de", "se", "no", "fi", "ch", "fr", "es", "it", "pl", "ro", "bg", "at", "be", "cz", "dk", "jp", "sg", "au", "hk", "lu", "lv", "is", "md")],
    "CryptoStorm": [f"{node}.cstorm.is" for node in
                    ("newyork", "chicago", "atlanta", "miami", "losangeles", "seattle", "dallas",
                     "montreal", "toronto", "london", "amsterdam", "frankfurt", "paris", "zurich",
                     "sweden", "finland", "norway", "denmark", "romania", "poland", "spain",
                     "italy", "austria", "czech", "tokyo", "singapore", "sydney")],
    "VPNTunnel": [f"{node}.vpntunnel.com" for node in
                  ("se", "nl", "ch", "pl", "de", "uk", "fr", "es", "no", "fi",
                   "dk", "cz", "ro", "bg", "at", "au", "ca", "us", "us-ny", "us-la",
                   "us-mia", "us-chi", "us-dal", "jp", "sg", "it", "be", "ie", "pt",
                   "hu", "sk", "hr", "lv", "lt", "ee", "lu", "is")],
}

# Live API specs: (provider, source label, url, extractor kind, timeout)
LIVE_API_SPECS: tuple[tuple[str, str, str, str, int], ...] = (
    ("NordVPN", "nord_api", "https://api.nordvpn.com/v1/servers?limit=10000", "nord", 45),
    ("Mullvad", "mullvad_api", "https://api.mullvad.net/www/relays/all/", "mullvad", 35),
    ("Private Internet Access", "pia_api", "https://serverlist.piaservers.net/vpninfo/servers/v6", "pia", 35),
    ("IVPN", "ivpn_api", "https://api.ivpn.net/v5/servers.json", "ivpn", 35),
    ("AirVPN", "airvpn_api", "https://airvpn.org/api/status/", "airvpn", 35),
    ("Surfshark", "surfshark_api", "https://api.surfshark.com/v4/server/clusters/all", "surfshark", 35),
    ("Hide.me", "hideme_api", "https://api.hide.me/v1/network/free/en", "hideme", 30),
    ("OVPN", "ovpn_api", "https://www.ovpn.com/v2/api/client/entry", "ovpn", 30),
    ("AzireVPN", "azire_api", "https://api.azirevpn.com/v3/locations", "azire", 30),
    ("RiseupVPN", "riseup_api", "https://api.black.riseup.net/3/config/eip-service.json", "riseup", 25),
    ("NymVPN", "nym_api", "https://validator.nymtech.net/api/v1/nym-nodes/described", "nym", 35),
    ("Windscribe", "windscribe_api", "https://assets.windscribe.com/serverlist/mob-v2/1/1", "windscribe", 30),
)

_EXTRACTORS = {
    "nord": extract_nord,
    "mullvad": extract_mullvad,
    "ivpn": extract_ivpn,
    "airvpn": extract_airvpn,
    "surfshark": extract_surfshark,
    "hideme": extract_hideme,
    "ovpn": extract_ovpn,
    "azire": extract_azire,
    "riseup": extract_riseup,
    "nym": extract_nym,
    "windscribe": extract_windscribe,
}


def extract_certspotter_ct(
    data: object,
    harvest: ProviderHarvest,
    source: str,
    *,
    domain_suffixes: tuple[str, ...] = (),
    host_regex: str = "",
) -> int:
    """Extract verified VPN gateway hostnames from Certspotter CT issuance JSON.

    Requires an explicit ``host_regex`` (in addition to ``domain_suffixes``) so
    corporate/internal web hosts (e.g. ``intranet.*``, ``jenkins.*``, ``blog.*``)
    are never harvested into VPN lists.
    """
    if not isinstance(data, list) or not host_regex:
        return 0
    rx = re.compile(host_regex, re.I)
    n = 0
    for row in data:
        if not isinstance(row, dict):
            continue
        for raw_name in row.get("dns_names") or []:
            raw_s = str(raw_name or "").strip().lower()
            if not raw_s or raw_s.startswith("*"):
                continue
            h = clean_host(raw_s)
            if not h:
                continue
            if domain_suffixes and not any(h == s or h.endswith("." + s) for s in domain_suffixes):
                continue
            if not rx.fullmatch(h):
                continue
            if h not in harvest.hosts:
                n += 1
            harvest.add(h, source)
    return n


# Hosting / cloud / academic / VPN org keywords used to separate datacenter &
# university VPN Gate relays from consumer broadband volunteer home IPs.
# Uses (?<![a-z0-9]) / (?![a-z0-9]) boundaries instead of \b so tokens ending
# with punctuation (e.g. "univ.", "orange s.a.") match reliably.
_VPNGATE_KEEP_ORG_RE = re.compile(
    r"(?<![a-z0-9])("
    r"university|univ\.|academic|tsukuba|softether|vpn|hosting|datacenter|data\s*center|"
    r"cloud|server|vps|colocation|colo|digitalocean|linode|akamai|vultr|choopa|hetzner|"
    r"ovh|amazon|aws|google|microsoft|azure|oracle|alibaba|tencent|sakura|conoha|gmo|"
    r"idc|leaseweb|m247|datacamp|scaleway|contabo|upcloud|kamatera|frantech|buyvm|"
    r"psychz|quadranet|clouvider|zenlayer|hivelocity|rackspace|softlayer|ibm|"
    r"kagoya|xserver|ntt\s*pc|iij|nifcloud|nhn|kt\s*cloud|naver\s*cloud"
    r")(?![a-z0-9])",
    re.I,
)
_VPNGATE_RESIDENTIAL_ORG_RE = re.compile(
    r"(?<![a-z0-9])("
    r"comcast|xfinity|charter|spectrum|cox\s+comm|at&t|verizon|centurylink|lumen|frontier|"
    r"bt\s+public|virgin\s+media|sky\s+uk|deutsche\s+telekom|vodafone|orange\s+s\.a\.|free\s+sas|"
    r"telefonica|rogers|bell\s+canada|telus|shaw|telstra|optus|kddi|softbank\s+bb|ntt\s+east|"
    r"ntt\s+west|ocn|j:com|nifty|so-net|biglob|sk\s+broadband|lg\s+uplus|chunghwa|hinet|"
    r"china\s+telecom|china\s+unicom|china\s+mobile|jio|airtel|bsnl|vivo|claro|tim\s+brasil|"
    r"mobile|wireless|cellular|broadband|cable|dsl|ftth|fiber\s+to\s+the\s+home|residential"
    r")(?![a-z0-9])",
    re.I,
)


def is_vpngate_ip_safe(ip_s: str, hostname: str = "", *, dbip_tables=None) -> bool:
    """Return True if a VPN Gate relay IP is a public/hosting/academic relay rather
    than a consumer residential broadband volunteer.

    Fails CLOSED when DB-IP Lite is unavailable (only Tsukuba's own
    ``public-vpn-*`` academic relays are admitted without ASN verification),
    and evaluates the residential denylist BEFORE the hosting allowlist so
    broadband telcos whose org name contains generic words (e.g. 'Cloud' or
    'Hosting') are still excluded.
    """
    if str(hostname or "").lower().startswith("public-vpn-"):
        return True
    if dbip_tables is None:
        return False
    try:
        ip_int = int(ipaddress.IPv4Address(ip_s))
        asn_hit = dbip_tables.lookup_asn(4, ip_int)
        org = str(asn_hit[1] or "") if asn_hit else ""
    except Exception:
        return False
    if not org:
        return False
    if _VPNGATE_RESIDENTIAL_ORG_RE.search(org):
        return False
    if _VPNGATE_KEEP_ORG_RE.search(org):
        return True
    return False


def extract_vpngate_csv(
    raw_text: str,
    harvest: ProviderHarvest,
    source: str,
    *,
    dbip_tables=None,
) -> int:
    """Parse University of Tsukuba VPN Gate CSV (https://www.vpngate.net/api/iphone/).

    Filters out residential broadband volunteer IPs via DB-IP Lite so only
    public academic (public-vpn-*) and hosting/datacenter relays are kept.
    """
    n = 0
    for line in str(raw_text or "").splitlines():
        s = line.strip()
        if not s or s.startswith("*") or s.startswith("#"):
            continue
        try:
            cols = next(csv.reader([s]))
        except (csv.Error, StopIteration):
            continue
        if len(cols) < 7:
            continue
        raw_host = cols[0].strip().lower()
        ip_s = cols[1].strip()
        country = cols[5].strip() or cols[6].strip() or None
        try:
            addr = ipaddress.IPv4Address(ip_s)
            if not addr.is_global:
                continue
        except ValueError:
            continue
        if not is_vpngate_ip_safe(ip_s, raw_host, dbip_tables=dbip_tables):
            continue
        if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", raw_host):
            fqdn = f"{raw_host}.opengw.net"
        else:
            continue
        if fqdn not in harvest.hosts:
            n += 1
        harvest.add(fqdn, source, ipv4=ip_s, country_hint=country, protocols=["openvpn"])
    return n


# Rotating-pool providers that benefit from EDNS Client Subnet (ECS) GeoDNS
# multi-vantage resolution across global subnets.
ECS_ROTATING_PROVIDERS: frozenset[str] = frozenset(
    {
        "TunnelBear",
        "Surfshark",
        "CyberGhost",
        "ExpressVPN",
        "Hide.me",
        "PureVPN",
    }
)


def harvest_all(*, fetcher=curl_get, reference_probes: dict | None = None,
                extra_specs: tuple = (), api_ips_out: dict | None = None,
                dbip_tables=None, log=lambda *a: None) -> dict[str, ProviderHarvest]:
    """Harvest every hostname from every source. A failing source is recorded
    in that provider's source_status and never aborts the harvest.

    When ``api_ips_out`` is provided, it is populated with each official live
    API's own listed IPs (keyed as ``ultimate_vpn_ipv4`` / ``ultimate_vpn_ipv6``
    using scorecard display names such as ``PIA``) so validate_and_score.py can
    reuse them without re-fetching all 9 APIs."""
    harvests: dict[str, ProviderHarvest] = {}

    def get(provider: str) -> ProviderHarvest:
        provider = canonical_provider(provider)
        return harvests.setdefault(provider, ProviderHarvest(provider=provider))

    # Map canonical provider display names to scorecard dynamic_api_probes keys.
    _api_scorecard_name = {"Private Internet Access": "PIA"}

    # 1. Gluetun provider JSONs (all 23) — every hostname, not just rotating 3.
    def fetch_gluetun(item: tuple[str, str]) -> tuple[str, str, object, str]:
        fname, provider = item
        url = GLUETUN_BASE + urllib.parse.quote(fname)
        try:
            return fname, provider, json.loads(fetcher(url, timeout=25)), ""
        except Exception as e:  # noqa: BLE001 - recorded, not raised
            return fname, provider, None, str(e)

    with ThreadPoolExecutor(max_workers=10) as ex:
        for fname, provider, data, err in ex.map(fetch_gluetun, sorted(GLUETUN_PROVIDER_NAMES.items())):
            hv = get(provider)
            if err or data is None:
                hv.source_status.append({"source": f"gluetun:{fname}", "ok": False, "error": err or "no data", "hosts": 0})
                log(f"[WARN] inventory gluetun {fname} failed: {err}")
            else:
                n = extract_gluetun(data, hv, f"gluetun:{fname}")
                hv.source_status.append({"source": f"gluetun:{fname}", "ok": n > 0, "hosts": n,
                                         **({} if n else {"error": "0 hostnames extracted"})})

    # 2. Live provider APIs (fetched concurrently, merged in deterministic spec order).
    def _fetch_live_api(spec: tuple[str, str, str, str, int]) -> tuple[str, str, str, str | None, str]:
        provider, label, url, kind, timeout = spec
        try:
            return provider, label, kind, fetcher(url, timeout=timeout), ""
        except Exception as e:  # noqa: BLE001
            return provider, label, kind, None, str(e)

    with ThreadPoolExecutor(max_workers=10) as ex:
        api_results = list(ex.map(_fetch_live_api, LIVE_API_SPECS))

    for provider, label, kind, raw, err in api_results:
        hv = get(provider)
        if err or raw is None:
            hv.source_status.append({"source": label, "ok": False, "hosts": 0, "error": err or "no data"})
            log(f"[WARN] inventory {label} failed: {err}")
            continue
        try:
            api_hv = ProviderHarvest(provider=provider)
            n = extract_pia(raw, api_hv, label) if kind == "pia" else _EXTRACTORS[kind](json.loads(raw), api_hv, label)
            # Merge into provider harvest (preserving API metadata).
            for host, rec in api_hv.hosts.items():
                dst = hv.hosts.setdefault(host, HostRecord(host=host))
                dst.sources.update(rec.sources)
                dst.listed_ipv4.update(rec.listed_ipv4)
                dst.listed_ipv6.update(rec.listed_ipv6)
                if rec.city and not dst.city:
                    dst.city = rec.city
                if rec.country_hint and not dst.country_hint:
                    dst.country_hint = rec.country_hint
                if rec.protocols:
                    dst.protocols.update(rec.protocols)
                if rec.owned is not None and dst.owned is None:
                    dst.owned = rec.owned
                if rec.multihop:
                    dst.multihop = True
            if api_ips_out is not None and n > 0:
                sc_name = _api_scorecard_name.get(provider, provider)
                v4_ips = sorted({ip for r in api_hv.hosts.values() for ip in r.listed_ipv4})
                v6_ips = sorted({ip for r in api_hv.hosts.values() for ip in r.listed_ipv6})
                if v4_ips:
                    api_ips_out.setdefault("ultimate_vpn_ipv4", {})[sc_name] = v4_ips
                if v6_ips:
                    api_ips_out.setdefault("ultimate_vpn_ipv6", {})[sc_name] = v6_ips
            hv.source_status.append({"source": label, "ok": n > 0, "hosts": n,
                                     **({} if n else {"error": "0 hostnames extracted"})})
            if not n:
                log(f"[WARN] inventory {label} extracted 0 hostnames")
        except Exception as e:  # noqa: BLE001
            hv.source_status.append({"source": label, "ok": False, "hosts": 0, "error": str(e)})
            log(f"[WARN] inventory {label} failed: {e}")

    # 3. Additional providers with verifiable public sources (see
    #    config/vpn_provider_coverage.json; specs injected by caller so the
    #    registry stays data, not code). Prefetch all unique URLs concurrently
    #    so large zip bundles and slow endpoints overlap instead of running serially.
    from lib.iputils import curl_get_bytes, load_source_cache, read_zip_member_bounded, save_source_cache

    prefetch_jobs: dict[tuple[str, str], int] = {}
    for spec in extra_specs:
        url = spec.get("url")
        if not url:
            continue
        kind = spec.get("kind")
        t_out = int(spec.get("timeout", 60 if kind in ("zip_text", "zip_ovpn") else 30))
        if kind in ("zip_text", "zip_ovpn"):
            key = ("bytes", url)
        elif kind == "certspotter_ct":
            label_s = spec.get("source", "extra")
            cache_name = f"ct_{re.sub(r'[^a-z0-9_.-]+', '_', label_s.lower())}.json"
            if load_source_cache(cache_name, ttl_sec=72 * 3600):
                continue
            key = ("text", url)
        else:
            key = ("text", url)
        prefetch_jobs[key] = max(prefetch_jobs.get(key, 0), t_out)

    prefetched_bytes: dict[str, tuple[bytes | None, Exception | None]] = {}
    prefetched_text: dict[str, tuple[str | None, Exception | None]] = {}
    if prefetch_jobs:
        def _run_prefetch(item: tuple[tuple[str, str], int]) -> tuple[str, str, object, Exception | None]:
            (mode, url), t_out = item
            try:
                if mode == "bytes":
                    return mode, url, curl_get_bytes(url, timeout=t_out), None
                return mode, url, fetcher(url, timeout=t_out), None
            except Exception as exc:  # noqa: BLE001
                return mode, url, None, exc

        with ThreadPoolExecutor(max_workers=min(8, len(prefetch_jobs))) as ex:
            for mode, url, val, exc in ex.map(_run_prefetch, prefetch_jobs.items()):
                if mode == "bytes":
                    prefetched_bytes[url] = (val, exc)  # type: ignore[assignment]
                else:
                    prefetched_text[url] = (val, exc)  # type: ignore[assignment]

    zip_cache: dict[str, bytes] = {}
    ovpn_remote_re = re.compile(r"(?m)^\s*remote\s+([a-z0-9][a-z0-9.-]*\.[a-z]{2,24})\b")
    for spec in extra_specs:
        provider = spec["provider"]
        hv = get(provider)
        label = spec.get("source", "extra")
        suffixes = tuple(spec.get("domain_suffixes") or ())
        if not spec.get("url"):
            for host in spec.get("static_hosts") or []:
                hv.add(host, label + ":static")
            hv.source_status.append({"source": label, "ok": bool(hv.hosts),
                                     "hosts": len(spec.get("static_hosts") or [])})
            continue
        try:
            kind = spec.get("kind")
            url = spec["url"]
            if kind in ("zip_text", "zip_ovpn"):
                # Public OpenVPN config bundle: harvest `remote <host>` lines
                # (zip_ovpn) or suffix-gated hostnames (zip_text). URLs are cached
                # in-run so multi-provider repo zips download only once.
                import io
                import zipfile

                if url not in zip_cache:
                    if url in prefetched_bytes:
                        bval, bexc = prefetched_bytes[url]
                        if bexc is not None:
                            raise bexc
                        assert bval is not None
                        zip_cache[url] = bval
                    else:
                        zip_cache[url] = curl_get_bytes(url, timeout=int(spec.get("timeout", 60)))
                blob = zip_cache[url]
                zip_prefix = str(spec.get("zip_prefix") or "").lower()
                n = 0
                remaining_budget = 64 * 1024 * 1024
                with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                    for info in zf.infolist()[:10000]:
                        if info.is_dir():
                            continue
                        fname_l = info.filename.lower()
                        if zip_prefix and zip_prefix not in fname_l:
                            continue
                        if kind == "zip_ovpn" and not fname_l.endswith(".ovpn"):
                            continue
                        if remaining_budget <= 0:
                            break
                        try:
                            raw_member = read_zip_member_bounded(zf, info, per_file_cap=1_000_000, remaining_budget=remaining_budget)
                        except ValueError:
                            continue
                        remaining_budget -= len(raw_member)
                        text = raw_member.decode("utf-8", errors="ignore")
                        if kind == "zip_ovpn":
                            for cand in ovpn_remote_re.findall(text.lower()):
                                h = clean_host(cand)
                                if h and (not suffixes or any(h == s or h.endswith("." + s) for s in suffixes)):
                                    if h not in hv.hosts:
                                        n += 1
                                    hv.add(h, label)
                        else:
                            n += extract_hosts_from_text(text, hv, label, domain_suffixes=suffixes)
            elif kind == "certspotter_ct":
                cache_name = f"ct_{re.sub(r'[^a-z0-9_.-]+', '_', label.lower())}.json"
                host_rx = str(spec.get("host_regex") or "")
                parsed = None
                raw = load_source_cache(cache_name, ttl_sec=72 * 3600)
                if raw:
                    try:
                        cand_parsed = json.loads(raw)
                        if isinstance(cand_parsed, list):
                            parsed = cand_parsed
                    except Exception:
                        parsed = None
                if parsed is None:
                    try:
                        if url in prefetched_text:
                            tval, texc = prefetched_text[url]
                            if texc is not None:
                                raise texc
                            assert tval is not None
                            fresh_raw = tval
                        else:
                            fresh_raw = fetcher(url, timeout=int(spec.get("timeout", 20)))
                        fresh_parsed = json.loads(fresh_raw)
                        if not isinstance(fresh_parsed, list):
                            raise ValueError("Certspotter payload is not a JSON list")
                        probe_hv = ProviderHarvest(provider=provider)
                        probe_n = extract_certspotter_ct(
                            fresh_parsed,
                            probe_hv,
                            label,
                            domain_suffixes=suffixes,
                            host_regex=host_rx,
                        )
                        if probe_n <= 0:
                            raise ValueError("Certspotter payload yielded 0 matching hosts")
                        save_source_cache(cache_name, fresh_raw)
                        parsed = fresh_parsed
                    except Exception:
                        stale_raw = load_source_cache(cache_name, ttl_sec=30 * 86400)
                        if not stale_raw:
                            raise
                        stale_parsed = json.loads(stale_raw)
                        if not isinstance(stale_parsed, list):
                            raise ValueError("Cached Certspotter payload is not a JSON list")
                        parsed = stale_parsed
                n = extract_certspotter_ct(
                    parsed,
                    hv,
                    label,
                    domain_suffixes=suffixes,
                    host_regex=host_rx,
                )
            elif kind == "vpngate":
                if url in prefetched_text:
                    tval, texc = prefetched_text[url]
                    if texc is not None:
                        raise texc
                    assert tval is not None
                    raw = tval
                else:
                    raw = fetcher(url, timeout=int(spec.get("timeout", 25)))
                n = extract_vpngate_csv(raw, hv, label, dbip_tables=dbip_tables)
            elif kind == "proton_logicals":
                if url in prefetched_text:
                    tval, texc = prefetched_text[url]
                    if texc is not None:
                        raise texc
                    assert tval is not None
                    raw = tval
                else:
                    raw = fetcher(url, timeout=int(spec.get("timeout", 35)))
                n = extract_proton_logicals(json.loads(raw), hv, label)
            elif kind == "vpntunnel":
                if url in prefetched_text:
                    tval, texc = prefetched_text[url]
                    if texc is not None:
                        raise texc
                    assert tval is not None
                    raw = tval
                else:
                    raw = fetcher(url, timeout=int(spec.get("timeout", 30)))
                n = 0
                for row in json.loads(raw):
                    if not isinstance(row, dict):
                        continue
                    alias = clean_host(row.get("alias"))
                    if not alias or not alias.endswith(".vpntunnel.com"):
                        continue
                    hv.add(alias, label, ipv4=row.get("primary_ip"))
                    rec = hv.hosts[alias]
                    for srv in row.get("servers") or []:
                        for ip_s in (srv.get("ips") or []) if isinstance(srv, dict) else []:
                            try:
                                rec.listed_ipv4.add(str(ipaddress.IPv4Address(ip_s)))
                            except (ValueError, TypeError):
                                pass
                    n += 1
            else:
                if url in prefetched_text:
                    tval, texc = prefetched_text[url]
                    if texc is not None:
                        raise texc
                    assert tval is not None
                    raw = tval
                else:
                    raw = fetcher(url, timeout=int(spec.get("timeout", 30)))
                if spec.get("kind") == "json":
                    n = extract_generic_hosts(json.loads(raw), hv, label, domain_suffixes=suffixes)
                else:
                    n = extract_hosts_from_text(raw, hv, label, domain_suffixes=suffixes)
            hv.source_status.append({"source": label, "ok": n > 0, "hosts": n,
                                     **({} if n else {"error": "0 hostnames extracted"})})
        except Exception as e:  # noqa: BLE001
            hv.source_status.append({"source": label, "ok": False, "hosts": 0, "error": str(e)})
            log(f"[WARN] inventory {label} ({provider}) failed: {e}")
        for host in spec.get("static_hosts") or []:
            hv.add(host, label + ":static")

    # 4. Curated static gateway fleets.
    for provider, hosts in STATIC_HOST_FLEETS.items():
        hv = get(provider)
        for h in hosts:
            hv.add(h, "curated_static_fleet")
        hv.source_status.append({"source": "curated_static_fleet", "ok": True, "hosts": len(hosts)})

    # 5. Reference probe hosts (the old spot-check set is a subset now).
    if reference_probes:
        for _list_name, providers in reference_probes.items():
            if not isinstance(providers, dict):
                continue
            for provider, hosts in providers.items():
                hv = get(provider)
                for h in hosts or []:
                    hv.add(h, "reference_probes")

    return harvests


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------

def resolve_hosts(hosts: list[str], *, workers: int = 64, timeout: int = 3,
                  doh_endpoints: int = 2, resolver=None,
                  retry_failed: bool = True,
                  ecs_hosts: set[str] | None = None) -> dict[str, dict[str, list[str]]]:
    """Resolve A+AAAA for every host concurrently via multi-resolver DoH
    using thread-local persistent HTTPS keep-alive connections (stdlib only).

    Primary pass: one DoH endpoint per query, rotating across the first
    `doh_endpoints` resolvers (Cloudflare, Google by default) so no single
    resolver sees the whole fleet. Retry pass: hosts that resolved nothing
    are retried against the remaining DoH endpoints (DNS.SB, AliDNS).
    System DNS is deliberately not used: it adds no pool diversity beyond
    DoH and can return synthetic answers behind intercepting resolvers.
    Partial failure is normal: a host that resolves nothing maps to empty
    lists, never an exception."""
    import http.client
    import threading

    from lib import iputils

    endpoints = iputils.DOH_ENDPOINTS[: max(1, doh_endpoints)]
    retry_endpoints = iputils.DOH_ENDPOINTS[max(1, doh_endpoints):] or endpoints

    tls_local = threading.local()
    conn_lock = threading.Lock()
    all_conns: list[http.client.HTTPSConnection] = []

    def _get_conn(netloc: str, port: int) -> http.client.HTTPSConnection:
        pool = getattr(tls_local, "conns", None)
        if pool is None:
            pool = {}
            tls_local.conns = pool
        key = (netloc, port)
        conn = pool.get(key)
        if conn is None:
            conn = http.client.HTTPSConnection(netloc, port, timeout=timeout)
            pool[key] = conn
            with conn_lock:
                all_conns.append(conn)
        return conn

    def _drop_conn(netloc: str, port: int) -> None:
        pool = getattr(tls_local, "conns", None)
        if not pool:
            return
        conn = pool.pop((netloc, port), None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def _parse_endpoint(base: str) -> tuple[str, int, str]:
        p = urllib.parse.urlsplit(base)
        if p.scheme != "https" or not p.hostname:
            raise ValueError(f"Unsupported DoH endpoint: {base}")
        path = p.path or "/dns-query"
        return p.hostname, int(p.port or 443), path

    def doh_query(host: str, rtype: str, endpoint, ecs: str | None = None) -> set[str]:
        _label, base = endpoint
        code = 28 if rtype == "AAAA" else 1
        q = urllib.parse.quote(host, safe="")
        try:
            netloc, port, path = _parse_endpoint(base)
        except Exception:
            return set()
        req_path = f"{path}?name={q}&type={rtype}"
        if ecs:
            req_path += f"&edns_client_subnet={urllib.parse.quote(ecs, safe='')}"
        headers = {
            "Accept": "application/dns-json",
            "User-Agent": iputils.UA,
            "Connection": "keep-alive",
        }
        data = None
        for attempt in range(2):
            try:
                conn = _get_conn(netloc, port)
                conn.request("GET", req_path, headers=headers)
                resp = conn.getresponse()
                body = resp.read(65537)
                if len(body) > 65536 or resp.status != 200:
                    return set()
                data = json.loads(body.decode("utf-8", errors="replace"))
                break
            except (http.client.HTTPException, OSError):
                _drop_conn(netloc, port)
                if attempt == 1:
                    return set()
            except Exception:
                return set()
        if not isinstance(data, dict):
            return set()
        # Validate answer ownership: accept A/AAAA only for the queried
        # name or a CNAME target chained from it (fixed-point loop handles
        # out-of-order multi-hop CNAME answers).
        answers = data.get("Answer") or []
        allowed = {host.rstrip(".").lower()}
        changed = True
        while changed:
            changed = False
            for ans in answers:
                if isinstance(ans, dict) and ans.get("type") == 5:
                    name = str(ans.get("name") or "").rstrip(".").lower()
                    target = str(ans.get("data") or "").rstrip(".").lower()
                    if name in allowed and target and target not in allowed:
                        allowed.add(target)
                        changed = True
        return {
            str(ans["data"]).strip()
            for ans in answers
            if isinstance(ans, dict) and ans.get("type") == code
            and str(ans.get("name") or "").rstrip(".").lower() in allowed
            and isinstance(ans.get("data"), str)
        }

    def clean(raw, cls) -> list[str]:
        good = set()
        for a in raw or []:
            try:
                ip = cls(str(a).strip())
                if ip.is_global:
                    good.add(str(ip))
            except ValueError:
                pass
        return sorted(good, key=lambda s: int(cls(s)))

    unique = sorted(set(hosts))
    results: dict[str, dict[str, list[str]]] = {
        h: {"ipv4": [], "ipv6": []} for h in unique
    }

    def run_pass(tasks, endpoint_pool) -> None:
        def one(task):
            idx, host, rtype = task
            if resolver is not None:
                try:
                    raw = resolver(host, rtype)
                except Exception:
                    raw = set()
            else:
                raw = doh_query(host, rtype, endpoint_pool[idx % len(endpoint_pool)])
            cls = ipaddress.IPv6Address if rtype == "AAAA" else ipaddress.IPv4Address
            return host, rtype, clean(raw, cls)

        with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            for host, rtype, ips in ex.map(one, tasks):
                key = "ipv6" if rtype == "AAAA" else "ipv4"
                if ips:
                    merged = sorted(set(results[host][key]) | set(ips),
                                    key=lambda s: int(ipaddress.ip_address(s)))
                    results[host][key] = merged

    try:
        run_pass([(i, h, t) for i, h in enumerate(unique) for t in ("A", "AAAA")], endpoints)
        if retry_failed:
            failed = [h for h in unique if not results[h]["ipv4"] and not results[h]["ipv6"]]
            if failed:
                run_pass([(i, h, t) for i, h in enumerate(failed) for t in ("A", "AAAA")],
                         retry_endpoints)
        if ecs_hosts and resolver is None:
            ecs_targets = sorted(set(ecs_hosts) & set(unique))
            if ecs_targets:
                google_ep = ("Google", "https://dns.google/resolve")
                ecs_tasks = [(h, sub) for h in ecs_targets for sub in iputils.ECS_VANTAGE_SUBNETS]

                def one_ecs(task):
                    h, sub = task
                    return h, clean(doh_query(h, "A", google_ep, ecs=sub), ipaddress.IPv4Address)

                with ThreadPoolExecutor(max_workers=min(32, max(1, workers))) as ex:
                    for host, ips in ex.map(one_ecs, ecs_tasks):
                        if ips:
                            merged = sorted(
                                set(results[host]["ipv4"]) | set(ips),
                                key=lambda s: int(ipaddress.IPv4Address(s)),
                            )
                            results[host]["ipv4"] = merged
    finally:
        with conn_lock:
            for conn in all_conns:
                try:
                    conn.close()
                except Exception:
                    pass
            all_conns.clear()
    return results
