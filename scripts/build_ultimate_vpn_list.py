#!/usr/bin/env python3
"""
build_ultimate_vpn_list.py (Pure VPN / Zero-Datacenter-Collateral Edition)
Builds a pre-collapsed, firewall/EDL-ready IPv4 VPN-only blocklist without
blocking cloud/datacenter networks or mixing in non-VPN feeds (e.g., Tor).

Sources (strictly VPNs):
  1. X4BNet/lists_vpn (output/vpn/ipv4.txt)
  2. az0/vpn_ip (ip.txt)
  3. qdm12/gluetun-servers (all 23 commercial VPN provider JSONs:
     AirVPN, CyberGhost, ExpressVPN, FastestVPN, Giganews, HideMyAss,
     IPVanish, IVPN, Mullvad, NordVPN, OVPN, Privado, PIA, PrivateVPN,
     ProtonVPN, PureVPN, SlickVPN, Surfshark, TorGuard, VPN Unlimited,
     VPNSecure, VyprVPN, Windscribe)
  4. Live provider API scrapes: NordVPN, Mullvad, PIA, IVPN, AirVPN, Surfshark
  5. Cloudflare WARP ingress ranges (162.159.192/193/195/204/239.0/24)

Safety guardrails:
  - Explicit IANA bogon / RFC1918 / CGNAT / multicast / reserved (224/3) strip.
  - Subtracts official Cloudflare, Google, AWS, Fastly, GitHub, Apple (17/8),
    and major public DNS resolver ranges from the final output.
  - Subtracts major hyperscaler ranges (jhassine/server-ip-addresses) from broad
    CIDR feeds while keeping verified /32 VPN server endpoints.
  - Outputs 100% collapsed, strictly sorted, overlap-free IPv4 CIDRs (no comments).
"""

import bisect
import ipaddress
import json
import os
import socket
import subprocess
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)
TOTAL_IPV4 = 2**32

BOGONS = [
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/3"),
]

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


def curl_get(url: str, timeout: int = 35) -> str:
    cmd = ["curl", "-fsSL", "--retry", "3", "-A", UA, url]
    return subprocess.check_output(cmd, timeout=timeout).decode("utf-8", errors="replace")


def parse_v4(text: str) -> list[ipaddress.IPv4Network]:
    nets = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        s = s.split()[0]
        if ":" in s:
            continue
        try:
            nets.append(ipaddress.IPv4Network(s, strict=False))
        except Exception:
            pass
    return nets


def subtract_intervals(
    base_nets: list[ipaddress.IPv4Network],
    exclude_nets: list[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    base = list(ipaddress.collapse_addresses(base_nets))
    excl = list(ipaddress.collapse_addresses(exclude_nets))
    if not excl:
        return base

    e_int = [(int(n.network_address), int(n.broadcast_address)) for n in excl]
    result_nets = []
    j = 0
    for b in base:
        b_lo, b_hi = int(b.network_address), int(b.broadcast_address)
        while j < len(e_int) and e_int[j][1] < b_lo:
            j += 1
        cur_lo = b_lo
        k = j
        while k < len(e_int) and e_int[k][0] <= b_hi:
            e_lo, e_hi = e_int[k]
            if e_lo > cur_lo:
                result_nets.extend(
                    ipaddress.summarize_address_range(
                        ipaddress.IPv4Address(cur_lo),
                        ipaddress.IPv4Address(e_lo - 1),
                    )
                )
            cur_lo = max(cur_lo, e_hi + 1)
            if cur_lo > b_hi:
                break
            k += 1
        if cur_lo <= b_hi:
            result_nets.extend(
                ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(cur_lo),
                    ipaddress.IPv4Address(b_hi),
                )
            )
    return list(ipaddress.collapse_addresses(result_nets))


def overlap_count(
    a_nets: list[ipaddress.IPv4Network],
    b_nets: list[ipaddress.IPv4Network],
) -> int:
    a_int = [(int(n.network_address), int(n.broadcast_address)) for n in a_nets]
    b_int = [(int(n.network_address), int(n.broadcast_address)) for n in b_nets]
    i = j = ov = 0
    while i < len(a_int) and j < len(b_int):
        lo = max(a_int[i][0], b_int[j][0])
        hi = min(a_int[i][1], b_int[j][1])
        if lo <= hi:
            ov += hi - lo + 1
        if a_int[i][1] < b_int[j][1]:
            i += 1
        else:
            j += 1
    return ov


def fetch_gluetun_ips() -> tuple[list[ipaddress.IPv4Network], int]:
    """Fetches all IPv4 server endpoints from qdm12/gluetun-servers."""
    base = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/"

    def fetch_one(fname: str) -> set[str]:
        url = base + urllib.parse.quote(fname)
        ips: set[str] = set()
        try:
            data = json.loads(curl_get(url, timeout=25))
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
        return ips

    all_ips: set[str] = set()
    with ThreadPoolExecutor(max_workers=10) as ex:
        for res in ex.map(fetch_one, GLUETUN_PROVIDERS):
            all_ips.update(res)

    nets = []
    for ip in sorted(all_ips):
        try:
            nets.append(ipaddress.IPv4Network(f"{ip}/32"))
        except Exception:
            pass
    return nets, len(all_ips)


def fetch_critical_exclusions() -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv4Network]]:
    hard: list[ipaddress.IPv4Network] = [
        *BOGONS,
        ipaddress.IPv4Network("17.0.0.0/8"),
        ipaddress.IPv4Network("1.1.1.1/32"),
        ipaddress.IPv4Network("1.0.0.1/32"),
        ipaddress.IPv4Network("8.8.8.8/32"),
        ipaddress.IPv4Network("8.8.4.4/32"),
        ipaddress.IPv4Network("9.9.9.9/32"),
        ipaddress.IPv4Network("149.112.112.112/32"),
        ipaddress.IPv4Network("208.67.222.222/32"),
        ipaddress.IPv4Network("208.67.220.220/32"),
        ipaddress.IPv4Network("76.76.2.0/24"),
        ipaddress.IPv4Network("45.90.28.0/24"),
        ipaddress.IPv4Network("45.90.30.0/24"),
    ]

    hard.extend(parse_v4(curl_get("https://www.cloudflare.com/ips-v4")))

    g_json = json.loads(curl_get("https://www.gstatic.com/ipranges/goog.json"))
    for p in g_json.get("prefixes", []):
        if "ipv4Prefix" in p:
            hard.append(ipaddress.IPv4Network(p["ipv4Prefix"]))

    f_json = json.loads(curl_get("https://api.fastly.com/public-ip-list"))
    for c in f_json.get("addresses", []):
        if ":" not in c:
            hard.append(ipaddress.IPv4Network(c))

    gh_json = json.loads(curl_get("https://api.github.com/meta"))
    for k in ("hooks", "web", "api", "git", "packages", "pages", "actions"):
        for c in gh_json.get(k, []):
            if ":" not in c:
                hard.append(ipaddress.IPv4Network(c))

    aws_json = json.loads(curl_get("https://ip-ranges.amazonaws.com/ip-ranges.json"))
    for p in aws_json.get("prefixes", []):
        if "ip_prefix" in p:
            hard.append(ipaddress.IPv4Network(p["ip_prefix"]))

    hyperscalers = list(
        ipaddress.collapse_addresses(
            parse_v4(
                curl_get(
                    "https://raw.githubusercontent.com/jhassine/server-ip-addresses/master/data/datacenters.txt"
                )
            )
        )
    )
    return list(ipaddress.collapse_addresses(hard)), hyperscalers


def main() -> None:
    out_path = sys.argv[1] if len(sys.argv) > 1 else "ultimate_vpn_ipv4.txt"

    cidr_feeds: dict[str, list[ipaddress.IPv4Network]] = {}
    live_feeds: dict[str, list[ipaddress.IPv4Network]] = {}

    # --- Layer 1: Pure VPN CIDR & Endpoint Feeds (No Tor, No Datacenter lists) ---
    for name, url in [
        ("X4BNet_vpn", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"),
        ("az0_vpn_ip", "http://az0-vpnip-public.oooninja.com/ip.txt"),
    ]:
        try:
            cidr_feeds[name] = parse_v4(curl_get(url))
        except Exception as e:
            print(f"[WARN] {name} failed: {e}", file=sys.stderr)

    # --- Layer 2: qdm12/gluetun-servers (23 commercial VPN providers) ---
    gt_nets, gt_count = fetch_gluetun_ips()
    live_feeds["Gluetun_23_VPNs"] = gt_nets
    print(f"Loaded qdm12/gluetun-servers: {gt_count:,} unique IPv4s across {len(GLUETUN_PROVIDERS)} providers")

    # --- Layer 3: Direct Live Provider API Scrapes ---
    try:
        d = json.loads(curl_get("https://api.nordvpn.com/v1/servers?limit=10000", timeout=45))
        ips = sorted({r["station"] for r in d if r.get("station")})
        live_feeds["Live_NordVPN"] = [ipaddress.IPv4Network(f"{ip}/32") for ip in ips]
    except Exception as e:
        print(f"[WARN] Live_NordVPN failed: {e}", file=sys.stderr)

    try:
        d = json.loads(curl_get("https://api.mullvad.net/www/relays/all/"))
        ips = sorted({r["ipv4_addr_in"] for r in d if r.get("ipv4_addr_in")})
        live_feeds["Live_Mullvad"] = [ipaddress.IPv4Network(f"{ip}/32") for ip in ips]
    except Exception as e:
        print(f"[WARN] Live_Mullvad failed: {e}", file=sys.stderr)

    try:
        raw = curl_get("https://serverlist.piaservers.net/vpninfo/servers/v6")
        d = json.loads(raw.splitlines()[0])
        ips = sorted({
            s["ip"]
            for reg in d.get("regions", [])
            for srvs in reg.get("servers", {}).values()
            for s in srvs
            if s.get("ip")
        })
        live_feeds["Live_PIA"] = [ipaddress.IPv4Network(f"{ip}/32") for ip in ips]
    except Exception as e:
        print(f"[WARN] Live_PIA failed: {e}", file=sys.stderr)

    try:
        d = json.loads(curl_get("https://api.ivpn.net/v5/servers.json"))
        ips = sorted({
            h["host"]
            for proto in ("wireguard", "openvpn")
            for s in d.get(proto, [])
            for h in s.get("hosts", [])
            if h.get("host")
        })
        live_feeds["Live_IVPN"] = [ipaddress.IPv4Network(f"{ip}/32") for ip in ips]
    except Exception as e:
        print(f"[WARN] Live_IVPN failed: {e}", file=sys.stderr)

    try:
        d = json.loads(curl_get("https://airvpn.org/api/status/"))
        ips = sorted({
            v
            for s in d.get("servers", [])
            for k, v in s.items()
            if k.startswith("ip_v4_") and v
        })
        live_feeds["Live_AirVPN"] = [ipaddress.IPv4Network(f"{ip}/32") for ip in ips]
    except Exception as e:
        print(f"[WARN] Live_AirVPN failed: {e}", file=sys.stderr)

    try:
        d = json.loads(curl_get("https://api.surfshark.com/v4/server/clusters/generic"))
        hosts = sorted({c["connectionName"] for c in d if c.get("connectionName")})

        def resolve_host(h: str) -> list[str]:
            try:
                return [info[4][0] for info in socket.getaddrinfo(h, None, socket.AF_INET)]
            except Exception:
                return []

        ips_set = set()
        with ThreadPoolExecutor(max_workers=24) as ex:
            for res in ex.map(resolve_host, hosts):
                ips_set.update(res)
        live_feeds["Live_Surfshark"] = [ipaddress.IPv4Network(f"{ip}/32") for ip in sorted(ips_set)]
    except Exception as e:
        print(f"[WARN] Live_Surfshark failed: {e}", file=sys.stderr)

    # Cloudflare WARP ingress ranges (blocks WARP tunnels without touching Cloudflare CDN)
    live_feeds["Cloudflare_WARP_Ingress"] = [
        ipaddress.IPv4Network("162.159.192.0/24"),
        ipaddress.IPv4Network("162.159.193.0/24"),
        ipaddress.IPv4Network("162.159.195.0/24"),
        ipaddress.IPv4Network("162.159.204.0/24"),
        ipaddress.IPv4Network("162.159.239.0/24"),
    ]

    # --- Layer 4: Strict Cloud / CDN / DNS Safety Guardrails ---
    hard_exclusions, hyperscalers = fetch_critical_exclusions()

    raw_cidr_merged = list(
        ipaddress.collapse_addresses([n for nets in cidr_feeds.values() for n in nets])
    )
    safe_cidr = subtract_intervals(raw_cidr_merged, hard_exclusions + hyperscalers)

    all_live_nets = [n for nets in live_feeds.values() for n in nets]
    final_nets = subtract_intervals(safe_cidr + all_live_nets, hard_exclusions)

    final_ips = sum(n.num_addresses for n in final_nets)
    hard_ov = overlap_count(final_nets, hard_exclusions)
    hs_ov = overlap_count(final_nets, hyperscalers)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        for n in final_nets:
            f.write(f"{n}\n")

    print("\n=== PURE-VPN ULTIMATE LIST (WITH GLUETUN-SERVERS) ===")
    print(f"  Total entries:          {len(final_nets):,} (0.0% bloat)")
    print(f"  Unique IPv4s:           {final_ips:,} ({final_ips / TOTAL_IPV4 * 100:.4f}% of IPv4)")
    print(f"  IPs per entry:          {final_ips / len(final_nets):,.1f}")
    print(f"  Critical cloud/CDN ov:  {hard_ov:,} IPs (CF/Google/AWS/Fastly/GitHub/Apple/DNS/Bogons)")
    print(f"  Hyperscaler overlap:    {hs_ov:,} IPs")

    # Re-run live DNS spot check on the previously missed providers!
    starts = [int(n.network_address) for n in final_nets]
    ends = [int(n.broadcast_address) for n in final_nets]

    def is_caught(ip_str: str) -> bool:
        v = int(ipaddress.IPv4Address(ip_str))
        i = bisect.bisect_right(starts, v) - 1
        return i >= 0 and starts[i] <= v <= ends[i]

    print("\n=== RE-TEST OF PREVIOUSLY MISSED PROVIDERS ===")
    for prov, hosts in [
        ("ExpressVPN", [
            "usa-newyork-ca-version-2.expressnetw.com", "usa-losangeles-1-ca-version-2.expressnetw.com",
            "uk-london-ca-version-2.expressnetw.com", "germany-frankfurt-1-ca-version-2.expressnetw.com",
            "netherlands-amsterdam-ca-version-2.expressnetw.com", "canada-toronto-ca-version-2.expressnetw.com",
            "japan-tokyo-ca-version-2.expressnetw.com", "singapore-jurong-ca-version-2.expressnetw.com",
        ]),
        ("IPVanish", [
            "atl-a12.ipvanish.com", "nyc-a01.ipvanish.com", "chi-a01.ipvanish.com",
            "dal-a01.ipvanish.com", "lax-a01.ipvanish.com", "lon-c01.ipvanish.com",
            "fra-a01.ipvanish.com", "ams-a01.ipvanish.com", "tor-a01.ipvanish.com", "syd-a01.ipvanish.com",
        ]),
        ("PrivateVPN", [
            "us-nyc.pvdata.host", "us-chi.pvdata.host", "us-mia.pvdata.host",
            "uk-lon.pvdata.host", "de-fra.pvdata.host", "nl-ams.pvdata.host",
            "se-sto.pvdata.host", "ca-tor.pvdata.host", "jp-tok.pvdata.host", "au-syd.pvdata.host",
        ]),
        ("Windscribe", [
            "us-east.windscribe.com", "us-central.windscribe.com", "us-west.windscribe.com",
            "ca.windscribe.com", "uk.windscribe.com", "nl.windscribe.com",
            "de.windscribe.com", "fr.windscribe.com", "jp.windscribe.com", "sg.windscribe.com",
        ]),
        ("TorGuard", [
            "ny.usa.torguardvpnaccess.com", "la.usa.torguardvpnaccess.com", "chi.usa.torguardvpnaccess.com",
            "fl.usa.torguardvpnaccess.com", "uk.torguardvpnaccess.com", "nl.torguardvpnaccess.com",
            "ger.torguardvpnaccess.com", "ca.torguardvpnaccess.com", "jp.torguardvpnaccess.com", "sg.torguardvpnaccess.com",
        ]),
    ]:
        res_ips = set()
        for h in hosts:
            try:
                res_ips.update(info[4][0] for info in socket.getaddrinfo(h, None, socket.AF_INET))
            except Exception:
                pass
        hits = sum(1 for ip in res_ips if is_caught(ip))
        print(f"  {prov:14}: {hits:3}/{len(res_ips):3} ({hits / len(res_ips) * 100:5.1f}%)" if res_ips else f"  {prov:14}: 0 resolved")


if __name__ == "__main__":
    main()
