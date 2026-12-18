#!/usr/bin/env python3
"""
build_tor_exit_list.py
Builds a pre-collapsed, pure-IPv4, firewall/EDL-ready Tor exit node blocklist
by aggregating authoritative Tor Project feeds and SecOps-Institute's hourly list.

Sources:
  1. Tor Project Official Bulk Exit List (check.torproject.org/torbulkexitlist)
  2. Tor Project Exit Addresses / TorDNSEL (check.torproject.org/exit-addresses)
  3. SecOps-Institute/Tor-IP-Addresses (tor-exit-nodes.lst, IPv4 only)

Guarantees:
  - Pure IPv4 CIDRs (no IPv6, no comments, no blank lines).
  - Strictly sorted, 0% overlap/bloat (maximally collapsed).
  - 0 bogons / RFC1918 / multicast / reserved (224.0.0.0/3) or public DNS IPs.
"""

import ipaddress
import os
import subprocess
import sys

UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)

EXCLUSIONS = [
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
    ipaddress.IPv4Network("1.1.1.1/32"),
    ipaddress.IPv4Network("1.0.0.1/32"),
    ipaddress.IPv4Network("8.8.8.8/32"),
    ipaddress.IPv4Network("8.8.4.4/32"),
    ipaddress.IPv4Network("9.9.9.9/32"),
    ipaddress.IPv4Network("149.112.112.112/32"),
]


def curl_get(url: str, timeout: int = 25) -> str:
    cmd = ["curl", "-fsSL", "--retry", "2", "-A", UA, url]
    return subprocess.check_output(cmd, timeout=timeout).decode("utf-8", errors="replace")


def is_excluded(ip: ipaddress.IPv4Address) -> bool:
    return any(ip in net for net in EXCLUSIONS)


def main() -> None:
    out_path = sys.argv[1] if len(sys.argv) > 1 else "tor_exit_nodes_ipv4.txt"
    per_source: dict[str, set[ipaddress.IPv4Address]] = {}

    # 1. Tor Project official bulk exit list
    try:
        ips: set[ipaddress.IPv4Address] = set()
        for line in curl_get("https://check.torproject.org/torbulkexitlist").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or ":" in s:
                continue
            try:
                ip = ipaddress.IPv4Address(s)
                if not is_excluded(ip):
                    ips.add(ip)
            except Exception:
                pass
        per_source["TorProject_bulkexitlist"] = ips
    except Exception as e:
        print(f"[WARN] TorProject bulkexitlist failed: {e}", file=sys.stderr)

    # 2. Tor Project exit-addresses (TorDNSEL)
    try:
        ips = set()
        for line in curl_get("https://check.torproject.org/exit-addresses").splitlines():
            if line.startswith("ExitAddress "):
                parts = line.split()
                if len(parts) >= 2 and ":" not in parts[1]:
                    try:
                        ip = ipaddress.IPv4Address(parts[1])
                        if not is_excluded(ip):
                            ips.add(ip)
                    except Exception:
                        pass
        per_source["TorProject_exit_addresses"] = ips
    except Exception as e:
        print(f"[WARN] TorProject exit-addresses failed: {e}", file=sys.stderr)

    # 3. SecOps-Institute hourly Tor exit list (IPv4 only)
    try:
        ips = set()
        for line in curl_get(
            "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst"
        ).splitlines():
            s = line.strip()
            if not s or s.startswith("#") or ":" in s:
                continue
            try:
                ip = ipaddress.IPv4Address(s)
                if not is_excluded(ip):
                    ips.add(ip)
            except Exception:
                pass
        per_source["SecOps_tor_exit_nodes"] = ips
    except Exception as e:
        print(f"[WARN] SecOps tor-exit-nodes failed: {e}", file=sys.stderr)

    all_ips = set().union(*per_source.values()) if per_source else set()
    collapsed = list(ipaddress.collapse_addresses([ipaddress.IPv4Network(f"{ip}/32") for ip in all_ips]))

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        for net in collapsed:
            f.write(f"{net}\n")

    print("=== TOR EXIT NODE SOURCES ===")
    for name, s in per_source.items():
        print(f"  {name:28}: {len(s):,} IPv4s")

    total_ips = sum(n.num_addresses for n in collapsed)
    print("\n=== FINAL TOR EXIT LIST ===")
    print(f"  Output file:       {out_path}")
    print(f"  Unique IPv4s:      {total_ips:,}")
    print(f"  Collapsed entries: {len(collapsed):,} (saved {(1 - len(collapsed)/total_ips)*100:.1f}% vs raw /32s)")
    print(f"  File size:         {os.path.getsize(out_path) / 1024:.1f} KB")


if __name__ == "__main__":
    main()
