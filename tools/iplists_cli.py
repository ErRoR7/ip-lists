#!/usr/bin/env python3
"""
tools/iplists_cli.py
Zero-dependency CLI for querying ErRoR7/ip-lists locally (lists/ or ip-lists.mmdb)
or remotely from GitHub Pages (https://error7.github.io/ip-lists).

Examples:
  python3 tools/iplists_cli.py lookup 1.1.1.1
  python3 tools/iplists_cli.py lookup 185.159.157.1 --json
  python3 tools/iplists_cli.py lookup 1.1.1.1 --mmdb dist/ip-lists.mmdb
  python3 tools/iplists_cli.py bulk 1.1.1.1 23.130.104.129 --vpn --json
  python3 tools/iplists_cli.py custom --lists ultimate_vpn_ipv4 --intersect country:US --fmt mikrotik --name us_vpn
  python3 tools/iplists_cli.py vpn list
  python3 tools/iplists_cli.py vpn mullvad --family ipv4
  python3 tools/iplists_cli.py country US --family ipv4
  python3 tools/iplists_cli.py verify --root .
"""

from __future__ import annotations

import argparse
import bisect
import csv
import hashlib
import ipaddress
import json
import os
import re
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_BASE_URL = "https://error7.github.io/ip-lists"
DEFAULT_API_URL = "https://ip-lists-lookup-api.error7.workers.dev"
METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
VALID_CUSTOM_FORMATS = (
    "txt", "mikrotik", "nftables", "ipset", "nginx", "htaccess",
    "cisco", "juniper", "cloudflare", "paloalto", "pfsense", "stix", "misp",
)


MAX_FETCH_BYTES = 64 * 1024 * 1024
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _safe_local_join(root: str, rel: str) -> str:
    real_root = os.path.realpath(root)
    rel_clean = rel.replace("\\", "/").lstrip("/")
    if not rel_clean or "\x00" in rel_clean:
        raise ValueError(f"Invalid relative path: {rel!r}")
    candidate = os.path.realpath(os.path.join(real_root, rel_clean.replace("/", os.sep)))
    if os.path.commonpath([real_root, candidate]) != real_root:
        raise ValueError(f"Path traversal blocked: {rel!r}")
    return candidate


def _validate_http_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Unsupported URL scheme in {url!r}; only https:// and http:// are allowed")
    return url


def _fetch_text(base_url: str, rel: str, local_root: str | None) -> str:
    if local_root:
        p = _safe_local_join(local_root, rel)
        if os.path.isfile(p):
            with open(p, encoding="utf-8", errors="replace") as fh:
                return fh.read(MAX_FETCH_BYTES)
    url = _validate_http_url(f"{base_url.rstrip('/')}/{rel.lstrip('/')}")
    req = urllib.request.Request(url, headers={"User-Agent": "iplists-cli/1.1"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = resp.read(MAX_FETCH_BYTES + 1)
        if len(data) > MAX_FETCH_BYTES:
            raise ValueError(f"Response from {url} exceeded {MAX_FETCH_BYTES} bytes")
        return data.decode("utf-8", errors="replace")


def _mmdb_lookup(mmdb_path: str, ip_str: str) -> dict | None:
    with open(mmdb_path, "rb") as mf:
        blob = mf.read()
    m_idx = blob.rfind(METADATA_MARKER)
    if m_idx < 0:
        raise ValueError("Invalid MMDB file: missing metadata marker")

    def decode(pos: int, depth: int = 0) -> tuple[object, int]:
        if depth > 16:
            raise ValueError("MMDB nesting depth exceeded")
        if pos < 0 or pos >= len(blob):
            raise ValueError("MMDB decode offset out of bounds")
        ctrl = blob[pos]
        pos += 1
        t = ctrl >> 5
        size = ctrl & 0x1F
        if t == 1:
            # Pointer type (RFC/MaxMind DB spec v2.0)
            p_size = (ctrl >> 3) & 0x03
            val_bits = ctrl & 0x07
            if p_size == 0:
                ptr = (val_bits << 8) + blob[pos]
                pos += 1
            elif p_size == 1:
                ptr = ((val_bits << 16) + struct.unpack(">H", blob[pos : pos + 2])[0]) + 2048
                pos += 2
            elif p_size == 2:
                ptr = ((val_bits << 24) + struct.unpack(">I", b"\x00" + blob[pos : pos + 3])[0]) + 526336
                pos += 3
            else:
                ptr = struct.unpack(">I", blob[pos : pos + 4])[0]
                pos += 4
            target = data_start + ptr
            val, _ = decode(target, depth + 1)
            return val, pos
        if t == 0:
            t = blob[pos] + 7
            pos += 1
        if t == 14:
            return bool(size), pos
        if size == 29:
            size = 29 + blob[pos]
            pos += 1
        elif size == 30:
            size = 285 + struct.unpack(">H", blob[pos : pos + 2])[0]
            pos += 2
        elif size == 31:
            size = 65821 + struct.unpack(">I", b"\x00" + blob[pos : pos + 3])[0]
            pos += 3
        if t == 2:
            if pos + size > len(blob):
                raise ValueError("MMDB string truncated")
            return blob[pos : pos + size].decode("utf-8"), pos + size
        if t in (5, 6, 9):
            if pos + size > len(blob):
                raise ValueError("MMDB int truncated")
            return int.from_bytes(blob[pos : pos + size], "big") if size else 0, pos + size
        if t == 7:
            out = {}
            for _ in range(size):
                k, pos = decode(pos, depth + 1)
                v, pos = decode(pos, depth + 1)
                out[k] = v
            return out, pos
        if t == 11:
            arr = []
            for _ in range(size):
                v, pos = decode(pos, depth + 1)
                arr.append(v)
            return arr, pos
        raise ValueError(f"Unsupported MMDB data type {t}")

    data_start = 0
    meta, _ = decode(m_idx + len(METADATA_MARKER))
    node_count = int(meta["node_count"])  # type: ignore[index]
    rec_size = int(meta["record_size"])   # type: ignore[index]
    if rec_size != 32:
        raise ValueError(f"CLI built-in MMDB reader expects 32-bit records (got {rec_size})")
    data_start = node_count * 8 + 16
    addr_int = int(ipaddress.ip_address(ip_str))
    node = 0
    for bit_pos in range(127, -1, -1):
        bit = (addr_int >> bit_pos) & 1
        off = node * 8
        if off + 8 > len(blob):
            return None
        left, right = struct.unpack_from(">II", blob, off)
        val = right if bit else left
        if val == node_count:
            return None
        if val > node_count:
            rec, _ = decode(data_start + (val - node_count - 16))
            return rec  # type: ignore[return-value]
        node = val
    return None


def cmd_lookup(args: argparse.Namespace) -> int:
    try:
        ip_obj = ipaddress.ip_address(args.ip.strip())
    except ValueError:
        print(f"Error: invalid IPv4/IPv6 address: {args.ip}", file=sys.stderr)
        return 2
    is_v6 = isinstance(ip_obj, ipaddress.IPv6Address)

    if args.mmdb:
        hit = _mmdb_lookup(args.mmdb, str(ip_obj)) or {}
        out = {"ip": str(ip_obj), "source": args.mmdb, "match": hit}
        print(json.dumps(out, indent=2) if args.json else f"{ip_obj}: {json.dumps(hit)}")
        return 0

    local_root = None if args.remote else args.root
    manifest = json.loads(_fetch_text(args.base_url, "lists/manifest.json", local_root))
    fam_map = manifest.get("ipv6_lists" if is_v6 else "lists") or {}
    matched_lists: list[str] = []
    for lkey, meta in sorted(fam_map.items()):
        if not args.include_residential and lkey == "residential_proxies_ipv4":
            continue
        rel = meta.get("file") or ""
        if not rel:
            continue
        if not rel.startswith("lists/"):
            rel = f"lists/{rel.lstrip('/')}"
        try:
            txt = _fetch_text(args.base_url, rel, local_root)
        except Exception:
            continue
        for line in txt.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                if ip_obj in ipaddress.ip_network(s, strict=False):
                    matched_lists.append(lkey)
                    break
            except ValueError:
                continue

    vpn_matches: list[dict] = []
    try:
        csv_txt = _fetch_text(args.base_url, "lists/vpn_intel/all_hosts.csv", local_root)
        for row in csv.DictReader(csv_txt.splitlines()):
            if row.get("ip") == str(ip_obj):
                vpn_matches.append({
                    "provider": row.get("provider", ""),
                    "hostname": row.get("hostname", ""),
                    "asn": row.get("asn", ""),
                    "as_org": row.get("as_org", ""),
                    "country": row.get("country", ""),
                    "city": row.get("city", ""),
                    "protocols": row.get("protocols", ""),
                })
    except Exception:
        pass

    result = {
        "ip": str(ip_obj),
        "family": "ipv6" if is_v6 else "ipv4",
        "lists": matched_lists,
        "vpn_attribution": vpn_matches,
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"IP: {result['ip']} ({result['family']})")
        print(f"Matched lists ({len(matched_lists)}): {', '.join(matched_lists) or 'None'}")
        if vpn_matches:
            for m in vpn_matches[:5]:
                extra = " · ".join(x for x in (m["city"], m["country"], m["asn"], m["protocols"]) if x)
                print(f"  VPN: {m['provider']} ({m['hostname']}){' — ' + extra if extra else ''}")
    return 0


def cmd_vpn(args: argparse.Namespace) -> int:
    local_root = None if args.remote else args.root
    idx = json.loads(_fetch_text(args.base_url, "lists/vpn_intel/providers/index.json", local_root))
    if args.target.lower() == "list":
        if args.json:
            print(json.dumps(idx, indent=2))
        else:
            for p in idx.get("providers") or []:
                print(f"{p['slug']:24s} {p['provider']:26s} v4={p['unique_ipv4']:5d} v6={p['unique_ipv6']:5d}")
        return 0
    needle = args.target.lower().strip()
    hit = next((p for p in (idx.get("providers") or []) if p["slug"] == needle or p["provider"].lower() == needle), None)
    if not hit:
        print(f"Unknown VPN provider: {args.target}", file=sys.stderr)
        return 1
    rel = hit["ipv6_txt"] if args.family == "ipv6" else hit["ipv4_txt"]
    sys.stdout.write(_fetch_text(args.base_url, rel, local_root))
    return 0


def cmd_country(args: argparse.Namespace) -> int:
    local_root = None if args.remote else args.root
    idx = json.loads(_fetch_text(args.base_url, "lists/countries/index.json", local_root))
    if args.target.lower() == "list":
        if args.json:
            print(json.dumps(idx, indent=2))
        else:
            for c in idx.get("countries") or []:
                print(f"{c['code']}  v4_cidrs={c['ipv4_entries']:6d}  v4_ips={c['ipv4_ips']:11d}  v6_cidrs={c['ipv6_entries']:6d}")
        return 0
    cc = args.target.upper().strip()
    hit = next((c for c in (idx.get("countries") or []) if c["code"] == cc), None)
    if not hit:
        print(f"Unknown ISO-2 country code: {args.target}", file=sys.stderr)
        return 1
    rel = hit["ipv6_file"] if args.family == "ipv6" else hit["ipv4_file"]
    sys.stdout.write(_fetch_text(args.base_url, rel, local_root))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    lists_dir = os.path.join(args.root, "lists")
    sums_path = os.path.join(lists_dir, "SHA256SUMS.txt")
    if not os.path.exists(sums_path):
        print(f"Missing {sums_path}", file=sys.stderr)
        return 1
    ok = crlf_ok = bad = 0
    with open(sums_path, encoding="utf-8") as sf:
        for line_no, line in enumerate(sf, 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 1)
            if len(parts) != 2:
                print(f"MALFORMED line {line_no}: {s}", file=sys.stderr)
                bad += 1
                continue
            expected, rel = parts[0].lower(), parts[1].lstrip("*")
            if not SHA256_HEX_RE.match(expected):
                print(f"MALFORMED SHA-256 on line {line_no}: {expected}", file=sys.stderr)
                bad += 1
                continue
            try:
                fp = _safe_local_join(lists_dir, rel)
            except ValueError as exc:
                print(f"REJECTED path on line {line_no}: {exc}", file=sys.stderr)
                bad += 1
                continue
            if not os.path.isfile(fp):
                print(f"MISSING: {rel}", file=sys.stderr)
                bad += 1
                continue
            with open(fp, "rb") as f:
                raw = f.read()
            got = hashlib.sha256(raw).hexdigest()
            if got == expected:
                ok += 1
            elif b"\r\n" in raw and hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == expected:
                crlf_ok += 1
            else:
                print(f"MISMATCH: {rel}", file=sys.stderr)
                bad += 1
    note = f" ({crlf_ok} matched after CRLF->LF normalization)" if crlf_ok else ""
    print(f"Verified {ok + crlf_ok} files OK{note}, {bad} failed.")
    return 0 if bad == 0 else 1


def cmd_custom(args: argparse.Namespace) -> int:
    params: dict[str, str] = {
        "family": args.family,
        "lists": args.lists,
    }
    if args.intersect:
        params["intersect"] = args.intersect
    if args.excl:
        params["excl"] = args.excl
    if args.min_prefix is not None:
        params["min_prefix"] = str(args.min_prefix)
    if args.max_prefix is not None:
        params["max_prefix"] = str(args.max_prefix)
    if args.limit is not None:
        params["limit"] = str(args.limit)
        if args.limit_sort == "broadest":
            params["limit_sort"] = "broadest"
    if args.fmt != "txt":
        params["fmt"] = args.fmt
    if args.fmt == "txt" and not args.bare:
        params["bare"] = "0"
    if args.posture != "block":
        params["posture"] = args.posture
    if args.name:
        params["name"] = args.name
    if args.stats:
        params["stats"] = "1"

    qs = urllib.parse.urlencode(params)
    url = _validate_http_url(f"{args.api_url.rstrip('/')}/v1/custom?{qs}")
    req = urllib.request.Request(url, headers={"User-Agent": "iplists-cli/1.1"})
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            raw = resp.read(MAX_FETCH_BYTES + 1)
            if len(raw) > MAX_FETCH_BYTES:
                print(f"API response exceeded {MAX_FETCH_BYTES} bytes", file=sys.stderr)
                return 1
            body = raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        print(f"API error HTTP {exc.code}: {err_body}", file=sys.stderr)
        return 1
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)
        print(f"Wrote {len(body):,} bytes to {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(body)
    return 0


def _collect_bulk_ips(args: argparse.Namespace) -> list[str]:
    raw_chunks: list[str] = list(args.ips or [])
    if args.file:
        if args.file == "-":
            raw_chunks.append(sys.stdin.read())
        else:
            with open(args.file, encoding="utf-8", errors="replace") as fh:
                raw_chunks.append(fh.read())
    elif not raw_chunks and not sys.stdin.isatty():
        raw_chunks.append(sys.stdin.read())
    seen: set[str] = set()
    ips: list[str] = []
    for chunk in raw_chunks:
        for line in chunk.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            for tok in re.split(r"[\s,;]+", line):
                t = tok.strip()
                if t and t not in seen:
                    seen.add(t)
                    ips.append(t)
    return ips


def cmd_bulk(args: argparse.Namespace) -> int:
    ips = _collect_bulk_ips(args)
    if not ips:
        print("Provide IPs as arguments, via --file, or on stdin.", file=sys.stderr)
        return 1

    all_results: list[dict] = []
    if args.local:
        manifest = json.loads(_fetch_text(args.base_url, "lists/manifest.json", args.root))
        idx_cache: dict[str, tuple[list[int], list[int]]] = {}
        for ip_s in ips:
            try:
                ip_obj = ipaddress.ip_address(ip_s)
            except ValueError:
                all_results.append({"ip": ip_s, "error": "Invalid IPv4 or IPv6 address"})
                continue
            ip_int = int(ip_obj)
            is_v6 = isinstance(ip_obj, ipaddress.IPv6Address)
            fam_map = manifest.get("ipv6_lists" if is_v6 else "lists") or {}
            matched: list[str] = []
            for lkey, meta in sorted(fam_map.items()):
                if not args.res and lkey in ("residential_proxies_ipv4", "residential_proxies_top100k_ipv4"):
                    continue
                if lkey == "residential_proxies_ipv4":
                    continue
                rel = meta.get("file") or ""
                if not rel:
                    continue
                if not rel.startswith("lists/"):
                    rel = f"lists/{rel.lstrip('/')}"
                pair = idx_cache.get(rel)
                if pair is None:
                    intervals: list[tuple[int, int]] = []
                    try:
                        txt = _fetch_text(args.base_url, rel, args.root)
                        for line in txt.splitlines():
                            s = line.strip()
                            if not s or s.startswith("#"):
                                continue
                            try:
                                net = ipaddress.ip_network(s, strict=False)
                                intervals.append((int(net.network_address), int(net.broadcast_address)))
                            except ValueError:
                                continue
                    except Exception:
                        pass
                    intervals.sort()
                    merged_s: list[int] = []
                    merged_e: list[int] = []
                    for s_i, e_i in intervals:
                        if merged_e and s_i <= merged_e[-1] + 1:
                            if e_i > merged_e[-1]:
                                merged_e[-1] = e_i
                        else:
                            merged_s.append(s_i)
                            merged_e.append(e_i)
                    pair = (merged_s, merged_e)
                    idx_cache[rel] = pair
                starts, ends = pair
                pos = bisect.bisect_right(starts, ip_int) - 1
                if pos >= 0 and ip_int <= ends[pos]:
                    matched.append(lkey)
            all_results.append({
                "ip": str(ip_obj),
                "family": "ipv6" if is_v6 else "ipv4",
                "matched_lists": matched,
                "vpn_attribution": [],
            })
        if args.vpn or any(any("vpn" in k for k in r.get("matched_lists", [])) for r in all_results):
            want = {r["ip"] for r in all_results if "error" not in r}
            try:
                csv_txt = _fetch_text(args.base_url, "lists/vpn_intel/all_hosts.csv", args.root)
                by_ip: dict[str, list[dict]] = {}
                for row in csv.DictReader(csv_txt.splitlines()):
                    rip = row.get("ip") or ""
                    if rip in want:
                        by_ip.setdefault(rip, []).append({
                            "provider": row.get("provider", ""),
                            "hostname": row.get("hostname", ""),
                            "asn": row.get("asn", ""),
                            "as_org": row.get("as_org", ""),
                            "country": row.get("country", ""),
                            "city": row.get("city", ""),
                            "protocols": row.get("protocols", ""),
                        })
                for r in all_results:
                    if "error" not in r:
                        r["vpn_attribution"] = by_ip.get(r["ip"], [])
            except Exception:
                pass
    else:
        url = _validate_http_url(f"{args.api_url.rstrip('/')}/v1/lookup/bulk")
        for i in range(0, len(ips), 100):
            batch = ips[i : i + 100]
            payload = json.dumps({"ips": batch, "vpn": bool(args.vpn), "res": bool(args.res)}).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                method="POST",
                headers={"Content-Type": "application/json", "User-Agent": "iplists-cli/1.1"},
            )
            try:
                with urllib.request.urlopen(req, timeout=45) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", errors="replace")
                print(f"API error HTTP {exc.code}: {err_body}", file=sys.stderr)
                return 1
            all_results.extend(data.get("results") or [])

    if args.json:
        print(json.dumps({"count": len(all_results), "results": all_results}, indent=2))
    else:
        for r in all_results:
            if "error" in r:
                print(f"{r['ip']}: ERROR {r['error']}")
                continue
            lists_s = ", ".join(r.get("matched_lists") or []) or "None"
            vpn_s = ""
            if r.get("vpn_attribution"):
                provs = sorted({m.get("provider", "") for m in r["vpn_attribution"] if m.get("provider")})
                if provs:
                    vpn_s = f"  [VPN: {', '.join(provs)}]"
            print(f"{r['ip']:40s} {lists_s}{vpn_s}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="CLI for querying and verifying ErRoR7/ip-lists.")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    help="Local repo root (auto-used when present unless --remote is set)")
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Remote GitHub Pages base URL")
    ap.add_argument("--api-url", default=DEFAULT_API_URL, help="Cloudflare Worker API base URL")
    ap.add_argument("--remote", action="store_true", help="Always fetch from --base-url instead of local files")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_l = sub.add_parser("lookup", help="Look up an IPv4 or IPv6 address")
    p_l.add_argument("ip", help="IPv4 or IPv6 address")
    p_l.add_argument("--mmdb", default="", help="Query a local ip-lists.mmdb binary file")
    p_l.add_argument("--include-residential", action="store_true", help="Also scan full 24h residential_proxies_ipv4.txt")
    p_l.add_argument("--json", action="store_true", help="Output JSON")
    p_l.set_defaults(func=cmd_lookup)

    p_b = sub.add_parser("bulk", help="Batch-lookup IPs via Worker API (chunked by 100) or --local lists")
    p_b.add_argument("ips", nargs="*", help="IPv4/IPv6 addresses (or omit to read from --file / stdin)")
    p_b.add_argument("--file", default="", help="Read IPs from a file (or '-' for stdin)")
    p_b.add_argument("--vpn", action="store_true", help="Force VPN host attribution lookup for all IPs")
    p_b.add_argument("--res", action="store_true", help="Include Top 100k residential proxies")
    p_b.add_argument("--local", action="store_true", help="Scan local lists/ instead of calling --api-url")
    p_b.add_argument("--json", action="store_true", help="Output JSON")
    p_b.set_defaults(func=cmd_bulk)

    p_cu = sub.add_parser("custom", help="Build/fetch a dynamic custom list via Worker /v1/custom")
    p_cu.add_argument("--lists", required=True, help="Comma-separated list keys, country:CC, vpn:slug, or asn:NNNNN")
    p_cu.add_argument("--family", choices=("ipv4", "ipv6"), default="ipv4")
    p_cu.add_argument("--intersect", default="", help="Comma-separated tokens/CIDRs to intersect with")
    p_cu.add_argument("--excl", default="", help="Comma-separated tokens/CIDRs to subtract")
    p_cu.add_argument("--min-prefix", type=int, default=None, help="Skip prefixes broader than /N")
    p_cu.add_argument("--max-prefix", type=int, default=None, help="Skip prefixes narrower than /N")
    p_cu.add_argument("--limit", type=int, default=None, help="Maximum number of CIDRs to output")
    p_cu.add_argument("--limit-sort", choices=("asc", "broadest"), default="asc")
    p_cu.add_argument("--fmt", choices=VALID_CUSTOM_FORMATS, default="txt", help="Output format")
    p_cu.add_argument("--no-bare", dest="bare", action="store_false", help="Keep /32 or /128 suffix in plain txt")
    p_cu.add_argument("--posture", choices=("block", "allow"), default="block")
    p_cu.add_argument("--name", default="", help="Custom ruleset/alias name for firewall formats")
    p_cu.add_argument("--stats", action="store_true", help="Return JSON stats summary instead of list body")
    p_cu.add_argument("-o", "--out", default="", help="Write output to file instead of stdout")
    p_cu.set_defaults(func=cmd_custom, bare=True)

    p_v = sub.add_parser("vpn", help="List VPN providers or output a provider's IP list")
    p_v.add_argument("target", help="'list' or provider name/slug (e.g. mullvad)")
    p_v.add_argument("--family", choices=("ipv4", "ipv6"), default="ipv4")
    p_v.add_argument("--json", action="store_true")
    p_v.set_defaults(func=cmd_vpn)

    p_c = sub.add_parser("country", help="List countries or output a country's CIDR list")
    p_c.add_argument("target", help="'list' or ISO-2 country code (e.g. US)")
    p_c.add_argument("--family", choices=("ipv4", "ipv6"), default="ipv4")
    p_c.add_argument("--json", action="store_true")
    p_c.set_defaults(func=cmd_country)

    p_ver = sub.add_parser("verify", help="Verify local lists/ against SHA256SUMS.txt")
    p_ver.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
