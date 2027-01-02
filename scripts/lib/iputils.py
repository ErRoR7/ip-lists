#!/usr/bin/env python3
"""
scripts/lib/iputils.py
Shared IPv4 CIDR processing, safety guardrails, source fetching, and atomic I/O
used by all list builders and validators in ErRoR7/ip-lists.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Sequence

UA = "ErRoR7-ip-lists/2.0 (+https://github.com/ErRoR7/ip-lists)"
TOTAL_IPV4 = 2**32

# Explicit IANA bogon / RFC1918 / CGNAT / documentation / multicast / reserved ranges.
# None of these may ever appear in any generated list.
BOGONS: list[ipaddress.IPv4Network] = [
    ipaddress.IPv4Network("0.0.0.0/8"),          # "This" network (RFC 1122)
    ipaddress.IPv4Network("10.0.0.0/8"),         # Private-Use (RFC 1918)
    ipaddress.IPv4Network("100.64.0.0/10"),      # Shared Address Space / CGNAT (RFC 6598)
    ipaddress.IPv4Network("127.0.0.0/8"),        # Loopback (RFC 1122)
    ipaddress.IPv4Network("169.254.0.0/16"),     # Link-Local (RFC 3927)
    ipaddress.IPv4Network("172.16.0.0/12"),      # Private-Use (RFC 1918)
    ipaddress.IPv4Network("192.0.0.0/24"),       # IETF Protocol Assignments (RFC 6890)
    ipaddress.IPv4Network("192.0.2.0/24"),       # TEST-NET-1 (RFC 5737)
    ipaddress.IPv4Network("192.88.99.0/24"),     # 6to4 Relay Anycast (RFC 7526)
    ipaddress.IPv4Network("192.168.0.0/16"),     # Private-Use (RFC 1918)
    ipaddress.IPv4Network("198.18.0.0/15"),      # Benchmarking (RFC 2544)
    ipaddress.IPv4Network("198.51.100.0/24"),    # TEST-NET-2 (RFC 5737)
    ipaddress.IPv4Network("203.0.113.0/24"),     # TEST-NET-3 (RFC 5737)
    ipaddress.IPv4Network("224.0.0.0/3"),        # Multicast (224/4) + Reserved (240/4)
]

# Critical public DNS resolvers and Apple 17/8 — never block on any blocklist.
CORE_DNS_AND_APPLE: list[ipaddress.IPv4Network] = [
    ipaddress.IPv4Network("17.0.0.0/8"),         # Apple Inc.
    ipaddress.IPv4Network("1.1.1.1/32"),         # Cloudflare DNS
    ipaddress.IPv4Network("1.0.0.1/32"),
    ipaddress.IPv4Network("8.8.8.8/32"),         # Google Public DNS
    ipaddress.IPv4Network("8.8.4.4/32"),
    ipaddress.IPv4Network("9.9.9.9/32"),         # Quad9
    ipaddress.IPv4Network("149.112.112.112/32"),
    ipaddress.IPv4Network("208.67.222.222/32"),  # OpenDNS
    ipaddress.IPv4Network("208.67.220.220/32"),
    ipaddress.IPv4Network("76.76.2.0/24"),       # Control D
    ipaddress.IPv4Network("45.90.28.0/24"),      # NextDNS
    ipaddress.IPv4Network("45.90.30.0/24"),
]

# Major Akamai CDN core allocations (critical internet infrastructure).
AKAMAI_CORE: list[ipaddress.IPv4Network] = [
    ipaddress.IPv4Network("2.16.0.0/13"),
    ipaddress.IPv4Network("23.0.0.0/12"),
    ipaddress.IPv4Network("23.32.0.0/11"),
    ipaddress.IPv4Network("23.192.0.0/11"),
    ipaddress.IPv4Network("104.64.0.0/10"),
    ipaddress.IPv4Network("184.24.0.0/13"),
    ipaddress.IPv4Network("184.50.0.0/15"),
    ipaddress.IPv4Network("184.84.0.0/14"),
]

# Static fallback for major CDN ranges if live fetches fail during offline validation.
NEVER_BLOCK_STATIC: list[ipaddress.IPv4Network] = list(
    ipaddress.collapse_addresses(CORE_DNS_AND_APPLE + AKAMAI_CORE)
)


@dataclass
class SourceStatus:
    name: str
    url: str
    ok: bool
    raw_entries: int = 0
    error: str = ""
    fetched_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    unique_entries: int | None = None
    shared_entries: int | None = None
    unique_ipv4: int | None = None
    unique_ipv6: str | None = None
    content_sha256: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def config_path(filename: str) -> str:
    return os.path.join(repo_root(), "config", filename)


# Hard cap on a single upstream response. Every feed in this project is well
# under 10 MB; 64 MiB leaves generous headroom while stopping a compromised or
# malfunctioning source from exhausting memory/disk during a build.
MAX_FETCH_BYTES = 64 * 1024 * 1024


def csv_safe(val: object) -> str:
    """Neutralize CSV formula injection (leading =, +, -, @, tab, or CR)."""
    s = str(val if val is not None else "")
    if s and (s[0] in ("=", "+", "-", "@", "\t", "\r") or s.lstrip()[:1] in ("=", "+", "-", "@")):
        return "'" + s
    return s


def atomic_write_text(path: str, text: str, *, encoding: str = "utf-8", newline: str = "\n") -> None:
    """Write text atomically to path using a same-dir temp file with cleanup."""
    import tempfile

    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as f:
            f.write(text)
        os.replace(tmp, abs_path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise


def atomic_write_json(path: str, obj: object, *, indent: int | None = 2, sort_keys: bool = False, separators: tuple[str, str] | None = None) -> None:
    """Write JSON atomically via atomic_write_text."""
    text = json.dumps(obj, indent=indent, sort_keys=sort_keys, separators=separators)
    atomic_write_text(path, text)


def atomic_copy(src: str, dst: str) -> None:
    """Copy a file atomically into dst via a same-dir temp file."""
    import shutil
    import tempfile

    abs_dst = os.path.abspath(dst)
    parent = os.path.dirname(abs_dst)
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp_", dir=parent)
    os.close(fd)
    try:
        shutil.copy2(src, tmp)
        os.replace(tmp, abs_dst)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise


def read_zip_member_bounded(zf, info, per_file_cap: int = 1_000_000, remaining_budget: int = 64 * 1024 * 1024) -> bytes:
    """Stream-read a ZIP member with hard per-file and cumulative caps
    (never trusts spoofable ZipInfo.file_size headers)."""
    limit = min(per_file_cap, max(0, remaining_budget))
    if limit <= 0:
        raise ValueError("ZIP extraction cumulative byte budget exceeded")
    chunks: list[bytes] = []
    total = 0
    with zf.open(info) as fh:
        while True:
            chunk = fh.read(min(65536, limit + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError(f"ZIP member {info.filename!r} exceeds size cap ({limit} bytes)")
            chunks.append(chunk)
    return b"".join(chunks)


def _curl_cmd(url: str, timeout: int, retries: int) -> list[str]:
    from urllib.parse import urlparse

    max_total = max(timeout, timeout * max(1, retries))
    cmd = [
        "curl",
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--retry",
        str(retries),
        "--retry-delay",
        "2",
        "--retry-max-time",
        str(max_total),
        "--connect-timeout",
        "15",
        "--max-time",
        str(timeout),
        "--max-filesize",
        str(MAX_FETCH_BYTES),
        "-A",
        UA,
    ]
    parsed = urlparse(url)
    gh_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if gh_token and parsed.scheme == "https" and (parsed.hostname or "").lower() == "api.github.com":
        cmd.extend(["-H", f"Authorization: Bearer {gh_token}"])
        cmd.extend(["-H", "Accept: application/vnd.github+json"])
    cmd.extend(["--", url])
    return cmd


def curl_get_bytes(url: str, timeout: int = 60, retries: int = 3, max_bytes: int = MAX_FETCH_BYTES) -> bytes:
    """Fetch a URL via curl with streaming hard byte-cap enforcement (safe
    against chunked transfer encoding where curl ignores --max-filesize)."""
    import threading

    cmd = _curl_cmd(url, timeout, retries)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stderr_chunks: list[bytes] = []

    def _drain_stderr() -> None:
        if proc.stderr is not None:
            while True:
                b = proc.stderr.read(8192)
                if not b:
                    break
                if len(stderr_chunks) < 8:
                    stderr_chunks.append(b)

    t = threading.Thread(target=_drain_stderr, daemon=True)
    t.start()
    chunks: list[bytes] = []
    total = 0
    wall_timeout = max(timeout * max(1, retries) + 15, timeout + 20)
    timer = threading.Timer(wall_timeout, proc.kill)
    timer.start()
    try:
        assert proc.stdout is not None
        while True:
            b = proc.stdout.read(65536)
            if not b:
                break
            total += len(b)
            if total > max_bytes:
                proc.kill()
                proc.wait()
                raise RuntimeError(f"Response from {url} exceeded {max_bytes} bytes")
            chunks.append(b)
        rc = proc.wait()
    finally:
        timer.cancel()
        t.join(timeout=2)
    if rc != 0:
        raise subprocess.CalledProcessError(rc, cmd, output=b"".join(chunks), stderr=b"".join(stderr_chunks))
    return b"".join(chunks)


def curl_get(url: str, timeout: int = 35, retries: int = 3) -> str:
    """Fetch a URL via curl, automatically authenticating api.github.com when GITHUB_TOKEN is set."""
    return curl_get_bytes(url, timeout=timeout, retries=retries).decode("utf-8", errors="replace")


def parse_v4(text: str, sep: str | None = None) -> list[ipaddress.IPv4Network]:
    """Parse IPv4 addresses/CIDRs from plain text, ignoring comments, blank lines, and IPv6."""
    nets: list[ipaddress.IPv4Network] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        tok = s.split(sep, 1)[0].strip() if sep else s.split()[0]
        tok = tok.rstrip(",;")
        if not tok or ":" in tok:
            continue
        try:
            nets.append(ipaddress.IPv4Network(tok, strict=False))
        except ValueError:
            pass
    return nets


def load_list_file(path: str) -> list[ipaddress.IPv4Network]:
    """Load an IPv4 CIDR list file if it exists, returning [] otherwise."""
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return parse_v4(f.read())


def load_overrides(filename: str) -> list[ipaddress.IPv4Network]:
    """Load user-managed override CIDRs from config/<filename>."""
    return load_list_file(config_path(filename))


def collapse_nets(nets: Iterable[ipaddress.IPv4Network]) -> list[ipaddress.IPv4Network]:
    """Maximally collapse and strictly sort IPv4 networks (0% overlap/bloat)."""
    return list(ipaddress.collapse_addresses(nets))


def collapse_int_ips(ip_ints: Iterable[int]) -> list[ipaddress.IPv4Network]:
    """Fast O(n log n) collapse of sorted integer IPv4 addresses into minimal CIDRs."""
    sorted_ints = sorted(set(ip_ints))
    if not sorted_ints:
        return []
    collapsed: list[ipaddress.IPv4Network] = []
    run_start = run_prev = sorted_ints[0]
    for v in sorted_ints[1:]:
        if v == run_prev + 1:
            run_prev = v
        else:
            collapsed.extend(
                ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(run_start),
                    ipaddress.IPv4Address(run_prev),
                )
            )
            run_start = run_prev = v
    collapsed.extend(
        ipaddress.summarize_address_range(
            ipaddress.IPv4Address(run_start),
            ipaddress.IPv4Address(run_prev),
        )
    )
    return collapsed


def filter_max_prefix(
    nets: Iterable[ipaddress.IPv4Network],
    min_prefixlen: int,
    label: str = "",
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv4Network]]:
    """
    Drop any network broader than min_prefixlen (i.e. prefixlen < min_prefixlen).
    For example, min_prefixlen=18 rejects /17, /16, ..., /0.
    Returns (kept, dropped).
    """
    kept: list[ipaddress.IPv4Network] = []
    dropped: list[ipaddress.IPv4Network] = []
    for n in nets:
        if n.prefixlen < min_prefixlen:
            dropped.append(n)
        else:
            kept.append(n)
    if dropped and label:
        sample = ", ".join(str(n) for n in dropped[:5])
        print(
            f"[GUARD] {label}: dropped {len(dropped)} overly broad CIDR(s) "
            f"(< /{min_prefixlen}): {sample}",
            file=sys.stderr,
        )
    return kept, dropped


def is_collapsed_sorted(nets: Sequence[ipaddress.IPv4Network]) -> bool:
    """Return True iff `nets` is strictly sorted and already maximally collapsed (0 bloat).

    Necessary and sufficient condition: adjacent pairs neither overlap nor form
    equal-prefixlen aligned supernet siblings. O(N) integer check avoids expensive
    re-sorting / ipaddress.collapse_addresses() on 450k-entry pre-collapsed lists.
    """
    n = len(nets)
    if n <= 1:
        return True
    prev_lo = int(nets[0].network_address)
    prev_hi = int(nets[0].broadcast_address)
    prev_pl = nets[0].prefixlen
    for i in range(1, n):
        cur = nets[i]
        cur_lo = int(cur.network_address)
        cur_hi = int(cur.broadcast_address)
        cur_pl = cur.prefixlen
        if cur_lo <= prev_hi:
            return False
        if cur_lo == prev_hi + 1 and cur_pl == prev_pl and prev_pl > 0:
            super_mask = (1 << (33 - prev_pl)) - 1
            if (prev_lo & super_mask) == 0:
                return False
        prev_lo, prev_hi, prev_pl = cur_lo, cur_hi, cur_pl
    return True


def is_collapsed_sorted_v6(nets: Sequence[ipaddress.IPv6Network]) -> bool:
    """Return True iff IPv6 `nets` is strictly sorted and already maximally collapsed."""
    n = len(nets)
    if n <= 1:
        return True
    prev_lo = int(nets[0].network_address)
    prev_hi = int(nets[0].broadcast_address)
    prev_pl = nets[0].prefixlen
    for i in range(1, n):
        cur = nets[i]
        cur_lo = int(cur.network_address)
        cur_hi = int(cur.broadcast_address)
        cur_pl = cur.prefixlen
        if cur_lo <= prev_hi:
            return False
        if cur_lo == prev_hi + 1 and cur_pl == prev_pl and prev_pl > 0:
            super_mask = (1 << (129 - prev_pl)) - 1
            if (prev_lo & super_mask) == 0:
                return False
        prev_lo, prev_hi, prev_pl = cur_lo, cur_hi, cur_pl
    return True


def subtract_intervals(
    base_nets: Sequence[ipaddress.IPv4Network],
    exclude_nets: Sequence[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    """Exact interval subtraction: returns maximally collapsed (base_nets - exclude_nets)."""
    base = list(base_nets) if is_collapsed_sorted(base_nets) else collapse_nets(base_nets)
    if not base:
        return []
    excl = list(exclude_nets) if is_collapsed_sorted(exclude_nets) else collapse_nets(exclude_nets)
    if not excl:
        return base

    e_int = [(int(n.network_address), int(n.broadcast_address)) for n in excl]
    e_len = len(e_int)
    result: list[ipaddress.IPv4Network] = []
    j = 0
    for b in base:
        b_lo, b_hi = int(b.network_address), int(b.broadcast_address)
        while j < e_len and e_int[j][1] < b_lo:
            j += 1
        # Fast path: no exclusion overlaps this base CIDR — keep as-is without summarize_address_range
        if j >= e_len or e_int[j][0] > b_hi:
            result.append(b)
            continue
        cur_lo = b_lo
        k = j
        while k < e_len and e_int[k][0] <= b_hi:
            e_lo, e_hi = e_int[k]
            if e_lo > cur_lo:
                result.extend(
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
            result.extend(
                ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(cur_lo),
                    ipaddress.IPv4Address(b_hi),
                )
            )
    return result if is_collapsed_sorted(result) else collapse_nets(result)


def _to_intervals(nets, collapse_fn):
    """Convert networks to sorted (start, end) integer intervals.

    Fast path: if the input is already sorted and non-overlapping (the
    validator's loaded lists always are), skip the expensive re-collapse —
    overlap_count() used to re-collapse both lists on every call, so a list
    appearing in N audit pairs was collapsed N times per run.
    """
    intervals = [(int(n.network_address), int(n.broadcast_address)) for n in nets]
    for i in range(1, len(intervals)):
        if intervals[i][0] <= intervals[i - 1][1]:
            break
    else:
        return intervals
    collapsed = collapse_fn(nets)
    return [(int(n.network_address), int(n.broadcast_address)) for n in collapsed]


def overlap_count(
    a_nets: Sequence[ipaddress.IPv4Network],
    b_nets: Sequence[ipaddress.IPv4Network],
) -> int:
    """Count exact overlapping IPv4 addresses between two sorted/collapsed network lists."""
    a_int = _to_intervals(a_nets, collapse_nets)
    b_int = _to_intervals(b_nets, collapse_nets)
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


def _count_entries_overlapping(a_intervals, b_nets) -> int:
    """Count entries of b_nets that overlap any interval in a_intervals."""
    if not a_intervals or not b_nets:
        return 0
    starts = [iv[0] for iv in a_intervals]
    count = 0
    for n in b_nets:
        s = int(n.network_address)
        e = int(n.broadcast_address)
        i = bisect.bisect_right(starts, s) - 1
        hit = i >= 0 and a_intervals[i][1] >= s
        if not hit and i + 1 < len(a_intervals) and a_intervals[i + 1][0] <= e:
            hit = True
        if hit:
            count += 1
    return count


def count_overlapping_entries(
    a_nets: Sequence[ipaddress.IPv4Network],
    b_nets: Sequence[ipaddress.IPv4Network],
) -> int:
    """Count how many entries of b_nets overlap any network in a_nets (IPv4)."""
    return _count_entries_overlapping(_to_intervals(a_nets, collapse_nets), b_nets)


def count_overlapping_entries_v6(
    a_nets: Sequence[ipaddress.IPv6Network],
    b_nets: Sequence[ipaddress.IPv6Network],
) -> int:
    """Count how many entries of b_nets overlap any network in a_nets (IPv6)."""
    return _count_entries_overlapping(_to_intervals(a_nets, collapse_nets_v6), b_nets)


class IntervalIndex:
    """Fast O(log n) membership lookup for collapsed IPv4Network lists."""

    def __init__(self, nets: Sequence[ipaddress.IPv4Network]):
        collapsed = collapse_nets(nets)
        self.starts = [int(n.network_address) for n in collapsed]
        self.ends = [int(n.broadcast_address) for n in collapsed]

    def contains_int(self, ip_int: int) -> bool:
        i = bisect.bisect_right(self.starts, ip_int) - 1
        return i >= 0 and self.starts[i] <= ip_int <= self.ends[i]

    def contains(self, ip_str: str) -> bool:
        try:
            return self.contains_int(int(ipaddress.IPv4Address(ip_str)))
        except ValueError:
            return False


def atomic_write_list(
    path: str,
    nets: Sequence[ipaddress.IPv4Network] | Sequence[ipaddress.IPv6Network],
    *,
    bare_host: bool = True,
) -> None:
    """Atomically write collapsed CIDRs to path (via temp file + os.replace).

    When bare_host=True (default), single-host entries (/32 IPv4, /128 IPv6)
    are written without the prefix mask so feeds work directly with UniFi
    Network as well as Palo Alto EDL, OPNsense/pfSense, FortiGate, and nftables.
    """
    abs_path = os.path.abspath(path)
    os.makedirs(os.path.dirname(abs_path), exist_ok=True)
    tmp_path = f"{abs_path}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
            for n in nets:
                if bare_host and n.prefixlen == n.max_prefixlen:
                    f.write(f"{n.network_address}\n")
                else:
                    f.write(f"{n}\n")
        os.replace(tmp_path, abs_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


SOURCE_CACHE_TTL_SEC = 7 * 24 * 3600


def source_cache_path(cache_name: str) -> str:
    """Return path inside repo-level .source-cache/ (gitignored, cached in CI)."""
    safe_name = os.path.basename(cache_name)
    return os.path.join(repo_root(), ".source-cache", safe_name)


def shared_cache_has_family(cache_name: str, text: str, family: str) -> bool:
    """Return True if a shared dual-stack JSON cache payload contains prefixes for family ('v4' or 'v6')."""
    base = os.path.basename(cache_name)
    is_v6 = family == "v6"
    try:
        data = json.loads(text)
    except Exception:
        return False
    if base == "aws_ip_ranges.json" and isinstance(data, dict):
        key = "ipv6_prefixes" if is_v6 else "prefixes"
        field = "ipv6_prefix" if is_v6 else "ip_prefix"
        return any(isinstance(p, dict) and isinstance(p.get(field), str) for p in data.get(key, []))
    if base in ("google_goog.json", "google_cloud.json") and isinstance(data, dict):
        field = "ipv6Prefix" if is_v6 else "ipv4Prefix"
        return any(isinstance(p, dict) and isinstance(p.get(field), str) for p in data.get("prefixes", []))
    if base == "fastly_public_ip_list.json" and isinstance(data, dict):
        key = "ipv6_addresses" if is_v6 else "addresses"
        return any(isinstance(c, str) and ((":" in c) == is_v6) for c in data.get(key, []))
    if base == "github_meta.json" and isinstance(data, dict):
        for k in ("hooks", "web", "api", "git", "packages", "pages", "actions"):
            if any(isinstance(c, str) and ((":" in c) == is_v6) for c in data.get(k, [])):
                return True
        return False
    if base == "atlassian_ip_ranges.json" and isinstance(data, dict):
        for item in data.get("items", []):
            cidr = (item.get("cidr") or "").strip() if isinstance(item, dict) else ""
            if cidr and ((":" in cidr) == is_v6):
                return True
        return False
    if base == "m365_worldwide.json" and isinstance(data, list):
        for entry in data:
            for ip_tok in entry.get("ips", []) if isinstance(entry, dict) else []:
                if isinstance(ip_tok, str) and ((":" in ip_tok) == is_v6):
                    return True
        return False
    return True


def save_source_cache(cache_name: str, text: str, *, preserve_if=None) -> bool:
    """Atomically save a validated upstream payload to .source-cache/.

    When preserve_if is provided, refuses to overwrite an existing cache entry
    for which preserve_if(existing) is True with a payload where preserve_if(text) is False.
    """
    if not text or not text.strip():
        return False
    path = source_cache_path(cache_name)
    if preserve_if is not None and os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as cf:
                existing = cf.read()
            if existing.strip() and preserve_if(existing) and not preserve_if(text):
                print(
                    f"[WARN] Refusing to overwrite {os.path.basename(cache_name)} cache with payload missing the other IP family",
                    file=sys.stderr,
                )
                return False
        except Exception:
            pass
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as cf:
            cf.write(text)
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        return False


def load_source_cache(cache_name: str, ttl_sec: int = SOURCE_CACHE_TTL_SEC) -> str | None:
    """Return cached upstream payload if present, non-empty, and newer than ttl_sec."""
    path = source_cache_path(cache_name)
    try:
        if not os.path.exists(path):
            return None
        if (time.time() - os.path.getmtime(path)) > ttl_sec:
            return None
        with open(path, encoding="utf-8") as cf:
            text = cf.read()
        return text if text.strip() else None
    except OSError:
        return None


def nets_content_sha256(nets: Iterable) -> str:
    """Short deterministic SHA-256 fingerprint over sorted unique CIDR strings."""
    h = hashlib.sha256()
    for s in sorted({str(n) for n in nets}):
        h.update(s.encode("ascii", errors="ignore"))
        h.update(b"\n")
    return h.hexdigest()[:16]


def fetch_cdn_and_infra_guard() -> list[ipaddress.IPv4Network]:
    """Fetch critical CDN & infrastructure ranges (Cloudflare, Fastly, GitHub) + static core."""
    nets: list[ipaddress.IPv4Network] = list(CORE_DNS_AND_APPLE) + list(AKAMAI_CORE)

    def _fetch_with_fallback(url: str, cache_name: str, parser_fn, label: str) -> list[ipaddress.IPv4Network]:
        try:
            raw = curl_get(url)
            parsed = parser_fn(raw)
            if not parsed:
                raise RuntimeError(f"0 IPv4 prefixes parsed from {label}")
            save_source_cache(
                cache_name,
                raw,
                preserve_if=lambda payload, cn=cache_name: shared_cache_has_family(cn, payload, "v6"),
            )
            return parsed
        except Exception as e:
            cached = load_source_cache(cache_name)
            if cached:
                try:
                    parsed = parser_fn(cached)
                    if parsed:
                        print(f"[WARN] {label} guard fetch failed ({e}); reused {len(parsed)} cached prefixes", file=sys.stderr)
                        return parsed
                except Exception:
                    pass
            print(f"[WARN] {label} guard fetch failed: {e}", file=sys.stderr)
            return []

    nets.extend(_fetch_with_fallback(
        "https://www.cloudflare.com/ips-v4",
        "cloudflare_ips_v4.txt",
        parse_v4,
        "Cloudflare",
    ))
    nets.extend(_fetch_with_fallback(
        "https://api.fastly.com/public-ip-list",
        "fastly_public_ip_list.json",
        lambda raw: [
            ipaddress.IPv4Network(c, strict=False)
            for c in json.loads(raw).get("addresses", [])
            if ":" not in c
        ],
        "Fastly",
    ))
    def _parse_gh_meta(raw: str) -> list[ipaddress.IPv4Network]:
        doc = json.loads(raw)
        return [
            ipaddress.IPv4Network(c, strict=False)
            for k in ("hooks", "web", "api", "git", "packages", "pages", "actions")
            for c in doc.get(k, [])
            if ":" not in c
        ]

    nets.extend(_fetch_with_fallback(
        "https://api.github.com/meta",
        "github_meta.json",
        _parse_gh_meta,
        "GitHub meta",
    ))
    return collapse_nets(nets)


def _compute_source_stats(
    per_source: dict[str, Iterable[ipaddress.IPv4Network] | Iterable[ipaddress.IPv6Network]],
    *,
    is_v6: bool = False,
) -> dict[str, tuple[int, int, int]]:
    """For each source in per_source (all feeding the same list), return
    (unique_entries, shared_entries, unique_ips) across its unique parsed networks.

    Uses an O(M log M) sweep over each source's collapsed intervals so:
      - duplicates inside the same source never count as shared with itself
      - supernet/subnet overlaps (e.g. a /24 vs a /32 inside it) count as shared
      - adjacent non-overlapping ranges never count as shared
      - unique_entries + shared_entries == len(set(nets)) for each source
      - unique_ips is the exact collapsed address count for that source
    """
    if not per_source:
        return {}
    collapse_fn = collapse_nets_v6 if is_v6 else collapse_nets
    events: list[tuple[int, int]] = []
    uniq_by_src: dict[str, list] = {}
    ip_counts: dict[str, int] = {}
    for name, nets in per_source.items():
        uniq = list(set(nets))
        uniq_by_src[name] = uniq
        if not uniq:
            ip_counts[name] = 0
            continue
        collapsed = collapse_fn(uniq)
        total_ips = 0
        for n in collapsed:
            total_ips += n.num_addresses
            events.append((int(n.network_address), 1))
            events.append((int(n.broadcast_address) + 1, -1))
        ip_counts[name] = total_ips

    shared_segs: list[tuple[int, int]] = []
    if len(per_source) > 1 and events:
        events.sort()
        active = 0
        seg_start: int | None = None
        for pos, delta in events:
            prev = active
            active += delta
            if prev < 2 and active >= 2:
                seg_start = pos
            elif prev >= 2 and active < 2 and seg_start is not None:
                if pos > seg_start:
                    if shared_segs and seg_start <= shared_segs[-1][1] + 1:
                        shared_segs[-1] = (shared_segs[-1][0], pos - 1)
                    else:
                        shared_segs.append((seg_start, pos - 1))
                seg_start = None

    out: dict[str, tuple[int, int, int]] = {}
    for name, uniq in uniq_by_src.items():
        shared = _count_entries_overlapping(shared_segs, uniq) if shared_segs else 0
        out[name] = (len(uniq) - shared, shared, ip_counts[name])
    return out


def compute_source_overlap(
    per_source: dict[str, Iterable[ipaddress.IPv4Network] | Iterable[ipaddress.IPv6Network]],
    *,
    is_v6: bool = False,
) -> dict[str, tuple[int, int]]:
    """For each source in per_source (all feeding the same list), return
    (unique_entries, shared_entries) across its unique parsed networks."""
    stats = _compute_source_stats(per_source, is_v6=is_v6)
    return {name: (u, sh) for name, (u, sh, _ips) in stats.items()}


def annotate_source_overlap(
    statuses: list[SourceStatus],
    per_source: dict[str, Iterable[ipaddress.IPv4Network] | Iterable[ipaddress.IPv6Network]],
    *,
    is_v6: bool = False,
) -> None:
    """Populate unique_entries, shared_entries, and unique IP count on matching OK SourceStatus items."""
    stats = _compute_source_stats(per_source, is_v6=is_v6)
    for s in statuses:
        if s.ok and s.name in stats:
            s.unique_entries, s.shared_entries, total_ips = stats[s.name]
            if is_v6:
                s.unique_ipv6 = str(total_ips)
            else:
                s.unique_ipv4 = total_ips


def annotate_int_source_overlap(
    statuses: list[SourceStatus],
    per_source: dict[str, set[int]],
) -> None:
    """Fast Counter-based overlap and unique IPv4 count annotation for integer IPv4 address sets."""
    if not per_source:
        return
    counts: Counter[int] = Counter()
    for ips in per_source.values():
        counts.update(ips)
    stats: dict[str, tuple[int, int, int]] = {}
    for name, ips in per_source.items():
        shared = sum(1 for ip in ips if counts[ip] >= 2) if len(per_source) > 1 else 0
        stats[name] = (len(ips) - shared, shared, len(ips))
    for s in statuses:
        if s.ok and s.name in stats:
            s.unique_entries, s.shared_entries, s.unique_ipv4 = stats[s.name]


def save_source_report(report_dir: str, script_name: str, statuses: list[SourceStatus]) -> None:
    """Persist per-script source health JSON for aggregation into manifest.json & README."""
    os.makedirs(report_dir, exist_ok=True)
    out = os.path.join(report_dir, f"{script_name}.json")
    atomic_write_json(out, [s.to_dict() for s in statuses], indent=2)


def save_source_provenance(
    out_dir: str,
    list_name: str,
    per_source: dict,
    *,
    is_v6: bool = False,
    allowed_nets: Iterable | None = None,
) -> str:
    """Write compact per-source CIDR attribution JSON for IP/CIDR lookup drill-down.

    Saves <out_dir>/provenance/<list_name>_sources.json with collapsed bare-IP/CIDR
    strings. Optional allowed_nets intersects each source against the final published
    list so excluded/overridden entries never appear as stale attributions.
    """
    prov_dir = os.path.join(out_dir, "provenance")
    os.makedirs(prov_dir, exist_ok=True)
    plen = 128 if is_v6 else 32
    collapse_fn = collapse_nets_v6 if is_v6 else collapse_nets

    allowed_iv: list[tuple[int, int]] | None = None
    if allowed_nets is not None:
        raw_iv = sorted((int(n.network_address), int(n.broadcast_address)) for n in allowed_nets)
        merged: list[tuple[int, int]] = []
        for s, e in raw_iv:
            if not merged or s > merged[-1][1] + 1:
                merged.append((s, e))
            elif e > merged[-1][1]:
                merged[-1] = (merged[-1][0], e)
        allowed_iv = merged

    def _fmt_net(n) -> str:
        return str(n.network_address) if n.prefixlen == plen else str(n)

    def _intersect_iv(nets) -> list:
        if allowed_iv is None:
            return list(nets)
        if not allowed_iv:
            return []

        out_nets = []
        addr_cls = ipaddress.IPv6Address if is_v6 else ipaddress.IPv4Address
        for n in nets:
            ns, ne = int(n.network_address), int(n.broadcast_address)
            i = max(0, bisect.bisect_right(allowed_iv, (ns, float("inf"))) - 1)
            while i < len(allowed_iv) and allowed_iv[i][0] <= ne:
                os_, oe = allowed_iv[i]
                lo = max(ns, os_)
                hi = min(ne, oe)
                if lo <= hi:
                    out_nets.extend(ipaddress.summarize_address_range(addr_cls(lo), addr_cls(hi)))
                i += 1
        return list(collapse_fn(out_nets)) if out_nets else []

    sources_out: dict[str, list[str]] = {}
    for src_name, vals in sorted(per_source.items()):
        if not vals:
            continue
        if isinstance(vals, set):
            sample = next(iter(vals))
            if isinstance(sample, int):
                nets = collapse_int_ips(vals) if not is_v6 else []
            else:
                nets = list(collapse_fn(vals))
        else:
            nets = list(collapse_fn(vals))
        if allowed_iv is not None:
            nets = _intersect_iv(nets)
        if nets:
            sources_out[src_name] = [_fmt_net(n) for n in nets]

    out_path = os.path.join(prov_dir, f"{list_name}_sources.json")
    atomic_write_json(out_path, {"list": list_name, "sources": sources_out}, indent=None, separators=(",", ":"), sort_keys=True)
    return out_path


AZURE_SERVICE_TAGS_PAGE = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
_AZURE_JSON_URL_RE = re.compile(
    r'https://download\.microsoft\.com/download/[A-Za-z0-9/_\-\.]+ServiceTags_Public_[0-9]+\.json'
)


def extract_azure_service_tags_url(html: str) -> str:
    """Extract the latest official ServiceTags_Public_YYYYMMDD.json URL from Microsoft's download page."""
    m = _AZURE_JSON_URL_RE.search(html or "")
    if not m:
        raise RuntimeError("Could not locate ServiceTags_Public_*.json link on Microsoft download page")
    return m.group(0)


def parse_azure_service_tags(data: dict) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    """Parse deduplicated IPv4 and IPv6 prefixes from Microsoft Azure ServiceTags JSON."""
    v4_seen: set[str] = set()
    v6_seen: set[str] = set()
    v4_nets: list[ipaddress.IPv4Network] = []
    v6_nets: list[ipaddress.IPv6Network] = []
    for entry in data.get("values", []):
        props = entry.get("properties") if isinstance(entry, dict) else None
        if not isinstance(props, dict):
            continue
        for pref in props.get("addressPrefixes", []):
            if not isinstance(pref, str):
                continue
            p = pref.strip()
            if not p:
                continue
            try:
                if ":" in p:
                    if p not in v6_seen:
                        v6_seen.add(p)
                        v6_nets.append(ipaddress.IPv6Network(p, strict=False))
                else:
                    if p not in v4_seen:
                        v4_seen.add(p)
                        v4_nets.append(ipaddress.IPv4Network(p, strict=False))
            except ValueError:
                pass
    return v4_nets, v6_nets


def fetch_azure_service_tags(
    timeout: int = 60,
) -> tuple[str, list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    """Resolve and download the latest official Microsoft Azure ServiceTags JSON."""
    page_html = curl_get(AZURE_SERVICE_TAGS_PAGE, timeout=30)
    json_url = extract_azure_service_tags_url(page_html)
    data = json.loads(curl_get(json_url, timeout=timeout))
    v4_nets, v6_nets = parse_azure_service_tags(data)
    return json_url, v4_nets, v6_nets


# ---------------------------------------------------------------------------
# IPv6 Constants & Helpers
# ---------------------------------------------------------------------------

BOGONS_V6: list[ipaddress.IPv6Network] = [
    ipaddress.IPv6Network("::/128"),             # Unspecified
    ipaddress.IPv6Network("::1/128"),            # Loopback
    ipaddress.IPv6Network("::ffff:0:0/96"),      # IPv4-mapped
    ipaddress.IPv6Network("64:ff9b::/96"),       # IPv4-IPv6 NAT64
    ipaddress.IPv6Network("64:ff9b:1::/48"),     # Local-Use IPv4/IPv6 Translation (RFC 8215)
    ipaddress.IPv6Network("100::/64"),           # Discard-Only (RFC 6666)
    ipaddress.IPv6Network("2001::/32"),          # Teredo (RFC 4380)
    ipaddress.IPv6Network("2001:2::/48"),        # Benchmarking (RFC 5180)
    ipaddress.IPv6Network("2001:db8::/32"),      # Documentation (RFC 3849)
    ipaddress.IPv6Network("2001:10::/28"),       # ORCHID (deprecated)
    ipaddress.IPv6Network("2001:20::/28"),       # ORCHIDv2 (RFC 7343)
    ipaddress.IPv6Network("3fff::/20"),          # Documentation (RFC 9637)
    ipaddress.IPv6Network("4000::/2"),           # Non-global-unicast reserved space (incl. fc00::/7, fe80::/10, fec0::/10, ff00::/8)
    ipaddress.IPv6Network("8000::/1"),           # Non-global-unicast reserved space
    ipaddress.IPv6Network("fc00::/7"),           # Unique Local Address (ULA)
    ipaddress.IPv6Network("fe80::/10"),          # Link-Local
    ipaddress.IPv6Network("fec0::/10"),          # Site-Local (deprecated, RFC 3879)
    ipaddress.IPv6Network("ff00::/8"),           # Multicast
]

CORE_DNS_V6: list[ipaddress.IPv6Network] = [
    ipaddress.IPv6Network("2606:4700:4700::1111/128"),  # Cloudflare DNS
    ipaddress.IPv6Network("2606:4700:4700::1001/128"),
    ipaddress.IPv6Network("2001:4860:4860::8888/128"),  # Google DNS
    ipaddress.IPv6Network("2001:4860:4860::8844/128"),
    ipaddress.IPv6Network("2620:fe::fe/128"),           # Quad9
    ipaddress.IPv6Network("2620:fe::9/128"),
    ipaddress.IPv6Network("2620:119:35::35/128"),       # OpenDNS
    ipaddress.IPv6Network("2620:119:53::53/128"),
]


def parse_v6(text: str, sep: str | None = None) -> list[ipaddress.IPv6Network]:
    """Parse IPv6 addresses/CIDRs from plain text, ignoring comments, blank lines, and IPv4."""
    nets: list[ipaddress.IPv6Network] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        tok = s.split(sep, 1)[0].strip() if sep else s.split()[0]
        tok = tok.rstrip(",;")
        if not tok or ":" not in tok:
            continue
        try:
            nets.append(ipaddress.IPv6Network(tok, strict=False))
        except ValueError:
            pass
    return nets


def load_overrides_v6(filename: str) -> list[ipaddress.IPv6Network]:
    """Load user-managed IPv6 override CIDRs from config/<filename>."""
    path = config_path(filename)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return parse_v6(f.read())


def collapse_nets_v6(nets: Iterable[ipaddress.IPv6Network]) -> list[ipaddress.IPv6Network]:
    """Maximally collapse and strictly sort IPv6 networks."""
    return list(ipaddress.collapse_addresses(nets))


def filter_max_prefix_v6(
    nets: Iterable[ipaddress.IPv6Network],
    min_prefixlen: int,
    label: str = "",
) -> tuple[list[ipaddress.IPv6Network], list[ipaddress.IPv6Network]]:
    kept: list[ipaddress.IPv6Network] = []
    dropped: list[ipaddress.IPv6Network] = []
    for n in nets:
        if n.prefixlen < min_prefixlen:
            dropped.append(n)
        else:
            kept.append(n)
    if dropped and label:
        sample = ", ".join(str(n) for n in dropped[:5])
        print(
            f"[GUARD] {label}: dropped {len(dropped)} overly broad IPv6 CIDR(s) "
            f"(< /{min_prefixlen}): {sample}",
            file=sys.stderr,
        )
    return kept, dropped


def subtract_intervals_v6(
    base_nets: Sequence[ipaddress.IPv6Network],
    exclude_nets: Sequence[ipaddress.IPv6Network],
) -> list[ipaddress.IPv6Network]:
    """Exact interval subtraction for IPv6 networks."""
    base = list(base_nets) if is_collapsed_sorted_v6(base_nets) else collapse_nets_v6(base_nets)
    if not base:
        return []
    excl = list(exclude_nets) if is_collapsed_sorted_v6(exclude_nets) else collapse_nets_v6(exclude_nets)
    if not excl:
        return base

    e_int = [(int(n.network_address), int(n.broadcast_address)) for n in excl]
    e_len = len(e_int)
    result: list[ipaddress.IPv6Network] = []
    j = 0
    for b in base:
        b_lo, b_hi = int(b.network_address), int(b.broadcast_address)
        while j < e_len and e_int[j][1] < b_lo:
            j += 1
        if j >= e_len or e_int[j][0] > b_hi:
            result.append(b)
            continue
        cur_lo = b_lo
        k = j
        while k < e_len and e_int[k][0] <= b_hi:
            e_lo, e_hi = e_int[k]
            if e_lo > cur_lo:
                result.extend(
                    ipaddress.summarize_address_range(
                        ipaddress.IPv6Address(cur_lo),
                        ipaddress.IPv6Address(e_lo - 1),
                    )
                )
            cur_lo = max(cur_lo, e_hi + 1)
            if cur_lo > b_hi:
                break
            k += 1
        if cur_lo <= b_hi:
            result.extend(
                ipaddress.summarize_address_range(
                    ipaddress.IPv6Address(cur_lo),
                    ipaddress.IPv6Address(b_hi),
                )
            )
    return result if is_collapsed_sorted_v6(result) else collapse_nets_v6(result)


def overlap_count_v6(
    a_nets: Sequence[ipaddress.IPv6Network],
    b_nets: Sequence[ipaddress.IPv6Network],
) -> int:
    """Count exact overlapping IPv6 addresses between two network lists."""
    a_int = _to_intervals(a_nets, collapse_nets_v6)
    b_int = _to_intervals(b_nets, collapse_nets_v6)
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


class IntervalIndexV6:
    """Fast O(log n) membership lookup for collapsed IPv6Network lists."""

    def __init__(self, nets: Sequence[ipaddress.IPv6Network]):
        collapsed = collapse_nets_v6(nets)
        self.starts = [int(n.network_address) for n in collapsed]
        self.ends = [int(n.broadcast_address) for n in collapsed]

    def contains(self, ip_str: str) -> bool:
        try:
            ip_int = int(ipaddress.IPv6Address(ip_str))
        except ValueError:
            return False
        i = bisect.bisect_right(self.starts, ip_int) - 1
        return i >= 0 and self.starts[i] <= ip_int <= self.ends[i]


DOH_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/resolve"),
    ("dns_sb", "https://doh.dns.sb/dns-query"),
    ("alidns", "https://dns.alidns.com/resolve"),
)


def parse_doh_answers(payload: object, rtype_code: int) -> list[str]:
    """Extract answer data strings matching a DNS record type (1=A, 28=AAAA)."""
    if not isinstance(payload, dict):
        return []
    out: list[str] = []
    for ans in payload.get("Answer") or []:
        if isinstance(ans, dict) and ans.get("type") == rtype_code:
            data = ans.get("data")
            if isinstance(data, str) and data.strip():
                out.append(data.strip())
    return out


def doh_resolve_records(host: str, rtype: str = "A", *, timeout: int = 5) -> set[str]:
    """Query public DNS-over-HTTPS JSON endpoints for a hostname.

    Queries the primary fast global anycast resolvers (Cloudflare + Google) first,
    and falls back to secondary resolvers (DNS.SB + AliDNS) only when the primary
    pair returns no answers — avoiding serial tail-latency stalls on every host.
    Fail-open per resolver so a transient timeout never drops a host.
    """
    import urllib.parse
    import urllib.request

    rtype_u = rtype.upper()
    rtype_code = 28 if rtype_u == "AAAA" else 1
    found: set[str] = set()
    q_name = urllib.parse.quote(host, safe="")

    def _query_pool(pool: Sequence[tuple[str, str]]) -> None:
        for _label, base in pool:
            url = f"{base}?name={q_name}&type={rtype_u}"
            req = urllib.request.Request(
                url,
                headers={"accept": "application/dns-json", "User-Agent": UA},
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    status = getattr(resp, "status", 200)
                    if status is not None and int(status) != 200:
                        continue
                    body = resp.read(65537)
                    if len(body) > 65536:
                        continue
                    data = json.loads(body.decode("utf-8", errors="replace"))
                found.update(parse_doh_answers(data, rtype_code))
            except Exception:
                continue

    _query_pool(DOH_ENDPOINTS[:2])
    if not found and len(DOH_ENDPOINTS) > 2:
        _query_pool(DOH_ENDPOINTS[2:])
    return found


ECS_VANTAGE_SUBNETS: tuple[str, ...] = (
    "8.8.8.0/24",       # US
    "81.2.69.0/24",     # UK
    "85.214.132.0/24",  # DE
    "133.242.0.0/24",   # JP
    "1.128.0.0/24",     # AU
    "200.160.2.0/24",   # BR
)


def _extract_doh_owned_answers(payload: object, host: str, rtype_code: int) -> list[str]:
    """Extract A/AAAA answer data whose owner name matches `host` or a CNAME target
    chained from `host` (prevents cross-domain/hijacked Answer records)."""
    if not isinstance(payload, dict):
        return []
    answers = payload.get("Answer") or []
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
    out: list[str] = []
    for ans in answers:
        if (
            isinstance(ans, dict)
            and ans.get("type") == rtype_code
            and str(ans.get("name") or "").rstrip(".").lower() in allowed
        ):
            data = ans.get("data")
            if isinstance(data, str) and data.strip():
                out.append(data.strip())
    return out


def doh_resolve_ecs(
    host: str,
    rtype: str = "A",
    *,
    ecs_subnets: Iterable[str] = ECS_VANTAGE_SUBNETS,
    timeout: int = 4,
) -> set[str]:
    """Resolve A/AAAA via Google DoH with EDNS Client Subnet across global vantage points."""
    import urllib.parse
    import urllib.request

    rtype_u = rtype.upper()
    rtype_code = 28 if rtype_u == "AAAA" else 1
    found: set[str] = set()
    q_host = urllib.parse.quote(host, safe="")
    for sub in ecs_subnets:
        q_sub = urllib.parse.quote(str(sub), safe="")
        url = f"https://dns.google/resolve?name={q_host}&type={rtype_u}&edns_client_subnet={q_sub}"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/dns-json", "User-Agent": UA},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                if status is not None and int(status) != 200:
                    continue
                body = resp.read(65537)
                if len(body) > 65536:
                    continue
                data = json.loads(body.decode("utf-8", errors="replace"))
            found.update(_extract_doh_owned_answers(data, host, rtype_code))
        except Exception:
            continue
    return found


def multi_resolve_host(host: str, rtype: str = "A", *, use_doh: bool = True, timeout: int = 5) -> set[str]:
    """Resolve A or AAAA records combining system DNS and public DoH resolvers."""
    import socket

    af = socket.AF_INET6 if rtype.upper() == "AAAA" else socket.AF_INET
    found: set[str] = set()
    try:
        for info in socket.getaddrinfo(host, None, af):
            found.add(info[4][0])
    except Exception:
        pass
    if use_doh:
        found.update(doh_resolve_records(host, rtype, timeout=timeout))
    return found


