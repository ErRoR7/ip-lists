#!/usr/bin/env python3
"""
scripts/lib/dbip.py
DB-IP Lite range tables (ASN/org + registered country) for IP enrichment:
pinned download with checksum verification, plus the bisect range join and
per-list aggregate computation used by scripts/build_enrichment.py.

Data: DB-IP Lite (free), republished as CSV by sapics/ip-location-db under
CC BY 4.0 (attribution in ATTRIBUTIONS.md). The upstream project publishes
only rolling 'latest' / 'checksum' release tags, so the pin lives in
config/dbip_lite.json as a SHA-256 set: every download is verified against
the publisher's checksum release, and a file that no longer matches the
recorded pin is a dataset roll-forward — reported loudly, never silent.

Join semantics: a list CIDR is attributed to the single DB-IP range row
containing its network address (the covering announced block). Ranges that
are allocated but not announced have a registry country but no origin ASN;
lookup_asn() returns None for them, which is the truthful answer.
"""

from __future__ import annotations

import bisect
import csv
import hashlib
import ipaddress
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib.iputils import config_path, curl_get, curl_get_bytes, sha256_file

DATASET_FILES = (
    "dbip-asn-ipv4.csv",
    "dbip-asn-ipv6.csv",
    "dbip-country-ipv4.csv",
    "dbip-country-ipv6.csv",
)


def load_pin() -> dict:
    with open(config_path("dbip_lite.json"), encoding="utf-8") as f:
        return json.load(f)


def ensure_dataset(dataset_dir: str, offline: bool = False) -> dict:
    """
    Make sure the four DB-IP Lite CSVs are present in dataset_dir, downloading
    and verifying them as needed. Returns the dataset descriptor recorded in
    the manifest: {source, release_tag, vintage, downloaded_utc, files}.

    Verification is two-layered:
      1. A downloaded file MUST match the publisher's own checksum (from the
         'checksum' release) — an integrity failure raises.
      2. A file that differs from the pin in config/dbip_lite.json is a
         roll-forward: accepted (weekly refresh keeps working) but logged
         loudly so the pin gets bumped deliberately.
    A file already in dataset_dir is reused only while it still matches the
    publisher's current checksum; otherwise it is re-downloaded and verified
    the same way.
    """
    pin = load_pin()
    pinned: dict[str, str] = pin.get("files", {})
    os.makedirs(dataset_dir, exist_ok=True)
    actual: dict[str, str] = {}
    staged: list[tuple[str, str]] = []

    try:
        for fname in DATASET_FILES:
            path = os.path.join(dataset_dir, fname)
            have = sha256_file(path) if os.path.exists(path) else ""
            if offline:
                if have:
                    print(
                        f"[ENRICH] [WARN] Offline mode: reusing local {fname} without publisher checksum check.",
                        file=sys.stderr,
                    )
                    actual[fname] = have
                    continue
                raise RuntimeError(f"dataset file missing and downloads disabled: {fname}")
            # The publisher checksum is a few dozen bytes: fetch it even on a
            # cache hit so a cached file is only reused while it still verifies
            # against the publisher's record.
            expected_raw = curl_get(f"{pin['checksum_base']}/{fname}.sha256", timeout=60, retries=3)
            parts = expected_raw.split()
            if not parts:
                raise RuntimeError(f"{fname}: empty publisher checksum response")
            publisher_sha = parts[0].strip().lower()
            if len(publisher_sha) != 64 or not all(ch in "0123456789abcdef" for ch in publisher_sha):
                raise RuntimeError(f"{fname}: invalid publisher checksum format: {publisher_sha!r}")
            if have and have == publisher_sha:
                actual[fname] = have
                continue
            data = curl_get_bytes(f"{pin['release_base']}/{fname}", timeout=180, retries=3)
            got_sha = hashlib.sha256(data).hexdigest()
            if got_sha != publisher_sha:
                raise RuntimeError(
                    f"{fname}: downloaded file fails the publisher checksum "
                    f"(got {got_sha}, publisher says {publisher_sha}) — refusing to use it"
                )
            tmp_path = f"{path}.tmp.{os.getpid()}"
            with open(tmp_path, "wb") as f:
                f.write(data)
            staged.append((tmp_path, path))
            actual[fname] = got_sha

        drifted = [fn for fn in DATASET_FILES if actual.get(fn) != pinned.get(fn)]
        if drifted:
            msg = (
                "[ENRICH] [WARN] DB-IP Lite dataset has rolled forward past the pinned "
                f"vintage {pin.get('vintage', '?')} for: {', '.join(drifted)}. "
                "Downloads verified against the publisher checksum release. "
                "Update config/dbip_lite.json to re-pin."
            )
            if os.environ.get("DBIP_STRICT_PIN") == "1":
                raise RuntimeError(msg)
            print(msg, file=sys.stderr)
            vintage = f"rolling (post-{pin.get('vintage', '?')})"
        else:
            vintage = str(pin.get("vintage", "unknown"))

        for tmp_path, path in staged:
            os.replace(tmp_path, path)
        staged.clear()
    finally:
        for tmp_path, _ in staged:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass

    return {
        "source": pin.get("source", "DB-IP Lite via sapics/ip-location-db"),
        "release_tag": pin.get("release_tag", "latest"),
        "vintage": vintage,
        "downloaded_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "files": actual,
    }


class RangeTable:
    """Sorted (start, end) range rows with a bisect covering-range lookup."""

    def __init__(self, starts: list[int], ends: list[int], values: list):
        order = sorted(range(len(starts)), key=lambda i: starts[i])
        self.starts = [starts[i] for i in order]
        self.ends = [ends[i] for i in order]
        self.values = [values[i] for i in order]

    def __len__(self) -> int:
        return len(self.starts)

    def lookup(self, ip_int: int):
        """Value of the range containing ip_int, or None if uncovered."""
        i = bisect.bisect_right(self.starts, ip_int) - 1
        if i >= 0 and ip_int <= self.ends[i]:
            return self.values[i]
        return None

    def overlaps(self, start: int, end: int) -> bool:
        """Return True if any range in this table overlaps [start, end]."""
        if not self.starts or end < start:
            return False
        i = bisect.bisect_right(self.starts, start) - 1
        if i >= 0 and self.ends[i] >= start:
            return True
        if i + 1 < len(self.starts) and self.starts[i + 1] <= end:
            return True
        return False


def _load_table(path: str, version: int, kind: str) -> RangeTable:
    addr = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    starts: list[int] = []
    ends: list[int] = []
    values: list = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.reader(f):
            if not row or len(row) < 3:
                continue
            try:
                s_int = int(addr(row[0].strip()))
                e_int = int(addr(row[1].strip()))
            except ValueError:
                continue
            if e_int < s_int:
                continue
            starts.append(s_int)
            ends.append(e_int)
            if kind == "asn":
                asn_raw = row[2].strip().upper().removeprefix("AS")
                try:
                    asn: int | None = int(asn_raw)
                except ValueError:
                    asn = None
                org = row[3].strip() if len(row) > 3 else ""
                values.append((asn, org))
            else:
                values.append(row[2].strip().upper())
    return RangeTable(starts, ends, values)


class DbipTables:
    """The four DB-IP Lite tables with per-family ASN/country lookups."""

    def __init__(self, dataset_dir: str):
        self.asn: dict[int, RangeTable] = {}
        self.country: dict[int, RangeTable] = {}
        for version in (4, 6):
            self.asn[version] = _load_table(
                os.path.join(dataset_dir, f"dbip-asn-ipv{version}.csv"), version, "asn"
            )
            self.country[version] = _load_table(
                os.path.join(dataset_dir, f"dbip-country-ipv{version}.csv"), version, "country"
            )

    def lookup_asn(self, version: int, ip_int: int) -> tuple[int | None, str] | None:
        """(asn, org) for the covering range; None when the space is
        unannounced/uncovered (no origin AS — the truthful answer)."""
        hit = self.asn[version].lookup(ip_int)
        if hit is None or hit[0] is None:
            return None
        return hit

    def lookup_country(self, version: int, ip_int: int) -> str | None:
        """Registered (registry) country code for the covering range."""
        return self.country[version].lookup(ip_int)


def compute_shares(
    entries: int, addresses: int, total_entries: int, total_addresses: int
) -> dict:
    """
    Per-row share fields for the enrichment top tables: fractions (0–1,
    rounded to 4 decimals) of the list's own totals — `addresses_share`
    against the list's total address space (sum of CIDR sizes over the
    list's entries), `entries_share` against its entry count. Numerator
    and denominator always come from the same per-list computation, so
    the shares of a disjoint attribution sum to at most 1.
    """
    return {
        "addresses_share": round(addresses / total_addresses, 4) if total_addresses else 0.0,
        "entries_share": round(entries / total_entries, 4) if total_entries else 0.0,
    }


def aggregate_networks(nets, version: int, tables: DbipTables, top_n: int = 10) -> dict:
    """
    Per-list enrichment aggregates over parsed networks: top ASNs and top
    registered countries, ranked by entry count with the covered address
    count carried alongside (the two rankings diverge sharply — a single
    /16 outweighs thousands of /32s — so both numbers are published).
    Every row also carries `addresses_share` / `entries_share` (see
    compute_shares), and the block carries a `coverage` object with the
    summed addresses_share of each top table — the "top 10 cover X% of
    this list's address space" figure. matched_pct is the share of
    entries whose covering range has an origin ASN, as a percentage
    rounded to 2 decimals.
    """
    asn_stats: dict[int, list] = {}
    country_stats: dict[str, list[int]] = {}
    matched = 0
    total = 0
    total_addresses = 0
    for net in nets:
        total += 1
        ip_int = int(net.network_address)
        size = net.num_addresses
        total_addresses += size
        hit = tables.lookup_asn(version, ip_int)
        if hit is not None:
            matched += 1
            asn_num, org_name = hit
            st = asn_stats.get(asn_num)
            if st is None:
                asn_stats[asn_num] = [0, 0, org_name]
            else:
                st[0] += 0
                if not st[2] and org_name:
                    st[2] = org_name
            asn_stats[asn_num][0] += 1
            asn_stats[asn_num][1] += size
        cc = tables.lookup_country(version, ip_int)
        if cc:
            stc = country_stats.setdefault(cc, [0, 0])
            stc[0] += 1
            stc[1] += size

    top_asns = [
        {
            "asn": asn,
            "org": st[2],
            "entries": st[0],
            "addresses": st[1],
            **compute_shares(st[0], st[1], total, total_addresses),
        }
        for asn, st in sorted(
            asn_stats.items(), key=lambda kv: (-kv[1][0], -kv[1][1], kv[0])
        )[:top_n]
    ]
    top_countries = [
        {
            "country": cc,
            "entries": st[0],
            "addresses": st[1],
            **compute_shares(st[0], st[1], total, total_addresses),
        }
        for cc, st in sorted(
            country_stats.items(), key=lambda kv: (-kv[1][0], -kv[1][1], kv[0])
        )[:top_n]
    ]
    coverage = {
        "top_asns_addresses": (
            round(sum(r["addresses"] for r in top_asns) / total_addresses, 4)
            if total_addresses
            else 0.0
        ),
        "top_countries_addresses": (
            round(sum(r["addresses"] for r in top_countries) / total_addresses, 4)
            if total_addresses
            else 0.0
        ),
    }
    return {
        "top_asns": top_asns,
        "top_countries": top_countries,
        "matched_pct": round(100.0 * matched / total, 2) if total else 0.0,
        "coverage": coverage,
    }


def split_by_announced_asn(nets, version: int, tables: DbipTables) -> tuple[list, list]:
    """Partition networks into (announced, unannounced) using DB-IP Lite origin AS lookup.

    Matches aggregate_networks(): a prefix is announced when its network_address
    maps to a non-null origin AS in DB-IP Lite; otherwise unannounced.
    """
    announced = []
    unannounced = []
    for net in nets:
        if tables.lookup_asn(version, int(net.network_address)) is None:
            unannounced.append(net)
        else:
            announced.append(net)
    return announced, unannounced
