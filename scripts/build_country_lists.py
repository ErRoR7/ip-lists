#!/usr/bin/env python3
"""
scripts/build_country_lists.py
Generate per-country GeoIP CIDR lists from the DB-IP Lite country dataset
(CC BY 4.0 — IP geolocation by DB-IP, https://db-ip.com):

  lists/countries/<cc>_ipv4.txt   collapsed IPv4 CIDRs per ISO-2 country code
  lists/countries/<cc>_ipv6.txt   collapsed IPv6 CIDRs per ISO-2 country code
  lists/countries/index.json      compact discovery manifest with counts & URLs

Reuses the existing .dbip-cache CSVs (zero duplicate download when cached).
With --only-if-changed, skips regeneration in milliseconds whenever the
DB-IP Lite vintage has not rolled since the last generated index.json.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.dbip import ensure_dataset
from lib.iputils import (
    BOGONS,
    BOGONS_V6,
    atomic_write_list,
    collapse_nets,
    collapse_nets_v6,
    repo_root,
    sha256_file,
    subtract_intervals,
    subtract_intervals_v6,
)

ISO2_RE = re.compile(r"^[A-Z]{2}$")
# DB-IP Lite uses "ZZ" (and occasionally empty strings) for unknown/unassigned space.
SKIP_CODES = {"ZZ"}
ATTRIBUTION = "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0."


def _parse_country_csv(path: str, version: int) -> dict[str, list]:
    """Read a DB-IP Lite country CSV into {ISO2: [IPNetwork, ...]}."""
    addr_cls = ipaddress.IPv6Address if version == 6 else ipaddress.IPv4Address
    by_cc: dict[str, list] = defaultdict(list)
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 3:
                continue
            cc = row[2].strip().upper()
            if not ISO2_RE.match(cc) or cc in SKIP_CODES:
                continue
            try:
                start = addr_cls(row[0].strip())
                end = addr_cls(row[1].strip())
                if int(start) > int(end):
                    continue
                by_cc[cc].extend(ipaddress.summarize_address_range(start, end))
            except ValueError:
                continue
    return by_cc


def build_country_lists(
    dbip_dir: str,
    out_dir: str,
    *,
    vintage: str = "",
    strip_bogons: bool = True,
) -> dict:
    """Build per-country IPv4 + IPv6 CIDR files and index.json from DB-IP CSVs."""
    t0 = time.time()
    os.makedirs(out_dir, exist_ok=True)
    v4_csv = os.path.join(dbip_dir, "dbip-country-ipv4.csv")
    v6_csv = os.path.join(dbip_dir, "dbip-country-ipv6.csv")
    if not os.path.exists(v4_csv) or not os.path.exists(v6_csv):
        raise FileNotFoundError(f"Missing DB-IP country CSV(s) in {dbip_dir}")

    raw_v4 = _parse_country_csv(v4_csv, 4)
    raw_v6 = _parse_country_csv(v6_csv, 6)
    all_codes = sorted(set(raw_v4) | set(raw_v6))

    countries_meta: list[dict] = []
    written_files: set[str] = set()
    tot_v4_entries = tot_v6_entries = tot_v4_ips = 0

    for cc in all_codes:
        slug = cc.lower()
        nets_v4 = collapse_nets(raw_v4.get(cc, []))
        nets_v6 = collapse_nets_v6(raw_v6.get(cc, []))
        if strip_bogons:
            if nets_v4:
                nets_v4 = subtract_intervals(nets_v4, BOGONS)
            if nets_v6:
                nets_v6 = subtract_intervals_v6(nets_v6, BOGONS_V6)
        if not nets_v4 and not nets_v6:
            continue

        f4_name = f"{slug}_ipv4.txt"
        f6_name = f"{slug}_ipv6.txt"
        atomic_write_list(os.path.join(out_dir, f4_name), nets_v4)
        atomic_write_list(os.path.join(out_dir, f6_name), nets_v6)
        written_files.update((f4_name, f6_name))

        v4_ips = sum(n.num_addresses for n in nets_v4)
        tot_v4_entries += len(nets_v4)
        tot_v6_entries += len(nets_v6)
        tot_v4_ips += v4_ips
        countries_meta.append({
            "code": cc,
            "slug": slug,
            "ipv4_entries": len(nets_v4),
            "ipv4_ips": v4_ips,
            "ipv6_entries": len(nets_v6),
            "ipv4_file": f"lists/countries/{f4_name}",
            "ipv6_file": f"lists/countries/{f6_name}",
        })

    # Prune stale country files if a code disappeared from a newer DB-IP roll.
    for existing in os.listdir(out_dir):
        if existing.endswith(".txt") and existing not in written_files:
            try:
                os.remove(os.path.join(out_dir, existing))
            except OSError:
                pass

    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    dbip_hashes: dict[str, str] = {}
    for fname in ("dbip-country-ipv4.csv", "dbip-country-ipv6.csv"):
        fp = os.path.join(dbip_dir, fname)
        if os.path.exists(fp):
            dbip_hashes[fname] = sha256_file(fp)
    index_doc = {
        "schema_version": 1,
        "generated_utc": generated_utc,
        "dbip_vintage": vintage,
        "dbip_files_sha256": dbip_hashes,
        "attribution": ATTRIBUTION,
        "source_url": "https://db-ip.com/db/download/ip-to-country-lite",
        "totals": {
            "countries": len(countries_meta),
            "ipv4_entries": tot_v4_entries,
            "ipv6_entries": tot_v6_entries,
            "ipv4_ips": tot_v4_ips,
            "runtime_seconds": round(time.time() - t0, 1),
        },
        "countries": countries_meta,
    }
    idx_path = os.path.join(out_dir, "index.json")
    tmp = f"{idx_path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(index_doc, f, indent=1)
    os.replace(tmp, idx_path)
    return index_doc


def _existing_dbip_hashes(out_dir: str) -> dict[str, str] | None:
    idx_path = os.path.join(out_dir, "index.json")
    if not os.path.exists(idx_path):
        return None
    try:
        with open(idx_path, encoding="utf-8") as f:
            doc = json.load(f)
        if isinstance(doc, dict) and doc.get("countries") and isinstance(doc.get("dbip_files_sha256"), dict):
            return {str(k): str(v) for k, v in doc["dbip_files_sha256"].items()}
    except Exception:
        return None
    return None


def _current_dbip_hashes(dbip_dir: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for fname in ("dbip-country-ipv4.csv", "dbip-country-ipv6.csv"):
        fp = os.path.join(dbip_dir, fname)
        if os.path.exists(fp):
            out[fname] = sha256_file(fp)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate per-country GeoIP CIDR lists from DB-IP Lite.")
    ap.add_argument("--out-dir", default=os.path.join("lists", "countries"),
                    help="Output directory for <cc>_ipv4.txt, <cc>_ipv6.txt, and index.json")
    ap.add_argument("--dbip-dir", default=os.path.join(repo_root(), ".dbip-cache"),
                    help="Directory holding DB-IP Lite CSVs")
    ap.add_argument("--offline", action="store_true",
                    help="Do not download DB-IP Lite dataset if missing")
    ap.add_argument("--only-if-changed", action="store_true",
                    help="Skip rebuild if existing index.json already matches the DB-IP vintage")
    ap.add_argument("--keep-bogons", action="store_true",
                    help="Do not strip BOGONS/BOGONS_V6 from generated country ranges")
    args = ap.parse_args()

    out_dir = os.path.abspath(args.out_dir)
    ds = ensure_dataset(args.dbip_dir, offline=args.offline)
    vintage = str(ds.get("vintage") or "")
    if args.only_if_changed:
        prev_hashes = _existing_dbip_hashes(out_dir)
        cur_hashes = _current_dbip_hashes(args.dbip_dir)
        if prev_hashes and cur_hashes and prev_hashes == cur_hashes:
            print(f"[COUNTRIES] DB-IP Lite CSV SHA-256 hashes unchanged ({vintage or 'cached'}); skipping rebuild.", flush=True)
            return 0

    print(f"[COUNTRIES] Building per-country GeoIP CIDR lists from DB-IP Lite ({vintage or 'cached'})…", flush=True)
    doc = build_country_lists(
        args.dbip_dir,
        out_dir,
        vintage=vintage,
        strip_bogons=not args.keep_bogons,
    )
    t = doc["totals"]
    print(f"[COUNTRIES] Done in {t['runtime_seconds']}s: {t['countries']} countries, "
          f"{t['ipv4_entries']:,} v4 CIDRs ({t['ipv4_ips']:,} IPs), {t['ipv6_entries']:,} v6 CIDRs", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
