#!/usr/bin/env python3
"""
scripts/build_enrichment.py
Bulk ASN / org / registered-country enrichment for the published lists,
using the DB-IP Lite range tables (see scripts/lib/dbip.py).

Two outputs:
  1. <report-dir>/enrichment.json — per-list aggregates (top ASNs, top
     registered countries, ASN match rate, and — for the ultimate VPN
     lists — top providers from the builders' provenance artifacts) keyed
     by the SHA-256 of the list file they were computed from.
     validate_and_score.py attaches them to lists/manifest.json only when
     the hash still matches the promoted file, and otherwise carries the
     previous manifest's enrichment forward. Enrichment is purely
     additive metadata: it never changes a list file.
  2. Optionally, the full union sidecar CSV (--sidecar-out / --sidecar-gz):
     one row per unique CIDR across all lists with its ASN, org,
     registered country, list memberships, and VPN provider attribution.
     Published weekly as a GitHub Release asset by
     .github/workflows/release-enrichment.yml (too large for git).

Failure policy: any failure (dataset unavailable, checksum mismatch, …)
exits non-zero with a loud [ENRICH] error. run_all.py invokes this step
with allow_fail=True, so the list pipeline proceeds without enrichment
and the validator keeps the previous manifest's aggregates — lists are
never blocked by enrichment, but the failure is never silent either.
"""

from __future__ import annotations

import argparse
import csv
import glob
import gzip
import ipaddress
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.dbip import DbipTables, RangeTable, aggregate_networks, compute_shares, ensure_dataset
from lib.iputils import csv_safe, repo_root, sha256_file

TOP_N = 10


def _load_list(path: str, version: int) -> list:
    nets = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                n = ipaddress.ip_network(s, strict=False)
                if n.version == version:
                    nets.append(n)
            except ValueError:
                pass
    return nets


def _load_provenance(lists_dir: str, target_dir: str, fname: str) -> dict[str, list]:
    """Provider -> collapsed CIDR strings, from the freshest provenance
    artifact: the current build's staging copy first, then the promoted
    copy in the target lists dir (fallback when the VPN builder failed
    and staging was only seeded with .txt files)."""
    for base in (lists_dir, target_dir):
        if not base:
            continue
        path = os.path.join(base, "provenance", fname)
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
                return {k: list(v) for k, v in data.get("providers", {}).items()}
            except Exception as e:
                print(f"[ENRICH] [WARN] Could not read provenance {path}: {e}", file=sys.stderr)
    return {}


def _provider_aggregates(
    providers: dict[str, list],
    version: int,
    total_entries: int = 0,
    total_addresses: int = 0,
) -> list[dict]:
    """Top providers by attributed entries/addresses. Shares are computed
    against the owning list's own totals (entries / total address space),
    passed in by the caller — the same denominators the ASN/country
    tables use, so all three tables' shares are comparable."""
    out = []
    for name, cidrs in providers.items():
        nets = []
        for c in cidrs:
            try:
                nets.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                pass
        if nets:
            entries = len(nets)
            addresses = sum(n.num_addresses for n in nets)
            out.append(
                {
                    "provider": name,
                    "entries": entries,
                    "addresses": addresses,
                    **compute_shares(entries, addresses, total_entries, total_addresses),
                }
            )
    out.sort(key=lambda r: (-r["entries"], -r["addresses"], r["provider"]))
    return out[:TOP_N]


def _provider_lookup_tables(providers: dict[str, list]) -> dict[str, RangeTable]:
    tables: dict[str, RangeTable] = {}
    for name, cidrs in providers.items():
        starts, ends = [], []
        for c in cidrs:
            try:
                n = ipaddress.ip_network(c, strict=False)
            except ValueError:
                continue
            starts.append(int(n.network_address))
            ends.append(int(n.broadcast_address))
        if starts:
            tables[name] = RangeTable(starts, ends, [name] * len(starts))
    return tables


def _build_asn_breakdown(
    union: dict[int, dict[tuple[int, int], object]],
    joined: dict[tuple[int, int, int], tuple[int | None, str, str | None]],
    membership: dict[tuple[int, int, int], set[str]],
    prov_tables: dict[str, dict[str, RangeTable]],
    top_asn_ids: set[int],
    dataset: dict,
    min_entries: int = 20,
    top_countries: int = 12,
    top_providers: int = 12,
) -> dict:
    """
    Build a compact per-ASN breakdown keyed by ASN number string for the
    dashboard's ASN Lookup modal. Covers every ASN with at least
    `min_entries` unique CIDRs across published lists PLUS every ASN present
    in any list's top_asns aggregate.
    """
    asn_orgs: dict[int, dict[str, int]] = {}
    asn_e4: dict[int, int] = {}
    asn_e6: dict[int, int] = {}
    asn_a4: dict[int, int] = {}
    asn_countries: dict[int, dict[str, list[int]]] = {}
    asn_lists: dict[int, dict[str, list[int]]] = {}
    asn_provs: dict[int, dict[str, list[int]]] = {}

    for version in (4, 6):
        for (net_int, plen), net in union[version].items():
            asn, org, cc = joined[(version, net_int, plen)]
            if asn is None:
                continue
            size4 = net.num_addresses if version == 4 else 0
            if version == 4:
                asn_e4[asn] = asn_e4.get(asn, 0) + 1
                asn_a4[asn] = asn_a4.get(asn, 0) + size4
            else:
                asn_e6[asn] = asn_e6.get(asn, 0) + 1
            if org:
                om = asn_orgs.setdefault(asn, {})
                om[org] = om.get(org, 0) + 1
            if cc:
                cm = asn_countries.setdefault(asn, {})
                cst = cm.setdefault(cc, [0, 0, 0])  # [total_entries, ipv4_addrs, ipv6_entries]
                cst[0] += 1
                cst[1] += size4
                if version == 6:
                    cst[2] += 1
            names = membership[(version, net_int, plen)]
            lm = asn_lists.setdefault(asn, {})
            for lst in names:
                lst_st = lm.setdefault(lst, [0, 0])  # [entries, ipv4_addrs]
                lst_st[0] += 1
                lst_st[1] += size4
            bcast_int = int(net.broadcast_address)
            for list_name, ptables in prov_tables.items():
                if list_name in names:
                    for pname, tbl in ptables.items():
                        if tbl.overlaps(net_int, bcast_int):
                            pm = asn_provs.setdefault(asn, {})
                            pst = pm.setdefault(pname, [0, 0])
                            pst[0] += 1
                            pst[1] += size4

    all_asns = set(asn_e4) | set(asn_e6)
    selected = sorted(
        a for a in all_asns if (asn_e4.get(a, 0) + asn_e6.get(a, 0)) >= min_entries or a in top_asn_ids
    )
    asns_out: dict[str, dict] = {}
    for asn in selected:
        org_counts = sorted(asn_orgs.get(asn, {}).items(), key=lambda kv: (-kv[1], kv[0]))
        primary_org = org_counts[0][0] if org_counts else ""
        entry: dict = {
            "o": primary_org,
            "e4": asn_e4.get(asn, 0),
            "e6": asn_e6.get(asn, 0),
            "a4": asn_a4.get(asn, 0),
        }
        if len(org_counts) > 1:
            entry["os"] = [name for name, _ in org_counts[1:4]]
        c_rows = sorted(
            asn_countries.get(asn, {}).items(),
            key=lambda kv: (-kv[1][0], -kv[1][1], kv[0]),
        )[:top_countries]
        entry["c"] = [[cc, st[0], st[1], st[2]] for cc, st in c_rows]
        l_rows = sorted(
            asn_lists.get(asn, {}).items(),
            key=lambda kv: (-kv[1][0], -kv[1][1], kv[0]),
        )
        entry["l"] = [[lst, st[0], st[1]] for lst, st in l_rows]
        if asn in asn_provs:
            p_rows = sorted(
                asn_provs[asn].items(),
                key=lambda kv: (-kv[1][0], -kv[1][1], kv[0]),
            )[:top_providers]
            entry["p"] = [[pname, st[0], st[1]] for pname, st in p_rows]
        asns_out[str(asn)] = entry

    return {
        "schema_version": 1,
        "source": dataset.get("source", "DB-IP Lite via sapics/ip-location-db"),
        "vintage": dataset.get("vintage", "unknown"),
        "downloaded_utc": dataset.get("downloaded_utc", ""),
        "min_entries": min_entries,
        "asn_count": len(asns_out),
        "total_asns_seen": len(all_asns),
        "asns": asns_out,
    }


def _write_per_list_enriched(
    per_list_dir: str,
    sidecar_rows: list[tuple],
    dataset: dict,
) -> dict:
    """
    Write one enriched CSV per list (<per_list_dir>/<list_key>.csv) plus
    <per_list_dir>/index.json so the dashboard can offer direct browser
    downloads (cidr,family,asn,org,country,vpn_provider) from a dedicated
    single-commit orphan branch without bloating main git history.
    """
    from datetime import datetime, timezone

    os.makedirs(per_list_dir, exist_ok=True)
    writers: dict[str, tuple[object, object, list[int], str, str]] = {}
    try:
        for _ver, _ni, _pl, cidr, asn, org, cc, names_set, provs in sidecar_rows:
            fam = f"ipv{_ver}"
            for lst in names_set:
                entry = writers.get(lst)
                if entry is None:
                    fpath = os.path.join(per_list_dir, f"{lst}.csv")
                    tmp_p = f"{fpath}.tmp.{os.getpid()}"
                    fh = open(tmp_p, "w", encoding="utf-8", newline="")
                    w = csv.writer(fh, lineterminator="\n")
                    w.writerow(["cidr", "family", "asn", "org", "country", "vpn_provider"])
                    entry = (fh, w, [0], tmp_p, fpath)
                    writers[lst] = entry
                entry[1].writerow([cidr, fam, asn, csv_safe(org), csv_safe(cc), csv_safe(provs)])
                entry[2][0] += 1
        for fh, _w, _cnt, _tmp_p, _fpath in writers.values():
            fh.close()
        for _fh, _w, _cnt, tmp_p, fpath in writers.values():
            os.replace(tmp_p, fpath)
    except Exception:
        for fh, _w, _cnt, tmp_p, _fpath in writers.values():
            try:
                fh.close()
            except OSError:
                pass
            try:
                if os.path.exists(tmp_p):
                    os.remove(tmp_p)
            except OSError:
                pass
        raise

    lists_meta: dict[str, dict] = {}
    for lst in sorted(writers):
        fname = f"{lst}.csv"
        fpath = os.path.join(per_list_dir, fname)
        lists_meta[lst] = {
            "file": fname,
            "rows": writers[lst][2][0],
            "bytes": os.path.getsize(fpath),
        }

    index_doc = {
        "schema_version": 1,
        "source": dataset.get("source", "DB-IP Lite via sapics/ip-location-db"),
        "vintage": dataset.get("vintage", "unknown"),
        "downloaded_utc": dataset.get("downloaded_utc", ""),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "columns": ["cidr", "family", "asn", "org", "country", "vpn_provider"],
        "lists": lists_meta,
    }
    idx_path = os.path.join(per_list_dir, "index.json")
    idx_tmp = f"{idx_path}.tmp.{os.getpid()}"
    try:
        with open(idx_tmp, "w", encoding="utf-8") as idx_f:
            json.dump(index_doc, idx_f, indent=2)
        os.replace(idx_tmp, idx_path)
    except Exception:
        if os.path.exists(idx_tmp):
            os.remove(idx_tmp)
        raise
    return index_doc


def main() -> None:
    parser = argparse.ArgumentParser(description="Build ASN/org/country enrichment aggregates + optional sidecar.")
    parser.add_argument("--lists-dir", required=True, help="Directory of list .txt files (with ipv6/ subdir)")
    parser.add_argument("--report-dir", default="", help="Write enrichment.json here for validate_and_score.py")
    parser.add_argument("--target-dir", default="", help="Promoted lists dir (provenance fallback)")
    parser.add_argument(
        "--dataset-dir",
        default=os.path.join(repo_root(), ".dbip-cache"),
        help="DB-IP Lite dataset cache directory",
    )
    parser.add_argument("--offline", action="store_true", help="Never download the dataset (use cache only)")
    parser.add_argument("--sidecar-out", default="", help="Also write the union sidecar CSV to this path")
    parser.add_argument("--sidecar-gz-out", default="", help="Also write the gzipped union sidecar to this path")
    parser.add_argument("--per-list-dir", default="", help="Also write per-list enriched CSVs and index.json here")
    args = parser.parse_args()

    t0 = time.perf_counter()
    try:
        dataset = ensure_dataset(args.dataset_dir, offline=args.offline)
        tables = DbipTables(args.dataset_dir)
    except Exception as e:
        print(f"[ENRICH] [ERROR] Dataset unavailable — enrichment skipped: {e}", file=sys.stderr)
        sys.exit(1)

    # ---- Load lists -------------------------------------------------------
    list_files: list[tuple[str, str, int]] = []  # (name, path, version)
    for p in sorted(glob.glob(os.path.join(args.lists_dir, "*.txt"))):
        if os.path.basename(p) != "SHA256SUMS.txt":
            list_files.append((os.path.basename(p)[: -len(".txt")], p, 4))
    for p in sorted(glob.glob(os.path.join(args.lists_dir, "ipv6", "*.txt"))):
        list_files.append((os.path.basename(p)[: -len(".txt")], p, 6))
    if not list_files:
        print(f"[ENRICH] [ERROR] No list files found under {args.lists_dir}", file=sys.stderr)
        sys.exit(1)

    per_list: dict[str, tuple[list, int]] = {}
    union: dict[int, dict[tuple[int, int], object]] = {4: {}, 6: {}}
    membership: dict[tuple[int, int, int], set[str]] = {}
    for name, path, version in list_files:
        nets = _load_list(path, version)
        per_list[name] = (nets, version)
        for n in nets:
            key = (int(n.network_address), n.prefixlen)
            union[version][key] = n
            membership.setdefault((version, key[0], key[1]), set()).add(name)

    # ---- Join the deduplicated union once ---------------------------------
    joined: dict[tuple[int, int, int], tuple[int | None, str, str | None]] = {}
    matched = {4: 0, 6: 0}
    for version in (4, 6):
        for (net_int, plen), net in union[version].items():
            hit = tables.lookup_asn(version, net_int)
            asn, org = (hit[0], hit[1]) if hit else (None, "")
            if asn is not None:
                matched[version] += 1
            cc = tables.lookup_country(version, net_int)
            joined[(version, net_int, plen)] = (asn, org, cc)
    t_join = time.perf_counter()
    unique_total = len(union[4]) + len(union[6])
    print(
        f"[ENRICH] Joined {unique_total:,} unique CIDRs in {t_join - t0:.1f}s "
        f"(ASN match: v4 {matched[4]:,}/{len(union[4]):,}, v6 {matched[6]:,}/{len(union[6]):,})"
    )

    # ---- Per-list aggregates ----------------------------------------------
    provenance = {
        "ultimate_vpn_ipv4": _load_provenance(
            args.lists_dir, args.target_dir, "ultimate_vpn_ipv4_providers.json"
        ),
        "ultimate_vpn_ipv6": _load_provenance(
            args.lists_dir, args.target_dir, "ultimate_vpn_ipv6_providers.json"
        ),
    }
    report: dict = {"dataset": dataset, "lists": {}, "ipv6_lists": {}}
    for name, path, version in list_files:
        nets, _ = per_list[name]
        agg = aggregate_networks(nets, version, tables, top_n=TOP_N, prejoined=joined) if "prejoined" in aggregate_networks.__code__.co_varnames else aggregate_networks(nets, version, tables, top_n=TOP_N)
        if name in provenance and provenance[name]:
            list_total_addresses = sum(n.num_addresses for n in nets)
            prov_rows = _provider_aggregates(
                provenance[name], version, len(nets), list_total_addresses
            )
            agg["top_providers"] = prov_rows
            # Providers can overlap on shared ranges, so union unique addresses instead of summing raw counts.
            if version == 4:
                from lib.iputils import collapse_nets
                prov_union = collapse_nets(
                    ipaddress.IPv4Network(c, strict=False)
                    for r in prov_rows
                    for c in provenance[name].get(r["provider"], [])
                )
            else:
                from lib.iputils import collapse_nets_v6
                prov_union = collapse_nets_v6(
                    ipaddress.IPv6Network(c, strict=False)
                    for r in prov_rows
                    for c in provenance[name].get(r["provider"], [])
                )
            union_addrs = sum(n.num_addresses for n in prov_union)
            agg.setdefault("coverage", {})["top_providers_addresses"] = (
                round(min(1.0, union_addrs / list_total_addresses), 4)
                if list_total_addresses
                else 0.0
            )
        section = "ipv6_lists" if version == 6 else "lists"
        report[section][name] = {"sha256": sha256_file(path), "enrichment": agg}

    # Build VPN provider lookup tables once when needed for sidecar, per-list CSVs, or ASN breakdown.
    prov_tables = None
    if args.sidecar_out or args.sidecar_gz_out or args.per_list_dir or args.report_dir:
        prov_tables = {
            "ultimate_vpn_ipv4": _provider_lookup_tables(provenance["ultimate_vpn_ipv4"]),
            "ultimate_vpn_ipv6": _provider_lookup_tables(provenance["ultimate_vpn_ipv6"]),
        }

    # ---- Optional union sidecar & per-list enriched CSVs -------------------
    sidecar_stats = None
    if args.sidecar_out or args.sidecar_gz_out or args.per_list_dir:
        assert prov_tables is not None
        rows: list[tuple] = []
        for version in (4, 6):
            for (net_int, plen), net in union[version].items():
                asn, org, cc = joined[(version, net_int, plen)]
                names = membership[(version, net_int, plen)]
                providers: set[str] = set()
                bcast_int = int(net.broadcast_address)
                for list_name, ptables in prov_tables.items():
                    if list_name in names:
                        for pname, tbl in ptables.items():
                            if tbl.overlaps(net_int, bcast_int):
                                providers.add(pname)
                rows.append(
                    (
                        version,
                        net_int,
                        plen,
                        str(net),
                        asn if asn is not None else "",
                        org,
                        cc or "",
                        names,
                        ";".join(sorted(providers)),
                    )
                )
        rows.sort(key=lambda r: (r[0], r[1], r[2]))

        if args.sidecar_out or args.sidecar_gz_out:
            class _CountingWriter:
                """Counts uncompressed bytes while passing writes through."""

                def __init__(self, fh):
                    self.fh = fh
                    self.n = 0

                def write(self, s):
                    self.n += len(s.encode("utf-8"))
                    return self.fh.write(s)

            def _write(fh) -> int:
                counter = _CountingWriter(fh)
                w = csv.writer(counter, lineterminator="\n")
                w.writerow(["cidr", "family", "asn", "org", "country", "lists", "vpn_provider"])
                for version, _ni, _pl, cidr, asn, org, cc, names_set, provs in rows:
                    w.writerow([cidr, f"ipv{version}", asn, csv_safe(org), csv_safe(cc), ",".join(sorted(names_set)), csv_safe(provs)])
                return counter.n

            raw_bytes = 0
            gz_bytes = 0
            if args.sidecar_out:
                sc_tmp = f"{args.sidecar_out}.tmp.{os.getpid()}"
                try:
                    with open(sc_tmp, "w", encoding="utf-8", newline="") as f:
                        raw_bytes = _write(f)
                    os.replace(sc_tmp, args.sidecar_out)
                except Exception:
                    if os.path.exists(sc_tmp):
                        os.remove(sc_tmp)
                    raise
            if args.sidecar_gz_out:
                gz_tmp = f"{args.sidecar_gz_out}.tmp.{os.getpid()}"
                try:
                    with gzip.open(gz_tmp, "wt", encoding="utf-8", newline="") as f:
                        written = _write(f)
                        raw_bytes = raw_bytes or written
                    os.replace(gz_tmp, args.sidecar_gz_out)
                except Exception:
                    if os.path.exists(gz_tmp):
                        os.remove(gz_tmp)
                    raise
                gz_bytes = os.path.getsize(args.sidecar_gz_out)
            sidecar_stats = {"rows": len(rows), "raw_bytes": raw_bytes, "gz_bytes": gz_bytes}
            print(
                f"[ENRICH] Sidecar: {len(rows):,} rows, {raw_bytes:,} bytes raw, {gz_bytes:,} bytes gz"
            )
            report["sidecar"] = sidecar_stats

        if args.per_list_dir:
            idx_doc = _write_per_list_enriched(args.per_list_dir, rows, dataset)
            total_bytes = sum(m["bytes"] for m in idx_doc["lists"].values())
            print(
                f"[ENRICH] Per-list CSVs: {len(idx_doc['lists'])} lists in {args.per_list_dir} "
                f"({total_bytes / (1024 * 1024):.1f} MB raw)"
            )

    if args.report_dir:
        assert prov_tables is not None
        os.makedirs(args.report_dir, exist_ok=True)
        out_path = os.path.join(args.report_dir, "enrichment.json")
        out_tmp = f"{out_path}.tmp.{os.getpid()}"
        try:
            with open(out_tmp, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
            os.replace(out_tmp, out_path)
        except Exception:
            if os.path.exists(out_tmp):
                os.remove(out_tmp)
            raise
        print(f"[ENRICH] Wrote {out_path} ({len(report['lists']) + len(report['ipv6_lists'])} lists)")

        top_asn_ids: set[int] = set()
        for sec in ("lists", "ipv6_lists"):
            for entry in report[sec].values():
                for row in entry.get("enrichment", {}).get("top_asns", []):
                    if isinstance(row.get("asn"), int):
                        top_asn_ids.add(row["asn"])
        asn_doc = _build_asn_breakdown(union, joined, membership, prov_tables, top_asn_ids, dataset)
        asn_path = os.path.join(args.report_dir, "asn_breakdown.json")
        asn_tmp = f"{asn_path}.tmp.{os.getpid()}"
        try:
            with open(asn_tmp, "w", encoding="utf-8") as f:
                json.dump(asn_doc, f, separators=(",", ":"))
            os.replace(asn_tmp, asn_path)
        except Exception:
            if os.path.exists(asn_tmp):
                os.remove(asn_tmp)
            raise
        print(
            f"[ENRICH] Wrote {asn_path} ({asn_doc['asn_count']:,} ASNs, "
            f"{os.path.getsize(asn_path) / 1024:,.1f} KB)"
        )

    print(f"[ENRICH] Done in {time.perf_counter() - t0:.1f}s (dataset vintage: {dataset['vintage']})")


if __name__ == "__main__":
    main()
