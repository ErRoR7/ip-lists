#!/usr/bin/env python3
"""
build_vpn_host_inventory.py — full VPN hostname inventory (replaces spot check).

Harvests EVERY known server hostname per VPN provider (Gluetun JSONs, live
provider APIs, curated gateway fleets, reference probe hosts, and additional
providers registered in config/vpn_provider_coverage.json), resolves every
host A+AAAA via multi-resolver DoH, and publishes:

  lists/vpn_intel/host_inventory.json          provider -> every host -> IPs,
                                               ultimate-list hit flags, source
  lists/vpn_intel/providers/<slug>_ipv4.txt    per-provider bare IPs (collapsed)
  lists/vpn_intel/providers/<slug>_ipv6.txt
  lists/vpn_intel/all_providers_ipv4.txt       combined, hard-exclusion filtered
  lists/vpn_intel/all_providers_ipv6.txt
  lists/vpn_intel/coverage_matrix.json         provider coverage audit

plus a machine summary for validate_and_score.py (--report-dir):
  host_inventory_summary.json  per-provider recall over ALL hosts + learned
                               (missed, hard-exclusion-filtered) IPs that feed
                               the existing Probe_Learned 14d sticky cache.

Guardrails (unchanged from the spot check): learned/published IPs exclude
bogons, config/never_block.txt, Tier 1, Tor exits, and good/AI bots; only
bare host IPs are emitted (collapsed /32s and /128s, never broad CIDRs);
a failing provider/source degrades coverage honestly instead of killing
the run. Hosts that resolve nothing are reported as failed, not hidden.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import (
    BOGONS,
    BOGONS_V6,
    IntervalIndex,
    IntervalIndexV6,
    atomic_write_list,
    collapse_nets,
    collapse_nets_v6,
    config_path,
    load_list_file,
    load_overrides,
    load_overrides_v6,
    repo_root,
    subtract_intervals,
    subtract_intervals_v6,
)
from lib.vpn_hosts import canonical_provider, harvest_all, provider_slug, resolve_hosts


def _load_v6_list(path: str) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = []
    if not os.path.exists(path):
        return nets
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                nets.append(ipaddress.IPv6Network(s, strict=False))
            except ValueError:
                continue
    return nets


def build_exclusion_indices(lists_dir: str) -> tuple[IntervalIndex, IntervalIndexV6]:
    """Same hard exclusions as validate_and_score.run_scorecard."""
    hard_v4 = list(BOGONS) + list(load_overrides("never_block.txt"))
    for fname in ("allow_trusted_all_ipv4.txt", "dc_tier1_high_credibility.txt",
                  "tor_exit_nodes_ipv4.txt", "good_bots_ipv4.txt", "ai_bots_ipv4.txt"):
        hard_v4.extend(load_list_file(os.path.join(lists_dir, fname)))
    hard_v6 = list(BOGONS_V6) + list(load_overrides_v6("never_block.txt"))
    for fname in ("dc_tier1_high_credibility_ipv6.txt", "tor_exit_nodes_ipv6.txt",
                  "good_bots_ipv6.txt", "ai_bots_ipv6.txt"):
        hard_v6.extend(_load_v6_list(os.path.join(lists_dir, "ipv6", fname)))
    return IntervalIndex(hard_v4), IntervalIndexV6(hard_v6)


def load_coverage_config() -> dict:
    path = config_path("vpn_provider_coverage.json")
    if not os.path.exists(path):
        return {"providers": []}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build full VPN hostname inventory.")
    ap.add_argument("--lists-dir", default="lists",
                    help="Directory holding ultimate_vpn lists + exclusion lists "
                         "(staging in run_all; outputs go to <lists-dir>/vpn_intel)")
    ap.add_argument("--report-dir", default="", help="Write host_inventory_summary.json here")
    ap.add_argument("--workers", type=int, default=64)
    ap.add_argument("--timeout", type=int, default=3)
    ap.add_argument("--doh-endpoints", type=int, default=2,
                    help="DoH resolvers per query (1-4; default 2 = Cloudflare+Google)")
    ap.add_argument("--no-resolve", action="store_true",
                    help="Harvest only (offline structural check); IPs = source-listed only")
    ap.add_argument("--max-hosts", type=int, default=0,
                    help="Cap resolved hosts (smoke tests only; 0 = all)")
    args = ap.parse_args()

    t0 = time.time()
    lists_dir = os.path.abspath(args.lists_dir)
    out_dir = os.path.join(lists_dir, "vpn_intel")
    prov_dir = os.path.join(out_dir, "providers")
    os.makedirs(prov_dir, exist_ok=True)
    resolved_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    coverage_cfg = load_coverage_config()
    extra_specs = tuple(
        s for s in coverage_cfg.get("providers", [])
        if isinstance(s, dict) and s.get("provider")
        and (s.get("url") or s.get("static_hosts"))
    )

    reference_probes = {}
    ref_path = config_path("reference_ips.json")
    if os.path.exists(ref_path):
        with open(ref_path, encoding="utf-8") as f:
            reference_probes = json.load(f).get("live_dns_probes", {})

    print("[INVENTORY] Harvesting hostnames from all sources…", flush=True)
    harvests = harvest_all(reference_probes=reference_probes, extra_specs=extra_specs,
                           log=lambda m: print(m, file=sys.stderr))
    all_hosts = sorted({h for hv in harvests.values() for h in hv.hosts})
    print(f"[INVENTORY] {len(harvests)} providers, {len(all_hosts):,} unique hostnames "
          f"({sum(len(hv.hosts) for hv in harvests.values()):,} provider-host pairs)")

    if args.no_resolve:
        resolution = {h: {"ipv4": [], "ipv6": []} for h in all_hosts}
    else:
        to_resolve = all_hosts[: args.max_hosts] if args.max_hosts else all_hosts
        print(f"[INVENTORY] Resolving {len(to_resolve):,} hosts A+AAAA "
              f"(workers={args.workers}, doh={args.doh_endpoints})…", flush=True)
        resolution = resolve_hosts(to_resolve, workers=args.workers,
                                   timeout=args.timeout, doh_endpoints=args.doh_endpoints)
        for h in all_hosts:
            resolution.setdefault(h, {"ipv4": [], "ipv6": []})

    ult_v4 = IntervalIndex(load_list_file(os.path.join(lists_dir, "ultimate_vpn_ipv4.txt")))
    ult_v6 = IntervalIndexV6(_load_v6_list(os.path.join(lists_dir, "ipv6", "ultimate_vpn_ipv6.txt")))
    hard_v4, hard_v6 = build_exclusion_indices(lists_dir)

    inventory: dict[str, dict] = {}
    summary_providers: dict[str, dict] = {}
    learned_v4: set[str] = set()
    learned_v6: set[str] = set()
    seen_v4: set[str] = set()
    seen_v6: set[str] = set()
    learned_by_provider: dict[str, int] = {}
    learned_by_provider_v4: dict[str, int] = {}
    learned_by_provider_v6: dict[str, int] = {}
    all_pub_v4: set[str] = set()
    all_pub_v6: set[str] = set()
    written_prov_files: set[str] = set()

    for provider in sorted(harvests):
        hv = harvests[provider]
        slug = provider_slug(provider)
        hosts_doc: dict[str, dict] = {}
        prov_v4: set[str] = set()
        prov_v6: set[str] = set()
        failed_host_names: list[str] = []
        resolved_hosts = failed_hosts = dns_resolved_hosts = 0
        for host in sorted(hv.hosts):
            rec = hv.hosts[host]
            res = resolution.get(host, {"ipv4": [], "ipv6": []})
            ipv4 = sorted(set(res["ipv4"]) | rec.listed_ipv4,
                          key=lambda s: int(ipaddress.IPv4Address(s)))
            ipv6 = sorted(set(res["ipv6"]) | rec.listed_ipv6,
                          key=lambda s: int(ipaddress.IPv6Address(s)))
            # Only global addresses ever leave this script.
            ipv4 = [i for i in ipv4 if ipaddress.IPv4Address(i).is_global]
            ipv6 = [i for i in ipv6 if ipaddress.IPv6Address(i).is_global]
            if res["ipv4"] or res["ipv6"]:
                dns_resolved_hosts += 1
            if ipv4 or ipv6:
                resolved_hosts += 1
            else:
                failed_hosts += 1
                if len(failed_host_names) < 25:
                    failed_host_names.append(host)
            in_v4 = [ult_v4.contains_int(int(ipaddress.IPv4Address(i))) for i in ipv4]
            in_v6 = [ult_v6.contains(i) for i in ipv6]
            hosts_doc[host] = {
                "ipv4": ipv4,
                "ipv6": ipv6,
                "in_ultimate_v4": in_v4,
                "in_ultimate_v6": in_v6,
                "sources": sorted(rec.sources),
                "resolved_at": resolved_at,
            }
            prov_v4.update(ipv4)
            prov_v6.update(ipv6)
            for ip_s, hit in zip(ipv4, in_v4):
                v = int(ipaddress.IPv4Address(ip_s))
                if hard_v4.contains_int(v):
                    continue
                seen_v4.add(ip_s)
                if not hit:
                    learned_v4.add(ip_s)
            for ip_s, hit in zip(ipv6, in_v6):
                if hard_v6.contains(ip_s):
                    continue
                seen_v6.add(ip_s)
                if not hit:
                    learned_v6.add(ip_s)

        # Compute recall over UNIQUE provider IPs (no double-counting shared IPs across aliases).
        hit_v4 = sum(1 for i in prov_v4 if ult_v4.contains_int(int(ipaddress.IPv4Address(i))))
        miss_v4 = len(prov_v4) - hit_v4
        hit_v6 = sum(1 for i in prov_v6 if ult_v6.contains(i))
        miss_v6 = len(prov_v6) - hit_v6

        # Per-provider published lists: filter hard exclusions BEFORE collapsing
        # so supernets can never span excluded space.
        pub_v4_addrs = [i for i in prov_v4 if not hard_v4.contains_int(int(ipaddress.IPv4Address(i)))]
        pub_v4 = collapse_nets(ipaddress.IPv4Network(f"{i}/32") for i in pub_v4_addrs)
        pub_v6_addrs = [i for i in prov_v6 if not hard_v6.contains(i)]
        pub_v6 = collapse_nets_v6(ipaddress.IPv6Network(f"{i}/128") for i in pub_v6_addrs)

        f4_name = f"{slug}_ipv4.txt"
        f6_name = f"{slug}_ipv6.txt"
        atomic_write_list(os.path.join(prov_dir, f4_name), pub_v4)
        atomic_write_list(os.path.join(prov_dir, f6_name), pub_v6)
        written_prov_files.update((f4_name, f6_name))
        all_pub_v4.update(pub_v4_addrs)
        all_pub_v6.update(pub_v6_addrs)

        total_v4 = hit_v4 + miss_v4
        total_v6 = hit_v6 + miss_v6
        stats = {
            "slug": slug,
            "hosts_attempted": len(hv.hosts),
            "hosts_resolved": resolved_hosts,
            "hosts_dns_resolved": dns_resolved_hosts,
            "hosts_failed": failed_hosts,
            "failed_hosts_sample": failed_host_names,
            "unique_ipv4": len(prov_v4),
            "unique_ipv6": len(prov_v6),
            "published_ipv4": sum(n.num_addresses for n in pub_v4),
            "published_ipv6": sum(n.num_addresses for n in pub_v6),
            "recall_v4_pct": round(hit_v4 / total_v4 * 100, 1) if total_v4 else None,
            "recall_v6_pct": round(hit_v6 / total_v6 * 100, 1) if total_v6 else None,
            "hits_v4": hit_v4, "missed_v4": miss_v4,
            "hits_v6": hit_v6, "missed_v6": miss_v6,
            "missed_v4_sample": sorted(
                (i for i in prov_v4 if not ult_v4.contains_int(int(ipaddress.IPv4Address(i)))),
                key=lambda x: int(ipaddress.IPv4Address(x)))[:25],
            "missed_v6_sample": sorted(
                (i for i in prov_v6 if not ult_v6.contains(i)),
                key=lambda x: int(ipaddress.IPv6Address(x)))[:25],
            "sources": hv.source_status,
        }
        summary_providers[provider] = stats
        inventory[provider] = {"slug": slug, "stats": stats, "hosts": hosts_doc}
        prov_learned_v4 = sum(1 for i in prov_v4
                              if not ult_v4.contains_int(int(ipaddress.IPv4Address(i)))
                              and not hard_v4.contains_int(int(ipaddress.IPv4Address(i))))
        prov_learned_v6 = sum(1 for i in prov_v6
                              if not ult_v6.contains(i) and not hard_v6.contains(i))
        if prov_learned_v4:
            learned_by_provider_v4[provider] = prov_learned_v4
        if prov_learned_v6:
            learned_by_provider_v6[provider] = prov_learned_v6
        if prov_learned_v4 + prov_learned_v6:
            learned_by_provider[f"{provider} (full)"] = prov_learned_v4 + prov_learned_v6
        print(f"  {provider:26s} hosts {resolved_hosts:5,}/{len(hv.hosts):5,}  "
              f"v4 {len(prov_v4):6,} (recall {stats['recall_v4_pct']}%)  "
              f"v6 {len(prov_v6):5,} (recall {stats['recall_v6_pct']}%)")

    # Prune stale provider files if a provider was removed or renamed.
    for existing in os.listdir(prov_dir):
        if existing.endswith(".txt") and existing not in written_prov_files:
            try:
                os.remove(os.path.join(prov_dir, existing))
            except OSError:
                pass

    atomic_write_list(os.path.join(out_dir, "all_providers_ipv4.txt"),
                      collapse_nets(ipaddress.IPv4Network(f"{i}/32") for i in all_pub_v4))
    atomic_write_list(os.path.join(out_dir, "all_providers_ipv6.txt"),
                      collapse_nets_v6(ipaddress.IPv6Network(f"{i}/128") for i in all_pub_v6))

    totals = {
        "providers": len(harvests),
        "unique_hostnames": len(all_hosts),
        "provider_host_pairs": sum(len(hv.hosts) for hv in harvests.values()),
        "hosts_resolved_pairs": sum(s["hosts_resolved"] for s in summary_providers.values()),
        "hosts_failed_pairs": sum(s["hosts_failed"] for s in summary_providers.values()),
        "unique_ipv4": len({i for p in inventory.values() for h in p["hosts"].values() for i in h["ipv4"]}),
        "unique_ipv6": len({i for p in inventory.values() for h in p["hosts"].values() for i in h["ipv6"]}),
        "published_ipv4": len(all_pub_v4),
        "published_ipv6": len(all_pub_v6),
        "learned_ipv4": len(learned_v4),
        "learned_ipv6": len(learned_v6),
        "runtime_seconds": round(time.time() - t0, 1),
    }

    doc = {
        "schema_version": 1,
        "generated_utc": resolved_at,
        "description": ("Every known VPN server hostname per provider, resolved A+AAAA "
                        "each pipeline run. in_ultimate_v4/v6 flags align by index with "
                        "ipv4/ipv6. Provider .txt lists are hard-exclusion filtered; "
                        "this JSON is the raw observed inventory (global addresses only)."),
        "totals": totals,
        "providers": inventory,
    }
    inv_path = os.path.join(out_dir, "host_inventory.json")
    tmp = f"{inv_path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
    os.replace(tmp, inv_path)

    # Flat CSV export of every provider's hostname -> resolved IP mappings
    # (one row per resolved IP, plus unresolved hosts with empty ip/family).
    def _csv_safe(val: object) -> str:
        s = str(val if val is not None else "")
        if s and s.lstrip()[:1] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + s
        return s

    csv_path = os.path.join(out_dir, "all_hosts.csv")
    csv_tmp = f"{csv_path}.tmp.{os.getpid()}"
    with open(csv_tmp, "w", encoding="utf-8", newline="") as cf:
        w = csv.writer(cf)
        w.writerow(["provider", "hostname", "family", "ip", "in_ultimate", "sources"])
        for provider in sorted(inventory):
            hosts_map = inventory[provider]["hosts"]
            for host in sorted(hosts_map):
                rec = hosts_map[host]
                srcs = ";".join(rec.get("sources") or [])
                emitted = False
                for ip_s, hit in zip(rec.get("ipv4") or [], rec.get("in_ultimate_v4") or []):
                    w.writerow([_csv_safe(provider), _csv_safe(host), "ipv4", ip_s, "true" if hit else "false", _csv_safe(srcs)])
                    emitted = True
                for ip_s, hit in zip(rec.get("ipv6") or [], rec.get("in_ultimate_v6") or []):
                    w.writerow([_csv_safe(provider), _csv_safe(host), "ipv6", ip_s, "true" if hit else "false", _csv_safe(srcs)])
                    emitted = True
                if not emitted:
                    w.writerow([_csv_safe(provider), _csv_safe(host), "", "", "", _csv_safe(srcs)])
    os.replace(csv_tmp, csv_path)

    # Coverage matrix: config registry merged with live harvest results.
    matrix = []
    seen_providers = set()
    for entry in coverage_cfg.get("providers", []):
        if not isinstance(entry, dict) or not entry.get("provider"):
            continue
        name = canonical_provider(entry["provider"])
        seen_providers.add(name)
        stats = summary_providers.get(name, {})
        matrix.append({
            "provider": name,
            "status": entry.get("status", "covered" if stats else "no-public-source"),
            "source": entry.get("source", ""),
            "url": entry.get("url", ""),
            "notes": entry.get("notes", ""),
            "hosts": stats.get("hosts_attempted", 0),
            "hosts_resolved": stats.get("hosts_resolved", 0),
            "unique_ipv4": stats.get("unique_ipv4", 0),
            "unique_ipv6": stats.get("unique_ipv6", 0),
        })
    for provider in sorted(harvests):
        if provider not in seen_providers:
            stats = summary_providers[provider]
            matrix.append({
                "provider": provider, "status": "covered",
                "source": ", ".join(sorted({s["source"] for s in stats["sources"]})),
                "url": "", "notes": "",
                "hosts": stats["hosts_attempted"], "hosts_resolved": stats["hosts_resolved"],
                "unique_ipv4": stats["unique_ipv4"], "unique_ipv6": stats["unique_ipv6"],
            })
    matrix.sort(key=lambda r: r["provider"].lower())
    cov_path = os.path.join(out_dir, "coverage_matrix.json")
    tmp = f"{cov_path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"generated_utc": resolved_at, "providers": matrix}, f, indent=1)
    os.replace(tmp, cov_path)

    summary = {
        "generated_utc": resolved_at,
        "totals": totals,
        "providers": summary_providers,
        "learned": {
            "ipv4": sorted(learned_v4, key=lambda s: int(ipaddress.IPv4Address(s))),
            "ipv6": sorted(learned_v6, key=lambda s: int(ipaddress.IPv6Address(s))),
            "seen_ipv4": sorted(seen_v4, key=lambda s: int(ipaddress.IPv4Address(s))),
            "seen_ipv6": sorted(seen_v6, key=lambda s: int(ipaddress.IPv6Address(s))),
            "by_provider": dict(sorted(learned_by_provider.items())),
            "by_provider_v4": dict(sorted(learned_by_provider_v4.items())),
            "by_provider_v6": dict(sorted(learned_by_provider_v6.items())),
        },
    }
    if args.report_dir:
        os.makedirs(args.report_dir, exist_ok=True)
        s_path = os.path.join(args.report_dir, "host_inventory_summary.json")
        tmp = f"{s_path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=1, sort_keys=True)
        os.replace(tmp, s_path)

    print(f"[INVENTORY] Done in {totals['runtime_seconds']}s: {totals['providers']} providers, "
          f"{totals['unique_hostnames']:,} hosts, {totals['unique_ipv4']:,} v4 / "
          f"{totals['unique_ipv6']:,} v6 IPs, learned {len(learned_v4):,} v4 / {len(learned_v6):,} v6 missed")
    # Fail loudly only if harvest collapsed entirely; partial coverage is reported, not fatal.
    return 0 if totals["unique_hostnames"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
