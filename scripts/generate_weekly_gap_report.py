#!/usr/bin/env python3
"""
scripts/generate_weekly_gap_report.py
Produces a concise Markdown triage brief summarizing current recall gaps,
dead probes, VPN regression alerts, source anomalies, sticky cache health,
and review-only Tier C / unmatched ASN candidates for the weekly AI review.

Read-only: never modifies any published IP list.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone


def _load(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def build_report(lists_dir: str) -> str:
    manifest = _load(os.path.join(lists_dir, "manifest.json"))
    vpn_intel = _load(os.path.join(lists_dir, "vpn_intelligence.json"))
    all_analysis = _load(os.path.join(lists_dir, "list_analysis.json"))
    res_analysis = _load(os.path.join(lists_dir, "residential_analysis.json"))

    sc = manifest.get("scorecard") or {}
    now_s = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# Weekly Gap & Feed Health Brief ({now_s})",
        "",
        f"- Manifest updated: `{manifest.get('updated_utc', 'unknown')}`",
        f"- Circuit breakers tripped: `{len(manifest.get('circuit_breakers_tripped') or [])}`",
        f"- Overblock FPs: `{sc.get('overblock_fps', 0)}` / `{sc.get('overblock_checks', 0)}`",
        f"- Dead VPN probe providers: `{len(sc.get('dead_probes') or [])}`",
        f"- VPN regression alerts: `{len(sc.get('vpn_regression_alerts') or [])}`",
        f"- External recall alerts: `{len(sc.get('external_recall_alerts') or [])}`",
        f"- Source anomalies: `{len(manifest.get('source_anomalies') or [])}`",
        "",
    ]

    # 1. Dead probes & regression alerts
    dead = sc.get("dead_probes") or []
    alerts = sc.get("vpn_regression_alerts") or []
    ext_alerts = sc.get("external_recall_alerts") or []
    if dead or alerts or ext_alerts:
        lines.append("## Priority Alerts")
        for d in dead:
            lines.append(f"- **DEAD PROBE**: `{d.get('provider')}` (`{d.get('list')}`) — hosts: {', '.join(d.get('hosts') or [])}")
        for a in alerts:
            lines.append(f"- **VPN REGRESSION**: `{a.get('provider')}` (`{a.get('list')}`) — {a.get('recall_pct')}% ({', '.join(a.get('reasons') or [])})")
        for ea in ext_alerts:
            lines.append(f"- **EXTERNAL RECALL**: `{ea.get('id')}` (**{ea.get('label', ea.get('id'))}**) — {ea.get('blockable_core_pct')}% ({', '.join(ea.get('reasons') or [])})")
        lines.append("")

    # 2. Failed upstream sources
    failed_src = [s for s in (manifest.get("sources") or []) if not s.get("ok")]
    if failed_src:
        lines.append(f"## Failed Upstream Sources ({len(failed_src)})")
        for s in failed_src[:20]:
            lines.append(f"- `{s.get('name')}` — {s.get('error') or 'unknown error'}")
        lines.append("")

    # 3. Source anomalies (spikes & stale feeds)
    anoms = manifest.get("source_anomalies") or []
    if anoms:
        lines.append(f"## Source Anomalies ({len(anoms)})")
        for a in anoms[:20]:
            if a.get("kind") == "spike":
                lines.append(f"- **SPIKE** `{a.get('source')}`: {a.get('raw_entries')} raw ({a.get('ratio')}x median {a.get('median')})")
            else:
                lines.append(f"- **STALE** `{a.get('source')}`: unchanged for {a.get('unchanged_runs')} runs")
        lines.append("")

    # 4. VPN recall gaps
    lines.append("## VPN Recall Gaps (<100%)")
    gap_matrix = vpn_intel.get("provider_gap_matrix") or []
    probed_any = any(r.get("dns_recall_pct") is not None for r in gap_matrix)
    gap_rows = [r for r in gap_matrix if r.get("dns_recall_pct") is not None and r["dns_recall_pct"] < 100]
    if not probed_any:
        # Fall back directly to manifest live_dns_probes
        for fam, lkey in (("ipv4", "ultimate_vpn_ipv4"), ("ipv6", "ultimate_vpn_ipv6")):
            for prov, pd in sorted(((sc.get("live_dns_probes") or {}).get(lkey) or {}).items()):
                h, r = int(pd.get("hits") or 0), int(pd.get("resolved") or 0)
                if r > 0:
                    probed_any = True
                    if h < r:
                        gap_rows.append({"family": fam, "provider": prov, "dns_hits": h, "dns_resolved": r, "dns_recall_pct": pd.get("recall_pct"), "uses_sticky_cache": False})
    if gap_rows:
        lines.append("| Family | Provider | Recall | Sticky Cache | Sample Missed |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for g in gap_rows:
            missed = ", ".join((g.get("missed_sample") or [])[:3]) or "—"
            lines.append(f"| `{g['family']}` | {g['provider']} | {g['dns_hits']}/{g['dns_resolved']} ({g['dns_recall_pct']}%) | {'yes' if g.get('uses_sticky_cache') else 'no'} | `{missed}` |")
    elif probed_any:
        lines.append("All probed VPN providers at 100% recall.")
    else:
        lines.append("⚠️ No VPN probe data available (manifest or `vpn_intelligence.json` missing/incomplete).")
    lines.append("")

    # 5. Sticky cache & probe-learned health
    sc_cache = vpn_intel.get("sticky_cache") or {}
    pl_info = vpn_intel.get("probe_learned") or {}
    if sc_cache or pl_info:
        v4c = (sc_cache.get("ipv4") or {}).get("total_cached_ips", 0)
        v6c = (sc_cache.get("ipv6") or {}).get("total_cached_ips", 0)
        lines.append("## Sticky Rotating-DNS Cache")
        lines.append(f"- TTL: `{sc_cache.get('ttl_days', 14)}` days · Cached IPv4: `{v4c}` · Cached IPv6: `{v6c}`")
        if pl_info:
            lines.append(
                f"- Probe-learned cached: IPv4 `{pl_info.get('cached_v4', 0)}` "
                f"(+{pl_info.get('new_v4_this_run', 0)} new, {pl_info.get('refreshed_v4_this_run', 0)} refreshed) · "
                f"IPv6 `{pl_info.get('cached_v6', 0)}` "
                f"(+{pl_info.get('new_v6_this_run', 0)} new, {pl_info.get('refreshed_v6_this_run', 0)} refreshed)"
            )
        lines.append("")

    # 6. Residential & unmatched ASN review hints
    res_cls = (res_analysis.get("asn_classification") or {}).get("categories") or []
    hosting_cat = next((c for c in res_cls if c.get("key") == "hosting"), None)
    if hosting_cat:
        lines.append("## Residential Proxy Hygiene")
        lines.append(f"- Hosting noise: `{hosting_cat.get('share_pct', 0)}%` ({hosting_cat.get('ips', 0)} IPs)")
        lines.append("")

    # 7. High-unmatched lists worth regex/source tuning
    unmatched_lists = []
    for k, d in ((all_analysis.get("lists") or {}).items()):
        cats = ((d.get("asn_classification") or {}).get("categories") or [])
        u = next((c for c in cats if c.get("key") == "unmatched"), None)
        if u and float(u.get("share_pct") or 0) >= 20.0:
            unmatched_lists.append((float(u["share_pct"]), k))
    if unmatched_lists:
        lines.append("## Lists with ≥20% Unmatched ASN Classification")
        for pct, k in sorted(unmatched_lists, reverse=True)[:10]:
            lines.append(f"- `{k}`: {pct:.1f}% unmatched")
        lines.append("")

    # 8. Dedicated-ASN Tier C clusters (safe review candidates)
    tier_c = vpn_intel.get("tier_c_candidates") or {}
    ded_v4 = [c for c in (tier_c.get("ipv4_candidates") or []) if c.get("classification") == "dedicated_vpn"]
    if ded_v4:
        lines.append("## Review-Only Dedicated-VPN /24 Clusters (Tier C)")
        for c in ded_v4[:10]:
            lines.append(f"- `{c['cidr']}` ({c['observed_ips']} exits, AS{c.get('asn')} {c.get('org')})")
        lines.append("")

    # 9. Failed pipeline builders (from manifest.json)
    failed_builders = manifest.get("failed_builders") or []
    if failed_builders:
        lines.append("## Failed Pipeline Builder Steps")
        for fb in failed_builders:
            lines.append(f"- `{fb.get('script', '?')}` (exit `{fb.get('exit_code', '?')}`): {fb.get('step', '')}")
        lines.append("")

    # 10. Git repository size watchlist (best-effort; skipped outside a git checkout)
    repo_root_dir = os.path.dirname(os.path.abspath(lists_dir))
    if os.path.isdir(os.path.join(repo_root_dir, ".git")):
        try:
            import subprocess
            out = subprocess.check_output(
                ["git", "-C", repo_root_dir, "count-objects", "-v"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            kv = {}
            for row in out.splitlines():
                if ":" in row:
                    k, v = row.split(":", 1)
                    kv[k.strip()] = v.strip()
            pack_kb = int(kv.get("size-pack", 0))
            loose_kb = int(kv.get("size", 0))
            total_mb = (pack_kb + loose_kb) / 1024.0
            flag = " ⚠️ (>250 MB — consider pruning/orphan data branch)" if total_mb >= 250.0 else ""
            lines.append("## Repository Size Watchlist")
            lines.append(
                f"- `.git` object store: **{total_mb:.1f} MB** "
                f"(pack `{pack_kb / 1024.0:.1f} MB`, loose `{loose_kb / 1024.0:.1f} MB`){flag}"
            )
            lines.append("")
        except Exception:
            pass

    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate read-only weekly gap and feed health Markdown brief")
    ap.add_argument("--lists-dir", default="lists")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    text = build_report(os.path.abspath(args.lists_dir))
    if args.out:
        from lib.iputils import atomic_write_text
        atomic_write_text(args.out, text)
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
