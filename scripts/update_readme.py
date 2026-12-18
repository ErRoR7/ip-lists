#!/usr/bin/env python3
"""
scripts/update_readme.py
Dynamically updates the live IPv4 & IPv6 inventory, SIEM/checksum feeds,
accuracy scorecard, and upstream source health sections in README.md from
lists/manifest.json between AUTOGEN markers.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

REPO_RAW_BASE = "https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists"

LIST_DESCRIPTIONS: list[tuple[str, str, str]] = [
    ("block_high_confidence_ipv4", "**High-Confidence Combined Block**", "**Block on sight** (Preset: Tier 3 + Malware + Tor — single `<=50k` EDL)"),
    ("malware_threats_ipv4", "**Malware & Active Threats**", "**Block on sight** (SSLBL, ET Compromised, DShield, CINS, Blocklist.de, GreenSnow, Binary Defense, IPsum L3+)"),
    ("dc_tier3_low_reputability", "**Datacenter Tier 3 (Low Reputability)**", "**Block on sight** (Spamhaus DROP v4 + SANS DShield + ET Block-IPs)"),
    ("tor_exit_nodes_ipv4", "**Tor Exit Nodes**", "Block or challenge (Tor Project Bulk + TorDNSEL + SecOps)"),
    ("ultimate_vpn_ipv4", "**Pure VPNs**", "Block or step-up (X4BNet + Gluetun 23 providers + Live APIs + Cloudflare WARP; zero cloud/CDN collateral)"),
    ("bad_bots_ipv4", "**Known Bad Bots & Scrapers**", "Inbound block / WAF challenge (FireHOL webserver/abusers, StopForumSpam, BotScout, CleanTalk, Avastel 5d)"),
    ("internet_scanners_ipv4", "**Internet-Wide Scanners**", "Firewall log-noise reduction / SIEM tagging (Shodan, Censys, Shadowserver, BinaryEdge, LeakIX, etc.)"),
    ("dc_tier2_medium_questionable", "**Datacenter Tier 2 (Medium / Questionable)**", "Inbound blacklist candidate / WAF challenge (non-Tier-1 VPS & hosting; 0% overlap with VPNs/Good Bots)"),
    ("dc_tier1_high_credibility", "**Datacenter Tier 1 (High Credibility)**", "**Do not block** — allowlist / SIEM tagging (AWS, Azure, GCP, OCI, Cloudflare, Fastly, Akamai, GitHub, Apple, DNS)"),
    ("good_bots_ipv4", "**Good Bots (Search & Monitoring)**", "**Allowlist / WAF bypass** (Googlebot, Bingbot, Applebot, DuckDuckBot, Ahrefs, UptimeRobot)"),
    ("ai_bots_ipv4", "**AI Bots & Crawlers**", "Allowlist or govern independently (OpenAI, Anthropic ClaudeBot, PerplexityBot, Mistral)"),
    ("icloud_private_relay_ipv4", "**Apple iCloud Private Relay**", "WAF step-up / SIEM tagging only (official Apple egress CSV; do not blindly block)"),
    ("residential_proxies_top100k_ipv4", "**Residential Proxies (Top 100k EDL)**", "**Short-TTL friction / CAPTCHA** (EDL-cap-safe `<=100k` subset prioritizing 30m–1h live-verified proxies)"),
    ("residential_proxies_ipv4", "**Residential Proxies (Full 24h)**", "**Short-TTL friction / SIEM scoring** (Full 24h verified proxy bots minus DCs/VPNs/Tor/Bots; exceeds 100k EDL caps)"),
]

IPV6_DESCRIPTIONS: list[tuple[str, str, str]] = [
    ("block_high_confidence_ipv6", "**High-Confidence Combined Block (IPv6)**", "**Block on sight** (Preset: Tier 3 + Malware + Tor — single `<=50k` EDL)"),
    ("malware_threats_ipv6", "**Malware & Active Threats (IPv6)**", "**Block on sight** (Blocklist.de IPv6 active attackers + `force_block.txt`)"),
    ("dc_tier3_low_reputability_ipv6", "**Datacenter Tier 3 (Low Reputability)**", "**Block on sight** (Spamhaus DROP v6)"),
    ("tor_exit_nodes_ipv6", "**Tor Exit Nodes (IPv6)**", "Block or challenge (SecOps IPv6 Tor exits)"),
    ("ultimate_vpn_ipv6", "**Pure VPNs (IPv6)**", "Block or step-up (X4BNet VPN v6 + Mullvad + IVPN + AirVPN + Cloudflare WARP v6; zero cloud/CDN collateral)"),
    ("internet_scanners_ipv6", "**Internet-Wide Scanners (IPv6)**", "Firewall log-noise reduction / SIEM tagging (OpenFilters IPv6 scanners)"),
    ("dc_tier2_medium_questionable_ipv6", "**Datacenter Tier 2 (Medium / Questionable)**", "Inbound blacklist candidate / WAF challenge (X4BNet Datacenter v6; 0% overlap with Tier 1/3, VPNs, Good Bots)"),
    ("dc_tier1_high_credibility_ipv6", "**Datacenter Tier 1 (High Credibility)**", "**Do not block** — allowlist / SIEM tagging (AWS, Google/GCP, OCI, Cloudflare, Fastly, GitHub, Apple, Public DNS)"),
    ("good_bots_ipv6", "**Good Bots (Search & Monitoring)**", "**Allowlist / WAF bypass** (Googlebot, Bingbot, Applebot, Ahrefs, UptimeRobot IPv6)"),
    ("ai_bots_ipv6", "**AI Bots & Crawlers (IPv6)**", "Allowlist or govern independently (OpenAI, Anthropic ClaudeBot, PerplexityBot)"),
    ("icloud_private_relay_ipv6", "**Apple iCloud Private Relay (IPv6)**", "WAF step-up / SIEM tagging only (official Apple IPv6 egress CSV; do not blindly block)"),
]


def fmt_size(size_bytes: int) -> str:
    if size_bytes >= 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"
    return f"{size_bytes / 1024:.1f} KB"


def edl_icon(cap: str) -> str:
    if cap == "<=50k":
        return "✅ ≤50k"
    if cap == "<=100k":
        return "✅ ≤100k"
    return "⚠️ >100k"


def render_autogen_block(manifest: dict) -> str:
    updated = manifest.get("updated_utc", "unknown")
    lists_meta = manifest.get("lists", {})
    v6_meta = manifest.get("ipv6_lists", {})
    sc = manifest.get("scorecard", {})
    exclusivity = manifest.get("exclusivity", [])
    sources = manifest.get("sources", [])
    breakers = manifest.get("circuit_breakers_tripped", [])

    all_meta = list(lists_meta.values()) + list(v6_meta.values())
    total_bloat = sum(m.get("bloat", 0) for m in all_meta)
    total_bogons = sum(m.get("bogon_overlap", 0) for m in all_meta)
    ex_pass = sum(1 for e in exclusivity if e.get("passed"))
    ex_total = len(exclusivity)

    status_pill = "✅ All Checks Passing" if (not breakers and sc.get("overblock_fps", 0) == 0) else "⚠️ Attention Needed"

    lines: list[str] = []
    lines.append(
        f"> **Last Updated:** `{updated}` · **Pipeline Status:** {status_pill} · "
        f"**Lists:** `{len(lists_meta)} IPv4 + {len(v6_meta)} IPv6` · **CIDR Bloat:** `{total_bloat}` · "
        f"**Bogon Leaks:** `{total_bogons}` · **Overblock FPs:** `{sc.get('overblock_fps', 0)}/{sc.get('overblock_checks', 0)}`"
    )
    lines.append("")
    lines.append("## Direct Raw Feed URLs — IPv4 (`main`)")
    lines.append("")
    lines.append("| List | Entries (CIDRs) | Unique IPv4s | Size | EDL Cap | Raw URL | Recommended Action |")
    lines.append("| :--- | ---: | ---: | ---: | :---: | :--- | :--- |")

    for key, label, action in LIST_DESCRIPTIONS:
        m = lists_meta.get(key)
        if not m:
            continue
        raw_url = f"{REPO_RAW_BASE}/{m['file']}"
        lines.append(
            f"| {label} | `{m['entries']:,}` | `{m['unique_ipv4']:,}` | {fmt_size(m['size_bytes'])} | "
            f"{edl_icon(m['edl_cap'])} | [`{m['file']}`]({raw_url}) | {action} |"
        )

    if v6_meta:
        lines.append("")
        lines.append("## Direct Raw Feed URLs — IPv6 (`main`)")
        lines.append("")
        lines.append("Kept strictly separate from IPv4 for clean ingestion by UniFi, OPNsense/pfSense, Palo Alto EDLs, AWS WAF, and `nftables`:")
        lines.append("")
        lines.append("| List | Entries (CIDRs) | Broadest | Size | EDL Cap | Raw URL | Recommended Action |")
        lines.append("| :--- | ---: | :---: | ---: | :---: | :--- | :--- |")
        for key, label, action in IPV6_DESCRIPTIONS:
            m = v6_meta.get(key)
            if not m:
                continue
            raw_url = f"{REPO_RAW_BASE}/{m['file']}"
            fname = os.path.basename(m["file"])
            lines.append(
                f"| {label} | `{m['entries']:,}` | `{m['broadest_cidr']}` | {fmt_size(m['size_bytes'])} | "
                f"{edl_icon(m['edl_cap'])} | [`{fname}`]({raw_url}) | {action} |"
            )
        lines.append("")
        lines.append(
            "> **Note on IPv6 coverage:** `ai_bots_ipv6` publishes automatically as soon as upstream AI vendors publish IPv6 prefixes. `bad_bots` and `residential_proxies` remain IPv4-only because consumer IPv6 `/128` addresses rotate continuously via SLAAC/privacy extensions."
        )

    lines.append("")
    lines.append("### SIEM & Integrity Feeds")
    lines.append("")
    lines.append(
        f"- **Unified SIEM Enrichment CSV (IPv4):** [`siem_enrichment_ipv4.csv`]({REPO_RAW_BASE}/siem_enrichment_ipv4.csv) (`cidr,category,risk,recommended_action,list_name`)"
    )
    lines.append(
        f"- **Unified SIEM Enrichment CSV (IPv6):** [`siem_enrichment_ipv6.csv`]({REPO_RAW_BASE}/siem_enrichment_ipv6.csv) (`cidr,category,risk,recommended_action,list_name`)"
    )
    lines.append(f"- **SHA-256 Checksums:** [`SHA256SUMS.txt`]({REPO_RAW_BASE}/SHA256SUMS.txt)")
    lines.append(f"- **Machine-Readable Manifest:** [`manifest.json`]({REPO_RAW_BASE}/manifest.json)")
    lines.append("")
    lines.append("## Automated Accuracy & Safety Scorecard")
    lines.append("")
    lines.append("Every automated run validates all IPv4 and IPv6 lists against [`config/reference_ips.json`](config/reference_ips.json) before publishing:")
    lines.append("")
    lines.append("| Check | Result | Details |")
    lines.append("| :--- | :---: | :--- |")
    fp_ok = "✅ PASS" if sc.get("overblock_fps", 0) == 0 else "❌ FAIL"
    lines.append(
        f"| **Overblocking (False Positives)** | {fp_ok} | "
        f"`{sc.get('overblock_fps', 0)}/{sc.get('overblock_checks', 0)}` ({sc.get('overblock_fp_pct', 0)}%) — IPv4 & IPv6 DNS, CDNs, GitHub, Apple, Good Bots, Bogons |"
    )
    rc_ok = "✅ PASS" if sc.get("recall_pct", 0) == 100.0 else "⚠️ PARTIAL"
    lines.append(
        f"| **Reference Anchor Recall** | {rc_ok} | "
        f"`{sc.get('recall_hits', 0)}/{sc.get('recall_checks', 0)}` ({sc.get('recall_pct', 0)}%) — Cloud, Bots, WARP v4/v6, Scanners |"
    )
    bl_ok = "✅ PASS" if total_bloat == 0 else "❌ FAIL"
    lines.append(
        f"| **CIDR Consolidation (0% Bloat)** | {bl_ok} | "
        f"`{total_bloat}` collapsible/duplicate entries across `{len(all_meta)}` lists |"
    )
    bg_ok = "✅ PASS" if total_bogons == 0 else "❌ FAIL"
    lines.append(
        f"| **Zero-Bogon Hygiene** | {bg_ok} | "
        f"`{total_bogons}` IPv4/IPv6 private, CGNAT, ULA, link-local, or reserved leaks |"
    )
    ex_ok = "✅ PASS" if ex_pass == ex_total else "⚠️ WARN"
    lines.append(
        f"| **Cross-List Mutual Exclusivity** | {ex_ok} | "
        f"`{ex_pass}/{ex_total}` protected list pairs have `0` overlapping IPs |"
    )
    cb_ok = "✅ PASS" if not breakers else "⚠️ TRIPPED"
    lines.append(
        f"| **Anti-Poisoning Circuit Breakers** | {cb_ok} | "
        f"`{len(breakers)}` tripped (`0` unsafe overwrites promoted) |"
    )

    live_vpn = sc.get("live_dns_probes", {}).get("ultimate_vpn_ipv4", {})
    if live_vpn:
        lines.append("")
        lines.append("### Live VPN Endpoint Spot-Check (`ultimate_vpn_ipv4.txt`)")
        lines.append("")
        lines.append("| Provider | Caught / Resolved | Recall |")
        lines.append("| :--- | :---: | ---: |")
        for prov, st in live_vpn.items():
            pct = f"`{st['recall_pct']}%`" if st.get("recall_pct") is not None else "`n/a`"
            lines.append(f"| {prov} | `{st['hits']}/{st['resolved']}` | {pct} |")

    if sources:
        ok_src = sum(1 for s in sources if s.get("ok"))
        lines.append("")
        lines.append(f"<details><summary><strong>Upstream Source Health ({ok_src}/{len(sources)} healthy)</strong></summary>")
        lines.append("")
        lines.append("| Source | Status | Raw Entries |")
        lines.append("| :--- | :---: | ---: |")
        for s in sources:
            st = "✅" if s.get("ok") else "⚠️"
            lines.append(f"| `{s['name']}` | {st} | `{s.get('raw_entries', 0):,}` |")
        lines.append("")
        lines.append("</details>")

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Update README.md dynamically from lists/manifest.json.")
    parser.add_argument("--manifest", default="lists/manifest.json")
    parser.add_argument("--readme", default="README.md")
    args = parser.parse_args()

    if not os.path.exists(args.manifest):
        print(f"[ERROR] Manifest not found: {args.manifest}", file=sys.stderr)
        sys.exit(1)

    with open(args.manifest, encoding="utf-8") as f:
        manifest = json.load(f)

    with open(args.readme, encoding="utf-8") as f:
        readme = f.read()

    start_marker = "<!-- AUTOGEN:START -->"
    end_marker = "<!-- AUTOGEN:END -->"
    if start_marker not in readme or end_marker not in readme:
        print(f"[ERROR] Missing {start_marker} / {end_marker} markers in {args.readme}", file=sys.stderr)
        sys.exit(1)

    block = f"{start_marker}\n{render_autogen_block(manifest)}\n{end_marker}"
    updated = re.sub(
        rf"{re.escape(start_marker)}.*?{re.escape(end_marker)}",
        lambda _: block,
        readme,
        flags=re.DOTALL,
    )

    with open(args.readme, "w", encoding="utf-8", newline="\n") as f:
        f.write(updated)
    print(f"Updated {args.readme} from {args.manifest}")


if __name__ == "__main__":
    main()
