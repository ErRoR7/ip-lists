# Firewall, Router & SIEM Integration Guide

All lists are plain-text CIDRs (1 entry per line, no comments, no blank lines, no duplicate or collapsible entries within any file) served directly from GitHub `main`. Bundles deliberately combine base lists, and allow-vs-block overlap exists by design — it is measured and published (see "List Precedence" below).

> **Quick-start URL for most firewalls & home routers (block on sight, ~34k entries):**
> `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/block_high_confidence_ipv4.txt`

---

## List Precedence (Allow vs Block)

`allow_trusted_all` intentionally contains **whole hyperscaler/CDN ranges** (AWS, GCP, Cloudflare, …), and the block lists legitimately contain **individual malicious IPs inside those same ranges** — thousands of them. Both are correct; which one wins is a property of *your* rule order, so set it deliberately:

- **Most-specific match wins.** A block entry (often a /32) carves out of a broad allow range. On platforms with longest-prefix or first-match-by-specificity semantics, this happens naturally.
- **If your platform is strictly first-match top-down**, place the block bundles **above** the trusted allowlist, or the allowlist's broad ranges will silently shadow every block entry inside them.
- The exact overlap is measured on every pipeline run and published as `allow_block_overlaps` in [`lists/manifest.json`](../lists/manifest.json) — check it before assuming a block entry is effective.

Two related cautions:

- **`dc_tier1_high_credibility` is a classification feed, not a blocklist.** It catalogs high-credibility datacenter ranges — including public DNS resolver IPs (1.1.1.1, 8.8.8.8, 9.9.9.9, …) — and exists to *build* the allowlist and to be subtracted from the other tiers. Never point a firewall block rule at it.
- **`config/never_block.txt` IPs never appear in any block list** (the pipeline subtracts and validates this), so DNS resolution to public resolvers is safe even with every block bundle loaded.

---

## 1. UniFi Network (Home & SMB Gateways)

UniFi gateways support up to **100,000 entries** per IP list, so `block_high_confidence_ipv4.txt` (~34k), `ultimate_vpn_ipv4.txt` (~27k), `tor_exit_nodes_ipv4.txt` (~780), and `residential_proxies_top100k_ipv4.txt` (~100k) all fit cleanly.

1. Open **UniFi Network** -> **Settings** -> **Profiles** -> **IP Groups** (or **Security** -> **Traffic & Firewall Rules** -> **External / Dynamic IP Lists** depending on UniFi OS version).
2. Create a new **IP Address / Subnet List** and point it to:
   - **Recommended Blocklist:** `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/block_high_confidence_ipv4.txt`
   - **Optional (VPNs):** `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/ultimate_vpn_ipv4.txt`
   - **Optional (Scanners / Log Noise):** `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/internet_scanners_ipv4.txt`
3. Set refresh interval to **6 hours** (or **Daily**).
4. Create two Firewall Rules (**Internet In** -> Source = List -> **Drop**; **Internet Out** -> Destination = List -> **Drop**).

---

## 2. Palo Alto Networks (PAN-OS EDL)

- **PA-400 / PA-800 / PA-1400 / VM-Series (50k EDL cap):** Use `block_high_confidence_ipv4.txt` (~34k entries) for combined Tier 3 + Malware + Tor in a single EDL.
- **PA-3400 / PA-5400 / PA-7500 (150k EDL cap):** You can combine `block_high_confidence_ipv4.txt`, `ultimate_vpn_ipv4.txt`, `bad_bots_ipv4.txt`, and `internet_scanners_ipv4.txt`.

1. Go to **Objects** -> **External Dynamic Lists** -> **Add**.
2. **Type:** `IP List`
3. **Source:** `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/block_high_confidence_ipv4.txt`
4. **Certificate Profile:** Select a profile trusting GitHub's root CA (DigiCert / Sectigo).
5. **Check for Updates:** `Hourly` or `Every 6 Hours`.
6. Reference the EDL in **Policies** -> **Security** (inbound Source = EDL -> Deny; outbound Destination = EDL -> Deny).
7. For IPv6 policies, add separate EDLs pointing to `lists/ipv6/*_ipv6.txt`.

---

## 3. OPNsense / pfSense (URL Table Aliases)

1. Go to **Firewall** -> **Aliases** -> **Add**.
2. **Type:** `URL Table (IPs)`
3. **Refresh Frequency:** `0.25` days (6 hours) or `1` day.
4. **Content:** Paste one or more IPv4 raw URLs (keep IPv4 and IPv6 in separate aliases!).
5. Apply in **Firewall** -> **Rules** -> **WAN** (Action: `Block`, Source: your alias).

---

## 4. FortiGate (External Threat Feeds)

1. Go to **Security Fabric** -> **External Connectors** -> **Create New** -> **IP Address**.
2. **URI of external resource:** `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/block_high_confidence_ipv4.txt`
3. **Refresh Rate:** `360` minutes (6 hours).
4. Use the Threat Feed object as Source/Destination in Firewall Policies (Action: `DENY`).

---

## 5. Microsoft Sentinel (KQL — Unified SIEM Enrichment)

Instead of loading 11 separate files, query [`lists/siem_enrichment_ipv4.csv`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/siem_enrichment_ipv4.csv) in one lookup:

```kql
let IpIntel = externaldata(cidr:string, category:string, risk:string, recommended_action:string, list_name:string)
    [@"https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/siem_enrichment_ipv4.csv"]
    with (format="csv", ignoreFirstRecord=true);
CommonSecurityLog
| where TimeGenerated > ago(24h)
| evaluate ipv4_lookup(IpIntel, SourceIP, cidr, return_unmatched=false)
| summarize Hits=count() by SourceIP, category, risk, recommended_action, list_name
| order by Hits desc
```

---

## 6. Splunk (SPL — Unified CIDR Lookup)

1. Download `lists/siem_enrichment_ipv4.csv` into `$SPLUNK_HOME/etc/apps/<app>/lookups/ip_lists_enrichment.csv` on a 6-hour cron (or via TA/modular input).
2. Configure `transforms.conf` with `match_type = CIDR(cidr)`:

```ini
[ip_lists_enrichment]
filename = ip_lists_enrichment.csv
match_type = CIDR(cidr)
```

3. Enrich any index in SPL:

```spl
index=firewall earliest=-24h
| lookup ip_lists_enrichment cidr AS src_ip OUTPUT category risk recommended_action list_name
| where isnotnull(category)
| stats count by src_ip, category, risk, recommended_action
| sort -count
```

---

## 7. Exabeam (New-Scale SIEM / Fusion & Advanced Analytics)

Exabeam supports CSV-backed **Context Tables** that enrich incoming firewall, proxy, VPN, and auth logs in real time and can be referenced directly in Correlation Rules, Threat Detection, and Search.

### Option A: Exabeam New-Scale SIEM / Fusion (Context Management)

1. Navigate to **Settings** -> **Context Management** -> **Add Context Table**.
2. **Table Name:** `ip_lists_enrichment`
3. **Source Type:** **CSV Upload** or **Scheduled Collector / API Sync** pulling:
   - IPv4: `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/siem_enrichment_ipv4.csv`
   - IPv6 (optional separate table `ip_lists_enrichment_v6`): `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/siem_enrichment_ipv6.csv`
4. **Key Column:** `cidr` (enable CIDR / IP subnet matching).
5. **Attribute Columns:** `category`, `risk`, `recommended_action`, `list_name`.
6. **Refresh Schedule:** Every **6 hours** (matches GitHub Actions cadence).

Example **New-Scale Search / Correlation Rule** query flagging traffic from high-risk IPs:

```text
src_ip IN CONTEXT("ip_lists_enrichment", "cidr", risk IN ("critical", "high"))
| stats count() by src_ip, dst_ip, user
```

### Option B: Exabeam Advanced Analytics (Legacy Context Tables)

1. Sync `lists/siem_enrichment_ipv4.csv` to your Exabeam collector/context server via cron every 6 hours:
   ```bash
   curl -fsSL https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/siem_enrichment_ipv4.csv \
     -o /opt/exabeam/data/context/ip_lists_enrichment.csv
   ```
2. Register the CSV in **Settings** -> **Context Tables** -> **Custom Context Tables** with Key = `cidr` and Attributes = `category,risk,recommended_action,list_name`.
3. Reference `InContextTable('ip_lists_enrichment', src_ip)` inside custom **Rule Expressions** (e.g., boost risk score on VPN/Tor/Bad-Bot logins, or suppress noise from `internet_scanner` and `good_bot`).

---

## 8. Checksum Verification

Every automated run publishes SHA-256 checksums in both [`lists/SHA256SUMS.txt`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/SHA256SUMS.txt) and [`lists/manifest.json`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/manifest.json).

```bash
curl -fsSLO https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
```

---

## 9. nftables / ipset (Linux)

Load a bundle into an ipset and reference it from nftables (works the same for iptables with `xt_set`):

```bash
# IPv4 — Strict Perimeter as a hash:net set, swapped atomically
curl -fsSL https://error7.github.io/ip-lists/lists/block_strict_perimeter_ipv4.txt -o /tmp/strict4.txt
ipset create ip_lists_block4 hash:net -exist
ipset create ip_lists_block4_tmp hash:net -exist
ipset flush ip_lists_block4_tmp
while read -r cidr; do ipset add ip_lists_block4_tmp "$cidr"; done < /tmp/strict4.txt
ipset swap ip_lists_block4_tmp ip_lists_block4
ipset destroy ip_lists_block4_tmp
```

```ini
# /etc/nftables.conf (excerpt)
table inet filter {
    set ip_lists_block4 {
        type ipv4_addr
        flags interval
    }
    chain input {
        ip saddr @ip_lists_block4 drop
    }
}
# Or populate the nft set directly:
# nft add element inet filter ip_lists_block4 { $(paste -sd, /tmp/strict4.txt) }
```

For IPv6, repeat with `hash:net family inet6` and an `ipv6_addr` set, using the `lists/ipv6/` URLs. Schedule the refresh with cron/systemd-timer at the 6h cadence (see "Consumption guidance" below); the swap pattern means a failed download never empties a live set.

---

## 10. MikroTik RouterOS

RouterOS cannot turn a plain CIDR file into an address-list by itself, so generate a `.rsc` import script on any Linux host (or your mirror — see "Consumption guidance") and let the router fetch + import it. Keep each list within your model's memory comfort zone; the ≤50k bundles are the safe default.

```bash
# On the mirror/host: build an import script that replaces the list atomically
{
  echo '/ip firewall address-list remove [find list=ip_lists_block]'
  awk '{printf "/ip firewall address-list add list=ip_lists_block address=%s\n", $1}' \
    block_high_confidence_ipv4.txt
} > ip-lists-hc4.rsc
```

```routeros
# On the router (schedule every 6h):
/tool fetch url="https://your-mirror.example/ip-lists-hc4.rsc" mode=https dst-path=ip-lists-hc4.rsc
/import file-name=ip-lists-hc4.rsc
```

Then reference the address-list in a filter rule:

```routeros
/ip firewall filter add chain=input src-address-list=ip_lists_block action=drop comment="ip-lists high-confidence"
```

IPv6 lists work the same way under `/ipv6 firewall address-list` with the `lists/ipv6/` URLs.

---

## 11. Cloudflare WAF (Custom Rules + Lists)

Cloudflare **Lists** (Account → Manage Account → Lists) accept bulk CIDR uploads and are the cleanest fit:

1. Create an IP list (e.g. `ip_lists_strict`) and upload `block_strict_perimeter_ipv4.txt` via the dashboard or the API:
   ```bash
   curl -sX POST "https://api.cloudflare.com/client/v4/accounts/$CF_ACCOUNT_ID/rules/lists/$LIST_ID/items" \
     -H "Authorization: Bearer $CF_API_TOKEN" -H "Content-Type: application/json" \
     --data "$(jq -R '[{ip: ., comment: "ip-lists"}]' < block_strict_perimeter_ipv4.txt | jq -c .)"
   ```
   (List items must be individual IPs or CIDRs; this project's files already are. Replace the list's items on each refresh rather than appending.)
2. Reference it in a WAF custom rule:
   ```
   (ip.src in $ip_lists_strict) → Block
   ```
   or challenge instead of block for the `challenge_tag_all_ipv4` list:
   ```
   (ip.src in $ip_lists_challenge) → Managed Challenge
   ```
3. Keep `allow_trusted_all_ipv4` **out** of block rules; if you use it as a skip rule, place the block rules **above** it (see "List Precedence" at the top of this guide).

Note: Cloudflare's own ASN/IP intelligence overlaps the datacenter tiers; the highest-value lists here for a Cloudflare-fronted site are `block_strict_perimeter_*`, `bad_bots_*`, and `challenge_tag_all_*`.

---

## 12. SIEM Analyst Pivot Deep-Link (Exabeam / Sentinel / Splunk)

Configure a custom drill-down / external lookup URL in your SIEM to open any IP or CIDR directly in the live lookup tool:

- **Standard lookup (fast):** `https://error7.github.io/ip-lists/?ip=<IP_OR_CIDR>#lookup`
- **Include full 24h Residential Proxies:** `https://error7.github.io/ip-lists/?ip=<IP_OR_CIDR>&res=1#lookup`

Example: `https://error7.github.io/ip-lists/?ip=162.159.192.1#lookup`

---

## 13. Consumption guidance (all platforms)

- **Refresh cadence:** the pipeline rebuilds every **6 hours**. Polling more often wastes bandwidth and can trip GitHub rate limits; polling less often leaves stale threat data. Match your platform's refresh interval to 6h (UniFi/Palo Alto EDL minimums may force 1h — that's fine, the content just won't change between pipeline runs).
- **Which URL to use:** GitHub Pages URLs (`https://error7.github.io/ip-lists/lists/…`) and raw URLs (`https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/…`) serve identical bytes. Pages is a CDN and is the better default for many firewalls; raw has a 5-minute cache and per-IP rate limits that can bite large fleets.
- **Caching:** responses carry standard HTTP cache headers — honor them (`If-Modified-Since` / ETag) instead of force-downloading. A `304` between pipeline runs is expected and correct.
- **Mirroring:** for fleets or change-controlled environments, mirror the files to your own host on the 6h cadence and point devices at the mirror. Verify against `SHA256SUMS.txt` (section 8) before publishing a mirror copy, and consider pinning a commit-SHA URL (see `docs/MANIFEST_SCHEMA.md`) when you need an immutable, reviewable version.
- **Change notifications:** subscribe to the Atom feed (`https://error7.github.io/ip-lists/lists/feed.xml`) or watch `CHANGELOG.md` to see which lists changed in each refresh and by how many entries, instead of diffing files yourself.
- **Fail-safe:** always load into a *new* set/table and swap atomically (as in the nftables example). The pipeline's circuit breakers already guarantee a published file never collapses unexpectedly, but a failed download on your side should never empty a live blocklist either.

---

## 14. Enrichment Sidecar (ASN / Org / Country joins in your SIEM)

For alert triage you often want to know *whose* range fired, not just that it matched a list. A weekly GitHub Release tagged `enrichment-YYYY-Www` publishes `ip-enrichment.csv.gz` — one row per unique CIDR across all lists with `cidr, family, asn, org, country, lists, vpn_provider` (~820k rows). Download it from the [releases page](https://github.com/ErRoR7/ip-lists/releases?q=enrichment-), load it as a lookup table next to the SIEM CSVs in sections 5–7, and join your event IPs against `cidr` with a longest-prefix match to attach the origin ASN, organization, registered country (registry country, not user location — see the README's "IP Enrichment" section), the lists the range belongs to, and its VPN provider where build provenance exists. The per-list `enrichment` aggregates in `lists/manifest.json` cover the common reporting questions (top ASNs/countries per list) without any join at all.

