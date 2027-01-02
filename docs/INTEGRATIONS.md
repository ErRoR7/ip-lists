# Firewall, Router, WAF & SIEM Integration Guide

All lists are plain-text CIDRs (1 entry per line, no comments, no blank lines, no duplicate or collapsible entries within any file). They are served from both **GitHub Pages (CDN, recommended default)** and GitHub raw:

- **GitHub Pages (preferred for fleets & firewalls):** `https://error7.github.io/ip-lists/lists/<file>`
- **GitHub Raw (identical bytes, 5-min cache / rate-limited):** `https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/<file>`

> **Quick-start URL for most firewalls & home routers (block on sight, ~42k IPv4 entries):**
> `https://error7.github.io/ip-lists/lists/block_high_confidence_ipv4.txt`
>
> **IPv6 counterpart (~1k entries):**
> `https://error7.github.io/ip-lists/lists/ipv6/block_high_confidence_ipv6.txt`

## Device-Cap Quick-Pick Table

| Device / Entry Limit | Recommended IPv4 Feed | Recommended IPv6 Feed | Notes |
| :--- | :--- | :--- | :--- |
| **≤10k** (e.g. AWS WAF IPSet) | `dc_tier3_low_reputability.txt` · `tor_exit_nodes_ipv4.txt` | `block_high_confidence_ipv6.txt` | Smallest high-confidence sets |
| **≤50k** (Palo Alto EDL, FortiGate, UniFi) | `block_high_confidence_ipv4.txt` | `block_high_confidence_ipv6.txt` | Best default block-on-sight pair |
| **≤100k** (UniFi, OPNsense/pfSense, nftables) | `block_perimeter_plus_vpn_ipv4.txt` | `block_perimeter_plus_vpn_ipv6.txt` | Strict Perimeter + commercial VPNs |
| **Unlimited** (SIEM, Splunk, Sentinel, Elastic) | `siem_enrichment_ipv4.csv` | `siem_enrichment_ipv6.csv` | Single-table lookup across all lists |

> **Legacy filename note:** `dc_tier1_high_credibility.txt`, `dc_tier2_medium_questionable.txt`, and `dc_tier3_low_reputability.txt` omit the `_ipv4` suffix used by newer IPv4 feeds. Those URLs are kept stable intentionally so live firewalls never break.

## Table of Contents

- [List Precedence (Allow vs Block)](#list-precedence-allow-vs-block)
- [Firewalls & Gateways](#1-unifi-network-home--smb-gateways): [UniFi](#1-unifi-network-home--smb-gateways) · [Palo Alto](#2-palo-alto-networks-pan-os-edl) · [OPNsense / pfSense](#3-opnsense--pfsense-url-table-aliases--pfblockerng) · [FortiGate](#4-fortigate-external-threat-feeds) · [nftables / ipset](#5-nftables--ipset-linux) · [MikroTik RouterOS](#6-mikrotik-routeros) · [Fail2ban](#7-fail2ban-with-nftables--ipset)
- [WAF, Reverse Proxy & IDS](#8-cloudflare-waf-custom-rules--lists): [Cloudflare WAF](#8-cloudflare-waf-custom-rules--lists) · [AWS WAF](#9-aws-waf-v2-ip-sets) · [Caddy / Traefik](#10-caddy--traefik) · [Suricata](#11-suricata)
- [SIEM & XDR Platforms](#12-microsoft-sentinel-kql--unified-siem-enrichment): [Microsoft Sentinel](#12-microsoft-sentinel-kql--unified-siem-enrichment) · [Splunk](#13-splunk-spl--unified-cidr-lookup) · [Exabeam](#14-exabeam-new-scale-siem--fusion--advanced-analytics) · [Elastic](#15-elastic-enrich-policy--esql) · [CrowdStrike Falcon LogScale](#16-crowdstrike-falcon-logscale-humio) · [IBM QRadar](#17-ibm-qradar-reference-set--reference-table) · [Wazuh](#18-wazuh-cdb-list)
- [Integrity, Pivoting & Best Practices](#19-checksum-verification--atomic-sync-script): [Checksum Verification & Sync Script](#19-checksum-verification--atomic-sync-script) · [Dashboard Pivot Deep-Links](#20-siem-analyst-pivot-deep-links) · [Consumption Guidance](#21-consumption-guidance-all-platforms) · [Enrichment Sidecar](#22-enrichment-sidecar-asn--org--country-joins) · [Country Geo-Blocking](#23-country-geo-blocking--geo-fencing) · [MaxMind MMDB](#24-maxmind-mmdb-binary-database) · [Supply-Chain Verification](#25-supply-chain-verification-sigstore-cosign--build-provenance) · [CLI & Worker API](#26-lightweight-lookup-cli--cloudflare-worker-api)

---

## List Precedence (Allow vs Block)

`allow_trusted_all` intentionally contains **whole hyperscaler/CDN ranges** (AWS, GCP, Azure, Cloudflare, …), and the block lists legitimately contain **individual malicious IPs inside those same ranges** — thousands of them. Both are correct; which one wins is a property of *your* rule order, so set it deliberately:

- **Most-specific match wins.** A block entry (often a `/32` or `/128`) carves out of a broad allow range. On platforms with longest-prefix or first-match-by-specificity semantics, this happens naturally.
- **If your platform is strictly first-match top-down**, place the block bundles **above** the trusted allowlist, or the allowlist's broad ranges will silently shadow every block entry inside them.
- The exact overlap is measured on every pipeline run and published as `allow_block_overlaps` in [`lists/manifest.json`](../lists/manifest.json) — check it before assuming a block entry is effective.

Two related cautions:

- **`dc_tier1_high_credibility` is a classification feed, not a blocklist.** It catalogs high-credibility datacenter ranges — including public DNS resolver IPs (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, …) — and exists to *build* the allowlist and to be subtracted from the other tiers. Never point a firewall block rule at it.
- **`config/never_block.txt` IPs never appear in any block list** (the pipeline subtracts and validates this), so DNS resolution to public resolvers is safe even with every block bundle loaded.

> **100k EDL cap note:** As of Dec 2026, two full lists exceed 100k entries: `residential_proxies_ipv4.txt` (~451k — use `residential_proxies_top100k_ipv4.txt` at ~100k instead) and `dc_tier2_medium_questionable_ipv6.txt` (~133k — use `dc_tier2_medium_questionable_top100k_ipv6.txt` at ≤100k instead). All other IPv4 and IPv6 lists fit under 100k entries; see live counts and EDL badges on the [dashboard](https://error7.github.io/ip-lists/#catalog) or in [`lists/manifest.json`](../lists/manifest.json).

---

## 1. UniFi Network (Home & SMB Gateways)

UniFi gateways support up to **100,000 entries** per IP list, so `block_high_confidence_ipv4.txt` (~35k), `block_strict_perimeter_ipv4.txt` (~54k), `block_perimeter_plus_vpn_ipv4.txt` (~79k), `ultimate_vpn_ipv4.txt` (~28k), `tor_exit_nodes_ipv4.txt` (~780), and `residential_proxies_top100k_ipv4.txt` (~100k) all fit cleanly. Published `.txt` lists omit `/32` and `/128` on single host IPs so they import directly into UniFi.

1. Open **UniFi Network** → **Settings** → **Profiles** → **IP Groups** (or **Security** → **Traffic & Firewall Rules** → **External / Dynamic IP Lists** depending on UniFi OS version).
2. Create a new **IP Address / Subnet List** and point it to:
   - **Recommended Blocklist (~35k):** `https://error7.github.io/ip-lists/lists/block_high_confidence_ipv4.txt`
   - **Strict Perimeter + VPNs (~79k):** `https://error7.github.io/ip-lists/lists/block_perimeter_plus_vpn_ipv4.txt`
   - **IPv6 High-Confidence Block (~1k):** `https://error7.github.io/ip-lists/lists/ipv6/block_high_confidence_ipv6.txt`
   - **Optional (VPNs only, ~28k):** `https://error7.github.io/ip-lists/lists/ultimate_vpn_ipv4.txt`
   - **Optional (Scanners / Log Noise, ~24k):** `https://error7.github.io/ip-lists/lists/internet_scanners_ipv4.txt`
3. Set refresh interval to **3 hours** (or **Daily**).
4. Create two Firewall Rules (**Internet In** → Source = List → **Drop**; **Internet Out** → Destination = List → **Drop**).

---

## 2. Palo Alto Networks (PAN-OS EDL)

- **PA-400 / PA-800 / PA-1400 / VM-Series (50k EDL cap):** Use `block_high_confidence_ipv4.txt` (~35k entries) for combined Tier 3 + Malware + Tor in a single EDL.
- **PA-3400 / PA-5400 / PA-7500 (150k EDL cap):** Use `block_perimeter_plus_vpn_ipv4.txt` (~79k entries), or combine `block_high_confidence_ipv4.txt`, `ultimate_vpn_ipv4.txt`, `bad_bots_ipv4.txt`, and `internet_scanners_ipv4.txt`.

1. Go to **Objects** → **External Dynamic Lists** → **Add**.
2. **Type:** `IP List`
3. **Source:** `https://error7.github.io/ip-lists/lists/block_high_confidence_ipv4.txt`
4. **Certificate Profile:** Select a profile trusting GitHub Pages / GitHub's root CA (Sectigo / DigiCert).
5. **Check for Updates:** `Hourly` or `Every 3 Hours`.
6. Reference the EDL in **Policies** → **Security** (inbound Source = EDL → Deny; outbound Destination = EDL → Deny).
7. For IPv6 policies, add separate EDLs pointing to `https://error7.github.io/ip-lists/lists/ipv6/*_ipv6.txt`.

---

## 3. OPNsense / pfSense (URL Table Aliases & pfBlockerNG)

### OPNsense / pfSense URL Table Aliases

1. Go to **Firewall** → **Aliases** → **Add**.
2. **Type:** `URL Table (IPs)`
3. **Refresh Frequency:** `0.125` days (3 hours) or `1` day.
4. **Content:** Paste IPv4 and IPv6 URLs in **separate** aliases:
   - IPv4 (~54k): `https://error7.github.io/ip-lists/lists/block_strict_perimeter_ipv4.txt`
   - IPv6 (~2.4k): `https://error7.github.io/ip-lists/lists/ipv6/block_strict_perimeter_ipv6.txt`
5. Apply in **Firewall** → **Rules** → **WAN** (Action: `Block`, Source: your alias).

### pfSense pfBlockerNG & Native XML Export

- In **pfBlockerNG** → **IP** → **IPv4** / **IPv6** → **Add**, set **Format:** `Auto`, **State:** `Deny Both`, and point to the URLs above.
- You can also export a native pfSense `<alias>` XML directly from the dashboard's **List Builder**.

---

## 4. FortiGate (External Threat Feeds)

1. Go to **Security Fabric** → **External Connectors** → **Create New** → **IP Address**.
2. **URI of external resource:** `https://error7.github.io/ip-lists/lists/block_high_confidence_ipv4.txt`
3. **Refresh Rate:** `180` minutes (3 hours).
4. Use the Threat Feed object as Source/Destination in Firewall Policies (Action: `DENY`).

---

## 5. nftables / ipset (Linux)

Load a bundle into an ipset and reference it from nftables (works the same for iptables with `xt_set`). Pair with [`scripts/sync_verified.sh`](../scripts/sync_verified.sh) (section 19) to verify SHA-256 checksums before swapping:

```bash
# IPv4 — Strict Perimeter as a hash:net set, swapped atomically
./scripts/sync_verified.sh --out-dir /etc/ip-lists block_strict_perimeter_ipv4.txt
ipset create ip_lists_block4 hash:net -exist
ipset create ip_lists_block4_tmp hash:net -exist
ipset flush ip_lists_block4_tmp
while read -r cidr; do ipset add ip_lists_block4_tmp "$cidr"; done < /etc/ip-lists/block_strict_perimeter_ipv4.txt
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
```

For IPv6, repeat with `hash:net family inet6` and an `ipv6_addr` set, using `ipv6/block_strict_perimeter_ipv6.txt`. Schedule the refresh with cron or a systemd timer every 3 hours; the atomic swap ensures a failed download never empties a live set.

---

## 6. MikroTik RouterOS

RouterOS cannot turn a plain CIDR file into an address-list by itself, so generate a `.rsc` import script via the dashboard's **List Builder** (`MikroTik RouterOS (.rsc)` export format) or on any Linux host, and let the router fetch + import it. Keep each list within your model's memory comfort zone; the `<=50k` bundles are the safe default.

```bash
# On the mirror/host: build an import script that replaces the list atomically
{
  echo '/ip firewall address-list remove [find list=ip_lists_block]'
  awk '{printf "/ip firewall address-list add list=ip_lists_block address=%s\n", $1}' \
    block_high_confidence_ipv4.txt
} > ip-lists-hc4.rsc
```

```routeros
# On the router (schedule every 3h via /system scheduler):
/tool fetch url="https://your-mirror.example/ip-lists-hc4.rsc" mode=https dst-path=ip-lists-hc4.rsc
/import file-name=ip-lists-hc4.rsc

# Drop traffic from the imported address-list:
/ip firewall raw add chain=prerouting src-address-list=ip_lists_block action=drop comment="ErRoR7/ip-lists"
/ipv6 firewall raw add chain=prerouting src-address-list=ip_lists_block_v6 action=drop comment="ErRoR7/ip-lists v6"
```

---

## 7. Fail2ban (with nftables / ipset)

Rather than stuffing tens of thousands of CIDRs into Fail2ban's ban DB, preload them into a dedicated `nftables` set (or `ipset`) every 3 hours alongside Fail2ban using [`scripts/sync_verified.sh`](../scripts/sync_verified.sh):

```bash
./scripts/sync_verified.sh --out-dir /etc/ip-lists \
  --reload-cmd "python3 -c 'import pathlib; ips=\", \".join(pathlib.Path(\"/etc/ip-lists/block_high_confidence_ipv4.txt\").read_text().split()); print(\"flush set inet filter iplists_v4\\nadd element inet filter iplists_v4 { \" + ips + \" }\")' | nft -f -" \
  block_high_confidence_ipv4.txt
```

---

## 8. Cloudflare WAF (Custom Rules + Lists)

Cloudflare **Lists** (Account → Manage Account → Lists) accept bulk CIDR uploads. You can also export ready-to-paste rule expressions using **Cloudflare WAF (expression)** in the dashboard's **List Builder**.

1. Sync a list via the Cloudflare API (replace items on each refresh rather than appending):
   ```bash
   curl -fsSL https://error7.github.io/ip-lists/lists/block_strict_perimeter_ipv4.txt \
     | jq -R -s 'split("\n") | map(select(length > 0) | {ip: ., comment: "ip-lists"})' \
     > cf_block_v4.json
   curl -fsSX PUT "https://api.cloudflare.com/client/v4/accounts/$CF_ACCOUNT_ID/rules/lists/$LIST_ID/items" \
     -H "Authorization: Bearer $CF_API_TOKEN" -H "Content-Type: application/json" \
     --data @cf_block_v4.json
   ```
2. Reference it in a WAF custom rule:
   ```text
   (ip.src in $ip_lists_strict) → Block
   ```
   Or challenge instead of block for `challenge_tag_all_ipv4`:
   ```text
   (ip.src in $ip_lists_challenge) → Managed Challenge
   ```
3. Keep `allow_trusted_all_ipv4` **out** of block rules; if you use it as a skip rule, place block rules **above** it (see [List Precedence](#list-precedence-allow-vs-block)).

Note: Cloudflare's own IP intelligence overlaps the datacenter tiers; the highest-value lists for a Cloudflare-fronted site are `block_strict_perimeter_*`, `bad_bots_*`, and `challenge_tag_all_*`.

---

## 9. AWS WAF v2 (IP Sets)

AWS WAFv2 IPSets hold up to **10,000 CIDRs** per IPSet. Sync smaller lists directly (e.g., `tor_exit_nodes_ipv4.txt`, `dc_tier3_low_reputability.txt`, `ai_bots_ipv4.txt`), or split larger feeds across multiple IPSets on a 3-hour EventBridge/cron schedule:

```bash
IPS=$(curl -fsSL https://error7.github.io/ip-lists/lists/tor_exit_nodes_ipv4.txt \
  | jq -R -s 'split("\n") | map(select(length > 0) | if contains("/") then . else . + "/32" end)')
TOKEN=$(aws wafv2 get-ip-set --name ip-lists-tor-v4 --scope REGIONAL --id <IPSET_ID> --query LockToken --output text)
aws wafv2 update-ip-set \
  --name ip-lists-tor-v4 --scope REGIONAL --id <IPSET_ID> \
  --lock-token "$TOKEN" --addresses "$IPS"
```

---

## 10. Caddy / Traefik

### Caddy v2

Generate a standard `remote_ip` snippet via `scripts/sync_verified.sh` and import it inside your `Caddyfile`:

```bash
./scripts/sync_verified.sh --out-dir /etc/ip-lists \
  --reload-cmd "printf 'remote_ip %s\n' \"$(tr '\n' ' ' < /etc/ip-lists/block_high_confidence_ipv4.txt)\" > /etc/caddy/blocked_ips.caddy && caddy reload --config /etc/caddy/Caddyfile" \
  block_high_confidence_ipv4.txt
```

```caddyfile
@blocked {
    import /etc/caddy/blocked_ips.caddy
}
respond @blocked 403
```

### Traefik

Fetch verified lists with `scripts/sync_verified.sh` and render a dynamic YAML `ipAllowList` / `ipDenyList` middleware file watched by Traefik's file provider.

---

## 11. Suricata

Sync verified lists into `/etc/suricata/ip-lists` and trigger a live rule reload with `suricatasc`:

```bash
./scripts/sync_verified.sh --out-dir /etc/suricata/ip-lists \
  --reload-cmd "suricatasc -c reload-rules" \
  block_high_confidence_ipv4.txt
```

For large sets, prefer Suricata **Datasets** or `iprep` over inline `address-groups` in `suricata.yaml`.

---

## 12. Microsoft Sentinel (KQL — Unified SIEM Enrichment)

Instead of loading every list separately, query [`lists/siem_enrichment_ipv4.csv`](https://error7.github.io/ip-lists/lists/siem_enrichment_ipv4.csv) (or [`siem_enrichment_ipv6.csv`](https://error7.github.io/ip-lists/lists/siem_enrichment_ipv6.csv)) in one lookup:

```kql
let IpIntel = externaldata(cidr:string, category:string, risk:string, recommended_action:string, list_name:string)
    [@"https://error7.github.io/ip-lists/lists/siem_enrichment_ipv4.csv"]
    with (format="csv", ignoreFirstRecord=true);
CommonSecurityLog
| where TimeGenerated > ago(24h)
| evaluate ipv4_lookup(IpIntel, SourceIP, cidr, return_unmatched=false)
| summarize Hits=count() by SourceIP, category, risk, recommended_action, list_name
| order by Hits desc
```

---

## 13. Splunk (SPL — Unified CIDR Lookup)

1. Download `lists/siem_enrichment_ipv4.csv` into `$SPLUNK_HOME/etc/apps/<app>/lookups/ip_lists_enrichment.csv` on a 3-hour cron (or via `scripts/sync_verified.sh`).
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

## 14. Exabeam (New-Scale SIEM / Fusion & Advanced Analytics)

### Option A: Exabeam New-Scale SIEM / Fusion (Context Management)

1. Navigate to **Settings** → **Context Management** → **Add Context Table**.
2. **Table Name:** `ip_lists_enrichment`
3. **Source Type:** **CSV Upload** or **Scheduled Collector / API Sync** pulling:
   - IPv4: `https://error7.github.io/ip-lists/lists/siem_enrichment_ipv4.csv`
   - IPv6 (optional separate table `ip_lists_enrichment_v6`): `https://error7.github.io/ip-lists/lists/siem_enrichment_ipv6.csv`
4. **Key Column:** `cidr` (enable CIDR / IP subnet matching).
5. **Attribute Columns:** `category`, `risk`, `recommended_action`, `list_name`.
6. **Refresh Schedule:** Every **3 hours**.

```text
src_ip IN CONTEXT("ip_lists_enrichment", "cidr", risk IN ("critical", "high"))
| stats count() by src_ip, dst_ip, user
```

### Option B: Exabeam Advanced Analytics (Legacy Context Tables)

1. Sync `siem_enrichment_ipv4.csv` every 3 hours (prefer `scripts/sync_verified.sh` for integrity verification):
   ```bash
   curl -fsSL https://error7.github.io/ip-lists/lists/siem_enrichment_ipv4.csv \
     -o /opt/exabeam/data/context/ip_lists_enrichment.csv
   ```
2. Register the CSV in **Settings** → **Context Tables** → **Custom Context Tables** with Key = `cidr` and Attributes = `category,risk,recommended_action,list_name`.
3. Reference `InContextTable('ip_lists_enrichment', src_ip)` inside custom **Rule Expressions**.

---

## 15. Elastic (Enrich Policy & ES|QL)

Ingest `https://error7.github.io/ip-lists/lists/siem_enrichment_ipv4.csv` (and `siem_enrichment_ipv6.csv` for IPv6) as an Elastic **Enrich Policy** with match type `ip_range` (or via a Logstash CIDR translate filter), refreshed every 3 hours:

```esql
source.ip : * AND ip_intel.risk : ("critical" or "high")
| STATS hits = COUNT(*) BY source.ip, ip_intel.category, ip_intel.recommended_action
```

---

## 16. CrowdStrike Falcon LogScale (Humio)

Load `https://error7.github.io/ip-lists/lists/siem_enrichment_ipv4.csv` as a LogScale lookup file (refresh every 3h) and query with `cidr()` matching:

```text
#event_simpleName=NetworkConnectIP4
| match(file="siem_enrichment_ipv4.csv", field=RemoteAddressIP4, column=cidr, mode=cidr, include=[category, risk, recommended_action, list_name])
| risk = "critical" OR risk = "high"
| groupBy([RemoteAddressIP4, category, risk, recommended_action])
```

---

## 17. IBM QRadar (Reference Set / Reference Table)

Create a Reference Table or Reference Set via the QRadar REST API and bulk-load `siem_enrichment_ipv4.csv` (or individual CIDR lists) every 3 hours:

```bash
# Example: create a Reference Set (for /32 IPs) or use a Reference Table for CIDR keys:
# POST /api/reference_data/sets?name=ip_lists_block_v4&element_type=IP
curl -fsSL https://error7.github.io/ip-lists/lists/siem_enrichment_ipv4.csv -o /tmp/siem_enrichment_ipv4.csv
```

```sql
SELECT sourceip, destinationip, REFERENCETABLE('ip_lists_enrichment', 'category', sourceip) AS category
FROM events
WHERE REFERENCETABLE('ip_lists_enrichment', 'risk', sourceip) IN ('critical', 'high')
LAST 24 HOURS
```

---

## 18. Wazuh (CDB List)

Convert a published list into a Wazuh **CDB list** under `/var/ossec/etc/lists/` for real-time rule matching:

```bash
curl -fsSL https://error7.github.io/ip-lists/lists/tor_exit_nodes_ipv4.txt \
  | sed 's|/32$||; s|$|:tor_exit|' > /var/ossec/etc/lists/ip-lists-tor
chown wazuh:wazuh /var/ossec/etc/lists/ip-lists-tor
/var/ossec/bin/wazuh-analysisd -t && systemctl reload wazuh-manager
```

```xml
<rule id="100501" level="10">
  <if_sid>5710</if_sid>
  <list field="srcip" lookup="address_match_key">etc/lists/ip-lists-tor</list>
  <description>Connection from Tor exit node</description>
</rule>
```

---

## 19. Checksum Verification & Atomic Sync Script

Every automated run publishes SHA-256 checksums in both [`lists/SHA256SUMS.txt`](https://error7.github.io/ip-lists/lists/SHA256SUMS.txt) and [`lists/manifest.json`](https://error7.github.io/ip-lists/lists/manifest.json).

### Manual verification

```bash
curl -fsSLO https://error7.github.io/ip-lists/lists/SHA256SUMS.txt
curl -fsSLO https://error7.github.io/ip-lists/lists/block_high_confidence_ipv4.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
```

### Ready-to-run verified sync script ([`scripts/sync_verified.sh`](../scripts/sync_verified.sh))

Downloads your requested lists and `SHA256SUMS.txt` into a temp directory, verifies every SHA-256 before moving files atomically into `--out-dir`, and runs `--reload-cmd` only after verification succeeds:

```bash
./scripts/sync_verified.sh \
  --out-dir /etc/firewall/ip-lists \
  --reload-cmd "systemctl reload nginx" \
  block_strict_perimeter_ipv4.txt \
  ipv6/block_strict_perimeter_ipv6.txt
```

Supports both `sha256sum` (Linux) and `shasum -a 256` (macOS), plus `--base-url` if you serve from an internal mirror.

---

## 20. SIEM Analyst Pivot Deep-Links

Every interactive view, modal, tab, filter, and tool on the live dashboard supports URL deep-linking (and updates the address bar automatically as you navigate). Clicking any **Copy Link** button copies the exact shareable URL; clicking **`ip-lists`** in the top-left resets back to a clean home URL.

| View / Action | Query / Hash Pattern | Example |
| --- | --- | --- |
| **Single IP / CIDR / domain / ASN** | `?ip=<VALUE>[&res=1]` | `?ip=162.159.192.1` |
| **Bulk lookup** | `?ips=<CSV_TOKENS>[&res=1]` (`≤10` items / `≤150` chars) or `?mode=bulk[&res=1]#z=<b1\|t1>.<BASE64URL>` (auto-compressed) | `?ips=1.1.1.1,8.8.8.8` |
| **CIDR Tool** | `?mode=cidr[&cidr_p=<CIDR>&cidr_split=<0..4>&cidr_a=<CIDR>&cidr_b=<CIDR>][&cidr_col=<CSV_TOKENS>\|#z=<b1\|t1>.<BASE64URL>][&cidr_keep=1]` | `?mode=cidr&cidr_p=198.51.100.0/24&cidr_split=2` |
| **Diff Tool** | `?mode=diff(&diff_a=<FAM:KEY>\|&diff_raw=<CSV_TOKENS>\|#z=<b1\|t1>.<BASE64URL>)&diff_b=<FAM:KEY>[&diff_sha=<40HEX>][&diff_tab=overlap\|onlyA\|onlyB]` | `?mode=diff&diff_a=ipv6:dc_tier2_medium_questionable_ipv6&diff_b=ipv6:dc_tier2_medium_questionable_top100k_ipv6&diff_tab=onlyA` |
| **Custom List Builder** | `?family=ipv4\|ipv6&lists=<KEYS>[&intersect=<KEYS>][&excl=<CIDRS_OR_KEYS>][&min_prefix=<N>][&max_prefix=<N>][&limit=<N>][&limit_sort=asc\|broadest][&name=<SET>][&fmt=<FMT>][&bare=0\|1]#builder` | `?family=ipv4&lists=ultimate_vpn_ipv4&intersect=country:US&excl=vpn:airvpn&fmt=nftables#builder` |
| **Feed Catalog state** | `?tab=ipv4\|ipv6\|siem\|changes[&filter=all\|bad\|warn\|good\|changed\|edl50k\|edl100k][&q=<TERM>][&sort=<COL>&dir=asc\|desc]#catalog` | `?tab=ipv6&filter=warn&q=tier&sort=entries&dir=desc#catalog` |
| **Device & SIEM Setup tab** | `?setup=<PLATFORM>#integrations` | `?setup=fail2ban#integrations` |
| **List Details modal** | `?list=<KEY>` | `?list=ultimate_vpn_ipv4` |
| **Browse CIDRs modal + filter** | `?list=<KEY>&mtab=cidrs[&mq=<FILTER>]` | `?list=tor_exit_nodes_ipv4&mtab=cidrs&mq=/32` |
| **Run History modal** | `?history=<KEY>` | `?history=dc_tier2_medium_questionable_ipv6` |
| **List Analysis modal** | `?analysis=<KEY>` (or `?res_analysis=1` for full Residential Proxies) | `?analysis=ultimate_vpn_ipv4` |
| **VPN Recall History modal** | `?vpn_history=ipv4\|ipv6` | `?vpn_history=ipv6` |
| **Scorecard Detail modal** | `?scorecard=overblock\|recall\|bloat\|bogons\|exclusivity\|breakers\|tier1_guard\|critical_domains\|source_anomalies\|missing\|overlaps\|overrides\|dead_probes` | `?scorecard=exclusivity` |
| **VPN Provider Probe modal** | `?vpn=<PROVIDER>[&vlist=ultimate_vpn_ipv4\|ultimate_vpn_ipv6]` | `?vpn=Mullvad&vlist=ultimate_vpn_ipv6` |
| **Datacenter Tier modal** | `?dc=<TIER_KEY>[&provider=<NAME>]` | `?dc=dc_tier3_low_reputability_ipv6` |
| **Cross-List Enrichment Search** | `?enrich=<QUERY>` | `?enrich=AS9009` |
| **ASN Lookup modal** | `?asn=<AS_NUMBER>` | `?asn=AS13335` |
| **Selected Builder Sources modal** | `?family=<FAM>&lists=<KEYS>&modal=sources#builder` | `?family=ipv4&lists=tor_exit_nodes_ipv4,ai_bots_ipv4&modal=sources#builder` |
| **Country & VPN Analysis modals** | `?country=<CC>` · `?country_analysis=<CC>` · `?countries_analysis=1` · `?vpn_analysis=<PROVIDER>` · `?modal=vpn-hosts` · `?modal=api` | `?country_analysis=US` |
| **Keyboard Shortcuts modal** | `?modal=shortcuts` | `?modal=shortcuts` |
| **Section anchors** | `#lookup`, `#builder`, `#catalog`, `#scorecard`, `#sources` (auto-expands source health), `#integrations` (aliases `#setup`) | `https://error7.github.io/ip-lists/#sources` |

Base URL: `https://error7.github.io/ip-lists/`. Add `&res=1` on `?ip=` / `?ips=` lookups to include the full 24h Residential Proxies list.

---

## 21. Consumption Guidance (All Platforms)

- **Refresh cadence:** The pipeline rebuilds every **3 hours** (`01:00, 04:00, 07:00, 10:00, 13:00, 16:00, 19:00, 22:00 UTC` — Residential Proxies upstream feeds refresh once daily whenever ≥20h old, with exclusions re-applied on every 3h run so `exclusivity` stays at `0` overlap). Match your polling interval to 3h.
- **Which URL to use:** GitHub Pages (`https://error7.github.io/ip-lists/lists/…`) is CDN-backed and preferred for fleets. `raw.githubusercontent.com` serves identical bytes but has a 5-minute cache and per-IP rate limits.
- **Immutable pinned URLs:** For change-controlled environments, click **Copy Pinned SHA URL** in any list detail modal on the dashboard (or see [`docs/MANIFEST_SCHEMA.md`](MANIFEST_SCHEMA.md#pinning-a-list-version-immutable-urls)).
- **Caching:** Responses carry standard HTTP cache headers — honor `If-Modified-Since` / `ETag`. A `304` between pipeline runs is expected.
- **Change notifications:** Subscribe to the Atom feed (`https://error7.github.io/ip-lists/lists/feed.xml`) or watch [`CHANGELOG.md`](../CHANGELOG.md) to see changed lists and bounded sample CIDR diffs from each refresh.
- **Fail-safe:** Always load into a staging set/table and swap atomically so a failed download never empties a live blocklist.

---

## 22. Enrichment Sidecar (ASN / Org / Country Joins)

For alert triage you often want to know *whose* range fired, not just which list matched. A weekly GitHub Release tagged `enrichment-YYYY-Www` publishes `ip-enrichment.csv.gz` — one row per unique CIDR across all lists with `cidr, family, asn, org, country, lists, vpn_provider` (~820k rows).

- Download from the [releases page](https://github.com/ErRoR7/ip-lists/releases?q=enrichment-).
- Join event IPs against `cidr` with a longest-prefix match to attach origin ASN, org, **registered** (registry) country (not user location — see [`README.md`](../README.md#ip-enrichment-asn--org--country)), list memberships, and VPN provider where build provenance exists.
- For quick reporting without a join, use each list's `enrichment` aggregates in [`lists/manifest.json`](../lists/manifest.json) or the dashboard's **Search ASNs / Countries** modal.

---

## 23. Country Geo-Blocking & Geo-Fencing

Every ISO-2 country code has collapsed, bogon-stripped IPv4 and IPv6 CIDR files generated from DB-IP Lite (CC BY 4.0) at:

- `https://error7.github.io/ip-lists/lists/countries/<cc>_ipv4.txt` (lowercase `<cc>`, e.g. `us_ipv4.txt`, `de_ipv4.txt`)
- `https://error7.github.io/ip-lists/lists/countries/<cc>_ipv6.txt`
- Discovery manifest: `https://error7.github.io/ip-lists/lists/countries/index.json`

### UniFi / OPNsense / Palo Alto / FortiGate / pfSense
Paste `https://error7.github.io/ip-lists/lists/countries/<cc>_ipv4.txt` directly as an External Dynamic List / URL Table Alias, or combine multiple countries (e.g., `US + CA + GB` allowlist or `CN + RU` blocklist) in the dashboard **List Builder → Countries** and export in your platform's native format.

### Linux `nftables` (atomic country block set)
```bash
curl -fsSL https://error7.github.io/ip-lists/lists/countries/cn_ipv4.txt -o /tmp/cn_v4.txt
{
  echo "flush set inet filter geo_block_v4"
  echo -n "add element inet filter geo_block_v4 { "
  paste -sd, /tmp/cn_v4.txt
  echo " }"
} | sudo nft -f -
```

### nginx (`geo` allow/deny)
```bash
curl -fsSL https://error7.github.io/ip-lists/lists/countries/us_ipv4.txt \
  | awk '{print "allow " $1 ";"}' > /etc/nginx/conf.d/geo_allow_us.conf
nginx -t && systemctl reload nginx
```

---

## 24. MaxMind `.mmdb` Binary Database

Weekly releases (`enrichment-YYYY-Www`) publish `ip-lists.mmdb` alongside `ip-lists.mmdb.sha256` and a Cosign bundle (`ip-lists.mmdb.sigstore.json`). The dual-stack MMDB v2.0 database encodes published threat/VPN/datacenter/bot lists, per-provider VPN attribution, and country CIDRs for sub-microsecond local lookups.

### Python (`maxminddb` or built-in CLI)
```python
import maxminddb

with maxminddb.open_database("ip-lists.mmdb") as reader:
    rec = reader.get("185.159.157.1")
    # {'country': 'CH', 'lists': ['ultimate_vpn_ipv4'], 'posture': 'challenge', 'vpn_providers': ['Proton VPN']}
```

### nginx (`ngx_http_geoip2_module`)
```nginx
geoip2 /etc/nginx/ip-lists.mmdb {
    auto_reload 1h;
    $iplists_posture posture;
    $iplists_country country;
}
```

---

## 25. Supply-Chain Verification (Sigstore Cosign & Build Provenance)

Every automated refresh signs `lists/SHA256SUMS.txt` using keyless GitHub OIDC Cosign (`lists/SHA256SUMS.txt.sigstore.json`) and publishes GitHub Build Provenance Attestations.

```bash
# 1. Verify the Cosign signature bundle on SHA256SUMS.txt
cosign verify-blob \
  --bundle lists/SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/ErRoR7/ip-lists/\.github/workflows/update-lists\.yml@refs/heads/main$" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  lists/SHA256SUMS.txt

# 2. Verify every downloaded list file against SHA256SUMS.txt
(cd lists && sha256sum -c --quiet SHA256SUMS.txt)
```

---

## 26. Lightweight Lookup CLI & Cloudflare Worker API

- **Zero-dependency Python CLI** ([`tools/iplists_cli.py`](../tools/iplists_cli.py)):
  ```bash
  python3 tools/iplists_cli.py lookup 185.159.157.1 --json
  python3 tools/iplists_cli.py lookup 185.159.157.1 --mmdb dist/ip-lists.mmdb
  python3 tools/iplists_cli.py bulk 1.1.1.1 185.159.157.1 --vpn --json
  python3 tools/iplists_cli.py custom --lists ultimate_vpn_ipv4 --intersect country:US --fmt mikrotik --name us_vpn
  python3 tools/iplists_cli.py vpn mullvad --family ipv4
  python3 tools/iplists_cli.py country US --family ipv4
  python3 tools/iplists_cli.py verify --root .
  ```
- **Live Cloudflare Worker Lookup & Dynamic Custom List API** ([`cloudflare/lookup-api/README.md`](../cloudflare/lookup-api/README.md)):
  - Base URL: `https://ip-lists-lookup-api.error7.workers.dev` (upstream-cached on `*.workers.dev`; edge-cached 15 min on custom domains; supports `ETag`, weak `If-None-Match` `304`, and `HEAD`).
  - **IP Lookup (single & bulk):** `GET /v1/lookup/:ip[?res=1]` and `GET`/`POST /v1/lookup/bulk` (up to 100 IPs, optional `vpn: true` and `res: true`).
  - **Dynamic Auto-Updating Custom Lists (no GitHub file needed):** `GET /v1/custom?family=ipv4|ipv6&lists=<KEYS>&intersect=<KEYS>&excl=<CIDRS_OR_KEYS>&min_prefix=<N>&max_prefix=<N>&limit=<N>&limit_sort=asc|broadest&stats=1&fmt=<FMT>&bare=1|0&posture=block|allow&name=<SET>` — supports published lists, `country:CC`, `vpn:slug`, and RIPEstat `asn:NNNNN`, returning `X-IP-Lists-Count`, `X-IP-Lists-Unique-IPs`, and `X-IP-Lists-Broadest-Prefix` headers across all 13 export formats.
  - **VPN & Country Endpoints:** `GET /v1/vpn`, `GET /v1/vpn/:slug?family=ipv4|ipv6`, `GET /v1/country`, `GET /v1/country/:cc?family=ipv4|ipv6`.
  ```bash
  curl -s https://ip-lists-lookup-api.error7.workers.dev/v1/lookup/23.130.104.129
  curl -s -X POST https://ip-lists-lookup-api.error7.workers.dev/v1/lookup/bulk -H "Content-Type: application/json" -d '{"ips":["1.1.1.1","23.130.104.129"],"vpn":true}'
  curl -fsSL "https://ip-lists-lookup-api.error7.workers.dev/v1/custom?family=ipv4&lists=ultimate_vpn_ipv4&intersect=country:US&excl=vpn:airvpn&stats=1"
  ```
