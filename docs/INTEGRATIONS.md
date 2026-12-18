# Firewall, Router & SIEM Integration Guide

All lists are plain-text CIDRs (1 entry per line, no comments, no blank lines, 0% overlap/bloat) served directly from GitHub `main`.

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

Instead of loading 14 separate files, query [`lists/siem_enrichment_ipv4.csv`](https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists/siem_enrichment_ipv4.csv) in one lookup:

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

## 9. SIEM Analyst Pivot Deep-Link (Exabeam / Sentinel / Splunk)

Configure a custom drill-down / external lookup URL in your SIEM to open any IP or CIDR directly in the live lookup tool:

- **Standard lookup (fast):** `https://error7.github.io/ip-lists/?ip=<IP_OR_CIDR>#lookup`
- **Include full 24h Residential Proxies:** `https://error7.github.io/ip-lists/?ip=<IP_OR_CIDR>&res=1#lookup`

Example: `https://error7.github.io/ip-lists/?ip=162.159.192.1#lookup`
