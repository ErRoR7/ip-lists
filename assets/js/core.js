const PAGES_BASE = "https://error7.github.io/ip-lists/lists";
const API_BASE = "https://ip-lists-lookup-api.error7.workers.dev";
// JS-driven scrolling honors the same reduced-motion preference the CSS
// media query applies to transitions and animations.
const REDUCED_MOTION = window.matchMedia("(prefers-reduced-motion: reduce)");
function scrollBehavior() { return REDUCED_MOTION.matches ? "auto" : "smooth"; }
const RAW_BASE = "https://raw.githubusercontent.com/ErRoR7/ip-lists/main/lists";
const ENRICHED_RAW_BASE = "https://raw.githubusercontent.com/ErRoR7/ip-lists/enrichment-data/enriched";
let ENRICHED_INDEX_CACHE = null;

// posture: "bad" (Red = Block), "warn" (Amber = Challenge/Tag), "good" (Green = Allow / Do Not Block)
const META_INFO = {
  // IPv4 Bundles
  block_high_confidence_ipv4:       { label: "High-Confidence Block", posture: "bad",  tag: "BLOCK",     kind: "bundle", action: "Block on sight — Tier 3 + Unannounced + Malware + Tor (≤50k EDL)" },
  block_strict_perimeter_ipv4:      { label: "Strict Perimeter",      posture: "bad",  tag: "BLOCK",     kind: "bundle", action: "Block on sight — Tier 3 + Unannounced + Malware + Tor + Bad Bots" },
  block_perimeter_plus_vpn_ipv4:    { label: "Perimeter + VPNs", posture: "bad",  tag: "BLOCK",     kind: "bundle", action: "Strict Perimeter + VPNs" },
  block_perimeter_plus_scanners_ipv4:{ label: "Perimeter + Scanners", posture: "bad",  tag: "BLOCK",     kind: "bundle", action: "Strict Perimeter + Shodan/Censys/Mass Scanners" },
  challenge_tag_all_ipv4:           { label: "Challenge / Tag Tier",  posture: "warn", tag: "CHALLENGE", kind: "bundle", action: "WAF challenge / SIEM tag — VPNs + Tier 2 VPS + Scanners + Private Relay + AI Bots" },
  allow_trusted_all_ipv4:           { label: "Trusted Allowlist",     posture: "good", tag: "ALLOW",     kind: "bundle", action: "Do not block — Tier 1 Cloud/CDNs + Good Bots" },
  // IPv4 Base
  malware_threats_ipv4:             { label: "Malware & Active Threats",      posture: "bad",  tag: "BLOCK",     kind: "base", action: "Block on sight (ET, DShield, CINS, Blocklist.de, IPsum L3+)" },
  malware_consensus_ipv4:           { label: "Malware Consensus (2+ Feeds)",  posture: "bad",  tag: "BLOCK",     kind: "base", action: "Ultra-low-FP blocklist — IPs corroborated by ≥2 independent threat feeds" },
  dc_tier3_low_reputability:        { label: "Datacenter Tier 3 (High-Risk)", posture: "bad",  tag: "BLOCK",     kind: "base", action: "Block on sight — announced high-risk netblocks (Spamhaus DROP v4 + DShield + ET Block)" },
  unannounced_ranges_ipv4:          { label: "Unannounced Ranges",            posture: "bad",  tag: "BLOCK",     kind: "base", action: "Block on sight — unrouted/no-ASN netblocks split from Tier 3 (DB-IP Lite)" },
  tor_exit_nodes_ipv4:              { label: "Tor Exit Nodes",                posture: "bad",  tag: "BLOCK",     kind: "base", action: "Block or challenge (Tor Project + TorDNSEL + SecOps)" },
  bad_bots_ipv4:                    { label: "Known Bad Bots & Scrapers",     posture: "bad",  tag: "BLOCK",     kind: "base", action: "Inbound block / WAF challenge (FireHOL, StopForumSpam, CleanTalk, Avastel)" },
  ultimate_vpn_ipv4:                { label: "VPNs",                     posture: "warn", tag: "CHALLENGE", kind: "base", action: "Block or step-up (23+ providers aggregated + Live APIs; 0 cloud collateral)" },
  dc_tier2_medium_questionable:     { label: "Datacenter Tier 2 (VPS/Host)",  posture: "warn", tag: "CHALLENGE", kind: "base", action: "WAF challenge / inbound candidate (0% overlap with VPN/Good Bots)" },
  internet_scanners_ipv4:           { label: "Internet-Wide Scanners",        posture: "warn", tag: "TAG",       kind: "base", action: "Log-noise reduction / SIEM tagging (Shodan, Censys, Shadowserver, etc.)" },
  icloud_private_relay_ipv4:        { label: "Apple iCloud Private Relay",    posture: "warn", tag: "TAG",       kind: "base", action: "WAF step-up / SIEM tagging only (official Apple egress CSV)" },
  cloudflare_warp_egress_ipv4:      { label: "Cloudflare WARP Egress",        posture: "warn", tag: "TAG",       kind: "base", action: "Optional challenge/tag — CF geofeed minus CF CDN & Apple Private Relay (also includes Zero Trust/Gateway)" },
  ai_bots_ipv4:                     { label: "AI Bots & Crawlers",            posture: "warn", tag: "GOVERN",    kind: "base", action: "Allow or rate-limit independently (OpenAI, Anthropic, Perplexity, Mistral)" },
  residential_proxies_top100k_ipv4: { label: "Residential Proxies (Top 100k)",posture: "warn", tag: "CHALLENGE", kind: "base", action: "Short-TTL CAPTCHA / friction (fits 100k UniFi/EDL cap)" },
  residential_proxies_ipv4:         { label: "Residential Proxies (Full 24h)",posture: "warn", tag: "TAG",       kind: "base", action: "Short-TTL SIEM scoring / friction (>100k entries)" },
  dc_tier1_high_credibility:        { label: "Datacenter Tier 1 (Cloud/CDN)", posture: "good", tag: "ALLOW",     kind: "base", action: "Do not block — AWS, Azure, GCP, OCI, Cloudflare, Fastly, Akamai, GitHub, Apple, DNS" },
  good_bots_ipv4:                   { label: "Good Bots (Search & Uptime)",   posture: "good", tag: "ALLOW",     kind: "base", action: "Allowlist / WAF bypass (Googlebot, Bingbot, Applebot, DuckDuckBot, Ahrefs, UptimeRobot)" },
  // IPv6 Bundles
  block_high_confidence_ipv6:       { label: "High-Confidence Block v6",      posture: "bad",  tag: "BLOCK",     kind: "bundle", action: "Block on sight — Tier 3 + Unannounced + Malware + Tor (IPv6)" },
  block_strict_perimeter_ipv6:      { label: "Strict Perimeter v6",         posture: "bad",  tag: "BLOCK",     kind: "bundle", action: "Block on sight — Tier 3 + Unannounced + Malware + Tor + Bad Bots (IPv6)" },
  block_perimeter_plus_vpn_ipv6:    { label: "Perimeter + VPNs v6",      posture: "bad",  tag: "BLOCK",     kind: "bundle", action: "Tier 3 + Unannounced + Malware + Tor + Bad Bots + VPNs (IPv6)" },
  block_perimeter_plus_scanners_ipv6:{ label: "Perimeter + Scanners\u00a0v6",      posture: "bad",  tag: "BLOCK",     kind: "bundle", action: "Tier 3 + Unannounced + Malware + Tor + Bad Bots + Scanners (IPv6)" },
  challenge_tag_all_ipv6:           { label: "Challenge / Tag Tier v6",       posture: "warn", tag: "CHALLENGE", kind: "bundle", action: "WAF challenge / SIEM tag — VPNs + Tier 2 VPS + Scanners + Private Relay + AI Bots (IPv6)" },
  allow_trusted_all_ipv6:           { label: "Trusted Allowlist v6",          posture: "good", tag: "ALLOW",     kind: "bundle", action: "Do not block — Tier 1 + Good Bots (IPv6)" },
  // IPv6 Base
  malware_threats_ipv6:             { label: "Malware & Active Threats (v6)", posture: "bad",  tag: "BLOCK",     kind: "base", action: "Block on sight (Blocklist.de IPv6)" },
  dc_tier3_low_reputability_ipv6:   { label: "Datacenter Tier 3 (v6)",        posture: "bad",  tag: "BLOCK",     kind: "base", action: "Block on sight — announced Spamhaus DROP v6 netblocks" },
  unannounced_ranges_ipv6:          { label: "Unannounced Ranges (v6)",       posture: "bad",  tag: "BLOCK",     kind: "base", action: "Block on sight — unrouted/no-ASN IPv6 netblocks split from Tier 3 v6 (DB-IP Lite)" },
  tor_exit_nodes_ipv6:              { label: "Tor Exit Nodes (v6)",           posture: "bad",  tag: "BLOCK",     kind: "base", action: "Block or challenge (SecOps IPv6 Tor exits)" },
  bad_bots_ipv6:                    { label: "Known Bad Bots (v6)",         posture: "bad",  tag: "BLOCK",     kind: "base", action: "Inbound block / WAF challenge (StopForumSpam IPv6, 7-day)" },
  ai_bots_ipv6:                     { label: "AI Bots & Crawlers (v6)",     posture: "warn", tag: "GOVERN",    kind: "base", action: "Allow or rate-limit independently (CCBot IPv6 live; others polled automatically)" },
  ultimate_vpn_ipv6:                { label: "VPNs (v6)",                posture: "warn", tag: "CHALLENGE", kind: "base", action: "Block or step-up (X4BNet + 12 live IPv6 VPN providers)" },
  dc_tier2_medium_questionable_ipv6:{ label: "Datacenter Tier 2 (v6)",        posture: "warn", tag: "CHALLENGE", kind: "base", action: "WAF challenge / inbound candidate (X4BNet Datacenter v6, >100k)" },
  dc_tier2_medium_questionable_top100k_ipv6:{ label: "Datacenter Tier 2 (v6, Top 100k)", posture: "warn", tag: "CHALLENGE", kind: "base", action: "EDL-safe broadest ≤100k subset of Tier 2 IPv6 (fits UniFi/EDL caps)" },
  internet_scanners_ipv6:           { label: "Internet-Wide Scanners (v6)",   posture: "warn", tag: "TAG",       kind: "base", action: "Log-noise reduction / SIEM tagging (OpenFilters IPv6)" },
  icloud_private_relay_ipv6:        { label: "Apple iCloud Private Relay (v6)",posture: "warn",tag: "TAG",       kind: "base", action: "WAF step-up / SIEM tagging only (official Apple CSV)" },
  cloudflare_warp_egress_ipv6:      { label: "Cloudflare WARP Egress (v6)",   posture: "warn", tag: "TAG",       kind: "base", action: "Optional challenge/tag — CF geofeed minus CF CDN & Apple Private Relay (IPv6)" },
  dc_tier1_high_credibility_ipv6:   { label: "Datacenter Tier 1 (v6)",        posture: "good", tag: "ALLOW",     kind: "base", action: "Do not block — AWS, GCP, OCI, Cloudflare, Fastly, Akamai, GitHub, Apple, DNS" },
  good_bots_ipv6:                   { label: "Good Bots (v6)",                posture: "good", tag: "ALLOW",     kind: "base", action: "Allowlist / WAF bypass (Googlebot, UptimeRobot IPv6)" },
};

const PRESET_BUNDLES = {
  ipv4: [
    { key: "block_high_confidence_ipv4",       title: "High-Confidence Block", posture: "bad",  desc: "Tier 3, Unannounced, Malware & Tor", members: ["dc_tier3_low_reputability", "unannounced_ranges_ipv4", "malware_threats_ipv4", "tor_exit_nodes_ipv4"] },
    { key: "block_strict_perimeter_ipv4",      title: "Strict Perimeter",      posture: "bad",  desc: "High-Confidence + Bad Bots",           members: ["dc_tier3_low_reputability", "unannounced_ranges_ipv4", "malware_threats_ipv4", "tor_exit_nodes_ipv4", "bad_bots_ipv4"] },
    { key: "block_perimeter_plus_vpn_ipv4",    title: "Perimeter + VPNs",      posture: "bad",  desc: "Strict Perimeter + VPNs",              members: ["dc_tier3_low_reputability", "unannounced_ranges_ipv4", "malware_threats_ipv4", "tor_exit_nodes_ipv4", "bad_bots_ipv4", "ultimate_vpn_ipv4"] },
    { key: "block_perimeter_plus_scanners_ipv4",title: "Perimeter + Scanners", posture: "bad",  desc: "Strict Perimeter + Mass Scanners",     members: ["dc_tier3_low_reputability", "unannounced_ranges_ipv4", "malware_threats_ipv4", "tor_exit_nodes_ipv4", "bad_bots_ipv4", "internet_scanners_ipv4"] },
    { key: "challenge_tag_all_ipv4",           title: "Challenge / Tag Tier",  posture: "warn", desc: "VPNs, Tier 2, Scanners, Relay & AI", members: ["ultimate_vpn_ipv4", "dc_tier2_medium_questionable", "internet_scanners_ipv4", "icloud_private_relay_ipv4", "ai_bots_ipv4"] },
    { key: "allow_trusted_all_ipv4",           title: "Trusted Allowlist",     posture: "good", desc: "Tier 1 Cloud/CDNs + Good Bots",     members: ["dc_tier1_high_credibility", "good_bots_ipv4"] },
  ],
  ipv6: [
    { key: "block_high_confidence_ipv6",       title: "High-Confidence v6",    posture: "bad",  desc: "Tier 3, Unannounced, Malware & Tor", members: ["dc_tier3_low_reputability_ipv6", "unannounced_ranges_ipv6", "malware_threats_ipv6", "tor_exit_nodes_ipv6"] },
    { key: "block_strict_perimeter_ipv6",      title: "Strict Perimeter v6", posture: "bad",  desc: "High-Confidence + Bad Bots",           members: ["dc_tier3_low_reputability_ipv6", "unannounced_ranges_ipv6", "malware_threats_ipv6", "tor_exit_nodes_ipv6", "bad_bots_ipv6"] },
    { key: "block_perimeter_plus_vpn_ipv6",    title: "Perimeter + VPNs v6",   posture: "bad",  desc: "Strict Perimeter + VPNs",              members: ["dc_tier3_low_reputability_ipv6", "unannounced_ranges_ipv6", "malware_threats_ipv6", "tor_exit_nodes_ipv6", "bad_bots_ipv6", "ultimate_vpn_ipv6"] },
    { key: "block_perimeter_plus_scanners_ipv6",title: "Perimeter + Scanners\u00a0v6",posture:"bad", desc: "Strict Perimeter + Scanners",          members: ["dc_tier3_low_reputability_ipv6", "unannounced_ranges_ipv6", "malware_threats_ipv6", "tor_exit_nodes_ipv6", "bad_bots_ipv6", "internet_scanners_ipv6"] },
    { key: "challenge_tag_all_ipv6",           title: "Challenge / Tag v6",    posture: "warn", desc: "VPNs, Tier 2, Scanners, Relay & AI",   members: ["ultimate_vpn_ipv6", "dc_tier2_medium_questionable_ipv6", "internet_scanners_ipv6", "icloud_private_relay_ipv6", "ai_bots_ipv6"] },
    { key: "allow_trusted_all_ipv6",           title: "Trusted Allowlist v6",  posture: "good", desc: "Tier 1 Cloud/CDNs + Good Bots",        members: ["dc_tier1_high_credibility_ipv6", "good_bots_ipv6"] },
  ],
};

const hasOwn = (obj, key) => Boolean(obj && Object.prototype.hasOwnProperty.call(obj, key));

// Authoritative mapping of each base list -> upstream source names in manifest.json
const LIST_SOURCE_MAP = {
  // IPv4 base lists
  dc_tier1_high_credibility: [
    "jhassine_datacenters", "AWS_official", "Azure_official", "Google_services", "Google_GCP",
    "Oracle_OCI", "Cloudflare_CDN", "Fastly_CDN", "GitHub_official",
    "Atlassian_Cloud", "Microsoft_365",
  ],
  dc_tier2_medium_questionable: [
    "X4BNet_datacenter",
  ],
  dc_tier3_low_reputability: [
    "Spamhaus_DROP_v4", "SANS_DShield_Top20", "ET_Firewall_Block_IPs",
  ],
  unannounced_ranges_ipv4: [
    "Spamhaus_DROP_v4", "ET_Firewall_Block_IPs",
  ],
  ultimate_vpn_ipv4: [
    "X4BNet_vpn", "az0_vpn_ip", "Gluetun_23_VPNs",
    "Live_NordVPN", "Live_Mullvad", "Live_PIA", "Live_IVPN", "Live_AirVPN", "Live_Surfshark", "Live_HideMe", "Live_OVPN",
    "Live_AzireVPN", "Live_FrootVPN", "Live_Xeovo", "Live_CryptoStorm", "Live_VPNTunnel",
    "Live_RiseupVPN", "Live_NymVPN", "Live_Windscribe", "Live_ProtonVPN",
    "Live_CyberGhost", "Live_PureVPN", "Live_ExpressVPN", "Live_TunnelBear",
    "Live_Surfshark_ASN", "Live_VPNGate", "Probe_Learned",
  ],
  tor_exit_nodes_ipv4: [
    "TorProject_bulkexitlist", "TorProject_exit_addresses", "SecOps_tor_exit_nodes",
  ],
  malware_threats_ipv4: [
    "ET_Compromised", "CINS_Army", "Blocklist.de",
    "GreenSnow", "Binary Defense", "IPsum_Level3+", "abuse.ch_Feodo", "BruteForceBlocker",
    "Turris_Sentinel", "Botvrij_IP_dst",
  ],
  malware_consensus_ipv4: [
    "ET_Compromised", "CINS_Army", "Blocklist.de",
    "GreenSnow", "Binary Defense", "IPsum_Level3+", "abuse.ch_Feodo", "BruteForceBlocker",
    "Turris_Sentinel", "Botvrij_IP_dst",
  ],
  bad_bots_ipv4: [
    "FireHOL_webserver", "FireHOL_abusers_1d", "StopForumSpam_7d",
    "BotScout_7d", "CleanTalk_7d", "Avastel_5d_bots",
  ],
  internet_scanners_ipv4: [
    "OpenFilters_internet_scanners",
  ],
  icloud_private_relay_ipv4: [
    "Apple_iCloud_Private_Relay",
  ],
  cloudflare_warp_egress_ipv4: [
    "Cloudflare_Geofeed_WARP",
  ],
  good_bots_ipv4: [
    "Googlebot", "Google_Special", "Google_UTF", "Google_UTF_Google", "Bingbot",
    "Applebot", "DuckDuckBot", "Ahrefs", "Stripe_Webhooks", "UptimeRobot",
  ],
  ai_bots_ipv4: [
    "OpenAI_GPTBot", "OpenAI_SearchBot", "OpenAI_ChatGPT", "OpenAI_AdsBot",
    "Anthropic_ClaudeBot", "Anthropic_ClaudeAgent", "PerplexityBot", "Perplexity_User",
    "Mistral_AI", "MistralAI_Index", "Google_Agent", "CommonCrawl_CCBot",
  ],
  residential_proxies_ipv4: [
    "Avastel_1day_proxy_bots", "Monosans_hourly_proxies", "IPLocate_30m_proxies", "Proxifly_5m_proxies",
  ],
  residential_proxies_top100k_ipv4: [
    "Avastel_1day_proxy_bots", "Monosans_hourly_proxies", "IPLocate_30m_proxies", "Proxifly_5m_proxies",
  ],
  // IPv6 base lists
  dc_tier1_high_credibility_ipv6: [
    "AWS_official_v6", "Azure_official_v6", "Google_services_v6", "Google_GCP_v6", "Oracle_OCI_v6", "Akamai_v6",
    "Cloudflare_CDN_v6", "Fastly_CDN_v6", "GitHub_official_v6",
    "Atlassian_Cloud_v6", "Microsoft_365_v6",
  ],
  dc_tier2_medium_questionable_ipv6: ["X4BNet_datacenter_v6"],
  dc_tier2_medium_questionable_top100k_ipv6: ["X4BNet_datacenter_v6"],
  dc_tier3_low_reputability_ipv6: ["Spamhaus_DROP_v6"],
  unannounced_ranges_ipv6: ["Spamhaus_DROP_v6"],
  ultimate_vpn_ipv6: [
    "X4BNet_vpn_v6", "Live_Mullvad_v6", "Live_AirVPN_v6",
    "Live_ProtonVPN_v6", "Live_ProtonVPN_DNS_v6", "Live_HideMe_v6", "Live_AzireVPN_v6",
    "Live_FrootVPN_v6", "Live_Xeovo_v6", "Live_CryptoStorm_v6",
    "Live_VPNTunnel_v6", "Live_Surfshark_v6", "Live_NordVPN_v6", "Live_PureVPN_v6",
    "Live_NymVPN_v6", "Probe_Learned_v6",
  ],
  tor_exit_nodes_ipv6: ["TorProject_Onionoo_v6", "SecOps_tor_exit_nodes_v6"],
  malware_threats_ipv6: ["Blocklist.de_v6", "Turris_Sentinel_v6"],
  bad_bots_ipv6: ["StopForumSpam_7d_v6"],
  internet_scanners_ipv6: ["OpenFilters_scanners_v6"],
  icloud_private_relay_ipv6: ["Apple_iCloud_Private_Relay_v6"],
  cloudflare_warp_egress_ipv6: ["Cloudflare_Geofeed_WARP_v6"],
  good_bots_ipv6: [
    "Googlebot_v6", "Google_Special_v6", "Google_UTF_v6", "Google_UTF_Google_v6",
    "Bingbot_v6", "Applebot_v6", "Ahrefs_v6", "UptimeRobot_v6",
  ],
  ai_bots_ipv6: [
    "OpenAI_GPTBot_v6", "OpenAI_SearchBot_v6", "OpenAI_ChatGPT_v6", "OpenAI_AdsBot_v6",
    "Anthropic_ClaudeBot_v6", "PerplexityBot_v6", "Perplexity_User_v6",
    "Mistral_AI_v6", "MistralAI_Index_v6", "Google_Agent_v6", "CommonCrawl_CCBot_v6",
  ],
};

// Built-in curated ranges not emitted as upstream fetch entries
const BUILTIN_LIST_SOURCES = {
  dc_tier1_high_credibility: [
    { name: "Akamai_Core_Ranges", builtin: true, note: "Curated Akamai core CDN prefixes" },
    { name: "Core_DNS_&_Apple_Core", builtin: true, note: "1.1.1.1, 8.8.8.8, 9.9.9.9, OpenDNS, Apple 17/8" },
  ],
  dc_tier1_high_credibility_ipv6: [
    { name: "Core_DNS_v6_&_Apple", builtin: true, note: "Cloudflare/Google/Quad9/OpenDNS IPv6 & Apple" },
  ],
  unannounced_ranges_ipv4: [
    { name: "DB-IP_Lite_ASN_Split", builtin: true, note: "Prefixes with no origin AS in DB-IP Lite split from Tier 3" },
  ],
  unannounced_ranges_ipv6: [
    { name: "DB-IP_Lite_ASN_Split_v6", builtin: true, note: "IPv6 prefixes with no origin AS in DB-IP Lite split from Tier 3 v6" },
  ],
  ultimate_vpn_ipv4: [
    {
      name: "Curated_Live_Net_New",
      builtin: true,
      url: "https://error7.github.io/ip-lists/lists/vpn_intel/curated_live_new_ipv4.txt",
      note: "Net-new rotating-DNS + 14d sticky-cache VPN IPs not in X4BNet, az0, Gluetun, Tier A APIs, or non-VPN lists (plain-text IP/CIDR list at lists/vpn_intel/curated_live_new_ipv4.txt)",
    },
  ],
  ultimate_vpn_ipv6: [
    {
      name: "Curated_Live_Net_New_v6",
      builtin: true,
      url: "https://error7.github.io/ip-lists/lists/vpn_intel/curated_live_new_ipv6.txt",
      note: "Net-new rotating-DNS + 14d sticky-cache IPv6 VPN exits not in X4BNet_vpn_v6, Tier A APIs, or non-VPN IPv6 lists (plain-text IP/CIDR list at lists/vpn_intel/curated_live_new_ipv6.txt)",
    },
  ],
};

// Fallback metadata for daily-only (--skip-residential) or newly wired sources
// that may not be present in manifest.sources on every 3h run.
const FALLBACK_SOURCE_META = {
  Avastel_1day_proxy_bots: {
    url: "https://raw.githubusercontent.com/antoinevastel/avastel-bot-ips-lists/master/avastel-proxy-bot-ips-1day.txt",
    scheduleTag: "DAILY",
    note: "Refreshed daily (≥20h cadence; 1-day live proxy bot IPs)",
  },
  Monosans_hourly_proxies: {
    url: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json",
    scheduleTag: "DAILY",
    note: "Refreshed daily (≥20h cadence; verified proxy JSON with ASN)",
  },
  IPLocate_30m_proxies: {
    url: "https://raw.githubusercontent.com/iplocate/free-proxy-list/main/all-proxies.txt",
    scheduleTag: "DAILY",
    note: "Refreshed daily (≥20h cadence; verified anonymizing proxies)",
  },
  Proxifly_5m_proxies: {
    url: "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/all/data.txt",
    scheduleTag: "DAILY",
    note: "Refreshed daily (≥20h cadence; 5-min verified HTTP/HTTPS/SOCKS4/SOCKS5 proxies; GPL-3.0)",
  },
  Live_CyberGhost: {
    url: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/cyberghost.json",
    scheduleTag: "SCHEDULED",
    note: "Direct multi-pass DNS + DoH resolution of CyberGhost *.cg-dialup.net hostnames with 14d sticky cache",
  },
  Live_PureVPN: {
    url: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/purevpn.json",
    scheduleTag: "SCHEDULED",
    note: "Direct multi-pass DNS + DoH resolution of PureVPN *.ptoserver.com hostnames with 14d sticky cache",
  },
  Live_ExpressVPN: {
    url: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/expressvpn.json",
    scheduleTag: "SCHEDULED",
    note: "Direct multi-pass DNS + DoH resolution of ExpressVPN hostnames with 14d sticky cache",
  },
  Live_TunnelBear: {
    url: "https://s3.amazonaws.com/tunnelbear/linux/openvpn.zip",
    scheduleTag: "SCHEDULED",
    note: "Direct multi-pass DNS + DoH resolution of TunnelBear *.lazerpenguin.com OpenVPN hostnames with 14d sticky cache",
  },
  Live_CryptoStorm: {
    url: "https://cryptostorm.is",
    scheduleTag: "SCHEDULED",
    note: "Direct multi-pass DNS + DoH resolution of CryptoStorm *.cstorm.is IPv4 gateways with 14d sticky cache",
  },
  Live_VPNTunnel: {
    url: "https://vpntunnel.com",
    scheduleTag: "SCHEDULED",
    note: "Direct multi-pass DNS + DoH resolution of VPNTunnel *.vpntunnel.com IPv4 gateways with 14d sticky cache",
  },
  Live_RiseupVPN: {
    url: "https://api.black.riseup.net/3/config/eip-service.json",
    scheduleTag: "SCHEDULED",
    note: "Official RiseupVPN LEAP eip-service.json IPv4 gateway inventory",
  },
  Live_NymVPN: {
    url: "https://validator.nymtech.net/api/v1/nym-nodes/described",
    scheduleTag: "SCHEDULED",
    note: "Official Nym validator API — active exit gateways (exit_ipr / exit_nr) IPv4 inventory",
  },
  Live_NymVPN_v6: {
    url: "https://validator.nymtech.net/api/v1/nym-nodes/described",
    scheduleTag: "SCHEDULED",
    note: "Official Nym validator API — active exit gateways (exit_ipr / exit_nr) IPv6 inventory",
  },
  Live_Windscribe: {
    url: "https://assets.windscribe.com/serverlist/mob-v2/1/1",
    scheduleTag: "SCHEDULED",
    note: "Official Windscribe mob-v2 public IPv4 serverlist inventory (supplements Gluetun snapshot)",
  },
  Live_ProtonVPN_DNS_v6: {
    url: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json",
    scheduleTag: "SCHEDULED",
    note: "Direct AAAA resolution across Gluetun's ProtonVPN hostname fleet (1,013 hosts; 14d sticky cache)",
  },
  Live_Surfshark_ASN: {
    url: "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS209854",
    scheduleTag: "SCHEDULED",
    note: "Announced IPv4 prefixes from AS209854 (Cyberzone S.A., Surfshark dedicated VPN egress & DIP ASN; 72h cached, hyperscaler/Tier-1 guarded)",
  },
  Live_VPNGate: {
    url: "https://www.vpngate.net/api/iphone/",
    scheduleTag: "SCHEDULED",
    note: "University of Tsukuba VPN Gate live relay CSV filtered to hosting/academic ASNs (consumer residential broadband volunteers excluded; 14d sticky cache)",
  },
  Live_Surfshark_v6: {
    url: "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS209854",
    scheduleTag: "SCHEDULED",
    note: "Announced IPv6 prefixes from AS209854 (Cyberzone S.A., Surfshark dedicated VPN ASN)",
  },
  Live_NordVPN_v6: {
    url: "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS136787",
    scheduleTag: "SCHEDULED",
    note: "Announced IPv6 prefixes from AS136787 (PacketHub S.A. / TEFINCOM S.A., NordVPN dedicated VPN ASN)",
  },
  Live_PureVPN_v6: {
    url: "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS206264",
    scheduleTag: "SCHEDULED",
    note: "Announced IPv6 prefixes from AS206264 (Amarutu Technology Ltd, PureVPN / Ivacy VPN dedicated ASN)",
  },
  Probe_Learned: {
    url: "https://error7.github.io/ip-lists/lists/vpn_intel/probe_learned_all_ipv4.txt",
    scheduleTag: "SCHEDULED",
    note: "Full 14d sticky cache (probe_learned_all_ipv4.txt, matches count) + pending unmerged delta (probe_learned_ipv4.txt, queued for next ultimate_vpn_ipv4 build).",
  },
  Probe_Learned_v6: {
    url: "https://error7.github.io/ip-lists/lists/vpn_intel/probe_learned_all_ipv6.txt",
    scheduleTag: "SCHEDULED",
    note: "Full 14d sticky cache (probe_learned_all_ipv6.txt, matches count) + pending unmerged delta (probe_learned_ipv6.txt, queued for next ultimate_vpn_ipv6 build).",
  },
  Azure_official: {
    url: "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
    scheduleTag: "SCHEDULED",
    note: "Official Microsoft Azure ServiceTags IPv4 JSON (live health populates on next scheduled refresh)",
  },
  Azure_official_v6: {
    url: "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
    scheduleTag: "SCHEDULED",
    note: "Official Microsoft Azure ServiceTags IPv6 JSON (live health populates on next scheduled refresh)",
  },
  Atlassian_Cloud: {
    url: "https://ip-ranges.atlassian.com/",
    scheduleTag: "SCHEDULED",
    note: "Official Atlassian Cloud IPv4 ranges (Jira, Confluence, Bitbucket, Trello, Opsgenie)",
  },
  Atlassian_Cloud_v6: {
    url: "https://ip-ranges.atlassian.com/",
    scheduleTag: "SCHEDULED",
    note: "Official Atlassian Cloud IPv6 ranges (Jira, Confluence, Bitbucket, Trello, Opsgenie)",
  },
  Microsoft_365: {
    url: "https://endpoints.office.com/endpoints/worldwide?clientrequestid=b10c5ed1-bad1-445f-b386-b919946339a7",
    scheduleTag: "SCHEDULED",
    note: "Official Microsoft 365 worldwide endpoint IPv4 prefixes",
  },
  Microsoft_365_v6: {
    url: "https://endpoints.office.com/endpoints/worldwide?clientrequestid=b10c5ed1-bad1-445f-b386-b919946339a7",
    scheduleTag: "SCHEDULED",
    note: "Official Microsoft 365 worldwide endpoint IPv6 prefixes",
  },
  Google_UTF_Google: {
    url: "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json",
    scheduleTag: "SCHEDULED",
    note: "Official Google user-triggered fetchers (Google-hosted) IPv4",
  },
  Google_UTF_Google_v6: {
    url: "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json",
    scheduleTag: "SCHEDULED",
    note: "Official Google user-triggered fetchers (Google-hosted) IPv6",
  },
  Stripe_Webhooks: {
    url: "https://stripe.com/files/ips/ips_webhooks.json",
    scheduleTag: "SCHEDULED",
    note: "Official Stripe webhook source IPv4 addresses",
  },
  Cloudflare_Geofeed_WARP: {
    url: "https://api.cloudflare.com/local-ip-ranges.csv",
    scheduleTag: "SCHEDULED",
    note: "Cloudflare RFC 8805 geofeed IPv4 minus Cloudflare CDN edge and Apple iCloud Private Relay",
  },
  Cloudflare_Geofeed_WARP_v6: {
    url: "https://api.cloudflare.com/local-ip-ranges.csv",
    scheduleTag: "SCHEDULED",
    note: "Cloudflare RFC 8805 geofeed IPv6 minus Cloudflare CDN edge and Apple iCloud Private Relay",
  },
  MistralAI_Index: {
    url: "https://mistral.ai/mistralai-index-ips.json",
    scheduleTag: "SCHEDULED",
    note: "Official MistralAI-Index crawler IPv4 prefixes",
  },
  MistralAI_Index_v6: {
    url: "https://mistral.ai/mistralai-index-ips.json",
    scheduleTag: "SCHEDULED",
    note: "Official MistralAI-Index crawler IPv6 prefixes",
  },
  Google_Agent: {
    url: "https://developers.google.com/static/search/apis/ipranges/user-triggered-agents.json",
    scheduleTag: "SCHEDULED",
    note: "Official Google user-triggered AI agents IPv4 prefixes",
  },
  Google_Agent_v6: {
    url: "https://developers.google.com/static/search/apis/ipranges/user-triggered-agents.json",
    scheduleTag: "SCHEDULED",
    note: "Official Google user-triggered AI agents IPv6 prefixes",
  },
  Anthropic_ClaudeAgent: {
    url: "https://claude.com/.well-known/sail",
    scheduleTag: "SCHEDULED",
    note: "Official Anthropic Claude-Agent / SAIL TOML manifest (agentic-browser-use & crawling IPv4)",
  },
  Turris_Sentinel: {
    url: "https://view.sentinel.turris.cz/greylist-data/greylist-latest.csv",
    scheduleTag: "SCHEDULED",
    note: "Turris Sentinel honeypot greylist IPv4 (CC BY-NC-SA 4.0)",
  },
  Turris_Sentinel_v6: {
    url: "https://view.sentinel.turris.cz/greylist-data/greylist-latest.csv",
    scheduleTag: "SCHEDULED",
    note: "Turris Sentinel honeypot greylist IPv6 (CC BY-NC-SA 4.0)",
  },
  Botvrij_IP_dst: {
    url: "https://www.botvrij.eu/data/ioclist.ip-dst.raw",
    scheduleTag: "SCHEDULED",
    note: "Botvrij.eu public malware destination IPv4 IOCs",
  },
  BruteForceBlocker: {
    url: "https://danger.rulez.sk/projects/bruteforceblocker/blist.php",
    scheduleTag: "SCHEDULED",
    note: "Active SSH/brute-force attacker IPs (live health populates on next scheduled refresh)",
  },
  TorProject_Onionoo_v6: {
    url: "https://onionoo.torproject.org/summary?running=true&flag=Exit",
    scheduleTag: "SCHEDULED",
    note: "Official Tor Project Onionoo API IPv6 exit relays (live health populates on next scheduled refresh)",
  },
  StopForumSpam_7d_v6: {
    url: "https://www.stopforumspam.com/downloads/listed_ip_7_ipv6.zip",
    scheduleTag: "SCHEDULED",
    note: "StopForumSpam 7-day listed IPv6 archive (live health populates on next scheduled refresh)",
  },
  Mistral_AI_v6: {
    url: "https://mistral.ai/mistralai-user-ips.json",
    scheduleTag: "SCHEDULED",
    note: "Checked on scheduled IPv6 refresh",
  },
};

// Build reverse index: sourceName -> [listKey, ...]
const SOURCE_TO_LISTS = {};
for (const [listKey, srcNames] of Object.entries(LIST_SOURCE_MAP)) {
  for (const sn of srcNames) {
    if (!SOURCE_TO_LISTS[sn]) SOURCE_TO_LISTS[sn] = [];
    if (!SOURCE_TO_LISTS[sn].includes(listKey)) SOURCE_TO_LISTS[sn].push(listKey);
  }
}

function getBundleMembers(listKey) {
  for (const arr of Object.values(PRESET_BUNDLES)) {
    const found = arr.find(b => b.key === listKey);
    if (found) return found.members;
  }
  return null;
}

function getBundlesContaining(listKey) {
  const out = [];
  for (const arr of Object.values(PRESET_BUNDLES)) {
    for (const b of arr) {
      if (Array.isArray(b.members) && b.members.includes(listKey)) out.push(b);
    }
  }
  return out;
}

function getSourcesForKeys(listKeys) {
  const liveByName = new Map((MANIFEST?.sources || []).map(s => [s.name, s]));
  const expanded = [];
  for (const k of listKeys) {
    const members = getBundleMembers(k);
    if (members) expanded.push(...members);
    else expanded.push(k);
  }
  const uniqKeys = [...new Set(expanded)];
  const seen = new Set();
  const out = [];

  for (const k of uniqKeys) {
    for (const sn of (hasOwn(LIST_SOURCE_MAP, k) ? LIST_SOURCE_MAP[k] : [])) {
      if (seen.has(sn)) continue;
      const live = liveByName.get(sn);
      if (live) {
        seen.add(sn);
        out.push({ ...live, targetList: k });
      } else if (FALLBACK_SOURCE_META[sn]) {
        seen.add(sn);
        out.push({ name: sn, ...FALLBACK_SOURCE_META[sn], scheduled: true, ok: true, targetList: k });
      }
    }
    for (const b of (hasOwn(BUILTIN_LIST_SOURCES, k) ? BUILTIN_LIST_SOURCES[k] : [])) {
      if (seen.has(b.name)) continue;
      seen.add(b.name);
      const extra = {};
      if ((b.name === "Curated_Live_Net_New" || b.name === "Curated_Live_Net_New_v6") && Array.isArray(VPN_INTEL_CACHE?.exports)) {
        const expKey = b.name === "Curated_Live_Net_New_v6" ? "curated_live_new_ipv6" : "curated_live_new_ipv4";
        const exp = VPN_INTEL_CACHE.exports.find(e => e.key === expKey);
        if (exp && typeof exp.entries === "number") {
          extra.raw_entries = exp.entries;
          extra.unique_entries = exp.entries;
          extra.shared_entries = 0;
          if (b.name === "Curated_Live_Net_New" && typeof exp.ips === "number") {
            extra.entries_title = `${exp.entries.toLocaleString()} CIDR/IP entries (${exp.ips.toLocaleString()} IPv4s); 100% unique vs X4BNet, az0, Gluetun, Tier A APIs, and all non-VPN lists`;
          } else if (b.name === "Curated_Live_Net_New_v6") {
            extra.entries_title = `${exp.entries.toLocaleString()} CIDR/IP entries; 100% unique vs X4BNet_vpn_v6, Tier A APIs, and all non-VPN IPv6 lists`;
          }
        }
      }
      out.push({ ...b, ...extra, ok: true, targetList: k });
    }
  }
  return out;
}

function renderSourcesModalTable(sources) {
  if (!sources.length) {
    return `<div class="muted">No upstream source metadata available for this selection.</div>`;
  }
  const hasAnyOverlap = sources.some(s => typeof s.unique_entries === "number" || typeof s.shared_entries === "number");
  const footNote = hasAnyOverlap
    ? "Unique / Shared compare each source's distinct entries against all other upstream sources feeding the same list."
    : "Unique / Shared counts populate on the next scheduled list build (built-in, scheduled, and failed sources show —).";
  return `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
    <table>
      <thead><tr>
        <th>Upstream Source</th>
        <th>Feeds Into</th>
        <th>Status</th>
        <th style="text-align:right;white-space:nowrap;" title="Raw entries parsed from this upstream source">Raw</th>
        <th style="text-align:right;white-space:nowrap;" title="Distinct entries unique to this source (do not overlap any other source feeding the same list)">Unique</th>
        <th style="text-align:right;white-space:nowrap;" title="Distinct entries in this source that also appear in at least one other source feeding the same list">Shared</th>
      </tr></thead>
      <tbody>${sources.map(s => {
        const href = safeUrl(s.url);
        const isProbeSrc = s.name === "Probe_Learned" || s.name === "Probe_Learned_v6";
        const isProbeV6 = s.name === "Probe_Learned_v6";
        const probeAllFile = isProbeV6 ? "./lists/vpn_intel/probe_learned_all_ipv6.txt" : "./lists/vpn_intel/probe_learned_all_ipv4.txt";
        const probeDeltaFile = isProbeV6 ? "./lists/vpn_intel/probe_learned_ipv6.txt" : "./lists/vpn_intel/probe_learned_ipv4.txt";
        const linkHref = isProbeSrc ? probeAllFile : href;
        const nameCell = linkHref
          ? `<a href="${escHtml(linkHref)}" target="_blank" rel="noopener noreferrer" class="mono">${escHtml(s.name)} ↗</a>`
          : `<span class="mono">${escHtml(s.name)}</span>`;
        const noteHtml = isProbeSrc
          ? `<div class="muted-xs" style="white-space:normal;">Full cache: <a href="${escHtml(probeAllFile)}" target="_blank" rel="noopener noreferrer">all .txt ↗</a> · Unmerged queue: <a href="${escHtml(probeDeltaFile)}" target="_blank" rel="noopener noreferrer">pending delta .txt ↗</a></div>`
          : (s.note ? `<div class="muted-xs" style="white-space:normal;">${escHtml(s.note)}</div>` : "");
        const errHtml = !s.ok && s.error ? `<div class="muted-xs" style="white-space:normal;color:var(--warn);">${escHtml(s.error)}</div>` : "";
        const targetInfo = META_INFO[s.targetList] || { label: s.targetList, posture: "warn" };
        const statusHtml = s.builtin
          ? `<span class="tag tag-neutral">BUILT-IN</span>`
          : s.scheduled
            ? `<span class="tag tag-neutral">${escHtml(s.scheduleTag || "SCHEDULED")}</span>`
            : `<span class="tag ${s.ok ? "tag-good" : "tag-warn"}">${s.ok ? "OK" : "WARN"}</span>`;
        const hasCounts = typeof s.unique_entries === "number" || typeof s.shared_entries === "number";
        const countTitle = s.entries_title ? ` title="${escHtml(s.entries_title)}"` : isProbeSrc ? ` title="Full 14d sticky cache fed into ${escHtml(targetInfo.label)}; matches probe_learned_all_*.txt."` : "";
        const rawHtml = (hasCounts ? (s.raw_entries || 0).toLocaleString() : s.builtin ? "curated" : s.scheduled ? "scheduled" : (s.raw_entries || 0).toLocaleString()) + (isProbeSrc && hasCounts ? `<div class="muted-xs" style="font-weight:400;">full cache</div>` : "");
        const uniqHtml = hasCounts ? (typeof s.unique_entries === "number" ? s.unique_entries.toLocaleString() : "—") : "—";
        const sharedHtml = hasCounts ? (typeof s.shared_entries === "number" ? s.shared_entries.toLocaleString() : "—") : "—";
        return `<tr>
          <td>${nameCell}${noteHtml}${errHtml}</td>
          <td><button type="button" class="tag tag-${targetInfo.posture}" style="cursor:pointer;" data-action="show-list" data-key="${escHtml(s.targetList)}" title="View details &amp; upstream sources for ${escHtml(targetInfo.label)}">${escHtml(targetInfo.label)}</button></td>
          <td>${statusHtml}</td>
          <td class="mono" style="text-align:right;white-space:nowrap;"${countTitle}>${rawHtml}</td>
          <td class="mono" style="text-align:right;white-space:nowrap;"${countTitle}>${uniqHtml}</td>
          <td class="mono" style="text-align:right;white-space:nowrap;"${countTitle}>${sharedHtml}</td>
        </tr>`;
      }).join("")}</tbody>
    </table>
  </div>
  <div class="muted-xs" style="margin-top:6px;">${escHtml(footNote)}</div>`;
}

const LIST_DESCRIPTIONS = {
  // IPv4 Bundles
  block_high_confidence_ipv4: "Drop-in, low-false-positive perimeter blocklist combining announced High-Risk Datacenter Tier 3, Unannounced Ranges (no origin AS in DB-IP Lite), Active Malware/C2, and Tor Exit Nodes. Fits inside Palo Alto 50k EDL and UniFi 100k limits while strictly excluding bogons, core DNS, CDNs, and Good Bots.",
  block_strict_perimeter_ipv4: "High-Confidence Block plus Known Bad Bots & Scrapers (FireHOL, StopForumSpam, CleanTalk, Avastel). Best for public-facing web apps, login portals, and home/office firewalls where automated abuse should be dropped at the edge.",
  block_perimeter_plus_vpn_ipv4: "Strict Perimeter plus VPN egress IPs (23+ providers aggregated & live APIs). Ideal for admin portals, banking/SSO endpoints, or geo-restricted services that should not accept anonymous commercial VPN traffic. Zero cloud/CDN collateral.",
  block_perimeter_plus_scanners_ipv4: "Strict Perimeter plus Internet-Wide Scanners (Shodan, Censys, Shadowserver, BinaryEdge, etc.). Dramatically cuts firewall log noise and port-scan alerts while keeping Tier 1 infrastructure and Good Bots untouched.",
  challenge_tag_all_ipv4: "Unified Amber policy bundle combining VPNs, Tier 2 VPS/Hosting, Internet Scanners, Apple iCloud Private Relay, and AI Crawlers. Designed for WAF step-up challenges (CAPTCHA/JS), rate limiting, or SIEM risk scoring rather than blind blocking.",
  allow_trusted_all_ipv4: "Unified Green allowlist combining Tier 1 Hyperscalers/CDNs (AWS, Azure, GCP, OCI, Cloudflare, Fastly, Akamai, GitHub, Apple, Core DNS) and verified Good Bots. Use as an allowlist or WAF bypass — never load into a deny rule.",
  // IPv4 Base
  malware_threats_ipv4: "Actively observed malware C2 servers, botnet controllers, brute-force attackers, and high-confidence threat indicators aggregated from abuse.ch (Feodo), Emerging Threats, CINS Army, Blocklist.de, GreenSnow, Binary Defense, and IPsum Level 3+.",
  malware_consensus_ipv4: "Ultra-high-confidence subset of malware_threats_ipv4 containing only IPv4 ranges corroborated by 2 or more independent upstream threat feeds. Designed for strict firewalls seeking minimal false-positive risk.",
  dc_tier3_low_reputability: "Announced high-risk / bulletproof hosting netblocks (with an origin AS in DB-IP Lite) sourced from Spamhaus DROP v4, SANS DShield Top 20, and Emerging Threats Firewall Block IPs. Unannounced/no-ASN ranges are split into unannounced_ranges_ipv4. Safe to block on sight.",
  unannounced_ranges_ipv4: "Unannounced / unrouted IPv4 netblocks (no origin AS in DB-IP Lite) split out from Tier 3 (Spamhaus DROP v4 / ET Firewall Block IPs). Still included inside High-Confidence Block and stricter perimeter presets so drop-in firewall coverage is unchanged.",
  tor_exit_nodes_ipv4: "Active Tor network exit relays aggregated from the official Tor Project bulk exit list, exit-addresses, and SecOps-Institute. Useful for blocking or stepping up anonymous traffic to sensitive endpoints.",
  bad_bots_ipv4: "Known malicious web scrapers, forum spammers, credential stuffers, and automated abuse hosts from FireHOL, StopForumSpam, BotScout, CleanTalk, and Avastel. Strictly cleaned of Good Bots and Tier 1 CDNs.",
  ultimate_vpn_ipv4: "VPN egress IPs compiled from X4BNet, az0, Gluetun (23+ providers aggregated), live provider APIs/DNS (NordVPN, Mullvad, PIA, IVPN, AirVPN, Surfshark, Hide.me, OVPN, AzireVPN, RiseupVPN, NymVPN exits, Windscribe, FrootVPN, Xeovo, CryptoStorm, VPNTunnel, ProtonVPN, CyberGhost, PureVPN, ExpressVPN, TunnelBear with ECS GeoDNS), dedicated Surfshark ASN AS209854 BGP prefixes, non-residential VPN Gate relays (fail-closed DB-IP filtered), Certspotter CT-discovered StrongVPN & F-Secure Freedome gateways, and our Probe_Learned 14d sticky cache (exported at lists/vpn_intel/probe_learned_all_ipv4.txt and curated_live_new_ipv4.txt). Hyperscaler/CDN, Tier 1, and Apple iCloud Private Relay ranges are subtracted defensively.",
  dc_tier2_medium_questionable: "General VPS, dedicated-server, and unmanaged hosting providers (DigitalOcean, Hetzner, OVHcloud, Vultr, Linode, Contabo, Scaleway, LeaseWeb, M247, etc.). High volume of automated traffic; best for WAF challenges or inbound-only rules. 0% overlap with Tier 1, Tier 3, VPNs, and Bots.",
  internet_scanners_ipv4: "Known benign and research internet-wide scanners (Shodan, Censys, Shadowserver, Stretchoid, etc.) from OpenFilters. Ideal for suppressing noisy port-scan logs in your SIEM or blocking unsolicited recon.",
  icloud_private_relay_ipv4: "Official Apple iCloud Private Relay egress ranges published directly by Apple. Traffic comes from legitimate Safari/Apple users masking their IP — tag or step-up in WAF/SIEM, do not blindly block consumer traffic.",
  cloudflare_warp_egress_ipv4: "Optional Amber egress list built live from Cloudflare's official RFC 8805 geofeed (api.cloudflare.com/local-ip-ranges.csv) minus Cloudflare CDN edge ranges (ips-v4) and Apple iCloud Private Relay. Caveat: Cloudflare's geofeed also includes Zero Trust / Gateway shared egress and some partner ranges — keep as TAG/CHALLENGE rather than high-confidence block.",
  ai_bots_ipv4: "Official crawler and fetcher IP ranges published by OpenAI (GPTBot, SearchBot, ChatGPT-User, AdsBot), Anthropic (ClaudeBot), Perplexity (PerplexityBot, Perplexity-User), Mistral, and Common Crawl (CCBot). Broad /16 cloud blocks (e.g. OpenAI's Azure 9.129.0.0/16) are filtered out by min_prefixlen=17 to prevent collateral throttling.",
  residential_proxies_top100k_ipv4: "EDL-safe (≤100,000 entries) subset of live-verified residential & mobile proxy feeds (Avastel 1-day proxy bots, Monosans hourly proxies, IPLocate 30-minute verified proxies, Proxifly 5-minute verified proxies [GPL-3.0]), prioritizing live-verified endpoints first with all datacenter, VPN, Tor, bot, and bogon ranges stripped.",
  residential_proxies_ipv4: "Full 24-hour aggregation of live-verified residential & mobile proxy feeds (Avastel 1-day proxy bots, Monosans hourly proxies, IPLocate 30-minute verified proxies, Proxifly 5-minute verified proxies [GPL-3.0]; refreshed daily once ≥20h old) with all datacenter, cloud, VPN, Tor, bot, and bogon ranges stripped. Best for SIEM enrichment, fraud scoring, and short-TTL WAF friction.",
  dc_tier1_high_credibility: "Official IP ranges of major hyperscalers, CDNs, and core internet infrastructure (AWS, Azure, GCP, OCI, Cloudflare, Fastly, Akamai, GitHub, Apple, Public DNS). Guaranteed 0% overlap with Tier 2 and Tier 3.",
  good_bots_ipv4: "Officially published crawler and monitoring IP ranges for Googlebot, Bingbot, Applebot, DuckDuckBot, Ahrefs, and UptimeRobot. Strictly excluded from all blocklists and safe for WAF bypass/allowlisting.",
  // IPv6 Bundles & Base
  block_high_confidence_ipv6: "IPv6 high-confidence perimeter blocklist combining announced Spamhaus DROP v6 (Tier 3), Unannounced IPv6 Ranges (no origin AS in DB-IP Lite), Blocklist.de IPv6 threats, and Tor IPv6 exit nodes. Strictly excludes IPv6 bogons, Core DNS, CDNs, and Good Bots.",
  block_strict_perimeter_ipv6: "IPv6 Strict Perimeter: High-Confidence Block plus IPv6 Bad Bots (StopForumSpam). The IPv6 counterpart of block_strict_perimeter_ipv4 — best for public-facing dual-stack apps and login portals.",
  bad_bots_ipv6: "Known IPv6 forum spammers and abusive bots from StopForumSpam's 7-day listed IPv6 set (the IPv6 counterpart of the FireHOL StopForumSpam_7d source used for IPv4). Strictly cleaned of Tier 1 CDNs, Good Bots, AI crawlers, and malware-list ranges.",
  ai_bots_ipv6: "Official IPv6 crawler ranges for AI bots. Common Crawl (CCBot) currently publishes official IPv6 prefixes; OpenAI, Anthropic, Perplexity, and Mistral still publish IPv4-only ranges and are polled every refresh so any newly published IPv6 prefixes are picked up automatically.",
  block_perimeter_plus_vpn_ipv6: "IPv6 Strict Perimeter (Tier 3 + Unannounced + Malware + Tor + Bad Bots) plus commercial IPv6 VPN egress relays (X4BNet plus live Mullvad, AirVPN, ProtonVPN, Hide.me, AzireVPN, FrootVPN, and Xeovo feeds).",
  block_perimeter_plus_scanners_ipv6: "IPv6 Strict Perimeter (Tier 3 + Unannounced + Malware + Tor + Bad Bots) plus IPv6 internet-wide scanners (OpenFilters) for dual-stack noise reduction.",
  challenge_tag_all_ipv6: "Unified IPv6 Amber policy bundle combining VPNs v6, Tier 2 Datacenters v6, Internet Scanners v6, Apple iCloud Private Relay v6, and AI Crawlers v6 for WAF challenges and SIEM tagging.",
  allow_trusted_all_ipv6: "Unified IPv6 Green allowlist combining Tier 1 Cloud/CDNs v6 and Good Bots v6. Do not load into a deny rule.",
  malware_threats_ipv6: "Active IPv6 attackers and brute-force sources from Blocklist.de IPv6, cleaned of bogons, CDNs, and Good Bots.",
  dc_tier3_low_reputability_ipv6: "Announced high-risk IPv6 netblocks (with an origin AS in DB-IP Lite) published in Spamhaus DROP v6. Unannounced/no-ASN IPv6 prefixes are split into unannounced_ranges_ipv6. Safe to block on sight.",
  unannounced_ranges_ipv6: "Unannounced / unrouted IPv6 netblocks (no origin AS in DB-IP Lite) split out from Tier 3 v6 (Spamhaus DROP v6). Still included inside High-Confidence Block v6 and stricter IPv6 perimeter presets.",
  tor_exit_nodes_ipv6: "Active IPv6 Tor exit nodes from SecOps-Institute.",
  ultimate_vpn_ipv6: "Pure IPv6 VPN endpoints aggregated from X4BNet VPN v6 plus 12 live providers (Mullvad, AirVPN, ProtonVPN API + Gluetun AAAA fleet, Hide.me, AzireVPN, FrootVPN, Xeovo, CryptoStorm, VPNTunnel, Surfshark AS209854, NordVPN AS136787, PureVPN AS206264) and our curated net-new Probe_Learned_v6 rotating-DNS cache (exported separately at lists/vpn_intel/curated_live_new_ipv6.txt). Apple iCloud Private Relay IPv6 ranges are subtracted defensively.",
  dc_tier2_medium_questionable_ipv6: "IPv6 VPS and unmanaged hosting ranges from X4BNet Datacenter v6, cleaned for 0% overlap with Tier 1, Tier 3, VPNs, and Bots.",
  dc_tier2_medium_questionable_top100k_ipv6: "EDL-safe (≤100,000 entries) broadest-prefix subset of dc_tier2_medium_questionable_ipv6 for firewalls with a 100k entry cap (e.g. UniFi / PAN-OS).",
  internet_scanners_ipv6: "Known IPv6 internet-wide scanners from OpenFilters IPv6.",
  icloud_private_relay_ipv6: "Official Apple iCloud Private Relay IPv6 egress ranges from Apple's published CSV.",
  cloudflare_warp_egress_ipv6: "Optional Amber IPv6 egress list built live from Cloudflare's official RFC 8805 geofeed minus Cloudflare CDN (ips-v6) and Apple iCloud Private Relay IPv6. Also includes Zero Trust / Gateway shared egress.",
  dc_tier1_high_credibility_ipv6: "Official IPv6 ranges of Tier 1 cloud providers, CDNs, GitHub, Apple, and Core DNS.",
  good_bots_ipv6: "Official IPv6 ranges for Googlebot, Bingbot, Applebot, Ahrefs, and UptimeRobot.",
};

const MODAL_LINK_KEYS = ["list", "mtab", "mq", "history", "vpn_history", "vpn_intel", "res_analysis", "analysis", "vpn_analysis", "country_analysis", "scorecard", "vpn", "vlist", "dc", "provider", "enrich", "asn", "country", "modal"];
const VALID_SCORECARD_KINDS = new Set(["overblock", "recall", "bloat", "bogons", "exclusivity", "breakers", "tier1_guard", "critical_domains", "source_anomalies", "missing", "overlaps", "overrides", "dead_probes", "degraded_probes", "vpn_test_suite"]);
const VALID_CATALOG_TABS = new Set(["ipv4", "ipv6", "siem", "changes"]);
const VALID_CATALOG_FILTERS = new Set(["all", "bad", "warn", "good", "changed", "edl50k", "edl100k"]);
const VALID_DIFF_TABS = new Set(["overlap", "onlyA", "onlyB"]);
let MODAL_DEEP_LINK = null;
let IS_HYDRATING_LINK = false;
let CATALOG_LINK_TIMER = null;
let BUILDER_LINK_TIMER = null;
let ENRICH_LINK_TIMER = null;
const ASN_RAW_CACHE = new Map();
let ASN_BREAKDOWN_CACHE = null;
let ASN_BREAKDOWN_PROMISE = null;
let ASN_MODAL_STATE = null;
let ASN_MODAL_SEQ = 0;
let ASN_MODAL_TIMER = null;
let LAST_INLINE_ASN_SORT = { col: "verdict", dir: "asc" };

function replaceUrlState(mutator) {
  try {
    const url = new URL(window.location.href);
    mutator(url);
    history.replaceState(null, "", url.toString());
    return url.toString();
  } catch (_) {
    return window.location.href;
  }
}

function getModalShareUrl() {
  try {
    const url = new URL(window.location.href);
    if (MODAL_DEEP_LINK && MODAL_DEEP_LINK.preserveSearch) {
      for (const k of MODAL_LINK_KEYS) url.searchParams.delete(k);
    } else {
      url.search = "";
      url.hash = "";
    }
    const params = MODAL_DEEP_LINK?.params || {};
    for (const [k, v] of Object.entries(params)) {
      if (v === null || v === undefined || (v === "" && k !== "enrich")) continue;
      url.searchParams.set(k, String(v));
    }
    if (MODAL_DEEP_LINK?.hash) url.hash = MODAL_DEEP_LINK.hash;
    return url.toString();
  } catch (_) {
    return window.location.href;
  }
}

function setModalDeepLink(params, opts = {}) {
  MODAL_DEEP_LINK = params ? { params: { ...params }, hash: opts.hash || "", preserveSearch: Boolean(opts.preserveSearch) } : null;
  const shareBtn = document.getElementById("sources-modal-share");
  if (shareBtn) shareBtn.style.display = MODAL_DEEP_LINK ? "inline-flex" : "none";
  if (IS_HYDRATING_LINK || !MODAL_DEEP_LINK) return;
  replaceUrlState(url => {
    for (const k of MODAL_LINK_KEYS) url.searchParams.delete(k);
    for (const [k, v] of Object.entries(MODAL_DEEP_LINK.params)) {
      if (v === null || v === undefined || (v === "" && k !== "enrich")) continue;
      url.searchParams.set(k, String(v));
    }
    if (opts.hash) url.hash = opts.hash;
  });
}

function clearModalDeepLink() {
  MODAL_DEEP_LINK = null;
  const shareBtn = document.getElementById("sources-modal-share");
  if (shareBtn) shareBtn.style.display = "none";
  replaceUrlState(url => {
    for (const k of MODAL_LINK_KEYS) url.searchParams.delete(k);
  });
}

function goHome() {
  clearTimeout(CATALOG_LINK_TIMER);
  clearTimeout(BUILDER_LINK_TIMER);
  clearTimeout(ENRICH_LINK_TIMER);
  clearTimeout(MODAL_CIDR_TIMER);
  clearTimeout(ASN_MODAL_TIMER);
  if (typeof BULK_LINK_TIMER !== "undefined") clearTimeout(BULK_LINK_TIMER);
  if (typeof CIDR_LINK_TIMER !== "undefined") clearTimeout(CIDR_LINK_TIMER);
  if (typeof DIFF_LINK_TIMER !== "undefined") clearTimeout(DIFF_LINK_TIMER);
  if (typeof PENDING_COUNTRY_LINK !== "undefined") PENDING_COUNTRY_LINK = null;
  ASN_MODAL_SEQ++;
  ASN_MODAL_STATE = null;
  window.__INIT_DIFF_TAB = null;

  const modal = document.getElementById("sources-modal");
  if (modal && modal.classList.contains("open")) {
    hideModal();
  }

  const prevHydrating = IS_HYDRATING_LINK;
  IS_HYDRATING_LINK = true;
  try {
    // Reset lookup mode & transient results
    setLookupMode("single");
    // Reset catalog tab, filter, search, and sort to defaults
    catalogTab = "ipv4";
    catalogFilter = "all";
    CATALOG_SORT = { col: "posture", dir: "asc" };
    const catSearch = document.getElementById("catalog-search");
    if (catSearch) catSearch.value = "";
    document.querySelectorAll("#catalog-tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === "ipv4"));
    syncSegPressed("#catalog-tabs");
    document.querySelectorAll("#catalog-filter-pills button").forEach(b => {
      const active = b.dataset.filter === "all";
      b.classList.toggle("active", active);
      b.setAttribute("aria-pressed", String(active));
    });
    if (MANIFEST) renderCatalog();

    // Reset open sources disclosure
    const det = document.getElementById("sources-details");
    if (det) det.open = false;
  } finally {
    IS_HYDRATING_LINK = prevHydrating;
  }

  // Replace URL with clean home URL (no query params or hash)
  replaceUrlState(url => {
    url.search = "";
    url.hash = "";
  });

  window.scrollTo({ top: 0, behavior: scrollBehavior() });
}

function copyModalShareLink(btn) {
  if (!MODAL_DEEP_LINK) return;
  const full = getModalShareUrl();
  replaceUrlState(url => {
    for (const k of MODAL_LINK_KEYS) url.searchParams.delete(k);
    for (const [k, v] of Object.entries(MODAL_DEEP_LINK.params)) {
      if (v === null || v === undefined || (v === "" && k !== "enrich")) continue;
      url.searchParams.set(k, String(v));
    }
    if (MODAL_DEEP_LINK.hash) url.hash = MODAL_DEEP_LINK.hash;
  });
  copyText(full, btn);
}

function buildCatalogShareUrl() {
  const url = new URL(window.location.href);
  url.search = "";
  if (catalogTab && catalogTab !== "ipv4") url.searchParams.set("tab", catalogTab);
  if (catalogFilter && catalogFilter !== "all" && (catalogTab === "ipv4" || catalogTab === "ipv6")) {
    url.searchParams.set("filter", catalogFilter);
  }
  const q = (document.getElementById("catalog-search")?.value || "").trim();
  if (q) url.searchParams.set("q", q.slice(0, 120));
  if ((catalogTab === "ipv4" || catalogTab === "ipv6") && (CATALOG_SORT.col !== "posture" || CATALOG_SORT.dir !== "asc")) {
    url.searchParams.set("sort", CATALOG_SORT.col);
    url.searchParams.set("dir", CATALOG_SORT.dir);
  }
  url.hash = "catalog";
  return url.toString();
}

function syncCatalogDeepLink() {
  if (IS_HYDRATING_LINK || MODAL_DEEP_LINK) return;
  const full = buildCatalogShareUrl();
  try { history.replaceState(null, "", full); } catch (_) {}
}

function buildSetupShareUrl(key = activeSetupTab) {
  const url = new URL(window.location.href);
  url.search = "";
  if (key) url.searchParams.set("setup", key);
  url.hash = "integrations";
  return url.toString();
}

function syncSetupDeepLink(key = activeSetupTab) {
  if (IS_HYDRATING_LINK || MODAL_DEEP_LINK) return;
  const full = buildSetupShareUrl(key);
  try { history.replaceState(null, "", full); } catch (_) {}
}

const URL_PLAIN_MAX_ITEMS = 10;
const URL_PLAIN_MAX_CHARS = 150;
const URL_LIST_MAX_ITEMS = 50;
const URL_LIST_MAX_CHARS = 1500;
const CIDR_LINK_MAX_ITEMS = URL_LIST_MAX_ITEMS;
const CIDR_LINK_MAX_CHARS = URL_LIST_MAX_CHARS;
const HASH_Z_AUTO_MAX_ITEMS = 250;
const HASH_Z_AUTO_MAX_RAW_CHARS = 12000;
const HASH_Z_ENCODE_MAX_ITEMS = 10000;
const HASH_Z_ENCODE_MAX_RAW_CHARS = 200000;
const HASH_Z_WARN_CHARS = 4000;
const HASH_Z_MAX_CHARS = 16000;
const HASH_Z_MAX_DECOMPRESSED_BYTES = 2 * 1024 * 1024;
const HAS_DEFLATE_RAW = typeof CompressionStream === "function" && typeof DecompressionStream === "function";
let SINGLE_LINK_TIMER = 0;
let BULK_LINK_TIMER = 0;
let CIDR_LINK_TIMER = 0;
let DIFF_LINK_TIMER = 0;
const LAST_HASH_Z = { bulk: "", cidr: "", diff: "" };

function _encodeVarint(n, out) {
  let v = typeof n === "bigint" ? n : BigInt(n);
  if (v < 0n) throw new Error("negative varint");
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
}

function _decodeVarint(bytes, state) {
  let result = 0n, shift = 0n;
  while (state.i < bytes.length) {
    const b = bytes[state.i++];
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return result;
    shift += 7n;
    if (shift > 140n) throw new Error("varint overflow");
  }
  throw new Error("truncated varint");
}

function _bytesToBase64Url(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function _base64UrlToBytes(b64u) {
  const b64 = String(b64u || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 ? "=".repeat(4 - (b64.length % 4)) : "";
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function _prefixLenFromRange(start, end, isV6) {
  const bits = isV6 ? 128 : 32;
  let count = end - start + 1n;
  let hostBits = 0;
  while (count > 1n) { count >>= 1n; hostBits++; }
  return bits - hostBits;
}

function _packIpTokensBinary(tokens) {
  const v4S = [], v4C = [], v6S = [], v6C = [];
  for (const tok of tokens) {
    if (!/^[\da-fA-F.:/]+$/.test(tok)) return null;
    const p = validateAndParseQuery(tok);
    if (!p) return null;
    const pl = _prefixLenFromRange(p.start, p.end, p.isV6);
    if (p.isV6) {
      if (pl === 128) v6S.push(p.start);
      else v6C.push([p.start, pl]);
    } else {
      if (pl === 32) v4S.push(p.start);
      else v4C.push([p.start, pl]);
    }
  }
  const sortUniqNum = arr => {
    arr.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const out = [];
    for (const x of arr) if (!out.length || out[out.length - 1] !== x) out.push(x);
    return out;
  };
  const sortUniqCidr = arr => {
    arr.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] - b[1]));
    const out = [];
    for (const x of arr) if (!out.length || out[out.length - 1][0] !== x[0] || out[out.length - 1][1] !== x[1]) out.push(x);
    return out;
  };
  const s4 = sortUniqNum(v4S), c4 = sortUniqCidr(v4C), s6 = sortUniqNum(v6S), c6 = sortUniqCidr(v6C);
  const out = [0x01];
  _encodeVarint(s4.length, out);
  let prev = 0n;
  for (const ip of s4) { _encodeVarint(ip - prev, out); prev = ip; }
  _encodeVarint(c4.length, out);
  prev = 0n;
  for (const [ip, pl] of c4) { _encodeVarint(ip - prev, out); out.push(pl); prev = ip; }
  _encodeVarint(s6.length, out);
  prev = 0n;
  for (const ip of s6) { _encodeVarint(ip - prev, out); prev = ip; }
  _encodeVarint(c6.length, out);
  prev = 0n;
  for (const [ip, pl] of c6) { _encodeVarint(ip - prev, out); out.push(pl); prev = ip; }
  return new Uint8Array(out);
}

function _unpackIpTokensBinary(bytes) {
  if (!bytes || bytes.length < 5 || bytes[0] !== 0x01) throw new Error("Unsupported binary payload version.");
  const st = { i: 1 };
  const tokens = [];
  const guardTotal = () => { if (tokens.length > 200000) throw new Error("Too many items in compressed link."); };
  const n4s = Number(_decodeVarint(bytes, st));
  let prev = 0n;
  for (let i = 0; i < n4s; i++) {
    prev += _decodeVarint(bytes, st);
    if (prev > 0xffffffffn) throw new Error("Invalid IPv4 value.");
    tokens.push(fmtIPv4(prev));
    guardTotal();
  }
  const n4c = Number(_decodeVarint(bytes, st));
  prev = 0n;
  for (let i = 0; i < n4c; i++) {
    prev += _decodeVarint(bytes, st);
    if (st.i >= bytes.length) throw new Error("Truncated IPv4 prefix.");
    const pl = bytes[st.i++];
    if (prev > 0xffffffffn || pl > 32) throw new Error("Invalid IPv4 CIDR.");
    tokens.push(`${fmtIPv4(prev)}/${pl}`);
    guardTotal();
  }
  const n6s = Number(_decodeVarint(bytes, st));
  prev = 0n;
  for (let i = 0; i < n6s; i++) {
    prev += _decodeVarint(bytes, st);
    if (prev >= (1n << 128n)) throw new Error("Invalid IPv6 value.");
    tokens.push(fmtIPv6(prev));
    guardTotal();
  }
  const n6c = Number(_decodeVarint(bytes, st));
  prev = 0n;
  for (let i = 0; i < n6c; i++) {
    prev += _decodeVarint(bytes, st);
    if (st.i >= bytes.length) throw new Error("Truncated IPv6 prefix.");
    const pl = bytes[st.i++];
    if (prev >= (1n << 128n) || pl > 128) throw new Error("Invalid IPv6 CIDR.");
    tokens.push(`${fmtIPv6(prev)}/${pl}`);
    guardTotal();
  }
  return tokens;
}

async function _deflateRaw(bytes) {
  const cs = new CompressionStream("deflate-raw");
  const w = cs.writable.getWriter();
  w.write(bytes).catch(() => {});
  w.close().catch(() => {});
  const buf = await new Response(cs.readable).arrayBuffer();
  return new Uint8Array(buf);
}

async function _inflateRaw(bytes) {
  const ds = new DecompressionStream("deflate-raw");
  const w = ds.writable.getWriter();
  w.write(bytes).catch(() => {});
  w.close().catch(() => {});
  const reader = ds.readable.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > HASH_Z_MAX_DECOMPRESSED_BYTES) {
      await reader.cancel();
      throw new Error("Compressed link exceeds 2 MB decompressed safety limit.");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.byteLength; }
  return out;
}

function parseListTokensForShare(raw, hardCap = HASH_Z_ENCODE_MAX_ITEMS) {
  const txt = String(raw || "").trim();
  if (!txt) return { tokens: [], capped: false };
  const tokens = [];
  for (const line of txt.split(/\r?\n/)) {
    const clean = line.split("#")[0].trim();
    if (!clean) continue;
    for (const tok of clean.split(/[\s,;]+/)) {
      if (!tok) continue;
      tokens.push(tok);
      if (tokens.length > hardCap) return { tokens, capped: true };
    }
  }
  return { tokens, capped: false };
}

function parseHashZ() {
  const h = window.location.hash || "";
  const m = h.match(/^#z=([bt]1\.[A-Za-z0-9_-]+)$/);
  return m ? m[1] : "";
}

function _replaceHistoryIfChanged(full) {
  if (full && full !== window.location.href) {
    try { history.replaceState(null, "", full); } catch (_) {}
  }
}

async function encodeListSharePayload(raw, opts = {}) {
  const str = String(raw || "");
  if (!str.trim()) return { mode: "none", plain: "", z: "", note: "", skippedReason: "" };
  const maxRaw = opts.explicit ? HASH_Z_ENCODE_MAX_RAW_CHARS : HASH_Z_AUTO_MAX_RAW_CHARS;
  const maxItems = opts.explicit ? HASH_Z_ENCODE_MAX_ITEMS : HASH_Z_AUTO_MAX_ITEMS;
  if (str.length > maxRaw) {
    if (!opts.explicit) return { mode: "skip_bg", plain: "", z: "", note: "", skippedReason: "" };
    const kb = (str.length / 1024).toFixed(0);
    return { mode: "over", plain: "", z: "", note: "", skippedReason: `list (${kb} KB) is too large for a URL — share via Load File / Download instead` };
  }
  const { tokens, capped } = parseListTokensForShare(str, maxItems);
  if (!tokens.length) return { mode: "none", plain: "", z: "", note: "", skippedReason: "" };
  if (capped) {
    if (!opts.explicit) return { mode: "skip_bg", plain: "", z: "", note: "", skippedReason: "" };
    return { mode: "over", plain: "", z: "", note: "", skippedReason: `list exceeds ${maxItems.toLocaleString()} items — share via Load File / Download instead` };
  }
  const plain = tokens.join(",");
  if (tokens.length <= URL_PLAIN_MAX_ITEMS && plain.length <= URL_PLAIN_MAX_CHARS) {
    return { mode: "plain", plain, z: "", note: "", skippedReason: "" };
  }
  if (!HAS_DEFLATE_RAW) {
    if (tokens.length <= URL_LIST_MAX_ITEMS && plain.length <= URL_LIST_MAX_CHARS) {
      return { mode: "plain", plain, z: "", note: "", skippedReason: "" };
    }
    return { mode: "over", plain: "", z: "", note: "", skippedReason: `${tokens.length.toLocaleString()} items exceeds the browser URL limit` };
  }
  const binRaw = _packIpTokensBinary(tokens);
  let z = "";
  if (binRaw) {
    const comp = await _deflateRaw(binRaw);
    z = `b1.${_bytesToBase64Url(comp)}`;
  } else {
    const utf8 = new TextEncoder().encode(tokens.join("\n"));
    const comp = await _deflateRaw(utf8);
    z = `t1.${_bytesToBase64Url(comp)}`;
  }
  if (z.length > HASH_Z_MAX_CHARS) {
    const kb = (z.length / 1024).toFixed(1);
    return { mode: "over", plain: "", z: "", note: "", skippedReason: `compressed payload (${kb} KB) exceeds the 16 KB link limit — share via Load File / Download instead` };
  }
  const sizeLbl = z.length < 1024 ? `${z.length} B` : `${(z.length / 1024).toFixed(1)} KB`;
  const note = z.length > HASH_Z_WARN_CHARS
    ? `Compressed link (${sizeLbl}) — works in modern browsers; some chat apps truncate links >4 KB.`
    : `Compressed ${tokens.length.toLocaleString()} items into a ${sizeLbl} client-side #z link (nothing sent to any server).`;
  return { mode: "z", plain: "", z, note, skippedReason: "" };
}

async function decodeListFromHash(z) {
  if (!z || z.length > 65536) throw new Error("Invalid compressed link payload.");
  if (!HAS_DEFLATE_RAW) throw new Error("Your browser does not support DecompressionStream.");
  const dot = z.indexOf(".");
  if (dot <= 0) throw new Error("Malformed compressed link payload.");
  const kind = z.slice(0, dot);
  const bytes = _base64UrlToBytes(z.slice(dot + 1));
  const raw = await _inflateRaw(bytes);
  if (kind === "b1") return _unpackIpTokensBinary(raw).join("\n");
  if (kind === "t1") return new TextDecoder("utf-8").decode(raw);
  throw new Error(`Unknown compressed link format: ${kind}`);
}

function extractUrlTokenPayload(raw, maxItems = URL_LIST_MAX_ITEMS, maxChars = URL_LIST_MAX_CHARS) {
  const txt = String(raw || "").trim();
  if (!txt) return { value: "", skippedReason: "" };
  if (txt.length > maxChars * 4) return { value: "", skippedReason: `input exceeds the ${maxChars.toLocaleString()}-char URL limit` };
  const tokens = [];
  for (const line of txt.split(/\r?\n/)) {
    const clean = line.split("#")[0].trim();
    if (!clean) continue;
    for (const tok of clean.split(/[\s,;]+/)) {
      if (tok) tokens.push(tok);
    }
  }
  if (!tokens.length) return { value: "", skippedReason: "" };
  if (tokens.length > maxItems) {
    return { value: "", skippedReason: `${tokens.length.toLocaleString()} items exceeds the ${maxItems}-item URL limit` };
  }
  const joined = tokens.join(",");
  if (joined.length > maxChars) {
    return { value: "", skippedReason: `input exceeds the ${maxChars.toLocaleString()}-char URL limit` };
  }
  return { value: joined, skippedReason: "" };
}

function showLinkLimitNote(noteElId, btnEl, skippedReason, label, infoNote = "") {
  const note = document.getElementById(noteElId);
  if (skippedReason) {
    if (btnEl) {
      if (btnEl.dataset.origTitle === undefined) btnEl.dataset.origTitle = btnEl.getAttribute("title") || "";
      clearTimeout(btnEl._titleTimer);
      btnEl.setAttribute("title", `Copied URL without ${label} (${skippedReason}).`);
      btnEl._titleTimer = setTimeout(() => {
        btnEl.setAttribute("title", btnEl.dataset.origTitle || "");
        delete btnEl.dataset.origTitle;
      }, 4000);
    }
    if (note) {
      clearTimeout(note._hideTimer);
      note.style.color = "var(--warn)";
      note.textContent = `Link copied without ${label} (${skippedReason}).`;
      note.style.display = "block";
      note._hideTimer = setTimeout(() => { note.style.display = "none"; }, 7000);
    }
  } else if (infoNote && note) {
    clearTimeout(note._hideTimer);
    note.style.color = "var(--muted)";
    note.textContent = infoNote;
    note.style.display = "block";
    note._hideTimer = setTimeout(() => { note.style.display = "none"; }, 6000);
  } else if (note) {
    clearTimeout(note._hideTimer);
    note.style.display = "none";
    note.textContent = "";
  }
}

function extractCidrCollapseLinkPayload() {
  if (CIDR_COLLAPSE_FILE_TEXT) {
    return { value: "", skippedReason: "loaded file is too large for a URL" };
  }
  const raw = document.getElementById("cidr-collapse-input")?.value || "";
  if (raw.length > URL_PLAIN_MAX_CHARS * 2) return { value: "", skippedReason: "" };
  return extractUrlTokenPayload(raw, URL_PLAIN_MAX_ITEMS, URL_PLAIN_MAX_CHARS);
}

function buildSingleShareUrl() {
  const url = new URL(window.location.href);
  url.search = "";
  const q = (document.getElementById("lookup-input")?.value || "").trim();
  const incRes = Boolean(document.getElementById("lookup-include-res")?.checked);
  if (q) url.searchParams.set("ip", q.slice(0, 256));
  if (q && incRes) url.searchParams.set("res", "1");
  url.hash = "";
  return url.toString();
}

function syncSingleDeepLink() {
  if (IS_HYDRATING_LINK || MODAL_DEEP_LINK) return;
  const full = buildSingleShareUrl();
  try { history.replaceState(null, "", full); } catch (_) {}
}

function scheduleSingleDeepLinkSync() {
  if (SINGLE_LINK_TIMER) clearTimeout(SINGLE_LINK_TIMER);
  SINGLE_LINK_TIMER = setTimeout(() => {
    SINGLE_LINK_TIMER = 0;
    if (document.getElementById("lookup-single-wrap")?.style.display !== "none") {
      syncSingleDeepLink();
    }
  }, 220);
}

function buildBulkShareUrl(metaOut, preEncoded) {
  const url = new URL(window.location.href);
  url.search = "";
  const incRes = Boolean(document.getElementById("bulk-include-res")?.checked);
  const enc = preEncoded || null;
  if (enc) {
    if (metaOut && typeof metaOut === "object") { metaOut.skippedReason = enc.skippedReason; metaOut.infoNote = enc.note; }
    if (enc.mode === "plain") {
      url.searchParams.set("ips", enc.plain);
      if (incRes) url.searchParams.set("res", "1");
      url.hash = "";
    } else if (enc.mode === "z") {
      url.searchParams.set("mode", "bulk");
      if (incRes) url.searchParams.set("res", "1");
      url.hash = `z=${enc.z}`;
    } else {
      url.searchParams.set("mode", "bulk");
      if (incRes) url.searchParams.set("res", "1");
      url.hash = "";
    }
    return url.toString();
  }
  const payload = extractUrlTokenPayload(document.getElementById("bulk-input")?.value || "", URL_PLAIN_MAX_ITEMS, URL_PLAIN_MAX_CHARS);
  if (metaOut && typeof metaOut === "object") metaOut.skippedReason = payload.skippedReason;
  if (payload.value) {
    url.searchParams.set("ips", payload.value);
    if (incRes) url.searchParams.set("res", "1");
    url.hash = "";
  } else {
    url.searchParams.set("mode", "bulk");
    if (incRes) url.searchParams.set("res", "1");
    url.hash = LAST_HASH_Z.bulk ? `z=${LAST_HASH_Z.bulk}` : "";
  }
  return url.toString();
}

async function syncBulkDeepLink(metaOut, opts = {}) {
  if (IS_HYDRATING_LINK || MODAL_DEEP_LINK) return buildBulkShareUrl(metaOut);
  const explicit = Boolean(opts.explicit);
  if (opts.paramsOnly) {
    const full = buildBulkShareUrl(metaOut);
    if (document.getElementById("lookup-bulk-wrap")?.style.display !== "none") _replaceHistoryIfChanged(full);
    return full;
  }
  if (explicit && BULK_LINK_TIMER) { clearTimeout(BULK_LINK_TIMER); BULK_LINK_TIMER = 0; }
  const enc = await encodeListSharePayload(document.getElementById("bulk-input")?.value || "", { explicit });
  if (enc.mode === "skip_bg") return buildBulkShareUrl(metaOut);
  LAST_HASH_Z.bulk = enc.mode === "z" ? enc.z : "";
  const full = buildBulkShareUrl(metaOut, enc);
  if (document.getElementById("lookup-bulk-wrap")?.style.display !== "none") _replaceHistoryIfChanged(full);
  return full;
}

function scheduleBulkDeepLinkSync() {
  if (BULK_LINK_TIMER) clearTimeout(BULK_LINK_TIMER);
  BULK_LINK_TIMER = setTimeout(() => {
    BULK_LINK_TIMER = 0;
    if (document.getElementById("lookup-bulk-wrap")?.style.display !== "none") {
      syncBulkDeepLink(null, { explicit: false }).catch(() => {});
    }
  }, 300);
}

function getCidrCollapseRawForShare() {
  if (CIDR_COLLAPSE_FILE_TEXT) return CIDR_COLLAPSE_FILE_TEXT;
  return document.getElementById("cidr-collapse-input")?.value || "";
}

function buildCidrShareUrl(metaOut, preEncoded) {
  const url = new URL(window.location.href);
  url.search = "";
  url.searchParams.set("mode", "cidr");
  const p = (document.getElementById("cidr-calc-input")?.value || "").trim();
  const split = document.getElementById("cidr-split-select")?.value || "0";
  const a = (document.getElementById("cidr-ov-a")?.value || "").trim();
  const b = (document.getElementById("cidr-ov-b")?.value || "").trim();
  const keepMask = Boolean(document.getElementById("cidr-collapse-force-mask")?.checked);
  if (p) url.searchParams.set("cidr_p", p.slice(0, 64));
  if (split && split !== "0") url.searchParams.set("cidr_split", split);
  if (a) url.searchParams.set("cidr_a", a.slice(0, 64));
  if (b) url.searchParams.set("cidr_b", b.slice(0, 64));
  if (preEncoded) {
    if (metaOut && typeof metaOut === "object") { metaOut.skippedReason = preEncoded.skippedReason; metaOut.infoNote = preEncoded.note; }
    if (preEncoded.mode === "plain") {
      url.searchParams.set("cidr_col", preEncoded.plain);
      if (keepMask) url.searchParams.set("cidr_keep", "1");
      url.hash = "";
    } else if (preEncoded.mode === "z") {
      if (keepMask) url.searchParams.set("cidr_keep", "1");
      url.hash = `z=${preEncoded.z}`;
    } else {
      url.hash = "";
    }
    return url.toString();
  }
  const col = extractCidrCollapseLinkPayload();
  if (metaOut && typeof metaOut === "object") metaOut.skippedReason = col.skippedReason;
  if (col.value && col.value.length <= URL_PLAIN_MAX_CHARS && parseListTokensForShare(col.value, URL_PLAIN_MAX_ITEMS).tokens.length <= URL_PLAIN_MAX_ITEMS) {
    url.searchParams.set("cidr_col", col.value);
    if (keepMask) url.searchParams.set("cidr_keep", "1");
    url.hash = "";
  } else if (LAST_HASH_Z.cidr) {
    if (keepMask) url.searchParams.set("cidr_keep", "1");
    url.hash = `z=${LAST_HASH_Z.cidr}`;
  } else {
    url.hash = "";
  }
  return url.toString();
}

function scheduleCidrDeepLinkSync(opts = {}) {
  if (CIDR_LINK_TIMER) clearTimeout(CIDR_LINK_TIMER);
  CIDR_LINK_TIMER = setTimeout(() => {
    CIDR_LINK_TIMER = 0;
    if (document.getElementById("lookup-cidr-wrap")?.style.display !== "none") {
      syncCidrDeepLink(null, { explicit: false, paramsOnly: Boolean(opts.paramsOnly) }).catch(() => {});
    }
  }, 300);
}

async function syncCidrDeepLink(metaOut, opts = {}) {
  if (IS_HYDRATING_LINK || MODAL_DEEP_LINK) return buildCidrShareUrl(metaOut);
  const explicit = Boolean(opts.explicit);
  if (opts.paramsOnly || (!explicit && CIDR_COLLAPSE_FILE_TEXT)) {
    const full = buildCidrShareUrl(metaOut);
    if (document.getElementById("lookup-cidr-wrap")?.style.display !== "none") _replaceHistoryIfChanged(full);
    return full;
  }
  if (explicit && CIDR_LINK_TIMER) { clearTimeout(CIDR_LINK_TIMER); CIDR_LINK_TIMER = 0; }
  const enc = await encodeListSharePayload(getCidrCollapseRawForShare(), { explicit });
  if (enc.mode === "skip_bg") return buildCidrShareUrl(metaOut);
  LAST_HASH_Z.cidr = enc.mode === "z" ? enc.z : "";
  const full = buildCidrShareUrl(metaOut, enc);
  if (document.getElementById("lookup-cidr-wrap")?.style.display !== "none") _replaceHistoryIfChanged(full);
  return full;
}

function buildDiffShareUrl(metaOut, preEncoded) {
  const url = new URL(window.location.href);
  url.search = "";
  url.searchParams.set("mode", "diff");
  const a = document.getElementById("diff-preset-a")?.value || "";
  const b = document.getElementById("diff-select-b")?.value || "";
  const sha = document.getElementById("diff-commit-select")?.value || "";
  let skippedReason = "", infoNote = "";
  url.hash = "";
  if (a) {
    url.searchParams.set("diff_a", a);
  } else if (preEncoded) {
    skippedReason = preEncoded.skippedReason;
    infoNote = preEncoded.note;
    if (preEncoded.mode === "plain") url.searchParams.set("diff_raw", preEncoded.plain);
    else if (preEncoded.mode === "z") url.hash = `z=${preEncoded.z}`;
  } else {
    const rawA = extractUrlTokenPayload(document.getElementById("diff-input-a")?.value || "", URL_PLAIN_MAX_ITEMS, URL_PLAIN_MAX_CHARS);
    skippedReason = rawA.skippedReason;
    if (rawA.value) url.searchParams.set("diff_raw", rawA.value);
    else if (LAST_HASH_Z.diff) url.hash = `z=${LAST_HASH_Z.diff}`;
  }
  if (metaOut && typeof metaOut === "object") { metaOut.skippedReason = skippedReason; metaOut.infoNote = infoNote; }
  if (b) url.searchParams.set("diff_b", b);
  if (sha && /^[0-9a-f]{40}$/i.test(sha)) url.searchParams.set("diff_sha", sha);
  if (DIFF_ACTIVE_TAB && VALID_DIFF_TABS.has(DIFF_ACTIVE_TAB)) url.searchParams.set("diff_tab", DIFF_ACTIVE_TAB);
  return url.toString();
}

async function syncDiffDeepLink(metaOut, opts = {}) {
  if (IS_HYDRATING_LINK || MODAL_DEEP_LINK) return buildDiffShareUrl(metaOut);
  const explicit = Boolean(opts.explicit);
  const a = document.getElementById("diff-preset-a")?.value || "";
  if (opts.paramsOnly && !a) {
    const full = buildDiffShareUrl(metaOut);
    if (document.getElementById("lookup-diff-wrap")?.style.display !== "none") _replaceHistoryIfChanged(full);
    return full;
  }
  let enc = null;
  if (explicit && DIFF_LINK_TIMER) { clearTimeout(DIFF_LINK_TIMER); DIFF_LINK_TIMER = 0; }
  if (!a) {
    enc = await encodeListSharePayload(document.getElementById("diff-input-a")?.value || "", { explicit });
    if (enc.mode === "skip_bg") return buildDiffShareUrl(metaOut);
    LAST_HASH_Z.diff = enc.mode === "z" ? enc.z : "";
  } else {
    LAST_HASH_Z.diff = "";
  }
  const full = buildDiffShareUrl(metaOut, enc);
  if (document.getElementById("lookup-diff-wrap")?.style.display !== "none") _replaceHistoryIfChanged(full);
  return full;
}

function scheduleDiffDeepLinkSync() {
  if (DIFF_LINK_TIMER) clearTimeout(DIFF_LINK_TIMER);
  DIFF_LINK_TIMER = setTimeout(() => {
    DIFF_LINK_TIMER = 0;
    if (document.getElementById("lookup-diff-wrap")?.style.display !== "none") {
      syncDiffDeepLink(null, { explicit: false }).catch(() => {});
    }
  }, 300);
}

function setSectionHash(hash) {
  if (IS_HYDRATING_LINK) return;
  replaceUrlState(url => { url.hash = hash; });
}

function jumpToScorecard() {
  setSectionHash("scorecard");
  document.getElementById("scorecard")?.scrollIntoView({ behavior: scrollBehavior() });
}

function jumpToSources() {
  const det = document.getElementById("sources-details");
  if (det) {
    det.open = true;
    setSectionHash("sources");
    det.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
  } else {
    jumpToScorecard();
  }
}

function _setBgInert(on) {
  for (const sel of [".topbar", "#main-content", ".skip-link"]) {
    const el = document.querySelector(sel);
    if (el) {
      if (on) el.setAttribute("inert", "");
      else el.removeAttribute("inert");
    }
  }
}

let lastModalInvoker = null;
function showModal() {
  const m = document.getElementById("sources-modal");
  if (!m.classList.contains("open")) {
    lastModalInvoker = document.activeElement;
  }
  m.classList.add("open");
  _setBgInert(true);
  document.body.style.overflow = "hidden";
  const card = m.querySelector(".modal-card");
  if (card) card.focus({ preventScroll: true });
}
let MODAL_CIDR_STATE = null;
let MODAL_CIDR_TIMER = null;
let MODAL_RENDER_SEQ = 0;

function hideModal() {
  MODAL_RENDER_SEQ++;
  document.getElementById("sources-modal").classList.remove("open");
  _setBgInert(false);
  document.body.style.overflow = "";
  MODAL_CIDR_STATE = null;
  ASN_MODAL_STATE = null;
  ASN_MODAL_SEQ++;
  if (typeof PENDING_COUNTRY_LINK !== "undefined") PENDING_COUNTRY_LINK = null;
  clearTimeout(MODAL_CIDR_TIMER);
  clearTimeout(ENRICH_LINK_TIMER);
  clearTimeout(ASN_MODAL_TIMER);
  clearModalDeepLink();
  if (lastModalInvoker && document.contains(lastModalInvoker) && typeof lastModalInvoker.focus === "function") {
    lastModalInvoker.focus({ preventScroll: true });
  }
  lastModalInvoker = null;
}

function openSourcesModal(title, sub, tagHtml, sources, explainHtml = "") {
  MODAL_RENDER_SEQ++;
  setModalDeepLink(null);
  document.getElementById("sources-modal-title").textContent = title;
  document.getElementById("sources-modal-sub").textContent = sub;
  document.getElementById("sources-modal-tag").innerHTML = tagHtml || "";
  document.getElementById("sources-modal-body").innerHTML = explainHtml + renderSourcesModalTable(sources);
  showModal();
}

function closeSourcesModal() {
  hideModal();
}

function showShortcutsModal() {
  const guideCards = [
    [
      "IP, Domain, ASN & CIDR Lookup",
      "Check single IPs, CIDRs, domains (Google DoH), or ASNs (RIPEstat). Switch tabs for Bulk Lookup (auto-refangs IOCs), CIDR Tool (calculator, overlap checker, collapser with Load File & Load from Link), or Diff Tool (exact BigInt set differences vs latest or historical commits).",
    ],
    [
      "Firewall & Policy List Builder",
      "Pick a ready-made 3-hour bundle or combine any lists, countries, VPN providers, and ASNs using + Add, ∩ Intersect, and − Subtract. Export in 13 formats locally, or copy a single Live /v1/custom API URL that stays auto-updated after every refresh.",
    ],
    [
      "Feed Catalog & EDL Caps",
      "Browse all IPv4, IPv6, SIEM CSV, and Recent Changes feeds. Badges show hardware firewall table fit (≤50k Palo Alto/FortiGate, ≤100k UniFi). Click any row to inspect upstream sources, ASN/country enrichment, and a live CIDR browser.",
    ],
    [
      "Scorecard, VPN Intel & Countries",
      "Every 3-hour build passes anti-poisoning circuit breakers (0 bogons, 0 bloat, never_block compliance, delta bounds) and live VPN/datacenter spot-checks before promotion. Browse all 46+ VPN provider host inventories and 250 ISO-2 country lists.",
    ],
  ].map(([title, text]) => `<div class="help-guide-card"><div class="help-guide-title">${escHtml(title)}</div><div class="muted-sm">${escHtml(text)}</div></div>`).join("");

  const rows = [
    ["/", "Focus IP / Domain / ASN Lookup input (switches to Single if on CIDR/Diff Tool)"],
    ["1", "Switch Lookup panel to Single IP / Domain / ASN mode"],
    ["2", "Switch Lookup panel to Bulk Lookup mode"],
    ["3", "Switch Lookup panel to CIDR Tool mode"],
    ["4", "Switch Lookup panel to Diff Tool mode"],
    ["Ctrl / ⌘ + Enter", "Run Bulk Lookup (while focused in the Bulk textarea)"],
    ["?", "Open this Help Guide, Shortcuts & Deep Links dialog"],
    ["Esc", "Close active modal dialog or open help tooltip"],
  ].map(([k, desc]) => `<tr><td><span class="kbd">${escHtml(k)}</span></td><td class="wrap-cell muted">${escHtml(desc)}</td></tr>`).join("");

  const linkRows = [
    ["?ip=<VALUE>", "Single IP, CIDR, domain, or ASN (add &res=1 for full 24h Residential Proxies)"],
    ["?ips=1.1.1.1,8.8.8.8", "Pre-loaded Bulk Lookup batch (or ?mode=bulk)"],
    ["?asn=AS13335", "ASN Lookup modal (all announced/collapsed CIDRs, breakdown & copy)"],
    ["?list=<KEY>", "List Details modal (add &mtab=cidrs&mq=<FILTER> to browse CIDRs)"],
    ["?history=<KEY>", "Run History chart & delta table for a list"],
    ["?analysis=<KEY>", "Deep List Analysis modal (or ?res_analysis=1 for full Residential Proxies)"],
    ["?vpn_history=ipv4|ipv6", "VPN Recall History chart, alerts & dynamic API-probe table"],
    ["?vpn_intel=1", "VPN Intelligence (tiers, sticky DNS cache, ASN mix & Tier C review clusters)"],
    ["?vpn_analysis=<PROVIDER>", "Per-provider VPN analysis (or ?modal=vpn-analysis / ?modal=vpn-hosts)"],
    ["?country=<CC>", "Country GeoIP lists (or ?country_analysis=<CC> / ?modal=countries-analysis)"],
    ["?mode=cidr", "CIDR Tool (plain ≤10 items; auto-upgrades to compressed #z= fragment up to 16 KB)"],
    ["?mode=diff", "Diff Tool (&diff_a= preset or &diff_raw= / compressed #z= custom Set A, &diff_b=, &diff_sha=, &diff_tab=)"],
    ["?family=ipv4&lists=<KEYS>#builder", "Custom List Builder (auto-builds custom merges; supports &fmt=, &bare=0|1, &excl=)"],
    ["?tab=ipv6&filter=warn&q=tier#catalog", "Feed Catalog tab, quick filter, search, & sort (&sort=, &dir=)"],
    ["?setup=<PLATFORM>#integrations", "Device & SIEM Setup snippet tab (e.g. unifi, cloudflare, fail2ban)"],
    ["#sources", "Jump to and auto-expand Upstream Source Health"],
    ["?modal=api", "Interactive API Explorer & live endpoint tester"],
    ["?modal=excluded-sources", "Sources not included (Q-Feeds, Talos, CrowdSec, AbuseIPDB, etc.)"],
  ].map(([pat, desc]) => `<tr><td class="mono wrap-sub"><code>${escHtml(pat)}</code></td><td class="wrap-cell muted">${escHtml(desc)}</td></tr>`).join("");

  const body = `<div class="group-label" style="margin-top:0;margin-bottom:6px;">Quick Start Guide</div>
    <div class="muted-sm" style="margin-bottom:8px;">Click or hover any <span class="kbd">?</span> badge across the dashboard for contextual help on that tool or metric.</div>
    <div class="help-guide-grid">${guideCards}</div>
    <div class="btn-row" style="margin-bottom:14px;">
      <button type="button" class="btn btn-xs btn-primary" data-action="open-api-modal">Open API Explorer</button>
      <a class="btn btn-xs btn-link-xs" href="https://github.com/ErRoR7/ip-lists/blob/main/docs/ARCHITECTURE.md" target="_blank" rel="noopener noreferrer">Architecture Handbook ↗</a>
      <a class="btn btn-xs btn-link-xs" href="https://github.com/ErRoR7/ip-lists/blob/main/docs/DEVELOPMENT.md" target="_blank" rel="noopener noreferrer">Development Guide ↗</a>
      <a class="btn btn-xs btn-link-xs" href="https://github.com/ErRoR7/ip-lists/blob/main/docs/INTEGRATIONS.md" target="_blank" rel="noopener noreferrer">Setup Guides ↗</a>
      <a class="btn btn-xs btn-link-xs" href="https://github.com/ErRoR7/ip-lists/blob/main/docs/MANIFEST_SCHEMA.md" target="_blank" rel="noopener noreferrer">Manifest Schema ↗</a>
    </div>
    <div class="group-label" style="margin-bottom:6px;">Keyboard Shortcuts</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:14px;">
      <table><thead><tr><th>Key</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>
    </div>
    <div class="group-label" style="margin-bottom:6px;">URL Deep Links</div>
    <div class="muted-sm" style="margin-bottom:8px;">Click <b>Copy Link</b> on any dialog or panel to copy its exact shareable URL. Click <code>ip-lists</code> in the top-left to clear deep links and return home.</div>
    <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:8px;">
      <table><thead><tr><th>Pattern</th><th>Opens</th></tr></thead><tbody>${linkRows}</tbody></table>
    </div>
    <div class="muted-xs">Full 19-row reference (including Scorecard, VPN, DC tier, Enrichment &amp; Builder modal links): <a href="https://github.com/ErRoR7/ip-lists/blob/main/docs/INTEGRATIONS.md#20-siem-analyst-pivot-deep-links" target="_blank" rel="noopener noreferrer">docs/INTEGRATIONS.md#20 ↗</a></div>`;

  openDetailModal(
    "Help Guide, Shortcuts & Deep Links",
    "How every panel works, keyboard navigation, docs, and shareable URLs",
    `<span class="tag tag-neutral">HELP</span>`,
    body
  );
  setModalDeepLink({ modal: "shortcuts" });
}

const HELP_TIP_ICON_SVG = `<svg class="help-tip-ico" viewBox="0 0 16 16" aria-hidden="true"><path d="M5.75 5.9a2.35 2.35 0 0 1 4.5.8c0 1.4-1.5 1.85-2 2.4-.2.2-.25.45-.25.8" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round"/><circle cx="8" cy="12.35" r="1.05" fill="currentColor"/></svg>`;

function renderHelpTip(id, label, bodyHtml) {
  const safeId = escHtml(id);
  const safeLabel = escHtml(label);
  return `<button type="button" class="help-tip-btn" interestfor="${safeId}" popovertarget="${safeId}" popovertargetaction="show" aria-label="${safeLabel}">${HELP_TIP_ICON_SVG}</button><div id="${safeId}" class="help-tip-popover" popover="hint">${bodyHtml}</div>`;
}

let HELP_TOOLTIPS_WIRED = false;
const HELP_TIP_HOVER_TIMERS = new WeakMap();
const HELP_TIP_PINNED = new WeakSet();

function initHelpTooltips(root = document) {
  if (!root || typeof root.querySelectorAll !== "function") return;
  const triggers = root.querySelectorAll("[interestfor], [popovertarget]");
  for (const trigger of triggers) {
    const targetId = trigger.getAttribute("interestfor") || trigger.getAttribute("popovertarget");
    if (!targetId) continue;
    const tip = document.getElementById(targetId);
    if (!tip || tip.getAttribute("popover") !== "hint") continue;
    if (!tip.hasAttribute("role")) tip.setAttribute("role", "tooltip");
    if (trigger.getAttribute("popovertarget") === targetId) {
      if (!trigger.hasAttribute("aria-expanded")) {
        let isOpen = false;
        try { isOpen = tip.matches(":popover-open"); } catch (_) {}
        trigger.setAttribute("aria-expanded", String(isOpen));
      }
      trigger.dataset.tipOwned = "1";
    } else if (!trigger.hasAttribute("aria-describedby")) {
      trigger.setAttribute("aria-describedby", targetId);
    }
  }

  if (HELP_TOOLTIPS_WIRED || typeof document.addEventListener !== "function") return;
  HELP_TOOLTIPS_WIRED = true;

  // Keep aria-expanded synced on all script-owned toggletip triggers from the
  // popover's non-bubbling toggle event (capture phase).
  document.addEventListener("toggle", e => {
    const tip = e.target;
    if (!tip || !tip.id || tip.getAttribute("role") !== "tooltip") return;
    const isOpen = e.newState === "open";
    if (!isOpen) HELP_TIP_PINNED.delete(tip);
    const escId = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(tip.id) : tip.id.replace(/"/g, '\\"');
    document.querySelectorAll(`[data-tip-owned="1"][popovertarget="${escId}"]`).forEach(btn => {
      btn.setAttribute("aria-expanded", String(isOpen));
    });
  }, true);

  // Fallback for browsers where Popover API exists but popover="hint" falls back
  // to "manual": upgrade toggletips to "auto" on beforetoggle so light-dismiss
  // and Escape work cleanly.
  if (typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover") && typeof document.createElement === "function") {
    const probe = document.createElement("div");
    probe.popover = "hint";
    if (probe.popover !== "hint") {
      document.addEventListener("beforetoggle", e => {
        const target = e.target;
        if (!target || !target.id || target.getAttribute("popover") !== "hint") return;
        const escId = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(target.id) : target.id.replace(/"/g, '\\"');
        const isToggletip = Boolean(document.querySelector(`[popovertarget="${escId}"]`));
        if (e.newState === "open" && isToggletip) {
          target.popover = "auto";
        }
      }, true);
    }
  }

  // Hover convenience for browsers without native interestfor support, while
  // honoring WCAG 1.4.13 (hoverable tooltip, persistent, Escape-dismissible).
  const hasNativeInterest = typeof HTMLButtonElement !== "undefined" && "interestForElement" in HTMLButtonElement.prototype;
  const hasPopover = typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover");
  if (!hasNativeInterest && hasPopover) {
    const clearHoverTimers = (tip) => {
      const t = HELP_TIP_HOVER_TIMERS.get(tip);
      if (t) {
        clearTimeout(t.open);
        clearTimeout(t.close);
        HELP_TIP_HOVER_TIMERS.delete(tip);
      }
    };
    const showTipSafe = (tip, trigger) => {
      try {
        if (tip.matches(":popover-open")) return;
        try { tip.showPopover({ source: trigger }); } catch (_) { tip.showPopover(); }
      } catch (_) {}
    };
    const hideTipSafe = (tip) => {
      if (HELP_TIP_PINNED.has(tip)) return;
      try {
        if (tip.matches(":popover-open")) tip.hidePopover();
      } catch (_) {}
    };
    const scheduleClose = (tip) => {
      clearHoverTimers(tip);
      const close = setTimeout(() => hideTipSafe(tip), 170);
      HELP_TIP_HOVER_TIMERS.set(tip, { open: null, close });
    };

    document.addEventListener("click", e => {
      if (!(e.target instanceof Element)) return;
      const btn = e.target.closest(".help-tip-btn[popovertarget]");
      if (!btn) return;
      const tip = document.getElementById(btn.getAttribute("popovertarget"));
      if (tip) {
        clearHoverTimers(tip);
        HELP_TIP_PINNED.add(tip);
      }
    }, true);

    document.addEventListener("pointerenter", e => {
      if (e.pointerType !== "mouse" || !(e.target instanceof Element)) return;
      if (e.target.matches(".help-tip-btn[interestfor]")) {
        const tip = document.getElementById(e.target.getAttribute("interestfor"));
        if (!tip) return;
        clearHoverTimers(tip);
        const open = setTimeout(() => showTipSafe(tip, e.target), 180);
        HELP_TIP_HOVER_TIMERS.set(tip, { open, close: null });
      } else if (e.target.matches(".help-tip-popover")) {
        clearHoverTimers(e.target);
      }
    }, true);

    document.addEventListener("pointerleave", e => {
      if (e.pointerType !== "mouse" || !(e.target instanceof Element)) return;
      if (e.target.matches(".help-tip-btn[interestfor]")) {
        const tip = document.getElementById(e.target.getAttribute("interestfor"));
        if (tip) scheduleClose(tip);
      } else if (e.target.matches(".help-tip-popover")) {
        scheduleClose(e.target);
      }
    }, true);
  }
}

const API_EXPLORER_ENDPOINTS = [
  {
    id: "custom",
    method: "GET",
    title: "Dynamic Auto-Updating Custom List",
    desc: "Union (lists), intersect (intersect), carve-out (excl), ASN lookup (asn:NNNNN), prefix/size guardrails, stats=1 JSON summary, and all 13 firewall/SIEM formats.",
    defaultPath: "/v1/custom?family=ipv4&lists=ultimate_vpn_ipv4&intersect=country:US&stats=1",
  },
  {
    id: "lookup",
    method: "GET",
    title: "Single IP Lookup & VPN Attribution",
    desc: "Checks an IPv4 or IPv6 against all published lists (including WARP, iCloud Private Relay, Unannounced, Malware Consensus & Trusted Allowlist). Add ?vpn=1 for forced host attribution or ?res=1 for Top 100k residential proxies.",
    defaultPath: "/v1/lookup/1.1.1.1",
  },
  {
    id: "bulk",
    method: "POST",
    title: "Bulk IP Lookup (up to 100 IPs)",
    desc: "Batch-check up to 100 IPv4/IPv6 addresses in a single request with single-pass VPN attribution (also supports GET /v1/lookup/bulk?ips=...).",
    defaultPath: "/v1/lookup/bulk",
    defaultBody: JSON.stringify({ ips: ["1.1.1.1", "23.130.104.129"], vpn: true }, null, 2),
  },
  {
    id: "vpn",
    method: "GET",
    title: "Per-Provider VPN Feeds & Manifest",
    desc: "Fetch the full provider manifest (/v1/vpn) or an individual provider's plain-text IPv4/IPv6 list (/v1/vpn/:slug?family=ipv4|ipv6).",
    defaultPath: "/v1/vpn/mullvad?family=ipv4",
  },
  {
    id: "country",
    method: "GET",
    title: "Per-Country GeoIP Feeds & Manifest",
    desc: "Fetch the country index (/v1/country) or any ISO-2 country's collapsed CIDR list (/v1/country/:cc?family=ipv4|ipv6).",
    defaultPath: "/v1/country/IS?family=ipv4",
  },
];

function showApiExplorerModal() {
  const cards = API_EXPLORER_ENDPOINTS.map((ep, idx) => {
    const isPost = ep.method === "POST";
    const bodyBox = isPost
      ? `<textarea id="api-body-${idx}" class="url-field mono" rows="3" style="margin-top:6px;margin-bottom:0;font-size:11.5px;resize:vertical;" aria-label="JSON request body for ${escHtml(ep.title)}">${escHtml(ep.defaultBody || "")}</textarea>`
      : "";
    return `<div class="api-endpoint-card">
      <div class="api-endpoint-head">
        <span class="api-method-badge${isPost ? " post" : ""}">${escHtml(ep.method)}</span>
        <b style="font-size:13px;">${escHtml(ep.title)}</b>
      </div>
      <div class="muted-sm" style="margin-bottom:6px;">${escHtml(ep.desc)}</div>
      <div class="api-test-row">
        <input id="api-path-${idx}" class="search-box mono" value="${escHtml(ep.defaultPath)}" aria-label="Endpoint path for ${escHtml(ep.title)}" style="flex:1;min-width:min(220px,100%);font-size:11.5px;" />
        <button type="button" class="btn btn-xs btn-primary" data-action="api-run-test" data-idx="${idx}">Run Live</button>
        <button type="button" class="btn btn-xs" data-action="api-copy-curl" data-idx="${idx}">Copy curl</button>
      </div>
      ${bodyBox}
      <div id="api-out-${idx}" class="api-test-out">
        <div id="api-meta-${idx}" class="mono muted-xs"></div>
        <pre id="api-pre-${idx}"></pre>
      </div>
    </div>`;
  }).join("");

  const body = `<div class="muted-sm" style="margin-bottom:12px;">
    Base URL: <code class="mono">${escHtml(API_BASE)}</code> · Zero API key required · Edge-cached 15m (lists auto-refresh every 3h).
    Full reference: <a href="https://github.com/ErRoR7/ip-lists/blob/main/cloudflare/lookup-api/README.md" target="_blank" rel="noopener noreferrer">cloudflare/lookup-api/README.md ↗</a>
    ${renderHelpTip("tip-modal-api-cache", "Help for API caching and limits", `<b>Edge Caching &amp; Limits:</b><ul><li><b>Upstream fetches:</b> cached 15m at the Cloudflare edge (RIPEstat ASNs cached 6h).</li><li><b><code>X-Cache</code> header:</b> reports <code>HIT</code>/<code>MISS</code> on custom Cloudflare domains; on <code>*.workers.dev</code>, Cloudflare's <code>caches.default</code> is a no-op so it shows <code>MISS</code> while still using edge-cached upstream fetches.</li><li><b><code>/v1/custom</code> cap:</b> up to 40 unique upstream fetches combined across <code>lists</code>, <code>intersect</code>, and <code>excl</code>. Add <code>&amp;stats=1</code> to inspect counts without downloading the full body.</li></ul>`)}
  </div>${cards}`;

  openDetailModal(
    "Lookup & Custom List API Explorer",
    "Live interactive tester against the Cloudflare Worker edge API",
    `<span class="tag tag-good">LIVE API</span>`,
    body
  );
  setModalDeepLink({ modal: "api" });
}

function _normalizeApiExplorerPath(rawPath, fallback) {
  let s = String(rawPath || fallback || "/").trim();
  if (s.startsWith(API_BASE)) s = s.slice(API_BASE.length);
  else if (/^https?:\/\//i.test(s)) {
    try { const u = new URL(s); s = u.pathname + u.search; } catch (_) {}
  }
  return s.startsWith("/") ? s : `/${s}`;
}

async function runApiExplorerTest(idx, btn) {
  const ep = API_EXPLORER_ENDPOINTS[idx];
  if (!ep) return;
  const seq = MODAL_RENDER_SEQ;
  const safePath = _normalizeApiExplorerPath(document.getElementById(`api-path-${idx}`)?.value, ep.defaultPath);
  const fullUrl = `${API_BASE}${safePath}`;
  const outWrap = document.getElementById(`api-out-${idx}`);
  const metaEl = document.getElementById(`api-meta-${idx}`);
  const preEl = document.getElementById(`api-pre-${idx}`);
  if (outWrap) outWrap.style.display = "block";
  if (metaEl) { metaEl.style.color = "var(--muted)"; metaEl.textContent = `Fetching ${fullUrl}…`; }
  if (preEl) preEl.textContent = "";
  const opts = { method: ep.method, headers: {} };
  if (ep.method === "POST") {
    const rawBody = document.getElementById(`api-body-${idx}`)?.value || ep.defaultBody || "{}";
    try { JSON.parse(rawBody); } catch (jErr) {
      if (metaEl) { metaEl.style.color = "var(--bad)"; metaEl.textContent = `Invalid JSON body: ${jErr.message}`; }
      return;
    }
    opts.headers["Content-Type"] = "application/json";
    opts.body = rawBody;
  }
  if (btn) btn.disabled = true;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);
  opts.signal = ctrl.signal;
  const t0 = performance.now();
  try {
    const resp = await fetch(fullUrl, opts);
    const ms = Math.round(performance.now() - t0);
    const txt = await resp.text();
    if (seq !== MODAL_RENDER_SEQ) return;
    const hdrParts = [`HTTP ${resp.status}`, `${ms} ms`];
    for (const h of ["X-IP-Lists-Count", "X-IP-Lists-Unique-IPs", "X-IP-Lists-Broadest-Prefix", "X-Cache"]) {
      const v = resp.headers.get(h);
      if (v) hdrParts.push(`${h.replace("X-IP-Lists-", "")}: ${v}`);
    }
    if (metaEl) {
      metaEl.textContent = hdrParts.join(" · ");
      metaEl.style.color = resp.ok ? "var(--good)" : "var(--bad)";
    }
    const lines = txt.split("\n");
    let preview = lines.slice(0, 60).join("\n");
    const lineTrunc = lines.length > 60;
    const byteTrunc = preview.length > 12000;
    if (byteTrunc) preview = preview.slice(0, 12000);
    if (byteTrunc || lineTrunc) {
      preview += `\n… (truncated${lineTrunc ? `; +${(lines.length - 60).toLocaleString()} more lines` : ""}${byteTrunc ? "; >12 KB preview cap" : ""})`;
    }
    if (preEl) preEl.textContent = preview;
  } catch (err) {
    if (seq !== MODAL_RENDER_SEQ) return;
    if (metaEl) {
      metaEl.textContent = err?.name === "AbortError" ? "Request timed out after 15s." : `Request failed: ${err.message}`;
      metaEl.style.color = "var(--bad)";
    }
  } finally {
    clearTimeout(timer);
    if (btn) btn.disabled = false;
  }
}

function copyApiExplorerCurl(idx, btn) {
  const ep = API_EXPLORER_ENDPOINTS[idx];
  if (!ep) return;
  const safePath = _normalizeApiExplorerPath(document.getElementById(`api-path-${idx}`)?.value, ep.defaultPath);
  const fullUrl = `${API_BASE}${safePath}`;
  const sq = s => `'${String(s).replace(/'/g, "'\\''")}'`;
  let cmd;
  if (ep.method === "POST") {
    const rawBody = (document.getElementById(`api-body-${idx}`)?.value || ep.defaultBody || "{}").replace(/\s+/g, " ").trim();
    cmd = `curl -s -X POST ${sq(fullUrl)} -H "Content-Type: application/json" -d ${sq(rawBody)}`;
  } else {
    cmd = `curl -fsSL ${sq(fullUrl)}`;
  }
  copyText(cmd, btn);
}

function showExcludedSourcesModal() {
  const renderSection = (title, note, items) => {
    const rows = items.map(([name, url, reason]) => {
      const linkHref = url ? safeUrl(url) : "";
      const nameHtml = linkHref
        ? `<a href="${escHtml(linkHref)}" target="_blank" rel="noopener noreferrer" style="font-weight:600;">${escHtml(name)} ↗</a>`
        : `<b>${escHtml(name)}</b>`;
      return `<tr><td style="white-space:nowrap;">${nameHtml}</td><td class="wrap-cell muted">${escHtml(reason)}</td></tr>`;
    }).join("");
    return `<div class="group-label" style="margin-bottom:4px;">${escHtml(title)}</div>
      <div class="muted-sm" style="margin-bottom:6px;">${escHtml(note)}</div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-bottom:14px;">
        <table><thead><tr><th>Feed / Source</th><th>Why it is not aggregated here</th></tr></thead><tbody>${rows}</tbody></table>
      </div>`;
  };

  const licenseGated = [
    ["Q-Feeds", "https://qfeeds.com/", "Requires a free or paid account and EULA §3 prohibits redistributing feed data publicly."],
    ["Cisco Talos / Snort", "https://snort.org/downloads/ip-block-list/terms", "Public IP blocklist requires accepting Snort/Talos license terms before download."],
    ["CrowdSec", "https://www.crowdsec.net/", "Community blocklist and CTI API require an account/API key and restrict public mirroring."],
    ["AbuseIPDB", "https://www.abuseipdb.com/", "Blacklist API requires a personal API key and prohibits bulk redistribution. The borestad s100 (1d) mirror is tracked read-only on the scorecard as a canary, never redistributed."],
    ["abuse.ch URLhaus", "https://urlhaus.abuse.ch/", "Legacy anonymous endpoints return 410 Gone (Oct 2026); now requires a free personal Auth-Key."],
    ["abuse.ch ThreatFox", "https://threatfox.abuse.ch/", "Legacy anonymous endpoints return 410 Gone (Oct 2026); now requires a free personal Auth-Key."],
    ["IPv64 / Honeypot64", "https://ipv64.net/v64_blocklists", "v64 Honeypot blocklist requires an account / Node64 sensor + personal token and cannot be redistributed publicly."],
    ["drb-ra/C2IntelFeeds", "https://github.com/drb-ra/C2IntelFeeds", "Licensed CC BY-NC-SA 4.0 (NonCommercial/ShareAlike). IPC2s-30day.csv is tracked read-only on the scorecard as a blind-spot benchmark; unverified RMM/KVM/security-tool feeds have high FP risk."],
  ];

  const policyExcluded = [
    ["FireHOL Level 1", "https://iplists.firehol.org/", "Bundles fullbogons (~611M IPs), which conflicts with this repo's zero-bogon policy; the other 3 feeds in Level 1 (DShield, Feodo, Spamhaus DROP) are already included."],
    ["FireHOL extras (myip, cybercrime, dshield_1d, botscout_1d)", "https://iplists.firehol.org/", "dshield_1d and botscout_1d duplicate ingested feeds; myip (~64% cloud/bots) and cybercrime (~30% cloud) heavily overlap Tier-1 cloud/allowlists."],
    ["SANS ISC Top 500", "https://isc.sans.edu/api/", "Tracked read-only on the scorecard instead of ingested (~92–97% already covered) to preserve an independent honeypot canary."],
    ["ThreatView High-Conf", "https://threatview.io/", "Contains bogus/edge IPs (e.g. 0.0.0.2, 1.0.0.0), lacks a timestamp header, and ~88% of non-cloud IPs are already covered."],
    ["VoIPBL", "https://www.voipbl.org/", "Large (~133k netblocks) SIP/PBX-specific list with broad CIDRs (~8.8% hitting Tier-1 cloud/CDN). Add directly on VoIP/PBX firewalls if needed."],
    ["TheSpeedX SOCKS5", "https://github.com/TheSpeedX/PROXY-List", "No timestamp header, smaller (~2.2k), and redundant with Monosans, IPLocate, and Proxifly."],
    ["Tor non-exit relays", "https://metrics.torproject.org/onionoo.html", "Only running Tor exit nodes are blocked; guard and middle relays are excluded by design to minimize collateral impact."],
    ["IPv64 DoH, Geo & UA lists", "https://ipv64.net/v64_blocklists", "240+ per-country/continent lists would bloat git history; DoH egress lists and ai.robots.txt User-Agent tokens are out of scope for threat/egress IP lists."],
    ["Secondary GitHub mirrors", "", "Redundant re-aggregators (e.g. ThreatHive, bitwire-it) are omitted in favor of direct primary upstream feeds to keep overlap low and provenance clear."],
  ];

  const noOfficialFeed = [
    ["Meta AI crawlers", "", "meta-externalagent, meta-webindexer, and meta-externalfetcher publish user-agent strings and documentation, not an official JSON/TXT IP range feed."],
    ["ByteDance (Bytespider)", "", "No official public IP prefix list is published for Bytespider."],
    ["xAI (Grok)", "", "No official public IP prefix list is published for Grok crawlers."],
    ["Cohere & DeepSeek", "", "Neither vendor currently publishes a machine-readable official IP range file."],
    ["MistralAI-Training", "", "Only MistralAI-User and MistralAI-Index are published as JSON IP files; MistralAI-Training has no separate IP file."],
    ["Google-Extended & Applebot-Extended", "", "robots.txt opt-out tokens only — they share IP ranges with Googlebot and Applebot rather than having separate egress lists."],
  ];

  const archived = [
    ["montysecurity/C2-Tracker", "https://github.com/montysecurity/C2-Tracker", "Repository archived on April 13, 2026; data/all.txt returns HTTP 404."],
  ];

  const body = `<div class="muted-sm" style="margin-bottom:12px;">These well-known feeds are <b>not</b> mirrored into <code>ip-lists</code>. For license- or account-gated feeds, register directly and add them as a separate feed on your firewall or SIEM alongside these lists.</div>`
    + renderSection(
      "License / Account-Gated (Add Directly to Your Firewall)",
      "Reputable threat intel feeds that require your own account, API key, or license acceptance and cannot be redistributed in a public GitHub repository.",
      licenseGated
    )
    + renderSection(
      "Intentionally Excluded (Policy or Redundancy)",
      "Publicly reachable feeds skipped to preserve zero-bogon hygiene, direct provenance, and low false positives.",
      policyExcluded
    )
    + renderSection(
      "No Official IP Range File Published",
      "Notable AI crawlers and bots that cannot be included reliably until the vendor publishes an authoritative IP list.",
      noOfficialFeed
    )
    + renderSection(
      "Archived / Retired",
      "Previously popular feeds that are no longer maintained or whose upstream endpoints return errors.",
      archived
    );

  openDetailModal(
    "Sources Not Included",
    "License-gated, account-required, policy-excluded, unpublished, and retired feeds",
    `<span class="tag tag-neutral">POLICY</span>`,
    body
  );
  setModalDeepLink({ modal: "excluded-sources" });
}

function jumpToCatalogTab(tab) {
  catalogTab = VALID_CATALOG_TABS.has(tab) ? tab : "ipv4";
  document.querySelectorAll("#catalog-tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === catalogTab));
  syncSegPressed("#catalog-tabs");
  renderCatalog();
  syncCatalogDeepLink();
  document.getElementById("catalog")?.scrollIntoView({ behavior: scrollBehavior() });
}

function jumpToRecentChanges() {
  jumpToCatalogTab("changes");
}

document.addEventListener("keydown", e => {
  if (e.key === "Escape") {
    try {
      if (document.querySelector(".help-tip-popover:popover-open")) return;
    } catch (_) {}
    const m = document.getElementById("sources-modal");
    if (m && m.classList.contains("open")) closeSourcesModal();
  }
});

// Global keyboard shortcuts (ignored while typing or while a modal is open).
document.addEventListener("keydown", e => {
  const m = document.getElementById("sources-modal");
  if (m && m.classList.contains("open")) return;
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const tag = (document.activeElement?.tagName || "").toUpperCase();
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || document.activeElement?.isContentEditable) return;

  if (e.key === "/") {
    e.preventDefault();
    const bulkWrap = document.getElementById("lookup-bulk-wrap");
    document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
    if (bulkWrap && bulkWrap.style.display !== "none") {
      document.getElementById("bulk-input")?.focus();
    } else {
      setLookupMode("single", true);
      const inp = document.getElementById("lookup-input");
      inp?.focus();
      inp?.select();
    }
  } else if (e.key === "1") {
    e.preventDefault();
    setLookupMode("single");
    document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
    document.getElementById("lookup-input")?.focus();
  } else if (e.key === "2") {
    e.preventDefault();
    setLookupMode("bulk");
    document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
    document.getElementById("bulk-input")?.focus();
  } else if (e.key === "3") {
    e.preventDefault();
    setLookupMode("cidr");
    document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
    document.getElementById("cidr-calc-input")?.focus();
  } else if (e.key === "4") {
    e.preventDefault();
    setLookupMode("diff");
    document.getElementById("lookup")?.scrollIntoView({ behavior: scrollBehavior() });
    document.getElementById("diff-input-a")?.focus();
  } else if (e.key === "?") {
    e.preventDefault();
    showShortcutsModal();
  }
});

// Pressing Enter inside ASN builder input, API Explorer paths, or Profile Name triggers action.
document.addEventListener("keydown", e => {
  if (e.key !== "Enter" || !(e.target instanceof Element)) return;
  if (e.target.id === "builder-asn-input") {
    e.preventDefault();
    document.querySelector('[data-action="builder-add-asn"]')?.click();
  } else if (e.target.id === "profile-name-input") {
    e.preventDefault();
    saveBuilderProfile();
  } else if (/^api-path-(\d+)$/.test(e.target.id)) {
    e.preventDefault();
    const idx = Number(RegExp.$1);
    const runBtn = document.querySelector(`[data-action="api-run-test"][data-idx="${idx}"]`);
    runApiExplorerTest(idx, runBtn);
  } else if (e.target.id === "cidr-collapse-check-input") {
    onCidrCollapseCheckKeydown(e, e.target);
  }
});

// Focus trap: keep Tab cycling cleanly inside visible enabled controls in the open modal dialog.
document.addEventListener("keydown", e => {
  if (e.key !== "Tab") return;
  const m = document.getElementById("sources-modal");
  if (!m || !m.classList.contains("open")) return;
  const card = m.querySelector(".modal-card");
  const focusables = [...m.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')]
    .filter(el => !el.disabled && el.getAttribute("aria-hidden") !== "true" && el.offsetParent !== null);
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  if (e.shiftKey) {
    if (active === first || active === card || !m.contains(active)) {
      e.preventDefault();
      last.focus();
    }
  } else if (active === last || !m.contains(active)) {
    e.preventDefault();
    first.focus();
  }
});

// Delegated activation for data-action controls. Values travel in data-*
// attributes (HTML-attribute context, escaped with escHtml at render time)
// instead of being interpolated into inline onclick JS string literals.
document.addEventListener("click", e => {
  if (!(e.target instanceof Element)) return;
  // Copy buttons carry their payload in data-copy for the same reason.
  const cp = e.target.closest("[data-copy]");
  if (cp) { copyText(cp.getAttribute("data-copy"), cp); return; }
  const el = e.target.closest("[data-action]");
  if (!el) return;
  // A nested interactive element without its own data-action (e.g. the
  // "Raw" link inside a clickable catalog row) must not also trigger the
  // row's action.
  const inner = e.target.closest("a, button, input, select, textarea, label");
  if (inner && inner !== el && el.contains(inner) && !inner.hasAttribute("data-action")) return;
  // Don't hijack drag-selection of text inside clickable table rows or cards.
  if (el.tagName === "TR" && (window.getSelection()?.toString() || "").trim().length > 0) return;
  if (el.hasAttribute("data-prevent")) e.preventDefault();
  if (el.hasAttribute("data-stop")) e.stopPropagation();
  const a = el.getAttribute("data-action");
  if (a === "show-list") showListSources(el.getAttribute("data-key"));
  else if (a === "show-selected-sources") showSelectedSourcesModal();
  else if (a === "select-bundle") selectBundle(el.getAttribute("data-key"));
  else if (a === "builder-add-country") {
    const sel = document.getElementById("builder-country-select");
    const cc = String(sel?.value || "").trim().toUpperCase();
    if (/^[A-Z]{2}$/.test(cc)) {
      const k = `country:${cc}`;
      setExcludedExtraKey(k, false);
      setIntersectExtraKey(k, false);
      selectedKeys.add(k);
      renderBuilder();
      syncBuilderDeepLink();
    }
  }
  else if (a === "builder-int-country") {
    const sel = document.getElementById("builder-country-select");
    const cc = String(sel?.value || "").trim().toUpperCase();
    if (/^[A-Z]{2}$/.test(cc)) {
      setIntersectExtraKey(`country:${cc}`, true);
      renderBuilder();
      syncBuilderDeepLink();
    }
  }
  else if (a === "builder-sub-country") {
    const sel = document.getElementById("builder-country-select");
    const cc = String(sel?.value || "").trim().toUpperCase();
    if (/^[A-Z]{2}$/.test(cc)) {
      setExcludedExtraKey(`country:${cc}`, true);
      renderBuilder();
      syncBuilderDeepLink();
    }
  }
  else if (a === "builder-add-vpn") {
    const sel = document.getElementById("builder-vpn-select");
    const slug = String(sel?.value || "").trim().toLowerCase();
    if (/^[a-z0-9_]+$/.test(slug)) {
      const k = `vpn:${slug}`;
      setExcludedExtraKey(k, false);
      setIntersectExtraKey(k, false);
      selectedKeys.add(k);
      renderBuilder();
      syncBuilderDeepLink();
    }
  }
  else if (a === "builder-int-vpn") {
    const sel = document.getElementById("builder-vpn-select");
    const slug = String(sel?.value || "").trim().toLowerCase();
    if (/^[a-z0-9_]+$/.test(slug)) {
      setIntersectExtraKey(`vpn:${slug}`, true);
      renderBuilder();
      syncBuilderDeepLink();
    }
  }
  else if (a === "builder-sub-vpn") {
    const sel = document.getElementById("builder-vpn-select");
    const slug = String(sel?.value || "").trim().toLowerCase();
    if (/^[a-z0-9_]+$/.test(slug)) {
      setExcludedExtraKey(`vpn:${slug}`, true);
      renderBuilder();
      syncBuilderDeepLink();
    }
  }
  else if (a === "builder-add-asn" || a === "builder-int-asn" || a === "builder-sub-asn") {
    const inp = document.getElementById("builder-asn-input");
    const hint = document.getElementById("builder-asn-hint");
    const raw = (inp?.value || "").trim();
    const m = raw.match(/^(?:as)?([1-9]\d{0,9})$/i);
    if (m) {
      if (hint) { hint.textContent = ""; hint.style.display = "none"; }
      const k = `asn:${m[1]}`;
      if (a === "builder-add-asn") {
        setExcludedExtraKey(k, false);
        setIntersectExtraKey(k, false);
        selectedKeys.add(k);
      } else if (a === "builder-int-asn") {
        setIntersectExtraKey(k, true);
      } else {
        setExcludedExtraKey(k, true);
      }
      if (inp) inp.value = "";
      renderBuilder();
      syncBuilderDeepLink();
    } else if (hint) {
      hint.textContent = "Enter a valid ASN number (e.g. AS13335 or 13335).";
      hint.style.display = "block";
      inp?.focus();
    }
  }
  else if (a === "builder-toggle-sub") {
    const k = el.getAttribute("data-key") || "";
    if (k) {
      const isNowSub = getTextareaTokens("custom-exclude-input", false).includes(k);
      setExcludedExtraKey(k, !isNowSub);
      renderBuilder();
      syncBuilderDeepLink();
    }
  }
  else if (a === "builder-toggle-int") {
    const k = el.getAttribute("data-key") || "";
    if (k) {
      const isNowInt = getTextareaTokens("custom-intersect-input", false).includes(k);
      setIntersectExtraKey(k, !isNowInt);
      renderBuilder();
      syncBuilderDeepLink();
    }
  }
  else if (a === "builder-remove-extra") {
    const k = el.getAttribute("data-key") || "";
    if (k) { selectedKeys.delete(k); renderBuilder(); syncBuilderDeepLink(); }
  }
  else if (a === "builder-remove-excl-extra") {
    const k = el.getAttribute("data-key") || "";
    if (k) { setExcludedExtraKey(k, false); renderBuilder(); syncBuilderDeepLink(); }
  }
  else if (a === "builder-remove-int-extra") {
    const k = el.getAttribute("data-key") || "";
    if (k) { setIntersectExtraKey(k, false); renderBuilder(); syncBuilderDeepLink(); }
  }
  else if (a === "builder-quick-op") {
    const k = normalizeAnyBuilderToken(el.getAttribute("data-key") || "");
    const op = el.getAttribute("data-op") || "add";
    if (k) {
      if (op === "sub") setExcludedExtraKey(k, true);
      else if (op === "int") setIntersectExtraKey(k, true);
      else {
        setExcludedExtraKey(k, false);
        setIntersectExtraKey(k, false);
        selectedKeys.add(k);
      }
      renderBuilder();
      syncBuilderDeepLink();
      flashButtonLabel(el, op === "sub" ? "− Sub ✓" : (op === "int" ? "∩ Int ✓" : "+ Added ✓"));
    }
  }
  else if (a === "builder-calc-exact") {
    scheduleExactBuilderStats(true, 0);
  }
  else if (a === "lookup-modal") lookupFromModal(el.getAttribute("data-ip"));
  else if (a === "quick-lookup") quickLookup(el.getAttribute("data-ip"));
  else if (a === "vpn-provider") showVpnProviderModal(el.getAttribute("data-prov"), el.getAttribute("data-list") || "ultimate_vpn_ipv4");
  else if (a === "vpn-show-more") showVpnMoreModal(el.getAttribute("data-list") || "ultimate_vpn_ipv4", Number(el.getAttribute("data-offset") || 0));
  else if (a === "countries-show-more") showCountriesMoreModal(Number(el.getAttribute("data-offset") || 23));
  else if (a === "country-detail") showCountryModal(el.getAttribute("data-cc") || "");
  else if (a === "vpn-hosts-browser") showVpnAllHostsModal(el.getAttribute("data-prov") || "", el.getAttribute("data-query") || "");
  else if (a === "vpn-analysis") showVpnAnalysisModal();
  else if (a === "vpn-provider-analysis") showVpnProviderAnalysisModal(el.getAttribute("data-prov") || "");
  else if (a === "countries-analysis") showCountriesAnalysisModal();
  else if (a === "country-analysis") showCountryAnalysisModal(el.getAttribute("data-cc") || "");
  else if (a === "vpn-dl-prov") downloadVpnProviderData(el.getAttribute("data-prov") || "", el.getAttribute("data-fmt") || "csv", el);
  else if (a === "vpn-copy-ips") copyVpnProviderIps(el.getAttribute("data-prov") || "", el.getAttribute("data-fam") || "ipv4", el);
  else if (a === "vpn-host-filter") {
    const prov = el.getAttribute("data-prov") || "";
    const wrap = document.getElementById("vpn-all-hosts-browser");
    const sel = wrap ? wrap.querySelector("select") : null;
    if (sel) {
      sel.value = prov;
      sel.dispatchEvent(new Event("change"));
      wrap.scrollIntoView({ behavior: scrollBehavior() });
    }
  }
  else if (a === "dc-tier") showDcTierModal(el.getAttribute("data-tier"), el.getAttribute("data-provider") || "");
  else if (a === "scorecard-detail") showScorecardDetail(el.getAttribute("data-kind"));
  else if (a === "trace-lookup-source") traceLookupSource(el.getAttribute("data-key"), el);
  else if (a === "inspect-bulk") inspectFromBulk(el.getAttribute("data-query"));
  else if (a === "jump-scorecard") jumpToScorecard();
  else if (a === "jump-sources") jumpToSources();
  else if (a === "excluded-sources") showExcludedSourcesModal();
  else if (a === "api-explorer") showApiExplorerModal();
  else if (a === "api-run-test") runApiExplorerTest(Number(el.getAttribute("data-idx") || 0), el);
  else if (a === "api-copy-curl") copyApiExplorerCurl(Number(el.getAttribute("data-idx") || 0), el);
  else if (a === "jump-changes") jumpToRecentChanges();
  else if (a === "jump-catalog") jumpToCatalogTab(el.getAttribute("data-tab") || "ipv4");
  else if (a === "modal-tab-sources") switchModalListTab("sources");
  else if (a === "modal-browse-cidrs") openModalCidrBrowser(el.getAttribute("data-key"));
  else if (a === "modal-cidr-prev") stepModalCidrPage(-1);
  else if (a === "modal-cidr-next") stepModalCidrPage(1);
  else if (a === "enrich-sort") sortEnrichTable(el.getAttribute("data-table"), el.getAttribute("data-col"));
  else if (a === "lookup-asn" || a === "asn-open-modal") openAsnModal(el.getAttribute("data-asn"));
  else if (a === "asn-tab-cidrs") switchAsnModalTab("cidrs");
  else if (a === "asn-tab-breakdown") switchAsnModalTab("breakdown");
  else if (a === "asn-fam") setAsnModalFilter("family", el.getAttribute("data-fam") || "all");
  else if (a === "asn-verdict") setAsnModalFilter("verdict", el.getAttribute("data-verdict") || "all");
  else if (a === "asn-toggle-collapse") toggleAsnModalCollapsed();
  else if (a === "asn-copy-all") copyAsnCidrs("all", el);
  else if (a === "asn-copy-v4") copyAsnCidrs("ipv4", el);
  else if (a === "asn-copy-v6") copyAsnCidrs("ipv6", el);
  else if (a === "asn-copy-vis") copyAsnCidrs("filtered", el);
  else if (a === "asn-dl-txt") downloadAsnTxt();
  else if (a === "asn-dl-csv") exportAsnModalCsv();
  else if (a === "asn-prev") stepAsnModalPage(-1);
  else if (a === "asn-next") stepAsnModalPage(1);
  else if (a === "asn-sort") sortAsnModalTable(el.getAttribute("data-table"), el.getAttribute("data-col"));
  else if (a === "inline-asn-sort") sortInlineAsnTable(el.getAttribute("data-col"));
  else if (a === "show-history") showHistoryModal(el.getAttribute("data-key"));
  else if (a === "vpn-history") showVpnRecallHistoryModal(el.getAttribute("data-family"));
  else if (a === "ext-recall") showExternalRecallModal(el.getAttribute("data-id"));
  else if (a === "vpn-intel") showVpnIntelligenceModal();
  else if (a === "list-analysis") showListAnalysisModal(el.getAttribute("data-key"));
  else if (a === "diff-list") diffListFromModal(el.getAttribute("data-key"));
  else if (a === "catalog-sort") sortCatalogTable(el.getAttribute("data-col"));
  else if (a === "sources-sort") sortSourcesTable(el.getAttribute("data-col"));
  else if (a === "copy-pinned-sha") pinAndCopyCommitShaUrl(el.getAttribute("data-file"), el, document.getElementById("modal-pin-status"));
  else if (a === "download-enriched") downloadEnrichedCsv(el.getAttribute("data-key"), el, document.getElementById("modal-pin-status"));
  else if (a === "profile-load") applySavedProfile(Number(el.getAttribute("data-idx")));
  else if (a === "profile-live-url") copySavedProfileLiveUrl(Number(el.getAttribute("data-idx")), el);
  else if (a === "profile-share") shareSavedProfile(Number(el.getAttribute("data-idx")), el);
  else if (a === "profile-delete") deleteSavedProfile(Number(el.getAttribute("data-idx")));
  else if (a === "copy-modal-link") copyModalShareLink(el);
  else if (a === "copy-catalog-link") { const u = buildCatalogShareUrl(); try { history.replaceState(null, "", u); } catch (_) {} copyText(u, el); }
  else if (a === "copy-setup-link") { const u = buildSetupShareUrl(); try { history.replaceState(null, "", u); } catch (_) {} copyText(u, el); }
  else if (a === "copy-single-link") { const u = buildSingleShareUrl(); try { history.replaceState(null, "", u); } catch (_) {} copyText(u, el); }
  else if (a === "copy-bulk-link") {
    const meta = {};
    syncBulkDeepLink(meta, { explicit: true }).then(u => {
      copyText(u, el);
      showLinkLimitNote("bulk-link-limit-note", el, meta.skippedReason, "batch input", meta.infoNote);
    });
  }
  else if (a === "copy-cidr-link") {
    const meta = {};
    syncCidrDeepLink(meta, { explicit: true }).then(u => {
      copyText(u, el);
      showLinkLimitNote("cidr-link-limit-note", el, meta.skippedReason, "Collapser input", meta.infoNote);
    });
  }
  else if (a === "copy-diff-link") {
    const meta = {};
    syncDiffDeepLink(meta, { explicit: true }).then(u => {
      copyText(u, el);
      showLinkLimitNote("diff-link-limit-note", el, meta.skippedReason, "custom Set A", meta.infoNote);
    });
  }
  else if (a === "retry-init") initDashboard();
  else if (a === "retry-changes") { RECENT_CHANGES_ERROR = ""; renderCatalog(); }
  else if (a === "go-home") {
    if (!e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey && e.button === 0) {
      e.preventDefault();
      goHome();
    }
  }
  else if (a === "open-api-modal") { e.preventDefault(); showApiExplorerModal(); }
  else if (a === "open-shortcuts-modal") showShortcutsModal();
  else if (a === "open-excluded-sources") { e.preventDefault(); showExcludedSourcesModal(); }
  else if (a === "toggle-theme") toggleTheme();
  else if (a === "close-modal") closeSourcesModal();
  else if (a === "clear-single-lookup") clearSingleLookup();
  else if (a === "run-bulk-lookup") runBulkLookup();
  else if (a === "load-bulk-sample") loadBulkSample();
  else if (a === "clear-bulk-lookup") clearBulkLookup();
  else if (a === "run-cidr-collapse") runCidrCollapse();
  else if (a === "trigger-cidr-file") document.getElementById("cidr-collapse-file")?.click();
  else if (a === "load-cidr-sample") loadCidrCollapseSample();
  else if (a === "clear-cidr-collapse") clearCidrCollapse();
  else if (a === "load-diff-history") loadDiffCommitHistory();
  else if (a === "run-diff-tool") runDiffTool();
  else if (a === "load-diff-sample") loadDiffSample();
  else if (a === "clear-diff-tool") clearDiffTool();
  else if (a === "copy-builder-share") copyBuilderShareLink(el);
  else if (a === "copy-live-url") copyText(document.getElementById("live-url-input")?.value || "", el);
  else if (a === "clear-custom-excl") clearCustomExclusions();
  else if (a === "clear-custom-filters") clearCustomFilters();
  else if (a === "save-builder-profile") saveBuilderProfile();
  else if (a === "export-profiles-json") exportProfilesJson();
  else if (a === "trigger-profile-import") document.getElementById("profile-import-file")?.click();
  else if (a === "run-browser-merge") runBrowserMerge();
  else if (a === "download-merged") downloadMerged();
  else if (a === "copy-merged") copyMerged(el);
  else if (a === "open-merged-diff") openMergedInDiff();
  else if (a === "copy-curl-unix") copyCurlCmd(el, "unix");
  else if (a === "copy-curl-win") copyCurlCmd(el, "win");
  else if (a === "clear-selection") clearSelection();
  else if (a === "open-enrich-search") openEnrichSearchModal();
  else if (a === "export-catalog") exportCatalogReport(el.getAttribute("data-fmt") || "csv");
  else if (a === "download-all-lists") downloadAllLists(el);
  else if (a === "export-scorecard") exportScorecardReport(el.getAttribute("data-fmt") || "csv");
  else if (a === "copy-inline-asn") copyInlineAsnCidrs(el.getAttribute("data-fam") || "all", el);
  else if (a === "export-asn-csv") exportAsnCsv();
  else if (a === "lookup-with-res") lookupWithResidential();
  else if (a === "enrich-bulk") enrichBulkResults();
  else if (a === "bulk-filter") setBulkFilter(el.getAttribute("data-filter") || "all");
  else if (a === "copy-bulk-share") copyBulkShareLink(el);
  else if (a === "export-bulk-csv") exportBulkCsv();
  else if (a === "copy-bulk-csv") copyBulkCsv(el);
  else if (a === "undo-cidr-collapse") undoCidrCollapse();
  else if (a === "copy-cidr-collapse") copyCidrCollapse(el);
  else if (a === "dl-cidr-collapse") downloadCidrCollapse();
  else if (a === "send-collapsed-bulk") sendCollapsedToBulk();
  else if (a === "run-cidr-check") runCidrCollapseCheck();
  else if (a === "add-checked-collapse") addCheckedToCidrCollapse();
  else if (a === "remove-checked-collapse") removeCheckedFromCidrCollapse();
  else if (a === "diff-tab") switchDiffResultTab(el.getAttribute("data-tab") || "overlap");
  else if (a === "copy-diff-bucket") copyDiffBucket(DIFF_ACTIVE_TAB, el);
  else if (a === "dl-diff-bucket") downloadDiffBucket(DIFF_ACTIVE_TAB);
});

// Builder checkboxes carry their list key in data-toggle-key; this
// delegated change listener replaces the old inline onchange JS-string sink.
document.addEventListener("change", e => {
  if (!(e.target instanceof Element)) return;
  const el = e.target.closest("[data-toggle-key]");
  if (el) toggleKey(el.getAttribute("data-toggle-key"), el.checked);
});

// Keyboard activation (Enter/Space) for non-native controls with
// role="button" (telemetry cells, catalog/scorecard rows, provider rows).
document.addEventListener("keydown", e => {
  if (e.key !== "Enter" && e.key !== " ") return;
  if (!(e.target instanceof Element)) return;
  const el = e.target.closest("[data-action]");
  if (!el) return;
  const inner = e.target.closest("button, a, input, select, textarea, summary");
  if (inner && inner !== el) return;
  if (el.getAttribute("role") === "button" && el.tagName !== "BUTTON" && el.tagName !== "A") {
    e.preventDefault();
    el.click();
  }
});

// Delegated submit/change/input bindings for static controls (zero inline handlers / strict CSP).
document.addEventListener("submit", e => {
  if (!(e.target instanceof Element)) return;
  if (e.target.id === "lookup-form") { e.preventDefault(); runIpLookup(); }
  else if (e.target.id === "cidr-calc-form") { e.preventDefault(); runCidrCalc(); }
  else if (e.target.id === "cidr-ov-form") { e.preventDefault(); runCidrOverlap(); }
  else if (e.target.id === "cidr-collapse-url-form") { e.preventDefault(); loadCidrCollapseFromUrl(); }
  else if (e.target.id === "diff-url-form") { e.preventDefault(); loadDiffFromUrl(); }
});
document.addEventListener("change", e => {
  if (!(e.target instanceof Element)) return;
  const id = e.target.id;
  if (id === "cidr-split-select") runCidrCalc();
  else if (id === "cidr-collapse-file") loadCidrCollapseFile(e.target);
  else if (id === "cidr-collapse-force-mask") {
    if (CIDR_COLLAPSE_FILE_TEXT || document.getElementById("cidr-collapse-input")?.value.trim()) runCidrCollapse();
    scheduleCidrDeepLinkSync();
  }
  else if (id === "opt-limit-sort") onCustomExcludeInput();
  else if (id === "profile-import-file") importProfilesJson(e.target);
  else if (id === "opt-export-format" || id === "opt-bare-ip") refreshMergedFormat();
});
document.addEventListener("input", e => {
  if (!(e.target instanceof Element)) return;
  const id = e.target.id;
  if (id === "cidr-calc-input" || id === "cidr-ov-a" || id === "cidr-ov-b") scheduleCidrDeepLinkSync({ paramsOnly: true });
  else if (id === "cidr-collapse-input") onCidrCollapseInput();
  else if (id === "cidr-collapse-url-input") onCidrCollapseUrlInput();
  else if (id === "diff-url-input") onDiffUrlInput();
  else if (id === "custom-exclude-input" || id === "custom-intersect-input" || id === "opt-min-prefix" || id === "opt-max-prefix" || id === "opt-limit") onCustomExcludeInput();
  else if (id === "opt-ruleset-name") onRulesetNameInput();
  else if (id === "catalog-search") renderCatalog();
  else if (id === "cidr-collapse-check-input") onCidrCollapseCheckInput(e.target);
});
document.addEventListener("paste", e => {
  if (e.target instanceof Element && e.target.id === "cidr-collapse-input") onCidrCollapsePaste(e);
});
document.addEventListener("click", e => {
  if (e.target instanceof Element && e.target.id === "sources-modal") closeSourcesModal();
});

// Debounced search inside the list-modal CIDR browser and ASN modal.
document.addEventListener("input", e => {
  if (!(e.target instanceof Element)) return;
  if (e.target.id === "modal-cidr-search") {
    clearTimeout(MODAL_CIDR_TIMER);
    MODAL_CIDR_TIMER = setTimeout(() => filterModalCidrs(e.target.value), 150);
  } else if (e.target.id === "asn-modal-search") {
    clearTimeout(ASN_MODAL_TIMER);
    ASN_MODAL_TIMER = setTimeout(() => filterAsnModalCidrs(e.target.value), 150);
  }
});

function switchModalListTab(tab) {
  const srcPane = document.getElementById("modal-tab-sources");
  const cidrPane = document.getElementById("modal-tab-cidrs");
  const srcBtn = document.getElementById("modal-btn-sources");
  const cidrBtn = document.getElementById("modal-btn-cidrs");
  if (!srcPane || !cidrPane) return;
  const isCidrs = tab === "cidrs";
  srcPane.style.display = isCidrs ? "none" : "block";
  cidrPane.style.display = isCidrs ? "block" : "none";
  if (srcBtn) { srcBtn.classList.toggle("active", !isCidrs); srcBtn.setAttribute("aria-pressed", String(!isCidrs)); }
  if (cidrBtn) { cidrBtn.classList.toggle("active", isCidrs); cidrBtn.setAttribute("aria-pressed", String(isCidrs)); }
  if (MODAL_DEEP_LINK?.params?.list) {
    const nextParams = { list: MODAL_DEEP_LINK.params.list };
    if (isCidrs) {
      nextParams.mtab = "cidrs";
      const curQ = (document.getElementById("modal-cidr-search")?.value || "").trim();
      if (curQ) nextParams.mq = curQ.slice(0, 120);
    }
    setModalDeepLink(nextParams);
  }
}

async function openModalCidrBrowser(listKey, initialQuery = "") {
  switchModalListTab("cidrs");
  const pane = document.getElementById("modal-tab-cidrs");
  if (!pane) return;
  const meta = (MANIFEST?.lists || {})[listKey] || (MANIFEST?.ipv6_lists || {})[listKey];
  if (!meta) {
    pane.innerHTML = `<div class="muted">List metadata unavailable.</div>`;
    return;
  }
  const isV6 = Boolean((MANIFEST?.ipv6_lists || {})[listKey]);
  if (MODAL_CIDR_STATE && MODAL_CIDR_STATE.key === listKey && MODAL_CIDR_STATE.ranges) {
    const inp = document.getElementById("modal-cidr-search");
    if (initialQuery && inp) {
      inp.value = initialQuery;
      filterModalCidrs(initialQuery);
    }
    inp?.focus();
    return;
  }
  MODAL_CIDR_STATE = { key: listKey, isV6, ranges: null, filtered: [], page: 0, pageSize: 200 };
  pane.innerHTML = `<div class="muted mono" style="padding:10px 0;">Loading ${meta.entries.toLocaleString()} CIDRs from ${escHtml(meta.file)}…</div>`;
  try {
    const ranges = await getIndexedList(meta.file, isV6);
    if (!MODAL_CIDR_STATE || MODAL_CIDR_STATE.key !== listKey) return;
    MODAL_CIDR_STATE.ranges = ranges;
    MODAL_CIDR_STATE.filtered = ranges;
    MODAL_CIDR_STATE.page = 0;
    pane.innerHTML = `<div class="modal-cidr-toolbar">
      <input id="modal-cidr-search" class="search-box mono" style="flex:1;min-width:min(220px,100%);" placeholder="Filter CIDRs (e.g. 185.220., /24) or check an IP inside this list…" aria-label="Filter CIDRs in this list" />
      <button type="button" class="btn btn-xs" id="modal-cidr-copy-vis" data-copy="">Copy Visible</button>
    </div>
    <div id="modal-cidr-table-wrap"></div>
    <div id="modal-cidr-pager" class="modal-cidr-pager"></div>`;
    if (initialQuery) {
      const inp = document.getElementById("modal-cidr-search");
      if (inp) inp.value = initialQuery;
      filterModalCidrs(initialQuery);
    } else {
      renderModalCidrPage();
    }
  } catch (err) {
    if (!MODAL_CIDR_STATE || MODAL_CIDR_STATE.key !== listKey) return;
    pane.innerHTML = `<div class="muted" style="color:var(--bad);">Failed to load ${escHtml(meta.file)}: ${escHtml(err.message)}</div>`;
  }
}

function filterModalCidrs(rawQuery) {
  if (!MODAL_CIDR_STATE || !MODAL_CIDR_STATE.ranges) return;
  const q = (rawQuery || "").trim();
  const qLow = q.toLowerCase();
  const { ranges, isV6 } = MODAL_CIDR_STATE;
  if (!q) {
    MODAL_CIDR_STATE.filtered = ranges;
  } else {
    const parsed = validateAndParseQuery(q);
    if (parsed && parsed.isV6 === isV6) {
      const overlap = findOverlappingRanges(ranges, parsed.start, parsed.end, 200);
      const seen = new Set(overlap.map(r => r[2]));
      const out = [...overlap];
      for (const r of ranges) {
        if (!seen.has(r[2]) && r[2].toLowerCase().includes(qLow)) {
          out.push(r);
          if (out.length >= 2000) break;
        }
      }
      MODAL_CIDR_STATE.filtered = out;
    } else {
      const out = [];
      for (const r of ranges) {
        if (r[2].toLowerCase().includes(qLow)) out.push(r);
      }
      MODAL_CIDR_STATE.filtered = out;
    }
  }
  MODAL_CIDR_STATE.page = 0;
  renderModalCidrPage();
  if (MODAL_DEEP_LINK?.params?.list) {
    const nextParams = { list: MODAL_DEEP_LINK.params.list, mtab: "cidrs" };
    if (q) nextParams.mq = q.slice(0, 120);
    setModalDeepLink(nextParams);
  }
}

function stepModalCidrPage(delta) {
  if (!MODAL_CIDR_STATE || !MODAL_CIDR_STATE.ranges) return;
  const totalPages = Math.max(1, Math.ceil(MODAL_CIDR_STATE.filtered.length / MODAL_CIDR_STATE.pageSize));
  MODAL_CIDR_STATE.page = Math.min(totalPages - 1, Math.max(0, MODAL_CIDR_STATE.page + delta));
  renderModalCidrPage();
}

function renderModalCidrPage() {
  const wrap = document.getElementById("modal-cidr-table-wrap");
  const pager = document.getElementById("modal-cidr-pager");
  const copyBtn = document.getElementById("modal-cidr-copy-vis");
  if (!wrap || !pager || !MODAL_CIDR_STATE) return;
  const { filtered, page, pageSize, isV6 } = MODAL_CIDR_STATE;
  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const startIdx = page * pageSize;
  const slice = filtered.slice(startIdx, startIdx + pageSize);
  if (copyBtn) {
    copyBtn.setAttribute("data-copy", slice.map(r => r[2]).join("\n"));
    copyBtn.disabled = slice.length === 0;
  }

  const rows = slice.map(([s, e, cidr]) => {
    const startStr = isV6 ? fmtIPv6(s) : fmtIPv4(s);
    const endStr = isV6 ? fmtIPv6(e) : fmtIPv4(e);
    const count = e - s + 1n;
    const sizeStr = !isV6
      ? Number(count).toLocaleString()
      : (count >> 64n > 0n ? `${(count >> 64n).toLocaleString()} /64s` : count.toLocaleString());
    return `<tr>
      <td class="mono wrap-sub"><b>${escHtml(cidr)}</b></td>
      <td class="mono muted-xs wrap-sub">${s === e ? "Single host" : `${escHtml(startStr)} – ${escHtml(endStr)}`}</td>
      <td class="mono muted-xs">${escHtml(sizeStr)}</td>
      <td class="cell-actions">
        <button type="button" class="btn btn-xs" data-copy="${escHtml(cidr)}">Copy</button>
        <button type="button" class="btn btn-xs" data-action="lookup-modal" data-ip="${escHtml(cidr)}">${s === e ? "Check IP" : "Check CIDR"}</button>
      </td>
    </tr>`;
  }).join("");

  wrap.innerHTML = `<div class="table-wrap keep-scroll" style="border:1px solid var(--border);border-radius:6px;max-height:360px;overflow-y:auto;">
    <table>
      <thead><tr><th>CIDR</th><th>IP Range</th><th>${isV6 ? "Space" : "IPs"}</th><th>Actions</th></tr></thead>
      <tbody>${rows || `<tr><td colspan="4" class="muted" style="text-align:center;padding:16px;">No CIDRs match your filter.</td></tr>`}</tbody>
    </table>
  </div>`;

  const rangeLabel = total === 0
    ? "0 matching CIDRs"
    : `Showing ${(startIdx + 1).toLocaleString()}–${Math.min(startIdx + pageSize, total).toLocaleString()} of ${total.toLocaleString()} CIDRs (page ${page + 1} / ${totalPages})`;
  pager.innerHTML = `<span class="mono">${rangeLabel}</span>
    <div style="display:flex;gap:6px;">
      <button type="button" class="btn btn-xs" data-action="modal-cidr-prev" ${page <= 0 ? "disabled" : ""}>← Prev</button>
      <button type="button" class="btn btn-xs" data-action="modal-cidr-next" ${page >= totalPages - 1 ? "disabled" : ""}>Next →</button>
    </div>`;
}

function fmtAddrCount(n) {
  if (typeof n !== "number" || !isFinite(n)) return "—";
  // IPv6 address counts are astronomically large; past ~1e21 the exact
  // integer stops being the useful figure, so switch to compact notation.
  if (n >= 1e21) return n.toExponential(1);
  return n.toLocaleString();
}

function fmtSharePct(f) {
  // Enrichment shares are fractions (0–1) in the manifest; render as a
  // percentage, keeping tiny-but-nonzero shares visible as <0.01%.
  if (typeof f !== "number" || !isFinite(f)) return "—";
  const pct = f * 100;
  if (pct > 0 && pct < 0.01) return "<0.01%";
  return pct.toFixed(2) + "%";
}

// Sortable enrichment tables (feed info modal). Rows are the builder's
// top 10 per table; sorting reorders within that set only. State is
// per-table and defaults to "Addr share" descending whenever a modal opens.
const ENRICH_COLS = {
  asn: [
    { key: "asn", label: "Top ASN", type: "num", first: "desc", get: r => r.asn },
    { key: "org", label: "Org", type: "text", first: "asc", get: r => r.org || "" },
    { key: "entries", label: "Entries", type: "num", first: "desc", get: r => r.entries },
    { key: "addresses", label: "Addresses", type: "num", first: "desc", get: r => r.addresses },
    { key: "share", label: "Addr share", type: "num", first: "desc", get: r => (typeof r.addresses_share === "number" ? r.addresses_share : -1) },
  ],
  cc: [
    { key: "country", label: "Top Country (registered)", type: "text", first: "asc", get: r => r.country || "" },
    { key: "entries", label: "Entries", type: "num", first: "desc", get: r => r.entries },
    { key: "addresses", label: "Addresses", type: "num", first: "desc", get: r => r.addresses },
    { key: "share", label: "Addr share", type: "num", first: "desc", get: r => (typeof r.addresses_share === "number" ? r.addresses_share : -1) },
  ],
  prov: [
    { key: "provider", label: "Top VPN Provider (build provenance)", type: "text", first: "asc", get: r => r.provider || "" },
    { key: "entries", label: "Entries", type: "num", first: "desc", get: r => r.entries },
    { key: "addresses", label: "Addresses", type: "num", first: "desc", get: r => r.addresses },
    { key: "share", label: "Addr share", type: "num", first: "desc", get: r => (typeof r.addresses_share === "number" ? r.addresses_share : -1) },
  ],
};
let ENRICH_TABLES = {};
let ENRICH_SORT = {};

function enrichRowHtml(id, r) {
  if (id === "asn") {
    const asnStr = escHtml(String(r.asn ?? ""));
    return `<tr><td class="mono"><button type="button" class="asn-link" data-action="lookup-asn" data-asn="AS${asnStr}" title="Run ASN lookup for AS${asnStr}">AS${asnStr}</button></td><td class="wrap-cell">${escHtml(r.org || "")}</td><td class="mono">${r.entries.toLocaleString()}</td><td class="mono">${fmtAddrCount(r.addresses)}</td><td class="mono">${fmtSharePct(r.addresses_share)}</td></tr>`;
  }
  if (id === "cc") return `<tr><td class="mono">${escHtml(r.country)}</td><td class="mono">${r.entries.toLocaleString()}</td><td class="mono">${fmtAddrCount(r.addresses)}</td><td class="mono">${fmtSharePct(r.addresses_share)}</td></tr>`;
  return `<tr><td class="wrap-cell">${escHtml(r.provider)}</td><td class="mono">${r.entries.toLocaleString()}</td><td class="mono">${fmtAddrCount(r.addresses)}</td><td class="mono">${fmtSharePct(r.addresses_share)}</td></tr>`;
}

function enrichHeadHtml(id) {
  const sort = ENRICH_SORT[id];
  return ENRICH_COLS[id].map(c => {
    const active = sort && sort.col === c.key;
    const ariaSort = active ? ` aria-sort="${sort.dir === "desc" ? "descending" : "ascending"}"` : "";
    const ind = active ? (sort.dir === "desc" ? "▼" : "▲") : "";
    return `<th${ariaSort}><button type="button" class="sort-btn" data-action="enrich-sort" data-table="${id}" data-col="${c.key}">${escHtml(c.label)}<span class="sort-ind" aria-hidden="true">${ind}</span></button></th>`;
  }).join("");
}

function enrichBodyHtml(id) {
  const t = ENRICH_TABLES[id];
  if (!t || !t.rows.length) return t ? t.emptyHtml : "";
  const sort = ENRICH_SORT[id];
  let rows = t.rows;
  if (sort) {
    const col = ENRICH_COLS[id].find(c => c.key === sort.col);
    if (col) {
      rows = [...t.rows].sort((a, b) => {
        const va = col.get(a), vb = col.get(b);
        const cmp = col.type === "text" ? String(va).localeCompare(String(vb)) : va - vb;
        if (cmp !== 0) return sort.dir === "desc" ? -cmp : cmp;
        return (b.addresses - a.addresses) || (b.entries - a.entries);
      });
    }
  }
  return rows.map(r => enrichRowHtml(id, r)).join("");
}

// Re-render one enrichment table in place after a header click; header
// states are updated on the existing <th> elements so the clicked
// button keeps focus.
function sortEnrichTable(id, colKey) {
  if (!Object.prototype.hasOwnProperty.call(ENRICH_TABLES, id) || !Object.prototype.hasOwnProperty.call(ENRICH_COLS, id)) return;
  const col = ENRICH_COLS[id].find(c => c.key === colKey);
  if (!col) return;
  const cur = ENRICH_SORT[id];
  const dir = cur && cur.col === colKey ? (cur.dir === "desc" ? "asc" : "desc") : col.first;
  ENRICH_SORT[id] = { col: colKey, dir };
  const table = document.getElementById("enrich-table-" + id);
  if (!table) return;
  const tbody = table.querySelector("tbody");
  if (tbody) tbody.innerHTML = enrichBodyHtml(id);
  table.querySelectorAll("thead th").forEach((th, i) => {
    const c = ENRICH_COLS[id][i];
    const active = c && ENRICH_SORT[id].col === c.key;
    if (active) th.setAttribute("aria-sort", ENRICH_SORT[id].dir === "desc" ? "descending" : "ascending");
    else th.removeAttribute("aria-sort");
    const ind = th.querySelector(".sort-ind");
    if (ind) ind.textContent = active ? (ENRICH_SORT[id].dir === "desc" ? "▼" : "▲") : "";
  });
}

function renderEnrichment(meta) {
  const e = meta.enrichment;
  if (!e) return "";
  ENRICH_TABLES = {
    asn: { rows: e.top_asns || [], emptyHtml: `<tr><td colspan="5" class="muted">No ASN data.</td></tr>` },
    cc: { rows: e.top_countries || [], emptyHtml: `<tr><td colspan="4" class="muted">No country data.</td></tr>` },
    prov: { rows: e.top_providers || [], emptyHtml: "" },
  };
  ENRICH_SORT = {
    asn: { col: "share", dir: "desc" },
    cc: { col: "share", dir: "desc" },
    prov: { col: "share", dir: "desc" },
  };
  const asnRows = enrichBodyHtml("asn");
  const ccRows = enrichBodyHtml("cc");
  const provRows = enrichBodyHtml("prov");
  const cov = e.coverage || {};
  const covLine = (key, n, label) =>
    typeof cov[key] === "number" && n > 0
      ? `<div class="muted-xs" style="padding:5px 10px;border-top:1px solid var(--border);background:var(--bg);">Top ${n} ${label} · ${fmtSharePct(cov[key])} of this list's address space</div>`
      : "";
  const ds = (typeof MANIFEST !== "undefined" && MANIFEST && MANIFEST.enrichment_dataset) || {};
  const dsLine = ds.source
    ? `<div class="muted-xs" style="margin-top:8px;">Enrichment data: ${escHtml(ds.source)} · release ${escHtml(ds.release_tag || "")} · vintage ${escHtml(ds.vintage || "")}. Country is the <b>registered</b> (registry) country of the covering range — not a user location.</div>`
    : "";
  let html = `<div style="margin-top:12px;">
    <div class="muted-sm"><b>IP Enrichment</b> · ASN match <b>${(typeof e.matched_pct === "number" ? e.matched_pct : 0).toFixed(2)}%</b> of entries${renderHelpTip("tip-modal-enrichment", "Help for IP Enrichment metrics", `<b>Reading Enrichment Tables:</b><ul><li><b>Address Share vs. Entry Share:</b> a single <code>/16</code> outweighs thousands of <code>/32</code>s, so Address Share reflects true IP footprint while Entry Share reflects CIDR count.</li><li><b>ASN match %:</b> allocated-but-unannounced blocks have a registry country but no origin ASN and remain honestly unmatched.</li><li><b>Country:</b> registered (RIR / DB-IP Lite) country of the covering range, not physical server location.</li></ul>`)}</div>
    <div style="display:flex;flex-direction:column;gap:10px;margin-top:8px;">
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table id="enrich-table-asn">
          <thead><tr>${enrichHeadHtml("asn")}</tr></thead>
          <tbody>${asnRows}</tbody>
        </table>
        ${covLine("top_asns_addresses", (e.top_asns || []).length, "ASNs")}
      </div>
      <div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;">
        <table id="enrich-table-cc">
          <thead><tr>${enrichHeadHtml("cc")}</tr></thead>
          <tbody>${ccRows}</tbody>
        </table>
        ${covLine("top_countries_addresses", (e.top_countries || []).length, "countries")}
      </div>
    </div>`;
  if (provRows) {
    html += `<div class="table-wrap" style="border:1px solid var(--border);border-radius:6px;margin-top:10px;">
      <table id="enrich-table-prov">
        <thead><tr>${enrichHeadHtml("prov")}</tr></thead>
        <tbody>${provRows}</tbody>
      </table>
      ${covLine("top_providers_addresses", (e.top_providers || []).length, "providers")}
    </div>`;
  }
  html += `${dsLine}</div>`;
  return html;
}

async function loadEnrichedIndex() {
  if (ENRICHED_INDEX_CACHE) return ENRICHED_INDEX_CACHE;
  const resp = await fetch(`${ENRICHED_RAW_BASE}/index.json`);
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  const doc = await resp.json();
  if (!doc || typeof doc !== "object" || !doc.lists) throw new Error("Invalid enrichment index");
  ENRICHED_INDEX_CACHE = doc;
  return doc;
}

async function downloadEnrichedCsv(listKey, btn, statusEl) {
  const safeKey = String(listKey || "").trim();
  const hasMeta = Boolean((MANIFEST?.lists || {})[safeKey] || (MANIFEST?.ipv6_lists || {})[safeKey]);
  if (!hasMeta || !/^[a-z0-9_]+$/.test(safeKey)) return;

  const origLabel = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "Fetching DB-IP CSV…"; }
  if (statusEl) { statusEl.style.display = "block"; statusEl.textContent = "Loading DB-IP Lite enrichment index…"; }

  try {
    const idx = await loadEnrichedIndex();
    const entry = idx.lists?.[safeKey];
    if (!entry || !/^[a-z0-9_]+\.csv$/.test(String(entry.file || ""))) {
      throw new Error("This list is not in the latest weekly enrichment snapshot yet.");
    }
    const sizeTxt = typeof entry.bytes === "number" ? ` (${fmtSize(entry.bytes)})` : "";
    if (statusEl) statusEl.textContent = `Downloading ${(entry.rows || 0).toLocaleString()} enriched CIDRs${sizeTxt}…`;
    const resp = await fetch(`${ENRICHED_RAW_BASE}/${entry.file}`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const csvText = await resp.text();
    downloadBlob([csvText], `ip-lists_${safeKey}_enriched.csv`, "text/csv;charset=utf-8");
    const snapDate = idx.generated_utc || idx.downloaded_utc || "";
    const metaNote = [idx.vintage ? `DB-IP Lite ${idx.vintage}` : "DB-IP Lite", snapDate ? `snapshot ${snapDate}` : ""].filter(Boolean).join(" · ");
    if (statusEl) {
      statusEl.textContent = `Downloaded ${(entry.rows || 0).toLocaleString()} enriched rows (${metaNote}) — columns: cidr, family, asn, org, country, vpn_provider.`;
    }
  } catch (err) {
    if (statusEl) {
      statusEl.innerHTML = `Could not download enriched CSV: ${escHtml(err.message)}. You can grab the full weekly bundle from <a href="https://github.com/ErRoR7/ip-lists/releases?q=enrichment-" target="_blank" rel="noopener noreferrer">GitHub Releases ↗</a>.`;
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = origLabel; }
  }
}

function showListSources(listKey) {
  MODAL_CIDR_STATE = null;
  const info = META_INFO[listKey] || { label: listKey, posture: "warn", action: "" };
  const sources = getSourcesForKeys([listKey]);
  const members = getBundleMembers(listKey);
  const meta = (MANIFEST?.lists || {})[listKey] || (MANIFEST?.ipv6_lists || {})[listKey];
  const isV4 = Boolean((MANIFEST?.lists || {})[listKey]);
  const desc = LIST_DESCRIPTIONS[listKey] || info.action || "";

  let explainHtml = `<div class="modal-explain">
    <div>${escHtml(desc)}</div>`;
  if (meta) {
    const pagesUrl = `${PAGES_BASE}/${meta.file}`;
    const rawUrl = `${RAW_BASE}/${meta.file}`;
    const statParts = [
      `<b>${meta.entries.toLocaleString()}</b> CIDRs`,
      `3h Δ ${renderDeltaSparkline(meta, listKey)}`,
      meta.updated_utc ? `Updated <b>${escHtml(fmtAge(meta.updated_utc))}</b>` : "",
      (typeof meta.added_entries === "number" || typeof meta.removed_entries === "number")
        ? `Last run <b>+${(meta.added_entries || 0).toLocaleString()}</b> / <b>-${(meta.removed_entries || 0).toLocaleString()}</b> entries`
        : "",
      isV4 && typeof meta.unique_ipv4 === "number" ? `<b>${meta.unique_ipv4.toLocaleString()}</b> unique IPv4s` : (meta.broadest_cidr ? `Broadest: <code>${escHtml(meta.broadest_cidr)}</code>` : ""),
      `Size: <b>${fmtSize(meta.size_bytes)}</b>`,
      `EDL Cap: <b>${escHtml(meta.edl_cap || "")}</b>`,
      `File: <code>${escHtml(meta.file)}</code>`,
    ].filter(Boolean);
    const shaBtn = meta.sha256
      ? `<button type="button" class="asn-link mono" style="font-size:11px;" data-copy="${escHtml(meta.sha256)}" title="Copy full SHA-256: ${escHtml(meta.sha256)}">SHA: ${escHtml(meta.sha256.slice(0, 12))}…</button>`
      : "";
    if (shaBtn) statParts.push(shaBtn);
    explainHtml += `<div class="muted-sm mono" style="margin-top:8px;">${statParts.join(" · ")}</div>`;
    explainHtml += `<div class="btn-row" style="margin-top:10px;">
      <button type="button" class="btn btn-xs btn-primary" data-copy="${escHtml(pagesUrl)}" title="Copy GitHub Pages URL">Copy Pages</button>
      <button type="button" class="btn btn-xs" data-copy="${escHtml(rawUrl)}" title="Copy raw GitHub URL">Copy Raw</button>
      <button type="button" class="btn btn-xs" data-action="copy-pinned-sha" data-file="${escHtml(meta.file)}" title="Resolve latest main commit SHA from GitHub and copy immutable raw URL">Pinned SHA</button>
      <button type="button" class="btn btn-xs" data-action="download-enriched" data-key="${escHtml(listKey)}" title="Download this list's CIDRs enriched with DB-IP Lite ASN, Org, registered Country, and VPN provider (weekly snapshot)">Enriched CSV</button>
      <button type="button" class="btn btn-xs" data-action="diff-list" data-key="${escHtml(listKey)}" title="Open this list pre-loaded in the Diff Tool">Diff</button>
      <button type="button" class="btn btn-xs" data-action="list-analysis" data-key="${escHtml(listKey)}" title="Open churn, dense cluster &amp; CGNAT flagging, cross-list overlap, ASN class mix, and feed comparison analysis">Analysis</button>
      ${listKey === "ultimate_vpn_ipv4" || listKey === "ultimate_vpn_ipv6" ? `<button type="button" class="btn btn-xs" data-action="vpn-intel" title="Open VPN Intelligence: confidence tiers, sticky rotating-DNS cache, dedicated vs shared ASNs, and Tier C review clusters">VPN Intel</button>` : ""}
      <a class="btn btn-xs" href="${escHtml(safeUrl(pagesUrl) || "#")}" target="_blank" rel="noopener noreferrer">Open ↗</a>
    </div>
    <div id="modal-pin-status" class="muted-xs mono" style="margin-top:5px;display:none;"></div>`;
    explainHtml += renderEnrichment(meta);
  }
  if (members && members.length) {
    const memberTags = members.map(mk => {
      const mi = META_INFO[mk] || { label: mk, posture: "warn" };
      return `<button type="button" class="tag tag-${mi.posture}" style="cursor:pointer;margin-right:4px;margin-top:4px;" data-action="show-list" data-key="${escHtml(mk)}">${escHtml(mi.label)}</button>`;
    }).join("");
    explainHtml += `<div style="margin-top:8px;font-size:11.5px;"><span class="muted">Combines ${members.length} lists:</span><div style="margin-top:3px;">${memberTags}</div></div>`;
  } else {
    const parentBundles = getBundlesContaining(listKey);
    if (parentBundles.length) {
      const bundleTags = parentBundles.map(b => {
        const bi = META_INFO[b.key] || { label: b.title, posture: b.posture || "warn" };
        return `<button type="button" class="tag tag-${bi.posture}" style="cursor:pointer;margin-right:4px;margin-top:4px;" data-action="show-list" data-key="${escHtml(b.key)}" title="View details &amp; upstream sources for ${escHtml(bi.label)}">${escHtml(bi.label)}</button>`;
      }).join("");
      explainHtml += `<div style="margin-top:8px;font-size:11.5px;"><span class="muted">Included in ${parentBundles.length} bundle${parentBundles.length === 1 ? "" : "s"}:</span><div style="margin-top:3px;">${bundleTags}</div></div>`;
    }
  }
  explainHtml += `</div>`;

  const sub = members
    ? `Auto-updating bundle · ${members.length} member lists · ${sources.length} upstream source${sources.length === 1 ? "" : "s"}`
    : `${info.action || listKey} · ${sources.length} upstream source${sources.length === 1 ? "" : "s"}`;

  if (meta) {
    const bodyHtml = `${explainHtml}
    <div style="margin-bottom:10px;">
      <div class="seg" role="group" aria-label="List detail view">
        <button type="button" id="modal-btn-sources" class="active" aria-pressed="true" data-action="modal-tab-sources">Upstream Sources (${sources.length})</button>
        <button type="button" id="modal-btn-cidrs" aria-pressed="false" data-action="modal-browse-cidrs" data-key="${escHtml(listKey)}">Browse CIDRs (${meta.entries.toLocaleString()})</button>
      </div>
    </div>
    <div id="modal-tab-sources">${renderSourcesModalTable(sources)}</div>
    <div id="modal-tab-cidrs" style="display:none;"></div>`;
    openDetailModal(info.label, sub, postureTag(listKey), bodyHtml);
  } else {
    openSourcesModal(info.label, sub, postureTag(listKey), sources, explainHtml);
  }
  setModalDeepLink({ list: listKey });
  if ((listKey === "ultimate_vpn_ipv4" || listKey === "ultimate_vpn_ipv6") && !VPN_INTEL_CACHE) {
    loadVpnIntelligence().then(() => {
      const tab = document.getElementById("modal-tab-sources");
      const btn = document.getElementById("modal-btn-cidrs");
      if (tab && btn && btn.getAttribute("data-key") === listKey) {
        tab.innerHTML = renderSourcesModalTable(getSourcesForKeys([listKey]));
      }
    }).catch(() => {});
  }
}

function showSelectedSourcesModal() {
  if (selectedKeys.size === 0) return;
  const keys = [...selectedKeys];
  const match = findMatchingLiveFile();
  if (match) {
    showListSources(match.key);
    return;
  }
  const sources = getSourcesForKeys(keys);
  const memberTags = keys.map(mk => {
    if (isExtraBuilderKey(mk)) {
      const m = resolveBuilderKeyMeta(mk, builderFamily);
      const act = mk.startsWith("country:") ? `data-action="country-detail" data-cc="${escHtml(mk.slice(8).toUpperCase())}"` : (mk.startsWith("vpn:") ? `data-action="vpn-hosts-browser" data-prov="${escHtml(m?.label || mk.slice(4))}"` : `data-action="lookup-asn" data-asn="${escHtml(mk.slice(4).toUpperCase())}"`);
      return `<button type="button" class="tag tag-neutral" style="cursor:pointer;margin-right:4px;margin-top:4px;" ${act}>${escHtml(m?.label || mk)}</button>`;
    }
    const mi = META_INFO[mk] || { label: mk, posture: "warn" };
    return `<button type="button" class="tag tag-${mi.posture}" style="cursor:pointer;margin-right:4px;margin-top:4px;" data-action="show-list" data-key="${escHtml(mk)}">${escHtml(mi.label)}</button>`;
  }).join("");
  const explainHtml = `<div class="modal-explain">
    <div>Custom browser-merged selection combining <b>${keys.length}</b> lists. Click any list badge below to inspect its individual details.</div>
    <div style="margin-top:6px;">${memberTags}</div>
  </div>`;
  openSourcesModal(
    `Custom Selection (${keys.length} Lists)`,
    `${sources.length} combined upstream sources`,
    `<span class="tag tag-neutral">${keys.length} lists</span>`,
    sources,
    explainHtml
  );
  const cfgUrl = new URL(buildBuilderShareUrl().url);
  if (!IS_HYDRATING_LINK) {
    replaceUrlState(url => {
      url.search = cfgUrl.search;
      url.searchParams.set("modal", "sources");
      url.hash = "builder";
    });
  }
  setModalDeepLink({ modal: "sources" }, { preserveSearch: true, hash: "builder" });
}

function fmtApproxCount(listKey, fallback) {
  const m = (MANIFEST?.lists || {})[listKey] || (MANIFEST?.ipv6_lists || {})[listKey];
  return m && typeof m.entries === "number" ? `${m.entries.toLocaleString()} CIDRs` : fallback;
}

function getSetupSnippet(key) {
  const hcV4 = fmtApproxCount("block_high_confidence_ipv4", "~34k CIDRs");
  const strictV4 = fmtApproxCount("block_strict_perimeter_ipv4", "~53k CIDRs");
  const vpnV4 = fmtApproxCount("block_perimeter_plus_vpn_ipv4", "~78k CIDRs");
  const hcV6 = fmtApproxCount("block_high_confidence_ipv6", "~1k CIDRs");
  const strictV6 = fmtApproxCount("block_strict_perimeter_ipv6", "~2.3k CIDRs");
  const snippets = {
    unifi: {
      intro: `UniFi gateways support up to <b>100,000 entries</b> per list (single host IPs omit <code>/32</code> &amp; <code>/128</code> for direct import). Paste into <b>Settings → Profiles → IP Groups / External IP Lists</b> (refresh: 3 hours):`,
      code: `# Recommended Blocklist (${hcV4}):
${PAGES_BASE}/block_high_confidence_ipv4.txt

# Strict Perimeter + VPNs (${vpnV4}, fits 100k cap):
${PAGES_BASE}/block_perimeter_plus_vpn_ipv4.txt

# IPv6 High-Confidence Block (${hcV6}):
${PAGES_BASE}/ipv6/block_high_confidence_ipv6.txt`,
    },
    paloalto: {
      intro: `<b>Objects → External Dynamic Lists → Add</b> (Type: <code>IP List</code>, Check for Updates: <code>Every 3 Hours</code>):`,
      code: `# PA-400 / PA-800 / PA-1400 / VM-Series (50k EDL cap, ${hcV4}):
${PAGES_BASE}/block_high_confidence_ipv4.txt

# PA-3400 / PA-5400 / PA-7500 (150k EDL cap, ${vpnV4}):
${PAGES_BASE}/block_perimeter_plus_vpn_ipv4.txt`,
    },
    opnsense: {
      intro: `<b>Firewall → Aliases → Add</b> (Type: <code>URL Table (IPs)</code>, Refresh: <code>0.125</code> days). Keep IPv4 and IPv6 separate:`,
      code: `IPv4 (${strictV4}): ${PAGES_BASE}/block_strict_perimeter_ipv4.txt
IPv6 (${strictV6}): ${PAGES_BASE}/ipv6/block_strict_perimeter_ipv6.txt`,
    },
    fortigate: {
      intro: `<b>Security Fabric → External Connectors → Create New → IP Address</b> (Refresh Rate: <code>180</code> minutes). Use the Threat Feed object as Source/Destination in Firewall Policies (Action: <code>DENY</code>):`,
      code: `# Recommended Blocklist (${hcV4}):
${PAGES_BASE}/block_high_confidence_ipv4.txt`,
    },
    cloudflare: {
      intro: `Use the <b>List Builder</b> above and pick <b>Cloudflare WAF (expression)</b> to export ready-to-paste rule expressions, or sync CIDR blocks into a <b>Custom IP List</b> via the Cloudflare API (refresh every 3h):`,
      code: `# Fetch High-Confidence IPv4 (${hcV4}) and format for Cloudflare Custom Lists API:
curl -fsSL ${PAGES_BASE}/block_high_confidence_ipv4.txt \\
  | jq -R -s 'split("\\n") | map(select(length > 0) | {ip: .})' > cf_block_v4.json

# WAF Custom Rule expression example (challenge VPNs/Tier 2, block High-Confidence):
(ip.src in $ip_lists_block_v4)
# For Managed Challenge tier:
(ip.src in $ip_lists_challenge_v4)`,
    },
    mikrotik: {
      intro: `Fetch the published feed directly on RouterOS or use the <b>List Builder</b> export format <b>MikroTik RouterOS (.rsc)</b> to import <code>address-list</code> rules:`,
      code: `# RouterOS v7 fetch + import (or schedule every 3h via /system scheduler):
/tool fetch url="${PAGES_BASE}/block_high_confidence_ipv4.txt" dst-path=ip_lists_hc.txt mode=https

# Drop traffic from imported address-list:
/ip firewall raw add chain=prerouting src-address-list=ip_lists_v4 action=drop comment="ErRoR7/ip-lists"
/ipv6 firewall raw add chain=prerouting src-address-list=ip_lists_v6 action=drop comment="ErRoR7/ip-lists v6"`,
    },
    pfsense: {
      intro: `Install <b>pfBlockerNG</b> or configure <b>Firewall → Aliases → URLs</b> (Type: <code>URL Table (IPs)</code>, Update Frequency: <code>1</code> day or cron every 3h):`,
      code: `# pfBlockerNG → IPv4 → Add (Format: Auto, State: Deny Both):
${PAGES_BASE}/block_high_confidence_ipv4.txt

# Separate IPv6 feed (${hcV6}):
${PAGES_BASE}/ipv6/block_high_confidence_ipv6.txt

# Or export native pfSense <alias> XML directly from the List Builder above.`,
    },
    exabeam: {
      intro: `<b>Exabeam New-Scale SIEM / Fusion → Settings → Context Management → Add Context Table</b> (Key: <code>cidr</code>, Refresh: 3h):`,
      code: `# Context Table CSV (IPv4):
${PAGES_BASE}/siem_enrichment_ipv4.csv

# New-Scale Search / Correlation Rule:
src_ip IN CONTEXT("ip_lists_enrichment", "cidr", risk IN ("critical", "high"))
| stats count() by src_ip, dst_ip, user`,
    },
    sentinel: {
      intro: `Single-table KQL lookup against <code>siem_enrichment_ipv4.csv</code>:`,
      code: `let IpIntel = externaldata(cidr:string, category:string, risk:string, recommended_action:string, list_name:string)
    [@"${PAGES_BASE}/siem_enrichment_ipv4.csv"]
    with (format="csv", ignoreFirstRecord=true);
CommonSecurityLog
| where TimeGenerated > ago(24h)
| evaluate ipv4_lookup(IpIntel, SourceIP, cidr, return_unmatched=false)
| summarize Hits=count() by SourceIP, category, risk, recommended_action`,
    },
    splunk: {
      intro: `Configure <code>match_type = CIDR(cidr)</code> in <code>transforms.conf</code> for <code>siem_enrichment_ipv4.csv</code>:`,
      code: `index=firewall earliest=-24h
| lookup ip_lists_enrichment cidr AS src_ip OUTPUT category risk recommended_action list_name
| where isnotnull(category)
| stats count by src_ip, category, risk, recommended_action`,
    },
    elastic: {
      intro: `Ingest <code>siem_enrichment_ipv4.csv</code> as an Elastic <b>Enrich Policy</b> (match type: <code>ip_range</code>) or Logstash CIDR translate filter:`,
      code: `# File / HTTP ingest source (refresh every 3h):
${PAGES_BASE}/siem_enrichment_ipv4.csv

# ES|QL / KQL filter after enrichment:
source.ip : * AND ip_intel.risk : ("critical" or "high")
| STATS hits = COUNT(*) BY source.ip, ip_intel.category, ip_intel.recommended_action`,
    },
    crowdstrike: {
      intro: `Load the CSV into <b>Falcon LogScale (Humio)</b> as a lookup file (CIDR match) or upload indicators via Falcon IOC API:`,
      code: `# Falcon LogScale lookup file (refresh every 3h):
${PAGES_BASE}/siem_enrichment_ipv4.csv

# LogScale query using cidr() matching:
#event_simpleName=NetworkConnectIP4
| match(file="siem_enrichment_ipv4.csv", field=RemoteAddressIP4, column=cidr, mode=cidr, include=[category, risk, recommended_action, list_name])
| risk = "critical" OR risk = "high"
| groupBy([RemoteAddressIP4, category, risk, recommended_action])`,
    },
    aws_waf: {
      intro: `AWS WAFv2 IP sets hold up to <b>10,000 CIDRs</b> per IPSet — sync smaller lists (e.g. <code>dc_tier3_low_reputability</code>, <code>tor_exit_nodes_ipv4</code>) or split larger feeds across multiple IPSets every 3h via AWS CLI:`,
      code: `# Create or update an IPv4 IPSet (max 10k CIDRs per set):
IPS=$(curl -fsSL ${PAGES_BASE}/tor_exit_nodes_ipv4.txt | jq -R -s 'split("\\n") | map(select(length > 0) | if contains("/") then . else . + "/32" end)')
TOKEN=$(aws wafv2 get-ip-set --name ip-lists-tor-v4 --scope REGIONAL --id <IPSET_ID> --query LockToken --output text)
aws wafv2 update-ip-set \\
  --name ip-lists-tor-v4 --scope REGIONAL --id <IPSET_ID> \\
  --lock-token "$TOKEN" --addresses "$IPS"`,
    },
    caddy: {
      intro: `Build a Caddyfile snippet using standard <code>remote_ip</code> matching (or <b>Traefik</b> <code>ipDenyList</code> middleware) refreshed via <code>scripts/sync_verified.sh</code>:`,
      code: `# Generate /etc/caddy/blocked_ips.caddy from the verified CIDR list:
./scripts/sync_verified.sh --out-dir /etc/ip-lists \\
  --reload-cmd "printf 'remote_ip %s\\n' \\\"\$(tr '\\n' ' ' < /etc/ip-lists/block_high_confidence_ipv4.txt)\\\" > /etc/caddy/blocked_ips.caddy && caddy reload --config /etc/caddy/Caddyfile" \\
  block_high_confidence_ipv4.txt

# Caddyfile:
#   @blocked {
#       import /etc/caddy/blocked_ips.caddy
#   }
#   respond @blocked 403`,
    },
    fail2ban: {
      intro: `Feed <code>block_high_confidence_ipv4.txt</code> into Fail2ban's <code>ignoreip</code>/<code>nftables</code> or preload an <b>ipset</b> / <b>nftables</b> set every 3h alongside Fail2ban:`,
      code: `# Sync verified list & reload nftables set atomically (no Fail2ban log bloat):
./scripts/sync_verified.sh --out-dir /etc/ip-lists \\
  --reload-cmd "python3 -c 'import pathlib; ips=\", \".join(pathlib.Path(\"/etc/ip-lists/block_high_confidence_ipv4.txt\").read_text().split()); print(f\"flush set inet filter iplists_v4\\nadd element inet filter iplists_v4 {{ {ips} }}\")' | nft -f -" \\
  block_high_confidence_ipv4.txt`,
    },
    suricata: {
      intro: `Use Suricata <b>Datasets</b> or reference the verified files in <code>suricata.yaml</code> / rule variables (refresh every 3h with <code>suricatasc -c reload-rules</code>):`,
      code: `# Download & verify high-confidence list:
./scripts/sync_verified.sh --out-dir /etc/suricata/ip-lists \\
  --reload-cmd "suricatasc -c reload-rules" \\
  block_high_confidence_ipv4.txt

# Example rule using iprep/dataset or address group in suricata.yaml:
#   vars:
#     address-groups:
#       IP_LISTS_BLOCK: "[$(paste -sd, /etc/suricata/ip-lists/block_high_confidence_ipv4.txt)]"`,
    },
    wazuh: {
      intro: `Convert <code>siem_enrichment_ipv4.csv</code> (or a target CIDR list) into a Wazuh <b>CDB list</b> under <code>/var/ossec/etc/lists/</code> for real-time rule matching:`,
      code: `# Build CDB list (prefix/host lookup) and wire into ossec.conf:
curl -fsSL ${PAGES_BASE}/tor_exit_nodes_ipv4.txt \\
  | sed 's|/32$||; s|$|:tor_exit|' > /var/ossec/etc/lists/ip-lists-tor
chown wazuh:wazuh /var/ossec/etc/lists/ip-lists-tor
/var/ossec/bin/wazuh-analysisd -t && systemctl reload wazuh-manager

# local_rules.xml example:
# <rule id="100501" level="10"><if_sid>5710</if_sid><list field="srcip" lookup="address_match_key">etc/lists/ip-lists-tor</list><description>Connection from Tor exit node</description></rule>`,
    },
    qradar: {
      intro: `Import <code>block_high_confidence_ipv4.txt</code> or <code>siem_enrichment_ipv4.csv</code> into a QRadar <b>Reference Set</b> or <b>Reference Table</b> via the REST API (refresh every 3h):`,
      code: `# Create a Reference Set once:
#   POST /api/reference_data/sets?name=ip_lists_block_v4&element_type=IP
# Bulk-load CIDRs/IPs (split to /32s or use Reference Table with CIDR key):
curl -fsSL ${PAGES_BASE}/siem_enrichment_ipv4.csv -o /tmp/siem_enrichment_ipv4.csv

# AQL query example (with Reference Table 'ip_lists_enrichment'):
SELECT sourceip, destinationip, REFERENCETABLE('ip_lists_enrichment', 'category', sourceip) AS category
FROM events
WHERE REFERENCETABLE('ip_lists_enrichment', 'risk', sourceip) IN ('critical', 'high')
LAST 24 HOURS`,
    },
    geoblocking: {
      intro: `Drop-in country GeoIP allow/block URLs from DB-IP Lite (CC BY 4.0). Replace <code>us</code>/<code>cn</code> with any ISO-2 country code, or combine multiple countries in <b>List Builder</b> above:`,
      code: `# Direct per-country CIDR URLs (UniFi / OPNsense / Palo Alto EDL / FortiGate / pfSense):
#   IPv4: ${PAGES_BASE}/countries/us_ipv4.txt
#   IPv6: ${PAGES_BASE}/countries/us_ipv6.txt
#   Index: ${PAGES_BASE}/countries/index.json

# Linux nftables (atomic swap for a country block set):
curl -fsSL ${PAGES_BASE}/countries/cn_ipv4.txt -o /tmp/cn_v4.txt
{ echo "flush set inet filter geo_block_v4"; echo -n "add element inet filter geo_block_v4 { "; paste -sd, /tmp/cn_v4.txt; echo " }"; } | sudo nft -f -

# nginx geo allowlist:
curl -fsSL ${PAGES_BASE}/countries/us_ipv4.txt | awk '{print "allow " $1 ";"}' > /etc/nginx/conf.d/geo_allow_us.conf`,
    },
    cli_mmdb: {
      intro: `Query the live <b>Cloudflare Worker API</b> (including auto-updating <code>/v1/custom</code> feeds), use the zero-dependency <b>Python CLI</b>, load the weekly <b>MaxMind .mmdb</b> release, or verify <b>Sigstore Cosign</b> bundles:`,
      code: `# 1. Live Cloudflare Worker API (no key required, 15m edge cache):
curl -s ${API_BASE}/v1/lookup/23.130.104.129
# Batch lookup (GET or POST JSON, up to 100 IPs):
curl -s -X POST ${API_BASE}/v1/lookup/bulk -H "Content-Type: application/json" -d '{"ips":["1.1.1.1","23.130.104.129"],"vpn":true}'
# Auto-updating custom list: union (lists), intersect, exclude, ASN (asn:13335), guardrails & stats=1:
curl -fsSL "${API_BASE}/v1/custom?family=ipv4&lists=ultimate_vpn_ipv4&intersect=country:US&excl=vpn:airvpn&min_prefix=16&limit=50000&fmt=txt" -o us_vpns.txt
curl -s "${API_BASE}/v1/custom?family=ipv4&lists=ultimate_vpn_ipv4&intersect=country:US&stats=1"

# 2. Zero-dependency Python CLI (local lists/, Worker API, remote GitHub Pages, or .mmdb):
python3 tools/iplists_cli.py lookup 185.159.157.1 --json
python3 tools/iplists_cli.py lookup 185.159.157.1 --mmdb ip-lists.mmdb
python3 tools/iplists_cli.py bulk 1.1.1.1 23.130.104.129 --vpn --json
python3 tools/iplists_cli.py custom --lists ultimate_vpn_ipv4 --intersect country:US --fmt mikrotik --name us_vpn
python3 tools/iplists_cli.py vpn mullvad --family ipv4
python3 tools/iplists_cli.py country US --family ipv4

# 3. Verify SHA256SUMS.txt keyless OIDC Cosign signature bundle:
cosign verify-blob \\
  --bundle ${PAGES_BASE}/SHA256SUMS.txt.sigstore.json \\
  --certificate-identity-regexp "^https://github\\.com/ErRoR7/ip-lists/\\.github/workflows/update-lists\\.yml@" \\
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \\
  lists/SHA256SUMS.txt`,
    },
  };
  const s = snippets[key];
  if (!s) return "";
  return `<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
    <div class="muted">${s.intro}</div>
    <button type="button" class="btn btn-xs" data-copy="${escHtml(s.code)}">Copy Snippet</button>
  </div>
<pre>${escHtml(s.code)}</pre>`;
}

let MANIFEST = null;
let RECENT_CHANGES_CACHE = null;
let RECENT_CHANGES_PROMISE = null;
let RECENT_CHANGES_ERROR = "";
let builderFamily = "ipv4";
let catalogTab = "ipv4";
let catalogFilter = "all";
let activeSetupTab = "unifi";
let selectedKeys = new Set(["dc_tier3_low_reputability", "unannounced_ranges_ipv4", "malware_threats_ipv4", "tor_exit_nodes_ipv4"]);
let lastMergedText = "";
let lastMergedFilename = "custom_merged_ipv4.txt";
let LATEST_COMMIT_SHA = null;
let LATEST_COMMIT_SHA_PROMISE = null;

async function fetchLatestCommitSha() {
  if (LATEST_COMMIT_SHA) return LATEST_COMMIT_SHA;
  if (LATEST_COMMIT_SHA_PROMISE) return LATEST_COMMIT_SHA_PROMISE;
  LATEST_COMMIT_SHA_PROMISE = (async () => {
    try {
      const resp = await fetch("https://api.github.com/repos/ErRoR7/ip-lists/commits/main", {
        headers: { "Accept": "application/vnd.github+json" },
        cache: "no-store",
      });
      if (!resp.ok) {
        if (resp.status === 403 || resp.status === 429) {
          throw new Error("GitHub API rate limit reached (HTTP " + resp.status + "). Retry later or grab SHA from repo history.");
        }
        throw new Error("GitHub API returned HTTP " + resp.status);
      }
      const data = await resp.json();
      const sha = String(data?.sha || "").trim();
      if (!/^[0-9a-f]{40}$/i.test(sha)) throw new Error("Unexpected commit SHA format");
      LATEST_COMMIT_SHA = sha;
      return sha;
    } finally {
      LATEST_COMMIT_SHA_PROMISE = null;
    }
  })();
  return LATEST_COMMIT_SHA_PROMISE;
}

async function pinAndCopyCommitShaUrl(relFile, btn, statusEl) {
  if (!relFile) return;
  const orig = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "Resolving SHA…"; }
  if (statusEl) { statusEl.style.display = "block"; statusEl.style.color = "var(--muted)"; statusEl.textContent = "Fetching latest commit SHA for main…"; }
  try {
    const sha = await fetchLatestCommitSha();
    const pinnedUrl = `https://raw.githubusercontent.com/ErRoR7/ip-lists/${sha}/lists/${relFile}`;
    if (btn) btn.textContent = orig;
    await copyText(pinnedUrl, btn);
    if (statusEl) {
      statusEl.style.color = "var(--good)";
      statusEl.textContent = `Pinned to ${sha.slice(0, 10)}: ${pinnedUrl}`;
    }
  } catch (err) {
    if (btn) btn.textContent = "SHA Lookup Failed";
    if (statusEl) {
      statusEl.style.color = "var(--bad)";
      statusEl.textContent = `Could not resolve commit SHA: ${err.message}`;
    }
    setTimeout(() => { if (btn) btn.textContent = orig; }, 2200);
  } finally {
    if (btn) btn.disabled = false;
  }
}

function csvCell(v) {
  let s = String(v ?? "");
  if (/^[\s]*[=+\-@\t\r]/.test(s)) s = "'" + s;
  return `"${s.replace(/"/g, '""')}"`;
}

function syncThemeButton() {
  const isDark = document.documentElement.getAttribute("data-theme") === "dark";
  const btn = document.getElementById("theme-toggle");
  if (btn) {
    btn.textContent = isDark ? "Light mode" : "Dark mode";
    btn.setAttribute("aria-pressed", String(!isDark));
    btn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
  }
  const tc = document.getElementById("meta-theme-color");
  if (tc) tc.setAttribute("content", isDark ? "#0d1117" : "#f6f8fa");
}
function toggleTheme() {
  const root = document.documentElement;
  const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  try { localStorage.setItem("iplists-theme", next); } catch (e) { /* storage unavailable */ }
  syncThemeButton();
}
syncThemeButton();
function fmtSize(b) {
  return b >= 1000 * 1024 ? (b / 1048576).toFixed(2) + " MB" : (b / 1024).toFixed(1) + " KB";
}
function postureTag(k) {
  const info = META_INFO[k] || { posture: "warn", tag: "LIST" };
  return `<span class="tag tag-${info.posture}"><i class="dot dot-${info.posture}" aria-hidden="true"></i>${escHtml(info.tag)}</span>`;
}
function edlTag(cap) {
  if (cap === "<=50k") return `<span class="tag tag-good">≤50k</span>`;
  if (cap === "<=100k") return `<span class="tag tag-neutral">≤100k</span>`;
  return `<span class="tag tag-warn">&gt;100k</span>`;
}
function flashButtonLabel(btn, msg) {
  if (!btn) return;
  if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent;
  clearTimeout(btn._copyTimer);
  btn.textContent = msg;
  btn._copyTimer = setTimeout(() => {
    btn.textContent = btn.dataset.origLabel;
    delete btn.dataset.origLabel;
  }, 1300);
}
function fallbackCopyText(text) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0;";
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch (_) { ok = false; }
  ta.remove();
  return ok;
}
function announceSr(msg) {
  let live = document.getElementById("sr-live-region");
  if (!live) {
    live = document.createElement("div");
    live.id = "sr-live-region";
    live.className = "sr-only";
    live.setAttribute("role", "status");
    live.setAttribute("aria-live", "polite");
    document.body.appendChild(live);
  }
  live.textContent = "";
  setTimeout(() => { live.textContent = String(msg || ""); }, 20);
}
function copyText(text, btn) {
  const payload = String(text ?? "");
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    navigator.clipboard.writeText(payload).then(() => {
      flashButtonLabel(btn, "Copied");
      announceSr("Copied to clipboard");
    }).catch(() => {
      const ok = fallbackCopyText(payload);
      flashButtonLabel(btn, ok ? "Copied" : "Copy failed");
      announceSr(ok ? "Copied to clipboard" : "Copy failed");
    });
  } else {
    const ok = fallbackCopyText(payload);
    flashButtonLabel(btn, ok ? "Copied" : "Copy failed");
    announceSr(ok ? "Copied to clipboard" : "Copy failed");
  }
}
function downloadBlob(parts, filename, mimeType = "text/plain;charset=utf-8") {
  const blob = new Blob(parts, { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
function getFamilyMap(fam) {
  return fam === "ipv4" ? (MANIFEST?.lists || {}) : (MANIFEST?.ipv6_lists || {});
}

function renderKPIs() {
  const v4 = Object.keys(MANIFEST.lists || {}).length;
  const v6 = Object.keys(MANIFEST.ipv6_lists || {}).length;
  const all = [...Object.values(MANIFEST.lists || {}), ...Object.values(MANIFEST.ipv6_lists || {})];
  const bloat = all.reduce((a, m) => a + (m.bloat || 0), 0);
  const bogons = all.reduce((a, m) => a + (m.bogon_overlap || 0), 0);
  const sc = MANIFEST.scorecard || {};
  const ex = MANIFEST.exclusivity || [];
  const exOk = ex.filter(e => e.passed).length;
  const srcs = MANIFEST.sources || [];
  const srcOk = srcs.filter(s => s.ok).length;
  const clean = (MANIFEST.circuit_breakers_tripped || []).length === 0
    && (MANIFEST.tier1_broad_overlaps || []).length === 0
    && (sc.critical_domains?.fps ?? 0) === 0
    && (sc.overblock_fps ?? 0) === 0
    && bloat === 0
    && bogons === 0
    && exOk === ex.length
    && (sc.static_anchors_passed ?? 0) === (sc.static_anchors_total ?? 0);

  document.getElementById("hdr-updated").textContent = `updated ${fmtUtcAndLocal(MANIFEST.updated_utc)}`;
  renderNextUpdateCountdown();
  const st = document.getElementById("kpi-status");
  st.textContent = clean ? "PASS" : "WARN";
  st.style.color = clean ? "var(--good)" : "var(--warn)";
  const missing = MANIFEST.missing_lists || [];
  const missingLink = missing.length
    ? ` · <button type="button" class="t-sub-link warn" data-action="scorecard-detail" data-kind="missing" data-stop title="Click to inspect missing expected feed details">${missing.length} expected feed${missing.length === 1 ? "" : "s"} missing</button>`
    : "";
  document.getElementById("kpi-feeds").innerHTML =
    `<button type="button" class="t-sub-link" data-action="jump-catalog" data-tab="ipv4" data-stop title="Jump to IPv4 lists in Feed Catalog">${v4} IPv4</button>` +
    ` + ` +
    `<button type="button" class="t-sub-link" data-action="jump-catalog" data-tab="ipv6" data-stop title="Jump to IPv6 lists in Feed Catalog">${v6} IPv6</button>` +
    ` lists${missingLink}`;

  // Staleness banner: the pipeline refreshes every 3h, so a manifest older
  // than ~4h against the viewer's clock means refreshes are failing.
  const staleEl = document.getElementById("stale-banner");
  if (staleEl) {
    const updMs = Date.parse(String(MANIFEST.updated_utc || "").replace(" UTC", "Z").replace(" ", "T"));
    if (!isNaN(updMs) && Date.now() - updMs > 4 * 3600 * 1000) {
      const severe = Date.now() - updMs > 24 * 3600 * 1000;
      staleEl.innerHTML = `<b>These lists ${severe ? "are severely stale" : "may be stale"}:</b> the last successful refresh was <b>${escHtml(fmtAge(MANIFEST.updated_utc))}</b> (${escHtml(fmtUtcAndLocal(MANIFEST.updated_utc))}). The pipeline normally refreshes every 3 hours. Check the <a href="https://github.com/ErRoR7/ip-lists/actions" target="_blank" rel="noopener noreferrer">GitHub Actions runs</a>.`;
      staleEl.classList.toggle("error", severe);
      staleEl.classList.add("show");
    } else {
      staleEl.classList.remove("show", "error");
    }
  }

  const fp = document.getElementById("kpi-fps");
  fp.textContent = `${sc.overblock_fps ?? 0} / ${sc.overblock_checks ?? 0}`;
  fp.style.color = (sc.overblock_fps ?? 0) === 0 ? "var(--good)" : "var(--bad)";
  document.getElementById("kpi-anchors").textContent = `${sc.static_anchors_passed ?? 0}/${sc.static_anchors_total ?? 0} anchors (${sc.recall_pct ?? 100}% recall)`;

  const hy = document.getElementById("kpi-hygiene");
  hy.textContent = `${bloat} / ${bogons}`;
  hy.style.color = (bloat === 0 && bogons === 0) ? "var(--good)" : "var(--bad)";
  document.getElementById("kpi-excl").textContent = `${exOk}/${ex.length} mutually exclusive pairs`;
  document.getElementById("kpi-sources").textContent = `${srcOk} / ${srcs.length}`;
}

