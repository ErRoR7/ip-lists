# Upstream Data Attributions & Licenses

The build scripts, automation, configuration, and documentation in this repository are licensed under the [MIT License](LICENSE). Generated IP lists aggregate publicly published upstream datasets whose original licenses and terms remain in effect:

| Upstream Source | Used In | License / Terms |
| :--- | :--- | :--- |
| [X4BNet/lists_vpn](https://github.com/X4BNet/lists_vpn) (uses [IPLocate](https://www.iplocate.io/) ASN data) | `ultimate_vpn`, `dc_tier2_medium_questionable` | MIT (scripts/lists); upstream IPLocate database under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| [az0/vpn_ip](https://github.com/az0/vpn_ip) | `ultimate_vpn` | Public VPN IP dataset |
| [qdm12/gluetun-servers](https://github.com/qdm12/gluetun-servers) | `ultimate_vpn` | MIT |
| Direct VPN Provider Public APIs & Server Inventories (Mullvad, NordVPN, IVPN, AirVPN, PIA, OVPN, ProtonVPN, AzireVPN, Surfshark, Hide.me, FrootVPN, Xeovo, CyberGhost, PureVPN, ExpressVPN, CryptoStorm, VPNTunnel, Trust.Zone, FastVPN/Namecheap config bundle, VPN.AC, StrongVPN) | `ultimate_vpn`, `vpn_intel/host_inventory` | Official public provider endpoints & DNS |
| [RIPEstat Data API](https://stat.ripe.net/) (announced BGP prefixes) | `dc_tier1_high_credibility_ipv6` (Oracle OCI, Akamai), `ultimate_vpn_ipv6` (Surfshark `AS209854`, NordVPN `AS136787`, PureVPN `AS206264`) | RIPE NCC public BGP routing data |
| [jhassine/server-ip-addresses](https://github.com/jhassine/server-ip-addresses) | `dc_tier1_high_credibility`, `ultimate_vpn` | MIT |
| [Spamhaus DROP v4 & v6](https://www.spamhaus.org/drop/) | `dc_tier3_low_reputability` | Free for non-commercial & operational firewall use per Spamhaus terms |
| [SANS ISC DShield](https://feeds.dshield.org/) | `dc_tier3_low_reputability`, `malware_threats`, external recall scorecard | Creative Commons Attribution / Non-Commercial (see ISC terms) |
| [Proofpoint Emerging Threats Open](https://rules.emergingthreats.net/) | `dc_tier3_low_reputability`, `malware_threats` | BSD / ET Open Ruleset |
| [abuse.ch (Feodo Tracker)](https://abuse.ch/) | `malware_threats` | CC0 1.0 Universal |
| [CINS Army](https://cinsscore.com/) | `malware_threats` | Free operational use |
| [Blocklist.de](https://www.blocklist.de/), [GreenSnow](https://greensnow.co/), [Binary Defense](https://www.binarydefense.com/), [BruteForceBlocker](https://danger.rulez.sk/projects/bruteforceblocker/), [Botvrij.eu](https://www.botvrij.eu/) | `malware_threats` | Public threat intelligence feeds |
| [Turris Sentinel Greylist](https://view.sentinel.turris.cz/greylist-data/) | `malware_threats` | [CC BY-NC-SA 4.0](https://view.sentinel.turris.cz/greylist-data/LICENSE.txt) |
| [stamparm/ipsum](https://github.com/stamparm/ipsum) | `malware_threats` | MIT |
| [FireHOL Blocklist IPsets](https://github.com/firehol/blocklist-ipsets) | `bad_bots` | GPL-2.0 / upstream feed terms |
| [StopForumSpam](https://www.stopforumspam.com/), [BotScout](https://botscout.com/), [CleanTalk](https://cleantalk.org/) | `bad_bots` | Public spam/bot trap feeds |
| [antoinevastel/avastel-bot-ips-lists](https://github.com/antoinevastel/avastel-bot-ips-lists) | `bad_bots`, `residential_proxies` | Public dataset |
| [monosans/proxy-list](https://github.com/monosans/proxy-list), [iplocate/free-proxy-list](https://github.com/iplocate/free-proxy-list), [proxifly/free-proxy-list](https://github.com/proxifly/free-proxy-list) | `residential_proxies` | Public proxy verification feeds |
| [Tor Project (Exit List & Onionoo)](https://onionoo.torproject.org/) & [SecOps-Institute/Tor-IP-Addresses](https://github.com/SecOps-Institute/Tor-IP-Addresses) | `tor_exit_nodes` | Public / MIT |
| [OpenFilters/internet-scanners](https://github.com/OpenFilters/internet-scanners) | `internet_scanners` | MIT |
| Official Vendor Feeds (AWS, Microsoft Azure ServiceTags & Microsoft 365, Atlassian Cloud, Google/GCP, Oracle OCI, Cloudflare, Fastly, GitHub, Apple iCloud Private Relay, Stripe Webhooks, Bing, DuckDuckGo, OpenAI, Anthropic ClaudeBot & `.well-known/sail`, Perplexity, Mistral & MistralAI-Index, Google-Agent & UTF-Google, Ahrefs, UptimeRobot) | `dc_tier1`, `good_bots`, `ai_bots`, `icloud_private_relay` | Official public vendor feeds |
| [Cloudflare RFC 8805 Geofeed](https://api.cloudflare.com/local-ip-ranges.csv) (minus Cloudflare CDN & Apple iCloud Private Relay) | `cloudflare_warp_egress` | Official public vendor feed |
| [borestad/blocklist-abuseipdb](https://github.com/borestad/blocklist-abuseipdb) & [drb-ra/C2IntelFeeds](https://github.com/drb-ra/C2IntelFeeds) | External recall scorecard benchmarks (evaluation only, not ingested into blocklists) | Public benchmark datasets |
| [DB-IP Lite](https://db-ip.com/db/lite) (free ASN & country tables, republished as CSV by [sapics/ip-location-db](https://github.com/sapics/ip-location-db)) | Manifest `enrichment` aggregates, dashboard enrichment panels, weekly enrichment sidecar release | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) — "IP Geolocation by DB-IP" |

If you redistribute generated lists downstream, please retain upstream attributions (including CC BY-SA 4.0 attribution for IPLocate data via X4BNet).
