#!/usr/bin/env python3
"""Unit tests for the full VPN hostname inventory (lib/vpn_hosts.py)."""

from __future__ import annotations

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from lib.vpn_hosts import (  # noqa: E402
    GLUETUN_PROVIDER_NAMES,
    STATIC_HOST_FLEETS,
    ProviderHarvest,
    canonical_provider,
    clean_host,
    extract_airvpn,
    extract_generic_hosts,
    extract_gluetun,
    extract_hosts_from_text,
    extract_ivpn,
    extract_mullvad,
    extract_nord,
    extract_nym,
    extract_ovpn,
    extract_pia,
    extract_proton_logicals,
    extract_riseup,
    extract_windscribe,
    harvest_all,
    provider_slug,
    resolve_hosts,
)


class TestCleanHost(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(clean_host("UK765.NordVPN.com."), "uk765.nordvpn.com")
        self.assertEqual(clean_host("a.b-c.example.co.uk"), "a.b-c.example.co.uk")

    def test_rejects_ips_wildcards_junk(self):
        for bad in ("1.2.3.4", "::1", "*.example.com", "a_b.example.com",
                    "localhost", "", None, 42, "exa mple.com", "-bad.example.com"):
            self.assertIsNone(clean_host(bad), bad)


class TestExtractors(unittest.TestCase):
    def hv(self, name="TestVPN"):
        return ProviderHarvest(provider=name)

    def test_gluetun_hosts_and_listed_ips(self):
        hv = self.hv()
        n = extract_gluetun({"servers": [
            {"hostname": "us1.example.com", "ips": ["45.1.2.3", "2001:db8::1"]},
            {"hostname": "45.9.9.9", "ips": ["45.9.9.9"]},
            {"hostname": "", "ips": []},
        ]}, hv, "gluetun:test.json")
        self.assertEqual(n, 1)
        rec = hv.hosts["us1.example.com"]
        self.assertIn("45.1.2.3", rec.listed_ipv4)
        self.assertIn("2001:db8::1", rec.listed_ipv6)

    def test_nord_mullvad_ivpn_ovpn(self):
        hv = self.hv("NordVPN")
        extract_nord([{"hostname": "uk1.nordvpn.com", "station": "89.1.2.3",
                       "ipv6_station": ""}], hv, "nord_api")
        self.assertIn("89.1.2.3", hv.hosts["uk1.nordvpn.com"].listed_ipv4)

        hv = self.hv("Mullvad")
        extract_mullvad([{"fqdn": "se-mma-wg-001.relays.mullvad.net",
                          "ipv4_addr_in": "45.1.1.1", "ipv6_addr_in": "2a04::1",
                          "socks_name": "se-mma-wg-socks5-001.relays.mullvad.net"}], hv, "mullvad_api")
        # socks_name resolves to internal RFC1918 (10.124.x.x) and must be skipped.
        self.assertEqual(sorted(hv.hosts), ["se-mma-wg-001.relays.mullvad.net"])

        hv = self.hv("IVPN")
        extract_ivpn({"wireguard": [{"gateway": "ar.wg.ivpn.net", "hosts": [
            {"hostname": "ar1.wg.ivpn.net", "dns_name": "ar1.gw.ivpn.net",
             "host": "149.22.83.100"}]}], "openvpn": []}, hv, "ivpn_api")
        self.assertEqual(len(hv.hosts), 3)
        self.assertIn("149.22.83.100", hv.hosts["ar1.wg.ivpn.net"].listed_ipv4)

        hv = self.hv("OVPN")
        extract_ovpn({"datacenters": [{"pools": ["pool-1.prd.at.vienna.ovpn.com"],
                                       "servers": [{"ptr": "vpn44.prd.vienna.ovpn.com",
                                                    "ip": "37.120.212.227"}]}]}, hv, "ovpn_api")
        self.assertEqual(len(hv.hosts), 2)

    def test_pia_and_airvpn(self):
        hv = self.hv("Private Internet Access")
        raw = json.dumps({"regions": [{"dns": "us-new-york.pvt.site", "servers": {
            "ovpnudp": [{"cn": "us-new-york.privacy.network", "ip": "45.2.2.2"}]}}]}) + "\n{}"
        extract_pia(raw, hv, "pia_api")
        self.assertEqual(len(hv.hosts), 2)

        hv = self.hv("AirVPN")
        extract_airvpn({"servers": [{"country_code": "ch", "ip_v4_in1": "185.156.175.170",
                                     "ip_v6_in1": "2001:ac8::1"}]}, hv, "airvpn_api")
        self.assertIn("ch.vpn.airdns.org", hv.hosts)
        self.assertIn("185.156.175.170", hv.hosts["ch.vpn.airdns.org"].listed_ipv4)

    def test_riseup_nym_windscribe(self):
        hv = self.hv("RiseupVPN")
        self.assertEqual(extract_riseup({"gateways": [
            {"host": "vpn02-par.riseup.net", "ip_address": "51.159.197.108"},
            {"host": "bad", "ip_address": "51.15.9.205"},
        ]}, hv, "riseup_api"), 1)
        self.assertIn("51.159.197.108", hv.hosts["vpn02-par.riseup.net"].listed_ipv4)

        hv = self.hv("NymVPN")
        self.assertEqual(extract_nym([
            {"description": {"declared_role": {"exit_ipr": False, "exit_nr": False},
                             "host_information": {"hostname": "mix.example.net", "ip_address": ["93.184.10.1"]}}},
            {"description": {"declared_role": {"exit_ipr": True, "exit_nr": False},
                             "host_information": {"hostname": "exit1.nym.works", "ip_address": ["104.36.229.164", "2001:ac8::1"]}}},
        ], hv, "nym_api"), 1)
        self.assertNotIn("mix.example.net", hv.hosts)
        self.assertIn("2001:ac8::1", hv.hosts["exit1.nym.works"].listed_ipv6)

        hv = self.hv("Windscribe")
        self.assertEqual(extract_windscribe({"data": [{"groups": [{
            "wg_endpoint": "dfw-86-wg.whiskergalaxy.com",
            "ovpn_x509": "dfw-86.windscribe.com",
            "ping_ip": "198.44.137.19",
            "nodes": [{"hostname": "dfw-86-01.whiskergalaxy.com", "ip": "93.184.10.1", "ip2": "93.184.10.2"}],
        }]}]}, hv, "windscribe_api"), 3)
        self.assertIn("93.184.10.2", hv.hosts["dfw-86-01.whiskergalaxy.com"].listed_ipv4)

        hv = self.hv("Proton VPN")
        self.assertEqual(extract_proton_logicals({"LogicalServers": [
            {"Domain": "nl-01.protonvpn.net", "Servers": [
                {"EntryIP": "185.107.56.1", "ExitIP": "185.107.56.2"},
                {"EntryIP": "10.0.0.1", "ExitIP": "2001:db8::1"},
            ]},
        ]}, hv, "proton_tn3w_mirror"), 1)
        self.assertEqual(sorted(hv.hosts["nl-01.protonvpn.net"].listed_ipv4), ["185.107.56.1", "185.107.56.2"])
        self.assertEqual(hv.hosts["nl-01.protonvpn.net"].listed_ipv6, set())

    def test_generic_suffix_gate_blocks_poisoning(self):
        hv = self.hv("Example")
        data = {"servers": [{"hostname": "us1.example-vpn.com"},
                            {"hostname": "evil.attacker.com"},
                            {"hostname": "1.1.1.1"}]}
        n = extract_generic_hosts(data, hv, "extra", domain_suffixes=("example-vpn.com",))
        self.assertEqual(n, 1)
        self.assertNotIn("evil.attacker.com", hv.hosts)

        hv2 = self.hv("Example")
        extract_hosts_from_text("remote us2.example-vpn.com 1194\nremote bad.other.net 443",
                                hv2, "extra", domain_suffixes=("example-vpn.com",))
        self.assertEqual(sorted(hv2.hosts), ["us2.example-vpn.com"])


class TestHarvestAllPartialFailure(unittest.TestCase):
    def test_one_source_failing_does_not_kill_harvest(self):
        def fetcher(url, timeout=30):
            if "nordvpn" in url or "api.nordvpn" in url:
                raise RuntimeError("boom")
            if "gluetun" in url:
                return json.dumps({"servers": [{"hostname": "h1.gluetun-test.example.com",
                                                "ips": ["45.3.3.3"]}]})
            if "mullvad" in url:
                return json.dumps([{"fqdn": "se1.relays.mullvad.net",
                                    "ipv4_addr_in": "45.4.4.4"}])
            return json.dumps({})

        harvests = harvest_all(fetcher=fetcher, reference_probes={
            "ultimate_vpn_ipv4": {"NordVPN": ["us1.nordvpn.com"]}})
        # Nord API failed but reference host still harvested; status recorded.
        self.assertIn("us1.nordvpn.com", harvests["NordVPN"].hosts)
        self.assertTrue(any(not s["ok"] for s in harvests["NordVPN"].source_status))
        self.assertIn("se1.relays.mullvad.net", harvests["Mullvad"].hosts)
        self.assertIn("FrootVPN", harvests)  # static fleet always present

    def test_api_ips_out_isolates_official_api_ips_and_maps_pia(self):
        api_ips: dict = {}

        def fetcher(url, timeout=30):
            if "gluetun" in url:
                return json.dumps({"servers": [{"hostname": "g1.example.com", "ips": ["198.51.100.9"]}]})
            if "mullvad" in url:
                return json.dumps([{"fqdn": "se1.relays.mullvad.net",
                                    "ipv4_addr_in": "45.4.4.4", "ipv6_addr_in": "2a04::4"}])
            if "piaservers" in url:
                return json.dumps({"regions": [{"dns": "us.pvt.site", "servers": {
                    "ovpnudp": [{"cn": "us.privacy.network", "ip": "45.8.8.8"}]}}]}) + "\n{}"
            return json.dumps({})

        harvest_all(fetcher=fetcher, api_ips_out=api_ips)
        self.assertEqual(api_ips["ultimate_vpn_ipv4"]["Mullvad"], ["45.4.4.4"])
        self.assertEqual(api_ips["ultimate_vpn_ipv6"]["Mullvad"], ["2a04::4"])
        self.assertEqual(api_ips["ultimate_vpn_ipv4"]["PIA"], ["45.8.8.8"])
        # Gluetun-only IP must not leak into official API prefetch list.
        self.assertNotIn("198.51.100.9", api_ips["ultimate_vpn_ipv4"]["Mullvad"])

    def test_dynamic_api_probes_uses_prefetched_without_http(self):
        import ipaddress
        from unittest.mock import patch

        from lib.iputils import IntervalIndex, IntervalIndexV6
        from lib.scorecard import run_dynamic_api_probes

        pre = {
            "ultimate_vpn_ipv4": {
                "Mullvad": ["45.4.4.4"],
                "NordVPN": ["89.1.2.3"],
                "PIA": ["45.8.8.8"],
                "OVPN": ["37.1.1.1"],
                "IVPN": ["149.1.1.1"],
                "AirVPN": ["185.1.1.1"],
                "RiseupVPN": ["51.1.1.1"],
                "NymVPN": ["104.1.1.1"],
                "Windscribe": ["93.1.1.1"],
            },
            "ultimate_vpn_ipv6": {
                "Mullvad": ["2a04::4"],
                "AirVPN": ["2001:ac8::1"],
                "NymVPN": ["2001:ac8::2"],
            },
        }
        idx_v4 = IntervalIndex([ipaddress.IPv4Network("45.4.4.4/32"), ipaddress.IPv4Network("45.8.8.8/32")])
        idx_v6 = IntervalIndexV6([ipaddress.IPv6Network("2a04::4/128")])
        with patch("urllib.request.urlopen", side_effect=AssertionError("HTTP should not be called")):
            out = run_dynamic_api_probes(idx_v4, idx_v6, prefetched_api_ips=pre)
        self.assertEqual(out["ultimate_vpn_ipv4"]["Mullvad"]["hits"], 1)
        self.assertEqual(out["ultimate_vpn_ipv4"]["PIA"]["hits"], 1)
        self.assertEqual(out["ultimate_vpn_ipv6"]["Mullvad"]["hits"], 1)
        self.assertEqual(len(out["ultimate_vpn_ipv4"]), 9)
        self.assertEqual(len(out["ultimate_vpn_ipv6"]), 3)


class TestResolveHosts(unittest.TestCase):
    def test_global_only_and_partial_failure(self):
        def resolver(host, rtype):
            if host == "dead.example.com":
                raise RuntimeError("nxdomain-ish")
            if rtype == "A":
                return {"45.5.5.5", "10.0.0.1", "not-an-ip"}
            return {"2606:4700::1", "fe80::1"}

        out = resolve_hosts(["ok.example.com", "dead.example.com"],
                            resolver=resolver, workers=2)
        self.assertEqual(out["ok.example.com"]["ipv4"], ["45.5.5.5"])
        self.assertEqual(out["ok.example.com"]["ipv6"], ["2606:4700::1"])
        self.assertEqual(out["dead.example.com"], {"ipv4": [], "ipv6": []})


class TestRegistryPins(unittest.TestCase):
    def test_gluetun_registry_matches_builder(self):
        import build_ultimate_vpn_list as buv
        self.assertEqual(GLUETUN_PROVIDER_NAMES, buv.GLUETUN_PROVIDER_NAMES)
        self.assertEqual(sorted(GLUETUN_PROVIDER_NAMES), sorted(buv.GLUETUN_PROVIDERS))

    def test_static_fleets_match_builders(self):
        import build_ipv6_lists as b6
        import build_ultimate_vpn_list as buv
        self.assertEqual(STATIC_HOST_FLEETS["FrootVPN"], buv.FROOTVPN_HOSTS)
        self.assertEqual(STATIC_HOST_FLEETS["Xeovo"], buv.XEOVO_HOSTS)
        self.assertEqual(STATIC_HOST_FLEETS["CryptoStorm"], b6.CRYPTOSTORM_V6_HOSTS)
        self.assertEqual(STATIC_HOST_FLEETS["VPNTunnel"], b6.VPNTUNNEL_V6_HOSTS)

    def test_slug_and_alias(self):
        self.assertEqual(provider_slug("Private Internet Access"), "private_internet_access")
        self.assertEqual(provider_slug("Hide.me"), "hide_me")
        self.assertEqual(canonical_provider("PIA"), "Private Internet Access")


class TestScorecardInventoryIntegration(unittest.TestCase):
    def test_full_inventory_supersedes_spot_check(self):
        import ipaddress

        from lib.iputils import IntervalIndex  # noqa: F401  (import sanity)
        from validate_and_score import run_scorecard

        summary = {
            "generated_utc": "2026-12-31T00:00:00Z",
            "totals": {"providers": 1, "unique_hostnames": 3},
            "providers": {"TestVPN": {
                "slug": "testvpn", "hosts_attempted": 3, "hosts_resolved": 2,
                "hosts_failed": 1, "failed_hosts_sample": ["dead1.testvpn.example"],
                "unique_ipv4": 2, "unique_ipv6": 1,
                "hits_v4": 1, "missed_v4": 1, "hits_v6": 1, "missed_v6": 0,
                "recall_v4_pct": 50.0, "recall_v6_pct": 100.0,
                "missed_v4_sample": ["45.6.6.6"], "missed_v6_sample": [],
            }},
            "learned": {"ipv4": ["45.6.6.6"], "ipv6": [],
                        "seen_ipv4": ["45.6.6.6", "45.6.6.7"], "seen_ipv6": ["2606::1"],
                        "by_provider": {"TestVPN (full)": 1},
                        "by_provider_v4": {"TestVPN": 1},
                        "by_provider_v6": {}},
        }
        learned_out: dict = {}
        sc = run_scorecard(
            {"ultimate_vpn_ipv4": [ipaddress.IPv4Network("45.6.6.7/32")]},
            {"ultimate_vpn_ipv6": [ipaddress.IPv6Network("2606::1/128")]},
            live_probes=True, learned_out=learned_out, inventory_summary=summary,
        )
        prov = sc["live_dns_probes"]["ultimate_vpn_ipv4"]["TestVPN"]
        self.assertEqual(prov["probe_mode"], "full_inventory")
        self.assertEqual(prov["hosts_attempted"], 3)
        self.assertEqual(prov["recall_pct"], 50.0)
        self.assertEqual(prov["learned_new"], 1)
        self.assertEqual(sc["live_dns_probes"]["ultimate_vpn_ipv6"]["TestVPN"]["learned_new"], 0)
        self.assertEqual(prov["dead_host_count"], 1)
        self.assertEqual(sc["degraded_probes"][0]["dead_hosts"], ["dead1.testvpn.example"])
        self.assertEqual(learned_out["ipv4"], ["45.6.6.6"])
        self.assertTrue(sc["rotating_hostname_probes"]["TestVPN"]["full_fleet"])
        self.assertEqual(sc["host_inventory"]["totals"]["unique_hostnames"], 3)
        self.assertEqual(sc["probe_learned"]["ipv4_count"], 1)

    def test_ipv4_only_provider_not_flagged_dead_ipv6(self):
        import ipaddress

        from validate_and_score import run_scorecard

        summary = {
            "generated_utc": "2026-12-31T00:00:00Z",
            "totals": {"providers": 2, "unique_hostnames": 3},
            "providers": {
                "V4OnlyVPN": {
                    "slug": "v4onlyvpn", "hosts_attempted": 2, "hosts_resolved": 2,
                    "hosts_failed": 0, "failed_hosts_sample": [],
                    "unique_ipv4": 2, "unique_ipv6": 0,
                    "hits_v4": 2, "missed_v4": 0, "hits_v6": 0, "missed_v6": 0,
                    "recall_v4_pct": 100.0, "recall_v6_pct": None,
                    "missed_v4_sample": [], "missed_v6_sample": [],
                },
                "TotallyDeadVPN": {
                    "slug": "totallydeadvpn", "hosts_attempted": 1, "hosts_resolved": 0,
                    "hosts_failed": 1, "failed_hosts_sample": ["dead.example"],
                    "unique_ipv4": 0, "unique_ipv6": 0,
                    "hits_v4": 0, "missed_v4": 0, "hits_v6": 0, "missed_v6": 0,
                    "recall_v4_pct": None, "recall_v6_pct": None,
                    "missed_v4_sample": [], "missed_v6_sample": [],
                },
            },
            "learned": {"ipv4": [], "ipv6": [], "seen_ipv4": [], "seen_ipv6": [],
                        "by_provider": {}, "by_provider_v4": {}, "by_provider_v6": {}},
        }
        sc = run_scorecard(
            {"ultimate_vpn_ipv4": [ipaddress.IPv4Network("45.6.6.7/32")]},
            {"ultimate_vpn_ipv6": []},
            live_probes=True, learned_out={}, inventory_summary=summary,
        )
        self.assertIn("V4OnlyVPN", sc["live_dns_probes"]["ultimate_vpn_ipv4"])
        self.assertNotIn("V4OnlyVPN", sc["live_dns_probes"]["ultimate_vpn_ipv6"])
        dead_pairs = {(d["list"], d["provider"]) for d in sc["dead_probes"]}
        self.assertNotIn(("ultimate_vpn_ipv6", "V4OnlyVPN"), dead_pairs)
        self.assertIn(("ultimate_vpn_ipv4", "TotallyDeadVPN"), dead_pairs)


class TestCuratedContainingRangeExclusion(unittest.TestCase):
    """Joel Dec 31, 2026: 5.254.106.12 must not be in curated_live_new when
    Live_PureVPN's 5.254.106.12/30 already covers it."""

    def test_ip_inside_provenance_slash30_is_not_net_new(self):
        import ipaddress
        import tempfile

        import build_vpn_intelligence as bvi

        with tempfile.TemporaryDirectory() as tmp:
            lists = os.path.join(tmp, "lists")
            reports = os.path.join(tmp, "reports")
            os.makedirs(os.path.join(lists, "ipv6"))
            os.makedirs(os.path.join(lists, "provenance"))
            os.makedirs(reports)
            with open(os.path.join(lists, "ultimate_vpn_ipv4.txt"), "w") as f:
                f.write("5.254.106.12/30\n")
            with open(os.path.join(lists, "provenance",
                                   "ultimate_vpn_ipv4_sources.json"), "w") as f:
                json.dump({"list": "ultimate_vpn_ipv4",
                           "sources": {"Live_PureVPN": ["5.254.106.12/30"]}}, f)
            with open(os.path.join(reports, "vpn_tier_exclusive_v4.json"), "w") as f:
                json.dump({"tier_a": [], "tier_b": [],
                           "curated_live_new": ["5.254.106.12", "5.254.106.14",
                                                "45.9.9.9"]}, f)
            prov_v4 = {"providers": {"PureVPN": ["5.254.106.12/30"]}}
            bvi._build_exclusive_exports(
                lists, reports, prov_v4, {}, {},
                probe_learned_v4_nets=[ipaddress.IPv4Network("5.254.106.12/32"),
                                       ipaddress.IPv4Network("45.9.9.9/32")],
                probe_learned_v6_nets=[],
            )
            for fname in ("curated_live_new_ipv4.txt", "probe_learned_ipv4.txt"):
                with open(os.path.join(lists, "vpn_intel", fname)) as f:
                    body = f.read()
                self.assertNotIn("5.254.106.12", body, fname)
                self.assertNotIn("5.254.106.14", body, fname)
                self.assertIn("45.9.9.9", body, fname)

    def test_certspotter_ct_strict_regex_filtering(self):
        from lib import vpn_hosts

        hv = vpn_hosts.ProviderHarvest(provider="StrongVPN")
        sample = [
            {"dns_names": ["intranet.strongconnectivity.com", "affiliate.strongconnectivity.com", "*.strongconnectivity.com", "*.str-lax99.strongconnectivity.com"]},
            {"dns_names": ["str-ams110.strongconnectivity.com", "STR-NYC205.strongconnectivity.com", "str-ams110.evil.com"]},
        ]
        n = vpn_hosts.extract_certspotter_ct(
            sample,
            hv,
            "certspotter_strongvpn_ct",
            domain_suffixes=("strongconnectivity.com",),
            host_regex=r"^str-[a-z]{3}\d+\.strongconnectivity\.com$",
        )
        self.assertEqual(n, 2)
        self.assertEqual(sorted(hv.hosts.keys()), ["str-ams110.strongconnectivity.com", "str-nyc205.strongconnectivity.com"])
        # Empty host_regex refuses to harvest anything (safety guard).
        hv2 = vpn_hosts.ProviderHarvest(provider="StrongVPN")
        self.assertEqual(vpn_hosts.extract_certspotter_ct(sample, hv2, "ct", domain_suffixes=("strongconnectivity.com",)), 0)

    def test_certspotter_ct_refuses_to_poison_cache_on_error_payload(self):
        from unittest.mock import patch
        from lib import iputils, vpn_hosts

        spec = {
            "provider": "StrongVPN",
            "source": "certspotter_test_ct",
            "url": "https://api.certspotter.com/v1/issuances?domain=strongconnectivity.com",
            "kind": "certspotter_ct",
            "domain_suffixes": ["strongconnectivity.com"],
            "host_regex": r"^str-[a-z]{3}\d+\.strongconnectivity\.com$",
        }
        good_cached = json.dumps([{"dns_names": ["str-ams110.strongconnectivity.com"]}])
        saved: list[tuple[str, str]] = []

        def fake_load(name, ttl_sec=0):
            # Miss on 72h fresh lookup, hit on 30d stale fallback
            return good_cached if ttl_sec >= 86400 * 7 else None

        def fake_fetcher(url, timeout=20):
            if "certspotter" in url:
                return json.dumps({"code": "rate_limited", "message": "too many requests"})
            raise RuntimeError("unused")

        with patch.object(iputils, "load_source_cache", side_effect=fake_load), \
             patch.object(iputils, "save_source_cache", side_effect=lambda k, v: saved.append((k, v))):
            harvests = vpn_hosts.harvest_all(fetcher=fake_fetcher, extra_specs=(spec,))
        self.assertEqual(saved, [])  # error payload must NOT poison 72h cache
        self.assertIn("str-ams110.strongconnectivity.com", harvests["StrongVPN"].hosts)

    def test_vpngate_csv_filters_residential_volunteers(self):
        import ipaddress
        from lib import vpn_hosts

        class _FakeDbip:
            def lookup_asn(self, ver, ip_int):
                s = str(ipaddress.IPv4Address(ip_int))
                if s == "45.33.1.10":
                    return (63949, "Akamai Connected Cloud / Linode Hosting")
                if s == "73.15.20.30":
                    return (7922, "Comcast Cable Communications LLC")
                if s == "219.100.37.224":
                    return (59103, "Univ. of Tsukuba")
                if s == "45.33.1.20":
                    return (4134, "China Telecom Cloud Broadband")
                if s == "45.33.1.30":
                    return (59103, "Univ. of Tsukuba")
                return (None, "")

        csv_txt = (
            "*vpn_servers\n"
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort\n"
            "public-vpn-255,219.100.37.224,3000,8,500,Japan,JP\n"
            'vpn123456,45.33.1.10,2000,15,400,"Korea, Republic of",KR\n'
            "vpn999999,73.15.20.30,1000,20,100,United States,US\n"
            "vpnctcloud,45.33.1.20,1000,20,100,China,CN\n"
            "vpnunivdot,45.33.1.30,1000,20,100,Japan,JP\n"
            "vpnprivate,10.0.0.5,1000,20,100,United States,US\n"
        )
        hv = vpn_hosts.ProviderHarvest(provider="VPN Gate")
        n = vpn_hosts.extract_vpngate_csv(csv_txt, hv, "vpngate_tsukuba_api", dbip_tables=_FakeDbip())
        self.assertEqual(n, 3)
        self.assertIn("public-vpn-255.opengw.net", hv.hosts)
        self.assertIn("vpn123456.opengw.net", hv.hosts)
        self.assertEqual(hv.hosts["vpn123456.opengw.net"].country_hint, "Korea, Republic of")
        self.assertIn("vpnunivdot.opengw.net", hv.hosts)  # 'Univ.' matches before space
        self.assertNotIn("vpn999999.opengw.net", hv.hosts)
        self.assertNotIn("vpnctcloud.opengw.net", hv.hosts)  # residential beats generic 'Cloud'
        self.assertNotIn("vpnprivate.opengw.net", hv.hosts)

        # Fail-closed when dbip_tables is None: only public-vpn-* passes
        hv_nodb = vpn_hosts.ProviderHarvest(provider="VPN Gate")
        n_nodb = vpn_hosts.extract_vpngate_csv(csv_txt, hv_nodb, "vpngate_tsukuba_api", dbip_tables=None)
        self.assertEqual(n_nodb, 1)
        self.assertEqual(sorted(hv_nodb.hosts.keys()), ["public-vpn-255.opengw.net"])

    def test_probe_learned_cache_preserves_provider_attribution(self):
        import ipaddress
        from datetime import date
        from lib.vpn_cache import update_rotating_source_cache

        prior_g = {
            "Probe_Learned": {
                "45.33.32.10": {
                    "first_seen": "2027-01-01",
                    "last_seen": "2027-01-01",
                    "hits": 2,
                    "providers": ["TunnelBear"],
                }
            }
        }
        upd_g, _m, _s = update_rotating_source_cache(
            prior_g,
            {
                "Probe_Learned": [
                    ipaddress.IPv4Network("45.33.32.10/32"),
                    ipaddress.IPv4Network("45.33.32.20/32"),
                ]
            },
            family="ipv4",
            today=date(2027, 1, 2),
            providers_by_ip={
                "Probe_Learned": {
                    "45.33.32.10": ["F-Secure Freedome"],
                    "45.33.32.20": ["StrongVPN"],
                }
            },
        )
        self.assertEqual(upd_g["Probe_Learned"]["45.33.32.10"]["providers"], ["F-Secure Freedome", "TunnelBear"])
        self.assertEqual(upd_g["Probe_Learned"]["45.33.32.20"]["providers"], ["StrongVPN"])

    def test_resolve_ipv4_nets_ecs_merges_global_vantage_ips(self):
        import ipaddress
        from unittest.mock import patch
        import build_ultimate_vpn_list as vpn4

        with patch.object(vpn4, "multi_resolve_host", return_value={"45.33.32.10"}), \
             patch.object(vpn4, "doh_resolve_ecs", return_value={"45.33.32.11", "10.0.0.1"}):
            nets = vpn4.resolve_ipv4_nets(["us.lazerpenguin.com"], passes=1, workers=1, use_doh=True, use_ecs=True)
        self.assertEqual(nets, [ipaddress.IPv4Network("45.33.32.10/32"), ipaddress.IPv4Network("45.33.32.11/32")])

    def test_doh_resolve_ecs_real_code_validates_cname_and_size_cap(self):
        import urllib.request
        from unittest.mock import patch
        from lib.iputils import doh_resolve_ecs

        class _FakeResp:
            def __init__(self, payload_bytes, status=200):
                self._b = payload_bytes
                self.status = status

            def read(self, n=-1):
                return self._b if n < 0 else self._b[:n]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        seen_urls: list[str] = []

        def fake_urlopen(req, timeout=4):
            seen_urls.append(req.full_url)
            if "8.8.8.0" in req.full_url:
                body = json.dumps({
                    "Answer": [
                        {"name": "us.lazerpenguin.com.", "type": 5, "data": "pool.lazerpenguin.com."},
                        {"name": "pool.lazerpenguin.com.", "type": 1, "data": "45.33.32.11"},
                        {"name": "evil.unrelated.example.", "type": 1, "data": "198.51.100.99"},
                    ]
                }).encode("utf-8")
                return _FakeResp(body, status=200)
            # Oversized payload (>64 KB) must be rejected
            return _FakeResp(b"x" * 70000, status=200)

        with patch.object(urllib.request, "urlopen", side_effect=fake_urlopen):
            ips = doh_resolve_ecs("us.lazerpenguin.com", "A", ecs_subnets=("8.8.8.0/24", "81.2.69.0/24"))
        self.assertEqual(ips, {"45.33.32.11"})
        self.assertEqual(len(seen_urls), 2)
        self.assertIn("edns_client_subnet=8.8.8.0%2F24", seen_urls[0])

    def test_parse_ripestat_v4_prefixes_validates_status_and_min_prefixlen(self):
        import ipaddress
        import build_ultimate_vpn_list as vpn4

        good = json.dumps({
            "status": "ok",
            "data": {
                "prefixes": [
                    {"prefix": "194.110.114.0/24"},
                    {"prefix": "10.0.0.0/24"},       # non-global dropped
                    {"prefix": "45.0.0.0/16"},       # too broad (< /18) dropped
                    {"prefix": "2a09:bac0::/32"},    # IPv6 ignored
                ]
            },
        })
        nets = vpn4.parse_ripestat_v4_prefixes(good, min_prefixlen=18, label="Live_Surfshark_ASN")
        self.assertEqual(nets, [ipaddress.IPv4Network("194.110.114.0/24")])

        with self.assertRaises(RuntimeError):
            vpn4.parse_ripestat_v4_prefixes(json.dumps({"status": "error", "data": {}}))

    def test_select_ecs_hosts_spreads_across_alphabet_and_rotates(self):
        import build_vpn_host_inventory as inv_mod

        fleet = [f"{chr(97 + i // 4)}{i % 4}.vpn.example" for i in range(104)]  # a0..z3
        day0 = inv_mod._select_ecs_hosts(fleet, 20, day_ordinal=0)
        day1 = inv_mod._select_ecs_hosts(fleet, 20, day_ordinal=1)
        self.assertEqual(len(day0), 20)
        self.assertEqual(len(set(day0)), 20)
        # Must cover late-alphabet regions (e.g. u/v/w/x/y/z), not just a-e
        self.assertTrue(any(h[0] >= "u" for h in day0))
        self.assertNotEqual(day0, day1)


if __name__ == "__main__":
    unittest.main()
