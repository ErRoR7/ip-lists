#!/usr/bin/env python3
"""Unit tests for scripts/analyze_countries.py and VPN host metadata extractors."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from analyze_countries import analyze_countries  # noqa: E402
from lib.vpn_hosts import (  # noqa: E402
    ProviderHarvest,
    extract_ivpn,
    extract_mullvad,
    extract_nord,
    extract_proton_logicals,
    extract_surfshark,
)


class TestAnalyzeCountries(unittest.TestCase):
    def test_asn_classes_and_cross_list_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            lists_dir = os.path.join(tmp, "lists")
            dbip_dir = os.path.join(tmp, "dbip")
            os.makedirs(os.path.join(lists_dir, "countries"))
            os.makedirs(dbip_dir)

            with open(os.path.join(dbip_dir, "dbip-country-ipv4.csv"), "w", encoding="utf-8") as f:
                f.write("45.1.0.0,45.1.1.255,US\n")       # 512 IPs
                f.write("185.10.0.0,185.10.0.255,DE\n")   # 256 IPs
            with open(os.path.join(dbip_dir, "dbip-asn-ipv4.csv"), "w", encoding="utf-8") as f:
                f.write("45.1.0.0,45.1.0.255,14061,DigitalOcean LLC\n")
                f.write("45.1.1.0,45.1.1.255,7922,Comcast Cable Communications\n")
                f.write("185.10.0.0,185.10.0.127,24940,Hetzner Online GmbH\n")
            with open(os.path.join(lists_dir, "ultimate_vpn_ipv4.txt"), "w", encoding="utf-8") as f:
                f.write("45.1.0.0/25\n")     # 128 IPs in US
                f.write("185.10.0.10/32\n")  # 1 IP in DE

            out_path = os.path.join(lists_dir, "countries", "analysis.json")
            doc = analyze_countries(lists_dir, dbip_dir, out_path, vintage="2026-12")
            self.assertTrue(doc["asn_available"])
            self.assertEqual(doc["country_count"], 2)

            us = doc["countries"]["US"]
            self.assertEqual(us["ipv4_ips"], 512)
            self.assertEqual(us["asn_classes"]["hosting"]["ips"], 256)
            self.assertEqual(us["asn_classes"]["broadband_isp"]["ips"], 256)
            self.assertEqual(len(us["top_asns"]), 2)
            self.assertEqual(us["cross_list_overlap"][0]["list"], "ultimate_vpn_ipv4")
            self.assertEqual(us["cross_list_overlap"][0]["overlap_ips"], 128)

            de = doc["countries"]["DE"]
            self.assertEqual(de["asn_classes"]["hosting"]["ips"], 128)
            self.assertEqual(de["asn_classes"]["unmatched"]["ips"], 128)
            self.assertEqual(de["cross_list_overlap"][0]["overlap_ips"], 1)

            with open(out_path, encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertEqual(loaded["dbip_vintage"], "2026-12")


class TestVpnHostMetadata(unittest.TestCase):
    def test_mullvad_nord_ivpn_proton_surfshark_metadata(self):
        hv = ProviderHarvest("Mullvad")
        extract_mullvad([{
            "fqdn": "se-sto-wg-001.relays.mullvad.net",
            "ipv4_addr_in": "193.138.218.74",
            "city_name": "Stockholm",
            "country_name": "Sweden",
            "type": "wireguard",
            "owned": True,
        }], hv, "mullvad_api")
        rec = hv.hosts["se-sto-wg-001.relays.mullvad.net"]
        self.assertEqual(rec.city, "Stockholm")
        self.assertEqual(rec.protocols, {"wireguard"})
        self.assertTrue(rec.owned)

        hv2 = ProviderHarvest("NordVPN")
        extract_nord([{
            "hostname": "us1000.nordvpn.com",
            "station": "198.51.100.10",
            "locations": [{"country": {"name": "United States", "city": {"name": "New York"}}}],
            "technologies": [{"identifier": "wireguard_udp"}, {"identifier": "openvpn_tcp"}],
            "groups": [{"identifier": "legacy_double_vpn"}],
        }], hv2, "nord_api")
        r2 = hv2.hosts["us1000.nordvpn.com"]
        self.assertEqual(r2.city, "New York")
        self.assertEqual(r2.protocols, {"wireguard", "openvpn"})
        self.assertTrue(r2.multihop)

        hv3 = ProviderHarvest("IVPN")
        extract_ivpn({
            "wireguard": [{"gateway": "us-ny.wg.ivpn.net", "city": "New York", "country": "USA", "hosts": []}]
        }, hv3, "ivpn_api")
        self.assertEqual(hv3.hosts["us-ny.wg.ivpn.net"].protocols, {"wireguard"})
        self.assertEqual(hv3.hosts["us-ny.wg.ivpn.net"].city, "New York")

        hv4 = ProviderHarvest("Proton VPN")
        extract_proton_logicals({
            "LogicalServers": [{
                "Domain": "ch-01.protonvpn.net",
                "City": "Zurich",
                "ExitCountry": "CH",
                "Features": 1,
                "Servers": [{"EntryIP": "185.159.157.1", "ExitIP": "185.159.157.2"}],
            }]
        }, hv4, "proton_api")
        r4 = hv4.hosts["ch-01.protonvpn.net"]
        self.assertEqual(r4.city, "Zurich")
        self.assertTrue(r4.multihop)

        hv5 = ProviderHarvest("Surfshark")
        extract_surfshark([{
            "connectionName": "us-nyc.prod.surfshark.com",
            "location": "New York",
            "country": "United States",
            "type": "double",
        }], hv5, "surfshark_api")
        self.assertEqual(hv5.hosts["us-nyc.prod.surfshark.com"].city, "New York")
        self.assertTrue(hv5.hosts["us-nyc.prod.surfshark.com"].multihop)


if __name__ == "__main__":
    unittest.main()
