#!/usr/bin/env python3
"""Unit tests for scripts/lib/dbip.py and scripts/build_enrichment.py."""

from __future__ import annotations

import ipaddress
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from build_enrichment import _build_asn_breakdown, _provider_aggregates, _provider_lookup_tables, _write_per_list_enriched
from lib.dbip import DbipTables, RangeTable, aggregate_networks, ensure_dataset


def _write_dataset(dirpath: str) -> None:
    files = {
        "dbip-asn-ipv4.csv": (
            '1.0.0.0,1.0.0.255,13335,"Cloudflare, Inc."\n'
            "8.8.8.0,8.8.8.255,15169,Google LLC\n"
        ),
        "dbip-country-ipv4.csv": (
            "1.0.0.0,1.0.0.255,AU\n"
            "8.8.8.0,8.8.8.255,US\n"
            "203.0.113.0,203.0.113.255,NL\n"
        ),
        "dbip-asn-ipv6.csv": "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,64500,Example V6 Org\n",
        "dbip-country-ipv6.csv": "2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,DE\n",
    }
    for name, content in files.items():
        with open(os.path.join(dirpath, name), "w", encoding="utf-8") as f:
            f.write(content)


class TestRangeTable(unittest.TestCase):
    def test_covering_match_and_boundaries(self) -> None:
        # Deliberately unsorted input; RangeTable must sort by start.
        t = RangeTable([100, 0, 300], [199, 99, 399], ["b", "a", "c"])
        self.assertEqual(t.lookup(0), "a")
        self.assertEqual(t.lookup(99), "a")
        self.assertEqual(t.lookup(100), "b")
        self.assertEqual(t.lookup(250), None)  # gap between ranges
        self.assertEqual(t.lookup(399), "c")
        self.assertEqual(t.lookup(400), None)
        self.assertEqual(t.lookup(-1), None)


class TestDbipTables(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        _write_dataset(self._tmp.name)
        self.tables = DbipTables(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_lookup_asn_and_country(self) -> None:
        ip = int(ipaddress.IPv4Address("1.0.0.7"))
        self.assertEqual(self.tables.lookup_asn(4, ip), (13335, "Cloudflare, Inc."))
        self.assertEqual(self.tables.lookup_country(4, ip), "AU")

    def test_unannounced_space_has_country_but_no_asn(self) -> None:
        # 203.0.113.0/24 exists in the country table only (allocated, not
        # announced): country resolves, ASN is honestly None.
        ip = int(ipaddress.IPv4Address("203.0.113.9"))
        self.assertIsNone(self.tables.lookup_asn(4, ip))
        self.assertEqual(self.tables.lookup_country(4, ip), "NL")

    def test_uncovered_space(self) -> None:
        ip = int(ipaddress.IPv4Address("198.51.100.1"))
        self.assertIsNone(self.tables.lookup_asn(4, ip))
        self.assertIsNone(self.tables.lookup_country(4, ip))


class TestAggregateNetworks(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        _write_dataset(self._tmp.name)
        self.tables = DbipTables(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_entries_ranking_carries_addresses(self) -> None:
        nets = [
            ipaddress.IPv4Network("1.0.0.0/24"),  # Cloudflare: 1 entry, 256 addresses
            ipaddress.IPv4Network("8.8.8.1/32"),  # Google: 3 entries, 3 addresses
            ipaddress.IPv4Network("8.8.8.2/32"),
            ipaddress.IPv4Network("8.8.8.3/32"),
            ipaddress.IPv4Network("203.0.113.0/32"),  # no ASN (unannounced)
        ]
        agg = aggregate_networks(nets, 4, self.tables)
        # Ranked by entries: Google first even though Cloudflare covers
        # far more addresses — both numbers must be present per row.
        self.assertEqual(agg["top_asns"][0]["asn"], 15169)
        self.assertEqual(agg["top_asns"][0]["entries"], 3)
        self.assertEqual(agg["top_asns"][0]["addresses"], 3)
        self.assertEqual(agg["top_asns"][1]["asn"], 13335)
        self.assertEqual(agg["top_asns"][1]["entries"], 1)
        self.assertEqual(agg["top_asns"][1]["addresses"], 256)
        # 4 of 5 entries have an origin ASN.
        self.assertEqual(agg["matched_pct"], 80.0)
        countries = {c["country"]: c for c in agg["top_countries"]}
        self.assertEqual(countries["NL"]["entries"], 1)  # unannounced still counts for country
        self.assertEqual(countries["AU"]["addresses"], 256)

    def test_empty_list(self) -> None:
        agg = aggregate_networks([], 4, self.tables)
        self.assertEqual(agg["matched_pct"], 0.0)
        self.assertEqual(agg["top_asns"], [])
        self.assertEqual(agg["coverage"]["top_asns_addresses"], 0.0)
        self.assertEqual(agg["coverage"]["top_countries_addresses"], 0.0)

    def test_shares_use_address_totals_and_coverage(self) -> None:
        nets = [
            ipaddress.IPv4Network("1.0.0.0/24"),  # Cloudflare: 1 entry, 256 addresses
            ipaddress.IPv4Network("8.8.8.1/32"),  # Google: 3 entries, 3 addresses
            ipaddress.IPv4Network("8.8.8.2/32"),
            ipaddress.IPv4Network("8.8.8.3/32"),
            ipaddress.IPv4Network("203.0.113.0/32"),  # no ASN; country NL, 1 address
        ]
        agg = aggregate_networks(nets, 4, self.tables)
        # List totals: 5 entries, 260 addresses.
        by_asn = {r["asn"]: r for r in agg["top_asns"]}
        self.assertEqual(by_asn[15169]["entries_share"], 0.6)  # 3/5 entries
        self.assertEqual(by_asn[15169]["addresses_share"], 0.0115)  # 3/260 addresses
        self.assertEqual(by_asn[13335]["entries_share"], 0.2)
        self.assertEqual(by_asn[13335]["addresses_share"], 0.9846)  # 256/260
        # Shares are address-based: they must not be entries/total-entries
        # in disguise — Cloudflare is 20% of entries but 98.46% of space.
        self.assertNotEqual(by_asn[13335]["addresses_share"], by_asn[13335]["entries_share"])
        # Coverage = summed addresses_share of the top rows, never above 1.
        cov = agg["coverage"]["top_asns_addresses"]
        self.assertAlmostEqual(
            cov, sum(r["addresses_share"] for r in agg["top_asns"]), places=3
        )
        self.assertLessEqual(cov, 1.0)
        self.assertEqual(cov, 0.9962)  # 259/260
        # Countries: AU + US + NL cover every entry -> full coverage.
        self.assertEqual(agg["coverage"]["top_countries_addresses"], 1.0)
        us = {c["country"]: c for c in agg["top_countries"]}["US"]
        self.assertEqual(us["addresses_share"], 0.0115)
        self.assertEqual(us["entries_share"], 0.6)

    def test_slash32_heavy_shares_diverge(self) -> None:
        # 100 Google /32s vs a single Cloudflare /24: by entries Google
        # owns the list (99%), by address space Cloudflare does (72%).
        # The two share fields must show exactly that divergence.
        nets = [ipaddress.IPv4Network(f"8.8.8.{i}/32") for i in range(100)]
        nets.append(ipaddress.IPv4Network("1.0.0.0/24"))
        agg = aggregate_networks(nets, 4, self.tables)
        by_asn = {r["asn"]: r for r in agg["top_asns"]}
        google, cloudflare = by_asn[15169], by_asn[13335]
        self.assertGreater(google["entries_share"], 0.98)  # 100/101
        self.assertLess(google["addresses_share"], 0.30)  # 100/356
        self.assertGreater(cloudflare["addresses_share"], 0.70)  # 256/356
        self.assertLess(cloudflare["entries_share"], 0.02)  # 1/101
        # Both ASNs together are the whole list.
        self.assertEqual(agg["coverage"]["top_asns_addresses"], 1.0)


class TestEnsureDatasetOffline(unittest.TestCase):
    def test_offline_missing_dataset_raises(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RuntimeError):
                ensure_dataset(d, offline=True)

    def test_offline_uses_cached_files(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            _write_dataset(d)
            desc = ensure_dataset(d, offline=True)
            self.assertEqual(sorted(desc["files"].keys()), sorted(os.listdir(d)))


class TestProviderAggregates(unittest.TestCase):
    def test_entries_and_addresses(self) -> None:
        providers = {
            "Mullvad": ["192.0.2.0/31", "192.0.2.2/32"],
            "Proton VPN": ["198.51.100.0/30"],
        }
        agg = _provider_aggregates(providers, 4)
        by_name = {r["provider"]: r for r in agg}
        self.assertEqual(by_name["Mullvad"]["entries"], 2)
        self.assertEqual(by_name["Mullvad"]["addresses"], 3)
        self.assertEqual(by_name["Proton VPN"]["addresses"], 4)
        # Ranked by entries first: Mullvad (2) ahead of Proton VPN (1).
        self.assertEqual(agg[0]["provider"], "Mullvad")

    def test_shares_against_list_totals(self) -> None:
        providers = {
            "Mullvad": ["192.0.2.0/31", "192.0.2.2/32"],  # 2 entries, 3 addresses
            "Proton VPN": ["198.51.100.0/30"],  # 1 entry, 4 addresses
        }
        # Owning list: 10 entries, 100 addresses total.
        agg = _provider_aggregates(providers, 4, total_entries=10, total_addresses=100)
        by_name = {r["provider"]: r for r in agg}
        self.assertEqual(by_name["Mullvad"]["entries_share"], 0.2)
        self.assertEqual(by_name["Mullvad"]["addresses_share"], 0.03)
        self.assertEqual(by_name["Proton VPN"]["entries_share"], 0.1)
        self.assertEqual(by_name["Proton VPN"]["addresses_share"], 0.04)
        # Without totals the shares are honestly 0.0, never a guess.
        agg_no_totals = _provider_aggregates(providers, 4)
        self.assertTrue(all(r["addresses_share"] == 0.0 for r in agg_no_totals))

    def test_provider_lookup_table(self) -> None:
        tables = _provider_lookup_tables({"Mullvad": ["192.0.2.0/30"]})
        hit = tables["Mullvad"].lookup(int(ipaddress.IPv4Address("192.0.2.2")))
        self.assertEqual(hit, "Mullvad")
        self.assertIsNone(tables["Mullvad"].lookup(int(ipaddress.IPv4Address("192.0.3.1"))))


class TestAsnBreakdown(unittest.TestCase):
    def test_aggregates_orgs_countries_lists_and_providers(self) -> None:
        n1 = ipaddress.IPv4Network("192.0.2.0/30")  # 4 IPs
        n2 = ipaddress.IPv4Network("192.0.2.4/32")  # 1 IP
        n6 = ipaddress.IPv6Network("2001:db8::/48")
        union = {
            4: {
                (int(n1.network_address), n1.prefixlen): n1,
                (int(n2.network_address), n2.prefixlen): n2,
            },
            6: {(int(n6.network_address), n6.prefixlen): n6},
        }
        joined = {
            (4, int(n1.network_address), n1.prefixlen): (9009, "M247 Europe SRL", "DE"),
            (4, int(n2.network_address), n2.prefixlen): (9009, "M247 Ltd", "NL"),
            (6, int(n6.network_address), n6.prefixlen): (64500, "Small V6", "US"),
        }
        membership = {
            (4, int(n1.network_address), n1.prefixlen): {"ultimate_vpn_ipv4", "block_perimeter_plus_vpn_ipv4"},
            (4, int(n2.network_address), n2.prefixlen): {"ultimate_vpn_ipv4"},
            (6, int(n6.network_address), n6.prefixlen): {"ultimate_vpn_ipv6"},
        }
        prov_tables = {
            "ultimate_vpn_ipv4": _provider_lookup_tables({"Mullvad": ["192.0.2.0/30"]}),
            "ultimate_vpn_ipv6": {},
        }
        doc = _build_asn_breakdown(
            union,
            joined,
            membership,
            prov_tables,
            top_asn_ids={9009},
            dataset={"source": "DB-IP Lite", "vintage": "2026-12"},
            min_entries=20,
        )
        # AS9009 kept because it's in top_asn_ids; AS64500 filtered out (<20 entries).
        self.assertEqual(doc["asn_count"], 1)
        self.assertEqual(doc["total_asns_seen"], 2)
        self.assertIn("9009", doc["asns"])
        self.assertNotIn("64500", doc["asns"])
        row = doc["asns"]["9009"]
        self.assertEqual(row["e4"], 2)
        self.assertEqual(row["e6"], 0)
        # a4 deduplicates overlapping list memberships (4 + 1 = 5, not 9).
        self.assertEqual(row["a4"], 5)
        self.assertIn("M247 Europe SRL", [row["o"], *row.get("os", [])])
        self.assertIn("M247 Ltd", [row["o"], *row.get("os", [])])
        countries = {c[0]: c for c in row["c"]}
        self.assertEqual(countries["DE"], ["DE", 1, 4, 0])
        self.assertEqual(countries["NL"], ["NL", 1, 1, 0])
        lists = {l[0]: l for l in row["l"]}
        self.assertEqual(lists["ultimate_vpn_ipv4"], ["ultimate_vpn_ipv4", 2, 5])
        self.assertEqual(lists["block_perimeter_plus_vpn_ipv4"], ["block_perimeter_plus_vpn_ipv4", 1, 4])
        self.assertEqual(row["p"], [["Mullvad", 1, 4]])


class TestPerListEnrichedCsv(unittest.TestCase):
    def test_writes_per_list_csvs_and_index(self) -> None:
        import csv as _csv
        import json as _json

        rows = [
            (4, 1, 32, "1.1.1.1/32", 13335, "Cloudflare, Inc.", "US", {"list_a", "list_b"}, ""),
            (6, 2, 48, "2001:db8::/48", 9009, "M247 Europe SRL", "DE", {"list_b"}, "Mullvad"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            idx = _write_per_list_enriched(tmp, rows, {"source": "DB-IP Lite", "vintage": "2026-12"})
            self.assertEqual(set(idx["lists"].keys()), {"list_a", "list_b"})
            self.assertEqual(idx["lists"]["list_a"]["rows"], 1)
            self.assertEqual(idx["lists"]["list_b"]["rows"], 2)
            with open(os.path.join(tmp, "list_b.csv"), encoding="utf-8", newline="") as f:
                parsed = list(_csv.reader(f))
            self.assertEqual(parsed[0], ["cidr", "family", "asn", "org", "country", "vpn_provider"])
            self.assertEqual(parsed[1], ["1.1.1.1/32", "ipv4", "13335", "Cloudflare, Inc.", "US", ""])
            self.assertEqual(parsed[2], ["2001:db8::/48", "ipv6", "9009", "M247 Europe SRL", "DE", "Mullvad"])
            with open(os.path.join(tmp, "index.json"), encoding="utf-8") as idx_f:
                idx_disk = _json.load(idx_f)
            self.assertEqual(idx_disk["vintage"], "2026-12")


class TestSplitUnannounced(unittest.TestCase):
    def test_split_by_announced_asn_and_fallback(self) -> None:
        from lib.dbip import split_by_announced_asn
        from split_unannounced import _compute_split_family

        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "dbip-asn-ipv4.csv"), "w", encoding="utf-8") as f:
                f.write("1.0.0.0,1.0.0.255,13335,Cloudflare\n")
            with open(os.path.join(tmp, "dbip-country-ipv4.csv"), "w", encoding="utf-8") as f:
                f.write("1.0.0.0,1.0.1.255,US\n")
            with open(os.path.join(tmp, "dbip-asn-ipv6.csv"), "w", encoding="utf-8") as f:
                f.write("2606:4700::,2606:4700::ffff,13335,Cloudflare\n")
            with open(os.path.join(tmp, "dbip-country-ipv6.csv"), "w", encoding="utf-8") as f:
                f.write("2606:4700::,2606:4701::ffff,US\n")
            tables = DbipTables(tmp)

            v4_nets = [ipaddress.IPv4Network("1.0.0.0/24"), ipaddress.IPv4Network("1.0.1.0/24")]
            ann, unann = split_by_announced_asn(v4_nets, 4, tables)
            self.assertEqual(ann, [ipaddress.IPv4Network("1.0.0.0/24")])
            self.assertEqual(unann, [ipaddress.IPv4Network("1.0.1.0/24")])

            v6_nets = [ipaddress.IPv6Network("2606:4700::/112"), ipaddress.IPv6Network("2606:4701::/112")]
            ann6, unann6 = split_by_announced_asn(v6_nets, 6, tables)
            self.assertEqual(ann6, [ipaddress.IPv6Network("2606:4700::/112")])
            self.assertEqual(unann6, [ipaddress.IPv6Network("2606:4701::/112")])

            # Fallback (tables=None) intersects fresh Tier 3 with prev_unann so removed CIDRs drop out.
            t3_path = os.path.join(tmp, "dc_tier3.txt")
            un_path = os.path.join(tmp, "unann.txt")
            prev_un_path = os.path.join(tmp, "prev_unann.txt")
            with open(t3_path, "w", encoding="utf-8") as f:
                f.write("1.0.0.0/24\n1.0.1.0/24\n")
            with open(prev_un_path, "w", encoding="utf-8") as f:
                f.write("1.0.1.0/24\n2.2.2.0/24\n")  # 2.2.2.0/24 was removed upstream
            ann_fb, unann_fb, should_write = _compute_split_family(
                label="IPv4",
                version=4,
                tier3_path=t3_path,
                prev_unann_path=prev_un_path,
                tables=None,
            )
            self.assertTrue(should_write)
            self.assertEqual(ann_fb, [ipaddress.IPv4Network("1.0.0.0/24")])
            self.assertEqual(unann_fb, [ipaddress.IPv4Network("1.0.1.0/24")])


if __name__ == "__main__":
    unittest.main()
