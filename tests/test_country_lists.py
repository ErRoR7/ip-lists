#!/usr/bin/env python3
"""Unit tests for scripts/build_country_lists.py."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from build_country_lists import _existing_dbip_hashes, build_country_lists  # noqa: E402


class TestBuildCountryLists(unittest.TestCase):
    def _write_fixture_csvs(self, dbip_dir: str) -> None:
        with open(os.path.join(dbip_dir, "dbip-country-ipv4.csv"), "w", encoding="utf-8") as f:
            f.write("45.1.0.0,45.1.0.255,US\n")
            f.write("45.1.1.0,45.1.1.255,US\n")
            f.write("10.0.0.0,10.0.0.255,US\n")  # bogon: stripped
            f.write("198.51.100.0,198.51.100.255,ZZ\n")  # unknown sentinel: skipped
            f.write("185.10.0.0,185.10.0.255,DE\n")
            f.write("bad-row,only-two\n")
        with open(os.path.join(dbip_dir, "dbip-country-ipv6.csv"), "w", encoding="utf-8") as f:
            f.write("2a04:27c0::,2a04:27c0::ffff,DE\n")
            f.write("fe80::,fe80::ff,US\n")  # bogon link-local: stripped
            f.write("2606:4700::,2606:4700::ff,ZZ\n")  # unknown: skipped

    def test_builds_collapsed_files_index_and_prunes_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            dbip_dir = os.path.join(tmp, "dbip")
            out_dir = os.path.join(tmp, "countries")
            os.makedirs(dbip_dir)
            os.makedirs(out_dir)
            self._write_fixture_csvs(dbip_dir)
            stale = os.path.join(out_dir, "xx_ipv4.txt")
            with open(stale, "w", encoding="utf-8") as f:
                f.write("1.2.3.4/32\n")

            doc = build_country_lists(dbip_dir, out_dir, vintage="2026-12")
            self.assertEqual(doc["dbip_vintage"], "2026-12")
            self.assertIn("CC BY 4.0", doc["attribution"])
            codes = [c["code"] for c in doc["countries"]]
            self.assertEqual(codes, ["DE", "US"])
            self.assertFalse(os.path.exists(stale))

            # Adjacent US /24s collapse into a single /23; bogon 10.0.0.0/24 stripped.
            with open(os.path.join(out_dir, "us_ipv4.txt"), encoding="utf-8") as f:
                us_v4 = [l.strip() for l in f if l.strip()]
            self.assertEqual(us_v4, ["45.1.0.0/23"])

            # US only had a link-local v6 bogon, so us_ipv6.txt is empty.
            with open(os.path.join(out_dir, "us_ipv6.txt"), encoding="utf-8") as f:
                us_v6 = [l.strip() for l in f if l.strip()]
            self.assertEqual(us_v6, [])

            with open(os.path.join(out_dir, "de_ipv6.txt"), encoding="utf-8") as f:
                de_v6 = [l.strip() for l in f if l.strip()]
            self.assertEqual(de_v6, ["2a04:27c0::/112"])

            with open(os.path.join(out_dir, "index.json"), encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertEqual(loaded["totals"]["countries"], 2)
            hashes = _existing_dbip_hashes(out_dir)
            self.assertIsInstance(hashes, dict)
            self.assertIn("dbip-country-ipv4.csv", hashes)
            self.assertEqual(len(hashes["dbip-country-ipv4.csv"]), 64)


if __name__ == "__main__":
    unittest.main()
