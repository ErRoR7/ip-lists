#!/usr/bin/env python3
"""Focused security, fail-closed, and validator main() integration tests."""

from __future__ import annotations

import ipaddress
import json
import os
import sys
import tempfile
import unittest
from datetime import date
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import validate_and_score as vs
from generate_weekly_gap_report import build_report
from lib.iputils import BOGONS_V6, _curl_cmd
from lib.vpn_cache import update_rotating_source_cache
from update_readme import render_autogen_block


class TestSecurityAndFailClosed(unittest.TestCase):
    def test_curl_cmd_exact_github_host_and_https(self) -> None:
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_test_secret"}, clear=False):
            cmd_evil = _curl_cmd("https://evil.example/api.github.com/meta", 10, 1)
            self.assertNotIn("Authorization: Bearer ghp_test_secret", cmd_evil)
            self.assertIn("--proto", cmd_evil)
            self.assertIn("=https", cmd_evil)
            self.assertIn("--proto-redir", cmd_evil)

            cmd_http = _curl_cmd("http://api.github.com/meta", 10, 1)
            self.assertNotIn("Authorization: Bearer ghp_test_secret", cmd_http)

            cmd_ok = _curl_cmd("https://api.github.com/meta", 10, 1)
            self.assertIn("Authorization: Bearer ghp_test_secret", cmd_ok)

    def test_bogons_v6_covers_extended_reserved_ranges(self) -> None:
        for cidr in ("2001::/32", "2001:2::/48", "2001:20::/28", "64:ff9b:1::/48", "3fff::/20", "fec0::/10", "4000::/48", "8000::/48"):
            net = ipaddress.IPv6Network(cidr)
            self.assertTrue(any(net.overlaps(b) for b in BOGONS_V6), f"BOGONS_V6 missing coverage for {cidr}")

    def test_never_block_fail_closed_ipv4_and_ipv6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p4 = os.path.join(tmp, "malware_threats_ipv4.txt")
            with open(p4, "w", encoding="utf-8") as f:
                f.write("1.1.1.1\n45.33.32.1\n")
            ok, errs, _meta, _nets = vs.validate_single_list(
                "malware_threats_ipv4",
                p4,
                prev_path=None,
                check_delta=False,
                never_block=[],
            )
            self.assertFalse(ok)
            self.assertTrue(any("empty or missing" in e for e in errs))
            self.assertTrue(any("never_block overlap" in e for e in errs))

            # Explicit IPv4 never_block trip
            ok2, errs2, _meta2, _nets2 = vs.validate_single_list(
                "malware_threats_ipv4",
                p4,
                prev_path=None,
                check_delta=False,
                never_block=[ipaddress.IPv4Network("45.33.32.1/32")],
            )
            self.assertFalse(ok2)
            self.assertTrue(any("never_block overlap" in e for e in errs2))

            p6 = os.path.join(tmp, "malware_threats_ipv6.txt")
            with open(p6, "w", encoding="utf-8") as f:
                f.write("2606:4700:4700::1111\n")
            ok6, errs6, _meta6, _nets6 = vs.validate_single_list_v6(
                "malware_threats_ipv6",
                p6,
                prev_path=None,
                check_delta=False,
                never_block_v6=[],
            )
            self.assertFalse(ok6)
            self.assertTrue(any("empty or missing" in e for e in errs6))
            self.assertTrue(any("never_block overlap" in e for e in errs6))

    def test_vpn_cache_clamps_future_dates_and_excludes_nets(self) -> None:
        today = date(2026, 12, 26)
        prior = {
            "Live_AzireVPN": {
                "45.33.32.1": {"first_seen": "2099-01-01", "last_seen": "2099-01-05", "hits": 3},
                "1.1.1.1": {"first_seen": "2026-12-20", "last_seen": "2026-12-25", "hits": 2},
                "45.33.32.9": {"first_seen": "2026-12-20", "last_seen": "2026-12-25", "hits": 2},
            }
        }
        updated, _merged, stats = update_rotating_source_cache(
            prior,
            {"Live_AzireVPN": []},
            family="ipv4",
            today=today,
            exclude_nets=[ipaddress.IPv4Network("1.1.1.1/32")],
        )
        az = updated["Live_AzireVPN"]
        self.assertNotIn("1.1.1.1", az)
        self.assertNotIn("45.33.32.1", az)
        self.assertIn("45.33.32.9", az)
        self.assertEqual(stats["Live_AzireVPN"]["expired"], 1)

    def test_gap_report_and_readme_no_false_green(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            md = build_report(tmp)
            self.assertNotIn("All probed VPN providers at 100% recall.", md)
            self.assertIn("No VPN probe data available", md)

        manifest = {
            "updated_utc": "2026-12-26 01:00 UTC",
            "lists": {},
            "ipv6_lists": {},
            "scorecard": {"overblock_fps": 0, "overblock_checks": 10},
            "exclusivity": [],
            "sources": [{"name": "BrokenFeed", "ok": False}],
            "circuit_breakers_tripped": [],
            "missing_lists": [],
        }
        rendered = render_autogen_block(manifest)
        self.assertNotIn("All Checks Passing", rendered)
        self.assertIn("Attention Needed", rendered)

        manifest_excl_fail = dict(manifest, sources=[{"name": "OkFeed", "ok": True}], exclusivity=[{"a": "x", "b": "y", "passed": False}])
        rendered2 = render_autogen_block(manifest_excl_fail)
        self.assertNotIn("All Checks Passing", rendered2)
        self.assertIn("Attention Needed", rendered2)

    def test_validator_main_strict_invariants_and_promotion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            staging = os.path.join(tmp, "staging")
            target = os.path.join(tmp, "target")
            os.makedirs(staging)
            os.makedirs(target)

            # Write clean minimal v4 lists with a distinct range each
            with open(os.path.join(staging, "dc_tier1_high_credibility.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.32.0/24\n")
            with open(os.path.join(staging, "dc_tier2_medium_questionable.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.33.0/24\n")

            # Use isolated minimal LIST_POLICIES and EXCLUSIVITY_PAIRS so unit test doesn't require all 42 lists
            min_policies = {
                "dc_tier1_high_credibility": {"min_entries": 1, "min_prefixlen": 8, "max_drop": 0.5, "max_spike": 3.0, "enforce_never_block": False},
                "dc_tier2_medium_questionable": {"min_entries": 1, "min_prefixlen": 8, "max_drop": 0.5, "max_spike": 3.0, "enforce_never_block": True},
            }
            min_excl = [("dc_tier1_high_credibility", "dc_tier2_medium_questionable")]
            fake_scorecard = {
                "overblock_fps": 0,
                "overblock_checks": 0,
                "overblock_fp_pct": 0.0,
                "recall_checks": 0,
                "recall_hits": 0,
                "recall_pct": 100.0,
                "static_anchors_total": 0,
                "static_anchors_passed": 0,
                "anchors": [],
                "dead_probes": [],
                "vpn_regression_alerts": [],
                "external_recall_alerts": [],
            }
            with mock.patch.dict(vs.LIST_POLICIES, min_policies, clear=True), \
                 mock.patch.dict(vs.LIST_POLICIES_V6, {}, clear=True), \
                 mock.patch.object(vs, "EXCLUSIVITY_PAIRS", min_excl), \
                 mock.patch.object(vs, "EXCLUSIVITY_PAIRS_V6", []), \
                 mock.patch.object(vs, "run_scorecard", return_value=fake_scorecard), \
                 mock.patch.object(vs, "render_feed_xml"), \
                 mock.patch.object(vs, "render_changelog"), \
                 mock.patch.object(sys, "argv", ["validate_and_score.py", "--staging", staging, "--target", target, "--promote", "--strict-invariants"]):
                vs.main()

            self.assertTrue(os.path.exists(os.path.join(target, "manifest.json")))
            self.assertTrue(os.path.exists(os.path.join(target, "SHA256SUMS.txt")))
            self.assertTrue(os.path.exists(os.path.join(target, "dc_tier2_medium_questionable.txt")))

            # Now introduce an exclusivity violation -> --strict-invariants MUST exit(1)
            with open(os.path.join(staging, "dc_tier2_medium_questionable.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.32.0/24\n")
            with mock.patch.dict(vs.LIST_POLICIES, min_policies, clear=True), \
                 mock.patch.dict(vs.LIST_POLICIES_V6, {}, clear=True), \
                 mock.patch.object(vs, "EXCLUSIVITY_PAIRS", min_excl), \
                 mock.patch.object(vs, "EXCLUSIVITY_PAIRS_V6", []), \
                 mock.patch.object(vs, "run_scorecard", return_value=fake_scorecard), \
                 mock.patch.object(vs, "render_feed_xml"), \
                 mock.patch.object(vs, "render_changelog"), \
                 mock.patch.object(sys, "argv", ["validate_and_score.py", "--staging", staging, "--target", target, "--promote", "--strict-invariants"]):
                with self.assertRaises(SystemExit) as cm:
                    vs.main()
            self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
