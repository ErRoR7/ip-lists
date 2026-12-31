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
from lib.iputils import BOGONS_V6, IntervalIndex, _curl_cmd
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

    def test_build_ultimate_vpn_list_main_smoke(self) -> None:
        import build_ultimate_vpn_list as buv

        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "ultimate_vpn_ipv4.txt")
            report_dir = os.path.join(tmp, "reports")
            os.makedirs(report_dir)

            def fake_curl_get(url: str, timeout: int = 30) -> str:
                if "protonvpn_ips.txt" in url:
                    return "45.33.40.1\n1.1.1.1\n"
                if "mullvad" in url:
                    return json.dumps([{"ipv4_addr_in": "45.33.40.2"}])
                if "ivpn" in url:
                    return json.dumps({"wireguard": [{"hosts": [{"host": "45.33.40.3"}]}]})
                if "nordvpn" in url:
                    return json.dumps([{"station": "45.33.40.4"}])
                if "airvpn" in url:
                    return json.dumps({"servers": [{"ip_v4_in1": "45.33.40.5"}]})
                if "surfshark" in url:
                    return json.dumps([{"connectionName": "us-nyc.prod.surfshark.com"}])
                return "45.33.41.0/24\n"

            with mock.patch.object(buv, "curl_get", side_effect=fake_curl_get), \
                 mock.patch.object(buv, "fetch_gluetun_ips", return_value=([ipaddress.IPv4Network("45.33.40.8/32")], 1, {"Mullvad": [ipaddress.IPv4Network("45.33.40.8/32")]})), \
                 mock.patch.object(buv, "resolve_ipv4_nets", return_value=[ipaddress.IPv4Network("45.33.40.9/32")]), \
                 mock.patch.object(buv, "fetch_cdn_and_infra_guard", return_value=[]), \
                 mock.patch.object(buv, "load_vpn_cache", return_value={"ipv4": {"Live_AzireVPN": {"1.1.1.1": {"first_seen": "2026-12-28", "last_seen": "2026-12-28", "hits": 1}}}}), \
                 mock.patch.object(sys, "argv", ["build_ultimate_vpn_list.py", out_path, "--report-dir", report_dir]):
                buv.main()

            self.assertTrue(os.path.exists(out_path))
            self.assertTrue(os.path.exists(os.path.join(report_dir, "ultimate_vpn.json")))
            cache_out = os.path.join(report_dir, "vpn_observed_cache_v4.json")
            self.assertTrue(os.path.exists(cache_out))
            with open(cache_out, encoding="utf-8") as cf:
                c_doc = json.load(cf)
            # never_block (1.1.1.1) must have been purged from the rotating cache
            self.assertNotIn("1.1.1.1", c_doc.get("ipv4", {}).get("Live_AzireVPN", {}))

    def test_failed_builders_manifest_output_and_readme(self) -> None:
        import run_all

        failures: list[dict] = []
        ok = run_all.run_step(
            "Fake failing builder",
            [sys.executable, "-c", "import sys; sys.exit(2)"],
            allow_fail=True,
            failures=failures,
        )
        self.assertFalse(ok)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["exit_code"], 2)

        with tempfile.TemporaryDirectory() as tmp:
            staging = os.path.join(tmp, "staging")
            target = os.path.join(tmp, "target")
            reports = os.path.join(tmp, "reports")
            gh_out = os.path.join(tmp, "gh_out.txt")
            os.makedirs(staging)
            os.makedirs(target)
            os.makedirs(reports)

            with open(os.path.join(staging, "dc_tier1_high_credibility.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.32.0/24\n")
            with open(os.path.join(reports, "build_failures.json"), "w", encoding="utf-8") as f:
                json.dump({"failed_builders": [{"step": "Build VPN list", "script": "build_ultimate_vpn_list.py", "exit_code": 1}]}, f)
            with open(os.path.join(reports, "sources_datacenter_tiers.json"), "w", encoding="utf-8") as f:
                json.dump([{"name": "FakeTier1", "url": "https://example.com", "ok": True, "raw_entries": 1}], f)

            min_policies = {
                "dc_tier1_high_credibility": {"min_entries": 1, "min_prefixlen": 8, "max_drop": 0.5, "max_spike": 3.0, "enforce_never_block": False},
            }
            fake_scorecard = {
                "overblock_fps": 0, "overblock_checks": 0, "overblock_fp_pct": 0.0,
                "recall_checks": 0, "recall_hits": 0, "recall_pct": 100.0,
                "static_anchors_total": 0, "static_anchors_passed": 0, "anchors": [],
                "dead_probes": [], "vpn_regression_alerts": [], "external_recall_alerts": [],
            }
            with mock.patch.dict(vs.LIST_POLICIES, min_policies, clear=True), \
                 mock.patch.dict(vs.LIST_POLICIES_V6, {}, clear=True), \
                 mock.patch.object(vs, "EXCLUSIVITY_PAIRS", []), \
                 mock.patch.object(vs, "EXCLUSIVITY_PAIRS_V6", []), \
                 mock.patch.object(vs, "run_scorecard", return_value=fake_scorecard), \
                 mock.patch.object(vs, "render_feed_xml"), \
                 mock.patch.object(vs, "render_changelog"), \
                 mock.patch.dict(os.environ, {"GITHUB_OUTPUT": gh_out}, clear=False), \
                 mock.patch.object(sys, "argv", ["validate_and_score.py", "--staging", staging, "--target", target, "--report-dir", reports, "--promote", "--strict-invariants"]):
                vs.main()

            with open(os.path.join(target, "manifest.json"), encoding="utf-8") as mf:
                m = json.load(mf)
            self.assertEqual(len(m["failed_builders"]), 1)
            self.assertEqual(m["failed_builders"][0]["script"], "build_ultimate_vpn_list.py")
            with open(gh_out, encoding="utf-8") as gf:
                self.assertIn("failed_builders=true", gf.read())
            rendered = render_autogen_block(m)
            self.assertIn("Attention Needed", rendered)
            self.assertNotIn("All Checks Passing", rendered)

    def test_mixed_vintage_exclusivity_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            staging = os.path.join(tmp, "staging")
            target = os.path.join(tmp, "target")
            reports = os.path.join(tmp, "reports")
            os.makedirs(os.path.join(staging, "ipv6"))
            os.makedirs(os.path.join(target, "ipv6"))
            os.makedirs(reports)

            # Seed target with clean non-overlapping prior vintage (IPv4 + IPv6)
            with open(os.path.join(target, "dc_tier1_high_credibility.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.32.0/24\n")
            with open(os.path.join(staging, "dc_tier1_high_credibility.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.32.0/24\n")
            with open(os.path.join(target, "ipv6", "dc_tier2_medium_questionable_ipv6.txt"), "w", encoding="utf-8") as f:
                f.write("2606:2800:220::/48\n")
            with open(os.path.join(target, "ipv6", "ultimate_vpn_ipv6.txt"), "w", encoding="utf-8") as f:
                f.write("2a03:2880:f000::1/128\n")

            # Simulate run 52091766572: dc_tier2_v6 builder produced 0 entries (leaving seeded prior file in staging),
            # while fresh ultimate_vpn_ipv6 picked up an IP inside the old dc_tier2_v6 prefix.
            with open(os.path.join(staging, "ipv6", "dc_tier2_medium_questionable_ipv6.txt"), "w", encoding="utf-8") as f:
                f.write("2606:2800:220::/48\n")
            with open(os.path.join(staging, "ipv6", "ultimate_vpn_ipv6.txt"), "w", encoding="utf-8") as f:
                f.write("2606:2800:220::5/128\n2a03:2880:f000::1/128\n")
            with open(os.path.join(reports, "build_outputs_ipv6.json"), "w", encoding="utf-8") as f:
                json.dump({"builder": "build_ipv6_lists", "outputs": {"dc_tier2_medium_questionable_ipv6": {"entries": 0}}}, f)

            min_v4 = {"dc_tier1_high_credibility": {"min_entries": 1, "min_prefixlen": 8, "max_drop": 0.5, "max_spike": 3.0, "enforce_never_block": False}}
            min_v6 = {
                "dc_tier2_medium_questionable_ipv6": {"min_entries": 1, "min_prefixlen": 28, "max_drop": 0.5, "max_spike": 3.0, "enforce_never_block": True},
                "ultimate_vpn_ipv6": {"min_entries": 1, "min_prefixlen": 28, "max_drop": 0.5, "max_spike": 3.0, "enforce_never_block": True},
            }
            excl_v6 = [("dc_tier2_medium_questionable_ipv6", "ultimate_vpn_ipv6")]
            fake_scorecard = {
                "overblock_fps": 0, "overblock_checks": 0, "overblock_fp_pct": 0.0,
                "recall_checks": 0, "recall_hits": 0, "recall_pct": 100.0,
                "static_anchors_total": 0, "static_anchors_passed": 0, "anchors": [],
                "dead_probes": [], "vpn_regression_alerts": [], "external_recall_alerts": [],
            }
            with mock.patch.dict(vs.LIST_POLICIES, min_v4, clear=True), \
                 mock.patch.dict(vs.LIST_POLICIES_V6, min_v6, clear=True), \
                 mock.patch.object(vs, "EXCLUSIVITY_PAIRS", []), \
                 mock.patch.object(vs, "EXCLUSIVITY_PAIRS_V6", excl_v6), \
                 mock.patch.object(vs, "run_scorecard", return_value=fake_scorecard), \
                 mock.patch.object(vs, "render_feed_xml"), \
                 mock.patch.object(vs, "render_changelog"), \
                 mock.patch.object(sys, "argv", ["validate_and_score.py", "--staging", staging, "--target", target, "--report-dir", reports, "--promote", "--strict-invariants"]):
                vs.main()

            # Exclusivity passed without aborting publish, and ultimate_vpn_ipv6 kept its prior clean file
            with open(os.path.join(target, "ipv6", "ultimate_vpn_ipv6.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "2a03:2880:f000::1/128")
            with open(os.path.join(target, "manifest.json"), encoding="utf-8") as mf:
                m = json.load(mf)
            self.assertTrue(all(e["passed"] for e in m["exclusivity"]))
            self.assertEqual(m["ipv6_lists"]["ultimate_vpn_ipv6"]["circuit_breaker"], "tripped_kept_previous")
            self.assertTrue(any("mixed-vintage exclusivity rollback" in b for b in m["circuit_breakers_tripped"]))

    def test_skip_siem_preserves_existing_csv_and_timestamp(self) -> None:
        import build_presets

        with tempfile.TemporaryDirectory() as tmp:
            for fname, cidr in (
                ("dc_tier1_high_credibility.txt", "45.33.32.0/24"),
                ("dc_tier2_medium_questionable.txt", "45.33.33.0/24"),
                ("dc_tier3_low_reputability.txt", "45.33.34.0/24"),
                ("malware_threats_ipv4.txt", "45.33.35.1/32"),
                ("tor_exit_nodes_ipv4.txt", "45.33.36.1/32"),
                ("bad_bots_ipv4.txt", "45.33.37.1/32"),
                ("ultimate_vpn_ipv4.txt", "45.33.38.1/32"),
                ("internet_scanners_ipv4.txt", "45.33.39.1/32"),
                ("good_bots_ipv4.txt", "45.33.40.1/32"),
            ):
                with open(os.path.join(tmp, fname), "w", encoding="utf-8") as f:
                    f.write(cidr + "\n")

            with mock.patch.object(build_presets, "fetch_cdn_and_infra_guard", return_value=[]), \
                 mock.patch.object(sys, "argv", ["build_presets.py", tmp, "--skip-siem"]):
                build_presets.main()

            self.assertTrue(os.path.exists(os.path.join(tmp, "block_high_confidence_ipv4.txt")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "siem_enrichment_ipv4.csv")))

    def test_source_cache_fallback_for_fastly_and_guard(self) -> None:
        import lib.iputils as ipu
        import build_datacenter_tiers as bdt
        import build_ipv6_lists as bv6

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = os.path.join(tmp, ".source-cache")
            fastly_payload = json.dumps({
                "addresses": ["151.101.1.0/24"],
                "ipv6_addresses": ["2a04:4e42::/32"],
            })

            def fake_cache_path(name: str) -> str:
                return os.path.join(cache_dir, os.path.basename(name))

            with mock.patch.object(ipu, "source_cache_path", side_effect=fake_cache_path):
                ipu.save_source_cache("fastly_public_ip_list.json", fastly_payload)
                self.assertEqual(ipu.load_source_cache("fastly_public_ip_list.json"), fastly_payload)
                # Guard fallback reuses cached Fastly ranges on timeout
                with mock.patch.object(ipu, "curl_get", side_effect=RuntimeError("timeout")):
                    guard = ipu.fetch_cdn_and_infra_guard()
                self.assertTrue(any(ipaddress.IPv4Address("151.101.1.69") in n for n in guard))

                # Tier 1 v4 fallback reuses cached Fastly ranges without dropping into Tier 2
                statuses_v4: list = []
                with mock.patch.object(bdt, "curl_get", side_effect=RuntimeError("timeout")), \
                     mock.patch.object(bdt, "fetch_azure_service_tags", side_effect=RuntimeError("timeout")):
                    with self.assertRaises(RuntimeError):
                        bdt.build_tier1(statuses_v4)
                fastly_v4 = [s for s in statuses_v4 if s.name == "Fastly_CDN"]
                self.assertEqual(len(fastly_v4), 1)
                self.assertTrue(fastly_v4[0].ok)
                self.assertEqual(fastly_v4[0].raw_entries, 1)
                self.assertIn("used cache after", fastly_v4[0].error)

                # Tier 1 v6 shares the same cache file, enforces quorum by default, and succeeds with min_ok_sources=1
                statuses_v6: list = []
                with mock.patch.object(bv6, "curl_get", side_effect=RuntimeError("timeout")), \
                     mock.patch.object(bv6, "fetch_azure_service_tags", side_effect=RuntimeError("timeout")):
                    with self.assertRaises(RuntimeError):
                        bv6.build_tier1_v6([])
                    t1_v6, _cdn_v6 = bv6.build_tier1_v6(statuses_v6, min_ok_sources=1)
                fastly_v6 = [s for s in statuses_v6 if s.name == "Fastly_CDN_v6"]
                self.assertEqual(len(fastly_v6), 1)
                self.assertTrue(fastly_v6[0].ok)
                self.assertIn("used cache after", fastly_v6[0].error)
                self.assertTrue(any(ipaddress.IPv6Address("2a04:4e42::64") in n for n in t1_v6))

                # Expired cache is ignored
                p = fake_cache_path("fastly_public_ip_list.json")
                old_ts = os.path.getmtime(p) - (8 * 24 * 3600)
                os.utime(p, (old_ts, old_ts))
                self.assertIsNone(ipu.load_source_cache("fastly_public_ip_list.json"))

    def test_stale_anomaly_uses_content_sha256(self) -> None:
        from lib.iputils import nets_content_sha256
        from lib.scorecard import STALE_RUN_THRESHOLD, annotate_source_anomalies

        h1 = nets_content_sha256([ipaddress.IPv4Network("198.51.100.0/24")])
        h2 = nets_content_sha256([ipaddress.IPv4Network("203.0.113.0/24")])
        self.assertNotEqual(h1, h2)

        # Migrating from count-only (unchanged=70) to hashed resets the false streak
        prev = {
            "sources": [
                {"name": "SANS_DShield_Top20", "raw_entries": 20, "last_raw_entries": 20, "unchanged_runs": 70},
                {"name": "CINS_Army", "raw_entries": 15000, "last_raw_entries": 15000, "unchanged_runs": STALE_RUN_THRESHOLD - 1, "content_sha256": h1},
                {"name": "FireHOL_webserver", "raw_entries": 975, "last_raw_entries": 975, "unchanged_runs": STALE_RUN_THRESHOLD - 1, "content_sha256": h1},
            ]
        }
        cur = [
            {"name": "SANS_DShield_Top20", "ok": True, "raw_entries": 20, "content_sha256": h1},
            {"name": "CINS_Army", "ok": True, "raw_entries": 15000, "content_sha256": h2},
            {"name": "FireHOL_webserver", "ok": True, "raw_entries": 975, "content_sha256": h1},
        ]
        anomalies = annotate_source_anomalies(cur, prev, promote=True)
        by_name = {s["name"]: s for s in cur}
        self.assertEqual(by_name["SANS_DShield_Top20"]["unchanged_runs"], 0)
        self.assertEqual(by_name["CINS_Army"]["unchanged_runs"], 0)
        self.assertEqual(by_name["FireHOL_webserver"]["unchanged_runs"], STALE_RUN_THRESHOLD)
        self.assertEqual([a["source"] for a in anomalies], ["FireHOL_webserver"])

    def test_persistent_cache_fallbacks_alert_after_three_runs(self) -> None:
        import validate_and_score as vas

        with tempfile.TemporaryDirectory() as tmp:
            prev_path = os.path.join(tmp, "manifest.json")
            rep_dir = os.path.join(tmp, "reports")
            os.makedirs(rep_dir)

            for run in range(1, 4):
                with open(os.path.join(rep_dir, "dc.json"), "w", encoding="utf-8") as f:
                    json.dump([{
                        "name": "AWS_official",
                        "url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
                        "ok": True,
                        "raw_entries": 10913,
                        "error": "used cache after: curl timeout",
                    }], f)
                sources, persistent = vas.load_source_reports(rep_dir, prev_path)
                with open(prev_path, "w", encoding="utf-8") as f:
                    json.dump({"sources": sources}, f)
                self.assertEqual(sources[0]["consecutive_failures"], 0)
                self.assertEqual(sources[0].get("cache_fallback_runs"), run)
                if run < 3:
                    self.assertEqual(persistent, [])
                else:
                    self.assertEqual([s["name"] for s in persistent], ["AWS_official"])

            # Next live fetch clears the fallback streak and alert
            with open(os.path.join(rep_dir, "dc.json"), "w", encoding="utf-8") as f:
                json.dump([{
                    "name": "AWS_official",
                    "url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
                    "ok": True,
                    "raw_entries": 10913,
                    "error": "",
                }], f)
            sources, persistent = vas.load_source_reports(rep_dir, prev_path)
            self.assertEqual(sources[0].get("cache_fallback_runs"), 0)
            self.assertEqual(persistent, [])

    def test_all_stale_dynamic_sources_emit_content_sha256(self) -> None:
        import build_ipv6_lists as bv6
        import build_tor_exit_list as btor
        from lib.scorecard import STALE_DYNAMIC_SOURCES

        with tempfile.TemporaryDirectory() as tmp:
            rep_dir = os.path.join(tmp, "reports")
            os.makedirs(rep_dir)

            # Tor IPv4 builder
            tor_out = os.path.join(tmp, "tor.txt")
            def fake_tor_curl(url: str, timeout: int = 25) -> str:
                if "exit-addresses" in url:
                    return "ExitAddress 93.184.216.34 2026-12-31 00:00:00\n"
                return "93.184.216.34\n"

            with mock.patch.object(btor, "curl_get", side_effect=fake_tor_curl), \
                 mock.patch.object(btor, "fetch_cdn_and_infra_guard", return_value=[]), \
                 mock.patch.object(sys, "argv", ["build_tor_exit_list.py", tor_out, "--report-dir", rep_dir]):
                btor.main()

            # Tor / Malware / Bad-bot IPv6 builders
            statuses_v6: list = []
            def fake_v6_curl(url: str, timeout: int = 35) -> str:
                if "onionoo" in url:
                    return json.dumps({"relays": [{"r": True, "a": ["93.184.216.34", "2606:2800:220:1::1"]}]})
                if "greylist-latest.csv" in url:
                    return "2606:2800:220:1::2,123\n"
                return "2606:2800:220:1::3\n"

            import io, zipfile
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("listed_ip_7_ipv6.txt", "2606:2800:220:1::4\n")
            fake_zip = buf.getvalue()

            with mock.patch.object(bv6, "curl_get", side_effect=fake_v6_curl), \
                 mock.patch.object(bv6, "curl_get_bytes", return_value=fake_zip):
                bv6.build_tor_v6([], statuses_v6)
                bv6.build_malware_v6([], [], [], [], [], statuses_v6)
                bv6.build_bad_bots_v6([], [], [], [], [], [], statuses_v6)

            seen_hashes: dict[str, str] = {}
            for p in os.listdir(rep_dir):
                with open(os.path.join(rep_dir, p), encoding="utf-8") as rf:
                    for row in json.load(rf):
                        seen_hashes[row["name"]] = str(row.get("content_sha256") or "")
            for s in statuses_v6:
                seen_hashes[s.name] = str(s.content_sha256 or "")

            v6_and_tor = {
                "TorProject_bulkexitlist",
                "TorProject_exit_addresses",
                "SecOps_tor_exit_nodes",
                "TorProject_Onionoo_v6",
                "SecOps_tor_exit_nodes_v6",
                "Blocklist.de_v6",
                "Turris_Sentinel_v6",
                "StopForumSpam_7d_v6",
            }
            self.assertTrue(v6_and_tor.issubset(STALE_DYNAMIC_SOURCES))
            missing_hash = sorted(n for n in v6_and_tor if not seen_hashes.get(n))
            self.assertEqual(missing_hash, [], f"Missing content_sha256 for: {missing_hash}")

    def test_shared_source_cache_preserves_other_family_and_ignores_poison(self) -> None:
        import lib.iputils as ipu
        import build_datacenter_tiers as bdt
        import build_ipv6_lists as bv6

        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = os.path.join(tmp, ".source-cache")
            good_fastly = json.dumps({
                "addresses": ["151.101.1.0/24"],
                "ipv6_addresses": ["2a04:4e42::/32"],
            })
            v6_only_fastly = json.dumps({
                "addresses": [],
                "ipv6_addresses": ["2a04:4e42::/32"],
            })

            def fake_cache_path(name: str) -> str:
                return os.path.join(cache_dir, os.path.basename(name))

            with mock.patch.object(ipu, "source_cache_path", side_effect=fake_cache_path):
                ipu.save_source_cache("fastly_public_ip_list.json", good_fastly)

                # Poisoned payloads must not overwrite a valid cached file
                for bad_payload in (
                    json.dumps({"addresses": []}),
                    "<html>502 Bad Gateway</html>",
                    json.dumps({"addresses": ["10.0.0.0/4"]}),
                ):
                    with mock.patch.object(bdt, "curl_get", return_value=bad_payload), \
                         mock.patch.object(bdt, "fetch_azure_service_tags", side_effect=RuntimeError("skip")):
                        with self.assertRaises(RuntimeError):
                            bdt.build_tier1([])
                    self.assertEqual(ipu.load_source_cache("fastly_public_ip_list.json"), good_fastly)

                # IPv6-only live payload must not wipe cached IPv4 prefixes in shared JSON
                with mock.patch.object(bv6, "curl_get", return_value=v6_only_fastly), \
                     mock.patch.object(bv6, "fetch_azure_service_tags", side_effect=RuntimeError("skip")):
                    bv6.build_tier1_v6([], min_ok_sources=1)
                self.assertEqual(json.loads(ipu.load_source_cache("fastly_public_ip_list.json"))["addresses"], ["151.101.1.0/24"])

                # Oracle_OCI_v6 / Akamai_v6 must reuse the shared atomic cache helper
                ripe_payload = json.dumps({"data": {"prefixes": [{"prefix": "2603:c020::/32"}]}})
                ipu.save_source_cache("Oracle_OCI_v6.json", ripe_payload)
                statuses_v6: list = []
                with mock.patch.object(bv6, "curl_get", side_effect=RuntimeError("timeout")), \
                     mock.patch.object(bv6, "fetch_azure_service_tags", side_effect=RuntimeError("skip")):
                    t1_v6, _ = bv6.build_tier1_v6(statuses_v6, min_ok_sources=1)
                oci_v6 = [s for s in statuses_v6 if s.name == "Oracle_OCI_v6"][0]
                self.assertTrue(oci_v6.ok)
                self.assertIn("used cache after", oci_v6.error)
                self.assertTrue(any(ipaddress.IPv6Address("2603:c020::1") in n for n in t1_v6))

    def test_neon_review_core_invariants_and_regressions(self) -> None:
        import build_residential_proxy_list as brp
        import lib.dbip as dbip
        import lib.scorecard as sc
        import validate_and_score as vas

        # 1. dbip._load_table skips malformed end IP without misaligning starts/ends
        with tempfile.TemporaryDirectory() as tmp:
            bad_csv = os.path.join(tmp, "dbip-asn-ipv4.csv")
            with open(bad_csv, "w", encoding="utf-8", newline="") as f:
                f.write("45.33.32.0,NOT_AN_IP,63949,BadRow\n")
                f.write("45.33.33.0,45.33.33.255,63949,Akamai\n")
            tbl = dbip._load_table(bad_csv, 4, "asn")
            self.assertEqual(len(tbl), 1)
            self.assertEqual(tbl.lookup(int(ipaddress.IPv4Address("45.33.33.10"))), (63949, "Akamai"))

        # 2. RangeTable.overlaps detects /32 VPN inside a collapsed /24 supernet
        p_int = int(ipaddress.IPv4Address("45.33.33.42"))
        prov_tbl = dbip.RangeTable([p_int], [p_int], ["Mullvad"])
        supernet = ipaddress.IPv4Network("45.33.33.0/24")
        self.assertIsNone(prov_tbl.lookup(int(supernet.network_address)))
        self.assertTrue(prov_tbl.overlaps(int(supernet.network_address), int(supernet.broadcast_address)))

        # 3. compute_blast_radius derives non-null pct from addresses_share
        br = sc.compute_blast_radius(
            {"malware_threats_ipv4": [ipaddress.IPv4Network("45.33.33.0/24")]},
            {
                "malware_threats_ipv4": {
                    "entries": 1,
                    "unique_ipv4": 256,
                    "pct_ipv4": 0.0001,
                    "broadest_cidr": "/24",
                    "enrichment": {"top_asns": [{"asn": 63949, "org": "Akamai", "addresses_share": 0.425}]},
                }
            },
            [],
        )
        self.assertEqual(br[0]["top_asns"][0]["pct"], 42.5)

        # 4. validate_single_list_v6 handles never_block_v6=None and enforces max_entries
        with tempfile.TemporaryDirectory() as tmp:
            v6_path = os.path.join(tmp, "dc_tier2_medium_questionable_top100k_ipv6.txt")
            with open(v6_path, "w", encoding="utf-8") as f:
                f.write("2606:2800:220::/48\n")
            ok, errs, _meta, _c = vas.validate_single_list_v6(
                "dc_tier2_medium_questionable_top100k_ipv6", v6_path, None, check_delta=False
            )
            self.assertFalse(ok)
            self.assertTrue(any("never_block" in e for e in errs))
            with mock.patch.dict(
                vas.LIST_POLICIES_V6,
                {"dc_tier2_medium_questionable_top100k_ipv6": {"min_entries": 1, "max_entries": 0, "min_prefixlen": 20}},
            ):
                ok2, errs2, _, _ = vas.validate_single_list_v6(
                    "dc_tier2_medium_questionable_top100k_ipv6",
                    v6_path,
                    None,
                    check_delta=False,
                    never_block_v6=[ipaddress.IPv6Network("2001:4860:4860::8888/128")],
                )
                self.assertFalse(ok2)
                self.assertTrue(any("> max" in e for e in errs2))

        # 5. reapply_exclusions_file enforces max_entries cap when carving splits a subnet
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "residential_proxies_top100k_ipv4.txt")
            with open(p, "w", encoding="utf-8") as f:
                f.write("45.33.32.0/24\n")
            removed, final_cnt = brp.reapply_exclusions_file(
                p, [ipaddress.IPv4Network("45.33.32.100/32")], max_entries=3
            )
            self.assertGreater(removed, 0)
            self.assertLessEqual(final_cnt, 3)

        # 6. load_source_reports carries forward skipped builders' sources
        with tempfile.TemporaryDirectory() as tmp:
            prev_m = os.path.join(tmp, "manifest.json")
            rep_d = os.path.join(tmp, "reports")
            os.makedirs(rep_d)
            with open(prev_m, "w", encoding="utf-8") as f:
                json.dump({"sources": [{"name": "Avastel_1day_proxy_bots", "ok": False, "consecutive_failures": 2}]}, f)
            with open(os.path.join(rep_d, "datacenter_tiers.json"), "w", encoding="utf-8") as f:
                json.dump([{"name": "AWS_official", "ok": True, "raw_entries": 100}], f)
            srcs, _ = vas.load_source_reports(rep_d, prev_m)
            by_name = {s["name"]: s for s in srcs}
            self.assertIn("Avastel_1day_proxy_bots", by_name)
            self.assertEqual(by_name["Avastel_1day_proxy_bots"]["consecutive_failures"], 2)

        # 7. --strict-invariants aborts BEFORE mutating target files
        with tempfile.TemporaryDirectory() as tmp:
            staging = os.path.join(tmp, "staging")
            target = os.path.join(tmp, "target")
            os.makedirs(staging)
            os.makedirs(target)
            with open(os.path.join(target, "dc_tier1_high_credibility.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.32.0/24\n")
            with open(os.path.join(target, "dc_tier2_medium_questionable.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.33.0/24\n")
            with open(os.path.join(staging, "dc_tier1_high_credibility.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.32.0/24\n")
            with open(os.path.join(staging, "dc_tier2_medium_questionable.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.32.0/24\n")
            min_p = {
                "dc_tier1_high_credibility": {"min_entries": 1, "min_prefixlen": 8, "max_drop": 0.5, "max_spike": 3.0, "enforce_never_block": False},
                "dc_tier2_medium_questionable": {"min_entries": 1, "min_prefixlen": 8, "max_drop": 0.5, "max_spike": 3.0, "enforce_never_block": False},
            }
            fake_sc = {
                "overblock_fps": 0, "overblock_checks": 0, "overblock_fp_pct": 0.0,
                "recall_checks": 0, "recall_hits": 0, "recall_pct": 100.0,
                "static_anchors_total": 0, "static_anchors_passed": 0, "anchors": [],
                "dead_probes": [], "vpn_regression_alerts": [], "external_recall_alerts": [],
            }
            with mock.patch.dict(vas.LIST_POLICIES, min_p, clear=True), \
                 mock.patch.dict(vas.LIST_POLICIES_V6, {}, clear=True), \
                 mock.patch.object(vas, "EXCLUSIVITY_PAIRS", [("dc_tier1_high_credibility", "dc_tier2_medium_questionable")]), \
                 mock.patch.object(vas, "EXCLUSIVITY_PAIRS_V6", []), \
                 mock.patch.object(vas, "run_scorecard", return_value=fake_sc), \
                 mock.patch.object(vas, "render_feed_xml"), \
                 mock.patch.object(vas, "render_changelog"), \
                 mock.patch.object(sys, "argv", ["validate_and_score.py", "--staging", staging, "--target", target, "--promote", "--strict-invariants"]):
                with self.assertRaises(SystemExit) as cm:
                    vas.main()
            self.assertEqual(cm.exception.code, 1)
            # Clean target file must remain untouched!
            with open(os.path.join(target, "dc_tier2_medium_questionable.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "45.33.33.0/24")

        # 8. Tier 1 broad-prefix rollback re-reconciles mixed-vintage exclusivity
        with tempfile.TemporaryDirectory() as tmp:
            staging = os.path.join(tmp, "staging")
            target = os.path.join(tmp, "target")
            os.makedirs(staging)
            os.makedirs(target)
            with open(os.path.join(target, "dc_tier1_high_credibility.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.0.0/20\n")
            with open(os.path.join(target, "malware_threats_ipv4.txt"), "w", encoding="utf-8") as f:
                f.write("93.184.10.0/24\n")
            with open(os.path.join(target, "bad_bots_ipv4.txt"), "w", encoding="utf-8") as f:
                f.write("93.184.20.0/24\n")
            with open(os.path.join(staging, "dc_tier1_high_credibility.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.0.0/20\n")
            with open(os.path.join(staging, "malware_threats_ipv4.txt"), "w", encoding="utf-8") as f:
                f.write("45.33.0.0/23\n")
            with open(os.path.join(staging, "bad_bots_ipv4.txt"), "w", encoding="utf-8") as f:
                f.write("93.184.10.0/24\n")
            min_p2 = {
                "dc_tier1_high_credibility": {"min_entries": 1, "min_prefixlen": 8, "max_drop_ratio": 0.9, "max_spike_ratio": 5.0, "enforce_never_block": False},
                "malware_threats_ipv4": {"min_entries": 1, "min_prefixlen": 16, "max_drop_ratio": 0.9, "max_spike_ratio": 5.0, "enforce_never_block": False},
                "bad_bots_ipv4": {"min_entries": 1, "min_prefixlen": 16, "max_drop_ratio": 0.9, "max_spike_ratio": 5.0, "enforce_never_block": False},
            }
            with mock.patch.dict(vas.LIST_POLICIES, min_p2, clear=True), \
                 mock.patch.dict(vas.LIST_POLICIES_V6, {}, clear=True), \
                 mock.patch.object(vas, "EXCLUSIVITY_PAIRS", [("malware_threats_ipv4", "bad_bots_ipv4")]), \
                 mock.patch.object(vas, "EXCLUSIVITY_PAIRS_V6", []), \
                 mock.patch.object(vas, "run_scorecard", return_value=fake_sc), \
                 mock.patch.object(vas, "render_feed_xml"), \
                 mock.patch.object(vas, "render_changelog"), \
                 mock.patch.object(sys, "argv", ["validate_and_score.py", "--staging", staging, "--target", target, "--promote", "--no-delta", "--strict-invariants"]):
                vas.main()
            with open(os.path.join(target, "malware_threats_ipv4.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "93.184.10.0/24")
            with open(os.path.join(target, "bad_bots_ipv4.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "93.184.20.0/24")
            with open(os.path.join(target, "manifest.json"), encoding="utf-8") as mf:
                m2 = json.load(mf)
            self.assertTrue(all(e["passed"] for e in m2["exclusivity"]))
            self.assertEqual(m2["lists"]["bad_bots_ipv4"]["circuit_breaker"], "tripped_kept_previous")

        # 9. annotate_source_anomalies does not mutate _carried_forward sources
        prev_cf = {"sources": [{"name": "Avastel_1day_proxy_bots", "ok": True, "raw_entries": 1000, "last_raw_entries": 1000, "unchanged_runs": 1, "raw_history": [1000]}]}
        cur_cf = [{"name": "Avastel_1day_proxy_bots", "ok": True, "raw_entries": 1000, "last_raw_entries": 1000, "unchanged_runs": 1, "raw_history": [1000], "_carried_forward": True}]
        sc.annotate_source_anomalies(cur_cf, prev_cf, promote=True)
        self.assertEqual(cur_cf[0]["unchanged_runs"], 1)
        self.assertEqual(cur_cf[0]["raw_history"], [1000])

        # 10. build_vpn_intelligence attributes cross-ASN collapsed /23 per /24 segment
        import build_vpn_intelligence as bvi
        lo1, hi1 = int(ipaddress.IPv4Address("93.184.0.0")), int(ipaddress.IPv4Address("93.184.0.255"))
        lo2, hi2 = int(ipaddress.IPv4Address("93.184.1.0")), int(ipaddress.IPv4Address("93.184.1.255"))
        class _FakeTables:
            def lookup_asn(self, _ver, ip_int):
                if lo1 <= ip_int <= hi1: return (1111, "Mullvad VPN")
                if lo2 <= ip_int <= hi2: return (2222, "Hetzner Online GmbH")
                return None
        asn_bd, _ = bvi._analyze_provider_asns_and_clusters(
            {"providers": {"P1": ["93.184.0.0/24"], "P2": ["93.184.1.0/24"]}},
            {"providers": {}},
            _FakeTables(),
        )
        self.assertEqual(asn_bd["top_dedicated_asns"][0]["ips"], 256)
        self.assertEqual(asn_bd["top_shared_hosting_asns"][0]["ips"], 256)

    def test_new_vpn_provider_extractors(self) -> None:
        import build_ultimate_vpn_list as buv

        # RiseupVPN: keeps only global IPv4 gateways
        riseup_payload = {
            "gateways": [
                {"ip_address": "51.15.9.205"},
                {"ip_address": "10.0.0.1"},
                {"ip_address": "2001:db8::1"},
                {"ip_address": "not-an-ip"},
            ]
        }
        self.assertEqual(buv.extract_riseup_ips(riseup_payload), ["51.15.9.205"])

        # NymVPN: includes only exit_ipr / exit_nr nodes, separates v4/v6, drops bogons
        nym_payload = [
            {
                "description": {
                    "declared_role": {"mixnode": True, "entry": True, "exit_ipr": False, "exit_nr": False},
                    "host_information": {"ip_address": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]},
                }
            },
            {
                "description": {
                    "declared_role": {"exit_ipr": True, "exit_nr": False},
                    "host_information": {"ip_address": ["185.100.86.129", "10.0.0.2", "2001:ac8:a:1c:0:2:0:6", "fe80::1"]},
                }
            },
            {
                "description": {
                    "declared_role": {"exit_ipr": False, "exit_nr": True},
                    "host_information": {"ip_address": ["104.36.229.164"]},
                }
            },
        ]
        self.assertEqual(buv.extract_nym_exit_ips(nym_payload, version=4), ["104.36.229.164", "185.100.86.129"])
        self.assertEqual(buv.extract_nym_exit_ips(nym_payload, version=6), ["2001:ac8:a:1c:0:2:0:6"])

        # Windscribe: collects ping_ip + node ip/ip2/ip3, drops non-global & invalid
        ws_payload = {
            "data": [
                {
                    "groups": [
                        {
                            "ping_ip": "198.44.137.19",
                            "nodes": [
                                {"ip": "93.184.10.1", "ip2": "93.184.10.2", "ip3": "192.168.1.1"},
                                {"ip": "bad", "ip2": "93.184.10.2"},
                            ],
                        }
                    ]
                }
            ]
        }
        self.assertEqual(buv.extract_windscribe_ips(ws_payload), ["198.44.137.19", "93.184.10.1", "93.184.10.2"])

    def test_ipv6_vpn_only_mode_reuses_seeded_lists(self) -> None:
        import build_ipv6_lists as bv6

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "lists")
            rep_dir = os.path.join(tmp, "reports")
            v6_dir = os.path.join(out_dir, "ipv6")
            os.makedirs(v6_dir)
            os.makedirs(rep_dir)
            # Seed Tier 1 (required), Tier 2 (contains one overlapping VPN IP), and untouched malware
            with open(os.path.join(v6_dir, "dc_tier1_high_credibility_ipv6.txt"), "w", encoding="utf-8") as f:
                f.write("2606:4700:4700::/48\n")
            with open(os.path.join(v6_dir, "dc_tier2_medium_questionable_ipv6.txt"), "w", encoding="utf-8") as f:
                f.write("2001:ac8:20::1/128\n2604:a880:1:20::1/128\n")
            with open(os.path.join(v6_dir, "malware_threats_ipv6.txt"), "w", encoding="utf-8") as f:
                f.write("2a01:4f8:1c1c::99/128\n")
            with open(os.path.join(v6_dir, "icloud_private_relay_ipv6.txt"), "w", encoding="utf-8") as f:
                f.write("2606:54c0::1/128\n")

            fake_vpn = [ipaddress.IPv6Network("2001:ac8:20::1/128")]
            fake_prov = {"AirVPN": fake_vpn}
            with mock.patch.object(bv6, "build_tier1_v6", side_effect=AssertionError("must not rebuild tier1")), \
                 mock.patch.object(bv6, "build_malware_v6", side_effect=AssertionError("must not rebuild malware")), \
                 mock.patch.object(bv6, "build_vpn_v6", return_value=(fake_vpn, fake_prov)), \
                 mock.patch.object(sys, "argv", ["build_ipv6_lists.py", out_dir, "--report-dir", rep_dir, "--vpn-only", "--skip-siem"]):
                bv6.main()

            # VPN list written, Tier 2 carved disjoint from VPN, malware untouched
            with open(os.path.join(v6_dir, "ultimate_vpn_ipv6.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "2001:ac8:20::1")
            with open(os.path.join(v6_dir, "dc_tier2_medium_questionable_ipv6.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "2604:a880:1:20::1")
            with open(os.path.join(v6_dir, "malware_threats_ipv6.txt"), encoding="utf-8") as f:
                self.assertEqual(f.read().strip(), "2a01:4f8:1c1c::99/128")
            self.assertTrue(os.path.exists(os.path.join(out_dir, "provenance", "ultimate_vpn_ipv6_providers.json")))

    def test_vpn_check_upgrades_nym_rotating_and_fleet_size(self) -> None:
        import lib.scorecard as sc

        # 1. _extract_hosts_for_spec("nym") keeps only exit FQDNs
        nym_data = [
            {"description": {"declared_role": {"exit_ipr": False, "exit_nr": False}, "host_information": {"hostname": "mix.example.net"}}},
            {"description": {"declared_role": {"exit_ipr": True, "exit_nr": False}, "host_information": {"hostname": "1.2.3.4"}}},
            {"description": {"declared_role": {"exit_ipr": False, "exit_nr": True}, "host_information": {"hostname": "Exit1.Nym.Works."}}},
        ]
        self.assertEqual(sc._extract_hosts_for_spec("nym", nym_data), ["exit1.nym.works"])

        # 2. run_dynamic_api_probes records fleet_size and uses full NordVPN fleet limit
        seen_urls: list[str] = []

        class _FakeResp:
            def __init__(self, body: str):
                self._b = body.encode("utf-8")
            def read(self):
                return self._b
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        def _fake_urlopen(req, timeout=10):
            u = req.full_url if hasattr(req, "full_url") else str(req)
            seen_urls.append(u)
            if "nordvpn" in u:
                return _FakeResp(json.dumps([{"station": "93.184.10.1"}, {"station": "93.184.10.2"}]))
            if "piaservers" in u:
                return _FakeResp(json.dumps({"regions": [{"servers": {"ovpnudp": [{"ip": "93.184.10.1"}]}}]}) + "\nSIG")
            if "ovpn.com" in u:
                return _FakeResp(json.dumps({"data": [{"ip": "93.184.10.2"}]}))
            raise RuntimeError("skip")

        idx4 = IntervalIndex([ipaddress.IPv4Network("93.184.10.0/30")])
        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            res = sc.run_dynamic_api_probes(idx4, None)
        self.assertTrue(any("limit=10000" in u for u in seen_urls))
        self.assertEqual(res["ultimate_vpn_ipv4"]["NordVPN"]["fleet_size"], 2)
        self.assertEqual(res["ultimate_vpn_ipv4"]["NordVPN"]["mode"], "full")
        self.assertEqual(res["ultimate_vpn_ipv4"]["PIA"]["hits"], 1)
        self.assertEqual(res["ultimate_vpn_ipv4"]["OVPN"]["hits"], 1)

        # 3. Full VPN test suite rolls up PASS / WARN / FAIL across all 4 layers
        live = {"ultimate_vpn_ipv4": {"A": {"hits": 10, "resolved": 10}}, "ultimate_vpn_ipv6": {}}
        rot = {"A": {"hosts_sampled": 10, "fleet_size": 10, "hits": 10, "resolved": 10, "learned_new": 0}}
        safe_ok = {"tier1_overlap_v4": 0, "bloat_v4": 0}
        suite_pass = sc.build_vpn_test_suite(live, res, rot, [], [], safe_ok)
        self.assertEqual(suite_pass["status"], "PASS")
        self.assertTrue(suite_pass["api_full_inventory"]["passed"])
        suite_warn = sc.build_vpn_test_suite(live, res, rot, [{"provider": "X"}], [], safe_ok)
        self.assertEqual(suite_warn["status"], "WARN")
        suite_fail = sc.build_vpn_test_suite(live, res, rot, [], [], {"tier1_overlap_v4": 1})
        self.assertEqual(suite_fail["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
