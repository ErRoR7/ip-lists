#!/usr/bin/env python3
"""Unit tests for scripts/lib/iputils.py and scripts/validate_and_score.py."""

from __future__ import annotations

import ipaddress
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from lib.iputils import (
    BOGONS,
    IntervalIndex,
    atomic_write_list,
    collapse_int_ips,
    collapse_nets,
    count_overlapping_entries,
    filter_max_prefix,
    overlap_count,
    parse_v4,
    subtract_intervals,
)
from validate_and_score import (
    _counted,
    _feed_stamp,
    _is_initial_snapshot,
    _next_history,
    compute_entry_diff,
    read_entry_set,
    resolve_updated_utc,
    validate_single_list,
)


class TestIPUtils(unittest.TestCase):
    def test_collapse_adjacent_cidrs(self) -> None:
        nets = [
            ipaddress.IPv4Network("198.51.100.0/24"),
            ipaddress.IPv4Network("198.51.101.0/24"),
        ]
        # 198.51.100.0/24 + 198.51.101.0/24 -> 198.51.100.0/23
        collapsed = collapse_nets(nets)
        self.assertEqual(collapsed, [ipaddress.IPv4Network("198.51.100.0/23")])

    def test_collapse_int_ips_merges_runs(self) -> None:
        base = int(ipaddress.IPv4Address("203.0.113.0"))
        ips = [base + i for i in range(4)]  # 4 contiguous IPs -> /30
        collapsed = collapse_int_ips(ips)
        self.assertEqual(collapsed, [ipaddress.IPv4Network("203.0.113.0/30")])

    def test_subtract_intervals_carveout(self) -> None:
        parent = [ipaddress.IPv4Network("198.51.100.0/23")]
        hole = [ipaddress.IPv4Network("198.51.100.0/24")]
        remaining = subtract_intervals(parent, hole)
        self.assertEqual(remaining, [ipaddress.IPv4Network("198.51.101.0/24")])
        idx = IntervalIndex(remaining)
        self.assertTrue(idx.contains("198.51.101.1"))
        self.assertFalse(idx.contains("198.51.100.1"))

    def test_filter_max_prefix_drops_broad_cidrs(self) -> None:
        nets = [
            ipaddress.IPv4Network("0.0.0.0/0"),
            ipaddress.IPv4Network("42.128.0.0/12"),
            ipaddress.IPv4Network("45.33.32.0/24"),
        ]
        kept, dropped = filter_max_prefix(nets, min_prefixlen=16)
        self.assertEqual(kept, [ipaddress.IPv4Network("45.33.32.0/24")])
        self.assertEqual(len(dropped), 2)

    def test_parse_v4_ignores_comments_and_ipv6(self) -> None:
        raw = "# comment\n; semicolon\n2001:db8::/32\n1.2.3.4/32\n5.6.7.8 extra\n"
        nets = parse_v4(raw)
        self.assertEqual(
            nets,
            [
                ipaddress.IPv4Network("1.2.3.4/32"),
                ipaddress.IPv4Network("5.6.7.8/32"),
            ],
        )

    def test_overlap_count_exact(self) -> None:
        a = [ipaddress.IPv4Network("10.0.0.0/24")]
        b = [ipaddress.IPv4Network("10.0.0.128/25")]
        self.assertEqual(overlap_count(a, b), 128)

    def test_overlap_count_uncollapsed_input(self) -> None:
        # Unsorted/overlapping input must still give the exact union overlap
        # (exercises the collapse fallback behind the fast path).
        a = [
            ipaddress.IPv4Network("10.0.0.128/25"),
            ipaddress.IPv4Network("10.0.0.0/24"),
        ]
        b = [ipaddress.IPv4Network("10.0.0.0/25"), ipaddress.IPv4Network("10.0.0.192/26")]
        self.assertEqual(overlap_count(a, b), 128 + 64)

    def test_count_overlapping_entries(self) -> None:
        allow = [ipaddress.IPv4Network("10.0.0.0/24"), ipaddress.IPv4Network("10.0.2.0/24")]
        block = [
            ipaddress.IPv4Network("10.0.0.5/32"),    # inside first allow range
            ipaddress.IPv4Network("10.0.1.0/24"),    # between the two allow ranges
            ipaddress.IPv4Network("10.0.2.128/25"),  # inside second allow range
            ipaddress.IPv4Network("10.0.3.0/24"),    # outside entirely
        ]
        self.assertEqual(count_overlapping_entries(allow, block), 2)
        self.assertEqual(count_overlapping_entries([], block), 0)
        self.assertEqual(count_overlapping_entries(allow, []), 0)


class TestCircuitBreakers(unittest.TestCase):
    def test_bogon_and_bloat_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "tor_exit_nodes_ipv4.txt")
            # Write a list with a bogon and two adjacent /32s that should have collapsed to /31
            with open(p, "w", encoding="utf-8") as f:
                f.write("10.0.0.1/32\n")
                f.write("45.33.32.0/32\n")
                f.write("45.33.32.1/32\n")
            ok, errors, meta, _ = validate_single_list(
                name="tor_exit_nodes_ipv4",
                path=p,
                prev_path=None,
                never_block=[],
                check_delta=False,
            )
            self.assertFalse(ok)
            self.assertTrue(any("bogon" in e for e in errors))
            self.assertTrue(any("bloat" in e for e in errors))

    def test_delta_drop_trips_circuit_breaker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prev_p = os.path.join(tmp, "prev.txt")
            new_p = os.path.join(tmp, "new.txt")
            # Generate 200 non-adjacent /32s in prev, only 50 in new (>60% drop)
            prev_nets = [ipaddress.IPv4Network(f"45.33.{i // 64}.{(i % 64) * 2}/32") for i in range(200)]
            new_nets = prev_nets[:110]  # 45% drop passes, let's test 75% drop:
            atomic_write_list(prev_p, prev_nets)
            atomic_write_list(new_p, prev_nets[:105])
            # 105 vs 200 is 47.5% drop (< 60% allowed for tor_exit_nodes) -> should pass
            ok_pass, errs_pass, _, _ = validate_single_list(
                name="tor_exit_nodes_ipv4",
                path=new_p,
                prev_path=prev_p,
                never_block=[ipaddress.IPv4Network("1.1.1.1/32")],
                check_delta=True,
            )
            self.assertTrue(ok_pass, errs_pass)

            # Now write 100 entries vs 300 prev (66.7% drop > 60% allowed) -> should trip
            prev_300 = [ipaddress.IPv4Network(f"45.34.{i // 64}.{(i % 64) * 2}/32") for i in range(300)]
            atomic_write_list(prev_p, prev_300)
            atomic_write_list(new_p, prev_300[:100])
            ok_trip, errs_trip, _, _ = validate_single_list(
                name="tor_exit_nodes_ipv4",
                path=new_p,
                prev_path=prev_p,
                never_block=[ipaddress.IPv4Network("1.1.1.1/32")],
                check_delta=True,
            )
            self.assertFalse(ok_trip)
            self.assertTrue(any("circuit breaker" in e for e in errs_trip))


class TestIPv6Utils(unittest.TestCase):
    def test_ipv6_collapse_and_subtraction(self) -> None:
        from lib.iputils import (
            BOGONS_V6,
            IntervalIndexV6,
            collapse_nets_v6,
            subtract_intervals_v6,
        )

        # Two adjacent /48s collapse to /47
        sample_v6 = [
            ipaddress.IPv6Network("2001:db8:10::/48"),
            ipaddress.IPv6Network("2001:db8:11::/48"),
        ]
        collapsed = collapse_nets_v6(sample_v6)
        self.assertEqual(collapsed, [ipaddress.IPv6Network("2001:db8:10::/47")])

        # Subtracting bogons and an excluded /48 preserves only the remaining /48
        cleaned = subtract_intervals_v6(
            collapsed + [ipaddress.IPv6Network("fe80::1/128")],
            [ipaddress.IPv6Network("2001:db8:11::/48")] + [ipaddress.IPv6Network("fe80::/10")],
        )
        idx = IntervalIndexV6(cleaned)
        self.assertTrue(idx.contains("2001:db8:10::1"))
        self.assertFalse(idx.contains("2001:db8:11::1"))
        self.assertFalse(idx.contains("fe80::1"))


class TestValidatorFreshnessAndDiffs(unittest.TestCase):
    """Manifest per-list freshness (updated_utc) and run-to-run entry diffs."""

    def _write(self, dirpath: str, name: str, lines: list[str]) -> str:
        path = os.path.join(dirpath, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return path

    def test_read_entry_set_skips_comments_and_blanks(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = self._write(d, "a.txt", ["# header", "", "1.2.3.0/24", " 5.6.7.0/24 "])
            self.assertEqual(read_entry_set(path), {"1.2.3.0/24", "5.6.7.0/24"})

    def test_compute_entry_diff_counts_added_and_removed(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            prev = self._write(d, "prev.txt", ["1.1.1.0/24", "2.2.2.0/24", "3.3.3.0/24"])
            cur = self._write(d, "cur.txt", ["2.2.2.0/24", "3.3.3.0/24", "4.4.4.0/24", "5.5.5.0/24"])
            self.assertEqual(compute_entry_diff(prev, cur), (2, 1))

    def test_compute_entry_diff_identical_files_is_zero(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            prev = self._write(d, "prev.txt", ["1.1.1.0/24"])
            cur = self._write(d, "cur.txt", ["1.1.1.0/24"])
            self.assertEqual(compute_entry_diff(prev, cur), (0, 0))

    def test_compute_entry_diff_no_previous_counts_all_added(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            cur = self._write(d, "cur.txt", ["1.1.1.0/24", "2.2.2.0/24"])
            self.assertEqual(compute_entry_diff(None, cur), (2, 0))
            self.assertEqual(compute_entry_diff(os.path.join(d, "missing.txt"), cur), (2, 0))

    def test_updated_utc_carries_forward_when_sha_unchanged(self) -> None:
        prev = {"sha256": "abc", "updated_utc": "2026-12-18 10:00 UTC"}
        self.assertEqual(
            resolve_updated_utc(prev, "2026-12-18 16:00 UTC", "abc", "2026-12-18 22:00 UTC"),
            "2026-12-18 10:00 UTC",
        )

    def test_updated_utc_advances_when_sha_changes(self) -> None:
        prev = {"sha256": "abc", "updated_utc": "2026-12-18 10:00 UTC"}
        self.assertEqual(
            resolve_updated_utc(prev, "2026-12-18 16:00 UTC", "def", "2026-12-18 22:00 UTC"),
            "2026-12-18 22:00 UTC",
        )

    def test_updated_utc_migrates_from_global_when_list_has_none(self) -> None:
        # Manifests written before per-list timestamps: an unchanged list
        # inherits the previous global manifest timestamp, not "now".
        prev = {"sha256": "abc"}
        self.assertEqual(
            resolve_updated_utc(prev, "2026-12-18 16:00 UTC", "abc", "2026-12-18 22:00 UTC"),
            "2026-12-18 16:00 UTC",
        )

    def test_updated_utc_new_list_gets_now(self) -> None:
        self.assertEqual(
            resolve_updated_utc({}, None, "abc", "2026-12-18 22:00 UTC"),
            "2026-12-18 22:00 UTC",
        )


class TestValidatorChangeLog(unittest.TestCase):
    """recent_changes truthfulness: delta invariant, history, snapshots."""

    def test_delta_invariant_added_minus_removed(self) -> None:
        # delta_entries is defined as added - removed; for a real file diff
        # that must also equal the change in entry counts.
        with tempfile.TemporaryDirectory() as d:
            prev = os.path.join(d, "prev.txt")
            cur = os.path.join(d, "cur.txt")
            with open(prev, "w", encoding="utf-8") as f:
                f.write("1.1.1.0/24\n2.2.2.0/24\n3.3.3.0/24\n")
            with open(cur, "w", encoding="utf-8") as f:
                f.write("2.2.2.0/24\n3.3.3.0/24\n4.4.4.0/24\n5.5.5.0/24\n")
            added, removed = compute_entry_diff(prev, cur)
            self.assertEqual(added - removed, len(read_entry_set(cur)) - len(read_entry_set(prev)))

    def test_history_appends_once_per_promote_run(self) -> None:
        prev = {"entries": 100, "history": [90, 100]}
        self.assertEqual(_next_history(prev, 105, promote=True), [90, 100, 105])

    def test_history_carried_forward_on_validation_only_runs(self) -> None:
        # A non-promote run must not append: re-validating identical files
        # previously duplicated the last history value on every run.
        prev = {"entries": 100, "history": [90, 100]}
        self.assertEqual(_next_history(prev, 100, promote=False), [90, 100])

    def test_history_seeds_from_previous_entries(self) -> None:
        # Manifests written before history existed: seed with the previous
        # count, then (promote only) append the current one.
        prev = {"entries": 100}
        self.assertEqual(_next_history(prev, 105, promote=True), [100, 105])
        self.assertEqual(_next_history(prev, 100, promote=False), [100])

    def test_history_capped_at_14(self) -> None:
        prev = {"entries": 1, "history": list(range(14))}
        self.assertEqual(len(_next_history(prev, 99, promote=True)), 14)

    def test_initial_snapshot_only_for_truly_first_run(self) -> None:
        self.assertTrue(_is_initial_snapshot({}))
        self.assertTrue(_is_initial_snapshot({"recent_changes": []}))
        # A manifest with per-list entries is never an initial snapshot,
        # even if it predates the recent_changes feature.
        self.assertFalse(_is_initial_snapshot({"lists": {"a_ipv4": {"entries": 1}}}))
        self.assertFalse(_is_initial_snapshot({"ipv6_lists": {"a_ipv6": {"entries": 1}}}))

    def test_feed_stamp_is_rfc3339_shaped(self) -> None:
        self.assertEqual(_feed_stamp("2026-12-18 22:54 UTC"), "20261218T225400Z")

    def test_counted_pluralizes(self) -> None:
        self.assertEqual(_counted(1, "list"), "1 list")
        self.assertEqual(_counted(0, "list"), "0 lists")
        self.assertEqual(_counted(35, "list"), "35 lists")


class TestTier3Audit(unittest.TestCase):
    """Tier 3 cross-tier bleed audit and upstream feed coverage reporting."""

    def _ref(self) -> dict:
        return {
            "datacenter_tier_checks": {
                "dc_tier1_high_credibility": [
                    {"provider": "AWS", "ip": "52.95.245.1"},
                    {"provider": "Cloudflare", "ip": "104.16.132.229"},
                ],
                "dc_tier2_medium_questionable": [
                    {"provider": "DigitalOcean", "ip": "104.248.1.1"},
                ],
            }
        }

    def test_clean_tier3_passes_bleed_audit(self) -> None:
        from validate_and_score import compute_tier3_audit

        loaded = {
            "dc_tier1_high_credibility": [ipaddress.IPv4Network("52.95.245.0/24"), ipaddress.IPv4Network("104.16.132.0/24")],
            "dc_tier2_medium_questionable": [ipaddress.IPv4Network("104.248.1.0/24")],
            "dc_tier3_low_reputability": [ipaddress.IPv4Network("1.19.0.0/16")],
            "good_bots_ipv4": [ipaddress.IPv4Network("66.249.66.0/24")],
        }
        sources = [
            {"name": "Spamhaus_DROP_v4", "url": "https://www.spamhaus.org/drop/drop_v4.json", "ok": True, "raw_entries": 1700},
            {"name": "SANS_DShield_Top20", "url": "https://feeds.dshield.org/block.txt", "ok": True, "raw_entries": 20},
            {"name": "ET_Firewall_Block_IPs", "url": "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt", "ok": True, "raw_entries": 1800},
        ]
        prev = {
            "upstream_feeds": [
                {"name": "SANS_DShield_Top20", "eligible_cidrs": 20, "covered_cidrs": 20, "recall_pct": 100.0}
            ]
        }
        res = compute_tier3_audit(loaded, self._ref(), [], sources, live_probes=False, prev_tier3=prev)
        ba = res["bleed_audit"]
        self.assertTrue(ba["passed"])
        self.assertEqual(ba["tier1_overlap_ips"], 0)
        self.assertEqual(ba["tier2_overlap_ips"], 0)
        self.assertEqual(ba["good_bots_overlap_ips"], 0)
        self.assertEqual(ba["bogon_overlap_ips"], 0)
        self.assertEqual(ba["never_block_overlap_ips"], 0)
        self.assertEqual(ba["protected_checked"], 3)
        self.assertEqual(ba["protected_leaked"], 0)
        feeds = {f["name"]: f for f in res["upstream_feeds"]}
        self.assertEqual(set(feeds.keys()), {"Spamhaus_DROP_v4", "SANS_DShield_Top20", "ET_Firewall_Block_IPs"})
        self.assertEqual(feeds["SANS_DShield_Top20"]["recall_pct"], 100.0)
        self.assertEqual(feeds["Spamhaus_DROP_v4"]["raw_entries"], 1700)

    def test_tier3_bleed_detected(self) -> None:
        from validate_and_score import compute_tier3_audit

        loaded = {
            "dc_tier1_high_credibility": [ipaddress.IPv4Network("52.95.245.0/24")],
            "dc_tier2_medium_questionable": [ipaddress.IPv4Network("104.248.1.0/24")],
            "dc_tier3_low_reputability": [ipaddress.IPv4Network("52.95.245.1/32")],
            "good_bots_ipv4": [],
        }
        res = compute_tier3_audit(loaded, self._ref(), [], [], live_probes=False)
        self.assertFalse(res["bleed_audit"]["passed"])

        # Bleed inside unannounced_ranges_ipv4 must also fail the combined audit
        loaded_unann = {
            "dc_tier1_high_credibility": [ipaddress.IPv4Network("52.95.245.0/24")],
            "dc_tier2_medium_questionable": [ipaddress.IPv4Network("104.248.1.0/24")],
            "dc_tier3_low_reputability": [],
            "unannounced_ranges_ipv4": [ipaddress.IPv4Network("52.95.245.1/32")],
            "good_bots_ipv4": [],
        }
        res_unann = compute_tier3_audit(loaded_unann, self._ref(), [], [], live_probes=False)
        self.assertFalse(res_unann["bleed_audit"]["passed"])
        ba = res["bleed_audit"]
        self.assertFalse(ba["passed"])
        self.assertEqual(ba["tier1_overlap_ips"], 1)
        self.assertEqual(ba["protected_leaked"], 1)
        self.assertEqual(ba["leaked_providers"][0]["provider"], "AWS")


class TestVpnApiParsers(unittest.TestCase):
    def test_extract_hideme_hosts(self) -> None:
        from build_ultimate_vpn_list import extract_hideme_hosts

        payload = [
            {
                "hostname": "US-V4.HideServers.Net.",
                "children": [
                    {"hostname": "newyorkcity-v4.hideservers.net"},
                    {"hostname": "us-v4.hideservers.net"},
                    {"hostname": "evil.example.com"},
                    {"hostname": "not-hideservers.net"},
                    {"hostname": None},
                ],
            },
            {"nested": {"servers": [{"hostname": "  de-v4.hideservers.net  "}]}},
        ]
        self.assertEqual(
            extract_hideme_hosts(payload),
            ["de-v4.hideservers.net", "newyorkcity-v4.hideservers.net", "us-v4.hideservers.net"],
        )
        self.assertEqual(extract_hideme_hosts({}), [])

    def test_extract_ovpn_ips(self) -> None:
        from build_ultimate_vpn_list import extract_ovpn_ips

        payload = {
            "datacenters": [
                {
                    "servers": [
                        {"ip": "45.134.140.67"},
                        {"ip": "45.134.140.67"},
                        {"ip": " 89.238.176.3 "},
                        {"ip": "2001:db8::1"},
                        {"ip": "not-an-ip"},
                        {"ip": None},
                    ]
                },
                "malformed",
            ]
        }
        self.assertEqual(extract_ovpn_ips(payload), ["45.134.140.67", "89.238.176.3"])
        self.assertEqual(extract_ovpn_ips([]), [])


class TestDatacenterTierScorecardV6(unittest.TestCase):
    def test_ipv6_tier_scoring_and_leak_detection(self) -> None:
        from validate_and_score import run_scorecard

        loaded_v6 = {
            "dc_tier1_high_credibility_ipv6": [ipaddress.IPv6Network("2606:4700:4700::/48")],
            # Akamai intentionally placed in Tier 2 to verify leak detection
            "dc_tier2_medium_questionable_ipv6": [
                ipaddress.IPv6Network("2a01:4f8:1c1c::/48"),
                ipaddress.IPv6Network("2600:1400::/24"),
            ],
            "dc_tier3_low_reputability_ipv6": [ipaddress.IPv6Network("2001:678:254::/48")],
        }
        sc = run_scorecard({}, loaded_v6, live_probes=False)

        t6 = sc["datacenter_tiers_v6"]
        self.assertEqual(t6["dc_tier1_high_credibility_ipv6"]["total"], 8)
        self.assertEqual(t6["dc_tier1_high_credibility_ipv6"]["passed"], 1)
        akamai = next(p for p in t6["dc_tier1_high_credibility_ipv6"]["providers"] if p["provider"] == "Akamai")
        self.assertFalse(akamai["passed"])
        self.assertFalse(akamai["in_expected"])
        self.assertEqual(akamai["leaked_into"], ["dc_tier2_medium_questionable_ipv6"])
        self.assertEqual(t6["dc_tier2_medium_questionable_ipv6"]["passed"], 1)
        self.assertEqual(t6["dc_tier3_low_reputability_ipv6"]["passed"], 1)


class TestOverridesAndLiveProbes(unittest.TestCase):
    def test_load_override_summary_reads_active_entries(self) -> None:
        from validate_and_score import load_override_summary

        ov = load_override_summary()
        self.assertIn("never_block", ov)
        self.assertIn("force_block", ov)
        self.assertIn("1.1.1.1/32", ov["never_block"])
        self.assertIn("2606:4700:4700::1111/128", ov["never_block"])
        self.assertTrue(all(not e.startswith("#") and e == e.strip() for e in ov["never_block"]))
        self.assertIsInstance(ov["force_block"], list)

    def test_dead_probes_and_ipv6_live_dns_probes(self) -> None:
        import json
        import socket
        import tempfile
        from unittest import mock
        from validate_and_score import run_scorecard

        fake_ref = {
            "static_anchors": [],
            "static_anchors_v6": [],
            "live_dns_probes": {
                "ultimate_vpn_ipv4": {
                    "DeadVpn": ["dead.example.invalid"],
                },
                "ultimate_vpn_ipv6": {
                    "GoodV6Vpn": ["ok-v6.example.test"],
                    "DeadV6Vpn": ["dead-v6.example.invalid"],
                },
            },
        }

        def fake_multi_resolve(host, rtype="A", *, use_doh=True, timeout=5):
            if host == "ok-v6.example.test" and rtype == "AAAA":
                return {"2a03:1b20:b:f011::a01f"}
            return set()

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(fake_ref, tf)
            tmp_ref = tf.name
        try:
            loaded_v4 = {"ultimate_vpn_ipv4": [ipaddress.IPv4Network("198.51.100.0/24")]}
            loaded_v6 = {"ultimate_vpn_ipv6": [ipaddress.IPv6Network("2a03:1b20:b:f011::/64")]}
            with mock.patch("validate_and_score.config_path", return_value=tmp_ref), \
                 mock.patch("validate_and_score.multi_resolve_host", side_effect=fake_multi_resolve), \
                 mock.patch("validate_and_score.run_rotating_hostname_probes", return_value=({}, [], {})), \
                 mock.patch("validate_and_score.run_external_recall_benchmarks", return_value={}):
                sc = run_scorecard(loaded_v4, loaded_v6, live_probes=True)
        finally:
            os.unlink(tmp_ref)

        self.assertEqual(sc["live_dns_probes"]["ultimate_vpn_ipv6"]["GoodV6Vpn"]["hits"], 1)
        self.assertEqual(sc["live_dns_probes"]["ultimate_vpn_ipv6"]["GoodV6Vpn"]["resolved"], 1)
        self.assertEqual(sc["live_dns_probes"]["ultimate_vpn_ipv6"]["GoodV6Vpn"]["recall_pct"], 100.0)
        self.assertIsNone(sc["live_dns_probes"]["ultimate_vpn_ipv4"]["DeadVpn"]["recall_pct"])
        dead_pairs = {(d["list"], d["provider"]) for d in sc["dead_probes"]}
        self.assertEqual(
            dead_pairs,
            {("ultimate_vpn_ipv4", "DeadVpn"), ("ultimate_vpn_ipv6", "DeadV6Vpn")},
        )

    def test_extract_hideme_v6_hosts(self) -> None:
        from build_ipv6_lists import extract_hideme_v6_hosts

        payload = [
            {
                "hostname": "US-V4.HideServers.Net.",
                "children": [
                    {"hostname": "nl-v6.hideservers.net"},
                    {"hostname": "de-v4.hideservers.net"},
                    {"hostname": "evil.example.com"},
                    {"hostname": None},
                ],
            },
        ]
        self.assertEqual(
            extract_hideme_v6_hosts(payload),
            ["de-v6.hideservers.net", "nl-v6.hideservers.net", "us-v6.hideservers.net"],
        )
        self.assertEqual(extract_hideme_v6_hosts({}), [])

    def test_extract_azirevpn_pools(self) -> None:
        from build_ipv6_lists import extract_azirevpn_pools

        payload = {
            "status": "success",
            "locations": [
                {"pool": "AU-MEL.azirevpn.net."},
                {"pool": "  us-dal.azirevpn.net  "},
                {"pool": "au-mel.azirevpn.net"},
                {"pool": ""},
                "malformed",
            ],
        }
        self.assertEqual(extract_azirevpn_pools(payload), ["au-mel.azirevpn.net", "us-dal.azirevpn.net"])
        self.assertEqual(extract_azirevpn_pools([]), [])


class TestNewCoverageAndAudits(unittest.TestCase):
    def test_compute_entry_diff_sample_bounded_and_sorted(self) -> None:
        from validate_and_score import compute_entry_diff_sample

        with tempfile.TemporaryDirectory() as d:
            prev = os.path.join(d, "prev.txt")
            cur = os.path.join(d, "cur.txt")
            prev_lines = [f"198.51.100.{i}/32" for i in range(30)]
            cur_lines = [f"198.51.100.{i}/32" for i in range(3)] + [f"203.0.113.{i}/32" for i in range(35)]
            with open(prev, "w", encoding="utf-8") as f:
                f.write("\n".join(prev_lines) + "\n")
            with open(cur, "w", encoding="utf-8") as f:
                f.write("\n".join(cur_lines) + "\n")
            a_cnt, r_cnt, a_smp, r_smp = compute_entry_diff_sample(prev, cur, limit=25)
            self.assertEqual(a_cnt, 35)
            self.assertEqual(r_cnt, 27)
            self.assertEqual(len(a_smp), 25)
            self.assertEqual(len(r_smp), 25)
            self.assertEqual(a_smp, sorted(a_smp))
            self.assertEqual(r_smp, sorted(r_smp))

    def test_compute_tier3_audit_v6_clean_and_bleed(self) -> None:
        from validate_and_score import compute_tier3_audit_v6

        ref = {
            "datacenter_tier_checks_v6": {
                "dc_tier1_high_credibility_ipv6": [{"provider": "Cloudflare", "ip": "2606:4700::1"}],
                "dc_tier2_medium_questionable_ipv6": [{"provider": "DO", "ip": "2604:a880::1"}],
            }
        }
        sources = [{"name": "Spamhaus_DROP_v6", "url": "https://www.spamhaus.org/drop/drop_v6.json", "ok": True, "raw_entries": 42}]
        loaded_clean = {
            "dc_tier1_high_credibility_ipv6": [ipaddress.IPv6Network("2606:4700::/32")],
            "dc_tier2_medium_questionable_ipv6": [ipaddress.IPv6Network("2604:a880::/32")],
            "dc_tier3_low_reputability_ipv6": [ipaddress.IPv6Network("2a00:1450:bad::/48")],
            "good_bots_ipv6": [],
        }
        res_ok = compute_tier3_audit_v6(loaded_clean, ref, [], sources, live_probes=False)
        self.assertTrue(res_ok["bleed_audit"]["passed"])
        self.assertEqual(res_ok["bleed_audit"]["protected_checked"], 2)
        self.assertEqual(res_ok["upstream_feeds"][0]["name"], "Spamhaus_DROP_v6")
        self.assertEqual(res_ok["upstream_feeds"][0]["raw_entries"], 42)

        loaded_bad = dict(loaded_clean)
        loaded_bad["dc_tier3_low_reputability_ipv6"] = [ipaddress.IPv6Network("2606:4700::/48")]
        res_bad = compute_tier3_audit_v6(loaded_bad, ref, [], sources, live_probes=False)
        self.assertFalse(res_bad["bleed_audit"]["passed"])
        self.assertEqual(res_bad["bleed_audit"]["protected_leaked"], 1)

    def test_ipv4_vpn_helpers_filter_non_global(self) -> None:
        from unittest.mock import patch
        import build_ultimate_vpn_list as vpn4

        self.assertEqual(
            vpn4.extract_azirevpn_pools({"locations": [{"pool": "US-NYC.azirevpn.net."}]}),
            ["us-nyc.azirevpn.net"],
        )

        def fake_getaddrinfo(host: str, *_args: object):
            return [
                (2, 1, 6, "", ("198.51.100.10", 0)),
                (2, 1, 6, "", ("10.0.0.5", 0)),
                (2, 1, 6, "", ("127.0.0.1", 0)),
            ]

        import socket
        with patch.object(socket, "getaddrinfo", side_effect=fake_getaddrinfo):
            nets = vpn4.resolve_ipv4_nets(["gw.example.com"], passes=1, workers=1, use_doh=False)
        self.assertEqual(nets, [])

        def fake_global(host: str, *_args: object):
            return [
                (2, 1, 6, "", ("1.1.1.1", 0)),
                (2, 1, 6, "", ("10.0.0.5", 0)),
            ]

        with patch.object(socket, "getaddrinfo", side_effect=fake_global):
            nets = vpn4.resolve_ipv4_nets(["gw.example.com"], passes=1, workers=1, use_doh=False)
        self.assertEqual(nets, [ipaddress.IPv4Network("1.1.1.1/32")])

    def test_reapply_exclusions_file_strips_overlap_and_skips_noop(self) -> None:
        from build_residential_proxy_list import reapply_exclusions_file

        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "residential_proxies_ipv4.txt")
            atomic_write_list(
                p,
                [
                    ipaddress.IPv4Network("185.148.1.88/32"),
                    ipaddress.IPv4Network("198.51.100.10/32"),
                ],
            )
            removed, remaining = reapply_exclusions_file(p, [ipaddress.IPv4Network("185.148.1.88/32")])
            self.assertEqual(removed, 1)
            self.assertEqual(remaining, 1)
            self.assertEqual(read_entry_set(p), {"198.51.100.10"})

            # Second pass with same exclusions is a no-op (0 removed)
            removed2, remaining2 = reapply_exclusions_file(p, [ipaddress.IPv4Network("185.148.1.88/32")])
            self.assertEqual((removed2, remaining2), (0, 1))

    def test_atomic_write_list_strips_host_masks(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p4 = os.path.join(d, "v4.txt")
            atomic_write_list(
                p4,
                [
                    ipaddress.IPv4Network("198.51.100.1/32"),
                    ipaddress.IPv4Network("203.0.113.0/24"),
                ],
            )
            self.assertEqual(read_entry_set(p4), {"198.51.100.1", "203.0.113.0/24"})

            p4_canon = os.path.join(d, "v4_canon.txt")
            atomic_write_list(
                p4_canon,
                [ipaddress.IPv4Network("198.51.100.1/32")],
                bare_host=False,
            )
            self.assertEqual(read_entry_set(p4_canon), {"198.51.100.1/32"})

            p6 = os.path.join(d, "v6.txt")
            atomic_write_list(
                p6,
                [
                    ipaddress.IPv6Network("2001:db8::1/128"),
                    ipaddress.IPv6Network("2001:db8:1::/48"),
                ],
            )
            self.assertEqual(read_entry_set(p6), {"2001:db8::1", "2001:db8:1::/48"})

    def test_next_history_runs_records_ts_and_ipv4_and_caps_at_14(self) -> None:
        from validate_and_score import _next_history_runs

        prev = {
            "entries": 100,
            "unique_ipv4": 1000,
            "updated_utc": "2026-12-18 12:00 UTC",
        }
        # Validation-only run seeds once and does not duplicate
        seeded = _next_history_runs(prev, 100, "2026-12-18 18:00 UTC", unique_ipv4=1000, promote=False)
        self.assertEqual(seeded, [{"run_utc": "2026-12-18 12:00 UTC", "entries": 100, "unique_ipv4": 1000}])

        # Promote run appends timestamp + entries + unique_ipv4
        after = _next_history_runs({"history_runs": seeded}, 105, "2026-12-18 18:00 UTC", unique_ipv4=1200, promote=True)
        self.assertEqual(len(after), 2)
        self.assertEqual(after[-1], {"run_utc": "2026-12-18 18:00 UTC", "entries": 105, "unique_ipv4": 1200})

        # IPv6 run omits unique_ipv4
        v6_runs = _next_history_runs({}, 50, "2026-12-18 18:00 UTC", unique_ipv4=None, promote=True)
        self.assertEqual(v6_runs, [{"run_utc": "2026-12-18 18:00 UTC", "entries": 50}])

        # Capped at 14
        full = {"history_runs": [{"run_utc": f"t{i}", "entries": i, "unique_ipv4": i * 10} for i in range(14)]}
        capped = _next_history_runs(full, 99, "t14", unique_ipv4=990, promote=True)
        self.assertEqual(len(capped), 14)
        self.assertEqual(capped[-1]["run_utc"], "t14")

    def test_build_top100k_v6_keeps_broadest_prefixes(self) -> None:
        from build_ipv6_lists import build_top100k_v6

        nets = [
            ipaddress.IPv6Network("2a00:1450:1::/64"),
            ipaddress.IPv6Network("2a00:1450:2::/64"),
            ipaddress.IPv6Network("2a00:1451::/32"),
            ipaddress.IPv6Network("2a00:1452::/48"),
        ]
        # Cap at 2 should retain /32 and /48 (broadest prefixes)
        out = build_top100k_v6(nets, cap=2)
        self.assertEqual(
            out,
            [
                ipaddress.IPv6Network("2a00:1451::/32"),
                ipaddress.IPv6Network("2a00:1452::/48"),
            ],
        )
        # Larger cap returns all collapsed
        self.assertEqual(len(build_top100k_v6(nets, cap=10)), 4)


class TestSourceOverlap(unittest.TestCase):
    def test_single_source_all_unique(self) -> None:
        from lib.iputils import SourceStatus, annotate_source_overlap

        st = [SourceStatus(name="OnlyFeed", url="https://example.com", ok=True, raw_entries=3)]
        nets = [
            ipaddress.IPv4Network("198.51.100.1/32"),
            ipaddress.IPv4Network("198.51.100.2/32"),
            ipaddress.IPv4Network("198.51.100.2/32"),  # duplicate inside same feed
        ]
        annotate_source_overlap(st, {"OnlyFeed": nets})
        self.assertEqual(st[0].unique_entries, 2)
        self.assertEqual(st[0].shared_entries, 0)
        self.assertEqual(st[0].unique_ipv4, 2)
        self.assertIsNone(st[0].unique_ipv6)

    def test_ipv4_supernet_adjacent_and_three_way(self) -> None:
        from lib.iputils import compute_source_overlap

        per_source = {
            "A": [
                ipaddress.IPv4Network("198.51.100.0/24"),  # overlaps B (/32) and C (/24 boundary)
                ipaddress.IPv4Network("203.0.113.0/24"),   # adjacent to C's 203.0.114.0/24 -> unique
                ipaddress.IPv4Network("203.0.113.0/24"),   # duplicate within A
            ],
            "B": [
                ipaddress.IPv4Network("198.51.100.5/32"),  # inside A -> shared
                ipaddress.IPv4Network("192.0.2.1/32"),     # unique
            ],
            "C": [
                ipaddress.IPv4Network("198.51.100.0/25"),  # inside A -> shared
                ipaddress.IPv4Network("203.0.114.0/24"),   # adjacent to A -> unique
            ],
            "Empty": [],
        }
        res = compute_source_overlap(per_source)
        self.assertEqual(res["A"], (1, 1))
        self.assertEqual(res["B"], (1, 1))
        self.assertEqual(res["C"], (1, 1))
        self.assertEqual(res["Empty"], (0, 0))

    def test_ipv6_overlap_and_adjacent(self) -> None:
        from lib.iputils import SourceStatus, annotate_source_overlap, compute_source_overlap

        per_source = {
            "V6_A": [
                ipaddress.IPv6Network("2001:db8:1::/48"),
                ipaddress.IPv6Network("2001:db8:2::/64"),
            ],
            "V6_B": [
                ipaddress.IPv6Network("2001:db8:1::1/128"),  # inside V6_A /48 -> shared
                ipaddress.IPv6Network("2001:db8:2:1::/64"),  # adjacent -> unique
            ],
        }
        res = compute_source_overlap(per_source, is_v6=True)
        self.assertEqual(res["V6_A"], (1, 1))
        self.assertEqual(res["V6_B"], (1, 1))

        s_a = SourceStatus(name="V6_A", url="https://a", ok=True, raw_entries=2)
        s_b = SourceStatus(name="V6_B", url="https://b", ok=True, raw_entries=2)
        annotate_source_overlap([s_a, s_b], per_source, is_v6=True)
        self.assertIsNone(s_a.unique_ipv4)
        self.assertEqual(int(s_a.unique_ipv6), (2**80) + (2**64))
        self.assertEqual(int(s_b.unique_ipv6), 1 + (2**64))

    def test_annotate_skips_failed_and_unrelated_statuses(self) -> None:
        from lib.iputils import SourceStatus, annotate_source_overlap

        s_ok = SourceStatus(name="A", url="https://a", ok=True, raw_entries=1)
        s_fail = SourceStatus(name="B", url="https://b", ok=False, error="timeout")
        s_other = SourceStatus(name="OtherList", url="https://o", ok=True, raw_entries=5)
        annotate_source_overlap(
            [s_ok, s_fail, s_other],
            {
                "A": [
                    ipaddress.IPv4Network("198.51.100.0/24"),
                    ipaddress.IPv4Network("198.51.100.42/32"),  # inside /24 -> collapsed IP count = 256
                ]
            },
        )
        self.assertEqual((s_ok.unique_entries, s_ok.shared_entries), (2, 0))
        self.assertEqual(s_ok.unique_ipv4, 256)
        self.assertIsNone(s_fail.unique_entries)
        self.assertIsNone(s_fail.shared_entries)
        self.assertIsNone(s_fail.unique_ipv4)
        self.assertIsNone(s_other.unique_entries)
        self.assertIsNone(s_other.shared_entries)
        self.assertIsNone(s_other.unique_ipv4)

    def test_annotate_int_source_overlap(self) -> None:
        from lib.iputils import SourceStatus, annotate_int_source_overlap

        s1 = SourceStatus(name="S1", url="https://s1", ok=True, raw_entries=3)
        s2 = SourceStatus(name="S2", url="https://s2", ok=True, raw_entries=2)
        s3 = SourceStatus(name="S3", url="https://s3", ok=True, raw_entries=1)
        a, b, c, d = (
            int(ipaddress.IPv4Address("198.51.100.1")),
            int(ipaddress.IPv4Address("198.51.100.2")),
            int(ipaddress.IPv4Address("198.51.100.3")),
            int(ipaddress.IPv4Address("198.51.100.4")),
        )
        annotate_int_source_overlap(
            [s1, s2, s3],
            {"S1": {a, b, c}, "S2": {b, d}, "S3": {c}},
        )
        self.assertEqual((s1.unique_entries, s1.shared_entries, s1.unique_ipv4), (1, 2, 3))
        self.assertEqual((s2.unique_entries, s2.shared_entries, s2.unique_ipv4), (1, 1, 2))
        self.assertEqual((s3.unique_entries, s3.shared_entries, s3.unique_ipv4), (0, 1, 1))

        # Single source -> 0 shared
        s_solo = SourceStatus(name="Solo", url="https://solo", ok=True, raw_entries=2)
        annotate_int_source_overlap([s_solo], {"Solo": {a, b}})
        self.assertEqual((s_solo.unique_entries, s_solo.shared_entries, s_solo.unique_ipv4), (2, 0, 2))


class TestNewUpstreamParsers(unittest.TestCase):
    def test_azure_service_tags_url_and_parse(self) -> None:
        from lib.iputils import extract_azure_service_tags_url, parse_azure_service_tags

        html = '<a href="https://download.microsoft.com/download/7/1/d/abc/ServiceTags_Public_20261214.json">dl</a>'
        self.assertEqual(
            extract_azure_service_tags_url(html),
            "https://download.microsoft.com/download/7/1/d/abc/ServiceTags_Public_20261214.json",
        )
        with self.assertRaises(RuntimeError):
            extract_azure_service_tags_url("<html>no link</html>")

        data = {
            "values": [
                {"properties": {"addressPrefixes": ["20.0.0.0/16", "20.0.0.0/16", "2603:1000::/48", "bad"]}},
                {"properties": {"addressPrefixes": ["40.0.0.0/24", "2603:1000::/48"]}},
                {},
            ]
        }
        v4, v6 = parse_azure_service_tags(data)
        self.assertEqual([str(n) for n in v4], ["20.0.0.0/16", "40.0.0.0/24"])
        self.assertEqual([str(n) for n in v6], ["2603:1000::/48"])

    def test_onionoo_v6_exit_parser(self) -> None:
        import build_ipv6_lists

        data = {
            "relays": [
                {"r": True, "a": ["204.8.96.141", "[2620:7:6003::141]", "[2620:7:6003::141]"]},
                {"r": False, "a": ["[2001:db8::99]"]},  # not running -> skipped
                {"r": True, "a": ["185.220.101.33", "2a0b:f4c2:2::33"]},
            ]
        }
        res = build_ipv6_lists.parse_onionoo_v6_exits(data)
        self.assertEqual([str(n) for n in res], ["2620:7:6003::141/128", "2a0b:f4c2:2::33/128"])

    def test_claude_sail_v4_parser(self) -> None:
        import build_threat_and_bot_lists

        toml_sample = """
[[prefix_sets]]
name = "agentic-browser-use"
ipv4_prefixes = ["160.79.104.0/23", "160.79.104.0/23", "2607:6bc0::/48", "not-a-cidr"]

[[prefix_sets]]
name = "crawling"
ipv4_prefixes = ["160.79.104.0/23", "160.79.106.0/24"]

[[prefix_sets]]
name = "empty-set"
"""
        res = build_threat_and_bot_lists.parse_claude_sail_v4(toml_sample)
        self.assertEqual([str(n) for n in res], ["160.79.104.0/23", "160.79.106.0/24"])

    def test_turris_sentinel_csv_v6_parse(self) -> None:
        from lib.iputils import parse_v6

        csv_sample = "# Turris Sentinel greylist\r\nAddress,Tags\r\n198.51.100.1,ssh\r\n2001:db8::1,ssh|http\r\n2001:db8:1::/48,telnet\r\n"
        res = parse_v6(csv_sample, sep=",")
        self.assertEqual([str(n) for n in res], ["2001:db8::1/128", "2001:db8:1::/48"])

    def test_cloudflare_warp_carveout_v4_and_v6(self) -> None:
        import build_ipv6_lists
        import build_special_lists

        geofeed_v4 = [
            ipaddress.IPv4Network("104.28.0.0/24"),   # Apple Private Relay -> excluded
            ipaddress.IPv4Network("104.29.0.0/24"),   # WARP -> kept
            ipaddress.IPv4Network("104.16.0.0/24"),   # CF CDN -> excluded
            ipaddress.IPv4Network("198.51.100.0/24"), # bogon -> excluded
            ipaddress.IPv4Network("198.18.0.0/24"),   # bogon -> excluded
            ipaddress.IPv4Network("8.45.0.0/24"),     # never_block test -> excluded
        ]
        res_v4 = build_special_lists.carve_cloudflare_warp_v4(
            geofeed_v4,
            [ipaddress.IPv4Network("104.16.0.0/13")],
            [ipaddress.IPv4Network("104.28.0.0/24")],
            [ipaddress.IPv4Network("8.45.0.0/24")],
        )
        self.assertEqual([str(n) for n in res_v4], ["104.29.0.0/24"])

        geofeed_v6 = [
            ipaddress.IPv6Network("2a09:bac0::/48"),  # Apple Private Relay -> excluded
            ipaddress.IPv6Network("2a09:bac1::/48"),  # WARP -> kept
            ipaddress.IPv6Network("2606:4700::/48"),  # CF CDN -> excluded
            ipaddress.IPv6Network("2001:db8::/48"),   # bogon -> excluded
        ]
        res_v6 = build_ipv6_lists.carve_cloudflare_warp_v6(
            geofeed_v6,
            [ipaddress.IPv6Network("2606:4700::/32")],
            [ipaddress.IPv6Network("2a09:bac0::/48")],
            [],
        )
        self.assertEqual([str(n) for n in res_v6], ["2a09:bac1::/48"])

    def test_is_collapsed_sorted_and_range_overlap_equivalence(self) -> None:
        from lib.iputils import collapse_nets_v6, is_collapsed_sorted, is_collapsed_sorted_v6, overlap_count, overlap_count_v6
        from lib.scorecard import _build_iv_arrays, _range_overlap_count

        # Adjacent non-aligned /24s (cannot merge) -> collapsed
        self.assertTrue(is_collapsed_sorted([
            ipaddress.IPv4Network("198.51.101.0/24"),
            ipaddress.IPv4Network("198.51.102.0/24"),
        ]))
        # Adjacent aligned /24 siblings (merge into /23) -> NOT collapsed
        self.assertFalse(is_collapsed_sorted([
            ipaddress.IPv4Network("198.51.100.0/24"),
            ipaddress.IPv4Network("198.51.101.0/24"),
        ]))
        # Overlapping -> NOT collapsed
        self.assertFalse(is_collapsed_sorted([
            ipaddress.IPv4Network("198.51.100.0/24"),
            ipaddress.IPv4Network("198.51.100.128/25"),
        ]))
        # IPv6 sibling pair -> NOT collapsed
        self.assertFalse(is_collapsed_sorted_v6([
            ipaddress.IPv6Network("2001:db8:0::/48"),
            ipaddress.IPv6Network("2001:db8:1::/48"),
        ]))
        self.assertTrue(is_collapsed_sorted_v6([
            ipaddress.IPv6Network("2001:db8:1::/48"),
            ipaddress.IPv6Network("2001:db8:2::/48"),
        ]))

        # _range_overlap_count matches overlap_count across partial, multi-span, and disjoint queries
        excl4 = collapse_nets([
            ipaddress.IPv4Network("45.33.0.0/24"),
            ipaddress.IPv4Network("45.33.2.0/24"),
            ipaddress.IPv4Network("45.33.4.0/23"),
        ])
        s4, e4 = _build_iv_arrays(excl4)
        for q in (
            ipaddress.IPv4Network("45.33.0.0/21"),
            ipaddress.IPv4Network("45.33.1.0/24"),
            ipaddress.IPv4Network("45.33.2.128/25"),
            ipaddress.IPv4Network("1.1.1.0/24"),
        ):
            self.assertEqual(
                _range_overlap_count(int(q.network_address), int(q.broadcast_address), s4, e4),
                overlap_count([q], excl4),
            )

        excl6 = collapse_nets_v6([
            ipaddress.IPv6Network("2606:2800:1::/48"),
            ipaddress.IPv6Network("2606:2800:3::/48"),
        ])
        s6, e6 = _build_iv_arrays(excl6)
        for q6 in (
            ipaddress.IPv6Network("2606:2800::/46"),
            ipaddress.IPv6Network("2606:2800:2::/48"),
            ipaddress.IPv6Network("2606:2800:1:1::/64"),
        ):
            self.assertEqual(
                _range_overlap_count(int(q6.network_address), int(q6.broadcast_address), s6, e6),
                overlap_count_v6([q6], excl6),
            )


if __name__ == "__main__":
    unittest.main()
