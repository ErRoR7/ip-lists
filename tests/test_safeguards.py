#!/usr/bin/env python3
"""Poisoned-input chaos tests and safeguard verification for ErRoR7/ip-lists."""

from __future__ import annotations

import ipaddress
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import analyze_all_lists as aal
import analyze_residential_proxies as arp
import build_threat_and_bot_lists as bt
from lib.iputils import IntervalIndex, atomic_write_list, parse_doh_answers
from lib.scorecard import (
    MAX_EXTERNAL_RECALL_HISTORY,
    _next_external_recall_history,
    _parse_external_ipv4_lines,
    _parse_sans_isc_ips,
    detect_external_recall_regressions,
    evaluate_external_recall_feed,
    run_external_recall_benchmarks,
)
from validate_and_score import (
    MAX_VPN_RECALL_HISTORY,
    STALE_RUN_THRESHOLD,
    _next_vpn_recall_history,
    annotate_source_anomalies,
    check_tier1_block_prefixes,
    check_tier1_block_prefixes_v6,
    compute_blast_radius,
    detect_vpn_regressions,
    effective_delta_thresholds,
    validate_single_list,
    validate_single_list_v6,
)


class TestPoisonedInputSafeguards(unittest.TestCase):
    def test_single_poisoned_slash14_trips_ip_spike_breaker_even_with_one_extra_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prev_p = os.path.join(tmp, "prev.txt")
            new_p = os.path.join(tmp, "new.txt")
            # 500 non-adjacent /32s (~500 IPs) in previous file
            prev_nets = [ipaddress.IPv4Network(f"45.33.{i // 64}.{(i % 64) * 2}/32") for i in range(500)]
            atomic_write_list(prev_p, prev_nets)
            # Add ONLY 1 entry (500 -> 501, +0.2% entries!) that covers 4,096 IPs (/20) -> 9x IP spike!
            poisoned_nets = prev_nets + [ipaddress.IPv4Network("45.40.0.0/20")]
            atomic_write_list(new_p, poisoned_nets)

            ok, errors, _, _ = validate_single_list(
                name="malware_threats_ipv4",
                path=new_p,
                prev_path=prev_p,
                never_block=[],
                check_delta=True,
            )
            self.assertFalse(ok)
            self.assertTrue(any("unique IPs spiked" in e for e in errors), errors)

    def test_broad_slash8_and_bogon_rejected_on_malware_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "malware_threats_ipv4.txt")
            nets = [
                ipaddress.IPv4Network("10.0.0.0/8"),
                ipaddress.IPv4Network("45.0.0.0/8"),
            ]
            atomic_write_list(p, nets)
            ok, errors, _, _ = validate_single_list(
                name="malware_threats_ipv4",
                path=p,
                prev_path=None,
                never_block=[],
                check_delta=False,
            )
            self.assertFalse(ok)
            self.assertTrue(any("bogon" in e for e in errors), errors)
            self.assertTrue(any("overly broad" in e for e in errors), errors)

    def test_tier1_broad_prefix_guard_catches_slash22_inside_tier1(self) -> None:
        loaded = {
            "dc_tier1_high_credibility": [ipaddress.IPv4Network("104.16.0.0/13")],
            "malware_threats_ipv4": [
                ipaddress.IPv4Network("104.16.1.1/32"),   # allowed single /32
                ipaddress.IPv4Network("104.16.8.0/22"),   # broad </24 -> MUST TRIP
            ],
        }
        hits = check_tier1_block_prefixes(loaded)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["list"], "malware_threats_ipv4")
        self.assertEqual(hits[0]["cidr"], "104.16.8.0/22")
        self.assertEqual(hits[0]["overlap_ips"], 1024)
        from lib.scorecard import summarize_tier1_guard
        summary = summarize_tier1_guard(loaded, {}, hits)
        self.assertEqual(summary["tier1_ipv4_cidrs"], 1)
        self.assertEqual(summary["ipv4_threshold"], 24)
        self.assertEqual(summary["ipv6_threshold"], 48)
        self.assertEqual(len(summary["lists"]), 1)
        self.assertEqual(summary["lists"][0]["total_cidrs"], 2)
        self.assertEqual(summary["lists"][0]["broad_cidrs"], 1)
        self.assertEqual(summary["lists"][0]["hits"], 1)

    def test_blast_radius_reports_overlap_and_top_asns(self) -> None:
        loaded = {
            "dc_tier1_high_credibility": [ipaddress.IPv4Network("104.16.0.0/24")],
            "malware_threats_ipv4": [ipaddress.IPv4Network("104.16.0.5/32"), ipaddress.IPv4Network("45.33.32.1/32")],
        }
        meta = {
            "malware_threats_ipv4": {
                "entries": 2,
                "unique_ipv4": 2,
                "pct_ipv4": 0.0001,
                "broadest_cidr": "/32",
                "enrichment": {"top_asns": [{"asn": 63949, "org": "Linode", "pct": 50.0}]},
            }
        }
        br = compute_blast_radius(loaded, meta, [])
        self.assertEqual(len(br), 1)
        self.assertEqual(br[0]["tier1_overlap_ips"], 1)
        self.assertEqual(br[0]["tier1_broad_hits"], 0)
        self.assertEqual(br[0]["top_asns"][0]["asn"], 63949)

    def test_source_anomaly_spike_and_stale_detection(self) -> None:
        prev = {
            "sources": [
                {"name": "CINS_Army", "raw_entries": 1000, "raw_history": [1000, 1020, 990, 1010, 1005], "unchanged_runs": 0},
                {"name": "Blocklist.de", "raw_entries": 5000, "last_raw_entries": 5000, "raw_history": [5000] * 6, "unchanged_runs": STALE_RUN_THRESHOLD - 1},
            ]
        }
        cur = [
            {"name": "CINS_Army", "ok": True, "raw_entries": 4500},
            {"name": "Blocklist.de", "ok": True, "raw_entries": 5000},
        ]
        anomalies = annotate_source_anomalies(cur, prev, promote=True)
        kinds = {(a["source"], a["kind"]) for a in anomalies}
        self.assertIn(("CINS_Army", "spike"), kinds)
        self.assertIn(("Blocklist.de", "stale"), kinds)

    def test_malware_consensus_exact_interval_sweep(self) -> None:
        per_source = {
            "feed_a": [
                ipaddress.IPv4Network("45.33.10.0/24"),
                ipaddress.IPv4Network("45.33.10.0/25"),  # duplicate within same source -> must NOT count twice
                ipaddress.IPv4Network("45.33.20.1/32"),
            ],
            "feed_b": [
                ipaddress.IPv4Network("45.33.10.128/25"),
                ipaddress.IPv4Network("45.33.30.1/32"),
            ],
        }
        res = bt.build_malware_consensus(per_source, [], min_sources=2)
        self.assertEqual([str(n) for n in res], ["45.33.10.128/25"])

    def test_promotion_keeps_previous_file_when_staging_is_poisoned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target_dir = os.path.join(tmp, "target")
            staging_dir = os.path.join(tmp, "staging")
            os.makedirs(target_dir)
            os.makedirs(staging_dir)
            good_nets = [ipaddress.IPv4Network(f"45.33.{i // 64}.{(i % 64) * 2}/32") for i in range(600)]
            atomic_write_list(os.path.join(target_dir, "malware_threats_ipv4.txt"), good_nets)
            # Poisoned staging file with bogon + /8
            atomic_write_list(
                os.path.join(staging_dir, "malware_threats_ipv4.txt"),
                [ipaddress.IPv4Network("10.0.0.1/32"), ipaddress.IPv4Network("45.0.0.0/8")],
            )
            ok, errors, _, _ = validate_single_list(
                name="malware_threats_ipv4",
                path=os.path.join(staging_dir, "malware_threats_ipv4.txt"),
                prev_path=os.path.join(target_dir, "malware_threats_ipv4.txt"),
                never_block=[],
                check_delta=True,
            )
            self.assertFalse(ok)
            self.assertTrue(errors)
            # Verify target was untouched (same pattern used by main() promote loop)
            with open(os.path.join(target_dir, "malware_threats_ipv4.txt"), encoding="utf-8") as f:
                kept = [l.strip() for l in f if l.strip()]
            self.assertEqual(len(kept), 600)

    def test_ipv6_never_block_and_tier1_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "malware_threats_ipv6.txt")
            atomic_write_list(p, [ipaddress.IPv6Network("2606:4700:4700::1111/128")])
            ok, errors, meta, _ = validate_single_list_v6(
                name="malware_threats_ipv6",
                path=p,
                prev_path=None,
                check_delta=False,
                never_block_v6=[ipaddress.IPv6Network("2606:4700:4700::1111/128")],
            )
            self.assertFalse(ok)
            self.assertTrue(any("IPv6 never_block overlap" in e for e in errors), errors)
            self.assertEqual(meta["never_block_overlap"], 1)

        loaded_v6 = {
            "dc_tier1_high_credibility_ipv6": [ipaddress.IPv6Network("2606:4700::/32")],
            "malware_threats_ipv6": [
                ipaddress.IPv6Network("2606:4700:1::1/128"),  # allowed single /128
                ipaddress.IPv6Network("2606:4700:2::/47"),    # broader than /48 -> MUST TRIP
            ],
        }
        hits = check_tier1_block_prefixes_v6(loaded_v6)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["family"], "ipv6")
        self.assertEqual(hits[0]["cidr"], "2606:4700:2::/47")

    def test_vpn_recall_history_tracking(self) -> None:
        probes = {
            "ultimate_vpn_ipv4": {
                "Mullvad": {"hits": 8, "resolved": 8},
                "Hide.me": {"hits": 3, "resolved": 8},
            },
            "ultimate_vpn_ipv6": {
                "Mullvad": {"hits": 10, "resolved": 10},
            },
        }
        # First promote+live run appends point 1
        hist = _next_vpn_recall_history({}, probes, "2026-12-23 19:00 UTC", record=True)
        self.assertEqual(len(hist), 1)
        self.assertEqual(
            hist[0]["ipv4"],
            {
                "hits": 11,
                "resolved": 16,
                "recall_pct": 68.8,
                "providers": 2,
                "by_provider": {
                    "Hide.me": {"hits": 3, "resolved": 8, "recall_pct": 37.5},
                    "Mullvad": {"hits": 8, "resolved": 8, "recall_pct": 100.0},
                },
            },
        )
        self.assertEqual(
            hist[0]["ipv6"],
            {
                "hits": 10,
                "resolved": 10,
                "recall_pct": 100.0,
                "providers": 1,
                "by_provider": {
                    "Mullvad": {"hits": 10, "resolved": 10, "recall_pct": 100.0},
                },
            },
        )

        # Non-promote / validation run carries forward untouched
        carried = _next_vpn_recall_history({"vpn_recall": hist}, probes, "2026-12-23 19:05 UTC", record=False)
        self.assertEqual(carried, hist)

        # Same run_utc overwrites instead of duplicating
        updated = _next_vpn_recall_history(
            {"vpn_recall": hist},
            {"ultimate_vpn_ipv4": {"Mullvad": {"hits": 7, "resolved": 8}}},
            "2026-12-23 19:00 UTC",
            record=True,
        )
        self.assertEqual(len(updated), 1)
        self.assertEqual(updated[0]["ipv4"]["recall_pct"], 87.5)
        self.assertNotIn("ipv6", updated[0])

        # Capped at MAX_VPN_RECALL_HISTORY
        long_prev = {"vpn_recall": [{"run_utc": f"t-{i}"} for i in range(MAX_VPN_RECALL_HISTORY + 5)]}
        capped = _next_vpn_recall_history(long_prev, probes, "2026-12-23 22:00 UTC", record=True)
        self.assertEqual(len(capped), MAX_VPN_RECALL_HISTORY)
        self.assertEqual(capped[-1]["run_utc"], "2026-12-23 22:00 UTC")

    def test_doh_parser_and_vpn_regression_alerts(self) -> None:
        payload = {"Answer": [{"type": 1, "data": "45.86.211.76"}, {"type": 5, "data": "alias.example."}, {"type": 28, "data": "2a0b:21c0::1"}]}
        self.assertEqual(parse_doh_answers(payload, 1), ["45.86.211.76"])
        self.assertEqual(parse_doh_answers(payload, 28), ["2a0b:21c0::1"])

        prev = [{
            "run_utc": "2026-12-23 16:00 UTC",
            "ipv4": {"by_provider": {"Hide.me": {"recall_pct": 80.0}, "Mullvad": {"recall_pct": 100.0}}},
        }]
        cur = {
            "ultimate_vpn_ipv4": {
                "Hide.me": {"hits": 3, "resolved": 8},   # 37.5% -> below 50% AND dropped 42.5 pts
                "Mullvad": {"hits": 8, "resolved": 8},   # 100% -> clean
            }
        }
        alerts = detect_vpn_regressions(cur, prev)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["provider"], "Hide.me")
        self.assertEqual(len(alerts[0]["reasons"]), 2)

    def test_residential_asn_classification_and_cohort_churn(self) -> None:
        self.assertEqual(arp.classify_asn_org("T-Mobile USA, Inc."), "mobile")
        self.assertEqual(arp.classify_asn_org("Hetzner Online GmbH"), "hosting")
        self.assertEqual(arp.classify_asn_org("Comcast Cable Communications, LLC"), "broadband_isp")
        self.assertEqual(arp.classify_asn_org("National Academic Network"), "edu_gov_enterprise")
        self.assertEqual(arp.classify_asn_org(""), "unmatched")

        with tempfile.TemporaryDirectory() as tmp:
            cp = os.path.join(tmp, "cohort.json")
            # Build enough /32s to guarantee cohort hits
            day1 = [ipaddress.IPv4Network(f"198.51.{i // 256}.{i % 256}/32") for i in range(600)]
            c1 = arp.update_cohort_and_compute_churn(cp, day1, "2026-12-20 12:00 UTC")
            self.assertGreater(c1["cohort_sample_size"], 0)
            # Keep only first half on day 2 -> ~50% 1-day retention
            day2 = day1[:300]
            c2 = arp.update_cohort_and_compute_churn(cp, day2, "2026-12-21 12:00 UTC")
            h1 = next(h for h in c2["horizons"] if h["days"] == 1)
            self.assertTrue(h1["available"])
            self.assertIsNotNone(h1["retention_pct"])
            self.assertLess(h1["retention_pct"], 100.0)

    def test_all_lists_analyzer_v4_and_v6(self) -> None:
        self.assertEqual(aal._cohort_threshold_for_size(200), 65536)
        self.assertLess(aal._cohort_threshold_for_size(10000), 65536)

        v4_map = {
            "list_a": [ipaddress.IPv4Network(f"198.51.10.{i}/32") for i in range(25)],
            "list_b": [ipaddress.IPv4Network("198.51.10.0/28")],
        }
        ch4, an4 = aal._analyze_v4_list("list_a", v4_map["list_a"], v4_map, None, {}, "2026-12-23 20:00 UTC", {"added_entries": 2})
        self.assertEqual(an4["density"]["dense_24_count"], 1)
        self.assertEqual(an4["cross_list_overlap"][0]["list"], "list_b")
        self.assertEqual(an4["cross_list_overlap"][0]["overlap_ips"], 16)
        self.assertEqual(ch4["unit"], "IPs")

        v6_map = {
            "v6_a": [ipaddress.IPv6Network("2001:db8:1::1/128"), ipaddress.IPv6Network("2001:db8:1::2/128")],
            "v6_b": [ipaddress.IPv6Network("2001:db8:1::/48")],
        }
        v6_idx = {k: aal.IntervalIndexV6(v) for k, v in v6_map.items()}
        ch6, an6 = aal._analyze_v6_list("v6_a", v6_map["v6_a"], v6_idx, None, {}, "2026-12-23 20:00 UTC", {})
        self.assertEqual(an6["density"]["unique_48s"], 1)
        self.assertEqual(an6["cross_list_overlap"][0]["overlap_entries"], 2)
        self.assertEqual(ch6["unit"], "CIDRs")

    def test_size_aware_and_consolidation_breakers(self) -> None:
        # Size-aware scaling widens ratios for small lists, keeps large lists tight.
        d_small, s_small, min_v4 = effective_delta_thresholds(20, {"max_drop_ratio": 0.50, "max_spike_ratio": 3.0})
        d_mid, s_mid, _ = effective_delta_thresholds(100, {"max_drop_ratio": 0.50, "max_spike_ratio": 3.0})
        d_big, s_big, _ = effective_delta_thresholds(1000, {"max_drop_ratio": 0.50, "max_spike_ratio": 3.0})
        self.assertEqual(min_v4, 25)
        self.assertGreater(d_small, d_mid)
        self.assertGreater(d_mid, d_big)
        self.assertEqual((d_big, s_big), (0.50, 3.0))
        self.assertGreater(s_small, s_mid)

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Small IPv4 list (30 -> 10, delta=20 < 25 floor) does NOT trip.
            p_prev = os.path.join(tmp, "prev_s.txt")
            p_new = os.path.join(tmp, "new_s.txt")
            s30 = [ipaddress.IPv4Network(f"198.51.10.{i * 2}/32") for i in range(30)]
            atomic_write_list(p_prev, s30)
            atomic_write_list(p_new, s30[:10])
            ok, errs, _, _ = validate_single_list("ai_bots_ipv4", p_new, p_prev, [], check_delta=True)
            self.assertTrue(ok, errs)

            # 2. Pure CIDR consolidation (512 non-collapsed-looking? Use 512 /32s + 1 /16 -> 1 /23 + 1 /16, <2% IP change)
            c_prev = os.path.join(tmp, "c_prev.txt")
            c_new = os.path.join(tmp, "c_new.txt")
            # 300 odd /32s (300 IPs) + 198.51.128.0/17 (32,768 IPs) -> 301 entries, 33,068 IPs
            base_nets = [ipaddress.IPv4Network(f"198.51.{i // 128}.{(i % 128) * 2}/32") for i in range(300)] + [ipaddress.IPv4Network("198.51.128.0/17")]
            # Drop 200 /32s (301 -> 101 entries = -66.4% entries!), but IPs only change 200/33,068 = 0.60% (<2%!)
            reduced_nets = [ipaddress.IPv4Network(f"198.51.{i // 128}.{(i % 128) * 2}/32") for i in range(100)] + [ipaddress.IPv4Network("198.51.128.0/17")]
            atomic_write_list(c_prev, base_nets)
            atomic_write_list(c_new, reduced_nets)

            # Without failed source -> tolerated as consolidation!
            ok_cons, errs_cons, _, _ = validate_single_list(
                "good_bots_ipv4", c_new, c_prev, [], check_delta=True, has_failed_source=False
            )
            self.assertTrue(ok_cons, errs_cons)

            # With failed source (e.g. DuckDuckBot timeout!) -> MUST still trip!
            ok_fail, errs_fail, _, _ = validate_single_list(
                "good_bots_ipv4", c_new, c_prev, [], check_delta=True, has_failed_source=True
            )
            self.assertFalse(ok_fail)
            self.assertTrue(any("entries dropped" in e for e in errs_fail), errs_fail)

            # 3. Tiny IPv6 list (18 -> 6, delta=12 < 15 floor) does NOT trip.
            v6_prev = os.path.join(tmp, "v6_prev.txt")
            v6_new = os.path.join(tmp, "v6_new.txt")
            v6_18 = [ipaddress.IPv6Network(f"2606:4700:{i * 2:x}::/48") for i in range(18)]
            atomic_write_list(v6_prev, v6_18)
            atomic_write_list(v6_new, v6_18[:6])
            ok_v6, errs_v6, _, _ = validate_single_list_v6("ai_bots_ipv6", v6_new, v6_prev, check_delta=True)
            self.assertTrue(ok_v6, errs_v6)

    def test_vpn_sticky_cache_intel_and_weekly_report(self) -> None:
        import json
        from datetime import date

        from generate_weekly_gap_report import build_report
        from lib.iputils import DOH_ENDPOINTS
        from lib.vpn_cache import classify_vpn_asn_org, update_rotating_source_cache

        self.assertGreaterEqual(len(DOH_ENDPOINTS), 4)
        self.assertEqual(classify_vpn_asn_org("31173 Services AB"), "dedicated_vpn")
        self.assertEqual(classify_vpn_asn_org("Datacamp Limited"), "shared_hosting")

        prior = {
            "Live_HideMe": {
                "121.127.44.40": {"first_seen": "2026-12-10", "last_seen": "2026-12-20", "hits": 3},
                "121.127.44.99": {"first_seen": "2026-12-01", "last_seen": "2026-12-02", "hits": 1},
            }
        }
        fresh = {
            "Live_HideMe": [ipaddress.IPv4Network("121.127.44.41/32")],
            "Live_NordVPN": [ipaddress.IPv4Network("185.200.1.1/32")],  # deterministic API -> ignored
        }
        updated, merged, stats = update_rotating_source_cache(
            prior, fresh, family="ipv4", today=date(2026, 12, 23), ttl_days=14
        )
        self.assertNotIn("Live_NordVPN", updated)
        self.assertIn("121.127.44.40", updated["Live_HideMe"])  # retained (3d old)
        self.assertIn("121.127.44.41", updated["Live_HideMe"])  # fresh
        self.assertNotIn("121.127.44.99", updated["Live_HideMe"])  # expired (21d old)
        self.assertEqual(stats["Live_HideMe"]["fresh"], 1)
        self.assertEqual(stats["Live_HideMe"]["cached_retained"], 1)
        self.assertEqual(stats["Live_HideMe"]["expired"], 1)
        self.assertEqual(len(merged["Live_HideMe"]), 2)

        # Weekly gap report runs read-only on minimal JSON inputs
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "manifest.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "updated_utc": "2026-12-23 20:00 UTC",
                        "scorecard": {
                            "overblock_fps": 0,
                            "overblock_checks": 100,
                            "dead_probes": [],
                            "vpn_regression_alerts": [],
                            "live_dns_probes": {
                                "ultimate_vpn_ipv4": {
                                    "Hide.me": {"hits": 4, "resolved": 8, "recall_pct": 50.0}
                                }
                            },
                        },
                        "sources": [],
                        "source_anomalies": [],
                    },
                    f,
                )
            md = build_report(tmp)
            self.assertIn("Weekly Gap & Feed Health Brief", md)
            self.assertIn("Hide.me", md)
            self.assertIn("4/8 (50.0%)", md)

        from build_vpn_intelligence import _merge_iv, _subtract_nets_by_iv

        excl = _merge_iv([(int(ipaddress.IPv4Address("198.51.100.10")), int(ipaddress.IPv4Address("198.51.100.12")))])
        rem = _subtract_nets_by_iv([ipaddress.IPv4Network("198.51.100.0/24")], excl)
        self.assertEqual(sum(n.num_addresses for n in rem), 253)
        self.assertFalse(any(ipaddress.IPv4Address("198.51.100.11") in n for n in rem))


class TestExternalRecallBenchmarks(unittest.TestCase):
    def test_parsers_filter_bogons_and_dedupe(self) -> None:
        sans = _parse_sans_isc_ips(
            '[{"ip":"45.33.32.156"},{"ip":"45.33.32.156"},{"ip":"10.0.0.1"},{"ip":"2001:db8::1"},{"ip":"bad"}]'
        )
        self.assertEqual(sans, [int(ipaddress.IPv4Address("45.33.32.156"))])

        plain = _parse_external_ipv4_lines("# comment\n; skip\n1.2.3.4\n1.2.3.4\n192.168.1.1\n5.6.7.8\n")
        self.assertEqual(plain, [int(ipaddress.IPv4Address("1.2.3.4")), int(ipaddress.IPv4Address("5.6.7.8"))])

        csv_ips = _parse_external_ipv4_lines("#ip,ioc\n8.8.4.4,CobaltStrike\n0.0.0.2,Bad\n9.9.9.10,CS\n", csv_first_col=True)
        self.assertEqual(csv_ips, [int(ipaddress.IPv4Address("8.8.4.4")), int(ipaddress.IPv4Address("9.9.9.10"))])

    def test_evaluate_runner_alerts_and_history(self) -> None:
        from datetime import datetime, timezone

        indices = {
            "malware_threats_ipv4": IntervalIndex([ipaddress.IPv4Network("45.33.32.1/32")]),
            "residential_proxies_ipv4": IntervalIndex([ipaddress.IPv4Network("45.33.32.2/32")]),
            "dc_tier2_medium_questionable": IntervalIndex([ipaddress.IPv4Network("45.33.32.3/32")]),
            "allow_trusted_all_ipv4": IntervalIndex([ipaddress.IPv4Network("45.33.32.4/32")]),
            "block_high_confidence_ipv4": IntervalIndex([ipaddress.IPv4Network("45.33.32.1/32")]),
        }
        # 5 IPs: .1 core/high_conf, .2 residential(any_block), .3 dc_tier2, .4 allow_excluded, .5 unlisted
        ips = [int(ipaddress.IPv4Address(f"45.33.32.{i}")) for i in range(1, 6)]
        res = evaluate_external_recall_feed(
            {"id": "sans_isc_top500", "label": "SANS ISC Top 500", "category": "Active Scanners", "role": "canary"},
            ips,
            indices,
            resolved_url="https://example.com/sans",
            checked_utc="2026-12-25 06:00 UTC",
        )
        self.assertEqual(res["total"], 5)
        self.assertEqual(res["allow_excluded"], 1)
        self.assertEqual(res["blockable"], 4)
        self.assertEqual(res["core_hits"], 1)
        self.assertEqual(res["core_pct"], 20.0)
        self.assertEqual(res["blockable_core_pct"], 25.0)
        self.assertEqual(res["any_block_hits"], 2)
        self.assertEqual(res["blockable_any_block_pct"], 50.0)
        self.assertEqual(res["dc_tier2_hits"], 1)
        self.assertEqual(res["unlisted"], 1)
        self.assertEqual(res["sample_unlisted"], ["45.33.32.5"])

        def fake_fetcher(url: str, timeout: int = 30) -> str:
            if "isc.sans.edu" in url:
                return '[{"ip":"45.33.32.1"},{"ip":"45.33.32.4"}]'
            if "borestad" in url:
                raise RuntimeError("HTTP 429")
            return "#ip,ioc\n45.33.32.5,CS\n"

        out = run_external_recall_benchmarks(
            indices,
            now_dt=datetime(2026, 12, 25, 6, 0, tzinfo=timezone.utc),
            fetcher=fake_fetcher,
        )
        self.assertTrue(out["sans_isc_top500"]["ok"])
        self.assertEqual(out["sans_isc_top500"]["blockable_core_pct"], 100.0)
        self.assertFalse(out["abuseipdb_s100_1d"]["ok"])
        self.assertTrue(out["c2intelfeeds_30d"]["ok"])
        self.assertEqual(out["c2intelfeeds_30d"]["blockable_core_pct"], 0.0)

        # Informational C2 feed at 0% must NEVER trigger an alert; canary drop triggers alert.
        prev_runs = [{"run_utc": "2026-12-24 06:00 UTC", "feeds": {"sans_isc_top500": {"blockable_core_pct": 95.0}}}]
        out_drop = dict(out)
        out_drop["sans_isc_top500"] = dict(out["sans_isc_top500"], blockable_core_pct=80.0)
        alerts = detect_external_recall_regressions(out_drop, prev_runs)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["id"], "sans_isc_top500")

        hist = _next_external_recall_history({}, out, "2026-12-25 06:00 UTC", record=True)
        self.assertEqual(len(hist), 1)
        self.assertIn("sans_isc_top500", hist[0]["feeds"])
        self.assertNotIn("abuseipdb_s100_1d", hist[0]["feeds"])
        carried = _next_external_recall_history({"external_recall": hist}, out, "2026-12-25 09:00 UTC", record=False)
        self.assertEqual(len(carried), 1)
        long_prev = {"external_recall": [{"run_utc": f"t-{i}", "feeds": {}} for i in range(MAX_EXTERNAL_RECALL_HISTORY + 5)]}
        capped = _next_external_recall_history(long_prev, out, "2026-12-25 12:00 UTC", record=True)
        self.assertEqual(len(capped), MAX_EXTERNAL_RECALL_HISTORY)

    def test_gluetun_rotating_dns_sources(self) -> None:
        from build_ultimate_vpn_list import GLUETUN_LIVE_DNS_SPECS, LIVE_PROVIDER_NAMES, extract_gluetun_hosts
        from lib.vpn_cache import ROTATING_DNS_SOURCES_V4, SOURCE_CONFIDENCE_TIERS

        sample = {
            "servers": [
                {"hostname": "87-1-ca.cg-dialup.net."},
                {"hostname": "87-1-ca.cg-dialup.net"},
                {"hostname": "1.2.3.4"},
                {"hostname": "localhost"},
                {"hostname": "87-1-de.cg-dialup.net"},
            ]
        }
        self.assertEqual(extract_gluetun_hosts(sample), ["87-1-ca.cg-dialup.net", "87-1-de.cg-dialup.net"])
        for _fname, src_name, _url in GLUETUN_LIVE_DNS_SPECS:
            self.assertIn(src_name, ROTATING_DNS_SOURCES_V4)
            self.assertIn(src_name, LIVE_PROVIDER_NAMES)
            self.assertEqual(SOURCE_CONFIDENCE_TIERS.get(src_name), "tier_b_observed")

    def test_curated_live_new_export_feeds_ultimate_vpn(self) -> None:
        import json
        from build_vpn_intelligence import _build_exclusive_exports

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "ipv6"))
            # Joel Dec 31, 2026: .1 is in curated_live_new AND ultimate_vpn_ipv4
            # (already covered -> must NOT stay in curated_live_new_ipv4.txt)
            # .2 is in curated_live_new AND malware_threats_ipv4 (excluded)
            # .9 is truly net-new (only survivor)
            with open(os.path.join(tmp, "ultimate_vpn_ipv4.txt"), "w") as f:
                f.write("45.33.32.1\n")
            with open(os.path.join(tmp, "malware_threats_ipv4.txt"), "w") as f:
                f.write("45.33.32.2\n")
            with open(os.path.join(tmp, "vpn_tier_exclusive_v4.json"), "w") as f:
                json.dump(
                    {
                        "tier_a": [],
                        "tier_b": ["45.33.32.1/32"],
                        "curated_live_new": ["45.33.32.1/32", "45.33.32.2/32", "45.33.32.9/32"],
                    },
                    f,
                )
            exports = _build_exclusive_exports(tmp, tmp, {}, {}, {})
            by_key = {e["key"]: e for e in exports}
            self.assertEqual(by_key["curated_live_new_ipv4"]["entries"], 1)
            self.assertEqual(by_key["curated_live_new_ipv4"]["basis"], "net_new_feeds_ultimate_vpn")
            self.assertEqual(by_key["tier_b_exclusive_ipv4"]["entries"], 0)
            with open(os.path.join(tmp, "vpn_intel", "curated_live_new_ipv4.txt")) as f:
                self.assertEqual(f.read().strip(), "45.33.32.9")

    def test_probe_learned_loop_and_cache_cap(self) -> None:
        import json
        from unittest import mock
        from build_vpn_intelligence import _build_exclusive_exports
        from lib.vpn_cache import DEFAULT_MAX_PER_SOURCE, ROTATING_DNS_SOURCES_V4, ROTATING_DNS_SOURCES_V6
        from validate_and_score import run_scorecard

        self.assertGreaterEqual(DEFAULT_MAX_PER_SOURCE, 6000)
        self.assertIn("Probe_Learned", ROTATING_DNS_SOURCES_V4)
        self.assertIn("Probe_Learned_v6", ROTATING_DNS_SOURCES_V6)

        fake_ref = {
            "static_anchors": [],
            "static_anchors_v6": [],
            "live_dns_probes": {
                "ultimate_vpn_ipv4": {"Surfshark": ["ss.example.test"]},
            },
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(fake_ref, tf)
            tmp_ref = tf.name
        try:
            loaded_v4 = {
                "ultimate_vpn_ipv4": [ipaddress.IPv4Network("45.33.32.1/32")],
                "allow_trusted_all_ipv4": [ipaddress.IPv4Network("45.33.32.9/32")],
            }
            learned: dict = {}
            with mock.patch("validate_and_score.config_path", return_value=tmp_ref), \
                 mock.patch("validate_and_score.multi_resolve_host", return_value={"45.33.32.1", "45.33.32.2", "45.33.32.9", "10.0.0.5"}), \
                 mock.patch("validate_and_score.run_rotating_hostname_probes", return_value=({}, [], {})), \
                 mock.patch("validate_and_score.run_external_recall_benchmarks", return_value={}):
                sc = run_scorecard(loaded_v4, {}, live_probes=True, learned_out=learned)
        finally:
            os.unlink(tmp_ref)

        # Honest scoring: 1/4 hit, 3 missed; ONLY .2 passes hard exclusions and enters learned_out
        ss = sc["live_dns_probes"]["ultimate_vpn_ipv4"]["Surfshark"]
        self.assertEqual(ss["hits"], 1)
        self.assertEqual(ss["resolved"], 4)
        self.assertEqual(ss["missed_count"], 3)
        self.assertEqual(learned.get("ipv4"), ["45.33.32.2"])
        self.assertEqual(learned.get("seen_ipv4"), ["45.33.32.1", "45.33.32.2"])
        self.assertEqual(sc["probe_learned"]["ipv4_count"], 1)

        from datetime import date
        from build_vpn_intelligence import apply_probe_learned_to_cache

        cache = {
            "ipv4": {
                "Probe_Learned": {
                    "45.33.32.1": {"first_seen": "2026-12-10", "last_seen": "2026-12-12", "hits": 2},
                    "45.33.32.5": {"first_seen": "2026-12-10", "last_seen": "2026-12-12", "hits": 1},
                }
            },
            "ipv6": {
                "Probe_Learned_v6": {
                    "2606:2800:220:1::1": {"first_seen": "2026-12-10", "last_seen": "2026-12-12", "hits": 1},
                }
            },
        }
        stats = apply_probe_learned_to_cache(
            cache,
            {
                "ipv4": ["45.33.32.2"],
                "seen_ipv4": ["45.33.32.1", "45.33.32.2", "45.33.32.77"],
                "seen_ipv6": ["2606:2800:220:1::1", "2606:2800:220:1::99"],
            },
            today=date(2026, 12, 25),
        )
        pl4 = cache["ipv4"]["Probe_Learned"]
        pl6 = cache["ipv6"]["Probe_Learned_v6"]
        self.assertEqual(pl4["45.33.32.1"]["last_seen"], "2026-12-25")
        self.assertEqual(pl4["45.33.32.1"]["hits"], 3)
        self.assertEqual(pl4["45.33.32.5"]["last_seen"], "2026-12-12")
        self.assertIn("45.33.32.2", pl4)
        self.assertNotIn("45.33.32.77", pl4)
        self.assertEqual(pl6["2606:2800:220:1::1"]["last_seen"], "2026-12-25")
        self.assertNotIn("2606:2800:220:1::99", pl6)
        self.assertEqual(stats["new_v4_this_run"], 1)
        self.assertEqual(stats["refreshed_v4_this_run"], 1)
        self.assertEqual(stats["new_v6_this_run"], 0)
        self.assertEqual(stats["refreshed_v6_this_run"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "ipv6"))
            with open(os.path.join(tmp, "malware_threats_ipv4.txt"), "w") as f:
                f.write("45.33.32.3\n")
            with open(os.path.join(tmp, "dc_tier2_medium_questionable.txt"), "w") as f:
                f.write("45.33.32.4\n")
            with open(os.path.join(tmp, "dc_tier1_high_credibility.txt"), "w") as f:
                f.write("45.33.32.5\n")
            with open(os.path.join(tmp, "ultimate_vpn_ipv4.txt"), "w") as f:
                f.write("45.33.32.6\n")
            with open(os.path.join(tmp, "ipv6", "malware_threats_ipv6.txt"), "w") as f:
                f.write("2606:2800:220:1::3\n")
            with open(os.path.join(tmp, "ipv6", "dc_tier2_medium_questionable_ipv6.txt"), "w") as f:
                f.write("2606:2800:220:1::4\n")
            with open(os.path.join(tmp, "ipv6", "dc_tier1_high_credibility_ipv6.txt"), "w") as f:
                f.write("2606:2800:220:1::5\n")
            with open(os.path.join(tmp, "ipv6", "ultimate_vpn_ipv6.txt"), "w") as f:
                f.write("2606:2800:220:1::6\n")
            exports = _build_exclusive_exports(
                tmp,
                tmp,
                {},
                {},
                {},
                probe_learned_v4_nets=[
                    ipaddress.IPv4Network("45.33.32.2/32"),
                    ipaddress.IPv4Network("45.33.32.3/32"),
                    ipaddress.IPv4Network("45.33.32.4/32"),
                    ipaddress.IPv4Network("45.33.32.5/32"),
                    ipaddress.IPv4Network("45.33.32.6/32"),
                ],
                probe_learned_v6_nets=[
                    ipaddress.IPv6Network("2606:2800:220:1::2/128"),
                    ipaddress.IPv6Network("2606:2800:220:1::3/128"),
                    ipaddress.IPv6Network("2606:2800:220:1::4/128"),
                    ipaddress.IPv6Network("2606:2800:220:1::5/128"),
                    ipaddress.IPv6Network("2606:2800:220:1::6/128"),
                ],
            )
            by_key = {e["key"]: e for e in exports}
            # curated_live_new stays strictly absent from ALL lists (including malware & dc_tier2 & dc_tier1)
            self.assertEqual(by_key["curated_live_new_ipv4"]["entries"], 1)
            self.assertEqual(by_key["curated_live_new_ipv6"]["entries"], 1)
            with open(os.path.join(tmp, "vpn_intel", "curated_live_new_ipv4.txt")) as f:
                self.assertEqual(f.read().strip(), "45.33.32.2")
            with open(os.path.join(tmp, "vpn_intel", "curated_live_new_ipv6.txt")) as f:
                self.assertEqual(f.read().strip(), "2606:2800:220:1::2")
            # probe_learned_all holds the full sticky cache minus hard exclusions only (dc_tier1),
            # including IPs already merged into ultimate_vpn_*; probe_learned holds only the pending delta.
            self.assertEqual(by_key["probe_learned_all_ipv4"]["ips"], 4)
            self.assertEqual(by_key["probe_learned_all_ipv6"]["entries"], 3)
            with open(os.path.join(tmp, "vpn_intel", "probe_learned_all_ipv4.txt")) as f:
                self.assertEqual(f.read().strip().splitlines(), ["45.33.32.2/31", "45.33.32.4", "45.33.32.6"])
            with open(os.path.join(tmp, "vpn_intel", "probe_learned_all_ipv6.txt")) as f:
                self.assertEqual(f.read().strip().splitlines(), ["2606:2800:220:1::2/127", "2606:2800:220:1::4", "2606:2800:220:1::6"])
            # probe_learned reflects everything queued for ultimate_vpn: excludes dc_tier1 (hard excl),
            # but keeps dc_tier2/non-hard-excl exits (e.g. VPS-hosted TunnelBear IPs).
            # 45.33.32.2 + 45.33.32.3 collapse to 45.33.32.2/31 alongside 45.33.32.4 (2 CIDRs, 3 IPs).
            self.assertEqual(by_key["probe_learned_ipv4"]["ips"], 3)
            self.assertEqual(by_key["probe_learned_ipv4"]["entries"], 2)
            self.assertEqual(by_key["probe_learned_ipv6"]["entries"], 2)
            with open(os.path.join(tmp, "vpn_intel", "probe_learned_ipv4.txt")) as f:
                self.assertEqual(f.read().strip().splitlines(), ["45.33.32.2/31", "45.33.32.4"])
            with open(os.path.join(tmp, "vpn_intel", "probe_learned_ipv6.txt")) as f:
                self.assertEqual(f.read().strip().splitlines(), ["2606:2800:220:1::2/127", "2606:2800:220:1::4"])
            self.assertEqual(by_key["curated_live_new_ipv6"]["basis"], "net_new_feeds_ultimate_vpn_v6")

        from lib.vpn_cache import SOURCE_CONFIDENCE_TIERS
        self.assertIn("Live_ProtonVPN_DNS_v6", ROTATING_DNS_SOURCES_V6)
        self.assertEqual(SOURCE_CONFIDENCE_TIERS.get("Live_ProtonVPN_DNS_v6"), "tier_b_observed")
        for sname in ("Live_Surfshark_v6", "Live_NordVPN_v6", "Live_PureVPN_v6"):
            self.assertEqual(SOURCE_CONFIDENCE_TIERS.get(sname), "tier_a_verified")
            self.assertNotIn(sname, ROTATING_DNS_SOURCES_V6)

        # Offline guard: existing non-empty curated_live_new_*.txt must be preserved when staging JSON is absent.
        with tempfile.TemporaryDirectory() as tmp:
            intel_dir = os.path.join(tmp, "vpn_intel")
            os.makedirs(intel_dir)
            os.makedirs(os.path.join(tmp, "ipv6"))
            c4_path = os.path.join(intel_dir, "curated_live_new_ipv4.txt")
            c6_path = os.path.join(intel_dir, "curated_live_new_ipv6.txt")
            with open(c4_path, "w") as f:
                f.write("45.33.32.10\n45.33.32.11\n")
            with open(c6_path, "w") as f:
                f.write("2606:2800:220:1::10\n2606:2800:220:1::11\n")
            exports = _build_exclusive_exports(
                tmp,
                tmp,
                {},
                {},
                {},
                probe_learned_v4_nets=[ipaddress.IPv4Network("45.33.32.2/32")],
                probe_learned_v6_nets=[ipaddress.IPv6Network("2606:2800:220:1::2/128")],
            )
            by_key = {e["key"]: e for e in exports}
            self.assertEqual(by_key["curated_live_new_ipv4"]["entries"], 2)
            self.assertEqual(by_key["curated_live_new_ipv6"]["entries"], 2)
            with open(c4_path) as f:
                self.assertEqual(f.read().strip().splitlines(), ["45.33.32.10", "45.33.32.11"])
            with open(c6_path) as f:
                self.assertEqual(f.read().strip().splitlines(), ["2606:2800:220:1::10", "2606:2800:220:1::11"])

        from lib.vpn_cache import save_vpn_cache
        with tempfile.TemporaryDirectory() as tmp:
            cp = os.path.join(tmp, "vpn_observed_cache.json")
            sample = {
                "schema_version": 1,
                "ttl_days": 14,
                "updated_utc": "2026-12-26 01:00 UTC",
                "ipv4": {"Live_AzireVPN": {"45.33.32.1": {"first_seen": "2026-12-20", "last_seen": "2026-12-26", "hits": 5}}},
                "ipv6": {"Live_PureVPN_v6": {"2606:2800:220:1::1": {"first_seen": "2026-12-25", "last_seen": "2026-12-26", "hits": 2}}},
            }
            save_vpn_cache(cp, sample)
            with open(cp) as f:
                raw = f.read()
            self.assertEqual(json.loads(raw), sample)
            self.assertLessEqual(raw.count("\n"), 15)

    def test_rotating_hostname_probes_sampling_and_learning(self) -> None:
        import json
        from datetime import datetime, timezone
        from lib.scorecard import ROTATING_HOSTNAME_SPECS, run_rotating_hostname_probes

        self.assertEqual(len(ROTATING_HOSTNAME_SPECS), 19)
        prov_names = {p for p, _k, _u in ROTATING_HOSTNAME_SPECS}
        self.assertNotIn("HideMyAss", prov_names)
        self.assertIn("VPN Unlimited", prov_names)
        self.assertIn("Surfshark", prov_names)

        def fake_fetch(url: str, timeout: int = 10) -> str:
            if "surfshark" in url:
                return json.dumps([{"connectionName": f"h{i}.prod.surfshark.com"} for i in range(20)])
            raise RuntimeError("offline")

        def fake_resolve(host: str, rtype: str = "A", *, use_doh: bool = True, timeout: int = 4) -> set[str]:
            return {"45.33.32.1", "45.33.32.2", "45.33.32.9", "192.168.1.1"}

        summary, learned, by_prov = run_rotating_hostname_probes(
            IntervalIndex([ipaddress.IPv4Network("45.33.32.1/32")]),
            hard_excl_v4=IntervalIndex([ipaddress.IPv4Network("45.33.32.9/32")]),
            sample_per_provider=5,
            now_dt=datetime(2026, 12, 25, 8, 0, tzinfo=timezone.utc),
            fetcher=fake_fetch,
            resolver=fake_resolve,
        )
        self.assertEqual(list(summary.keys()), ["Surfshark"])
        self.assertEqual(summary["Surfshark"]["hosts_sampled"], 5)
        self.assertEqual(summary["Surfshark"]["fleet_size"], 20)
        self.assertEqual(summary["Surfshark"]["hits"], 1)
        self.assertEqual(summary["Surfshark"]["resolved"], 3)
        self.assertEqual(learned, ["45.33.32.2"])
        self.assertEqual(by_prov, {"Surfshark (rot)": 1})

    def test_save_source_provenance_compact_and_filtered(self) -> None:
        import json
        from lib.iputils import save_source_provenance

        with tempfile.TemporaryDirectory() as tmp:
            p4 = save_source_provenance(
                tmp,
                "tor_exit_nodes_ipv4",
                {
                    "FeedA": {int(ipaddress.IPv4Address("45.33.32.1")), int(ipaddress.IPv4Address("45.33.32.2"))},
                    "FeedB": [ipaddress.IPv4Network("45.33.32.0/30")],
                    "ExcludedOnly": [ipaddress.IPv4Network("198.51.100.1/32")],
                },
                allowed_nets=[ipaddress.IPv4Network("45.33.32.0/31"), ipaddress.IPv4Network("45.33.32.2/32")],
            )
            with open(p4) as f:
                d4 = json.load(f)
            self.assertEqual(d4["list"], "tor_exit_nodes_ipv4")
            self.assertEqual(d4["sources"]["FeedA"], ["45.33.32.1", "45.33.32.2"])
            self.assertEqual(d4["sources"]["FeedB"], ["45.33.32.0/31", "45.33.32.2"])
            self.assertNotIn("ExcludedOnly", d4["sources"])

            p6 = save_source_provenance(
                tmp,
                "tor_exit_nodes_ipv6",
                {"FeedV6": [ipaddress.IPv6Network("2606:2800:220:1::1/128"), ipaddress.IPv6Network("2606:2800:220:1::2/128")]},
                is_v6=True,
                allowed_nets=[ipaddress.IPv6Network("2606:2800:220:1::1/128")],
            )
            with open(p6) as f:
                d6 = json.load(f)
            self.assertEqual(d6["sources"], {"FeedV6": ["2606:2800:220:1::1"]})

    def test_tier3_spot_check_includes_unannounced_ranges(self) -> None:
        import json
        from unittest import mock
        from validate_and_score import run_scorecard

        fake_ref = {
            "static_anchors": [],
            "static_anchors_v6": [],
            "datacenter_tier_checks": {
                "dc_tier3_low_reputability": [
                    {"provider": "DROP Announced", "ip": "27.124.0.1"},
                    {"provider": "DROP Unannounced", "ip": "1.19.0.1"},
                ]
            },
            "datacenter_tier_checks_v6": {
                "dc_tier3_low_reputability_ipv6": [
                    {"provider": "DROPv6 Unannounced", "ip": "2001:678:254::1"},
                ]
            },
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(fake_ref, tf)
            tmp_ref = tf.name
        try:
            with mock.patch("validate_and_score.config_path", return_value=tmp_ref):
                sc = run_scorecard(
                    {
                        "dc_tier3_low_reputability": [ipaddress.IPv4Network("27.124.0.0/24")],
                        "unannounced_ranges_ipv4": [ipaddress.IPv4Network("1.19.0.0/24")],
                    },
                    {
                        "dc_tier3_low_reputability_ipv6": [],
                        "unannounced_ranges_ipv6": [ipaddress.IPv6Network("2001:678:254::/48")],
                    },
                    live_probes=False,
                )
        finally:
            os.unlink(tmp_ref)

        t3 = sc["datacenter_tiers"]["dc_tier3_low_reputability"]
        self.assertEqual(t3["passed"], 2)
        self.assertEqual(t3["total"], 2)
        self.assertEqual(t3["accuracy_pct"], 100.0)
        by_p = {p["provider"]: p for p in t3["providers"]}
        self.assertEqual(by_p["DROP Announced"]["matched_in"], ["dc_tier3_low_reputability"])
        self.assertEqual(by_p["DROP Unannounced"]["matched_in"], ["unannounced_ranges_ipv4"])

        t3_v6 = sc["datacenter_tiers_v6"]["dc_tier3_low_reputability_ipv6"]
        self.assertEqual(t3_v6["passed"], 1)
        self.assertEqual(t3_v6["providers"][0]["matched_in"], ["unannounced_ranges_ipv6"])


if __name__ == "__main__":
    unittest.main()
