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
    CLOUDFLARE_WARP_INGRESS,
    IntervalIndex,
    atomic_write_list,
    collapse_int_ips,
    collapse_nets,
    filter_max_prefix,
    overlap_count,
    parse_v4,
    subtract_intervals,
)
from validate_and_score import validate_single_list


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

    def test_subtract_intervals_and_warp_carveout(self) -> None:
        # Cloudflare /ips-v4 includes 162.158.0.0/15, which contains WARP 162.159.192.0/24.
        # Carving WARP out of hard_exclusions must preserve WARP in the final VPN list.
        cf_cdn = [ipaddress.IPv4Network("162.158.0.0/15")]
        hard_without_warp = subtract_intervals(cf_cdn, CLOUDFLARE_WARP_INGRESS)
        vpn_final = subtract_intervals(CLOUDFLARE_WARP_INGRESS, hard_without_warp)
        self.assertEqual(vpn_final, collapse_nets(CLOUDFLARE_WARP_INGRESS))
        idx = IntervalIndex(vpn_final)
        self.assertTrue(idx.contains("162.159.192.1"))
        self.assertFalse(idx.contains("162.158.0.1"))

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
                never_block=[],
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
                never_block=[],
                check_delta=True,
            )
            self.assertFalse(ok_trip)
            self.assertTrue(any("circuit breaker" in e for e in errs_trip))


class TestIPv6Utils(unittest.TestCase):
    def test_ipv6_collapse_and_warp_carveout(self) -> None:
        from lib.iputils import (
            BOGONS_V6,
            CLOUDFLARE_WARP_V6,
            IntervalIndexV6,
            collapse_nets_v6,
            subtract_intervals_v6,
        )

        # Two adjacent /48s collapse to /47
        collapsed = collapse_nets_v6(CLOUDFLARE_WARP_V6)
        self.assertEqual(collapsed, [ipaddress.IPv6Network("2606:4700:d0::/47")])

        # Carving WARP v6 out of Cloudflare's 2606:4700::/32 preserves WARP v6
        cf_v6 = [ipaddress.IPv6Network("2606:4700::/32")]
        excl = subtract_intervals_v6(cf_v6 + BOGONS_V6, CLOUDFLARE_WARP_V6)
        vpn_v6 = subtract_intervals_v6(
            CLOUDFLARE_WARP_V6 + [ipaddress.IPv6Network("fe80::1/128")],
            excl,
        )
        idx = IntervalIndexV6(vpn_v6)
        self.assertTrue(idx.contains("2606:4700:d0::1"))
        self.assertFalse(idx.contains("2606:4700:4700::1111"))
        self.assertFalse(idx.contains("fe80::1"))


if __name__ == "__main__":
    unittest.main()
