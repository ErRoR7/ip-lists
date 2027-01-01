#!/usr/bin/env python3
"""Unit tests for scripts/build_mmdb.py (including independent MMDB v2.0 binary reader verification)."""

from __future__ import annotations

import ipaddress
import json
import os
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from build_mmdb import METADATA_MARKER, MmdbBuilder, build_mmdb_from_lists  # noqa: E402


class SimpleMmdbReader:
    """Minimal spec-compliant MaxMind DB v2.0 reader for round-trip verification."""

    def __init__(self, blob: bytes):
        self.blob = blob
        m_idx = blob.rfind(METADATA_MARKER)
        assert m_idx > 0, "Missing MMDB metadata marker"
        self.meta, _ = self._decode(m_idx + len(METADATA_MARKER))
        assert self.meta["binary_format_major_version"] == 2
        assert self.meta["record_size"] == 32
        self.node_count = self.meta["node_count"]
        self.tree_size = self.node_count * 8
        self.data_start = self.tree_size + 16
        assert blob[self.tree_size : self.data_start] == b"\x00" * 16

    def _decode(self, pos: int) -> tuple[object, int]:
        ctrl = self.blob[pos]
        pos += 1
        t = ctrl >> 5
        size = ctrl & 0x1F
        if t == 0:
            t = self.blob[pos] + 7
            pos += 1
        if t == 14:  # bool
            return bool(size), pos
        if size == 29:
            size = 29 + self.blob[pos]
            pos += 1
        elif size == 30:
            size = 285 + struct.unpack(">H", self.blob[pos : pos + 2])[0]
            pos += 2
        elif size == 31:
            size = 65821 + struct.unpack(">I", b"\x00" + self.blob[pos : pos + 3])[0]
            pos += 3

        if t == 2:  # utf8
            return self.blob[pos : pos + size].decode("utf-8"), pos + size
        if t in (5, 6, 9):  # uint16/32/64
            return int.from_bytes(self.blob[pos : pos + size], "big") if size else 0, pos + size
        if t == 7:  # map
            out = {}
            for _ in range(size):
                k, pos = self._decode(pos)
                v, pos = self._decode(pos)
                out[k] = v
            return out, pos
        if t == 11:  # array
            arr = []
            for _ in range(size):
                v, pos = self._decode(pos)
                arr.append(v)
            return arr, pos
        raise ValueError(f"Unsupported type {t}")

    def lookup(self, ip_str: str) -> dict | None:
        addr = ipaddress.ip_address(ip_str)
        addr_int = int(addr)
        node = 0
        for bit_pos in range(127, -1, -1):
            bit = (addr_int >> bit_pos) & 1
            left, right = struct.unpack_from(">II", self.blob, node * 8)
            val = right if bit else left
            if val == self.node_count:
                return None
            if val > self.node_count:
                off = (val - self.node_count) - 16
                rec, _ = self._decode(self.data_start + off)
                return rec  # type: ignore[return-value]
            node = val
        return None


class TestMmdbBuilder(unittest.TestCase):
    def test_ipv4_ipv6_overlap_and_merge(self):
        b = MmdbBuilder()
        b.insert(ipaddress.IPv4Network("185.10.0.0/16"), {"country": "DE", "posture": "geo"})
        b.insert(ipaddress.IPv4Network("185.10.1.0/24"), {"lists": ["ultimate_vpn_ipv4"], "posture": "challenge"})
        b.insert(ipaddress.IPv4Network("185.10.1.5/32"), {"vpn_providers": ["Mullvad"], "posture": "challenge"})
        b.insert(ipaddress.IPv4Network("185.10.1.5/32"), {"lists": ["malware_threats_ipv4"], "posture": "block"})
        b.insert(ipaddress.IPv6Network("2a04:27c0::/32"), {"lists": ["ultimate_vpn_ipv6"], "vpn_providers": ["AirVPN"], "posture": "challenge"})

        raw = b.build_bytes(build_epoch=1700000000)
        r = SimpleMmdbReader(raw)
        self.assertEqual(r.meta["database_type"], "ErRoR7-ip-lists")
        self.assertEqual(r.meta["build_epoch"], 1700000000)

        self.assertEqual(r.lookup("185.10.2.1"), {"country": "DE", "posture": "geo"})
        self.assertEqual(r.lookup("185.10.1.9"), {"country": "DE", "lists": ["ultimate_vpn_ipv4"], "posture": "challenge"})
        self.assertEqual(
            r.lookup("185.10.1.5"),
            {
                "country": "DE",
                "lists": ["malware_threats_ipv4", "ultimate_vpn_ipv4"],
                "posture": "block",
                "vpn_providers": ["Mullvad"],
            },
        )
        self.assertEqual(
            r.lookup("2a04:27c0::1"),
            {"lists": ["ultimate_vpn_ipv6"], "posture": "challenge", "vpn_providers": ["AirVPN"]},
        )
        self.assertIsNone(r.lookup("8.8.8.8"))

    def test_build_mmdb_from_lists_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            lists_dir = os.path.join(tmp, "lists")
            os.makedirs(os.path.join(lists_dir, "vpn_intel", "providers"))
            os.makedirs(os.path.join(lists_dir, "countries"))

            with open(os.path.join(lists_dir, "ultimate_vpn_ipv4.txt"), "w", encoding="utf-8") as f:
                f.write("198.51.100.5/32\n")
            with open(os.path.join(lists_dir, "manifest.json"), "w", encoding="utf-8") as f:
                json.dump({"lists": {"ultimate_vpn_ipv4": {"file": "ultimate_vpn_ipv4.txt"}}, "ipv6_lists": {}}, f)
            with open(os.path.join(lists_dir, "vpn_intel", "providers", "mullvad_ipv4.txt"), "w", encoding="utf-8") as f:
                f.write("198.51.100.5/32\n")
            with open(os.path.join(lists_dir, "vpn_intel", "providers", "index.json"), "w", encoding="utf-8") as f:
                json.dump({"providers": [{"provider": "Mullvad", "slug": "mullvad"}]}, f)
            with open(os.path.join(lists_dir, "countries", "us_ipv4.txt"), "w", encoding="utf-8") as f:
                f.write("198.51.100.0/24\n")
            with open(os.path.join(lists_dir, "countries", "index.json"), "w", encoding="utf-8") as f:
                json.dump({"countries": [{"code": "US", "slug": "us"}]}, f)

            out = os.path.join(tmp, "dist", "ip-lists.mmdb")
            stats = build_mmdb_from_lists(lists_dir, out)
            self.assertEqual(stats["lists_loaded"], 1)
            self.assertEqual(stats["vpn_providers_loaded"], 1)
            self.assertEqual(stats["countries_loaded"], 1)
            self.assertTrue(os.path.exists(out + ".sha256"))

            with open(out, "rb") as f:
                r = SimpleMmdbReader(f.read())
            self.assertEqual(
                r.lookup("198.51.100.5"),
                {"country": "US", "lists": ["ultimate_vpn_ipv4"], "posture": "challenge", "vpn_providers": ["Mullvad"]},
            )


if __name__ == "__main__":
    unittest.main()
