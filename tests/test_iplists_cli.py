"""Unit tests for tools/iplists_cli.py security & correctness checks."""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import iplists_cli  # noqa: E402


class TestIplistsCli(unittest.TestCase):
    def test_safe_local_join_blocks_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok = iplists_cli._safe_local_join(tmp, "lists/manifest.json")
            self.assertTrue(ok.startswith(os.path.realpath(tmp)))
            with self.assertRaises(ValueError):
                iplists_cli._safe_local_join(tmp, "../secret.txt")
            with self.assertRaises(ValueError):
                iplists_cli._safe_local_join(tmp, "lists/../../outside.txt")

    def test_validate_http_url_blocks_file_scheme(self) -> None:
        self.assertEqual(
            iplists_cli._validate_http_url("https://error7.github.io/ip-lists/lists/manifest.json"),
            "https://error7.github.io/ip-lists/lists/manifest.json",
        )
        with self.assertRaises(ValueError):
            iplists_cli._validate_http_url("file:///etc/passwd")
        with self.assertRaises(ValueError):
            iplists_cli._validate_http_url("ftp://example.com/a.txt")

    def test_verify_rejects_malformed_and_traversal_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lists_dir = os.path.join(tmp, "lists")
            os.makedirs(lists_dir)
            good_path = os.path.join(lists_dir, "good.txt")
            data = b"1.2.3.4/32\n"
            with open(good_path, "wb") as f:
                f.write(data)
            good_sha = hashlib.sha256(data).hexdigest()

            sums_path = os.path.join(lists_dir, "SHA256SUMS.txt")
            with open(sums_path, "w", encoding="utf-8") as f:
                f.write(f"{good_sha}  good.txt\n")
                f.write("not-a-valid-line\n")
                f.write(f"{good_sha}  ../escape.txt\n")

            class Args:
                root = tmp

            rc = iplists_cli.cmd_verify(Args())
            self.assertEqual(rc, 1)

    def test_verify_accepts_valid_checksum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lists_dir = os.path.join(tmp, "lists")
            os.makedirs(lists_dir)
            good_path = os.path.join(lists_dir, "good.txt")
            data = b"198.51.100.1/32\n"
            with open(good_path, "wb") as f:
                f.write(data)
            good_sha = hashlib.sha256(data).hexdigest()
            with open(os.path.join(lists_dir, "SHA256SUMS.txt"), "w", encoding="utf-8") as f:
                f.write(f"{good_sha}  good.txt\n")

            class Args:
                root = tmp

            self.assertEqual(iplists_cli.cmd_verify(Args()), 0)

    def test_lookup_invalid_ip_returns_exit_2(self) -> None:
        class Args:
            ip = "not_an_ip"
            mmdb = ""
            remote = False
            root = "."
            base_url = iplists_cli.DEFAULT_BASE_URL
            include_residential = False
            json = False

        self.assertEqual(iplists_cli.cmd_lookup(Args()), 2)


if __name__ == "__main__":
    unittest.main()
