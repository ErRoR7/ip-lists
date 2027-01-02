#!/usr/bin/env python3
"""
scripts/build_mmdb.py
Zero-dependency MaxMind DB v2.0 (.mmdb) binary database builder for ErRoR7/ip-lists.

Encodes every published IPv4 + IPv6 threat/VPN/datacenter/bot list, per-provider
VPN attribution (from lists/vpn_intel/providers/*.txt), and optional country
GeoIP metadata into a single compact dual-stack .mmdb file compatible with
libmaxminddb, Python maxminddb, Go oschwald/maxminddb-golang, nginx geoip2,
HAProxy, Caddy, and Traefik.

Record schema per IP:
  {
    "lists": ["ultimate_vpn_ipv4", ...],
    "posture": "block" | "challenge" | "allow" | "geo",
    "vpn_providers": ["Mullvad", ...],   # when present
    "country": "US"                      # when present
  }
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.iputils import atomic_write_text, load_list_file, repo_root

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
DATA_SECTION_SEP = b"\x00" * 16

POSTURE_MAP = {
    "block_strict_perimeter_ipv4": "block",
    "block_high_confidence_ipv4": "block",
    "block_perimeter_plus_vpn_ipv4": "block",
    "block_perimeter_plus_scanners_ipv4": "block",
    "malware_threats_ipv4": "block",
    "malware_consensus_ipv4": "block",
    "bad_bots_ipv4": "block",
    "tor_exit_nodes_ipv4": "block",
    "dc_tier3_low_reputability": "block",
    "unannounced_ranges_ipv4": "block",
    "ultimate_vpn_ipv4": "challenge",
    "internet_scanners_ipv4": "challenge",
    "residential_proxies_ipv4": "challenge",
    "residential_proxies_top100k_ipv4": "challenge",
    "dc_tier2_medium_questionable": "challenge",
    "ai_bots_ipv4": "challenge",
    "icloud_private_relay_ipv4": "challenge",
    "cloudflare_warp_egress_ipv4": "challenge",
    "challenge_tag_all_ipv4": "challenge",
    "allow_trusted_all_ipv4": "allow",
    "good_bots_ipv4": "allow",
    "dc_tier1_high_credibility": "allow",
}
POSTURE_RANK = {"block": 3, "challenge": 2, "allow": 1, "geo": 0}


def _list_posture(name: str) -> str:
    base = name.replace("_ipv6", "_ipv4")
    if base in POSTURE_MAP:
        return POSTURE_MAP[base]
    if "tier1" in name or "allow" in name or "good_bots" in name:
        return "allow"
    if "block" in name or "malware" in name or "bad_bots" in name or "tor" in name or "tier3" in name:
        return "block"
    return "challenge"


# ---------------------------------------------------------------------------
# Pure-Python MaxMind DB v2.0 Encoder (32-bit records, IPv6 dual-stack tree)
# ---------------------------------------------------------------------------

def _encode_ctrl(type_num: int, size: int) -> bytes:
    """Encode MMDB control byte (+ optional extended type & extended size bytes)."""
    ext = b""
    if type_num > 7:
        ext = bytes([type_num - 7])
        ctrl_type = 0
    else:
        ctrl_type = type_num

    if size < 29:
        return bytes([(ctrl_type << 5) | size]) + ext
    if size < 285:
        return bytes([(ctrl_type << 5) | 29]) + ext + bytes([size - 29])
    if size < 65821:
        return bytes([(ctrl_type << 5) | 30]) + ext + struct.pack(">H", size - 285)
    return bytes([(ctrl_type << 5) | 31]) + ext + struct.pack(">I", size - 65821)[1:]


def _encode_uint(type_num: int, val: int) -> bytes:
    if val == 0:
        return _encode_ctrl(type_num, 0)
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    return _encode_ctrl(type_num, len(raw)) + raw


def encode_mmdb_value(val: object) -> bytes:
    """Encode a Python value into MMDB v2.0 binary data format."""
    if isinstance(val, bool):
        # Extended type 14 (bool): size 1 = True, size 0 = False, no payload
        return _encode_ctrl(14, 1 if val else 0)
    if isinstance(val, int):
        if val < 0:
            raise ValueError("MMDB uint cannot be negative")
        if val <= 0xFFFF:
            return _encode_uint(5, val)   # uint16
        if val <= 0xFFFFFFFF:
            return _encode_uint(6, val)   # uint32
        return _encode_uint(9, val)       # uint64
    if isinstance(val, str):
        b = val.encode("utf-8")
        return _encode_ctrl(2, len(b)) + b
    if isinstance(val, (list, tuple)):
        parts = [_encode_ctrl(11, len(val))]
        for item in val:
            parts.append(encode_mmdb_value(item))
        return b"".join(parts)
    if isinstance(val, dict):
        parts = [_encode_ctrl(7, len(val))]
        for k in sorted(val):
            parts.append(encode_mmdb_value(str(k)))
            parts.append(encode_mmdb_value(val[k]))
        return b"".join(parts)
    raise TypeError(f"Unsupported MMDB value type: {type(val).__name__}")


class MmdbBuilder:
    """Compact binary radix tree builder emitting MaxMind DB v2.0 files."""

    def __init__(self, *, database_type: str = "ErRoR7-ip-lists", description: str = ""):
        self.database_type = database_type
        self.description = description or "ErRoR7/ip-lists Threat, VPN, Datacenter & GeoIP database"
        # Tree nodes: each node is [left_child, right_child].
        # Child values:
        #   None         -> empty
        #   int >= 0     -> index into self._nodes
        #   int < 0      -> leaf payload ID = -(val + 1) into self._payloads
        self._nodes: list[list[int | None]] = [[None, None]]
        self._payloads: list[dict] = []
        self._payload_key_to_id: dict[str, int] = {}

    def _intern_payload(self, rec: dict) -> int:
        key = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        pid = self._payload_key_to_id.get(key)
        if pid is None:
            pid = len(self._payloads)
            self._payloads.append(rec)
            self._payload_key_to_id[key] = pid
        return pid

    def _merge_records(self, existing_id: int | None, incoming: dict) -> int:
        if existing_id is None:
            return self._intern_payload(incoming)
        base = dict(self._payloads[existing_id])
        if "lists" in incoming:
            merged_lists = sorted(set(base.get("lists", [])) | set(incoming["lists"]))
            base["lists"] = merged_lists
        if "vpn_providers" in incoming:
            merged_vpns = sorted(set(base.get("vpn_providers", [])) | set(incoming["vpn_providers"]))
            base["vpn_providers"] = merged_vpns
        if "posture" in incoming:
            p_old = base.get("posture", "geo")
            p_new = incoming["posture"]
            base["posture"] = p_new if POSTURE_RANK.get(p_new, 0) > POSTURE_RANK.get(p_old, 0) else p_old
        for k in ("country", "asn", "as_org"):
            if k in incoming and incoming[k] and k not in base:
                base[k] = incoming[k]
        return self._intern_payload(base)

    def _insert_bits(self, node_idx: int, addr_int: int, bit_pos: int, target_bit: int, incoming: dict) -> None:
        bit = (addr_int >> bit_pos) & 1
        child = self._nodes[node_idx][bit]
        if bit_pos == target_bit:
            if child is None:
                pid = self._intern_payload(incoming)
                self._nodes[node_idx][bit] = -(pid + 1)
            elif child < 0:
                pid = self._merge_records(-(child + 1), incoming)
                self._nodes[node_idx][bit] = -(pid + 1)
            else:
                # Merge incoming into every leaf under this internal subtree
                self._merge_subtree(child, incoming)
            return

        if child is None:
            nxt = len(self._nodes)
            self._nodes.append([None, None])
            self._nodes[node_idx][bit] = nxt
            child = nxt
        elif child < 0:
            # Push existing leaf down one level before descending
            nxt = len(self._nodes)
            self._nodes.append([child, child])
            self._nodes[node_idx][bit] = nxt
            child = nxt
        self._insert_bits(child, addr_int, bit_pos - 1, target_bit, incoming)

    def _merge_subtree(self, node_idx: int, incoming: dict) -> None:
        stack = [node_idx]
        while stack:
            cur = stack.pop()
            node = self._nodes[cur]
            for b in (0, 1):
                c = node[b]
                if c is None:
                    pid = self._intern_payload(incoming)
                    node[b] = -(pid + 1)
                elif c < 0:
                    pid = self._merge_records(-(c + 1), incoming)
                    node[b] = -(pid + 1)
                else:
                    stack.append(c)

    def insert(self, net: ipaddress.IPv4Network | ipaddress.IPv6Network, record: dict) -> None:
        if isinstance(net, ipaddress.IPv4Network):
            # Map IPv4 into ::/96 per MMDB v2.0 dual-stack specification
            addr_int = int(net.network_address)
            prefix_len = 96 + net.prefixlen
        else:
            addr_int = int(net.network_address)
            prefix_len = net.prefixlen
        if prefix_len == 0:
            self._merge_subtree(0, record)
            return
        self._insert_bits(0, addr_int, 127, 128 - prefix_len, record)

    def build_bytes(self, *, build_epoch: int | None = None) -> bytes:
        node_count = len(self._nodes)
        # Encode data section (deduplicated by payload ID)
        data_chunks: list[bytes] = []
        payload_offsets: list[int] = []
        cur_off = 0
        for rec in self._payloads:
            payload_offsets.append(cur_off)
            enc = encode_mmdb_value(rec)
            data_chunks.append(enc)
            cur_off += len(enc)
        data_section = b"".join(data_chunks)

        # Encode search tree (32-bit big-endian records: 8 bytes/node)
        empty_val = node_count
        tree_buf = bytearray(node_count * 8)
        pack_into = struct.pack_into
        for idx, (left, right) in enumerate(self._nodes):
            lv = empty_val if left is None else (left if left >= 0 else node_count + 16 + payload_offsets[-(left + 1)])
            rv = empty_val if right is None else (right if right >= 0 else node_count + 16 + payload_offsets[-(right + 1)])
            pack_into(">II", tree_buf, idx * 8, lv, rv)

        epoch = int(time.time()) if build_epoch is None else int(build_epoch)
        meta = {
            "binary_format_major_version": 2,
            "binary_format_minor_version": 0,
            "build_epoch": epoch,
            "database_type": self.database_type,
            "description": {"en": self.description},
            "ip_version": 6,
            "languages": ["en"],
            "node_count": node_count,
            "record_size": 32,
        }
        # Force exact MMDB metadata integer types (uint16 / uint32 / uint64)
        meta_parts = [_encode_ctrl(7, len(meta))]
        for k in sorted(meta):
            meta_parts.append(encode_mmdb_value(k))
            v = meta[k]
            if k in ("binary_format_major_version", "binary_format_minor_version", "ip_version", "record_size"):
                meta_parts.append(_encode_uint(5, int(v)))
            elif k == "node_count":
                meta_parts.append(_encode_uint(6, int(v)))
            elif k == "build_epoch":
                meta_parts.append(_encode_uint(9, int(v)))
            else:
                meta_parts.append(encode_mmdb_value(v))
        meta_bytes = b"".join(meta_parts)

        return bytes(tree_buf) + DATA_SECTION_SEP + data_section + METADATA_MARKER + meta_bytes


def _load_v6_file(path: str) -> list[ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv6Network] = []
    if not os.path.exists(path):
        return nets
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                nets.append(ipaddress.IPv6Network(s, strict=False))
            except ValueError:
                continue
    return nets


def build_mmdb_from_lists(
    lists_dir: str,
    out_path: str,
    *,
    include_countries: bool = True,
    include_residential: bool = False,
) -> dict:
    """Build ip-lists.mmdb from committed lists/, vpn_intel/providers/, and optional countries/."""
    t0 = time.time()
    manifest_path = os.path.join(lists_dir, "manifest.json")
    if os.path.exists(manifest_path):
        with open(manifest_path, encoding="utf-8") as mf:
            manifest = json.load(mf)
    else:
        manifest = {}

    builder = MmdbBuilder()
    inserted_cidrs = 0
    lists_loaded = 0

    # 1. Core IPv4 & IPv6 lists (skip composite bundles to keep payload clean)
    skip_keys = {
        "block_strict_perimeter_ipv4",
        "block_high_confidence_ipv4",
        "block_perimeter_plus_vpn_ipv4",
        "block_perimeter_plus_scanners_ipv4",
        "challenge_tag_all_ipv4",
        "allow_trusted_all_ipv4",
        "block_high_confidence_ipv6",
        "block_strict_perimeter_ipv6",
        "block_perimeter_plus_vpn_ipv6",
        "block_perimeter_plus_scanners_ipv6",
        "challenge_tag_all_ipv6",
        "allow_trusted_all_ipv6",
        "dc_tier2_medium_questionable_top100k_ipv6",
    }
    if not include_residential:
        skip_keys.add("residential_proxies_ipv4")
        skip_keys.add("residential_proxies_top100k_ipv4")

    for fam_key, is_v6 in (("lists", False), ("ipv6_lists", True)):
        for lkey, meta in sorted((manifest.get(fam_key) or {}).items()):
            if lkey in skip_keys:
                continue
            rel = meta.get("file") or ""
            fpath = os.path.join(repo_root(), rel) if rel.startswith("lists/") else os.path.join(lists_dir, rel)
            if not os.path.exists(fpath):
                fpath = os.path.join(lists_dir, "ipv6" if is_v6 else "", f"{lkey}.txt")
            if not os.path.exists(fpath):
                continue
            nets = _load_v6_file(fpath) if is_v6 else load_list_file(fpath)
            posture = _list_posture(lkey)
            rec = {"lists": [lkey], "posture": posture}
            for net in nets:
                builder.insert(net, rec)
                inserted_cidrs += 1
            lists_loaded += 1

    # 2. Per-provider VPN attribution (from lists/vpn_intel/providers/index.json)
    prov_idx_path = os.path.join(lists_dir, "vpn_intel", "providers", "index.json")
    vpn_providers_loaded = 0
    if os.path.exists(prov_idx_path):
        with open(prov_idx_path, encoding="utf-8") as pf:
            pdoc = json.load(pf)
        for p in pdoc.get("providers") or []:
            pname = str(p.get("provider") or "").strip()
            slug = str(p.get("slug") or "").strip()
            if not pname or not slug:
                continue
            rec = {"vpn_providers": [pname], "posture": "challenge"}
            for fam, loader in (("ipv4", load_list_file), ("ipv6", _load_v6_file)):
                fp = os.path.join(lists_dir, "vpn_intel", "providers", f"{slug}_{fam}.txt")
                if os.path.exists(fp):
                    for net in loader(fp):
                        builder.insert(net, rec)
                        inserted_cidrs += 1
            vpn_providers_loaded += 1

    # 3. Optional per-country GeoIP CIDRs (IPv4 + IPv6)
    countries_loaded = 0
    if include_countries:
        c_idx_path = os.path.join(lists_dir, "countries", "index.json")
        if os.path.exists(c_idx_path):
            with open(c_idx_path, encoding="utf-8") as cf:
                cdoc = json.load(cf)
            for c in cdoc.get("countries") or []:
                cc = str(c.get("code") or "").upper()
                slug = str(c.get("slug") or cc.lower())
                if not cc:
                    continue
                rec = {"country": cc, "posture": "geo"}
                for fam, loader in (("ipv4", load_list_file), ("ipv6", _load_v6_file)):
                    fp = os.path.join(lists_dir, "countries", f"{slug}_{fam}.txt")
                    if os.path.exists(fp):
                        for net in loader(fp):
                            builder.insert(net, rec)
                            inserted_cidrs += 1
                countries_loaded += 1

    raw = builder.build_bytes()
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    tmp = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(raw)
    os.replace(tmp, out_path)

    sha = hashlib.sha256(raw).hexdigest()
    sha_path = f"{out_path}.sha256"
    atomic_write_text(sha_path, f"{sha}  {os.path.basename(out_path)}\n")

    return {
        "out_path": out_path,
        "bytes": len(raw),
        "sha256": sha,
        "nodes": len(builder._nodes),
        "unique_records": len(builder._payloads),
        "inserted_cidrs": inserted_cidrs,
        "lists_loaded": lists_loaded,
        "vpn_providers_loaded": vpn_providers_loaded,
        "countries_loaded": countries_loaded,
        "runtime_seconds": round(time.time() - t0, 2),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Build MaxMind DB v2.0 (.mmdb) from ErRoR7/ip-lists.")
    ap.add_argument("--lists-dir", default="lists", help="Directory holding published lists/")
    ap.add_argument("--out", default=os.path.join("dist", "ip-lists.mmdb"), help="Output .mmdb path")
    ap.add_argument("--no-countries", action="store_true", help="Omit per-country GeoIP CIDRs for a smaller threat/VPN-only DB")
    ap.add_argument("--include-residential", action="store_true", help="Include full 24h residential_proxies_ipv4.txt")
    args = ap.parse_args()

    stats = build_mmdb_from_lists(
        os.path.abspath(args.lists_dir),
        os.path.abspath(args.out),
        include_countries=not args.no_countries,
        include_residential=args.include_residential,
    )
    print(f"[MMDB] Built {stats['out_path']} ({stats['bytes'] / 1e6:.2f} MB) in {stats['runtime_seconds']}s: "
          f"{stats['nodes']:,} nodes, {stats['unique_records']:,} unique records, "
          f"{stats['lists_loaded']} lists, {stats['vpn_providers_loaded']} VPNs, {stats['countries_loaded']} countries "
          f"(sha256={stats['sha256'][:16]}…)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
