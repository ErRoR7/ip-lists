#!/usr/bin/env python3
"""
scripts/run_all.py
End-to-end pipeline orchestrator for ErRoR7/ip-lists:
  1. Stages all list builds into a temporary build directory so failed or
     poisoned builds can NEVER overwrite production lists in lists/.
  2. Runs builders in strict dependency order.
  3. Runs validate_and_score.py with circuit breakers & promotes only
     validated lists into lists/.
  4. Dynamically updates README.md from lists/manifest.json.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor


_PRINT_LOCK = threading.Lock()
_FAIL_LOCK = threading.Lock()


def run_steps_parallel(
    steps: list[tuple[str, list[str], bool, int]],
    failures: list[dict] | None = None,
) -> dict[str, bool]:
    """Run strictly independent builder/analyzer subprocesses concurrently,
    buffering each step's stdout/stderr so logs stay readable."""
    results: dict[str, bool] = {}

    def _run_one(spec: tuple[str, list[str], bool, int]) -> tuple[str, int, str, str, bool]:
        label, cmd, allow_fail, timeout = spec
        try:
            res = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True)
            return label, res.returncode, res.stdout or "", res.stderr or "", allow_fail
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
            err = (exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
            return label, 124, out, err + f"\n[{'WARN' if allow_fail else 'ERROR'}] Step timed out after {timeout}s: {label}\n", allow_fail

    fatal_rc = 0
    with ThreadPoolExecutor(max_workers=len(steps)) as ex:
        for label, rc, out, err, allow_fail in ex.map(_run_one, steps):
            with _PRINT_LOCK:
                print(f"\n{'=' * 60}\n>>> {label} (parallel)\n{'=' * 60}", flush=True)
                if out:
                    print(out, end="" if out.endswith("\n") else "\n", flush=True)
                if err:
                    print(err, end="" if err.endswith("\n") else "\n", file=sys.stderr, flush=True)
                if rc != 0:
                    print(f"[{'WARN' if allow_fail else 'ERROR'}] Step failed ({rc}): {label}", file=sys.stderr, flush=True)
            if rc != 0 and failures is not None:
                cmd = next(c for l, c, _af, _t in steps if l == label)
                script_name = os.path.basename(cmd[1]) if len(cmd) > 1 else os.path.basename(cmd[0])
                with _FAIL_LOCK:
                    failures.append({"step": label, "script": script_name, "exit_code": rc})
            if rc != 0 and not allow_fail and fatal_rc == 0:
                fatal_rc = rc
            results[label] = rc == 0
    if fatal_rc:
        sys.exit(fatal_rc)
    return results


def run_step(
    label: str,
    cmd: list[str],
    allow_fail: bool = False,
    timeout: int = 900,
    failures: list[dict] | None = None,
) -> bool:
    print(f"\n{'=' * 60}\n>>> {label}\n{'=' * 60}", flush=True)
    try:
        res = subprocess.run(cmd, timeout=timeout)
        rc = res.returncode
    except subprocess.TimeoutExpired:
        rc = 124
        print(f"[{'WARN' if allow_fail else 'ERROR'}] Step timed out after {timeout}s: {label}", file=sys.stderr, flush=True)
    if rc != 0:
        msg = f"[{'WARN' if allow_fail else 'ERROR'}] Step failed ({rc}): {label}"
        print(msg, file=sys.stderr, flush=True)
        if failures is not None:
            script_name = os.path.basename(cmd[1]) if len(cmd) > 1 else os.path.basename(cmd[0])
            failures.append({"step": label, "script": script_name, "exit_code": rc})
        if not allow_fail:
            sys.exit(rc)
        return False
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Run full ip-lists build, validation, scorecard, and README pipeline.")
    parser.add_argument("--target", default="lists", help="Target directory for published lists")
    parser.add_argument("--skip-residential", action="store_true", help="Skip rebuilding residential proxy lists (reuse existing)")
    parser.add_argument("--skip-siem", action="store_true", help="Skip rebuilding SIEM enrichment CSVs (reuse existing)")
    parser.add_argument("--vpn-only", action="store_true", help="Rebuild only VPN lists (IPv4 + IPv6), VPN presets, intel, and scorecard using existing non-VPN lists")
    parser.add_argument("--no-live-probes", action="store_true", help="Disable live DNS probes in scorecard")
    parser.add_argument("--no-delta", action="store_true", help="Disable delta circuit breakers (e.g., initial migration)")
    args = parser.parse_args()

    effective_skip_siem = args.skip_siem or args.vpn_only

    py = sys.executable
    scripts_dir = os.path.dirname(os.path.abspath(__file__))

    with tempfile.TemporaryDirectory(prefix="ip-lists-build-") as tmp:
        staging = os.path.join(tmp, "lists")
        reports = os.path.join(tmp, "reports")
        os.makedirs(staging, exist_ok=True)
        os.makedirs(reports, exist_ok=True)
        failed_builders: list[dict] = []

        # Seed staging with existing lists so downstream steps still have fallback inputs
        # if a single upstream builder fails.
        if os.path.isdir(args.target):
            for fname in os.listdir(args.target):
                if fname.endswith(".txt") and fname != "SHA256SUMS.txt":
                    shutil.copy2(os.path.join(args.target, fname), os.path.join(staging, fname))
            v6_target = os.path.join(args.target, "ipv6")
            if os.path.isdir(v6_target):
                os.makedirs(os.path.join(staging, "ipv6"), exist_ok=True)
                for fname in os.listdir(v6_target):
                    if fname.endswith(".txt"):
                        shutil.copy2(os.path.join(v6_target, fname), os.path.join(staging, "ipv6", fname))
            # Seed the previous run's VPN provider provenance as a fallback:
            # if this run's VPN build fails, enrichment can still attribute
            # providers from the last promoted provenance artifacts.
            prov_target = os.path.join(args.target, "provenance")
            if os.path.isdir(prov_target):
                os.makedirs(os.path.join(staging, "provenance"), exist_ok=True)
                for fname in os.listdir(prov_target):
                    if fname.endswith(".json"):
                        shutil.copy2(
                            os.path.join(prov_target, fname),
                            os.path.join(staging, "provenance", fname),
                        )

        if args.vpn_only:
            print("Running in --vpn-only mode (reusing seeded non-VPN lists, skipping enrichment & SIEM CSVs).", flush=True)
            # 1+2. IPv4 VPN list & IPv6 VPN list are independent (distinct outputs/caches).
            run_steps_parallel(
                [
                    (
                        "Build VPN list",
                        [py, os.path.join(scripts_dir, "build_ultimate_vpn_list.py"), os.path.join(staging, "ultimate_vpn_ipv4.txt"), "--report-dir", reports],
                        True,
                        900,
                    ),
                    (
                        "Build IPv6 VPN list (--vpn-only)",
                        [py, os.path.join(scripts_dir, "build_ipv6_lists.py"), staging, "--report-dir", reports, "--vpn-only", "--skip-siem"],
                        True,
                        900,
                    ),
                ],
                failures=failed_builders,
            )

            # 3. IPv4 Private Relay carve-out, Tier 2 hygiene, and preset bundles
            run_step(
                "Run Tier 2 hygiene pass & High-Confidence preset (--skip-siem)",
                [py, os.path.join(scripts_dir, "build_presets.py"), staging, "--skip-siem"],
                allow_fail=True,
                failures=failed_builders,
            )

            # 4. Keep reused residential proxy lists disjoint from any newly added VPN IPs
            if os.path.exists(os.path.join(staging, "residential_proxies_ipv4.txt")):
                run_step(
                    "Re-apply exclusions to reused Residential Proxy lists (--vpn-only)",
                    [py, os.path.join(scripts_dir, "build_residential_proxy_list.py"), staging, "--reapply-exclusions"],
                    allow_fail=True,
                    failures=failed_builders,
                )
        else:
            # 1. Datacenter Tiers (Tier 1, 2, 3)
            dc_ok = run_step(
                "Build 3-tier datacenter lists",
                [py, os.path.join(scripts_dir, "build_datacenter_tiers.py"), staging, "--report-dir", reports],
                allow_fail=True,
                failures=failed_builders,
            )

            # 2. Good Bots, AI Bots, Malware Threats, Bad Bots (must run before
            #    Tor exit builder so Tor excludes the fresh good_bots_ipv4.txt)
            run_step(
                "Build Good Bots, AI Bots, Malware Threats, and Bad Bots lists",
                [py, os.path.join(scripts_dir, "build_threat_and_bot_lists.py"), staging, "--report-dir", reports],
                allow_fail=True,
                failures=failed_builders,
            )

            # 3. Tor Exit Nodes
            run_step(
                "Build Tor exit node list",
                [py, os.path.join(scripts_dir, "build_tor_exit_list.py"), os.path.join(staging, "tor_exit_nodes_ipv4.txt"), "--report-dir", reports],
                allow_fail=True,
                failures=failed_builders,
            )

            # 4+5+6. VPN IPv4, Special Lists, and IPv6 Lists are mutually independent
            #        (distinct output files and report JSONs).
            v6_cmd = [py, os.path.join(scripts_dir, "build_ipv6_lists.py"), staging, "--report-dir", reports]
            if effective_skip_siem:
                v6_cmd.append("--skip-siem")
            par_res = run_steps_parallel(
                [
                    (
                        "Build VPN list",
                        [py, os.path.join(scripts_dir, "build_ultimate_vpn_list.py"), os.path.join(staging, "ultimate_vpn_ipv4.txt"), "--report-dir", reports],
                        True,
                        900,
                    ),
                    (
                        "Build iCloud Private Relay & Internet Scanners lists",
                        [py, os.path.join(scripts_dir, "build_special_lists.py"), staging, "--report-dir", reports],
                        True,
                        900,
                    ),
                    (
                        "Build high-value IPv6 lists",
                        v6_cmd,
                        True,
                        900,
                    ),
                ],
                failures=failed_builders,
            )
            v6_ok = par_res.get("Build high-value IPv6 lists", False)

            # 6b. Separate unannounced ranges (no origin AS in DB-IP Lite) from Tier 3
            split_cmd = [
                py,
                os.path.join(scripts_dir, "split_unannounced.py"),
                "--staging",
                staging,
                "--target",
                args.target,
            ]
            if not dc_ok:
                split_cmd.append("--skip-v4")
            if not v6_ok:
                split_cmd.append("--skip-v6")
            run_step(
                "Split Unannounced Ranges from Tier 3 Datacenters (DB-IP Lite)",
                split_cmd,
                allow_fail=True,
                failures=failed_builders,
            )

            # 7. Final Tier 2 hygiene pass, High-Confidence Preset, and SIEM Enrichment CSV
            presets_cmd = [py, os.path.join(scripts_dir, "build_presets.py"), staging]
            if effective_skip_siem:
                presets_cmd.append("--skip-siem")
            run_step(
                "Run Tier 2 hygiene pass, High-Confidence preset & SIEM CSV",
                presets_cmd,
                allow_fail=True,
                failures=failed_builders,
            )

            # 7b. Residential Proxies (optional skip on non-daily runs to limit git history bloat)
            if not args.skip_residential:
                run_step(
                    "Build Residential Proxy lists (Full + Top 100k EDL)",
                    [py, os.path.join(scripts_dir, "build_residential_proxy_list.py"), staging, "--report-dir", reports],
                    allow_fail=True,
                    failures=failed_builders,
                )
            else:
                run_step(
                    "Re-apply exclusions to reused Residential Proxy lists (--skip-residential)",
                    [py, os.path.join(scripts_dir, "build_residential_proxy_list.py"), staging, "--reapply-exclusions"],
                    allow_fail=True,
                    failures=failed_builders,
                )

            # 8 + 8b. Enrichment aggregates (DB-IP Lite) and full VPN host inventory
            #         have completely disjoint outputs (reports/enrichment.json vs
            #         staging/vpn_intel/* + reports/host_inventory_summary.json),
            #         so run them concurrently when live probes are enabled.
            enrich_step = (
                "Build enrichment aggregates (DB-IP Lite)",
                [
                    py,
                    os.path.join(scripts_dir, "build_enrichment.py"),
                    "--lists-dir",
                    staging,
                    "--report-dir",
                    reports,
                    "--target-dir",
                    args.target,
                ],
                True,
                900,
            )
            if not args.no_live_probes:
                inv_step = (
                    "Build full VPN host inventory (all providers, all hosts)",
                    [
                        py,
                        os.path.join(scripts_dir, "build_vpn_host_inventory.py"),
                        "--lists-dir",
                        staging,
                        "--report-dir",
                        reports,
                        "--prev-dir",
                        os.path.join(args.target, "vpn_intel"),
                    ],
                    True,
                    1800,
                )
                run_steps_parallel([enrich_step, inv_step], failures=failed_builders)
            else:
                run_step(enrich_step[0], enrich_step[1], allow_fail=True, failures=failed_builders)

        # Persist any failed builder steps so validate_and_score.py records them
        # in manifest.json, surfaces them in README/alerts, and prevents silent
        # builder crashes from publishing stale lists unnoticed.
        with open(os.path.join(reports, "build_failures.json"), "w", encoding="utf-8") as bf:
            json.dump({"failed_builders": failed_builders}, bf, indent=2)

        # In --vpn-only mode, step 8 above was skipped; run full VPN host inventory now.
        if args.vpn_only and not args.no_live_probes:
            run_step(
                "Build full VPN host inventory (all providers, all hosts)",
                [py, os.path.join(scripts_dir, "build_vpn_host_inventory.py"),
                 "--lists-dir", staging, "--report-dir", reports,
                 "--prev-dir", os.path.join(args.target, "vpn_intel")],
                allow_fail=True,
                timeout=1800,
            )

        # 9. Validate, enforce circuit breakers, promote safe lists, run scorecard, write manifest.json
        val_cmd = [
            py,
            os.path.join(scripts_dir, "validate_and_score.py"),
            "--staging",
            staging,
            "--target",
            args.target,
            "--report-dir",
            reports,
            "--promote",
        ]
        if not args.no_live_probes:
            val_cmd.append("--live-probes")
        if args.no_delta:
            val_cmd.append("--no-delta")
        val_cmd.append("--strict-invariants")
        run_step("Validate, promote safe lists, and run accuracy scorecard", val_cmd)

        # Drop rejected VPN report artifacts first so a tripped circuit breaker
        # never poisons lists/vpn_observed_cache.json or lists/vpn_intel/*.txt.
        manifest_file = os.path.join(args.target, "manifest.json")
        if os.path.exists(manifest_file):
            try:
                with open(manifest_file, encoding="utf-8") as mf:
                    m_doc = json.load(mf)
                v4_cb = str(m_doc.get("lists", {}).get("ultimate_vpn_ipv4", {}).get("circuit_breaker", ""))
                v6_cb = str(m_doc.get("ipv6_lists", {}).get("ultimate_vpn_ipv6", {}).get("circuit_breaker", ""))
                if v4_cb.startswith("tripped"):
                    for fn in ("vpn_observed_cache_v4.json", "vpn_tier_exclusive_v4.json"):
                        rp = os.path.join(reports, fn)
                        if os.path.exists(rp):
                            os.remove(rp)
                if v6_cb.startswith("tripped"):
                    for fn in ("vpn_observed_cache_v6.json", "vpn_tier_exclusive_v6.json"):
                        rp = os.path.join(reports, fn)
                        if os.path.exists(rp):
                            os.remove(rp)
            except Exception as e:
                print(f"[WARN] Could not inspect manifest before VPN intel step: {e}", file=sys.stderr)

        # 9b. Per-country GeoIP CIDR lists (fast ~1s when DB-IP vintage is unchanged;
        #     must precede analyze_countries.py if countries/*.txt changed).
        if not args.vpn_only:
            run_step(
                "Build per-country GeoIP CIDR lists (DB-IP Lite)",
                [
                    py,
                    os.path.join(scripts_dir, "build_country_lists.py"),
                    "--out-dir",
                    os.path.join(args.target, "countries"),
                    "--only-if-changed",
                ],
                allow_fail=True,
            )

        # 9c. Run all independent post-promote analytics & VPN intelligence steps
        #     concurrently (strictly disjoint output files).
        post_steps: list[tuple[str, list[str], bool, int]] = [
            (
                "Build VPN intelligence & merge sticky seen-IP cache",
                [
                    py,
                    os.path.join(scripts_dir, "build_vpn_intelligence.py"),
                    "--lists-dir",
                    args.target,
                    "--report-dir",
                    reports,
                ],
                True,
                900,
            ),
        ]
        if not args.vpn_only:
            post_steps.extend([
                (
                    "Analyze residential proxy IPs",
                    [
                        py,
                        os.path.join(scripts_dir, "analyze_residential_proxies.py"),
                        "--lists-dir",
                        args.target,
                        "--report-dir",
                        reports,
                    ],
                    True,
                    900,
                ),
                (
                    "Analyze all published IPv4 & IPv6 lists",
                    [
                        py,
                        os.path.join(scripts_dir, "analyze_all_lists.py"),
                        "--lists-dir",
                        args.target,
                    ],
                    True,
                    900,
                ),
                (
                    "Analyze per-country GeoIP lists (ASN classes & cross-list overlaps)",
                    [
                        py,
                        os.path.join(scripts_dir, "analyze_countries.py"),
                        "--lists-dir",
                        args.target,
                    ],
                    True,
                    900,
                ),
            ])
        if len(post_steps) > 1:
            run_steps_parallel(post_steps)
        else:
            run_step(post_steps[0][0], post_steps[0][1], allow_fail=True, timeout=900)

        # 9e. Refresh SHA256SUMS.txt so newly written vpn_intel/*.txt & countries/*.txt
        #     files are included before the workflow attests build provenance.
        run_step(
            "Refresh SHA256SUMS.txt with vpn_intel & country exports",
            [
                py,
                os.path.join(scripts_dir, "validate_and_score.py"),
                "--target",
                args.target,
                "--refresh-sums-only",
            ],
        )

        # 10. Dynamically update README.md
        run_step(
            "Update README.md from manifest.json",
            [py, os.path.join(scripts_dir, "update_readme.py"), "--manifest", os.path.join(args.target, "manifest.json")],
        )


if __name__ == "__main__":
    main()
