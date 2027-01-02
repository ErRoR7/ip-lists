#!/usr/bin/env python3
"""
tests/e2e_dashboard.py
Headless Chromium E2E smoke test for the ErRoR7/ip-lists dashboard.

Verifies:
  1. Modular index.html + assets/css/styles.css + assets/js/*.js load with 0 JS/console errors.
  2. Core panels render (Scorecard, Feed Catalog, Country GeoIP Lists, List Builder + Countries/VPN pickers).
  3. Interactive modal flows & pivots:
     - Country Analysis (?country_analysis=US) -> Cross-List Overlap + All Countries Analysis pivot
     - VPN Fleet & Per-Provider Analysis (?vpn_analysis=AirVPN) -> All VPNs Analysis pivot
     - VPN All Hosts modal (?modal=vpn-hosts)
     - Diff Tool with Country/VPN optgroups
     - Device & SIEM Setup Geo-Blocking & CLI/MMDB/Cosign tabs
  4. Zero horizontal overflow at desktop (1280px) and mobile (375px) viewports.
"""

from __future__ import annotations

import http.server
import os
import re
import socketserver
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_e2e() -> int:
    from playwright.sync_api import sync_playwright

    os.chdir(ROOT)

    class QuietHandler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):  # noqa: ANN002
            pass

    httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), QuietHandler)
    httpd.daemon_threads = True
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    errors: list[str] = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            ctx = browser.new_context(viewport={"width": 1280, "height": 900}, service_workers="block")
            page = ctx.new_page()
            page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
            page.on(
                "console",
                lambda m: errors.append(f"console.{m.type}: {m.text}") if m.type == "error" else None,
            )
            # Stub external HTTPS API calls (RIPEstat / DoH / ipwho.is) so tests run deterministically offline
            page.route(
                re.compile(r"^https://"),
                lambda r: r.fulfill(status=200, content_type="application/json", body="{}"),
            )
            # Optional rolling history artifact may not exist yet on disk; fulfill empty JSON to avoid spurious 404 console.error
            if not os.path.exists(os.path.join(ROOT, "lists", "vpn_intel", "ip_history.json")):
                page.route(
                    re.compile(r"/lists/vpn_intel/ip_history\.json"),
                    lambda r: r.fulfill(status=200, content_type="application/json", body="{}"),
                )

            base_url = f"http://127.0.0.1:{port}/index.html"
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_selector("#scorecard-tbody tr")
            page.wait_for_selector("#catalog-container tr.click-row")
            page.wait_for_selector("#countries-grid .country-row")
            page.wait_for_selector("#builder-country-select option[value='US']", state="attached")
            page.wait_for_selector("#builder-vpn-select option[value='airvpn']", state="attached")

            # Add & Subtract Countries + VPNs in List Builder and verify chips & Live Custom API URL
            page.select_option("#builder-country-select", "US")
            page.click("[data-action='builder-add-country']")
            page.select_option("#builder-vpn-select", "airvpn")
            page.click("[data-action='builder-add-vpn']")
            chips_txt = page.inner_text("#builder-extra-pickers")
            assert "United States (US)" in chips_txt, f"Expected US chip in builder, got: {chips_txt}"
            assert "AirVPN (VPN)" in chips_txt, f"Expected AirVPN chip in builder, got: {chips_txt}"
            live_url = page.input_value("#live-url-input")
            assert "/v1/custom?" in live_url and "country%3AUS" in live_url and "vpn%3Aairvpn" in live_url, f"Expected Live Custom API URL, got: {live_url}"

            # Subtract a Country (CA) and switch AirVPN from + Add to - Sub
            page.select_option("#builder-country-select", "CA")
            page.click("[data-action='builder-sub-country']")
            page.select_option("#builder-vpn-select", "airvpn")
            page.click("[data-action='builder-sub-vpn']")
            sub_chips = page.locator("#builder-extra-pickers .chip-sub").all_inner_texts()
            assert any("Canada (CA)" in t for t in sub_chips), f"Expected subtracted CA chip, got: {sub_chips}"
            assert any("AirVPN (VPN)" in t for t in sub_chips), f"Expected subtracted AirVPN chip, got: {sub_chips}"
            live_url_sub = page.input_value("#live-url-input")
            assert "excl=" in live_url_sub and "country%3ACA" in live_url_sub and "vpn%3Aairvpn" in live_url_sub, f"Expected excl params in Live Custom API URL, got: {live_url_sub}"
            assert "lists=country%3AUS" in live_url_sub or "country%3AUS" in live_url_sub, f"Expected US still included, got: {live_url_sub}"
            # Remove subtracted CA chip and verify excl updates
            page.click("[data-action='builder-remove-excl-extra'][data-key='country:CA']")
            live_url_after = page.input_value("#live-url-input")
            assert "country%3ACA" not in live_url_after and "vpn%3Aairvpn" in live_url_after, f"Expected CA removed from excl, got: {live_url_after}"

            # Intersect with a Country, add an ASN, verify ruleset name enable/disable, prefix warning & guardrails
            assert page.is_disabled("#opt-ruleset-name"), "Ruleset name should be disabled when format is plain txt"
            page.select_option("#opt-export-format", "mikrotik")
            assert not page.is_disabled("#opt-ruleset-name"), "Ruleset name should be enabled for mikrotik"
            page.select_option("#builder-country-select", "DE")
            page.click("[data-action='builder-int-country']")
            page.fill("#builder-asn-input", "AS13335")
            page.click("[data-action='builder-sub-asn']")
            page.fill("#opt-ruleset-name", "edge_custom")
            page.fill("#opt-min-prefix", "28")
            page.fill("#opt-max-prefix", "16")
            page.wait_for_function("() => document.getElementById('builder-guardrail-warn')?.style.display === 'block'")
            assert "cannot exceed" in page.inner_text("#builder-guardrail-warn").lower()
            page.fill("#opt-min-prefix", "16")
            page.fill("#opt-max-prefix", "")
            page.fill("#opt-limit", "5000")
            # onRulesetNameInput / onCustomExcludeInput debounce syncLiveUrlBox by 200-250ms
            page.wait_for_function(
                "() => { const v = document.getElementById('live-url-input')?.value || ''; return v.includes('name=edge_custom') && v.includes('min_prefix=16') && v.includes('limit=5000'); }"
            )
            live_url_full = page.input_value("#live-url-input")
            assert "intersect=country%3ADE" in live_url_full, live_url_full
            assert "asn%3A13335" in live_url_full, live_url_full
            assert "name=edge_custom" in live_url_full, live_url_full
            assert "min_prefix=16" in live_url_full and "limit=5000" in live_url_full, live_url_full

            # Verify Merge & Export live output preview & Open in Diff button
            page.select_option("#opt-export-format", "txt")
            page.click("#btn-clear-sel")
            page.click("#builder-groups input[data-toggle-key='tor_exit_nodes_ipv4']")
            page.click("#btn-merge-now")
            page.wait_for_selector("#merged-preview-details", state="visible")
            page.wait_for_selector("#btn-diff-merged", state="visible")
            page.click("#btn-diff-merged")
            assert page.input_value("#diff-input-a").strip() != "", "Open in Diff should populate Set A"

            # Verify API Explorer modal deep link (?modal=api) + modal tooltip Escape behavior
            page.goto(f"{base_url}?modal=api", wait_until="networkidle")
            page.wait_for_selector("#sources-modal.open")
            assert "Dynamic Auto-Updating Custom List" in page.inner_text("#sources-modal-body")
            assert "/v1/custom" in page.input_value("#api-path-0")
            assert "/v1/lookup/bulk" in page.input_value("#api-path-2")
            modal_tip_btn = page.locator("#sources-modal-body .help-tip-btn[popovertarget='tip-modal-api-cache']")
            modal_tip_btn.click()
            page.wait_for_function(
                "() => document.getElementById('tip-modal-api-cache')?.matches(':popover-open') === true"
                " && document.querySelector(\"#sources-modal-body .help-tip-btn[popovertarget='tip-modal-api-cache']\")?.getAttribute('aria-expanded') === 'true'"
            )
            page.keyboard.press("Escape")
            page.wait_for_function(
                "() => document.getElementById('tip-modal-api-cache')?.matches(':popover-open') === false"
            )
            assert page.locator("#sources-modal.open").count() == 1, "Escape on modal tooltip must not close the modal"
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_selector("#scorecard-tbody tr")

            # Verify Geo-Blocking & CLI/MMDB/Cosign setup tabs
            page.click("#setup-tabs button[data-setup='geoblocking']")
            assert "countries/us_ipv4.txt" in page.inner_text("#setup-content")
            page.click("#setup-tabs button[data-setup='cli_mmdb']")
            assert "cosign verify-blob" in page.inner_text("#setup-content")

            # Verify Diff Tool includes Country & VPN optgroups
            page.click("#lookup-mode-tabs button[data-mode='diff']")
            diff_opts = page.evaluate(
                "[...document.querySelectorAll('#diff-select-b optgroup')].map(g => g.label)"
            )
            assert any("Country" in lbl for lbl in diff_opts), f"Missing Country optgroup in Diff Tool: {diff_opts}"
            assert any("VPN" in lbl for lbl in diff_opts), f"Missing VPN optgroup in Diff Tool: {diff_opts}"

            # Verify Country Analysis deep link + Cross-List Overlap + All Countries pivot
            page.goto(f"{base_url}?country_analysis=US", wait_until="networkidle")
            page.wait_for_selector("#sources-modal.open")
            page.wait_for_selector("#country-anl-list-wrap table")
            modal_txt = page.inner_text("#sources-modal-body").lower()
            assert "1. prefix length distribution" in modal_txt
            assert "4. cross-list overlap check" in modal_txt
            page.click("#sources-modal-body [data-action='countries-analysis']")
            assert "1. allocation concentration" in page.inner_text("#sources-modal-body").lower()

            # Verify Per-Provider VPN Analysis deep link + All VPNs pivot
            page.goto(f"{base_url}?vpn_analysis=AirVPN", wait_until="networkidle")
            page.wait_for_selector("#sources-modal.open")
            page.wait_for_selector("#sources-modal-body .anl-kpi-grid")
            assert "1. top hosting asns" in page.inner_text("#sources-modal-body").lower()
            page.click("#sources-modal-body [data-action='vpn-analysis']")
            page.wait_for_selector("#sources-modal-body .anl-kpi-grid")
            assert "top 15 hosting asns" in page.inner_text("#sources-modal-body").lower()

            # Verify VPN All Hosts modal (?modal=vpn-hosts)
            page.goto(f"{base_url}?modal=vpn-hosts", wait_until="networkidle")
            page.wait_for_selector("#sources-modal.open")
            assert "all vpn hosts" in page.inner_text("#sources-modal-title").lower()

            # Verify theme toggle flips data-theme and aria-pressed
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_selector("#scorecard-tbody tr")
            before_theme = page.get_attribute("html", "data-theme")
            page.click("#theme-toggle")
            after_theme = page.get_attribute("html", "data-theme")
            assert before_theme != after_theme, f"Theme did not toggle: {before_theme}"
            page.click("#theme-toggle")

            # Verify Enter inside ASN builder input triggers + Add
            page.fill("#builder-asn-input", "AS15169")
            page.press("#builder-asn-input", "Enter")
            page.wait_for_function("() => document.getElementById('builder-extra-pickers')?.innerText.includes('AS15169')")

            # Verify accessible help toggletips (? badges) and Help Guide modal
            tip_btn = page.locator(".help-tip-btn[popovertarget='tip-lookup-panel']")
            assert tip_btn.get_attribute("aria-expanded") == "false"
            tip_btn.click()
            page.wait_for_function(
                "() => document.getElementById('tip-lookup-panel')?.matches(':popover-open') === true"
                " && document.querySelector(\".help-tip-btn[popovertarget='tip-lookup-panel']\")?.getAttribute('aria-expanded') === 'true'"
            )
            assert page.get_attribute("#tip-lookup-panel", "role") == "tooltip"
            page.keyboard.press("Escape")
            page.wait_for_function(
                "() => document.getElementById('tip-lookup-panel')?.matches(':popover-open') === false"
                " && document.querySelector(\".help-tip-btn[popovertarget='tip-lookup-panel']\")?.getAttribute('aria-expanded') === 'false'"
            )
            page.click("#shortcuts-btn")
            page.wait_for_selector("#sources-modal.open")
            help_txt = page.inner_text("#sources-modal-body").lower()
            assert "quick start guide" in help_txt and "architecture handbook" in help_txt
            page.keyboard.press("Escape")

            # Mobile & desktop overflow check on home view
            for width in (1280, 375):
                page.set_viewport_size({"width": width, "height": 900})
                page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
                ov = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                assert ov <= 1, f"Horizontal overflow {ov}px at {width}px"

            browser.close()
    finally:
        httpd.shutdown()

    assert not errors, f"Browser errors: {errors}"
    print("OK: Playwright E2E dashboard test passed (0 errors, 0 overflow, all interactive flows verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_e2e())
