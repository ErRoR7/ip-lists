# Contributing

Thanks for your interest. GitHub Actions rebuilds the lists every 3 hours,
so most contributions change the **pipeline code, sources, dashboard, Worker,
or docs** rather than the generated list files.

New to the codebase? Start with:
- **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** — system overview, repo map, pipeline DAG, frontend CSP rules, and local setup.
- **[`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md)** — step-by-step recipes for adding feeds, new lists, VPN providers, export formats, UI features, and troubleshooting CI.

## Ground rules

- **Do not hand-edit files under `lists/` or the AUTOGEN block of
  `README.md`.** Every run regenerates them and overwrites manual edits.
  `scripts/validate_and_score.py` also generates `CHANGELOG.md` and
  `lists/feed.xml`.
- **Permanent list changes go through `config/`.** Add a range to
  `config/never_block.txt` (never block it) or `config/force_block.txt`
  (always include it in threat lists), with a comment explaining why.
- **New upstream sources** must be freely redistributable and served as
  plain text or JSON over HTTPS. Record a `SourceStatus` entry so source
  health appears in the manifest, and map the source name in
  `LIST_SOURCE_MAP` inside `assets/js/core.js`. Put IPv6 sources in
  `scripts/build_ipv6_lists.py` and keep IPv4/IPv6 parity where data exists.
  When a feed is IPv4-only, make the gap explicit (as with `ai_bots_ipv6`).
- **Frontend changes must respect strict CSP:** zero inline JS handlers
  (`onclick`, `onchange`, `onsubmit`), `rel="noopener noreferrer"` on all
  `target="_blank"` links, and bump `CACHE_NAME` / `DATA_CACHE` in `sw.js`
  whenever `index.html`, CSS, or JS changes.

## Development & Verification

Python 3.11+ (standard library only, plus `curl` at runtime) and Node.js 20+
(for dashboard & Cloudflare Worker tests):

```bash
python3 -m http.server 8000                                           # serve dashboard locally
python3 -m unittest discover -s tests -v                              # Python unit tests
python3 scripts/validate_and_score.py --target lists --no-delta --strict-ci
node tests/check_dashboard.js                                         # Dashboard JS, CSP, DOM & SW checks
node tests/test_worker.js                                             # Cloudflare Worker API unit tests
python3 tests/e2e_dashboard.py                                        # optional Playwright E2E + mobile overflow
python3 scripts/run_all.py --skip-residential --skip-siem --no-live-probes
```

Before opening a PR, run the unit tests, strict validator, and JS checks above.
Keep changes scoped. If pipeline behavior changes, list any consumer-visible
impact (new list, new manifest field, or changed semantics) in the PR.

## Reporting problems

- Wrong or stale list entries: check `lists/manifest.json` (`sources`,
  `allow_block_overlaps`) first because the entry may be intentional. If it
  is wrong, open an issue with the IP/CIDR and list name (or use the
  False Positive issue template for automated triage).
- Security issues: see `SECURITY.md` and use private reporting.
