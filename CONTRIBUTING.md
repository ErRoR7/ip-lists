# Contributing

Thanks for your interest. GitHub Actions rebuilds the lists every 3 hours,
so most contributions change the **pipeline code, sources, or docs** rather
than the generated list files.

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
  health appears in the manifest. Put IPv6 sources in
  `scripts/build_ipv6_lists.py` and keep IPv4/IPv6 parity where data exists.
  When a feed is IPv4-only, make the gap explicit (as with `ai_bots_ipv6`).

## Development

Python 3.11+, standard library only (plus `curl` at runtime):

```bash
python3 -m unittest discover -s tests -v                              # unit tests
python3 scripts/validate_and_score.py --target lists --no-delta --strict-ci
python3 scripts/run_all.py                                            # full local build
```

Before opening a PR, run the unit tests and strict validator above. Keep
changes scoped. If pipeline behavior changes, list any consumer-visible
impact (new list, new manifest field, or changed semantics) in the PR.

## Reporting problems

- Wrong or stale list entries: check `lists/manifest.json` (`sources`,
  `allow_block_overlaps`) first because the entry may be intentional. If it
  is wrong, open an issue with the IP/CIDR and list name.
- Security issues: see `SECURITY.md` and use private reporting.
