# Contributing

Thanks for your interest. This is a small, automation-first project: the
lists are rebuilt by GitHub Actions every 3 hours, so most contributions
are to the **pipeline code, sources, or docs** — never to the generated
list files themselves.

## Ground rules

- **Do not hand-edit files under `lists/` or the AUTOGEN block of
  `README.md`.** They are regenerated on every run; changes there will be
  overwritten. `CHANGELOG.md` and `lists/feed.xml` are likewise generated
  (by `scripts/validate_and_score.py`).
- **Permanent list changes go through `config/`:** add a range to
  `config/never_block.txt` (never block it) or `config/force_block.txt`
  (always include it in threat lists), with a comment explaining why.
- **New upstream sources** must be freely redistributable, plain-text or
  JSON over HTTPS, and added with a `SourceStatus` report entry so source
  health shows up in the manifest. IPv6 sources go in
  `scripts/build_ipv6_lists.py`; keep IPv4/IPv6 parity where the data
  exists, and where it doesn't, make the gap loud (see how `ai_bots_ipv6`
  is handled) rather than silent.

## Development

Python 3.11+, standard library only (plus `curl` at runtime):

```bash
python3 -m unittest discover -s tests -v                              # unit tests
python3 scripts/validate_and_score.py --target lists --no-delta --strict-ci
python3 scripts/run_all.py                                            # full local build
```

Before opening a PR: run the unit tests and the strict validator above,
and keep the change scoped — pipeline behavior changes should say what
consumer-visible output changes (new list, new manifest field, changed
semantics) in the PR description.

## Reporting problems

- Wrong or stale list entries → open an issue with the IP/CIDR and the
  list name; check `lists/manifest.json` (`sources`,
  `allow_block_overlaps`) first — the entry may be intentional.
- Security issues → see `SECURITY.md`; please use private reporting.
