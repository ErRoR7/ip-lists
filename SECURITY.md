# Security Policy

## Reporting a vulnerability

If you find a security problem in this project — for example a way to poison
a published list, a bypass of the validator's circuit breakers or
`never_block` enforcement, or an injection issue in the dashboard — please
report it privately:

- **Preferred:** GitHub's private vulnerability reporting — go to the
  repository's **Security** tab → **Report a vulnerability**.
- **Alternative:** open a regular issue describing the *class* of problem
  (without exploit details) and ask for a private channel.

Please do not publish proof-of-concept details in a public issue before a
fix is available. You can expect an acknowledgement within a few days; this
is a personal project, so timelines are best-effort.

## Scope notes

- The lists are only as trustworthy as their upstreams; the pipeline's
  defenses (strict parsing, bogon/never-block checks, delta circuit
  breakers, SHA-256 manifest) are described in the README and
  `docs/MANIFEST_SCHEMA.md`. Reports that a specific upstream entry is
  wrong are data-quality issues — a normal issue is fine for those.
- Consumers should verify downloads against `lists/SHA256SUMS.txt` and,
  for change-controlled environments, pin commit-SHA URLs (see
  `docs/MANIFEST_SCHEMA.md`).
