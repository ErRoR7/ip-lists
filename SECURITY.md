# Security Policy

## Reporting a vulnerability

Report security problems privately if you can. Examples include poisoning a
published list, bypassing the validator's circuit breakers or `never_block`
enforcement, or an injection bug in the dashboard.

- If GitHub private vulnerability reporting is enabled on this repository,
  use the **Security** tab and choose **Report a vulnerability**.
- Otherwise, open a regular issue naming only the *class* of problem (no
  exploit details) and ask for a private channel.

Do not publish proof-of-concept details in a public issue before a fix ships.
Expect a reply within a few days. This is a personal project, so timelines
are best-effort.

## Scope notes

- Lists are only as trustworthy as their upstreams. The README and
  `docs/MANIFEST_SCHEMA.md` describe the pipeline's defenses (strict parsing,
  bogon and `never_block` checks, delta circuit breakers, and the SHA-256
  manifest). Open a normal issue for a wrong upstream entry.
- Verify downloads against `lists/SHA256SUMS.txt`. In change-controlled
  environments, pin commit-SHA URLs (see `docs/MANIFEST_SCHEMA.md`).
