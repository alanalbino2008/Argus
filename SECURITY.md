# Security Policy

## Supported versions

Only the latest release on `main` receives security fixes.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately to the
repository owner (via GitHub's private vulnerability reporting when the repository is public, or by
contacting the owner through their GitHub profile). Include steps to reproduce, impact, and any
proof of concept.

You can expect an acknowledgement within 7 days. Good-faith research that avoids privacy
violations, data destruction and service disruption is welcome, and will be credited in the
changelog if you wish.

## Acceptable use

Argus is for **authorised** security research, bug bounty programmes within their published
scope, CTFs, education, and assessment of infrastructure you own. Every scan requires a stated
purpose and confirmation of authorisation, and is recorded in a tamper-evident audit log.
Using Argus against systems or people without permission may be illegal (e.g. the UK Computer
Misuse Act 1990) and is not supported.

## Security design

See the *Security Model* section of the README and
[`docs/explained/03-platform-security.md`](docs/explained/03-platform-security.md). The most recent
full audit, covering what was attacked, what held and what was fixed, is
[`docs/explained/128-security-audit.md`](docs/explained/128-security-audit.md).

## Running Argus securely

Follow the [go-live checklist](docs/PRODUCTION.md). A production server (`ARGUS_ENVIRONMENT=production`,
the default in the container image and Helm chart) refuses to start with an unsafe configuration.
Check yours at any time with `argus --preflight`.

## Verifying a release

Release images are signed with Sigstore (keyless) and carry SLSA build provenance. See
[`docs/explained/98-supply-chain-security.md`](docs/explained/98-supply-chain-security.md) for the
`cosign verify` command.
