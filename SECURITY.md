# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.12.x  | Yes       |
| < 2.12  | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in Inspectra itself, please report
it responsibly:

1. **Do not** open a public issue for security problems.
2. Use GitHub's **"Report a vulnerability"** (Security → Advisories) so the
   report stays private, or contact the maintainers through the repository's
   listed contact.
3. Include reproduction steps, affected version and impact assessment.

You can expect an initial response within 7 days and a fix or mitigation
plan within 30 days for accepted reports.

## Scope

In scope: the Inspectra codebase, its reports, and the data files it ships
(including the SSRF guard, secret redaction, replay fixtures, release
workflows and packaged artifacts).

Out of scope: vulnerabilities in scanned targets. Inspectra is an
assessment tool; findings about a target belong to the target's owner.

## Safe Harbor

We consider good-faith research against your own instances of Inspectra to
be authorized and will not pursue legal action for responsible disclosure.

## Supply-chain controls

- **PyPI trusted publishing:** releases are published from
  `.github/workflows/release.yml` with short-lived OIDC credentials
  (`id-token: write`) and no stored PyPI API token. Versions on PyPI are
  immutable; a broken release gets a new patch version.
- **Least-privilege workflows:** every workflow declares top-level
  `permissions: contents: read`; write permissions are granted only to the
  job that needs them (Pages, Docker GHCR, CodeQL SARIF, Scorecard).
- **Pinned actions:** third-party GitHub Actions are pinned to full commit
  SHAs with a version comment; Dependabot keeps them current.
- **Dependency updates:** `.github/dependabot.yml` checks pip, Docker and
  GitHub Actions dependencies weekly.
- **Static analysis:** `.github/workflows/codeql.yml` runs CodeQL for Python
  on pushes, pull requests and a weekly schedule.
- **OpenSSF Scorecard:** `.github/workflows/scorecard.yml` publishes
  Scorecard results for the public repository and uploads SARIF to code
  scanning.
- **Redaction:** cookie values and secret header values are never included
  in findings, logs or reports; tests assert this.

## Release verification

Each release tag `vX.Y.Z` must pass CI, build and `twine check`, publish to
PyPI via trusted publishing, and install cleanly in a fresh virtual
environment (`pip install inspectra-cli==X.Y.Z`, `inspectra --version`).
