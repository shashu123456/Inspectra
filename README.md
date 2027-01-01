![Inspectra — passive security assessment for authorized targets](https://raw.githubusercontent.com/shashu123456/Inspectra/main/docs/assets/png/banner-light.png)

[![CI](https://github.com/shashu123456/Inspectra/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shashu123456/Inspectra/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/inspectra-cli?color=06B6D4)](https://pypi.org/project/inspectra-cli/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](https://github.com/shashu123456/Inspectra/blob/main/LICENSE)

Inspectra is a passive, explainable security assessment CLI for systems you own or are explicitly authorized to test. One command produces a posture score, rule-ID findings with evidence hashes, and reports in JSON, Markdown, HTML and SARIF. It never sends payloads and never exploits.

## Install

```bash
pip install inspectra-cli
```

## Run a scan

```bash
inspectra scan http://127.0.0.1:8001 --yes --skip-ports --allow-private --authorized --format html
```

Open `inspectra-report/latest/report.html`. Each scan is saved under
`inspectra-report/runs/<timestamp>_<target>/` and mirrored to
`inspectra-report/latest/`. Run history is appended to
`inspectra-report/history.jsonl`.

A live, recorded sample report is available on the [project site](https://shashu123456.github.io/Inspectra/).

## Example output

```text
Scan complete - 127.0.0.1
Target: 127.0.0.1 - http://127.0.0.1:35282
Posture: 0.0 / 100 - F
HIGH findings: 0
MEDIUM findings: 6
LOW findings: 5
INFO findings: 6
Elapsed: 2.5s
Checks run: 12
Skipped: none

Sev     Rule      Title                                       Where
-------------------------------------------------------------------
MEDIUM  CKI-001   Cookie missing Secure attribute: session    /
MEDIUM  CKI-002   Cookie missing HttpOnly attribute:          /
MEDIUM  HDR-001   Missing security header:                    GET / ->
MEDIUM  HDR-002   Missing security header:                    GET / ->
MEDIUM  HDR-003   Missing security header: X-Frame-Options    GET / -> X-Frame-Options header
MEDIUM  TLS-001   HTTPS not available                         TLS handshake to 127.0.0.1:35282
LOW     CKI-003   Cookie missing SameSite attribute:          /
LOW     HDR-004   Missing security header:                    GET / -> X-Content-Type-Options
LOW     HDR-005   Missing security header: Referrer-Policy    GET / -> Referrer-Policy header
LOW     HDR-006   Missing security header:                    GET / -> Permissions-Policy
LOW     HDR-007   Missing security header:                    GET / ->
INFO    FPR-001   Technologies identified                     Server: Werkzeug/3.1.6
INFO    HDR-008   Header should be removed: X-Powered-By      X-Powered-By: PHP/7.4.3
INFO    HTP-003   Web server software disclosed (with         Server: Werkzeug/3.1.6
INFO    ROB-002   robots.txt disallows crawler access to      /admin
INFO    ROB-003   Sitemap referenced in robots.txt            https://example.com/sitemap.xml
INFO    SEC-001   security.txt not found                      /.well-known/security.txt

Top fixes:
  1. Cookie missing Secure attribute: session  (CKI-001)
     Add the Secure attribute so the cookie is only sent over HTTPS.
...
```

Example output from a real scan of the local fixture server (12 checks). Cookie values are never shown: findings name the cookie and the
missing attribute only.

Every finding carries a rule ID, severity, confidence, evidence, why it matters, a recommendation, a fingerprint and a SHA-256 `evidence_hash`. See the [sample JSON report](https://github.com/shashu123456/Inspectra/blob/main/docs/reports/target1.json).

## What it checks

| Area | Rule prefix | What it looks for |
|------|-------------|-------------------|
| DNS | `DNS-` | Resolution and IP pinning |
| TLS | `TLS-` | Certificate expiry, self-signed, protocol versions |
| HTTP | `HTP-` | Server disclosure, error states, redirects |
| Headers | `HDR-` | Missing or weak security headers |
| Cookies | `CKI-` | Missing `Secure`/`HttpOnly`/`SameSite`, `SameSite=None` (passive, zero extra requests) |
| CSP | `CSP-` | Deep `Content-Security-Policy` analysis: `unsafe-inline`, `unsafe-eval`, wildcards, missing `default-src`/`frame-ancestors` (passive) |
| HSTS | `HST-` | HSTS preload eligibility: `max-age`, `includeSubDomains`, `preload` (passive) |
| CORS | `COR-` | Wildcard origin, wildcard with credentials (passive) |
| Robots | `ROB-` | Disallowed paths in `robots.txt` |
| security.txt | `SEC-` | RFC 9116 security.txt validation (one GET, missing file is info) |
| Directories | `DIR-` | Exposed common paths (opt-in) |
| Ports | `PRT-` | Open ports from Nmap (optional) |
| Fingerprint | `FPR-` | Technology signals from cached responses |

All 55 rule IDs across the 12 built-in checks (13 with `--directories`) are
listed in the [rule reference](https://github.com/shashu123456/Inspectra/blob/main/docs/rules.md).

### Cookie rules (passive)

| Rule | Severity | Finding | Fix |
|------|----------|---------|-----|
| `CKI-001` | medium | Cookie missing `Secure` | Add `Secure` so the cookie is only sent over HTTPS. |
| `CKI-002` | medium | Cookie missing `HttpOnly` | Add `HttpOnly` so scripts cannot read the cookie. |
| `CKI-003` | low | Cookie missing `SameSite` | Set `SameSite=Lax` or `Strict`. |
| `CKI-004` | medium | Cookie uses `SameSite=None` | Prefer `Lax`/`Strict`; if `None` is required, add `Secure`. |
| `CKI-005` | low | `__Secure-` cookie without `Secure` | Add `Secure` or remove the prefix. |
| `CKI-006` | low | `__Host-` cookie violates `Secure`/`Path=/`/no-`Domain` rules | Meet the prefix rules or remove the prefix. |

Full rule reference (all checks): [docs/rules.md](https://github.com/shashu123456/Inspectra/blob/main/docs/rules.md).

## How it works

![Inspectra assessment pipeline](https://raw.githubusercontent.com/shashu123456/Inspectra/main/docs/assets/png/architecture.png)

1. **Authorize** — `--yes` or a persisted consent gate records the scope.
2. **Resolve and pin** — DNS is resolved once; the IP is pinned; private targets require `--allow-private`.
3. **Run checks** — bounded concurrency with per-host rate limiting; the primary response is cached and reused.
4. **Build findings** — each finding is normalized with a rule ID, severity, confidence, evidence and evidence hash.
5. **Score risk** — severity × confidence drives the 0–100 posture score and letter grade.
6. **Write reports** — JSON, Markdown, HTML or SARIF, with optional baseline diffing.

Full detail: [docs/architecture.md](https://github.com/shashu123456/Inspectra/blob/main/docs/architecture.md).

## Results

| Metric | Result |
|--------|--------|
| In-scope recall | **61/61 (100%)** across 10 measured lab targets |
| Precision | **100%** — 0 unexplained false positives; 21 justified absences documented |
| Determinism | Identical findings across 3 runs per target |
| Test suite | **295 tests passed, 91% coverage** |
| Current release | `inspectra-cli` v2.12.0 |

Four additional lab targets are present but **not measured on this platform** (TLS handshake and path fixtures are unreliable on Windows). Nothing is claimed for them. See [docs/accuracy.md](https://github.com/shashu123456/Inspectra/blob/main/docs/accuracy.md) and the full [results page](https://github.com/shashu123456/Inspectra/blob/main/docs/RESULTS.md).

## Reports

| Format | Flag | Use |
|--------|------|-----|
| JSON | `--format json` | Stable schema (`schema_version` 1.1) with `summary_by_category`, `checks_run` and per-finding `location` |
| Markdown | `--format markdown` | Human-readable report with summary, category table and evidence |
| HTML | `--format html` | Self-contained, responsive, light/dark, print-friendly |
| SARIF | `--format sarif` | SARIF 2.1.0 with rule metadata, `helpUri`, correct `ruleIndex`, tags, `security-severity` and `partialFingerprints` |

## Compliance mapping

```bash
inspectra scan https://example.com --yes --skip-ports --compliance asvs
inspectra scan https://example.com --yes --skip-ports --compliance cis
```

Adds an indicative mapping section to JSON, Markdown, HTML and SARIF reports
(OWASP ASVS 4.0.3 chapter level or CIS Controls v8 control level) from
`src/inspectra/data/compliance_map.json`. Mappings are prioritisation aids,
not a certification. Default output is unchanged without the flag.

## Use in CI

```yaml
- run: inspectra scan https://example.com --yes --skip-ports --format sarif -o inspectra.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: inspectra.sarif
```

More recipes (GitLab CI, Jenkins, pre-commit, Docker, batch jobs):
[docs/integrations.md](https://github.com/shashu123456/Inspectra/blob/main/docs/integrations.md).

### Use as a GitHub Action

Inspectra is also available as a composite GitHub Action for scanning in CI
and uploading results to GitHub Code Scanning:

The job needs `permissions: contents: read` and `security-events: write`.

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: shashu123456/Inspectra@v2.12.0
    with:
      target: https://example.com
      fail-on: high
```

Inputs: `target` (required), `fail-on`, `baseline`, `rules-dir`,
`allow-insecure`. The action scans with `--directories`, writes SARIF and
uploads it to GitHub Code Scanning.

**Publishing to the GitHub Actions Marketplace (manual step):**

1. `action.yml` is at the repository root with `name`, `description`, inputs,
   `branding` and `runs` defined, and `v2.12.0` is a published GitHub Release.
2. To list the action on the Marketplace, open the `v2.12.0` release, choose
   **Edit**, tick **Publish this Action to the GitHub Marketplace**, accept the
   Marketplace Developer Agreement and save. This requires the repository
   owner's GitHub UI session; it has not been done by automation.
3. Users reference the action by tag, for example
   `shashu123456/Inspectra@v2.12.0`.

## Batch mode

```bash
inspectra batch targets.txt --yes --skip-ports --format html --trend
```

`targets.txt` lists one target per line; blank lines and lines starting with `#`
are ignored (maximum 100 unique targets). Each target goes through the same
consent gate and SSRF guard as a single scan, targets run sequentially (never
in parallel), and each target's reports are written under
`inspectra-report/batch/<timestamp>/<target>/`. `--summary PATH` writes a JSON
summary (default `inspectra-report/batch-summary.json`). `--trend` compares
each target with its previous entry in `inspectra-report/history.jsonl` and
reports the posture change. Invalid or blocked targets are listed with status
`invalid` or `blocked` and are never scanned; the exit code is 2 when any
target was invalid, blocked or failed. See
[docs/usage.md](https://github.com/shashu123456/Inspectra/blob/main/docs/usage.md#batch-mode-multi-target).

## Baselines

```bash
inspectra scan https://example.com --yes --skip-ports --save-baseline baseline.json
inspectra scan https://example.com --yes --skip-ports --baseline baseline.json --fail-on high
```

Fail the run when new findings appear; unchanged findings stay quiet.

## Safety and scope

- GET-only requests, no payloads, no exploitation.
- SSRF guard: DNS resolved once, IP pinned, private ranges blocked by default.
- Consent gate required before any scan; `--yes` is an explicit acknowledgement.
- Secrets and header values are redacted before serialization.
- Missing Nmap degrades gracefully; it is not a fatal error.

Out of scope: exploitation, credential cracking, vulnerability chaining, authentication bypass and unauthorized targets. See [THREAT_MODEL.md](https://github.com/shashu123456/Inspectra/blob/main/THREAT_MODEL.md).

## Supply chain

- Third-party GitHub Actions are pinned to commit SHAs in all workflows;
  Dependabot tracks pip, Docker and Actions updates weekly.
- CodeQL for Python runs on pushes, pull requests and a weekly schedule;
  OpenSSF Scorecard runs on `main` and publishes SARIF to code scanning.
- Release publishing uses PyPI trusted publishing (OIDC, no stored token) and
  each workflow declares least-privilege permissions. Secret scanning push
  protection, Dependabot alerts/security updates and branch protection (CI
  checks `test (3.11)` and `test (3.12)` required on `main`) are enabled.
  Details: [SECURITY.md](https://github.com/shashu123456/Inspectra/blob/main/SECURITY.md).

## Proof

- [Results and sample output](https://github.com/shashu123456/Inspectra/blob/main/docs/RESULTS.md)
- [Integrations and distribution recipes](https://github.com/shashu123456/Inspectra/blob/main/docs/integrations.md)
- [Engineering notes (3 posts)](https://github.com/shashu123456/Inspectra/tree/main/docs/posts)
- [Writing on the project site](https://shashu123456.github.io/Inspectra/posts/index.html)
- [Verified resume and LinkedIn material](https://github.com/shashu123456/Inspectra/blob/main/docs/career.md)
- [Accuracy benchmark](https://github.com/shashu123456/Inspectra/blob/main/docs/accuracy.md)
- [Evidence log](https://github.com/shashu123456/Inspectra/blob/main/docs/EVIDENCE.md)
- [Live sample report](https://shashu123456.github.io/Inspectra/)
- [CI workflow](https://github.com/shashu123456/Inspectra/blob/main/.github/workflows/ci.yml)

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](https://github.com/shashu123456/Inspectra/blob/main/CONTRIBUTING.md).

## License

[MIT](https://github.com/shashu123456/Inspectra/blob/main/LICENSE) — © 2026 Inspectra contributors.
