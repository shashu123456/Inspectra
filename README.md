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
Target           127.0.0.1 - http://127.0.0.1:8001
Posture          61.6 / 100 - D
HIGH findings    0
MEDIUM findings  2
LOW findings     0
INFO findings    1
Elapsed          3.2s
Checks run       7
Skipped          none

Sev   Rule     Title                                     Where
MEDIUM HDR-001  Missing security header: Header not present in the HTTP
MEDIUM TLS-001  HTTPS not available TLS handshake to 127.0.0.1:8001 failed
INFO   HTP-003  Web server software disclosed (with Server: Python/3.11.9

Next:
  Open report:  /path/to/inspectra-report/runs/<ts>_127_0_0_1_8001
  Open HTML:    /path/to/inspectra-report/runs/<ts>_127_0_0_1_8001/report.html
  Re-run JSON:  inspectra scan http://127.0.0.1:8001 --yes --format json -o /path/to/runs/<ts>/report.json
  Re-run SARIF: inspectra scan http://127.0.0.1:8001 --yes --format sarif -o /path/to/runs/<ts>/report.sarif
  History:      /path/to/inspectra-report/latest (latest run)
                /path/to/inspectra-report (all runs)
```

Every finding carries a rule ID, severity, confidence, evidence, why it matters, a recommendation, a fingerprint and a SHA-256 `evidence_hash`. See the [sample JSON report](https://github.com/shashu123456/Inspectra/blob/main/docs/reports/target1.json).

## What it checks

| Area | Rule prefix | What it looks for |
|------|-------------|-------------------|
| DNS | `DNS-` | Resolution and IP pinning |
| TLS | `TLS-` | Certificate expiry, self-signed, protocol versions |
| HTTP | `HTP-` | Server disclosure, error states, redirects |
| Headers | `HDR-` | Missing or weak security headers |
| Robots | `ROB-` | Disallowed paths in `robots.txt` |
| Directories | `DIR-` | Exposed common paths (opt-in) |
| Ports | `PRT-` | Open ports from Nmap (optional) |
| Fingerprint | `FPR-` | Technology signals from cached responses |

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
| In-scope recall | **49/49 (100%)** across 8 measured lab targets |
| Precision | **100%** — 0 unexplained false positives; 9 justified absences documented |
| Determinism | Identical findings across 3 runs per target |
| Test suite | **220 tests passed, 89% coverage** |
| Current release | `inspectra-cli` v2.3.6 |

Four additional lab targets are present but **not measured on this platform** (TLS handshake and path fixtures are unreliable on Windows). Nothing is claimed for them. See [docs/accuracy.md](https://github.com/shashu123456/Inspectra/blob/main/docs/accuracy.md) and the full [results page](https://github.com/shashu123456/Inspectra/blob/main/docs/RESULTS.md).

## Reports

| Format | Flag | Use |
|--------|------|-----|
| JSON | `--format json` | Stable, machine-readable schema |
| Markdown | `--format markdown` | Human-readable report |
| HTML | `--format html` | Self-contained, shareable report |
| SARIF | `--format sarif` | CI and code-scanning upload |

## Use in CI

```yaml
- run: inspectra scan https://example.com --yes --skip-ports --format sarif -o inspectra.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: inspectra.sarif
```

### Use as a GitHub Action

Inspectra is also available as a composite GitHub Action for scanning in CI
and uploading results to GitHub Code Scanning:

```yaml
- uses: shashu123456/Inspectra@main
  with:
    target: https://example.com
    fail-on: high
    format: sarif
```

**Publishing to the GitHub Actions Marketplace:**

1. Ensure `action.yml` is at the repo root with `name`, `description`, `inputs`, `branding`, and `runs` defined.
2. Tag a release: `git tag v2.x.x && git push origin v2.x.x`
3. Create a GitHub Release from the tag.
4. In the release flow, the action is automatically published to the
   [GitHub Actions Marketplace](https://github.com/marketplace) when the
   release is published (or publish manually via the Marketplace dashboard).
5. Users reference it as `shashu123456/Inspectra@v2.x.x` in their workflows.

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

## Proof

- [Results and sample output](https://github.com/shashu123456/Inspectra/blob/main/docs/RESULTS.md)
- [Accuracy benchmark](https://github.com/shashu123456/Inspectra/blob/main/docs/accuracy.md)
- [Evidence log](https://github.com/shashu123456/Inspectra/blob/main/docs/EVIDENCE.md)
- [Live sample report](https://shashu123456.github.io/Inspectra/)
- [CI workflow](https://github.com/shashu123456/Inspectra/blob/main/.github/workflows/ci.yml)

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](https://github.com/shashu123456/Inspectra/blob/main/CONTRIBUTING.md).

## License

[MIT](https://github.com/shashu123456/Inspectra/blob/main/LICENSE) — © 2026 Inspectra contributors.
