# Inspectra results

All numbers below are recorded from repository runs. Nothing here depends on public users, downloads or third-party endorsements.

## Accuracy

Source: [docs/accuracy.md](accuracy.md).

| Metric | Value | Meaning |
|--------|-------|---------|
| In-scope recall | 61/61 (100%) | Every expected in-scope finding was emitted |
| Precision | 100% | 0 unexplained false positives |
| Emitted findings | 82 | Total across measured workspaces |
| Justified absences | 21 | Expected-but-absent cases documented with reason |
| Unexplained false positives | 0 | No unexplained emitted findings |
| Deterministic | Yes | Identical results across 3 runs per target |
| Measured targets | 10 | `target1`, `2`, `3`, `6`, `9`, `10`, `11`, `12`, `13`, `14` |

`target13` (weak cookie, CSP, HSTS and CORS; no security.txt) and `target14`
(hardened headers, preload-ready HSTS, valid security.txt) were added with the
new passive checks. `target3` is now also credited with `CSP-005` because the
audited page has neither `frame-ancestors` nor `X-Frame-Options`.

Four lab targets are present but **not measured on this platform** (TLS handshake and path fixtures are unreliable on Windows). They are excluded from all figures above.

## Performance

Source: [docs/benchmark.md](benchmark.md). Generated 2026-11-16 on localhost, Python 3.11.9, Windows, with `--skip-ports --allow-private --authorized`.

| Scenario | Serial | Concurrent | Identical reports |
|----------|--------|------------|-------------------|
| Fixture replay (average per target) | 0.103 s | 0.023 s | Yes |
| Live `target1` spot check | same | same | Yes — `HDR-001`, `HTP-003`, `TLS-001` |

The full 12-target live timed run could **not** be completed in the sandbox, so no aggregate live speedup is claimed.

## Test suite

Verified locally on 2027-01-01 (v2.11.0):

```text
284 tests collected, 284 passed (exit 0) in 252.30s
TOTAL    2271 statements    211 missed    91%
ruff check .                  exit 0
ruff format --check .         exit 0
mypy src                      exit 0
```

## Sample finding

From [docs/reports/target1.json](reports/target1.json), recorded with `inspectra` v2.0.0:

```json
{
  "rule_id": "HDR-001",
  "title": "Missing security header: Strict-Transport-Security",
  "severity": "medium",
  "confidence": "medium",
  "evidence": ["Header not present in the HTTP response"],
  "evidence_hash": "42f70c2ac6396335"
}
```

Full report: [target1.json](reports/target1.json). Rendered HTML: [target1.html](reports/target1.html).

## Sample CLI output

Real output from v2.11.0 against the local fixture server with a cookie finding:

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
```

## Reports produced

| Format | File | Notes |
|--------|------|-------|
| JSON | `inspectra-report/runs/<ts>_<target>/report.json` | Stable schema 1.1, evidence hashes, `summary_by_category`, `location` |
| HTML | `inspectra-report/runs/<ts>_<target>/report.html` | Self-contained, light/dark, print-friendly, no external assets |
| Markdown | `inspectra-report/runs/<ts>_<target>/report.md` | Human-readable summary with category table |
| SARIF | `inspectra-report/runs/<ts>_<target>/report.sarif` | CI/code-scanning upload with rule metadata |

## Release and CI

- PyPI: [`inspectra-cli` v2.11.0](https://pypi.org/project/inspectra-cli/)
- GitHub Releases: v2.4.0 through v2.11.0, each with the CHANGELOG notes and PyPI wheel and sdist assets
- CI: [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
- Workflow runs (success): CI `53176144536` (main, replay test fix), CI `53175610873` (v2.10.0), Docker `53175642590`, Release/PyPI `53175642625`
- Clean venv check: `pip install inspectra-cli==2.10.0` then `inspectra --version` prints `inspectra 2.10.0`; a 12-check fixture scan emitted CKI, CSP, HST, COR and SEC rules without printing any cookie value

## Health endpoint

Inspectra is a local CLI, not a hosted service. There is no API health endpoint and no health link is included. Readiness is demonstrated by the passing CI workflow, the test suite and the sample reports above.
