# Inspectra results

All numbers below are recorded from repository runs. Nothing here depends on public users, downloads or third-party endorsements.

## Accuracy

Source: [docs/accuracy.md](accuracy.md).

| Metric | Value | Meaning |
|--------|-------|---------|
| In-scope recall | 49/49 (100%) | Every expected in-scope finding was emitted |
| Precision | 100% | All emitted findings were in scope |
| Emitted findings | 58 | Total across measured workspaces |
| Justified absences | 9 | Expected-but-absent cases documented with reason |
| Unexplained false positives | 0 | No unexplained emitted findings |
| Deterministic | Yes | Identical results across 3 runs per target |
| Measured targets | 8 | `target1`, `2`, `3`, `6`, `9`, `10`, `11`, `12` |

Four lab targets are present but **not measured on this platform** (TLS handshake and path fixtures are unreliable on Windows). They are excluded from all figures above.

## Performance

Source: [docs/benchmark.md](benchmark.md). Generated 2026-11-16 on localhost, Python 3.11.9, Windows, with `--skip-ports --allow-private --authorized`.

| Scenario | Serial | Concurrent | Identical reports |
|----------|--------|------------|-------------------|
| Fixture replay (average per target) | 0.103 s | 0.023 s | Yes |
| Live `target1` spot check | same | same | Yes — `HDR-001`, `HTP-003`, `TLS-001` |

The full 12-target live timed run could **not** be completed in the sandbox, so no aggregate live speedup is claimed.

## Test suite

Verified locally on 2027-01-01 (v2.4.0):

```text
241 tests collected, 241 passed (exit 0)
TOTAL    1991 statements    197 missed    90%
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

Real output from v2.4.0 against the local fixture server with a cookie finding:

```text
Scan complete - 127.0.0.1
Target: 127.0.0.1 - http://127.0.0.1:7591
Posture: 0.0 / 100 - F
HIGH findings: 0
MEDIUM findings: 6
LOW findings: 5
INFO findings: 5
Elapsed: 2.5s
Checks run: 8
Skipped: none

Sev     Rule      Title                                       Where
-------------------------------------------------------------------
MEDIUM  CKI-001   Cookie missing Secure attribute: session    /
MEDIUM  CKI-002   Cookie missing HttpOnly attribute:          /
MEDIUM  HDR-001   Missing security header:                    GET / ->
MEDIUM  HDR-002   Missing security header:                    GET / ->
MEDIUM  HDR-003   Missing security header: X-Frame-Options    GET / -> X-Frame-Options header
MEDIUM  TLS-001   HTTPS not available                         TLS handshake to 127.0.0.1:7591
LOW     CKI-003   Cookie missing SameSite attribute:          /
...
```

## Reports produced

| Format | File | Notes |
|--------|------|-------|
| JSON | `inspectra-report/runs/<ts>_<target>/report.json` | Stable schema 1.1, evidence hashes, `summary_by_category`, `location` |
| HTML | `inspectra-report/runs/<ts>_<target>/report.html` | Self-contained, light/dark, print-friendly, no external assets |
| Markdown | `inspectra-report/runs/<ts>_<target>/report.md` | Human-readable summary with category table |
| SARIF | `inspectra-report/runs/<ts>_<target>/report.sarif` | CI/code-scanning upload with rule metadata |

## Release and CI

- PyPI: [`inspectra-cli` v2.4.0](https://pypi.org/project/inspectra-cli/)
- CI: [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
- Documented release workflow runs (from the master handoff): CI `44602078722`, Docker `44602207462`, Release `44602207465`.

## Health endpoint

Inspectra is a local CLI, not a hosted service. There is no API health endpoint and no health link is included. Readiness is demonstrated by the passing CI workflow, the test suite and the sample reports above.
