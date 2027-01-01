# Deterministic findings: evidence hashes, replay fixtures and baseline diffing

*Part 2 of 3 — Inspectra engineering notes. Repo:
[shashu123456/Inspectra](https://github.com/shashu123456/Inspectra) · Package:
[inspectra-cli](https://pypi.org/project/inspectra-cli/)*

A scanner that reports different findings on two identical runs is hard to
trust in CI. Inspectra treats findings as data with a stable identity, and
that identity powers replay testing, baselines and code-scanning uploads.

## One finding, one stable identity

Every finding has a rule ID (for example `CKI-001` or `CSP-002`), severity,
confidence, evidence lines, a recommendation, a SHA-256 `evidence_hash` over
the canonical JSON of the evidence, and a fingerprint derived from the rule
ID, target base URL and primary evidence. Findings are sorted with one shared
key (severity rank, category, rule ID, title, evidence) used by JSON,
Markdown, HTML and SARIF renderers, and checks run in a fixed order even when
bounded concurrency is on.

Consequences:

- Two scans of the same fixture produce the same finding set and order.
- The benchmark reruns every measured target three times and fails if the
  finding sets differ (`deterministic=YES` across all 10 measured targets).
- SARIF results carry `partialFingerprints`, so code scanning can track a
  finding across commits even when line numbers change.

## Replay fixtures: tests without the network

`--save-fixtures DIR` records every HTTP request and response through a
wrapper around the rate-limited client. `--replay DIR` serves those responses
back offline: no sockets, no DNS, no TLS handshake. Checks that need raw
sockets (DNS, ports, TLS) are reported as skipped, so a replayed report is
explicitly a subset of a live one. Empty or missing fixture directories fail
with exit code 2 instead of silently producing zero findings.

That makes CI deterministic and fast: the test suite runs against local
servers and fixtures, and a changed fixture is a reviewable diff.

## Baselines and CI gates

For day-two use, the question is usually "what is new?" instead of "what
exists?".

```bash
inspectra scan https://app.example.com --yes --skip-ports --save-baseline baseline.json
inspectra scan https://app.example.com --yes --skip-ports --baseline baseline.json --fail-on high
```

The second run classifies findings against the saved fingerprints; only new
findings at or above `--fail-on` make the command exit non-zero. Existing
findings stay quiet, so a team can adopt the scanner without a 200-item
backlog blocking every pipeline on day one. Reports still show the full
inventory, and the JSON report carries the baseline summary.

## Replay, baselines and SARIF together

The CI recipe is short: scan to SARIF with `--fail-on high`, upload the SARIF
to code scanning, keep a baseline for known accepted findings, and let the
exit code gate the build. Around that, batch mode writes one JSON summary
across targets and compares each target with its previous `history.jsonl`
entry, which gives a lightweight posture trend without a hosted service.

**Verified numbers (v2.12.0):** JSON schema 1.1, SARIF 2.1.0 with rule
metadata and `partialFingerprints`, 295 tests at 91% coverage, 10 measured lab
targets at 100% in-scope recall and 100% precision, deterministic across 3
runs each. Docs: https://github.com/shashu123456/Inspectra/blob/main/docs/RESULTS.md

*Tags: devsecops, sarif, testing, ci, python*
