# Architecture

Inspectra is a single-pass CLI with explicit stages. Each stage has one job and passes typed models to the next.

```text
Target → Authorize → Resolve & pin → Checks → Findings → Risk → Reports
```

## 1. Authorize

`cli.py` parses the target and scope. `--yes` is an explicit acknowledgement; without it, a consent prompt is shown. Private and loopback addresses require `--allow-private`.

## 2. Resolve and pin

`network.py` resolves DNS once, pins the IP and reuses it for every request. The client is GET-only, redacts secrets, enforces timeouts and rate limits. An SSRF guard rejects private ranges unless explicitly allowed.

## 3. Checks

`checks/` contains small, independent modules:

- `dns.py` — resolution records
- `tls.py` — certificate expiry, self-signed and protocol checks
- `http.py` — cached primary response, status, redirects, server disclosure
- `headers.py` — security header presence
- `cookies.py` — passive cookie attribute audit (`CKI-001`..`CKI-006`); reads the cached `Set-Cookie` headers, makes no request and never records cookie values
- `csp.py` — Content-Security-Policy weakness analysis (`CSP-001`..`CSP-005`) from the cached header
- `hsts.py` — HSTS preload eligibility (`HST-001`..`HST-003`) from the cached header
- `cors.py` — CORS header review (`COR-001`..`COR-002`) from the cached headers
- `robots.py` — disallowed paths in `robots.txt`
- `security_txt.py` — RFC 9116 security.txt validation (`SEC-001`..`SEC-005`); the only check that adds a request (`/.well-known/security.txt`)
- `directories.py` — optional common-path probes
- `ports.py` — optional Nmap-based open ports
- `fingerprint.py` — technology signals from cached responses
- `loader.py` — custom check discovery

Checks run with bounded concurrency and per-host politeness. A missing Nmap binary degrades gracefully.

## 4. Findings

`models.py` defines `Finding` with rule ID, title, category, severity, confidence, description, why-it-matters, evidence, recommendation, optional `location`, fingerprint and `evidence_hash`. Findings are sorted with one shared key: severity rank (high → info), then category, rule ID, title and evidence. Every renderer uses the same order.

## 5. Risk

`analysis/` computes severity × confidence, the 0–100 posture score and the letter grade.

## 6. Reports

`report/` contains four thin renderers:

- `json_report.py` — stable machine-readable schema (`schema_version` 1.1; adds `checks_run`, `checks_skipped`, `summary_by_category` and per-finding `location` without renaming or removing existing keys)
- `markdown_report.py` — human-readable Markdown with mode/scope header, summary, category table and evidence
- `html_report.py` — self-contained HTML with inline CSS only (no scripts, fonts or external assets), light/dark themes, responsive layout and print styles
- `sarif_report.py` — SARIF 2.1.0 for CI/code-scanning upload; rule metadata includes `helpUri`, `defaultConfiguration.level`, tags and `security-severity`; each result has the correct `ruleIndex` for its deduplicated rule, `partialFingerprints` and a physical location
- `compliance.py` — optional indicative mapping from rule IDs to OWASP ASVS 4.0.3 chapters or CIS Controls v8 controls (`--compliance asvs|cis`); the mapping is added to JSON, Markdown, HTML and SARIF reports and is an aid, not a certification

Baselines are compared at this stage: `--save-baseline` writes a snapshot; `--baseline` emits only new findings.

## Batch mode and posture history

`batch.py` runs targets sequentially from a file. Each target goes through the same normalize and SSRF guard as a single scan; invalid or blocked targets are recorded in the summary and never scanned. Per-target reports are written under `<output-dir>/batch/<timestamp>/<NN_target>/`, and `history.py` appends one `history.jsonl` entry per scanned target (the same schema as single scans). With `--trend`, the previous entry for the same target string is compared before the new entry is appended, and the delta, direction and scores are added to the summary.

## Extension points

- Custom checks via `checks/loader.py`
- Replay fixtures via `replay.py`
- Batch scans and posture trend via `batch.py` and `history.py`
- Pre-commit hook via `precommit.py`

See [results](RESULTS.md), [accuracy](accuracy.md) and the [pipeline diagram](../assets/architecture.svg).
