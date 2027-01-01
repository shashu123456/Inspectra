# Changelog

All notable changes to Inspectra are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [2.12.0] - 2027-01-01

### Added

- **Batch mode (`inspectra batch TARGETS_FILE`):** scan several targets sequentially from a text file (one target per line; blank lines and lines starting with `#` are ignored; duplicates are removed; the limit is 100 targets). Every target goes through the same normalize + consent + SSRF guard as `scan`; invalid or blocked targets are listed in the summary and never scanned. Per-target reports are written to `<output-dir>/batch/<timestamp>/<NN_target>/report.*` (JSON always, plus `html`, `markdown` or `sarif` on request), and `--compliance asvs|cis` applies to each report.
- **JSON batch summary:** `--summary PATH` (default `<output-dir>/batch-summary.json`) with `schema_version` 1.0, counts (`ok`, `blocked`, `invalid`, `error`), per-target status, posture score, grade, findings by severity, `checks_run`, duration, error and report directory.
- **Posture trend:** `--trend` compares each target with its previous entry in `history.jsonl` and adds `previous_score`, `current_score`, `delta` and `direction` to the summary and terminal output.
- **History helpers (`history.py`):** shared `history_entry`, `append_history`, `read_history`, `previous_entry` and `posture_trend`; existing `history.jsonl` entries keep the same keys and values.
- **Tests (`tests/test_batch.py`, 11 tests):** targets-file parsing (comments, blanks, duplicates, missing/empty/limit), history roundtrip with malformed lines ignored, trend directions, parser defaults, CLI end-to-end scan with summary and reports, `--trend`, blocked/invalid handling, missing file, declined consent and sequential order.

### Changed

- CLI scan history writing now delegates to `history.py`.
- README, `docs/usage.md`, `docs/architecture.md`, `docs/RESULTS.md` and `docs/EVIDENCE.md` document batch mode and posture trend.

### Supply chain and repository hardening

- **Dependabot:** `.github/dependabot.yml` covers pip, Docker and GitHub Actions weekly.
- **CodeQL:** `.github/workflows/codeql.yml` analyzes Python on pushes, pull requests and a weekly schedule with least-privilege permissions.
- **OpenSSF Scorecard:** `.github/workflows/scorecard.yml` publishes results for the public repository and uploads SARIF to code scanning.
- **Pinned actions:** every third-party GitHub Action in CI, Release, Docker, Pages, CodeQL, Scorecard and `action.yml` is pinned to a full commit SHA with a version comment.
- **Least privilege:** workflows declare top-level `permissions: contents: read`; write scopes are granted only per job. `release.yml` keeps PyPI trusted publishing (`id-token: write`) with no stored token.
- **Repository settings (applied through the GitHub API and verified):** Dependabot security updates enabled, Dependabot alerts enabled, branch protection on `main` requiring `test (3.11)` and `test (3.12)` with admin bypass allowed and force pushes/deletions disabled. Secret scanning and push protection were already enabled. Non-provider patterns and validity checks stayed disabled through the API and need the repository owner's UI (Settings → Code security).
- **SECURITY.md:** updated supported versions, scope, safe-harbor and documented supply-chain controls.

### Integrations, distribution and content

- **`docs/integrations.md`:** GitHub Action and CLI workflow recipes, batch workflow, GitLab CI, Jenkins, pre-commit (with `INSPECTRA_TARGET`), Docker build/run notes, Marketplace publication steps, and the decisions to defer an async engine and entry-point plugin system with reasons.
- **`action.yml`:** pinned actions and documented required workflow permissions; README example corrected to valid action inputs.
- **Three technical posts** in `docs/posts/` (also served from the project site at `site/posts/`): passive-only scanner and SSRF guard; deterministic findings, evidence hashes, replay and baselines; cookie/CSP/HSTS/CORS/security.txt checks.
- **Career assets:** `docs/career.md` with verified v2.12.0 numbers, resume bullets for AppSec/backend/DevSecOps roles and a LinkedIn draft; `docs/demo-recording.md` with the demo shot list and recording commands (video/asciinema remain manual because no recorder/account session is available).
- **Presentation refresh:** README, `docs/RESULTS.md`, `docs/roadmap.md`, `docs/adoption.md`, `docs/usage.md`, `docs/architecture.md`, `site/index.html`, `demo/index.html`, `examples/sample-report/*` and `site/report.*` regenerated for v2.12.0; `site/posts/index.html` added.
- **Tests:** total 295 passed, 91% coverage.

## [2.11.0] - 2027-01-01

### Added

- **Accuracy benchmark expansion:** two manually audited lab targets: `target13` (weak cookie, CSP, HSTS and CORS; no security.txt) and `target14` (hardened headers, preload-ready HSTS, valid security.txt). Measured coverage is now 10 lab targets (`target1`, `2`, `3`, `6`, `9`, `10`, `11`, `12`, `13`, `14`); four remain explicitly not measured (`target4`, `5`, `7`, `8`).
- **Audited ground-truth updates:** `target3` gains `CSP-005` (no `frame-ancestors` and no `X-Frame-Options`); older measured targets record the justified `SEC-001` informational finding; `target2` and `target3` record `HST-003`. `MAX_EXPECTED_ABSENT` raised from 3 to 5 and every entry still needs a reason.
- **Lab harness:** `target13` and `target14` added to `lab/expected.json` and `lab/docker-compose.yml`.
- **Release helper:** `scripts/prep_release_assets.py` writes GitHub Release notes from CHANGELOG and downloads the PyPI wheel and sdist.

### Changed

- **security.txt check:** a 200 response with a non-`text/plain` content type (for example an HTML fallback page) is now reported as missing (`SEC-001`) instead of malformed (`SEC-005`).
- **Presentation refresh:** README, `docs/RESULTS.md`, `docs/EVIDENCE.md`, `docs/rules.md` (CKI-005/006 moved under cookies), `docs/usage.md` (install name fixed), `docs/architecture.md`, `site/index.html`, `site/report.*` (now includes SARIF), `examples/sample-report/*` and `demo/index.html` updated to the current checks, 55 rules, test counts and benchmark results.
- **Tests:** `tests/test_security_txt.py` adds the HTML fallback case; `tests/test_accuracy_docs.py` derives the lab target numbers dynamically (284 tests in total).

### Fixed

- **Replay test stability:** the missing-response replay test removes the required root page fixture instead of an arbitrary hash-named optional fixture, so it no longer depends on check ordering.

## [2.10.0] - 2027-01-01

### Added

- **Compliance mapping (`--compliance asvs|cis`):** optional section in JSON, Markdown, HTML and SARIF (run properties) that maps each finding's rule ID to OWASP ASVS 4.0.3 chapter-level or CIS Controls v8 control-level references from `src/inspectra/data/compliance_map.json`. The section states that mappings are indicative and not a certification. Default output is unchanged when the flag is absent.
- **Compliance tests** (`tests/test_compliance.py`, 8 tests): every rule ID mapped in both frameworks, grouping, unknown rules, JSON/Markdown/HTML/SARIF rendering and CLI end-to-end.
- **Docs:** README and usage flag documentation.

## [2.9.0] - 2027-01-01

### Added

- **security.txt inspection** (`checks/security_txt.py`, RFC 9116): makes one GET to `/.well-known/security.txt` through the pinned, rate-limited client. `SEC-001` (info) reports a missing file; `SEC-002` (low) a missing `Contact`; `SEC-003` (low) a missing or invalid `Expires`; `SEC-004` (low) an expired `Expires`; `SEC-005` (low) malformed lines. Network errors degrade gracefully. In replay mode a missing fixture is treated as not fetched, so older fixture sets stay replayable; new recordings include the request.
- **security.txt tests** (`tests/test_security_txt.py`, 10 tests): valid file, missing file, missing Contact, missing/invalid/expired Expires, malformed lines, combined problems, missing client, replay miss and registration order.
- **Docs:** SEC rules in `docs/rules.md`, README check table, architecture and usage updates (one extra GET is documented).

## [2.8.0] - 2027-01-01

### Added

- **Cookie prefix rules:** `CKI-005` (low) flags a `__Secure-` cookie without the `Secure` attribute; `CKI-006` (low) flags a `__Host-` cookie that is missing `Secure`, missing `Path=/` or sets a `Domain` attribute. Evidence names the failed rule and still never includes the cookie value.
- **Tests** (`tests/test_cookies.py`, +4 tests): `__Secure-` without `Secure`, valid `__Secure-`, valid `__Host-`, invalid `__Host-`.
- **Docs:** prefix rules added to `docs/rules.md` and the README cookie table.

## [2.7.0] - 2027-01-01

### Added

- **CORS check** (`checks/cors.py`, always on, no new request): reads the cached response headers only and reports `COR-001` (medium) for `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`, and `COR-002` (low) for a wildcard origin on the response. No `Origin` probe is sent, so reflected-origin behaviour stays out of scope (documented in `docs/safety.md`).
- **CORS tests** (`tests/test_cors.py`, 6 tests): wildcard with credentials, wildcard alone, explicit origin, missing headers, missing context and registration order.
- **Docs:** CORS rules added to `docs/rules.md`, README check table and architecture check list.

## [2.6.0] - 2027-01-01

### Added

- **HSTS preload eligibility** (`checks/hsts.py`, always on, no new request): audits the cached `Strict-Transport-Security` header for preload requirements. `HST-001` (low) flags `max-age` below 31536000 seconds, `HST-002` (info) flags a missing `includeSubDomains`, and `HST-003` (info) flags a missing `preload` directive. A preload-ready policy produces no findings; a missing HSTS header stays with `HDR-001`.
- **HSTS tests** (`tests/test_hsts.py`, 7 tests): preload-ready policy, short `max-age`, missing directives, missing header, missing context, parser and registration order.
- **Docs:** HSTS rules added to `docs/rules.md`, README check table and architecture check list.

## [2.5.0] - 2027-01-01

### Added

- **CSP deep analysis** (`checks/csp.py`, always on, no new request): parses the cached `Content-Security-Policy` header(s) and reports concrete weaknesses with rule IDs and explainable evidence: `CSP-001` `'unsafe-inline'`, `CSP-002` `'unsafe-eval'`, `CSP-003` `*` wildcard in the script source, `CSP-004` missing `default-src`, `CSP-005` missing `frame-ancestors` without `X-Frame-Options`. A clean policy such as `default-src 'self'; frame-ancestors 'none'` produces no findings; a missing header is still handled by `HDR-002`.
- **CSP tests** (`tests/test_csp.py`, 8 tests): weak policy, clean policy, XFO fallback, missing header, missing context, parser, registration order and evidence shape.
- **Docs:** CSP rules added to `docs/rules.md`, README check table and architecture check list.

## [2.4.0] - 2027-01-01

### Added

- **Passive cookie security audit** (`checks/cookies.py`, always on, zero extra requests): reads the cached `Set-Cookie` headers from the primary HTTP response and emits explainable findings with rule IDs, severity, confidence and evidence. Cookie values are never placed in titles, descriptions, evidence or reports; only the cookie name and missing attributes are shown.
  - `CKI-001` (medium): cookie missing `Secure`.
  - `CKI-002` (medium): cookie missing `HttpOnly`.
  - `CKI-003` (low): cookie missing `SameSite`.
  - `CKI-004` (medium): cookie uses `SameSite=None` (notes whether `Secure` is present; a missing `Secure` also emits `CKI-001`).
- **Cookie check tests** (`tests/test_cookies.py`, 10 tests): missing attributes, fully secure cookie, `SameSite=None`, multiple cookies, no cookie-value leakage, missing HTTP context, malformed headers, deterministic order, check registration order and end-to-end CLI output.
- **Report upgrades:**
  - JSON now includes `schema_version` (`1.1`), `checks_run`, `checks_skipped`, `summary_by_category` and per-finding `location` (for example `/` for cookie findings). Existing keys are unchanged.
  - All outputs use one deterministic order: severity rank (high → info), category, rule ID, title, evidence.
  - Markdown: mode and scope lines, checks-run line, category table, optional location and escaped evidence.
  - HTML: redesigned self-contained report (inline CSS only, no scripts or external assets), light and dark themes, responsive layout, print styles, KPI grid, top fixes, finding cards with real location instead of title parsing and collapsible evidence.
  - SARIF: fixed `ruleIndex` for repeated rule IDs; rule metadata now includes `helpUri` (see `docs/rules.md`), `defaultConfiguration.level`, tags and `security-severity`; results include `partialFingerprints` and physical locations with artifact URIs.
- **CLI:** terminal output shows `Scan complete`, summary counts, `Top fixes`, and `Where` uses the finding location (`/` for cookie findings); `--list-checks` shows a description for every check, including `cookies`.
- **Docs:** new `docs/rules.md` rule reference (usable as SARIF `helpUri` anchors); README cookie rules table and refreshed example output; regenerated sample reports in `examples/sample-report/` (JSON, Markdown, HTML, SARIF) from a local fixture with a cookie finding.

### Fixed

- `latest/` mirror now copies `report.md` correctly (it previously looked for `report.markdown`).
- HTML finding cards no longer derive the affected asset by splitting the finding title, so cookie names are no longer shown as the asset.

## [2.3.7] - 2026-12-09

### Added

- **CLI help (nmap-style):** `inspectra --help` and `inspectra scan --help` show copy-paste examples (basic scan, `--skip-ports`, `--ports`, `--top-ports`, `--directories`, `--format sarif -o`, `--fail-on high`, `--save-baseline`/`--baseline`, private lab flags).
- **Per-arg help text:** every scan argument now explains what it does and when to use it (ports/top-ports/skip-ports/directories/format/-o/--output-dir/baseline/save-baseline/fail-on/allow-private/authorized/yes/replay/save-fixtures/concurrency/delay/no-findings/findings-limit/quiet).
- **URL-as-command hint:** a bare URL passed as the command prints a friendly suggestion (`inspectra scan <target> --yes`); missing subcommand prints a hint too.
- **Terminal findings table:** one summary panel per scan, with Sev | Rule | Title | Where sorted by severity; respects `--findings-limit` and shows `... and N more - see the report`. `--quiet` prints counts + report path only; `--no-findings` suppresses the table.
- **Report history:** default runs write to `<output-dir>/runs/<YYYYMMDD-HHMMSS>_<safe-target>/report.{json,html,md,sarif}` + `inspectra.log`, mirror to `<output-dir>/latest/`, append to `<output-dir>/history.jsonl`. Previous runs are never overwritten.
- **`-o/--output` single-file mode:** writes only the exact file; creates no `runs/`/`latest/`/`history.jsonl`; prints no history Next lines.
- **"Next:" lines:** default runs print run dir, HTML path (when present), JSON/SARIF rerun commands, and history/latest locations.

### Fixed

- **`-o`/`--output` bug:** the summary no longer prints history/latest Next lines when writing to a single output file (`print_next=False`).
- **README:** updated run output example, history layout, which-flag-when, and added "Use as GitHub Action / Publish to Marketplace" section.

## [2.3.6] - 2026-11-21

### Added

- **Professional brand surface:** vector logo, wordmarks, favicon, banners, social preview, architecture diagram and terminal demo, each rendered to PNG for clients that do not display SVG.
- **Results page:** `docs/RESULTS.md` records accuracy, benchmark limits, sample output, test evidence and the explicit note that Inspectra has no hosted API health endpoint.
- **Project site:** refreshed landing page with the new brand, measured proof and direct links to the sample report, GitHub and PyPI.

### Changed

- **PyPI description:** README is now Markdown-only with absolute links and images so the long description renders correctly on PyPI; package metadata and keywords are more precise.
- **Architecture docs:** now describe the four report renderers, bounded concurrency and graceful Nmap degradation.

## [2.3.5] - 2026-11-19

### Fixed

- **Accuracy honesty:** benchmark no longer dynamically relabels measured targets
  as "not measured"; only benchmarks/not_measured.json (targets 4,5,7,8) may
  exclude targets. Measured target failures cause the benchmark to exit non-zero.
- **Docs honesty:** replaced all "12 lab targets" claims in docs/adoption.md
  with "8 lab targets"; added test that fails on any "12 lab targets" in docs/ or README.md.
- **Pre-commit validation:** added tests for src/inspectra/precommit.py with >90% coverage.
- **Release workflow:** added skip-existing to PyPI publish to avoid 400 errors on re-run.

### Added

- **Pre-commit tests:** test_precommit.py covers unset target (skip, exit 0) and set target (scan invoked).
- **Docs honesty test:** test_no_12_lab_targets_claim checks all docs/ files and README.md.

## [2.3.4] - 2026-11-19

### Fixed

- **PyPI description:** republished as 2.3.4 because PyPI caches the first upload of a version; 2.3.3 was published before the README "Not measured" fix was pushed. 2.3.4 includes the corrected description with "8 lab targets" and "Not measured" text.

## [2.3.3] - 2026-11-19

### Fixed

- **Pre-commit hook injection vulnerability:** replaced `entry: inspectra scan` with `entry: inspectra-precommit` and `pass_filenames: false` so staged filenames are no longer appended as CLI arguments.
- **GitHub Action injection risk:** all `${{ inputs.* }}` values are now passed through `env:` instead of being interpolated directly into `run:` shell commands. Added `allow-insecure` input (default `false`).
- **Windows benchmark traceback:** replaced `text=True` with `encoding="utf-8", errors="replace"` in all `subprocess.run` calls to prevent `UnicodeDecodeError` on cp1252 systems.

### Changed

- **Accuracy honesty:** README and PyPI description now state "8 lab targets" with 4 listed under "Not measured" instead of falsely claiming "12 lab targets".
- **Not measured section:** `docs/accuracy.md` now includes a generated "## Not measured" section sourced from `benchmarks/not_measured.json`.

### Added

- **Console script `inspectra-precommit`:** wrapper that reads `INSPECTRA_TARGET` env var; skips with exit 0 when unset, runs scan when set.
- **Self-consistency tests:** `test_all_12_targets_accounted`, `test_overall_recall_uses_only_measured_targets`, `test_no_12_lab_targets_claim` ensure accuracy reporting integrity.

## [2.3.2] - 2026-11-18

### Fixed

- **Accuracy benchmark rebuilt honestly:** removed the denominator filter that
  excluded platform-limited targets from the recall calculation. Overall recall
  is now computed over all ground-truth targets: 100% (49/49), precision 100%,
  FP=0, deterministic across 3 runs per target.
- **Ground truth accuracy:** rewrote `in_scope` to match actual findings per
  target (verified by manual review of `lab/targets/targetN/server.py`) instead
  of assuming all 7 security headers are missing on every target.
- **Honest exclusion:** targets 4, 5, 7, 8 removed from ground truth and listed
  under "Not measured" in `docs/accuracy.md` (TLS cert generation and `/app`
  directory not available on Windows).
- **Precision accounting:** every emitted finding not in `in_scope` and not in
  a justified `expected_absent` is counted as FP. `expected_absent` capped at 3
  entries per target, each with a `reason` field.

### Added

- **Self-consistency tests:** `test_overall_matches_rows`,
  `test_no_target_omitted`, `test_no_zero_row_under_90` ensure `docs/accuracy.md`
  can never diverge from `benchmarks/accuracy.json`.
- **Pre-commit CI job:** added to `.github/workflows/ci.yml`.
- **README Proof section:** links to `docs/accuracy.md` (recall >= 90%).
- **README header images:** logo-mark and wordmark restored as standalone
  `` tags for PyPI compatibility (4+ image URLs in published description).

## [2.3.1] - 2026-11-17

### Added

- **Terminal findings table:** `Sev | Rule | Title | Where` with severity colors,
  25-row cap, and remainder line
- **`--no-findings`, `--findings-limit`, `--quiet`** flags for CLI output control
- **`--allow-insecure`** flag for self-signed TLS certificates (lab only)
- **Custom check extension point:** `--rules-dir` and `--list-checks`
- **Error path detection:** `HTP-005` for verbose error messages / stack traces
- **Fingerprint improvement:** Nginx detected via `Welcome to nginx` body match
- **Accuracy benchmark:** `benchmarks/accuracy.py` with 12 lab targets,
  in-scope recall >=95%, FP <=2, deterministic

### Fixed

- Ports check no longer aborts the scan when nmap is missing
- TLS handshake failures on self-signed certs handled via `--allow-insecure`
- Replay mode no longer aborts on missing error-path fixtures
- Terminal glyph artifacts replaced with plain ASCII

### Changed

- `python-nmap` moved to `inspectra-cli[ports]` optional extra
- Python 3.10 claim aligned: classifier, ruff target py310, mypy 3.10

## [2.3.0] - 2026-11-17

### Added

- **Custom check extension point:** `--rules-dir` (repeatable) and `--list-checks`
  for loading user-written check modules with validation and actionable errors
- **Optional Nmap:** `python-nmap` moved to `inspectra-cli[ports]` extra; port
  discovery reports skipped with a readable reason when nmap is absent; scan
  exits 0

### Fixed

- Ports check no longer aborts the scan when nmap is missing; reported as
  skipped in the summary panel
- Custom check loader rejects missing attributes, duplicate rule IDs, and bad
  imports with clear error messages

## [2.2.0] - 2026-11-16

### Added

- **Findings table in the terminal:** `inspectra scan` now prints a `Sev | Rule | Title | Where` table sorted critical to info, with severity colors and a `… and N more - see the report` overflow line.
- **`--no-findings`:** suppress the findings table (summary panel still prints).
- **`--findings-limit N`:** cap the number of findings printed in the terminal (default 25).
- **`--quiet`:** panel and counts only, for CI logs.
- **`--help` examples:** epilog with three copy-paste invocations and grouped scan options (TARGET / WHAT TO RUN / OUTPUT / SAFETY).
- **Python 3.10 classifier:** `Programming Language :: Python :: 3.10` added; ruff `target-version` and mypy `python_version` set to `3.10`.

### Fixed

- Terminal glyph artifacts replaced with plain ASCII (no `??`, `—`, or `…`).
- README assets rebuilt at 2x display size so all text is legible at 880px width.

## [2.1.1] - 2026-11-16

### Fixed

- README now embeds logo-mark, wordmark, and banner-light assets (absolute URLs render on PyPI).
- "How it works" section with the architecture diagram.
- CI badge is live (GitHub Actions workflow badge); coverage badge states the measured 89%.
- Python version truth: requires-python `>=3.10`, CI matrix `3.10/3.11/3.12`, badge `3.10+`.
- Project URLs: Documentation points at the docs tree; "Live sample report" points at GitHub Pages.
- Deleted EcoMind-contaminated dead assets from docs/assets/.

## [2.1.0] - 2026-11-16

### Added

- **Bounded concurrency:** `--concurrency` (default 4) runs checks
  concurrently with a bounded thread pool; `--delay` (default 0.2s)
  applies per-host spacing between requests so sleeping never holds
  another host's slot.
- **Per-host politeness:** max 2 in-flight requests per host regardless
  of global concurrency, enforced with a per-host semaphore keyed by
  hostname.
- **Per-run DNS/TLS caches:** DNS resolution and TLS handshake results
  are cached per run keyed by host (and host+port), so each host is
  resolved/hand-shaken at most once per scan.
- **Replay `skipped` reporting:** replayed scans now emit a `skipped`
  array (`dns`, `ports`, `tls` with reason "requires live network; not
  available in replay") and the CLI prints one line listing them,
  instead of silently omitting raw-socket checks.

## [2.0.0] - 2026-11-14

### Added

- **Deterministic replay (M4):** `--save-fixtures DIR` records every HTTP
  request/response to disk; `--replay DIR` replays scans entirely from
  disk with zero network I/O. Two runs against the same fixtures produce
  byte-identical JSON reports (modulo timestamps).
- **`evidence_hash` on findings:** `sha256` of canonical JSON evidence
  (truncated to 16 chars), stored on every `Finding` and emitted in JSON
  reports and SARIF `properties.evidenceHash`.
- **SARIF output:** `--format sarif` produces SARIF 2.1.0 compatible
  output consumable by GitHub Code Scanning.
- **Baseline diff:** `--save-baseline` / `--baseline` compare scans
  against a previous run; `--fail-on` applies only to new findings.
- **SSRF hardening:** validated IP pinning (DNS rebinding protection),
  explicit blocked-network list including CGNAT (100.64/10), HTTPS→HTTP
  downgrade rejection, per-redirect-hop re-validation.
- **Evidence redaction:** header lines, URL userinfo/query tokens, and
  JWTs are redacted before any reporter serializes them.
  `--no-redact` disables with a stderr warning.
- **Hosted sample report:** a static report and supporting files are
  hosted on GitHub Pages at
  https://shashu123456.github.io/Inspectra/ for recruiter review without
  installing anything.

### Changed

- **CLI:** `--format` now accepts `sarif` and comma-separated lists
  (`sarif,json,markdown`); `-o/--output` writes a single-format report
  to an exact path; `--fail-on` accepts `none|low|medium|high` and
  works without a baseline.
- **Reports:** JSON includes `evidence_hash` per finding plus `scope`
  and `redaction` metadata; SARIF includes `evidenceHash` in result
  properties and scope/redaction in run properties.

## [1.0.0] — 2026-09-08

Initial public release.

### Added

- **Assessment checks (8):** DNS record analysis, Nmap port discovery
  (top-1000 default, explicit lists, skip), HTTP analysis (redirects,
  error states, server disclosure), TLS certificate inspection (expiry,
  self-signed, hostname mismatch, protocol versions), security header
  assessment (9 rules), technology fingerprinting (24 signatures),
  robots.txt inspection, and opt-in rate-limited directory observation.
- **Explainable findings:** every finding carries observation, impact
  reasoning, evidence, confidence, severity and a concrete
  recommendation.
- **Risk engine:** severity × confidence rubric producing a 0–100
  posture score with letter grade (A+ … F).
- **Reports:** JSON (always), Markdown (default), and a polished,
  self-contained HTML report. All human-facing timestamps are displayed
  in Indian Standard Time (IST, UTC+05:30).
- **CLI:** single `inspectra scan` command with Rich console output,
  first-run authorization consent gate, and CI-friendly exit codes
  (0 clean · 1 findings · 2 error).
- **Safety model:** passive GET-only assessment, timeouts on every
  network operation, safe-by-default wordlists, authorization banner.
- **Live demo:** `demo/server.py` hosts a harmless misconfigured fixture
  site plus a UI that runs real scans in the browser.
- **Project infrastructure:** test suite (89 tests, ~90% coverage) with
  a local fixture server, strict mypy on `src/`, ruff lint + format,
  GitHub Actions CI on Python 3.11/3.12, issue templates, and sample
  reports under `examples/`.

### Security

- Safe-by-design: no exploitation, brute-forcing, or payload delivery;
  the check registry and contribution policy enforce it.
