# Inspectra — verified resume and LinkedIn material

All numbers on this page were re-verified on 2027-01-01 against the repository
and the release record. Do not add claims that are not in this list. Items
marked **manual** were not done by the coding agent because they need the
owner's accounts or UI.

## Verified facts (v2.12.0)

| Fact | Value | Source |
|------|-------|--------|
| Package | `inspectra-cli` v2.12.0 on PyPI (OIDC trusted publishing on tag push) | PyPI JSON |
| GitHub Releases | v2.4.0 through v2.12.0 with CHANGELOG notes and wheel/sdist assets | `gh release list` |
| Checks | 12 built-in checks (13 with `--directories`) | `checks/__init__.py` |
| Rule IDs | 55 rules documented | `docs/rules.md` |
| Tests | 295 passed, 91% coverage (2506 statements, 228 missed) | `python -m pytest` |
| Accuracy | 10 measured lab targets: 61/61 in-scope recall (100%), 100% precision, 0 unexplained false positives, 21 justified absences, deterministic across 3 runs; 4 lab targets explicitly not measured | `benchmarks/accuracy.json`, `docs/accuracy.md` |
| Reports | JSON (schema 1.1), Markdown, HTML, SARIF 2.1.0 | `docs/RESULTS.md` |
| Supply chain | Dependabot config, CodeQL workflow, OpenSSF Scorecard workflow, SHA-pinned GitHub Actions, least-privilege workflow permissions, secret scanning push protection, Dependabot alerts/security updates, branch protection on `main` | `.github/`, repository API |
| Live demo | https://shashu123456.github.io/Inspectra/ (site refreshed with v2.12.0 sample reports) | Pages workflow |

## Resume bullets

### Cyber / AppSec emphasis

- Built and published **Inspectra** (`inspectra-cli` v2.12.0 on PyPI), a
  passive, explainable web security assessment CLI with 12 checks and 55 rule
  IDs covering DNS, TLS, HTTP, security headers, cookies (`CKI-001`–`CKI-006`),
  CSP deep analysis, HSTS preload, CORS, robots.txt and RFC 9116
  `security.txt`.
- Mapped findings to OWASP ASVS 4.0.3 chapters and CIS Controls v8
  (`--compliance asvs|cis`) in JSON, Markdown, HTML and SARIF reports, with an
  explicit note that mappings are indicative and not a certification.
- Measured accuracy on 10 audited local lab targets: 61/61 in-scope recall,
  100% precision, 0 unexplained false positives, deterministic across 3 runs;
  kept 4 platform-limited targets explicitly unmeasured and documented.
- Implemented passive-only safety controls: single DNS resolution with IP
  pinning and SSRF guard, consent gate, GET-only requests, per-host rate
  limiting, secret/cookie-value redaction and graceful degradation.

### Backend / Python emphasis

- Engineered a typed Python CLI and library (`src/inspectra`, strict mypy,
  ruff) with 295 passing pytest tests and 91% line coverage; checks are small,
  independent modules with a fixture-server test suite and deterministic
  output ordering.
- Added multi-target batch mode (`inspectra batch targets.txt`) that runs
  sequentially with the same consent and SSRF guard per target, writes
  per-target reports plus a versioned JSON summary, and computes posture trend
  from `history.jsonl`.
- Built deterministic replay fixtures, evidence hashes, baseline diffing and
  SARIF 2.1.0 output (rule metadata, `helpUri`, `ruleIndex`,
  `partialFingerprints`) for CI code scanning.

### DevSecOps emphasis

- Automated releases with GitHub Actions: tag push triggers CI (Python
  3.11/3.12), Docker build/push, GitHub Pages deploy and PyPI trusted
  publishing; releases v2.4.0–v2.12.0 carry notes and wheel/sdist assets.
- Hardened the supply chain: SHA-pinned third-party Actions, least-privilege
  `permissions`, Dependabot (pip, Docker, Actions), CodeQL for Python,
  OpenSSF Scorecard workflow, secret scanning push protection, Dependabot
  alerts/security updates and branch protection on `main`.
- Added CI gates (`--fail-on`, `--baseline`, SARIF upload), a composite GitHub
  Action (`action.yml`), and integration recipes for GitLab CI, Jenkins,
  pre-commit and Docker.

## LinkedIn post draft (publish manually)

> I shipped Inspectra v2.12.0 — a passive security assessment CLI for systems
> you own or are authorized to test (`pip install inspectra-cli`).
>
> What it does: 12 checks and 55 rule IDs across DNS, TLS, HTTP, headers,
> cookies, CSP, HSTS, CORS, robots.txt and RFC 9116 security.txt; JSON,
> Markdown, HTML and SARIF reports; OWASP ASVS / CIS mapping; baseline diffs;
> and batch mode with posture trend.
>
> What it never does: payloads, exploitation or brute force. It resolves DNS
> once, pins the IP, blocks private addresses by default and redacts secrets.
>
> Verified numbers: 295 tests at 91% coverage, and on 10 audited lab targets
> 61/61 in-scope recall with 100% precision, deterministic across 3 runs.
> Four platform-limited targets are explicitly not measured.
>
> Code: https://github.com/shashu123456/Inspectra
> Package: https://pypi.org/project/inspectra-cli/
> Live sample report: https://shashu123456.github.io/Inspectra/

## Portfolio and publishing checklist

- [x] PyPI package page and README with absolute image links
- [x] GitHub Releases for v2.4.0–v2.12.0 with notes and assets
- [x] Refreshed live site with v2.12.0 sample reports (HTML, Markdown, JSON, SARIF)
- [x] Three technical posts written in `docs/posts/`
- [ ] **Manual:** publish the three posts to GitHub Pages index / dev.to / Medium / LinkedIn
- [ ] **Manual:** record and upload the 2–3 minute demo video (see `docs/demo-recording.md`)
- [ ] **Manual:** tick "Publish this Action to the GitHub Marketplace" on the v2.12.0 release
- [ ] **Manual:** copy these bullets into the resume and LinkedIn profile
