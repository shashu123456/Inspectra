# Inspectra — Roadmap

> Planning documents only. Nothing here is committed for the next release;
> ideas graduate from this page only after a design review. Inspectra's
> founding promise applies to every future version:
> **observe, assess, explain, report — never exploit.**

## Release History

| Version | Status | Focus |
|---------|--------|-------|
| 1.0.0 | ✅ Released | Core framework: 8 checks, risk engine, JSON/Markdown/HTML reports, live demo |
| 2.0.0 | ✅ Released | SARIF output, GitHub Action, baseline diff, SSRF-safe targeting, redaction, deterministic replay + evidence_hash |
| 2.1.0 | ✅ Released | Bounded concurrency (default 4), per-host max 2 in-flight, --delay (default 0.2s), per-run DNS/TLS caches |
| 2.2.0 | ✅ Released | Terminal findings table, `--quiet`/`--no-findings`/`--findings-limit` |
| 2.3.x | ✅ Released | Accuracy honesty, SARIF/SARIF CI flow, CLI help, run history, packaging fixes |
| 2.4.0 | ✅ Released | Passive cookie security audit (`CKI-001`..`CKI-004`), JSON schema 1.1, HTML/SARIF/Markdown report upgrades |
| 2.5.0 | ✅ Released | CSP deep analysis (`CSP-001`..`CSP-005`) from the cached header |
| 2.6.0 | ✅ Released | HSTS preload eligibility (`HST-001`..`HST-003`) |
| 2.7.0 | ✅ Released | CORS passive check (`COR-001`..`COR-002`) |
| 2.8.0 | ✅ Released | Cookie prefix rules (`CKI-005`, `CKI-006`) |
| 2.9.0 | ✅ Released | RFC 9116 security.txt inspection (`SEC-001`..`SEC-005`) |
| 2.10.0 | ✅ Released | Indicative compliance mapping (`--compliance asvs|cis`) |

## Version 3 — Next (candidates, prioritized)

1. **Async engine** — migrate network I/O to `asyncio` +
   `httpx.AsyncClient` for faster scans. Trade-off: complexity.
   Trigger: when scan duration becomes a complaint.
2. **Plugin system** — third-party checks via package entry points
   (`inspectra.checks`), with an API-stability policy and documentation.
3. **More checks** — CORS misconfiguration, HSTS preload eligibility,
   `security.txt`. (Cookie attribute audit shipped in 2.4.0:
   `CKI-001`..`CKI-004`; CSP analysis shipped in 2.5.0:
   `CSP-001`..`CSP-005`.)
4. **Passive subdomain enumeration** — certificate-transparency lookups
   (crt.sh); no brute force, no DNS enumeration.
5. **Web dashboard** — read-only viewer for report JSON files and a
   posture-score trend line across runs. The `report.json` schema is
   already the stable API this needs.
6. **Distribution** — Docker image, GitHub Action, PDF export.
7. **Knowledge-base growth** — larger opt-in wordlists, expanded
   fingerprint signatures, a changelog process for `data/` files.

## Version 3 — Directions

1. **AI-assisted explanations** — optional, locally-run LLM explanations
   for findings (strict privacy: no target data leaves the machine without
   explicit opt-in). The finding contract makes this a rendering layer.
2. **CVE mapping** — map fingerprinted versions to known CVEs via
   NVD/OSV. Needs a false-positive strategy and a data-freshness process.
3. **Multi-target orchestration** — batch scans, run-to-run diffing, trend
   dashboards.
4. **Compliance mapping** — optional report sections mapping findings to
   CIS / OWASP ASVS controls.
5. **Team features** — baseline policies ("this header must never
   regress"), CI gates on posture score, report aggregation.

## Idea Parking Lot

*Checks & analysis:* security.txt inspection, SPF/DMARC/DKIM deep-dive,
HTTP `OPTIONS` observation (read-only), IPv6 posture, DNSSEC presence,
port-diff between runs, pure-Python TCP fallback when Nmap is absent.

*Reporting & UX:* SARIF output for CI, `--diff` mode, `.inspectra.toml`
config files, interactive TUI viewer, shell completions, localized
reports.

## Rejected (on purpose)

* Exploitation or payload modules — contradicts the core philosophy.
* Brute-force modules (passwords, paths, subdomains) — offensive by design.
* Screenshot capture — heavy dependency, flaky in CI, low value per byte.
* Authenticated scanning — changes the threat model entirely.
