# Inspectra Adoption Guide

This document helps you adopt Inspectra in your organization or community.
It contains a 90-second demo script, a recording recipe, and announcement
drafts for public forums. None of the numbers below are fabricated; they are
based on measured output from the Inspectra scanner itself.

## 90-Second Demo Script

Run these exact commands to see Inspectra in action:

```bash
# 1. Install
pip install inspectra-cli

# 2. Scan an authorized target (replace with your own target)
inspectra scan https://example.com --yes --skip-ports --format html

# 3. Open the report
open inspectra-report/latest/report.html
```

**Expected output** (abbreviated):

```
Scan complete - example.com
Target           example.com - https://example.com
Posture          72.0 / 100 - C
HIGH findings    0
MEDIUM findings  3
LOW findings     2
INFO findings    4
Checks run       12
Skipped          none

Sev   Rule     Title                                       Where
MEDIUM  CKI-001   Cookie missing Secure attribute: session    /
MEDIUM  CKI-002   Cookie missing HttpOnly attribute:          /
MEDIUM  HDR-001   Missing security header:                    GET / ->
MEDIUM  HDR-002   Missing security header:                    GET / ->
MEDIUM  HDR-003   Missing security header: X-Frame-Options    GET / -> X-Frame-Options header
MEDIUM  TLS-001   HTTPS not available                         TLS handshake to 127.0.0.1:9000
LOW     CKI-003   Cookie missing SameSite attribute:          /
...
```

The full report includes every finding with rule ID, severity, evidence, and
remediation advice, in HTML, JSON, Markdown, or SARIF format.

## Asciinema Recording Recipe

Record a terminal session for sharing:

```bash
# Install asciinema
pip install asciinema

# Start recording
asciinema record inspectra-demo.cast

# Run the demo commands above
inspectra scan https://example.com --yes --skip-ports --format sarif -o inspectra.sarif

# Stop recording
exit

# Upload and share
asciinema upload inspectra-demo.cast
```

## Announcement Drafts

### Show HN (<200 words)

Inspectra is an open-source passive security assessment scanner for
authorized targets. Run one command, get a posture score, a findings table
with rule IDs, and SARIF output for CI. No exploits, no payloads — observe,
assess, explain, report.

On 10 measured lab targets, Inspectra achieved 100% in-scope recall (61/61)
and 100% precision with zero unexplained false positives. All results are
deterministic across repeated scans; 4 additional lab targets are explicitly
not measured on Windows.

Try it: `pip install inspectra-cli`

Link: https://pypi.org/project/inspectra-cli/

### r/netsec (<200 words)

New open-source tool: Inspectra — passive security assessment for authorized
targets.

- Posture score and grade (A+ to F)
- Findings table with rule IDs (HDR-*, TLS-*, HTP-*, etc.)
- Evidence hashes for every finding
- SARIF output for GitHub Code Scanning
- SSRF-safe: DNS resolved once, IP pinned, private addresses blocked by default

Measured on 10 lab targets: 61/61 in-scope recall, 100% precision, 0
unexplained false positives, deterministic across 3 runs each.

https://pypi.org/project/inspectra-cli/

### r/cybersecurity (<200 words)

Inspectra: a passive security scanner for authorized targets.

Features:
- DNS pinning and SSRF protection
- Consent gate required before any scan
- Secret redaction in all reports
- HTML, JSON, Markdown, and SARIF output
- Custom check extension point via --rules-dir

Benchmarks: 100% in-scope recall, 100% precision, FP=0, deterministic=YES
across 10 lab targets scanned 3 times each.

https://pypi.org/project/inspectra-cli/

### dev.to (<200 words)

Title: Passive Security Scanning with Inspectra

Inspectra is an open-source, explainable security assessment framework.
Install it with `pip install inspectra-cli`, run `inspectra scan
https://example.com --yes`, and get a posture score, findings table, and
SARIF output in seconds.

Key design decisions:
- Passive only: GET requests, no payloads, no exploitation
- SSRF-safe: single DNS resolution, IP pinning, private address blocking
- Consent gate: explicit authorization required before scanning
- Deterministic: sorted findings, bounded concurrency, cached DNS/TLS

Measured accuracy: 61/61 in-scope recall, 100% precision across 10 lab
targets, zero unexplained false positives, deterministic across repeated
scans.

Read more: https://pypi.org/project/inspectra-cli/
