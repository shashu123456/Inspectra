# Cookie flags, CSP and security.txt: passive checks that find real gaps

*Part 3 of 3 — Inspectra engineering notes. Repo:
[shashu123456/Inspectra](https://github.com/shashu123456/Inspectra) · Package:
[inspectra-cli](https://pypi.org/project/inspectra-cli/)*

The newest checks in Inspectra came from a simple rule: if the answer is
already in the response, do not send another request. Here is what they
detect and how they avoid noisy or unsafe behavior.

## Cookie attributes without touching the value (`CKI-001`–`CKI-006`)

The cached response headers are parsed for `Set-Cookie` attributes only:

- `CKI-001` (medium): missing `Secure`.
- `CKI-002` (medium): missing `HttpOnly`.
- `CKI-003` (low): missing `SameSite`.
- `CKI-004` (medium): `SameSite=None` (the finding notes whether `Secure` is
  present).
- `CKI-005` (low): `__Secure-` prefix without `Secure`.
- `CKI-006` (low): `__Host-` prefix that is missing `Secure` or `Path=/`, or
  that sets `Domain`.

The finding names the cookie and the missing attribute. The cookie value is
never stored in findings, logs or reports; the test suite asserts that a
planted value does not appear in JSON, HTML or SARIF output.

## CSP analysis from the cached header (`CSP-001`–`CSP-005`)

No extra request: the policy is parsed as it arrived.

- `CSP-001`: `'unsafe-inline'` in the effective script source.
- `CSP-002`: `'unsafe-eval'` allowed.
- `CSP-003`: wildcard `*` allowed for scripts.
- `CSP-004`: no `default-src` fallback.
- `CSP-005`: no `frame-ancestors` and no `X-Frame-Options`.

A lab target with `X-Frame-Options` missing and `frame-ancestors` absent is
credited with both `HDR-003` and `CSP-005`, because the page is clickjackable
for two independent reasons.

## HSTS and CORS: header facts, no probes

`HST-001`–`HST-003` check preload eligibility of `Strict-Transport-Security`:
`max-age` below one year, missing `includeSubDomains`, missing `preload`
(preload is reported as info because it is an opt-in commitment). `COR-001`
and `COR-002` read `Access-Control-Allow-Origin` and
`Access-Control-Allow-Credentials`; no `Origin` probe is sent, so reflected
origins are explicitly out of scope and documented that way.

## security.txt: the one new GET (`SEC-001`–`SEC-005`)

RFC 9116 asks for `/.well-known/security.txt`. Inspectra makes a single GET
through the same pinned, rate-limited client and checks:

- `SEC-001` (info): file missing (absence is common, so it is informational).
- `SEC-002` (low): no `Contact`.
- `SEC-003` (low): `Expires` missing or not ISO 8601.
- `SEC-004` (low): `Expires` in the past.
- `SEC-005` (low): malformed lines.

Two edge cases matter in practice. A 200 response with a non-`text/plain`
content type (an HTML single-page-app fallback, for example) is treated as a
missing file, not as malformed `security.txt`. And in offline replay mode, an
older fixture set without a recorded `security.txt` response degrades to no
finding so old recordings stay replayable.

## Measured, not guessed

Two new audited lab targets cover these checks: one with weak cookie, CSP,
HSTS and CORS configuration and no `security.txt`, and one hardened target
with preload-ready HSTS, a strict CSP, a secure `__Host-` cookie, an explicit
CORS origin and a valid `security.txt`. On 10 measured lab targets the
benchmark records 61/61 in-scope recall, 100% precision and 0 unexplained
false positives; 4 platform-limited targets are explicitly not measured.

**Try it:** `pip install inspectra-cli` then
`inspectra scan https://your-authorized-target --yes --skip-ports --compliance asvs`.
Live sample report: https://shashu123456.github.io/Inspectra/ · Rule reference:
https://github.com/shashu123456/Inspectra/blob/main/docs/rules.md

*Tags: web-security, cookies, csp, security-txt, appsec*
