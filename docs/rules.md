# Inspectra rule reference

Every finding has a stable rule ID. This page is the reference used by the
SARIF `helpUri` links (`https://github.com/shashu123456/Inspectra/blob/main/docs/rules.md#<rule-id-lowercase>`).

Use `--compliance asvs` or `--compliance cis` to add an indicative mapping from
rule IDs to OWASP ASVS 4.0.3 chapters or CIS Controls v8 controls
(`src/inspectra/data/compliance_map.json`). The mapping is an aid, not a
certification.

## Cookies (`cookies`, passive)

| Rule | Severity | What it means | Fix |
|------|----------|---------------|-----|
| `CKI-001` | medium | Cookie is missing the `Secure` attribute. | Add `Secure` so the cookie is sent only over HTTPS. |
| `CKI-002` | medium | Cookie is missing the `HttpOnly` attribute. | Add `HttpOnly` so scripts cannot read the cookie. |
| `CKI-003` | low | Cookie is missing the `SameSite` attribute. | Set `SameSite=Lax` or `Strict`. |
| `CKI-004` | medium | Cookie uses `SameSite=None` (cross-site sending enabled). | Prefer `Lax`/`Strict`; if `None` is required, add `Secure`. |
| `CKI-005` | low | `__Secure-` cookie lacks `Secure`. | Add `Secure` or remove the prefix. |
| `CKI-006` | low | `__Host-` cookie lacks `Secure` or `Path=/`, or sets `Domain`. | Meet the prefix rules or remove the prefix. |

### CKI-001

Cookie lacks `Secure`. Without it the browser can send the cookie over plain
HTTP, so a network attacker can intercept the session. Confidence is high
because the header is observed directly. Cookie values are never recorded.

### CKI-002

Cookie lacks `HttpOnly`. Client-side JavaScript can read the cookie, so an XSS
flaw can steal the session.

### CKI-003

Cookie lacks `SameSite`. Browsers may attach the cookie to cross-site
requests, which weakens CSRF defences.

### CKI-004

Cookie sets `SameSite=None`, which allows the cookie on cross-site requests.
The finding notes whether `Secure` is present; a missing `Secure` also emits
`CKI-001`.

### CKI-005

Browsers reject `__Secure-` cookies without `Secure`; the prefix promises
HTTPS-only delivery.

### CKI-006

`__Host-` cookies must be `Secure`, use `Path=/` and set no `Domain`. The
evidence names the failed rule and never includes the cookie value.

## CSP (`csp`, passive, v2.5.0)

| Rule | Severity | What it means | Fix |
|------|----------|---------------|-----|
| `CSP-001` | medium | `script-src` (or `default-src`) allows `'unsafe-inline'`. | Use nonces or hashes instead. |
| `CSP-002` | medium | Script source allows `'unsafe-eval'`. | Remove dynamic evaluation; drop `'unsafe-eval'`. |
| `CSP-003` | medium | Script source allows the `*` wildcard. | Allow only trusted origins. |
| `CSP-004` | medium | Policy has no `default-src` fallback. | Add `default-src 'self'`. |
| `CSP-005` | low | No `frame-ancestors` and no `X-Frame-Options`. | Add `frame-ancestors 'none'`. |

### CSP-001

`unsafe-inline` in the effective script source removes most XSS protection.

### CSP-002

`unsafe-eval` lets strings become code (eval, new Function, string timers).

### CSP-003

A wildcard script source allows scripts from any host, including attacker hosts.

### CSP-004

Without `default-src`, undeclared fetch directives have no restriction.

### CSP-005

Clickjacking protection needs `frame-ancestors` or `X-Frame-Options`.

## HSTS preload (`hsts`, passive, v2.6.0)

| Rule | Severity | What it means | Fix |
|------|----------|---------------|-----|
| `HST-001` | low | `max-age` is below 31536000 seconds (one year). | Use `max-age=63072000`. |
| `HST-002` | info | `includeSubDomains` is missing. | Add it once every subdomain supports HTTPS. |
| `HST-003` | info | `preload` directive is missing. | Opt in only after HTTPS works on all subdomains. |

### HST-001

Short HSTS lifetimes weaken the protection and block preload eligibility.

### HST-002

Subdomains remain unprotected by HSTS and the policy is not preload-eligible.

### HST-003

Preload removes the trust-on-first-use gap. It is an opt-in commitment, so it
is reported as info.

## CORS (`cors`, passive, v2.7.0)

| Rule | Severity | What it means | Fix |
|------|----------|---------------|-----|
| `COR-001` | medium | `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`. | Allow only explicit trusted origins; never reflect arbitrary origins. |
| `COR-002` | low | `Access-Control-Allow-Origin: *` on the response. | Restrict to trusted origins or confirm the endpoint is public. |

### COR-001

Browsers reject a wildcard origin with credentials, so the combination points
to an intent to allow cross-origin credentialed reads. A reflected origin could
turn that intent into data exposure.

### COR-002

A wildcard lets any website read the response (without credentials). This is
fine for intentionally public data but removes origin control elsewhere.

## security.txt (`security_txt`, v2.9.0, one GET)

| Rule | Severity | What it means | Fix |
|------|----------|---------------|-----|
| `SEC-001` | info | `/.well-known/security.txt` is missing. | Publish a file with `Contact` and `Expires`. |
| `SEC-002` | low | No `Contact` field. | Add at least one `Contact`. |
| `SEC-003` | low | `Expires` missing or not ISO 8601. | Add a valid future `Expires`. |
| `SEC-004` | low | `Expires` date is in the past. | Update the date after review. |
| `SEC-005` | low | Lines do not match `Field: value`. | Fix line formatting. |

### SEC-001

Absence is common and informational. The check degrades gracefully on network
errors and in replay mode when the fixture is missing.

### SEC-002

RFC 9116 requires at least one `Contact` field.

### SEC-003

RFC 9116 requires a valid ISO 8601 `Expires` date.

### SEC-004

An expired file may contain stale contacts and policy.

### SEC-005

Malformed lines are ignored by parsers, so their data is lost.

## Security headers (`security_headers`, passive)

| Rule | Severity | Header | Fix |
|------|----------|--------|-----|
| `HDR-001` | medium (missing) / low (weak) | `Strict-Transport-Security` | Serve a long `max-age`; add `includeSubDomains`. |
| `HDR-002` | medium (missing) / low (weak) | `Content-Security-Policy` | Set a restrictive policy. |
| `HDR-003` | medium (missing) / low (weak) | `X-Frame-Options` | Set `DENY` or `SAMEORIGIN`. |
| `HDR-004` | low | `X-Content-Type-Options` | Set `nosniff`. |
| `HDR-005` | low | `Referrer-Policy` | Set `strict-origin-when-cross-origin` or stricter. |
| `HDR-006` | low | `Permissions-Policy` | Restrict unused browser features. |
| `HDR-007` | low | `Cross-Origin-Resource-Policy` | Set `same-origin` (or a justified value). |
| `HDR-008` | info | `X-Powered-By` present | Remove the header. |
| `HDR-009` | low | `X-XSS-Protection` present | Remove the header (obsolete). |

## HTTP (`http`)

| Rule | Severity | What it means |
|------|----------|---------------|
| `HTP-001` | medium | Plain HTTP does not redirect to HTTPS. |
| `HTP-002` | info | Redirect chain detected. |
| `HTP-003` | info | `Server` header discloses software (and possibly version). |
| `HTP-004` | low | Root path returned an error status. |
| `HTP-005` | medium | Verbose error message or stack trace exposed. |

## TLS (`tls`)

| Rule | Severity | What it means |
|------|----------|---------------|
| `TLS-001` | medium | HTTPS not available. |
| `TLS-002` | medium | Certificate has expired. |
| `TLS-003` | medium | Certificate expires soon. |
| `TLS-004` | medium | Self-signed or untrusted certificate. |
| `TLS-005` | medium | Hostname mismatch. |
| `TLS-006` | medium | Old TLS protocol version enabled. |
| `TLS-007` | medium | Weak certificate signature or key. |
| `TLS-008` | medium | Certificate chain issue. |

## Other checks

| Rule | Category | Severity | What it means |
|------|----------|----------|---------------|
| `DNS-002` | dns | info | No A/AAAA records returned. |
| `DNS-003` | dns | info | No MX records. |
| `DNS-004` | dns | info | No TXT records. |
| `PRT-001` | ports | info | Open ports observed. |
| `PRT-002` | ports | info | Port scan skipped (Nmap missing). |
| `PRT-003` | ports | info | Unexpected open port observed. |
| `FPR-001` | fingerprinting | info | Technologies identified. |
| `ROB-001` | robots | info | `robots.txt` not found. |
| `ROB-002` | robots | info | `robots.txt` disallows crawler paths. |
| `ROB-003` | robots | info | Sitemap referenced. |
| `DIR-001` | directories | medium | Exposed directory/path. |
| `DIR-002` | directories | info | Directory probe summary. |
