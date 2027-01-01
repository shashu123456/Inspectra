# How I built a passive-only security scanner that cannot be turned into an SSRF cannon

*Part 1 of 3 — Inspectra engineering notes. Repo:
[shashu123456/Inspectra](https://github.com/shashu123456/Inspectra) · Package:
[inspectra-cli](https://pypi.org/project/inspectra-cli/)*

Most hobby security scanners start with a loop over endpoints and a list of
payloads. Inspectra starts with the opposite idea: **observe, assess, explain,
report, never exploit.** That promise only works if the tool itself is hard to
misuse. Here is how the safety model works.

## Passive by construction

- Every HTTP request is a `GET`. There are no payload files, no injection
  strings, no login attempts and no brute-force wordlists by default.
- Directory probing is opt-in (`--directories`) and rate limited with a small
  curated wordlist.
- The 12 built-in checks are DNS records, TLS handshake, cached HTTP response,
  security headers, cookie attributes, CSP, HSTS, CORS, `robots.txt`,
  `security.txt` (one extra GET), fingerprinting and optional Nmap ports.
- Cookies are parsed for attributes only. The value is never copied into a
  finding, a log line or a report; tests scan the JSON, HTML and SARIF output
  for a planted cookie value and fail if it appears.

## The SSRF guard

A scanner takes a user-supplied host and makes outbound requests. That is the
same shape as a Server-Side Request Forgery bug. Three rules keep it honest:

1. **Resolve once, pin the IP.** The hostname is resolved a single time; the
   resulting IP is validated and the connection uses that pinned address with
   the original `Host`/SNI name. A DNS answer cannot change between the check
   and the fetch.
2. **Private ranges are denied by default.** Loopback, RFC 1918, link-local
   and similar ranges are rejected unless the user passes `--allow-private`
   *and* `--authorized`. Both flags are explicit acknowledgements, not
   defaults.
3. **Consent before any socket.** A consent gate prints what the tool does and
   requires confirmation (or `--yes`). The scan scope and redaction mode are
   recorded in the report metadata so a reviewer can see how it was run.

## Graceful degradation and bounded load

Network checks fail in normal life: Nmap is missing, DNS times out, TLS is not
available, a server rate limits the tool. Inspectra degrades instead of
crashing: a missing Nmap produces an informational "skipped" entry, and a
per-check error is logged while the other checks continue. Concurrency is
bounded to four checks with at most two in-flight requests per host and a
default 0.2 s delay between requests.

## Why it matters for reviewers

Passive-only is not just a disclaimer; it is a set of testable constraints:
the HTTP client is GET-only in code, the SSRF guard has fixtures and tests, the
raw cookie value never leaves the parser, and redaction runs before the report
is serialized. That is the story I would want a security reviewer to check
first.

**Verified numbers (v2.12.0):** 12 checks, 55 rule IDs, 295 tests at 91%
coverage, 10 measured lab targets with 61/61 in-scope recall and 100%
precision. Live sample report: https://shashu123456.github.io/Inspectra/

*Tags: security, python, appsec, ssrf, cli*
