"""HSTS preload eligibility check (passive).

The security header check reports a missing or weak
``Strict-Transport-Security`` header. This check reads the same cached header
and explains which HSTS preload requirements are not met. Preload is an
opt-in browser commitment, so the findings are low/info severity and never
make a new request.

Rules:

* ``HST-001`` — ``max-age`` below 31536000 seconds (low)
* ``HST-002`` — ``includeSubDomains`` missing (info)
* ``HST-003`` — ``preload`` directive missing (info)
"""

from __future__ import annotations

from inspectra.checks.context import ScanContext
from inspectra.models import Confidence, Finding, Severity, Target

PRELOAD_MIN_AGE = 31536000
LOCATION = "/"


def parse_hsts(value: str) -> tuple[int | None, bool, bool]:
    """Return ``(max_age, include_sub_domains, preload)`` for an HSTS value."""
    max_age: int | None = None
    include_sub_domains = False
    preload = False
    for raw in value.split(";"):
        part = raw.strip()
        if not part:
            continue
        name, sep, val = part.partition("=")
        name = name.strip().lower()
        if name == "max-age" and sep:
            try:
                max_age = int(val.strip().strip('"'))
            except ValueError:
                max_age = None
        elif name == "includesubdomains":
            include_sub_domains = True
        elif name == "preload":
            preload = True
    return max_age, include_sub_domains, preload


def run(target: Target, context: ScanContext) -> list[Finding]:
    """Check HSTS preload eligibility on the cached primary response."""
    if context.http_response is None:
        return []
    value = context.http_response.headers.get("strict-transport-security")
    if value is None:
        return []
    return _audit(value)


def _audit(value: str) -> list[Finding]:
    max_age, include_sub_domains, preload = parse_hsts(value)
    findings: list[Finding] = []
    if max_age is not None and max_age < PRELOAD_MIN_AGE:
        findings.append(
            _finding(
                "HST-001",
                "HSTS max-age is too short for preload",
                Severity.LOW,
                f"GET / -> Strict-Transport-Security max-age={max_age} "
                f"(preload needs {PRELOAD_MIN_AGE}).",
                "Short HSTS lifetimes leave a gap before the browser learns the "
                "HTTPS-only policy again, and they block preload eligibility.",
                f"Set max-age to at least {PRELOAD_MIN_AGE} seconds (for example "
                "max-age=63072000; includeSubDomains; preload).",
                f"max-age={max_age}",
            )
        )
    if not include_sub_domains:
        findings.append(
            _finding(
                "HST-002",
                "HSTS lacks includeSubDomains",
                Severity.INFO,
                "GET / -> Strict-Transport-Security has no includeSubDomains directive.",
                "Subdomains remain unprotected by HSTS, and the policy is not "
                "eligible for browser preload lists.",
                "Add includeSubDomains after confirming every subdomain supports HTTPS.",
                "includeSubDomains directive absent",
            )
        )
    if not preload:
        findings.append(
            _finding(
                "HST-003",
                "HSTS lacks the preload directive",
                Severity.INFO,
                "GET / -> Strict-Transport-Security has no preload directive.",
                "Without preload, the first visit can still be intercepted before "
                "the browser sees the HSTS header. Preload is an opt-in commitment, "
                "so review it before adding.",
                "Add preload only when every subdomain supports HTTPS, then submit "
                "the domain to the HSTS preload list.",
                "preload directive absent",
            )
        )
    return findings


def _finding(
    rule_id: str,
    title: str,
    severity: Severity,
    description: str,
    why: str,
    recommendation: str,
    evidence: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        category="hsts",
        severity=severity,
        confidence=Confidence.HIGH,
        description=description,
        why_it_matters=why,
        recommendation=recommendation,
        evidence=[f"Strict-Transport-Security: {evidence}"],
        location=LOCATION,
    )
