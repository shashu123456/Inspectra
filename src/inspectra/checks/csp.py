"""Content-Security-Policy deep analysis check (passive).

The security header check reports a missing or weak CSP. This check reads the
same cached ``Content-Security-Policy`` header and explains concrete
weaknesses: ``unsafe-inline``, ``unsafe-eval``, wildcard sources, a missing
``default-src`` fallback, and missing clickjacking protection when neither
``frame-ancestors`` nor ``X-Frame-Options`` is set. No request is made.

Rules:

* ``CSP-001`` — script source allows ``'unsafe-inline'`` (medium)
* ``CSP-002`` — script source allows ``'unsafe-eval'`` (medium)
* ``CSP-003`` — script source uses the ``*`` wildcard (medium)
* ``CSP-004`` — policy has no ``default-src`` directive (medium)
* ``CSP-005`` — no ``frame-ancestors`` and no ``X-Frame-Options`` (low)
"""

from __future__ import annotations

from inspectra.checks.context import ScanContext
from inspectra.models import Confidence, Finding, Severity, Target

LOCATION = "/"


def parse_csp(policy: str) -> dict[str, list[str]]:
    """Parse a CSP string into ``{directive: [sources]}`` (names lowercased)."""
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        sources = [token.lower() for token in tokens[1:]]
        directives.setdefault(name, sources)
    return directives


def run(target: Target, context: ScanContext) -> list[Finding]:
    """Analyze the cached ``Content-Security-Policy`` header(s)."""
    if context.http_response is None:
        return []
    policies = context.http_response.headers.get_list("content-security-policy")
    if not policies:
        return []
    has_xfo = context.http_response.headers.get("x-frame-options") is not None
    findings: list[Finding] = []
    seen: set[str] = set()
    for policy in policies:
        if not policy.strip():
            continue
        for finding in _audit_policy(policy, has_xfo):
            if finding.rule_id not in seen:
                seen.add(finding.rule_id)
                findings.append(finding)
    return findings


def _audit_policy(policy: str, has_xfo: bool) -> list[Finding]:
    directives = parse_csp(policy)
    findings: list[Finding] = []
    default_src = directives.get("default-src")
    script_src = directives.get("script-src", default_src)
    effective = "script-src" if "script-src" in directives else "default-src"
    if script_src is not None:
        if "'unsafe-inline'" in script_src:
            findings.append(
                _finding(
                    "CSP-001",
                    "CSP allows unsafe-inline scripts",
                    Severity.MEDIUM,
                    f"GET / -> Content-Security-Policy {effective} includes 'unsafe-inline'.",
                    "The policy allows inline scripts and event handlers, which removes "
                    "most of the XSS protection a CSP is meant to give.",
                    "Remove 'unsafe-inline' and use nonces or hashes for legitimate "
                    "inline scripts.",
                    f"{effective} includes 'unsafe-inline'",
                )
            )
        if "'unsafe-eval'" in script_src:
            findings.append(
                _finding(
                    "CSP-002",
                    "CSP allows unsafe-eval",
                    Severity.MEDIUM,
                    f"GET / -> Content-Security-Policy {effective} includes 'unsafe-eval'.",
                    "'unsafe-eval' lets the page turn strings into code (eval, new "
                    "Function, setTimeout with strings), which helps attackers who can "
                    "inject content.",
                    "Remove 'unsafe-eval' and refactor code that needs dynamic evaluation.",
                    f"{effective} includes 'unsafe-eval'",
                )
            )
        if "*" in script_src:
            findings.append(
                _finding(
                    "CSP-003",
                    "CSP uses wildcard script source",
                    Severity.MEDIUM,
                    f"GET / -> Content-Security-Policy {effective} includes the '*' wildcard.",
                    "A wildcard lets scripts load from any host, including hosts an "
                    "attacker controls.",
                    "List only trusted origins in script-src/default-src.",
                    f"{effective} includes '*'",
                )
            )
    if default_src is None:
        findings.append(
            _finding(
                "CSP-004",
                "CSP has no default-src directive",
                Severity.MEDIUM,
                "GET / -> Content-Security-Policy has no default-src directive.",
                "default-src is the fallback for every fetch directive that is not "
                "declared; without it, undeclared types of content are unrestricted.",
                "Add a restrictive default-src (for example default-src 'self') and "
                "allow specific extras explicitly.",
                "default-src directive absent",
            )
        )
    if "frame-ancestors" not in directives and not has_xfo:
        findings.append(
            _finding(
                "CSP-005",
                "CSP has no frame-ancestors and X-Frame-Options is absent",
                Severity.LOW,
                "GET / -> no frame-ancestors directive and no X-Frame-Options header.",
                "Without either control, other sites may embed this page in a frame "
                "and trick users (clickjacking).",
                "Add frame-ancestors 'none' (or 'self') to the CSP.",
                "frame-ancestors absent; X-Frame-Options absent",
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
        category="csp",
        severity=severity,
        confidence=Confidence.HIGH,
        description=description,
        why_it_matters=why,
        recommendation=recommendation,
        evidence=[evidence],
        location=LOCATION,
    )
