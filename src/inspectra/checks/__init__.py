"""Check registry and shared check exceptions.

Each check is a module exposing ``run(target, context) -> list[Finding]``.
Adding a new assessment area means: create the module, add its ``run``
function to :data:`ALL_CHECKS`, and document it (see CONTRIBUTING.md).
"""

from __future__ import annotations

from collections.abc import Callable

from inspectra.checks.context import ScanContext
from inspectra.models import Finding, Target

Check = Callable[[Target, ScanContext], list[Finding]]


class CheckError(Exception):
    """A check failed non-fatally; the scan continues without it."""


class FatalCheckError(CheckError):
    """A check failed in a way that must abort the whole scan."""


def _load_checks() -> dict[str, Check]:
    """Import and index every check module.

    Imported lazily so check modules can safely import ``CheckError`` from
    this package without creating a circular import.
    """
    from inspectra.checks import (
        cookies,
        cors,
        csp,
        directories,
        dns,
        fingerprint,
        headers,
        hsts,
        http,
        ports,
        robots,
        security_txt,
        tls,
    )

    return {
        "dns": dns.run,
        "ports": ports.run,
        "http": http.run,
        "tls": tls.run,
        "headers": headers.run,
        "cookies": cookies.run,
        "csp": csp.run,
        "hsts": hsts.run,
        "cors": cors.run,
        "fingerprint": fingerprint.run,
        "robots": robots.run,
        "security_txt": security_txt.run,
        "directories": directories.run,
    }


ALL_CHECKS: dict[str, Check] = _load_checks()

#: Short descriptions shown by ``inspectra scan --list-checks``.
CHECK_DESCRIPTIONS: dict[str, str] = {
    "dns": "DNS resolution and IP pinning",
    "ports": "Open ports from Nmap (optional)",
    "http": "HTTP reachability, redirects, server disclosure, error paths",
    "tls": "TLS certificate and protocol checks",
    "headers": "Security header assessment",
    "cookies": "Cookie security attributes (Secure, HttpOnly, SameSite, SameSite=None)",
    "csp": "Content-Security-Policy weakness analysis (unsafe-inline, unsafe-eval, wildcards)",
    "hsts": "HSTS preload eligibility (max-age, includeSubDomains, preload)",
    "cors": "CORS misconfiguration (wildcard origins, wildcard with credentials)",
    "fingerprint": "Technology fingerprinting",
    "robots": "robots.txt inspection",
    "security_txt": "RFC 9116 security.txt validation (one GET to /.well-known/security.txt)",
    "directories": "Exposed common paths (opt-in)",
}

DEFAULT_CHECK_ORDER = [
    "dns",
    "ports",
    "http",
    "tls",
    "headers",
    "cookies",
    "csp",
    "hsts",
    "cors",
    "fingerprint",
    "robots",
    "security_txt",
]


def ordered_checks(include_directories: bool = False) -> list[tuple[str, Check]]:
    """Return the checks in execution order.

    Order matters: HTTP must run before the checks that consume its cached
    response (headers, cookies, fingerprint, robots), and DNS runs first so
    later checks can rely on resolved addresses.
    """
    names = [*DEFAULT_CHECK_ORDER]
    if include_directories:
        names.append("directories")
    return [(name, ALL_CHECKS[name]) for name in names]


__all__ = [
    "ALL_CHECKS",
    "CHECK_DESCRIPTIONS",
    "Check",
    "CheckError",
    "FatalCheckError",
    "ScanContext",
    "ordered_checks",
]
