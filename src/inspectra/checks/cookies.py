"""Passive cookie attribute audit check.

Cookies keep users logged in. Browsers enforce attributes that limit cookie
theft, so this check reads the ``Set-Cookie`` headers already fetched by the
HTTP check and audits them without making a new request.

Rules (stable IDs):

* ``CKI-001`` — cookie lacks ``Secure`` (medium)
* ``CKI-002`` — cookie lacks ``HttpOnly`` (medium)
* ``CKI-003`` — cookie lacks ``SameSite`` (low)
* ``CKI-004`` — cookie uses ``SameSite=None`` (medium)
* ``CKI-005`` — ``__Secure-`` prefix without ``Secure`` (low)
* ``CKI-006`` — ``__Host-`` prefix violates Secure, Path=/ or Domain rules
  (low)

Cookie values are never placed in findings: only the cookie name, the
attribute state and the request path are reported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from inspectra.checks.context import ScanContext
from inspectra.models import Confidence, Finding, Severity, Target

_UNSAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.\-]")
MAX_NAME_LENGTH = 80
LOCATION = "/"


@dataclass(slots=True)
class ParsedCookie:
    """A parsed ``Set-Cookie`` header without its value."""

    name: str
    attributes: dict[str, str]


def parse_set_cookie(raw: str) -> ParsedCookie | None:
    """Parse one ``Set-Cookie`` header into name and attribute map.

    The value is discarded on purpose. Returns ``None`` for malformed or
    empty headers instead of raising.
    """
    if not raw:
        return None
    parts = [part.strip() for part in raw.split(";")]
    if not parts or not parts[0]:
        return None
    name, sep, _value = parts[0].partition("=")
    name = name.strip()
    if not sep or not name:
        return None
    attributes: dict[str, str] = {}
    for attr in parts[1:]:
        if not attr:
            continue
        key, has_value, value = attr.partition("=")
        key = key.strip().lower()
        if not key:
            continue
        attributes[key] = value.strip().strip('"').strip().lower() if has_value else ""
    return ParsedCookie(name=_safe_name(name), attributes=attributes)


def _safe_name(name: str) -> str:
    cleaned = _UNSAFE_NAME_RE.sub("?", name)[:MAX_NAME_LENGTH]
    return cleaned or "(unnamed)"


def run(target: Target, context: ScanContext) -> list[Finding]:
    """Audit cookies on the cached primary HTTP response."""
    if context.http_response is None:
        return []
    parsed: dict[str, ParsedCookie] = {}
    for raw in context.http_response.headers.get_list("set-cookie"):
        cookie = parse_set_cookie(raw)
        if cookie is not None and cookie.name not in parsed:
            parsed[cookie.name] = cookie
    findings: list[Finding] = []
    for name in sorted(parsed):
        findings.extend(_audit(parsed[name]))
    return findings


def _audit(cookie: ParsedCookie) -> list[Finding]:
    attrs = cookie.attributes
    name = cookie.name
    has_secure = "secure" in attrs
    has_httponly = "httponly" in attrs
    has_samesite = "samesite" in attrs
    samesite = attrs.get("samesite", "")
    findings: list[Finding] = []
    if not has_secure:
        findings.append(
            Finding(
                rule_id="CKI-001",
                title=f"Cookie missing Secure attribute: {name}",
                category="cookies",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                description=f"The cookie '{name}' set by / is missing the Secure attribute.",
                why_it_matters=(
                    "Without Secure, the browser also sends the cookie over plain HTTP, "
                    "so a network attacker can intercept the session."
                ),
                recommendation=("Add the Secure attribute so the cookie is only sent over HTTPS."),
                evidence=[f"Set-Cookie on / for cookie '{name}': Secure attribute absent"],
                location=LOCATION,
            )
        )
    if not has_httponly:
        findings.append(
            Finding(
                rule_id="CKI-002",
                title=f"Cookie missing HttpOnly attribute: {name}",
                category="cookies",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                description=f"The cookie '{name}' set by / is missing the HttpOnly attribute.",
                why_it_matters=(
                    "Client-side JavaScript can read a cookie without HttpOnly; an XSS "
                    "flaw could steal the session."
                ),
                recommendation=(
                    "Add the HttpOnly attribute so client-side scripts cannot read the cookie."
                ),
                evidence=[f"Set-Cookie on / for cookie '{name}': HttpOnly attribute absent"],
                location=LOCATION,
            )
        )
    if not has_samesite:
        findings.append(
            Finding(
                rule_id="CKI-003",
                title=f"Cookie missing SameSite attribute: {name}",
                category="cookies",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                description=f"The cookie '{name}' set by / is missing the SameSite attribute.",
                why_it_matters=(
                    "Without SameSite, browsers may attach the cookie to cross-site "
                    "requests, which weakens CSRF defences."
                ),
                recommendation=(
                    "Set SameSite=Lax or Strict (or add Secure when SameSite=None is required)."
                ),
                evidence=[f"Set-Cookie on / for cookie '{name}': SameSite attribute absent"],
                location=LOCATION,
            )
        )
    if samesite == "none":
        secure_state = "Secure present" if has_secure else "Secure absent"
        findings.append(
            Finding(
                rule_id="CKI-004",
                title=f"Cookie has SameSite=None: {name}",
                category="cookies",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                description=(
                    f"The cookie '{name}' set by / uses SameSite=None, which sends the "
                    "cookie on cross-site requests."
                ),
                why_it_matters=(
                    "SameSite=None disables the browser's cross-site cookie protection. "
                    "Use it only when required, always together with Secure."
                ),
                recommendation=(
                    "Prefer SameSite=Lax or Strict. If SameSite=None is required, add Secure."
                ),
                evidence=[f"Set-Cookie on / for cookie '{name}': SameSite=None ({secure_state})"],
                location=LOCATION,
            )
        )
    if name.startswith("__Secure-") and not has_secure:
        findings.append(
            Finding(
                rule_id="CKI-005",
                title=f"Cookie uses __Secure- prefix without Secure: {name}",
                category="cookies",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                description=(
                    f"The cookie '{name}' set by / uses the __Secure- prefix but "
                    "lacks the Secure attribute."
                ),
                why_it_matters=(
                    "Browsers reject __Secure- cookies that lack Secure, and the prefix "
                    "exists to guarantee HTTPS-only delivery."
                ),
                recommendation=("Add the Secure attribute or remove the __Secure- prefix."),
                evidence=[f"Set-Cookie on / for cookie '{name}': __Secure- prefix without Secure"],
                location=LOCATION,
            )
        )
    if name.startswith("__Host-"):
        problems: list[str] = []
        if not has_secure:
            problems.append("Secure missing")
        if attrs.get("path") != "/":
            problems.append("Path=/ missing")
        if "domain" in attrs:
            problems.append("Domain attribute present")
        if problems:
            findings.append(
                Finding(
                    rule_id="CKI-006",
                    title=f"Cookie violates __Host- prefix rules: {name}",
                    category="cookies",
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    description=(
                        f"The cookie '{name}' set by / uses the __Host- prefix but "
                        f"does not meet its rules: {', '.join(problems)}."
                    ),
                    why_it_matters=(
                        "Browsers reject __Host- cookies that are not Secure, do not use "
                        "Path=/ or set a Domain; the prefix guarantees host-only scope."
                    ),
                    recommendation=(
                        "Set Secure and Path=/ and remove the Domain attribute, or "
                        "remove the __Host- prefix."
                    ),
                    evidence=[f"Set-Cookie on / for cookie '{name}': {', '.join(problems)}"],
                    location=LOCATION,
                )
            )
    return findings
