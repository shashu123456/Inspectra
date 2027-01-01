"""CORS misconfiguration check (passive).

Reads only the cached primary response headers. No ``Origin`` probe or other
request is sent, so reflected-origin behaviour is out of scope for this check
(see docs/safety.md).

Rules:

* ``COR-001`` — ``Access-Control-Allow-Origin: *`` with
  ``Access-Control-Allow-Credentials: true`` (medium)
* ``COR-002`` — ``Access-Control-Allow-Origin: *`` on the response (low)
"""

from __future__ import annotations

from inspectra.checks.context import ScanContext
from inspectra.models import Confidence, Finding, Severity, Target

LOCATION = "/"


def run(target: Target, context: ScanContext) -> list[Finding]:
    """Inspect CORS response headers on the cached primary response."""
    if context.http_response is None:
        return []
    headers = context.http_response.headers
    allow_origin = headers.get("access-control-allow-origin")
    if allow_origin is None:
        return []
    if allow_origin.strip() != "*":
        return []
    credentials = (headers.get("access-control-allow-credentials") or "").strip().lower()
    if credentials == "true":
        return [
            _finding(
                "COR-001",
                "CORS wildcard origin combined with credentials",
                Severity.MEDIUM,
                "GET / -> Access-Control-Allow-Origin: * is sent together with "
                "Access-Control-Allow-Credentials: true.",
                "This configuration shows that the service intends to allow "
                "cross-origin credentialed reads. Browsers reject '*' with "
                "credentials, so a reflected origin could turn the intent into a "
                "real data exposure.",
                "Allow only explicit trusted origins and never reflect arbitrary "
                "Origin values when credentials are allowed.",
                "Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true",
            )
        ]
    return [
        _finding(
            "COR-002",
            "CORS wildcard allows any origin",
            Severity.LOW,
            "GET / -> Access-Control-Allow-Origin: * allows any website to read "
            "this response (without credentials).",
            "Public data may be fine, but wildcard CORS removes control over which "
            "sites can read responses and can expose data behind a network boundary.",
            "Restrict Access-Control-Allow-Origin to explicit trusted origins, or "
            "confirm the endpoint is intentionally public.",
            "Access-Control-Allow-Origin: *",
        )
    ]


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
        category="cors",
        severity=severity,
        confidence=Confidence.HIGH,
        description=description,
        why_it_matters=why,
        recommendation=recommendation,
        evidence=[evidence],
        location=LOCATION,
    )
