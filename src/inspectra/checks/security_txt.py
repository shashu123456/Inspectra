"""RFC 9116 security.txt inspection check.

Makes one GET request to ``/.well-known/security.txt`` through the same
pinned, rate-limited client that the HTTP check uses. Missing files are an
informational finding, never a scan failure. In replay mode a missing fixture
is treated as "not fetched" so older fixture sets stay replayable.

Rules:

* ``SEC-001`` — security.txt not found (info)
* ``SEC-002`` — no ``Contact`` field (low)
* ``SEC-003`` — ``Expires`` missing or not a valid ISO 8601 date (low)
* ``SEC-004`` — security.txt has expired (low)
* ``SEC-005`` — malformed lines (low)
"""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from inspectra.checks.context import ScanContext
from inspectra.checks.http import _pinned_get
from inspectra.models import Confidence, Finding, Severity, Target
from inspectra.replay import ReplayMissError
from inspectra.safety import validate_target

PATH = "/.well-known/security.txt"
LOCATION = PATH


def run(target: Target, context: ScanContext) -> list[Finding]:
    """Fetch and validate security.txt for the target."""
    if context.client is None:
        return []
    options = context.options
    allow_private = options.allow_private if options else False
    authorized = options.authorized if options else False
    replay_dir = options.replay_dir if options else None
    try:
        if replay_dir:
            pinned_ip = target.hostname
        else:
            pinned_ip = validate_target(target.hostname, allow_private, authorized)
        response = _pinned_get(
            context.client,
            f"{target.base_url}{PATH}",
            target.hostname,
            pinned_ip,
        )
    except ReplayMissError:
        return []
    except httpx.RequestError:
        return []
    except Exception:
        return []
    if response.status_code >= 400 or not response.text.strip():
        return [_missing(target)]
    content_type = (response.headers.get("content-type") or "").lower()
    if content_type and not content_type.startswith("text/plain"):
        # A catch-all HTML page (SPA fallback, lab servers) is not a valid
        # security.txt file, so report it as missing rather than malformed.
        return [_missing(target)]
    return _audit(response.text)


def _missing(target: Target) -> Finding:
    return Finding(
        rule_id="SEC-001",
        title="security.txt not found",
        category="security_txt",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        description=f"GET {PATH} on {target.hostname} did not return a security.txt file.",
        why_it_matters=(
            "security.txt tells researchers how to report vulnerabilities. Its "
            "absence is common and not a vulnerability, but it leaves reporters "
            "without a defined contact path."
        ),
        recommendation=(
            "Publish /.well-known/security.txt with a Contact field and a future "
            "Expires date (RFC 9116), or confirm a different disclosure process."
        ),
        evidence=[f"GET {PATH} -> not found"],
        location=LOCATION,
    )


def _audit(text: str) -> list[Finding]:
    fields: dict[str, list[str]] = {}
    malformed = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition(":")
        if not sep or not key.strip():
            malformed += 1
            continue
        fields.setdefault(key.strip().lower(), []).append(value.strip())
    findings: list[Finding] = []
    contacts = [value for value in fields.get("contact", []) if value]
    if not contacts:
        findings.append(
            _finding(
                "SEC-002",
                "security.txt has no Contact field",
                Severity.LOW,
                f"GET {PATH} -> no Contact field is present (RFC 9116 requires one).",
                "Without Contact, researchers have no defined way to report a "
                "vulnerability to you.",
                "Add at least one Contact field (URL, email or phone) with a "
                "supported prefix such as mailto: or https:.",
                "Contact field absent",
            )
        )
    expires = fields.get("expires", [])
    parsed_expires: datetime | None = None
    expires_valid = False
    if expires:
        parsed_expires = _parse_date(expires[0])
        expires_valid = parsed_expires is not None
    if not expires or not expires_valid:
        findings.append(
            _finding(
                "SEC-003",
                "security.txt has no valid Expires field",
                Severity.LOW,
                f"GET {PATH} -> Expires is missing or not a valid ISO 8601 date.",
                "RFC 9116 requires Expires so the file can age out. A missing or "
                "invalid date makes the disclosure policy stale or untrusted.",
                "Add an Expires field in ISO 8601 format (for example 2027-12-31T00:00:00Z).",
                "Expires field missing or invalid",
            )
        )
    elif parsed_expires is not None and parsed_expires < datetime.now(timezone.utc):
        findings.append(
            _finding(
                "SEC-004",
                "security.txt has expired",
                Severity.LOW,
                f"GET {PATH} -> Expires date is in the past.",
                "An expired security.txt means the contact and policy information "
                "may no longer be accurate.",
                "Review the file and update the Expires date.",
                "Expires date is in the past",
            )
        )
    if malformed:
        findings.append(
            _finding(
                "SEC-005",
                "security.txt has malformed lines",
                Severity.LOW,
                f"GET {PATH} -> {malformed} line(s) do not match 'Field: value'.",
                "Parsers skip malformed lines, so contacts or policies in them are lost.",
                "Format every entry as 'Field: value' and keep comments on lines "
                "starting with '#'.",
                f"{malformed} malformed line(s)",
            )
        )
    return findings


def _parse_date(value: str) -> datetime | None:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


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
        category="security_txt",
        severity=severity,
        confidence=Confidence.HIGH,
        description=description,
        why_it_matters=why,
        recommendation=recommendation,
        evidence=[evidence],
        location=LOCATION,
    )
