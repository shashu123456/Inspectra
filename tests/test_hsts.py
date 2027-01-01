"""Tests for the HSTS preload eligibility check."""

from __future__ import annotations

from inspectra.checks import ALL_CHECKS, hsts, ordered_checks
from inspectra.checks.context import ScanContext
from inspectra.models import Target


class _Headers:
    def __init__(self, values: dict[str, str]) -> None:
        self._values = {key.lower(): value for key, value in values.items()}

    def get(self, name: str, default: str | None = None) -> str | None:
        return self._values.get(name.lower(), default)


class _FakeResponse:
    def __init__(self, headers: dict[str, str]) -> None:
        self.headers = _Headers(headers)


def _audit(value: str | None) -> list:
    context = ScanContext()
    headers = {"Strict-Transport-Security": value} if value is not None else {}
    context.http_response = _FakeResponse(headers)  # type: ignore[assignment]
    target = Target(input="http://127.0.0.1:8000", hostname="127.0.0.1", port=8000, scheme="http")
    return hsts.run(target, context)


def test_preload_ready_policy_has_no_findings() -> None:
    assert _audit("max-age=31536000; includeSubDomains; preload") == []


def test_short_max_age_is_reported() -> None:
    findings = _audit("max-age=3600; includeSubDomains; preload")
    assert [f.rule_id for f in findings] == ["HST-001"]


def test_missing_include_subdomains_and_preload_reported() -> None:
    findings = _audit("max-age=63072000")
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {"HST-002", "HST-003"}
    assert all(f.severity.value == "info" for f in findings)


def test_missing_header_returns_empty() -> None:
    assert _audit(None) == []


def test_without_context_returns_empty(target) -> None:
    assert hsts.run(target, ScanContext()) == []


def test_parse_hsts_handles_case_quotes_and_bad_age() -> None:
    assert hsts.parse_hsts('MAX-AGE="63072000"; IncludeSubDomains; Preload') == (
        63072000,
        True,
        True,
    )
    assert hsts.parse_hsts("max-age=abc") == (None, False, False)


def test_hsts_registered_after_http() -> None:
    assert "hsts" in ALL_CHECKS
    names = [name for name, _ in ordered_checks()]
    assert names.index("hsts") > names.index("http")
