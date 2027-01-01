"""Tests for the CSP deep analysis check."""

from __future__ import annotations

from inspectra.checks import ALL_CHECKS, csp, ordered_checks
from inspectra.checks.context import ScanContext
from inspectra.models import Target


class _FakeResponse:
    def __init__(self, headers: dict[str, str]) -> None:
        self.headers = _Headers(headers)


class _Headers:
    def __init__(self, values: dict[str, str]) -> None:
        self._values = {key.lower(): value for key, value in values.items()}

    def get(self, name: str, default: str | None = None) -> str | None:
        return self._values.get(name.lower(), default)

    def get_list(self, name: str) -> list[str]:
        value = self._values.get(name.lower())
        return [value] if value is not None else []


def _run_csp(policy: str | None, xfo: str | None = None) -> list:
    headers: dict[str, str] = {}
    if policy is not None:
        headers["Content-Security-Policy"] = policy
    if xfo is not None:
        headers["X-Frame-Options"] = xfo
    context = ScanContext()
    context.http_response = _FakeResponse(headers)  # type: ignore[assignment]
    target = Target(input="http://127.0.0.1:8000", hostname="127.0.0.1", port=8000, scheme="http")
    return csp.run(target, context)


def test_weak_policy_reports_all_issues() -> None:
    findings = _run_csp("script-src * 'unsafe-inline' 'unsafe-eval'")
    rule_ids = {finding.rule_id for finding in findings}
    assert {"CSP-001", "CSP-002", "CSP-003", "CSP-004", "CSP-005"} <= rule_ids


def test_clean_policy_has_no_findings() -> None:
    findings = _run_csp("default-src 'self'; frame-ancestors 'none'")
    assert findings == []


def test_xfo_satisfies_clickjacking_without_frame_ancestors() -> None:
    findings = _run_csp("default-src 'self'", xfo="DENY")
    assert findings == []


def test_missing_header_returns_empty() -> None:
    assert _run_csp(None) == []


def test_without_http_context_returns_empty(target) -> None:
    assert csp.run(target, ScanContext()) == []


def test_parse_csp_lowercases_names_and_splits_sources() -> None:
    parsed = csp.parse_csp("Default-Src 'SELF'; Script-Src a.example b.example")
    assert parsed["default-src"] == ["'self'"]
    assert parsed["script-src"] == ["a.example", "b.example"]


def test_csp_registered_after_http() -> None:
    assert "csp" in ALL_CHECKS
    names = [name for name, _ in ordered_checks()]
    assert names.index("csp") > names.index("http")


def test_evidence_contains_no_cookie_values() -> None:
    for finding in _run_csp("script-src 'unsafe-inline'"):
        assert finding.location == "/"
        assert all("Set-Cookie" not in line for line in finding.evidence)
