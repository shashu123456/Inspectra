"""Tests for the passive CORS check."""

from __future__ import annotations

from inspectra.checks import ALL_CHECKS, cors, ordered_checks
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


def _audit(headers: dict[str, str]) -> list:
    context = ScanContext()
    context.http_response = _FakeResponse(headers)  # type: ignore[assignment]
    target = Target(input="http://127.0.0.1:8000", hostname="127.0.0.1", port=8000, scheme="http")
    return cors.run(target, context)


def test_wildcard_with_credentials_is_medium() -> None:
    findings = _audit(
        {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        }
    )
    assert [f.rule_id for f in findings] == ["COR-001"]
    assert findings[0].severity.value == "medium"


def test_wildcard_alone_is_low() -> None:
    findings = _audit({"Access-Control-Allow-Origin": "*"})
    assert [f.rule_id for f in findings] == ["COR-002"]
    assert findings[0].severity.value == "low"


def test_explicit_origin_is_not_flagged() -> None:
    assert _audit({"Access-Control-Allow-Origin": "https://app.example.com"}) == []


def test_missing_cors_headers_return_empty() -> None:
    assert _audit({}) == []


def test_without_http_context_returns_empty(target) -> None:
    assert cors.run(target, ScanContext()) == []


def test_cors_registered_after_http() -> None:
    assert "cors" in ALL_CHECKS
    names = [name for name, _ in ordered_checks()]
    assert names.index("cors") > names.index("http")
