"""Tests for the RFC 9116 security.txt check."""

from __future__ import annotations

from inspectra.checks import ALL_CHECKS, http, ordered_checks, security_txt
from inspectra.checks.context import ScanContext
from inspectra.models import ScanOptions, Target
from inspectra.network import build_client
from inspectra.replay import FixtureStore, Replayer

FUTURE = "2099-12-31T00:00:00Z"
PAST = "2000-01-01T00:00:00Z"


def _run(
    fixture_server,
    target,
    scan_options,
    status: int,
    body: bytes,
    content_type: str = "text/plain",
) -> list:
    fixture_server.clear()
    fixture_server.expect_oneshot_request("/").respond_with_data(
        b"<html></html>", status=200, headers={"Content-Type": "text/html"}
    )
    fixture_server.expect_oneshot_request("/robots.txt").respond_with_data(b"", status=404)
    fixture_server.expect_oneshot_request("/.well-known/security.txt").respond_with_data(
        body, status=status, headers={"Content-Type": content_type}
    )
    with build_client() as client:
        context = ScanContext(client=client, options=scan_options)
        http.run(target, context)
        return security_txt.run(target, context)


def test_valid_security_txt_has_no_findings(fixture_server, target, scan_options) -> None:
    body = f"Contact: mailto:security@example.com\nExpires: {FUTURE}\n".encode()
    assert _run(fixture_server, target, scan_options, 200, body) == []


def test_missing_security_txt_is_info(fixture_server, target, scan_options) -> None:
    findings = _run(fixture_server, target, scan_options, 404, b"")
    assert [f.rule_id for f in findings] == ["SEC-001"]
    assert findings[0].severity.value == "info"


def test_html_fallback_page_counts_as_missing(fixture_server, target, scan_options) -> None:
    findings = _run(
        fixture_server,
        target,
        scan_options,
        200,
        b"<html><body>Not found</body></html>",
        content_type="text/html",
    )
    assert [f.rule_id for f in findings] == ["SEC-001"]


def test_missing_contact_field(fixture_server, target, scan_options) -> None:
    findings = _run(fixture_server, target, scan_options, 200, f"Expires: {FUTURE}\n".encode())
    assert [f.rule_id for f in findings] == ["SEC-002"]


def test_missing_and_invalid_expires(fixture_server, target, scan_options) -> None:
    missing = _run(
        fixture_server,
        target,
        scan_options,
        200,
        b"Contact: mailto:security@example.com\n",
    )
    assert [f.rule_id for f in missing] == ["SEC-003"]
    invalid = _run(
        fixture_server,
        target,
        scan_options,
        200,
        b"Contact: mailto:security@example.com\nExpires: tomorrow\n",
    )
    assert [f.rule_id for f in invalid] == ["SEC-003"]


def test_expired_security_txt(fixture_server, target, scan_options) -> None:
    body = f"Contact: https://example.com/security\nExpires: {PAST}\n".encode()
    findings = _run(fixture_server, target, scan_options, 200, body)
    assert [f.rule_id for f in findings] == ["SEC-004"]


def test_malformed_lines(fixture_server, target, scan_options) -> None:
    body = (
        f"Contact: mailto:security@example.com\nExpires: {FUTURE}\nthis is not a field\n".encode()
    )
    findings = _run(fixture_server, target, scan_options, 200, body)
    assert [f.rule_id for f in findings] == ["SEC-005"]


def test_all_problems_reported_together(fixture_server, target, scan_options) -> None:
    findings = _run(fixture_server, target, scan_options, 200, b"garbage line\n")
    assert {f.rule_id for f in findings} == {"SEC-002", "SEC-003", "SEC-005"}


def test_without_client_returns_empty(target) -> None:
    assert security_txt.run(target, ScanContext()) == []


def test_replay_miss_returns_empty(tmp_path, target) -> None:
    context = ScanContext(
        client=Replayer(FixtureStore(tmp_path / "empty")),
        options=ScanOptions(replay_dir=str(tmp_path / "empty"), allow_private=True),
    )
    replay_target = Target(
        input="http://127.0.0.1:9999", hostname="127.0.0.1", port=9999, scheme="http"
    )
    assert security_txt.run(replay_target, context) == []


def test_security_txt_registered_after_http() -> None:
    assert "security_txt" in ALL_CHECKS
    names = [name for name, _ in ordered_checks()]
    assert names.index("security_txt") > names.index("http")
