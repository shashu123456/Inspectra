"""Tests for the passive cookie security audit check."""

from __future__ import annotations

from inspectra.checks import ALL_CHECKS, cookies, http, ordered_checks
from inspectra.checks.context import ScanContext
from inspectra.network import build_client


def _audit(fixture_server, target, scan_options, values: list[str]) -> list:
    """Serve one page with the given Set-Cookie headers, then audit cookies."""
    fixture_server.clear()
    headers = [("Content-Type", "text/html")] + [("Set-Cookie", value) for value in values]
    fixture_server.expect_oneshot_request("/").respond_with_data(
        b"<html></html>", status=200, headers=headers
    )
    with build_client() as client:
        context = ScanContext(client=client, options=scan_options)
        http.run(target, context)
        return cookies.run(target, context)


def test_insecure_cookie_reports_missing_attributes(fixture_server, target, scan_options):
    findings = _audit(fixture_server, target, scan_options, ["session=abc; Path=/"])
    rule_ids = {finding.rule_id for finding in findings}
    assert {"CKI-001", "CKI-002", "CKI-003"} <= rule_ids
    assert "CKI-004" not in rule_ids


def test_secure_cookie_has_no_findings(fixture_server, target, scan_options):
    findings = _audit(
        fixture_server,
        target,
        scan_options,
        ["session=abc; Secure; HttpOnly; SameSite=Lax"],
    )
    assert [f for f in findings if f.rule_id.startswith("CKI-")] == []


def test_samesite_none_emits_cki_004_only(fixture_server, target, scan_options):
    findings = _audit(
        fixture_server,
        target,
        scan_options,
        ["id=xyz; Secure; HttpOnly; SameSite=None"],
    )
    rule_ids = [finding.rule_id for finding in findings]
    assert rule_ids == ["CKI-004"]


def test_multiple_cookies_only_bad_one_flagged(fixture_server, target, scan_options):
    findings = _audit(
        fixture_server,
        target,
        scan_options,
        [
            "good=1; Secure; HttpOnly; SameSite=Strict",
            "bad=2; Path=/",
        ],
    )
    names = {finding.title.rsplit(": ", 1)[-1] for finding in findings}
    assert names == {"bad"}
    rules = [finding.rule_id for finding in findings]
    assert rules == sorted(rules)


def test_cookie_values_never_leak(fixture_server, target, scan_options):
    findings = _audit(
        fixture_server,
        target,
        scan_options,
        ["session=supersecretvalue; Path=/", "id=anothersecret; SameSite=None"],
    )
    assert findings
    for finding in findings:
        text = " ".join(
            [finding.title, finding.description, finding.why_it_matters]
            + finding.evidence
            + [finding.recommendation]
        )
        assert "supersecretvalue" not in text
        assert "anothersecret" not in text
        assert finding.location == "/"


def test_without_http_context_returns_empty(target) -> None:
    assert cookies.run(target, ScanContext()) == []


def test_malformed_set_cookie_does_not_crash(fixture_server, target, scan_options):
    findings = _audit(
        fixture_server,
        target,
        scan_options,
        ["", "; ;", "novalue", "=noname", "okname=value; Secure"],
    )
    assert all(finding.rule_id.startswith("CKI-") for finding in findings)
    names = {finding.title.rsplit(": ", 1)[-1] for finding in findings}
    assert names == {"okname"}


def test_cookies_check_registered_after_http() -> None:
    assert "cookies" in ALL_CHECKS
    names = [name for name, _ in ordered_checks()]
    assert "cookies" in names
    assert names.index("cookies") > names.index("http")


def test_parse_set_cookie_quotes_and_case() -> None:
    parsed = cookies.parse_set_cookie('ID=secret; secure; HTTPONLY; SameSite="None"')
    assert parsed is not None
    assert parsed.name == "ID"
    assert parsed.attributes["samesite"] == "none"
    assert "secure" in parsed.attributes
    assert "httponly" in parsed.attributes


def _prefix_findings(header: str) -> list:
    parsed = cookies.parse_set_cookie(header)
    assert parsed is not None
    return cookies._audit(parsed)


def test_secure_prefix_without_secure_reports_cki_005() -> None:
    findings = _prefix_findings("__Secure-id=abc; HttpOnly; SameSite=Lax")
    rule_ids = {finding.rule_id for finding in findings}
    assert "CKI-005" in rule_ids
    assert "CKI-002" not in rule_ids
    assert "CKI-003" not in rule_ids


def test_secure_prefix_with_secure_is_clean() -> None:
    findings = _prefix_findings("__Secure-id=abc; Secure; HttpOnly; SameSite=Lax")
    assert findings == []


def test_host_prefix_valid_cookie_is_clean() -> None:
    findings = _prefix_findings("__Host-id=abc; Secure; HttpOnly; SameSite=Strict; Path=/")
    assert findings == []


def test_host_prefix_violations_report_cki_006_only() -> None:
    findings = _prefix_findings(
        "__Host-id=abc; Secure; HttpOnly; SameSite=Lax; Path=/app; Domain=example.com"
    )
    assert [finding.rule_id for finding in findings] == ["CKI-006"]
    evidence = findings[0].evidence[0]
    assert "Path=/ missing" in evidence
    assert "Domain attribute present" in evidence
    assert "abc" not in evidence


def test_cli_scan_reports_cookie_findings_without_values(
    fixture_server, target, tmp_path, monkeypatch, capsys
):
    import json

    from inspectra.cli import main

    fixture_server.clear()
    fixture_server.expect_oneshot_request("/").respond_with_data(
        b"<html></html>",
        status=200,
        headers=[
            ("Content-Type", "text/html"),
            ("Set-Cookie", "session=verysecretvalue; Path=/"),
        ],
    )
    fixture_server.expect_oneshot_request("/robots.txt").respond_with_data(b"", status=404)
    monkeypatch.chdir(tmp_path)
    code = main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--fail-on",
            "none",
            "--format",
            "json,markdown,html,sarif",
            "--output-dir",
            "out",
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert "Scan complete" in captured.out
    assert "CKI-001" in captured.out
    assert "Checks run:" in captured.out
    assert "verysecretvalue" not in captured.out
    assert "?" not in captured.out
    json_files = list((tmp_path / "out" / "runs").glob("*/report.json"))
    data = json.loads(json_files[0].read_text(encoding="utf-8"))
    cki = [f for f in data["findings"] if f["rule_id"].startswith("CKI-")]
    assert len(cki) == 3
    assert all(f["category"] == "cookies" and f["location"] == "/" for f in cki)
    assert "verysecretvalue" not in json.dumps(data)
