"""Tests for the compliance mapping feature."""

from __future__ import annotations

import json
import re
from pathlib import Path

from inspectra import compliance
from inspectra.models import Confidence, Finding, ScanResult, Severity, Target
from inspectra.report import html_report, json_report, markdown_report, sarif_report

ROOT = Path(__file__).resolve().parents[1]
RULE_ID_RE = re.compile(r'"((?:DNS|PRT|HTP|TLS|HDR|FPR|ROB|DIR|CKI|CSP|HST|COR|SEC)-\d{3})"')


def _findings() -> list[Finding]:
    return [
        Finding(
            rule_id="CKI-002",
            title="Cookie missing HttpOnly attribute: session",
            category="cookies",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            description="d",
            why_it_matters="w",
            recommendation="r",
            evidence=["Set-Cookie on / for cookie 'session': HttpOnly attribute absent"],
            location="/",
        ),
        Finding(
            rule_id="CSP-001",
            title="CSP allows unsafe-inline scripts",
            category="csp",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            description="d",
            why_it_matters="w",
            recommendation="r",
            evidence=["script-src includes 'unsafe-inline'"],
            location="/",
        ),
    ]


def test_every_rule_id_is_mapped_in_both_frameworks() -> None:
    data = compliance.load_map()
    rule_ids: set[str] = set()
    for path in (ROOT / "src" / "inspectra").rglob("*.py"):
        rule_ids.update(RULE_ID_RE.findall(path.read_text(encoding="utf-8")))
    header_rules = json.loads(
        (ROOT / "src" / "inspectra" / "data" / "header_rules.json").read_text(encoding="utf-8")
    )
    rule_ids.update(rule["id"] for rule in header_rules)
    for framework in compliance.SUPPORTED:
        framework_map = data[framework]
        assert isinstance(framework_map, dict)
        missing = sorted(rule_id for rule_id in rule_ids if rule_id not in framework_map)
        assert not missing, f"{framework} missing: {missing}"


def test_build_groups_controls_by_rule() -> None:
    mapping = compliance.build(_findings(), "asvs")
    assert mapping["framework"] == "asvs"
    mapped = mapping["mapped"]
    assert isinstance(mapped, list)
    by_rule = {entry["rule_id"]: entry["controls"] for entry in mapped}
    assert any("3.4" in control for control in by_rule["CKI-002"])
    assert any("14.4" in control for control in by_rule["CSP-001"])
    assert "not a certification" in str(mapping["note"])


def test_controls_for_unknown_rule_is_empty() -> None:
    assert compliance.controls_for("asvs", "NOPE-999") == []
    assert compliance.controls_for("unknown", "CKI-001") == []


def test_json_includes_compliance_when_set() -> None:
    result = ScanResult(target=Target(input="example.com", hostname="example.com"))
    result.findings = _findings()
    result.compliance = compliance.build(result.findings, "cis")
    data = json.loads(json.dumps(json_report.render(result)))
    assert data["compliance"]["framework"] == "cis"
    assert data["compliance"]["mapped"]


def test_markdown_and_html_render_compliance_section() -> None:
    result = ScanResult(target=Target(input="example.com", hostname="example.com"))
    result.findings = _findings()
    result.compliance = compliance.build(result.findings, "asvs")
    markdown = markdown_report.render(result)
    assert "## Compliance mapping" in markdown
    assert "OWASP ASVS 4.0.3" in markdown
    assert "CKI-002" in markdown
    html = html_report.render(result)
    assert "Compliance mapping" in html
    assert "CKI-002" in html
    assert "not a certification" in html


def test_sarif_run_properties_include_compliance() -> None:
    result = ScanResult(target=Target(input="example.com", hostname="example.com"))
    result.findings = _findings()
    result.compliance = compliance.build(result.findings, "asvs")
    data = sarif_report.render(result)
    assert data["runs"][0]["properties"]["compliance"]["framework"] == "asvs"


def test_cli_compliance_flag_adds_section(
    fixture_server, target, tmp_path, monkeypatch, capsys
) -> None:
    from inspectra.cli import main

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
            "--compliance",
            "asvs",
            "--format",
            "json,markdown,html,sarif",
            "--output-dir",
            "out",
        ]
    )
    assert code == 0
    latest = tmp_path / "out" / "latest"
    data = json.loads((latest / "report.json").read_text(encoding="utf-8"))
    assert data["compliance"]["framework"] == "asvs"
    assert data["compliance"]["mapped"]
    markdown = (latest / "report.md").read_text(encoding="utf-8")
    assert "## Compliance mapping" in markdown
    assert "Compliance mapping" in (latest / "report.html").read_text(encoding="utf-8")
    sarif = json.loads((latest / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["properties"]["compliance"]["framework"] == "asvs"
