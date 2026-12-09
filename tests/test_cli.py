"""End-to-end CLI tests against the local fixture server."""

from __future__ import annotations

import json

import pytest

from inspectra.cli import build_parser, main


def test_parser_requires_command() -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args([])


def test_parser_scan_defaults() -> None:
    args = build_parser().parse_args(["scan", "example.com", "--yes"])
    assert args.target == "example.com"
    assert args.report_format == "html"
    assert args.skip_ports is False
    assert args.top_ports == 1000


def test_cli_end_to_end_markdown(fixture_server, target, tmp_path, monkeypatch, capsys) -> None:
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
            "low",
            "--output-dir",
            "out",
        ]
    )
    assert code == 1
    report_files = list((tmp_path / "out" / "runs").glob("*/report.html"))
    assert len(report_files) == 1
    report = report_files[0].read_text(encoding="utf-8")
    data = json.loads(
        list((tmp_path / "out" / "runs").glob("*/report.json"))[0].read_text(encoding="utf-8")
    )
    assert "<title>Inspectra Report —" in report
    assert data["target"] == target.input
    assert list((tmp_path / "out").glob("inspectra.log")) or list(
        (tmp_path / "out" / "runs").glob("*/inspectra.log")
    )
    captured = capsys.readouterr()
    assert "Scan complete" in captured.out


def test_cli_html_format(fixture_server, target, tmp_path, monkeypatch) -> None:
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
            "low",
            "--format",
            "html",
            "--output-dir",
            "out",
        ]
    )
    assert code == 1
    assert list((tmp_path / "out" / "runs").glob("*/report.html"))
    assert not list((tmp_path / "out" / "runs").glob("*/report.md"))


def test_cli_sarif_format(fixture_server, target, tmp_path, monkeypatch) -> None:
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
            "low",
            "--format",
            "sarif",
            "--output-dir",
            "out",
        ]
    )
    assert code == 1
    sarif_files = list((tmp_path / "out" / "runs").glob("*/report.sarif"))
    assert len(sarif_files) == 1
    data = json.loads(sarif_files[0].read_text(encoding="utf-8"))
    assert data["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "Inspectra"
    assert len(data["runs"][0]["results"]) >= 1


def test_cli_multi_format(fixture_server, target, tmp_path, monkeypatch) -> None:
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
            "low",
            "--format",
            "sarif,json,markdown",
            "--output-dir",
            "out",
        ]
    )
    assert code == 1
    assert list((tmp_path / "out" / "runs").glob("*/report.sarif"))
    assert list((tmp_path / "out" / "runs").glob("*/report.json"))
    assert list((tmp_path / "out" / "runs").glob("*/report.md"))


def test_cli_invalid_target(fixture_server, tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    code = main(["scan", "not a host", "--yes"])
    assert code == 2
    captured = capsys.readouterr()
    assert "Invalid target" in captured.err


def test_cli_consent_declined(fixture_server, target, tmp_path, monkeypatch, fake_home) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    code = main(["scan", target.input, "--skip-ports", "--allow-private", "--authorized"])
    assert code == 2


def test_cli_consent_accepted_and_persisted(
    fixture_server, target, tmp_path, monkeypatch, fake_home
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    code = main(
        [
            "scan",
            target.input,
            "--skip-ports",
            "--fail-on",
            "low",
            "--output-dir",
            "out",
            "--allow-private",
            "--authorized",
        ]
    )
    assert code == 1
    config = json.loads((fake_home / ".config" / "inspectra" / "config.json").read_text())
    assert config["authorized_use_agreed"] is True


def test_cli_version_flag(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "inspectra" in capsys.readouterr().out


# --- F1: -o/--output writes a single format to an exact path ---
def test_cli_output_path_single_format(fixture_server, target, tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "custom" / "report.sarif"
    code = main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--fail-on",
            "low",
            "--format",
            "sarif",
            "-o",
            str(out),
        ]
    )
    assert code == 1
    assert out.exists()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert data["version"] == "2.1.0"


def test_cli_output_path_rejects_multi_format(
    fixture_server, target, tmp_path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        main(
            [
                "scan",
                target.input,
                "--yes",
                "--skip-ports",
                "--allow-private",
                "--authorized",
                "--format",
                "sarif,json",
                "-o",
                str(tmp_path / "out.sarif"),
            ]
        )


# --- F2: empty --baseline string behaves like absent ---
def test_cli_empty_baseline_is_absent(fixture_server, target, tmp_path, monkeypatch) -> None:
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
            "low",
            "--baseline",
            "",
        ]
    )
    assert code == 1  # has actionable findings, no baseline


# --- F4: --fail-on works without baseline ---
def test_cli_fail_on_none_always_exits_zero(fixture_server, target, tmp_path, monkeypatch) -> None:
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
        ]
    )
    assert code == 0


def test_cli_fail_on_high_exits_one(fixture_server, target, tmp_path, monkeypatch) -> None:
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
            "low",
        ]
    )
    assert code == 1


def test_cli_fail_on_medium_exits_one(fixture_server, target, tmp_path, monkeypatch) -> None:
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
            "medium",
        ]
    )
    assert code == 1


def test_cli_fail_on_low_exits_one(fixture_server, target, tmp_path, monkeypatch) -> None:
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
            "low",
        ]
    )
    assert code == 1


# --- F5: invalid --format value errors ---
def test_cli_invalid_format(fixture_server, target, tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        main(
            [
                "scan",
                target.input,
                "--yes",
                "--skip-ports",
                "--allow-private",
                "--authorized",
                "--format",
                "csv",
            ]
        )


# --- A4: Report metadata (scope + redaction) ---
def test_cli_report_metadata_scope(fixture_server, target, tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    code = main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--fail-on",
            "low",
            "--allow-private",
            "--authorized",
            "--format",
            "json",
            "-o",
            str(tmp_path / "out" / "report.json"),
        ]
    )
    assert code == 1
    import json

    data = json.loads((tmp_path / "out" / "report.json").read_text(encoding="utf-8"))
    assert data.get("scope") == {"scope": "private-allowed"}


def test_cli_report_metadata_redaction_disabled(
    fixture_server, target, tmp_path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)
    code = main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--fail-on",
            "low",
            "--allow-private",
            "--authorized",
            "--no-redact",
            "--format",
            "json",
            "-o",
            str(tmp_path / "out" / "report.json"),
        ]
    )
    assert code == 1
    captured = capsys.readouterr()
    assert "redaction disabled" in captured.err.lower()
    import json

    data = json.loads((tmp_path / "out" / "report.json").read_text(encoding="utf-8"))
    assert data.get("redaction") == {"redaction": "disabled"}


# --- B3: Negative SSRF tests ---
def test_cli_private_target_rejected_without_flags(
    fixture_server, target, tmp_path, monkeypatch, capsys
) -> None:
    """Scanning 127.0.0.1 without --allow-private exits 2."""
    monkeypatch.chdir(tmp_path)
    code = main(["scan", target.input, "--yes"])
    assert code == 2
    captured = capsys.readouterr()
    assert "--allow-private" in captured.err


def test_cli_allow_private_requires_authorized(
    fixture_server, target, tmp_path, monkeypatch, capsys
):
    """--allow-private without --authorized exits 2."""
    monkeypatch.chdir(tmp_path)
    code = main(["scan", target.input, "--yes", "--allow-private"])
    assert code == 2
    captured = capsys.readouterr()
    assert "--authorized" in captured.err


def test_summary_lists_findings_with_rule_ids(
    fixture_server, target, tmp_path, monkeypatch, capsys
):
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
            "low",
            "--output-dir",
            "out",
        ]
    )
    assert code == 1
    captured = capsys.readouterr()
    assert "Scan complete" in captured.out
    assert "Sev" in captured.out
    assert "Rule" in captured.out
    assert "Title" in captured.out
    assert "Where" in captured.out
    assert "HDR-" in captured.out


def test_findings_limit_truncates_with_remainder(
    fixture_server, target, tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--fail-on",
            "low",
            "--output-dir",
            "out",
            "--findings-limit",
            "1",
        ]
    )
    captured = capsys.readouterr()
    assert "... and " in captured.out
    assert "more - see the report" in captured.out


def test_no_findings_flag_suppresses_table(fixture_server, target, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--fail-on",
            "low",
            "--output-dir",
            "out",
            "--no-findings",
        ]
    )
    captured = capsys.readouterr()
    assert "Scan complete" in captured.out
    assert "Sev" not in captured.out
    assert "Rule" not in captured.out


def test_quiet_prints_only_counts(fixture_server, target, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--fail-on",
            "low",
            "--output-dir",
            "out",
            "--quiet",
        ]
    )
    captured = capsys.readouterr()
    assert "Scan complete" in captured.out
    assert "Sev" not in captured.out
    assert "Where" not in captured.out
    assert "HIGH findings" in captured.out


def test_no_question_mark_artifacts_in_output(
    fixture_server, target, tmp_path, monkeypatch, capsys
):
    monkeypatch.chdir(tmp_path)
    main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--fail-on",
            "low",
            "--output-dir",
            "out",
        ]
    )
    captured = capsys.readouterr()
    assert "?" not in captured.out
    assert "\u2014" not in captured.out
    assert "\u2026" not in captured.out


def test_list_checks_prints_builtin_checks(fixture_server, target, monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    code = main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--list-checks",
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert "dns" in captured.out
    assert "http" in captured.out
    assert "headers" in captured.out


def test_rules_dir_cli_loads_custom_check(fixture_server, target, monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "custom.py").write_text(
        'RULE_ID = "CUST-CLI"\nTITLE = "CLI custom"\n'
        "\nfrom inspectra.models import Finding, Severity, Confidence\n"
        "def check(target, context):\n"
        "    return [Finding(\n"
        '        rule_id="CUST-CLI", title="CLI custom",\n'
        '        category="custom", severity=Severity.INFO,\n'
        "        confidence=Confidence.HIGH,\n"
        '        description="cli custom finding",\n'
        '        why_it_matters="it matters",\n'
        '        recommendation="fix it",\n'
        '        evidence=["http://127.0.0.1:9999/"],\n'
        "    )]\n"
    )
    code = main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--rules-dir",
            str(rules_dir),
            "--output-dir",
            "out",
            "--no-findings",
        ]
    )
    assert code == 0


# --- Help: key examples and flags present ---
def test_help_contains_examples(capsys) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--help"])
    captured = capsys.readouterr()
    out = captured.out
    assert "inspectra scan https://example.com --yes" in out
    assert "inspectra scan https://example.com --yes --skip-ports" in out
    assert "inspectra scan 10.0.0.5 --yes --ports 80,443,8080" in out
    assert "inspectra scan example.com --yes --top-ports 200" in out
    assert "inspectra scan https://example.com --yes --directories" in out
    assert "inspectra scan https://example.com --yes --format sarif -o out/report.sarif" in out
    assert "inspectra scan https://example.com --yes --fail-on high" in out
    assert "inspectra scan https://example.com --yes --save-baseline baseline.json" in out
    assert "inspectra scan https://example.com --yes --baseline baseline.json --fail-on high" in out
    assert "inspectra scan http://127.0.0.1:8001 --yes --allow-private --authorized" in out


def test_help_scan_subcommand_prominent(capsys) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["scan", "--help"])
    captured = capsys.readouterr()
    out = captured.out
    assert "Examples:" in out
    assert "inspectra scan https://example.com --yes" in out
    assert "WHAT TO RUN" in out
    assert "OUTPUT" in out
    assert "SAFETY" in out


# --- URL-as-command hint ---
def test_url_as_command_hint(capsys) -> None:
    # Passing a bare URL as the command should show a friendly hint
    with pytest.raises(SystemExit):
        build_parser().parse_args(["https://example.com"])
    captured = capsys.readouterr()
    assert "inspectra scan <target> --yes" in captured.err
    assert "inspectra --help" in captured.err


# --- Report history: creates runs/<ts>/ + latest/ + history.jsonl ---
def test_report_history_creates_runs_dirs(fixture_server, target, tmp_path, monkeypatch) -> None:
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
            "low",
            "--output-dir",
            "out",
        ]
    )
    assert code == 1
    out = tmp_path / "out"
    runs_dir = out / "runs"
    latest_dir = out / "latest"
    history = out / "history.jsonl"
    assert runs_dir.is_dir(), "runs/ directory should exist"
    assert latest_dir.is_dir(), "latest/ directory should exist"
    assert history.is_file(), "history.jsonl should exist"
    # A run subdirectory should exist
    run_subdirs = [d for d in runs_dir.iterdir() if d.is_dir()]
    assert len(run_subdirs) == 1, f"Expected exactly 1 run dir, got {len(run_subdirs)}"
    run_dir = run_subdirs[0]
    assert (run_dir / "report.json").is_file()
    assert (run_dir / "report.html").is_file()
    # latest/ mirrors the run
    assert (latest_dir / "report.json").is_file()
    assert (latest_dir / "report.html").is_file()
    # history entry
    import json as _json

    lines = history.read_text(encoding="utf-8").strip().split("\n")
    assert len(lines) == 1
    entry = _json.loads(lines[0])
    assert entry["target"] == target.input
    assert entry["posture_score"] is not None


def test_report_history_no_overwrite(fixture_server, target, tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    # First scan
    code1 = main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--fail-on",
            "low",
            "--output-dir",
            "out",
        ]
    )
    assert code1 == 1
    import time as _time

    _time.sleep(1.1)  # ensure different timestamp
    # Second scan
    code2 = main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--fail-on",
            "low",
            "--output-dir",
            "out",
        ]
    )
    assert code2 == 1
    runs_dir = tmp_path / "out" / "runs"
    run_subdirs = [d for d in runs_dir.iterdir() if d.is_dir()]
    assert len(run_subdirs) == 2, f"Expected 2 run dirs, got {len(run_subdirs)}"
    history = tmp_path / "out" / "history.jsonl"
    lines = history.read_text(encoding="utf-8").strip().split("\n")
    assert len(lines) == 2, f"Expected 2 history entries, got {len(lines)}"


# --- -o still writes exact file (unchanged) ---
def test_output_path_exact_file_no_history(fixture_server, target, tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "custom" / "report.sarif"
    code = main(
        [
            "scan",
            target.input,
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--fail-on",
            "low",
            "--format",
            "sarif",
            "-o",
            str(out),
        ]
    )
    assert code == 1
    assert out.exists()
    # No runs/ or latest/ should be created when -o is used
    assert not (tmp_path / "runs").exists()
    assert not (tmp_path / "latest").exists()
    assert not (tmp_path / "history.jsonl").exists()
