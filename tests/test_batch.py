"""Tests for batch mode, history.jsonl helpers and posture trend."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from inspectra.batch import MAX_BATCH_TARGETS, parse_targets_file
from inspectra.cli import build_parser, main
from inspectra.history import (
    append_history,
    history_entry,
    posture_trend,
    previous_entry,
    read_history,
)
from inspectra.models import Confidence, Finding, ScanMetadata, ScanOptions, ScanResult, Severity
from inspectra.models import Target as TargetModel


def _write_targets(tmp_path: Path, lines: list[str]) -> Path:
    path = tmp_path / "targets.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _result(score: float, grade: str) -> ScanResult:
    target = TargetModel(
        input="https://example.com", hostname="example.com", port=None, scheme="https"
    )
    finding = Finding(
        rule_id="HDR-001",
        title="Missing security header",
        category="security_headers",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        description="d",
        why_it_matters="w",
        recommendation="r",
        evidence=["e"],
    )
    result = ScanResult(
        target=target,
        findings=[finding],
        metadata=ScanMetadata(version="test"),
        posture_score=score,
        grade=grade,
    )
    return result


def test_parse_targets_file_skips_comments_blanks_and_duplicates(tmp_path: Path) -> None:
    path = _write_targets(
        tmp_path,
        [
            "# comment",
            "",
            "https://a.example",
            "https://b.example",
            "https://a.example",
            "   ",
            "  https://c.example  ",
        ],
    )
    assert parse_targets_file(path) == [
        "https://a.example",
        "https://b.example",
        "https://c.example",
    ]


def test_parse_targets_file_missing_empty_and_too_many(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not found"):
        parse_targets_file(tmp_path / "missing.txt")
    empty = tmp_path / "empty.txt"
    empty.write_text("# only a comment\n\n", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        parse_targets_file(empty)
    too_many = _write_targets(
        tmp_path, [f"https://host{i}.example" for i in range(MAX_BATCH_TARGETS + 1)]
    )
    with pytest.raises(ValueError, match="Too many targets"):
        parse_targets_file(too_many)


def test_history_roundtrip_ignores_malformed_lines(tmp_path: Path) -> None:
    target = TargetModel(
        input="https://example.com", hostname="example.com", port=None, scheme="https"
    )
    result = _result(80.0, "B")
    entry = history_entry(target, result, "html", tmp_path / "run")
    append_history(tmp_path, entry)
    with (tmp_path / "history.jsonl").open("a", encoding="utf-8") as fh:
        fh.write("not json\n\n")
    entries = read_history(tmp_path)
    assert len(entries) == 1
    assert entries[0]["target"] == "https://example.com"
    assert entries[0]["posture_score"] == 80.0
    assert entries[0]["high"] == 0 and entries[0]["medium"] == 1
    assert read_history(tmp_path / "missing") == []


def test_previous_entry_and_posture_trend() -> None:
    entries = [
        {"target": "https://a.example", "posture_score": 40.0, "grade": "D", "timestamp": "t1"},
        {"target": "https://b.example", "posture_score": 90.0, "grade": "A", "timestamp": "t2"},
        {"target": "https://a.example", "posture_score": 50.0, "grade": "C", "timestamp": "t3"},
    ]
    previous = previous_entry(entries, "https://a.example")
    assert previous is not None and previous["posture_score"] == 50.0
    assert previous_entry(entries, "https://c.example") is None

    improved = posture_trend(previous, _result(70.0, "B"))
    assert improved["delta"] == 20.0
    assert improved["direction"] == "improved"
    assert improved["previous_score"] == 50.0 and improved["current_score"] == 70.0

    unchanged = posture_trend(previous, _result(50.0, "C"))
    assert unchanged["delta"] == 0.0 and unchanged["direction"] == "unchanged"

    worsened = posture_trend(previous, _result(30.0, "F"))
    assert worsened["delta"] == -20.0 and worsened["direction"] == "worsened"

    unknown = posture_trend({"posture_score": None, "grade": None}, _result(10.0, "F"))
    assert unknown["delta"] is None and unknown["direction"] == "unknown"


def test_batch_parser_defaults() -> None:
    args = build_parser().parse_args(["batch", "targets.txt"])
    assert args.command == "batch"
    assert args.targets_file == "targets.txt"
    assert args.output_dir == "inspectra-report"
    assert args.report_format == "html"
    assert args.trend is False
    assert args.fail_on == "high"
    assert args.summary is None


def test_batch_cli_scans_target_and_writes_summary(
    fixture_server, target, tmp_path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)
    targets_file = _write_targets(tmp_path, ["# lab fixture", target.input, target.input])
    code = main(
        [
            "batch",
            str(targets_file),
            "--yes",
            "--skip-ports",
            "--allow-private",
            "--authorized",
            "--delay",
            "0",
            "--fail-on",
            "none",
            "--format",
            "json,markdown",
            "--output-dir",
            "out",
        ]
    )
    assert code == 0
    summary_path = tmp_path / "out" / "batch-summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["schema_version"] == "1.0"
    assert summary["total"] == 1 and summary["ok"] == 1
    assert summary["exit_code"] == 0
    entry = summary["targets"][0]
    assert entry["status"] == "ok"
    assert entry["target"] == target.input
    assert entry["total_findings"] >= 1
    assert set(entry["findings"]) == {"high", "medium", "low", "info"}
    report_dir = Path(entry["report_dir"])
    assert (report_dir / "report.json").is_file()
    assert (report_dir / "report.md").is_file()
    assert not (report_dir / "report.html").exists()
    report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
    assert report["target"] == target.input
    history = read_history(tmp_path / "out")
    assert len(history) == 1 and history[0]["target"] == target.input
    captured = capsys.readouterr()
    assert "Batch complete: 1 scanned" in captured.out
    assert target.input in captured.out


def test_batch_cli_trend_uses_previous_history(
    fixture_server, target, tmp_path, monkeypatch, capsys
) -> None:
    monkeypatch.chdir(tmp_path)
    targets_file = _write_targets(tmp_path, [target.input])
    args = [
        "batch",
        str(targets_file),
        "--yes",
        "--skip-ports",
        "--allow-private",
        "--authorized",
        "--delay",
        "0",
        "--fail-on",
        "none",
        "--quiet",
        "--output-dir",
        "out",
    ]
    assert main(args) == 0
    first = json.loads((tmp_path / "out" / "batch-summary.json").read_text(encoding="utf-8"))
    assert first["targets"][0]["trend"] is None

    assert main([*args, "--trend"]) == 0
    second = json.loads((tmp_path / "out" / "batch-summary.json").read_text(encoding="utf-8"))
    trend = second["targets"][0]["trend"]
    assert trend is not None
    assert trend["direction"] == "unchanged"
    assert trend["delta"] == 0.0
    assert trend["previous_score"] == trend["current_score"]
    captured = capsys.readouterr()
    assert "Trend:" not in captured.out  # --quiet hides per-target lines


def test_batch_cli_reports_blocked_and_invalid_targets(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    targets_file = _write_targets(
        tmp_path,
        ["not a host", "http://127.0.0.1:9", "http://10.0.0.1"],
    )
    code = main(
        [
            "batch",
            str(targets_file),
            "--yes",
            "--skip-ports",
            "--delay",
            "0",
            "--output-dir",
            "out",
        ]
    )
    assert code == 2
    summary = json.loads((tmp_path / "out" / "batch-summary.json").read_text(encoding="utf-8"))
    statuses = [entry["status"] for entry in summary["targets"]]
    assert statuses == ["invalid", "blocked", "blocked"]
    assert summary["invalid"] == 1 and summary["blocked"] == 2
    assert summary["ok"] == 0
    assert "Invalid target" in (summary["targets"][0]["error"] or "")
    assert summary["targets"][1]["error"]
    assert not (tmp_path / "out" / "batch").exists()
    captured = capsys.readouterr()
    assert "blocked" in captured.out and "invalid" in captured.out


def test_batch_cli_missing_targets_file(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    code = main(["batch", "missing.txt", "--yes"])
    assert code == 2
    captured = capsys.readouterr()
    assert "Targets file not found" in captured.err


def test_batch_cli_consent_declined(
    fixture_server, target, tmp_path, monkeypatch, fake_home
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    targets_file = _write_targets(tmp_path, [target.input])
    code = main(["batch", str(targets_file)])
    assert code == 2


def test_batch_options_are_sequential(monkeypatch, tmp_path) -> None:
    """run_batch calls run_scan once per target, in input order."""
    import inspectra.batch as batch_module

    calls: list[str] = []

    def fake_run_scan(target, options):  # type: ignore[no-untyped-def]
        calls.append(target.input)
        return _result(75.0, "B")

    monkeypatch.setattr(batch_module, "run_scan", fake_run_scan)
    monkeypatch.setattr(batch_module, "validate_target", lambda *args, **kwargs: "127.0.0.1")
    options = ScanOptions(allow_private=True, authorized=True, fail_on="none")
    summary = batch_module.run_batch(
        ["https://a.example", "https://b.example"],
        options,
        tmp_path / "out",
        formats=["json"],
    )
    assert calls == ["https://a.example", "https://b.example"]
    assert summary["ok"] == 2 and summary["exit_code"] == 0
    assert summary["targets"][0]["posture_score"] == 75.0
