"""Multi-target batch scanning with a JSON summary and optional posture trend.

Targets are scanned sequentially, one at a time. Every target goes through the
same normalize + SSRF guard as a single scan. A target that is invalid or
blocked is recorded in the summary and never scanned; the rest of the batch
continues.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from inspectra import __version__
from inspectra.baseline import failing_severity
from inspectra.history import (
    append_history,
    history_entry,
    posture_trend,
    previous_entry,
    read_history,
)
from inspectra.models import ScanOptions, ScanResult, Severity, Target
from inspectra.orchestrator import ScanAborted, run_scan
from inspectra.redact import redaction_metadata
from inspectra.report import html_report, json_report, markdown_report, sarif_report
from inspectra.safety import SSRFError, scope_metadata, validate_target
from inspectra.utils import TargetValidationError, normalize_target

MAX_BATCH_TARGETS = 100
IST = timezone(timedelta(hours=5, minutes=30))

ResultCallback = Callable[[int, int, dict[str, Any]], None]


def parse_targets_file(path: Path) -> list[str]:
    """Read a targets file: one target per line, blank lines and # comments skipped."""
    if not path.is_file():
        raise ValueError(f"Targets file not found: {path}")
    targets: list[str] = []
    seen: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line in seen:
            continue
        seen.add(line)
        targets.append(line)
    if not targets:
        raise ValueError(f"Targets file is empty: {path}")
    if len(targets) > MAX_BATCH_TARGETS:
        raise ValueError(
            f"Too many targets ({len(targets)}); batch limit is {MAX_BATCH_TARGETS} targets."
        )
    return targets


def _safe_name(target: Target, index: int) -> str:
    name = target.input.replace("://", "_").replace(":", "_").replace("/", "_")
    return f"{index:02d}_{name[:50]}"


def _empty_entry(raw: str, status: str, error: str | None = None) -> dict[str, Any]:
    return {
        "target": raw,
        "status": status,
        "hostname": None,
        "port": None,
        "scheme": None,
        "posture_score": None,
        "grade": None,
        "total_findings": 0,
        "findings": {"high": 0, "medium": 0, "low": 0, "info": 0},
        "checks_run": 0,
        "duration_seconds": 0.0,
        "report_dir": None,
        "error": error,
        "trend": None,
    }


def _ok_entry(target: Target, result: ScanResult, report_dir: Path) -> dict[str, Any]:
    counts = {
        "high": result.count_by_severity(Severity.HIGH),
        "medium": result.count_by_severity(Severity.MEDIUM),
        "low": result.count_by_severity(Severity.LOW),
        "info": result.count_by_severity(Severity.INFO),
    }
    return {
        "target": target.input,
        "status": "ok",
        "hostname": target.hostname,
        "port": target.port,
        "scheme": target.scheme,
        "posture_score": result.posture_score,
        "grade": result.grade,
        "total_findings": result.total_findings,
        "findings": counts,
        "checks_run": result.checks_run,
        "duration_seconds": result.metadata.duration_seconds,
        "report_dir": str(report_dir.resolve()),
        "error": None,
        "trend": None,
    }


def _write_target_reports(
    result: ScanResult,
    target_dir: Path,
    formats: list[str],
) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    run_path = str(target_dir.resolve())
    json_report.write(result, target_dir / "report.json", run_path=run_path)
    if "markdown" in formats:
        markdown_report.write(result, target_dir / "report.md")
    if "html" in formats:
        html_report.write(result, target_dir / "report.html")
    if "sarif" in formats:
        sarif_report.write(result, target_dir / "report.sarif")


def _apply_metadata(result: ScanResult, options: ScanOptions) -> None:
    result.scope = scope_metadata(options.allow_private, options.authorized)
    result.redaction = redaction_metadata(options.no_redact)
    if options.compliance:
        from inspectra.compliance import build as build_compliance

        result.compliance = build_compliance(result.findings, options.compliance)


def _scan_one(
    raw: str,
    options: ScanOptions,
    prior_entries: list[dict[str, Any]],
    trend: bool,
) -> tuple[Target | None, ScanResult | None, dict[str, Any]]:
    try:
        target = normalize_target(raw)
    except TargetValidationError as exc:
        return None, None, _empty_entry(raw, "invalid", f"Invalid target: {exc}")
    try:
        validate_target(target.hostname, options.allow_private, options.authorized)
    except SSRFError as exc:
        entry = _empty_entry(raw, "blocked", str(exc))
        entry.update(
            {
                "hostname": target.hostname,
                "port": target.port,
                "scheme": target.scheme,
            }
        )
        return target, None, entry
    try:
        result = run_scan(target, options)
    except (ScanAborted, OSError, ValueError) as exc:
        return target, None, _empty_entry(raw, "error", str(exc))
    _apply_metadata(result, options)
    if trend:
        previous = previous_entry(prior_entries, target.input)
        if previous is not None:
            return target, result, {"trend": posture_trend(previous, result)}
    return target, result, {}


def _exit_code(entries: list[dict[str, Any]], fail_on: str) -> int:
    if any(entry["status"] != "ok" for entry in entries):
        return 2
    if fail_on == "none":
        return 0
    for entry in entries:
        counts = entry["findings"]
        for severity_name in ("high", "medium", "low", "info"):
            if counts[severity_name] > 0 and failing_severity(fail_on, severity_name):
                return 1
    return 0


def run_batch(
    target_lines: list[str],
    options: ScanOptions,
    output_dir: Path,
    summary_path: Path | None = None,
    formats: list[str] | None = None,
    trend: bool = False,
    targets_file: str | None = None,
    on_result: ResultCallback | None = None,
) -> dict[str, Any]:
    """Scan every target sequentially, write per-target reports and a JSON summary."""
    started = datetime.now(timezone.utc)
    batch_ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    batch_dir = output_dir / "batch" / batch_ts
    formats = formats or ["html"]
    prior_entries = read_history(output_dir) if trend else []
    entries: list[dict[str, Any]] = []
    total = len(target_lines)

    for index, raw in enumerate(target_lines, start=1):
        target, result, extra = _scan_one(raw, options, prior_entries, trend)
        if target is not None and result is not None:
            target_dir = batch_dir / _safe_name(target, index)
            _write_target_reports(result, target_dir, formats)
            entry = _ok_entry(target, result, target_dir)
            entry["trend"] = extra.get("trend")
            append_history(
                output_dir,
                history_entry(target, result, ",".join(formats), target_dir),
            )
        else:
            entry = extra
        entries.append(entry)
        if on_result is not None:
            on_result(index, total, entry)

    finished = datetime.now(timezone.utc)
    summary_path = summary_path or (output_dir / "batch-summary.json")
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    exit_code = _exit_code(entries, options.fail_on)
    summary: dict[str, Any] = {
        "tool": "inspectra",
        "version": __version__,
        "schema_version": "1.0",
        "generated_at": finished.isoformat(),
        "generated_at_ist": finished.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S IST"),
        "duration_seconds": round((finished - started).total_seconds(), 2),
        "targets_file": targets_file,
        "fail_on": options.fail_on,
        "trend": trend,
        "total": total,
        "ok": sum(1 for e in entries if e["status"] == "ok"),
        "blocked": sum(1 for e in entries if e["status"] == "blocked"),
        "invalid": sum(1 for e in entries if e["status"] == "invalid"),
        "error": sum(1 for e in entries if e["status"] == "error"),
        "exit_code": exit_code,
        "targets": entries,
    }
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary
