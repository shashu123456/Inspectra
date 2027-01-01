"""Scan history (``history.jsonl``) helpers and posture trend computation.

Each line in ``history.jsonl`` is one completed scan. The schema is additive:
new keys may be added, existing keys keep their names and types.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from inspectra.models import ScanResult, Severity, Target

HISTORY_FILENAME = "history.jsonl"


def history_entry(
    target: Target,
    result: ScanResult,
    report_format: str,
    run_dir: Path,
) -> dict[str, Any]:
    """Build one history.jsonl entry for a completed scan."""
    return {
        "timestamp": result.metadata.started_at.isoformat(),
        "target": target.input,
        "hostname": target.hostname,
        "port": target.port,
        "scheme": target.scheme,
        "posture_score": result.posture_score,
        "grade": result.grade,
        "total_findings": result.total_findings,
        "high": result.count_by_severity(Severity.HIGH),
        "medium": result.count_by_severity(Severity.MEDIUM),
        "low": result.count_by_severity(Severity.LOW),
        "info": result.count_by_severity(Severity.INFO),
        "duration_seconds": result.metadata.duration_seconds,
        "run_dir": str(run_dir.resolve()),
        "format": report_format,
    }


def append_history(output_dir: Path, entry: dict[str, Any]) -> Path:
    """Append one entry to ``output_dir/history.jsonl``."""
    output_dir.mkdir(parents=True, exist_ok=True)
    history_path = output_dir / HISTORY_FILENAME
    with history_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return history_path


def read_history(output_dir: Path) -> list[dict[str, Any]]:
    """Read history entries; blank and malformed lines are ignored."""
    history_path = output_dir / HISTORY_FILENAME
    if not history_path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line in history_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            entries.append(data)
    return entries


def previous_entry(entries: list[dict[str, Any]], target_input: str) -> dict[str, Any] | None:
    """Return the most recent history entry for exactly this target."""
    for entry in reversed(entries):
        if entry.get("target") == target_input:
            return entry
    return None


def posture_trend(previous: dict[str, Any], result: ScanResult) -> dict[str, Any]:
    """Describe the posture change from ``previous`` (history entry) to ``result``."""
    previous_score = previous.get("posture_score")
    current_score = result.posture_score if result.posture_score is not None else 0.0
    delta: float | None = None
    direction = "unknown"
    if isinstance(previous_score, int | float) and not isinstance(previous_score, bool):
        delta = round(current_score - float(previous_score), 1)
        if delta > 0:
            direction = "improved"
        elif delta < 0:
            direction = "worsened"
        else:
            direction = "unchanged"
    return {
        "previous_score": previous_score,
        "previous_grade": previous.get("grade"),
        "previous_timestamp": previous.get("timestamp"),
        "previous_findings": previous.get("total_findings"),
        "current_score": current_score,
        "current_grade": result.grade,
        "delta": delta,
        "direction": direction,
    }
