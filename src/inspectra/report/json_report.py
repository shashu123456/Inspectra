"""JSON report renderer: the machine-readable source of truth.

The JSON report is always written, so other tools can consume scan results
without parsing human-oriented formats.
"""

from __future__ import annotations

import json
from pathlib import Path

from inspectra.models import Finding, ScanResult, Severity
from inspectra.utils import IST_LABEL, format_ist


def render(result: ScanResult, run_path: str | None = None) -> dict[str, object]:
    """Serialize a :class:`ScanResult` into a JSON-serializable dictionary."""
    data: dict[str, object] = {
        "tool": result.metadata.tool,
        "version": result.metadata.version,
        "target": result.target.input,
        "started_at": result.metadata.started_at.isoformat(),
        "started_at_ist": format_ist(result.metadata.started_at),
        "timezone_display": IST_LABEL,
        "finished_at": (
            result.metadata.finished_at.isoformat() if result.metadata.finished_at else None
        ),
        "duration_seconds": result.metadata.duration_seconds,
        "posture_score": result.posture_score,
        "grade": result.grade,
        "summary": _summary(result),
        "findings": [_finding(finding) for finding in result.findings],
    }
    if run_path is not None:
        data["run_path"] = run_path

    if getattr(result, "_baseline_summary", None):
        data["baseline"] = result._baseline_summary

    # Emit scope/redaction metadata when set (M3).
    if result.scope:
        data["scope"] = result.scope
    if result.redaction:
        data["redaction"] = result.redaction
    if result.skipped:
        data["skipped"] = result.skipped

    return data


def _summary(result: ScanResult) -> dict[str, int]:
    return {
        "total": result.total_findings,
        "info": result.count_by_severity(Severity.INFO),
        "low": result.count_by_severity(Severity.LOW),
        "medium": result.count_by_severity(Severity.MEDIUM),
        "high": result.count_by_severity(Severity.HIGH),
    }


def _finding(finding: Finding) -> dict[str, object]:
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "category": finding.category,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "description": finding.description,
        "why_it_matters": finding.why_it_matters,
        "evidence": finding.evidence,
        "recommendation": finding.recommendation,
        "fingerprint": finding.fingerprint,
        "evidence_hash": finding.evidence_hash,
    }


def write(result: ScanResult, path: Path, run_path: str | None = None) -> None:
    """Write the JSON report to ``path``."""
    path.write_text(
        json.dumps(render(result, run_path=run_path), indent=2) + "\n", encoding="utf-8"
    )
