"""SARIF report renderer: machine-readable output for CI code scanning.

Produces SARIF 2.1.0 compatible output that GitHub Code Scanning can ingest.
Each Inspectra finding maps to a SARIF result with rule metadata, so GitHub
shows readable rule names and deduplicates across runs. Every result's
``ruleIndex`` points at its rule in the deduplicated ``rules`` array.
"""

from __future__ import annotations

import json
from pathlib import Path

from inspectra import __version__
from inspectra.models import Finding, ScanResult, Severity, sort_findings

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "Inspectra"
TOOL_INFO_URI = "https://github.com/shashu123456/inspectra"
RULES_DOC_URI = "https://github.com/shashu123456/Inspectra/blob/main/docs/rules.md#"

_SEVERITY_TO_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
}

#: GitHub code-scanning ``security-severity`` score (0.0 - 10.0) per severity.
_SECURITY_SEVERITY = {
    Severity.INFO: "0.5",
    Severity.LOW: "2.5",
    Severity.MEDIUM: "5.5",
    Severity.HIGH: "8.0",
}


def _rule_id(finding: Finding) -> str:
    return finding.rule_id


def _unique_findings(findings: list[Finding]) -> list[Finding]:
    """One representative finding per unique rule ID, in first-seen order."""
    seen: dict[str, Finding] = {}
    for finding in findings:
        if finding.rule_id not in seen:
            seen[finding.rule_id] = finding
    return list(seen.values())


def _rule_index(findings: list[Finding]) -> dict[str, int]:
    """Map each unique rule ID to its index in the rules array."""
    return {finding.rule_id: index for index, finding in enumerate(_unique_findings(findings))}


def _build_rules(findings: list[Finding]) -> list[dict[str, object]]:
    """One rule entry per unique check id, in first-seen order."""
    rules: list[dict[str, object]] = []
    for finding in _unique_findings(findings):
        level = _SEVERITY_TO_LEVEL[finding.severity]
        rule_uri = f"{RULES_DOC_URI}{finding.rule_id.lower()}"
        help_markdown = (
            f"{finding.why_it_matters}\n\n"
            f"**Recommendation:** {finding.recommendation}\n\n"
            f"[Rule reference]({rule_uri})"
        )
        rules.append(
            {
                "id": finding.rule_id,
                "name": _rule_id(finding),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.why_it_matters},
                "help": {
                    "text": (
                        f"{finding.why_it_matters}\n\nRecommendation: {finding.recommendation}"
                    ),
                    "markdown": help_markdown,
                },
                "helpUri": rule_uri,
                "defaultConfiguration": {"level": level},
                "properties": {
                    "confidence": finding.confidence.value,
                    "category": finding.category,
                    "tags": ["security", finding.category],
                    "security-severity": _SECURITY_SEVERITY[finding.severity],
                },
            }
        )
    return rules


def _artifact_uri(finding: Finding, base_url: str) -> str:
    """Choose a stable artifact URI for a finding."""
    if finding.location:
        if finding.location.startswith(("http://", "https://")):
            return finding.location
        return f"{base_url.rstrip('/')}/{finding.location.lstrip('/')}"
    if finding.evidence and finding.evidence[0].startswith(("http://", "https://")):
        return finding.evidence[0]
    return f"{base_url.rstrip('/')}/"


def _build_results(
    findings: list[Finding],
    rule_index: dict[str, int],
    base_url: str,
) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    for finding in findings:
        evidence_text = finding.evidence[0] if finding.evidence else finding.title
        region: dict[str, object] = {
            "startLine": 1,
            "snippet": {"text": evidence_text[:200]},
        }
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": _artifact_uri(finding, base_url)},
                "region": region,
            }
        }
        fingerprint = finding.evidence_hash or finding.fingerprint or ""
        result: dict[str, object] = {
            "ruleId": finding.rule_id,
            "ruleIndex": rule_index[finding.rule_id],
            "level": _SEVERITY_TO_LEVEL[finding.severity],
            "message": {
                "text": finding.title,
                "markdown": finding.why_it_matters,
            },
            "locations": [location],
            "partialFingerprints": {"inspectraEvidenceHash/v1": fingerprint},
            "fixes": [
                {
                    "description": {"text": finding.recommendation},
                }
            ],
            "properties": {
                "confidence": finding.confidence.value,
                "category": finding.category,
                "evidenceHash": finding.evidence_hash,
            },
        }
        results.append(result)
    return results


def render(result: ScanResult) -> dict[str, object]:
    """Serialize a :class:`ScanResult` into a SARIF 2.1.0 dictionary."""
    run_properties: dict[str, object] = {}
    if result.scope:
        run_properties["scope"] = result.scope["scope"]
    if result.redaction:
        run_properties["redaction"] = result.redaction["redaction"]
    if result.compliance:
        run_properties["compliance"] = result.compliance

    findings = sort_findings(result.findings)
    rule_index = _rule_index(findings)
    base_url = result.target.base_url

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "informationUri": TOOL_INFO_URI,
                        "rules": _build_rules(findings),
                    }
                },
                "results": _build_results(findings, rule_index, base_url),
                "properties": run_properties,
            }
        ],
    }


def write(result: ScanResult, path: Path) -> None:
    """Write the SARIF report to ``path``."""
    path.write_text(json.dumps(render(result), indent=2) + "\n", encoding="utf-8")
