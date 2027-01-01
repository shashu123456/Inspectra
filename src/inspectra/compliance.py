"""Indicative compliance mapping for findings (OWASP ASVS / CIS Controls).

The map lives in ``data/compliance_map.json`` and is applied only when the
user passes ``--compliance asvs`` or ``--compliance cis``. Mappings are
chapter/control level and indicative: they help an auditor prioritise, they
are not a certification or a formal control assessment.
"""

from __future__ import annotations

from typing import cast

from inspectra.models import Finding
from inspectra.utils import load_json

SUPPORTED = ("asvs", "cis")


def load_map() -> dict[str, object]:
    """Load the compliance map JSON file."""
    return cast(dict[str, object], load_json("compliance_map.json"))


def controls_for(framework: str, rule_id: str) -> list[str]:
    """Return the control references for one rule under ``framework``."""
    data = load_map()
    framework_map = data.get(framework)
    if not isinstance(framework_map, dict):
        return []
    controls = framework_map.get(rule_id)
    if not isinstance(controls, list):
        return []
    return [str(item) for item in controls]


def build(findings: list[Finding], framework: str) -> dict[str, object]:
    """Build the compliance section for a scan result."""
    data = load_map()
    titles = data.get("frameworks", {})
    title = titles.get(framework, framework) if isinstance(titles, dict) else framework
    framework_map = data.get(framework)
    mapped_rules = sorted({finding.rule_id for finding in findings})
    entries: list[dict[str, object]] = []
    for rule_id in mapped_rules:
        controls: list[str] = []
        if isinstance(framework_map, dict):
            raw = framework_map.get(rule_id)
            if isinstance(raw, list):
                controls = [str(item) for item in raw]
        entries.append({"rule_id": rule_id, "controls": controls})
    return {
        "framework": framework,
        "framework_title": str(title),
        "mapped": entries,
        "note": "Indicative chapter/control-level mapping; not a certification.",
    }
