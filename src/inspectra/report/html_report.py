"""HTML report renderer: a polished, fully self-contained audit report.

All CSS is inline (no external assets, fonts, scripts or trackers), so
``report.html`` can be shared, archived or printed offline. It supports a
light theme and a dark theme, and respects print settings.
"""

from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import Path

from inspectra.models import Finding, ScanResult, Severity, sort_findings
from inspectra.utils import format_ist

SEVERITY_ORDER = ["high", "medium", "low", "info"]
SEVERITY_COLOR = {
    "high": "#DC2626",
    "medium": "#D97706",
    "low": "#2563EB",
    "info": "#64748B",
}
GRADE_COLOR = {
    "A+": "#16A34A",
    "A": "#16A34A",
    "B": "#65A30D",
    "C": "#D97706",
    "D": "#EA580C",
    "F": "#DC2626",
}
POSTURE_MEANING = {
    "A+": "Outstanding posture - near-perfect security hygiene.",
    "A": "Excellent posture - minimal hardening gaps.",
    "B": "Good posture - minor hardening gaps to address.",
    "C": "Fair posture - several issues should be remediated.",
    "D": "Poor posture - multiple significant issues require attention.",
    "F": "Critical posture - urgent remediation needed across multiple areas.",
}

CSS = """
:root {
  --bg: #F1F5F9;
  --panel: #FFFFFF;
  --text: #0F172A;
  --muted: #64748B;
  --border: #E2E8F0;
  --accent: #2563EB;
  --code-bg: #F1F5F9;
  --evidence-bg: #0B1220;
  --evidence-text: #CBD5E1;
  --high: #DC2626;
  --medium: #D97706;
  --low: #2563EB;
  --info: #64748B;
  --high-bg: #FEE2E2;
  --medium-bg: #FEF3C7;
  --low-bg: #DBEAFE;
  --info-bg: #F1F5F9;
  --good: #16A34A;
  --good-bg: #DCFCE7;
  --shadow: 0 1px 2px rgba(15, 23, 42, 0.06);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0B1220;
    --panel: #111C2E;
    --text: #E2E8F0;
    --muted: #94A3B8;
    --border: #24344B;
    --accent: #60A5FA;
    --code-bg: #1E293B;
    --high-bg: #450A0A;
    --medium-bg: #451A03;
    --low-bg: #172554;
    --info-bg: #1E293B;
    --good-bg: #052E16;
    --shadow: none;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue",
    Arial, sans-serif;
  line-height: 1.6;
}
.wrap { max-width: 1140px; margin: 0 auto; padding: 2rem 1.25rem 3rem; }
header.report-header {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 1.75rem;
  margin-bottom: 1.25rem;
  box-shadow: var(--shadow);
}
.brand {
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--accent);
  margin-bottom: 0.35rem;
}
h1 { font-size: 1.65rem; line-height: 1.25; margin: 0 0 0.75rem; letter-spacing: -0.01em; }
.chips { display: flex; flex-wrap: wrap; gap: 0.5rem; }
.chip {
  display: inline-flex;
  align-items: center;
  gap: 0.35rem;
  padding: 0.25rem 0.6rem;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: var(--bg);
  color: var(--muted);
  font-size: 0.8rem;
}
.chip strong { color: var(--text); font-weight: 600; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
code {
  background: var(--code-bg);
  padding: 0.08rem 0.35rem;
  border-radius: 4px;
  font-size: 0.85em;
}
.kpis {
  display: grid;
  grid-template-columns: 1.4fr repeat(6, minmax(0, 1fr));
  gap: 0.75rem;
  margin-bottom: 1.25rem;
}
.kpi {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 0.9rem 1rem;
  box-shadow: var(--shadow);
}
.kpi .label {
  font-size: 0.7rem;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--muted);
}
.kpi .value { font-size: 1.6rem; font-weight: 800; margin-top: 0.1rem; }
.kpi.posture { display: flex; align-items: center; gap: 1rem; }
.kpi.posture .score { font-size: 2.1rem; font-weight: 800; line-height: 1; }
.kpi.posture .score small { font-size: 0.8rem; font-weight: 500; color: var(--muted); }
.grade {
  width: 3rem;
  height: 3rem;
  border-radius: 50%;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: #FFFFFF;
  font-size: 1.25rem;
  font-weight: 800;
}
.kpi.high .value { color: var(--high); }
.kpi.medium .value { color: var(--medium); }
.kpi.low .value { color: var(--low); }
.kpi.info .value { color: var(--info); }
.panel {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1.25rem 1.4rem;
  margin-bottom: 1.25rem;
  box-shadow: var(--shadow);
}
.panel h2 { margin: 0 0 0.6rem; font-size: 1.05rem; }
.posture-note { margin: 0; color: var(--muted); font-size: 0.92rem; }
.top-fixes ol { margin: 0; padding-left: 1.2rem; }
.top-fixes li { margin-bottom: 0.55rem; font-size: 0.92rem; }
.top-fixes .fix-rule { color: var(--muted); font-size: 0.8rem; }
.top-fixes .fix-rec { color: var(--muted); display: block; font-size: 0.86rem; }
h2.section-title {
  font-size: 1.2rem;
  margin: 1.75rem 0 0.85rem;
  display: flex;
  align-items: baseline;
  gap: 0.5rem;
}
h2.section-title .count { color: var(--muted); font-size: 0.9rem; font-weight: 500; }
.categories { display: flex; flex-wrap: wrap; gap: 0.4rem; margin-bottom: 1rem; }
.category-pill {
  border: 1px solid var(--border);
  background: var(--panel);
  border-radius: 999px;
  padding: 0.2rem 0.6rem;
  font-size: 0.78rem;
  color: var(--muted);
}
article.finding {
  background: var(--panel);
  border: 1px solid var(--border);
  border-left: 4px solid var(--border);
  border-radius: 12px;
  padding: 1.2rem 1.3rem;
  margin-bottom: 1rem;
  box-shadow: var(--shadow);
  break-inside: avoid;
}
article.finding.sev-high { border-left-color: var(--high); }
article.finding.sev-medium { border-left-color: var(--medium); }
article.finding.sev-low { border-left-color: var(--low); }
article.finding.sev-info { border-left-color: var(--info); }
.badges { display: flex; flex-wrap: wrap; gap: 0.4rem; margin-bottom: 0.55rem; }
.badge {
  display: inline-block;
  padding: 0.1rem 0.5rem;
  border-radius: 6px;
  font-size: 0.7rem;
  font-weight: 700;
  letter-spacing: 0.04em;
}
.badge.sev-high { color: var(--high); background: var(--high-bg); }
.badge.sev-medium { color: var(--medium); background: var(--medium-bg); }
.badge.sev-low { color: var(--low); background: var(--low-bg); }
.badge.sev-info { color: var(--info); background: var(--info-bg); }
.badge.confidence { color: var(--muted); background: var(--info-bg); }
.badge.category { color: var(--accent); background: var(--low-bg); }
article.finding h3 { margin: 0; font-size: 1.02rem; line-height: 1.4; }
article.finding h3 .rule-id { color: var(--accent); margin-right: 0.3rem; }
.finding-meta {
  display: grid;
  grid-template-columns: 8.5rem 1fr;
  gap: 0.25rem 0.9rem;
  margin: 0.8rem 0;
  font-size: 0.84rem;
}
.finding-meta dt { color: var(--muted); font-weight: 600; }
.finding-meta dd { margin: 0; overflow-wrap: anywhere; }
.finding-body p { margin: 0.45rem 0; font-size: 0.9rem; }
.finding-body p strong { font-weight: 600; }
details.evidence { margin-top: 0.7rem; }
details.evidence summary {
  cursor: pointer;
  color: var(--accent);
  font-size: 0.84rem;
  font-weight: 600;
}
details.evidence pre {
  background: var(--evidence-bg);
  color: var(--evidence-text);
  border-radius: 8px;
  padding: 0.7rem 0.85rem;
  margin: 0.5rem 0 0;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 0.78rem;
  line-height: 1.55;
}
.empty {
  background: var(--panel);
  border: 2px dashed var(--border);
  border-radius: 12px;
  padding: 2.5rem 1.5rem;
  text-align: center;
  color: var(--muted);
}
.empty .mark {
  display: inline-block;
  padding: 0.2rem 0.7rem;
  border-radius: 999px;
  background: var(--good-bg);
  color: var(--good);
  font-weight: 700;
  margin-bottom: 0.6rem;
}
table.compliance-table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
table.compliance-table th, table.compliance-table td {
  text-align: left;
  padding: 0.4rem 0.6rem;
  border-bottom: 1px solid var(--border);
}
table.compliance-table th { color: var(--muted); font-weight: 600; }
footer.report-footer {
  margin-top: 2rem;
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1.25rem 1.4rem;
  color: var(--muted);
  font-size: 0.82rem;
}
footer.report-footer p { margin: 0.25rem 0; }
footer.report-footer dl {
  display: grid;
  grid-template-columns: 9rem 1fr;
  gap: 0.2rem 0.8rem;
  margin: 0.6rem 0;
  font-size: 0.8rem;
}
footer.report-footer dt { font-weight: 600; }
footer.report-footer dd { margin: 0; overflow-wrap: anywhere; }
@media (max-width: 900px) {
  .kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .kpi.posture { grid-column: 1 / -1; }
}
@media (max-width: 560px) {
  .wrap { padding: 1rem 0.75rem 2rem; }
  header.report-header { padding: 1.1rem; }
  h1 { font-size: 1.3rem; }
  .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .finding-meta { grid-template-columns: 1fr; }
  footer.report-footer dl { grid-template-columns: 1fr; }
}
@media print {
  body { background: #FFFFFF; }
  .wrap { max-width: none; padding: 0; }
  header.report-header, .kpi, .panel, article.finding, footer.report-footer {
    box-shadow: none;
  }
  article.finding { break-inside: avoid; page-break-inside: avoid; }
  details.evidence { display: block; }
  details.evidence > summary { display: none; }
  details.evidence pre { background: #F1F5F9; color: #0F172A; border: 1px solid #E2E8F0; }
}
"""


def _sev_class(severity: Severity) -> str:
    return f"sev-{severity.value}"


def _card(finding: Finding, base_url: str) -> str:
    sev = finding.severity.value
    asset = finding.location or (finding.evidence[0] if finding.evidence else base_url)
    hash_text = finding.evidence_hash or finding.fingerprint or "-"
    evidence = "".join(f"{escape(line)}\n" for line in finding.evidence)
    evidence_html = ""
    if finding.evidence:
        evidence_html = (
            '<details class="evidence">'
            f"<summary>Evidence ({len(finding.evidence)})</summary>"
            f'<pre class="evidence-lines">{evidence}</pre>'
            "</details>"
        )
    return f"""
<article class="finding {_sev_class(finding.severity)}" id="{escape(finding.rule_id)}">
  <div class="badges">
    <span class="badge sev-{sev}">{escape(finding.severity.value.upper())}</span>
    <span class="badge confidence">{escape(finding.confidence.value.upper())}</span>
    <span class="badge category">{escape(finding.category)}</span>
  </div>
  <h3><span class="rule-id">{escape(finding.rule_id)}</span> {escape(finding.title)}</h3>
  <dl class="finding-meta">
    <dt>Category</dt><dd>{escape(finding.category)}</dd>
    <dt>Affected asset</dt><dd><code>{escape(asset)}</code></dd>
    <dt>Rule ID</dt><dd><code>{escape(finding.rule_id)}</code></dd>
    <dt>Evidence hash</dt><dd><code>{escape(hash_text)}</code></dd>
  </dl>
  <div class="finding-body">
    <p><strong>What was observed:</strong> {escape(finding.description)}</p>
    <p><strong>Why it matters:</strong> {escape(finding.why_it_matters)}</p>
    <p><strong>Remediation:</strong> {escape(finding.recommendation)}</p>
    {evidence_html}
  </div>
</article>
"""


def _chips(result: ScanResult, started_ist: str) -> str:
    chips = [
        f'<span class="chip"><strong>Target</strong> '
        f"<code>{escape(result.target.input)}</code></span>",
        f'<span class="chip"><strong>Started</strong> {escape(started_ist)}</span>',
        f'<span class="chip"><strong>Tool</strong> '
        f"{escape(result.metadata.tool)} {escape(result.metadata.version)}</span>",
        '<span class="chip"><strong>Mode</strong> passive (GET-only)</span>',
    ]
    if result.scope:
        scope_text = ", ".join(f"{key}: {value}" for key, value in result.scope.items())
        chips.append(f'<span class="chip"><strong>Scope</strong> {escape(scope_text)}</span>')
    return "".join(chips)


def _top_fixes(findings: list[Finding]) -> str:
    top = [f for f in findings if f.severity in (Severity.HIGH, Severity.MEDIUM)][:3]
    if not top:
        return ""
    items = "".join(
        f'<li>{escape(f.title)} <span class="fix-rule">({escape(f.rule_id)})</span>'
        f'<span class="fix-rec">{escape(f.recommendation)}</span></li>'
        for f in top
    )
    return f'<section class="panel top-fixes"><h2>Top fixes</h2><ol>{items}</ol></section>'


def _compliance_html(compliance: dict[str, object]) -> str:
    title = escape(str(compliance.get("framework_title", compliance.get("framework", ""))))
    mapped = compliance.get("mapped")
    rows = ""
    if isinstance(mapped, list):
        for entry in mapped:
            if not isinstance(entry, dict):
                continue
            controls = entry.get("controls")
            if isinstance(controls, list) and controls:
                text = ", ".join(str(control) for control in controls)
            else:
                text = "Not mapped"
            rows += (
                f"<tr><td><code>{escape(str(entry.get('rule_id', '')))}</code></td>"
                f"<td>{escape(text)}</td></tr>"
            )
    note = escape(str(compliance.get("note", "")))
    return f"""
<section class="panel compliance">
  <h2>Compliance mapping ({title})</h2>
  <table class="compliance-table">
    <thead><tr><th>Rule</th><th>Controls</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
  <p class="posture-note">{note}</p>
</section>
"""


def _footer(result: ScanResult, started_ist: str) -> str:
    rows = [
        ("Tool", f"{result.metadata.tool} {result.metadata.version}"),
        ("Target", result.target.input),
        ("Started", started_ist),
        ("Duration", f"{result.metadata.duration_seconds:.1f}s"),
        ("Checks run", str(result.checks_run)),
        ("Skipped", ", ".join(result.checks_skipped) or "none"),
    ]
    if result.scope:
        rows.append(("Scope", ", ".join(f"{k}: {v}" for k, v in result.scope.items())))
    if result.redaction:
        rows.append(("Redaction", ", ".join(f"{k}: {v}" for k, v in result.redaction.items())))
    baseline = getattr(result, "_baseline_summary", None)
    if baseline:
        rows.append(("Baseline", ", ".join(f"{k}: {v}" for k, v in baseline.items())))
    details = "".join(f"<dt>{escape(key)}</dt><dd>{escape(value)}</dd>" for key, value in rows)
    return f"""
<footer class="report-footer">
  <p><strong>Disclaimer:</strong> This report was generated by Inspectra, a passive
  security assessment tool. Inspectra never exploits: it observes, assesses,
  explains and reports. Only scan systems you own or are authorized to test.</p>
  <dl>{details}</dl>
</footer>
"""


def render(result: ScanResult) -> str:
    """Render a :class:`ScanResult` as a self-contained HTML document."""
    findings = sort_findings(result.findings)
    summary = {name: result.count_by_severity(Severity(name)) for name in SEVERITY_ORDER}
    counts = Counter(finding.category for finding in findings)
    posture = result.posture_score if result.posture_score is not None else 0.0
    grade = result.grade or "F"
    gcolor = GRADE_COLOR.get(grade, "#64748B")
    meaning = POSTURE_MEANING.get(grade, "Review findings and prioritize remediation.")
    started_ist = format_ist(result.metadata.started_at)
    categories_html = "".join(
        f'<span class="category-pill">{escape(name)} {counts[name]}</span>'
        for name in sorted(counts)
    )

    if findings:
        cards = "".join(_card(finding, result.target.base_url) for finding in findings)
    else:
        cards = (
            '<div class="empty"><span class="mark">Clean</span>'
            "<p>No findings were recorded during this scan.</p></div>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Inspectra Report — {escape(result.target.input)}</title>
<style>{CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="report-header">
    <div class="brand">Inspectra Security Assessment Report</div>
    <h1>{escape(result.target.input)}</h1>
    <div class="chips">{_chips(result, started_ist)}</div>
  </header>

  <section class="kpis" aria-label="Key results">
    <div class="kpi posture">
      <div>
        <div class="label">Posture score</div>
        <div class="score">{posture:.1f}<small> / 100</small></div>
      </div>
      <span class="grade" style="background:{gcolor}">{escape(grade)}</span>
    </div>
    <div class="kpi"><div class="label">Total</div>
      <div class="value">{result.total_findings}</div></div>
    <div class="kpi high"><div class="label">High</div>
      <div class="value">{summary["high"]}</div></div>
    <div class="kpi medium"><div class="label">Medium</div>
      <div class="value">{summary["medium"]}</div></div>
    <div class="kpi low"><div class="label">Low</div>
      <div class="value">{summary["low"]}</div></div>
    <div class="kpi info"><div class="label">Info</div>
      <div class="value">{summary["info"]}</div></div>
    <div class="kpi"><div class="label">Checks run</div>
      <div class="value">{result.checks_run}</div></div>
  </section>

  <section class="panel">
    <h2>Executive summary</h2>
    <p class="posture-note">{escape(meaning)} Checks ran in
    {result.metadata.duration_seconds:.1f}s with {result.checks_run} checks;
    {len(result.skipped)} skipped.</p>
  </section>

  {_top_fixes(findings)}
  {_compliance_html(result.compliance) if result.compliance else ""}

  <h2 class="section-title">Findings <span class="count">({result.total_findings})</span></h2>
  <div class="categories">{categories_html}</div>
  {cards}

  {_footer(result, started_ist)}
</div>
</body>
</html>"""


def write(result: ScanResult, path: Path) -> None:
    """Write the HTML report to ``path``."""
    path.write_text(render(result), encoding="utf-8")
