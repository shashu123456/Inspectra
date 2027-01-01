"""Command-line interface for Inspectra."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from types import ModuleType
from typing import Any, cast

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from typing_extensions import Never

from inspectra import __version__
from inspectra.models import ScanResult, Severity, Target
from inspectra.report import html_report, json_report, markdown_report, sarif_report
from inspectra.utils import TargetValidationError, normalize_target

# Ensure UTF-8 output on Windows legacy console (cp1252 cannot encode
# box-drawing characters used by Rich tables/panels).
if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        _s = cast(Any, _stream)
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(encoding="utf-8", errors="replace")


class InspectraArgumentParser(argparse.ArgumentParser):
    """ArgumentParser with a friendly hint when a URL is passed as the command."""

    def error(self, message: str) -> Never:
        if "the following arguments are required: command" in message:
            print(
                "Error: missing subcommand. Did you mean:\n"
                "  inspectra scan <target> --yes\n"
                "Run 'inspectra --help' for usage.\n"
                f"Underlying error: {message}",
                file=sys.stderr,
            )
            self.exit(2)
        if "invalid choice: 'https://" in message or "invalid choice: 'http://" in message:
            print(
                "Error: it looks like you passed a URL as the command. Did you mean:\n"
                "  inspectra scan <target> --yes\n"
                "Run 'inspectra --help' for usage.\n"
                f"Underlying error: {message}",
                file=sys.stderr,
            )
            self.exit(2)
        super().error(message)


CONFIG_DIR = Path.home() / ".config" / "inspectra"
CONFIG_FILE = CONFIG_DIR / "config.json"
DEFAULT_OUTPUT_DIR = "inspectra-report"

CONSENT_BANNER = (
    "[bold yellow]Inspectra[/] performs [bold]passive security assessment[/]. "
    "Scan only systems you [bold]own[/] or are [bold]authorized[/] to test. "
    "Unauthorized scanning may be illegal in your jurisdiction. "
    "Inspectra observes, assesses, explains and reports — it never exploits."
)

console = Console()

SEVERITY_STYLE = {
    "HIGH": "bold #DC2626",
    "MEDIUM": "bold #D97706",
    "LOW": "#2563EB",
    "INFO": "#64748B",
}

GRADE_STYLE = {
    "A": "bold #16A34A",
    "B": "bold #65A30D",
    "C": "bold #D97706",
    "D": "bold #EA580C",
    "F": "bold #DC2626",
}

SEVERITY_ORDER = {
    Severity.HIGH: 0,
    Severity.MEDIUM: 1,
    Severity.LOW: 2,
    Severity.INFO: 3,
}


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = InspectraArgumentParser(
        prog="inspectra",
        description=(
            "Open-source explainable security assessment framework. "
            "Inspect. Observe. Assess. Explain. Report. Never exploit."
        ),
        epilog=(
            "Examples:\n"
            "  inspectra scan https://example.com --yes\n"
            "  inspectra scan https://example.com --yes --skip-ports\n"
            "  inspectra scan 10.0.0.5 --yes --ports 80,443,8080\n"
            "  inspectra scan example.com --yes --top-ports 200\n"
            "  inspectra scan https://example.com --yes --directories\n"
            "  inspectra scan https://example.com --yes --format sarif -o out/report.sarif\n"
            "  inspectra scan https://example.com --yes --fail-on high\n"
            "  inspectra scan https://example.com --yes --save-baseline baseline.json\n"
            "  inspectra scan https://example.com --yes --baseline baseline.json --fail-on high\n"
            "  inspectra scan http://127.0.0.1:8001 --yes --allow-private --authorized\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"inspectra {__version__}")
    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
        title="subcommands",
        description="Available commands:",
    )

    scan = subparsers.add_parser(
        "scan",
        help="Run a security assessment against a target.",
        epilog=(
            "Examples:\n"
            "  inspectra scan https://example.com --yes\n"
            "  inspectra scan https://example.com --yes --skip-ports\n"
            "  inspectra scan 10.0.0.5 --yes --ports 80,443,8080\n"
            "  inspectra scan example.com --yes --top-ports 200\n"
            "  inspectra scan https://example.com --yes --directories\n"
            "  inspectra scan https://example.com --yes --format sarif -o out/report.sarif\n"
            "  inspectra scan https://example.com --yes --fail-on high\n"
            "  inspectra scan https://example.com --yes --save-baseline baseline.json\n"
            "  inspectra scan https://example.com --yes --baseline baseline.json --fail-on high\n"
            "  inspectra scan http://127.0.0.1:8001 --yes --allow-private --authorized\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    target_group = scan.add_argument_group("TARGET")
    target_group.add_argument(
        "target",
        help="Target hostname, IP or URL to assess. Use a URL scheme (http:// or "
        "https://) when you want a specific protocol; otherwise https is assumed "
        "and the host is probed on port 443. Only scan systems you own or are "
        "explicitly authorized to test.",
    )

    run_group = scan.add_argument_group("WHAT TO RUN")
    run_group.add_argument(
        "--ports",
        help="PORTS comma-separated port list for Nmap (e.g. 80,443,8080). "
        "Requires the nmap binary to be installed. Use when you want to probe "
        "specific ports instead of the default top-1000.",
    )
    run_group.add_argument(
        "--top-ports",
        type=int,
        default=1000,
        help="N scan the N most common ports with Nmap (default: 1000). "
        "Requires nmap; combined with --skip-ports this is ignored.",
    )
    run_group.add_argument(
        "--skip-ports",
        action="store_true",
        help="Skip Nmap port discovery entirely. Use this when nmap is not "
        "installed or you only want HTTP-level checks (headers, robots, "
        "directories).",
    )
    run_group.add_argument(
        "--directories",
        action="store_true",
        help="Probe a curated wordlist of common paths (/admin, /.git/, "
        "/.env, etc.) with rate-limited GET requests. Opt-in because it "
        "makes more requests than header checks alone.",
    )
    run_group.add_argument(
        "--directory-wordlist",
        help="PATH custom wordlist for --directories (one path per line, "
        "# comments allowed). Replaces the default directory wordlist.",
    )
    run_group.add_argument(
        "--concurrency",
        dest="concurrency",
        type=int,
        default=4,
        help="N max concurrent checks per target (default: 4). Lower this "
        "if the target rate-limits you; raise it for faster scans.",
    )
    run_group.add_argument(
        "--delay",
        dest="delay",
        type=float,
        default=0.2,
        help="SECONDS delay between per-host requests (default: 0.2). "
        "Increase to be more polite to slow targets.",
    )
    run_group.add_argument(
        "--rules-dir",
        dest="rules_dir",
        action="append",
        metavar="PATH",
        help="PATH load custom checks from this directory (repeatable). "
        "See docs/writing-a-check.md for the check module contract.",
    )
    run_group.add_argument(
        "--list-checks",
        action="store_true",
        help="Print every built-in and loaded check with ID, title, and source.",
    )

    output_group = scan.add_argument_group("OUTPUT")
    output_group.add_argument(
        "--format",
        dest="report_format",
        default="html",
        help="FORMAT html | json | markdown | sarif (default: html). "
        "Use json for machine parsing, sarif for CI code-scanning upload.",
    )
    output_group.add_argument(
        "-o",
        "--output",
        dest="output_path",
        metavar="PATH",
        help="PATH write a single-format report to this exact file path "
        "(requires a single --format). Bypasses the run-history layout; "
        "use for CI artifact output.",
    )
    output_group.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR,
        help=f"DIR base directory for run history (default: "
        f"{DEFAULT_OUTPUT_DIR}/). Each scan is saved under runs/<timestamp>_"
        f"<target>/ and mirrored to latest/. Use -o to write one file.",
    )
    output_group.add_argument(
        "--save-baseline",
        dest="save_baseline",
        metavar="PATH",
        help="PATH write baseline fingerprint file to PATH after scanning. "
        "Use on a first scan so later scans can diff against it with "
        "--baseline.",
    )
    output_group.add_argument(
        "--baseline",
        dest="baseline",
        metavar="PATH",
        help="PATH compare against a baseline file; only new findings count "
        "toward fail-on. Pair with --save-baseline from a prior scan.",
    )
    output_group.add_argument(
        "--save-fixtures",
        dest="save_fixtures",
        metavar="DIR",
        help="DIR record every HTTP request/response to DIR for later replay. "
        "Creates replay fixtures so future runs can go offline.",
    )
    output_group.add_argument(
        "--replay",
        dest="replay_dir",
        metavar="DIR",
        help="DIR replay all HTTP requests from DIR fixtures (offline, no "
        "network). dns, ports and tls checks are skipped in replay mode.",
    )
    output_group.add_argument(
        "--no-findings",
        action="store_true",
        help="Suppress the terminal findings table. The summary panel still "
        "prints; useful when you only need the report files.",
    )
    output_group.add_argument(
        "--findings-limit",
        dest="findings_limit",
        type=int,
        default=25,
        help="N max findings to print in the terminal table (default: 25). "
        "Use with --no-findings=0 to see everything.",
    )
    output_group.add_argument(
        "--compliance",
        choices=["asvs", "cis"],
        default=None,
        help="FRAMEWORK add an indicative compliance mapping section to reports.",
    )
    output_group.add_argument(
        "--quiet",
        action="store_true",
        help="Print the summary panel and counts only (CI logs). Omits the "
        "findings table entirely.",
    )

    safety_group = scan.add_argument_group("SAFETY")
    safety_group.add_argument(
        "--yes",
        action="store_true",
        help="Accept the authorization agreement without prompting. Required "
        "on first run; after that consent is persisted to ~/.config/inspectra.",
    )
    safety_group.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging to inspectra.log inside the output dir.",
    )
    safety_group.add_argument(
        "--fail-on",
        dest="fail_on",
        default="high",
        choices=["none", "low", "medium", "high"],
        help="LEVEL exit non-zero when findings at or above this severity "
        "exist: none|low|medium|high (default: high). Use --fail-on high in "
        "CI to fail the build on actionable findings.",
    )
    safety_group.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow scanning private/loopback/local addresses (home-lab "
        "only). Blocked by default to prevent accidental SSRF against "
        "internal networks.",
    )
    safety_group.add_argument(
        "--authorized",
        action="store_true",
        help="Required with --allow-private; confirms explicit authorization to scan the target.",
    )
    safety_group.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable secret redaction in evidence (debug only). Not for production use.",
    )
    safety_group.add_argument(
        "--allow-insecure",
        action="store_true",
        help="Accept self-signed / untrusted TLS certificates (lab only). "
        "Do not use against production targets.",
    )

    batch = subparsers.add_parser(
        "batch",
        help="Scan several targets from a file, one at a time, with a JSON summary.",
        epilog=(
            "Examples:\n"
            "  inspectra batch targets.txt --yes --skip-ports\n"
            "  inspectra batch targets.txt --yes --skip-ports --format json --trend\n"
            "  inspectra batch targets.txt --yes --allow-private --authorized --fail-on high\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    batch.add_argument(
        "targets_file",
        help="PATH text file with one target per line. Blank lines and lines "
        "starting with # are ignored. Duplicates are removed; the limit is 100 targets.",
    )

    batch_output = batch.add_argument_group("OUTPUT")
    batch_output.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR,
        help=f"DIR base directory for batch reports and history.jsonl (default: "
        f"{DEFAULT_OUTPUT_DIR}/). Each target gets runs/<batch>/<target>/report.*.",
    )
    batch_output.add_argument(
        "--summary",
        metavar="PATH",
        help="PATH where the JSON batch summary is written (default: "
        "<output-dir>/batch-summary.json).",
    )
    batch_output.add_argument(
        "--format",
        dest="report_format",
        default="html",
        help="FORMAT html | json | markdown | sarif (comma-separated lists are "
        "allowed; JSON is always written per target, default: html).",
    )
    batch_output.add_argument(
        "--trend",
        action="store_true",
        help="Compare each target with its most recent entry in history.jsonl "
        "and include the posture change in the summary and terminal output.",
    )
    batch_output.add_argument(
        "--compliance",
        choices=["asvs", "cis"],
        default=None,
        help="FRAMEWORK add an indicative compliance mapping section to each report.",
    )
    batch_output.add_argument(
        "--quiet",
        action="store_true",
        help="Print only the final batch summary line.",
    )

    batch_run = batch.add_argument_group("WHAT TO RUN")
    batch_run.add_argument("--ports", help="PORTS comma-separated port list for Nmap.")
    batch_run.add_argument(
        "--top-ports",
        type=int,
        default=1000,
        help="N scan the N most common ports with Nmap (default: 1000).",
    )
    batch_run.add_argument(
        "--skip-ports",
        action="store_true",
        help="Skip Nmap port discovery entirely.",
    )
    batch_run.add_argument(
        "--directories",
        action="store_true",
        help="Opt-in rate-limited common-path probing for every target.",
    )
    batch_run.add_argument(
        "--directory-wordlist",
        help="PATH custom wordlist for --directories.",
    )
    batch_run.add_argument(
        "--concurrency",
        dest="concurrency",
        type=int,
        default=4,
        help="N max concurrent checks per target (default: 4).",
    )
    batch_run.add_argument(
        "--delay",
        dest="delay",
        type=float,
        default=0.2,
        help="SECONDS delay between per-host requests (default: 0.2). Targets "
        "are scanned one after another, never in parallel.",
    )

    batch_safety = batch.add_argument_group("SAFETY")
    batch_safety.add_argument(
        "--yes",
        action="store_true",
        help="Accept the authorization agreement without prompting.",
    )
    batch_safety.add_argument(
        "--verbose",
        action="store_true",
        help="Enable debug logging to inspectra-batch.log inside the output dir.",
    )
    batch_safety.add_argument(
        "--fail-on",
        dest="fail_on",
        default="high",
        choices=["none", "low", "medium", "high"],
        help="LEVEL exit non-zero when any scanned target has a finding at or "
        "above this severity (default: high).",
    )
    batch_safety.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/loopback targets (requires --authorized); applies to "
        "every target in the file.",
    )
    batch_safety.add_argument(
        "--authorized",
        action="store_true",
        help="Required with --allow-private; confirms explicit authorization.",
    )
    batch_safety.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable secret redaction in evidence (debug only).",
    )
    batch_safety.add_argument(
        "--allow-insecure",
        action="store_true",
        help="Accept self-signed / untrusted TLS certificates (lab only).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns the process exit code."""
    args = build_parser().parse_args(argv)
    if args.command == "batch":
        return _batch_command(args)
    if args.command != "scan":
        return 2

    formats = [f.strip().lower() for f in args.report_format.split(",") if f.strip()]
    valid_formats = {"markdown", "html", "json", "sarif"}
    for fmt in formats:
        if fmt not in valid_formats:
            build_parser().error(f"Invalid format {fmt!r}; choose from {sorted(valid_formats)}.")

    if args.output_path and len(formats) != 1:
        build_parser().error(
            "-o/--output requires a single report format (no comma-separated lists)."
        )

    if args.baseline == "":
        args.baseline = None

    if args.save_fixtures and args.replay_dir:
        build_parser().error("--save-fixtures and --replay are mutually exclusive.")

    if not _confirm_authorization(args.yes):
        console.print("[yellow]Scan cancelled: authorization not confirmed.[/]")
        return 2

    try:
        target = normalize_target(args.target)
    except TargetValidationError as exc:
        print(f"Error: Invalid target: {exc}", file=sys.stderr)
        return 2
    if target.is_private:
        console.print("[dim]Note: private/local address - home-lab testing.[/]")

    from inspectra.safety import SSRFError, validate_target

    try:
        validate_target(target.hostname, args.allow_private, args.authorized)
    except SSRFError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.no_redact:
        print("Warning: redaction disabled - evidence may contain secrets.", file=sys.stderr)

    from inspectra.checks.context import ScanContext
    from inspectra.models import ScanOptions
    from inspectra.orchestrator import ScanAborted, run_scan

    options = ScanOptions(
        output_dir=args.output_dir,
        report_format=args.report_format,
        ports=args.ports,
        top_ports=args.top_ports,
        skip_ports=args.skip_ports,
        directories=args.directories,
        directory_wordlist=args.directory_wordlist,
        fail_on=args.fail_on,
        save_baseline=args.save_baseline,
        baseline=args.baseline,
        output_path=args.output_path,
        allow_private=args.allow_private,
        authorized=args.authorized,
        no_redact=args.no_redact,
        save_fixtures=args.save_fixtures,
        replay_dir=args.replay_dir,
        concurrency=args.concurrency,
        delay=args.delay,
        no_findings=args.no_findings,
        findings_limit=args.findings_limit,
        quiet=args.quiet,
        rules_dir=args.rules_dir,
        list_checks=args.list_checks,
        allow_insecure=args.allow_insecure,
        compliance=args.compliance,
    )

    from inspectra.checks import CHECK_DESCRIPTIONS, ordered_checks

    if args.list_checks:
        table = Table(title="Available checks")
        table.add_column("ID", style="bold", no_wrap=True)
        table.add_column("Description")
        table.add_column("Source", no_wrap=True)
        for name, _ in ordered_checks(args.directories):
            table.add_row(name, CHECK_DESCRIPTIONS.get(name, name), "builtin")
        if args.rules_dir:
            from inspectra.checks.loader import load_rules_dir

            for rd in args.rules_dir:
                for module in load_rules_dir(rd):
                    table.add_row(module.RULE_ID, module.TITLE, "custom")
        console.print(table)
        return 0

    custom_modules: list[ModuleType] = []
    custom_context: ScanContext | None = None
    if args.rules_dir:
        from inspectra.checks.loader import load_rules_dir

        custom_context = ScanContext(options=options)
        for rd in args.rules_dir:
            custom_modules.extend(load_rules_dir(rd))
    output_dir = None
    if not args.output_path:
        output_dir = Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        _setup_logging(args.verbose, output_dir / "inspectra.log")

    mode_label = "private lab" if target.is_private else "public"
    started_label = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    console.print()
    console.print(
        Panel(
            f"[bold blue]INSPECTRA[/bold blue]  [bold cyan]v{__version__}[/bold cyan]\n"
            f"[bold]{target.hostname}[/bold]  |  "
            f"[bold]{target.scheme.upper()}://{target.hostname}[/bold]\n"
            f"Started: {started_label} IST  |  Mode: {mode_label}",
            border_style="blue",
            padding=(1, 2),
        )
    )
    console.print()

    try:
        with console.status(f"[bold green]Scanning[/] {target.hostname} ...") as status:
            result = run_scan(
                target,
                options,
                progress=lambda name: status.update(
                    f"[bold green]Scanning[/] {target.hostname} — {name} check"
                ),
            )
    except ScanAborted as exc:
        print(f"Error: Scan aborted: {exc}", file=sys.stderr)
        return 2

    if custom_modules and custom_context is not None:
        from inspectra.checks.loader import run_custom_checks

        custom_findings = run_custom_checks(custom_modules, target, custom_context)
        result.findings.extend(custom_findings)

    if result.skipped:
        skipped_names = ", ".join(item["check"] for item in result.skipped)
        console.print(f"Skipped (replay): {skipped_names} - these need live network access")

    from inspectra.redact import redaction_metadata
    from inspectra.safety import scope_metadata

    result.scope = scope_metadata(args.allow_private, args.authorized)
    result.redaction = redaction_metadata(args.no_redact)
    if args.compliance:
        from inspectra.compliance import build as build_compliance

        result.compliance = build_compliance(result.findings, args.compliance)

    if args.output_path:
        output_path = Path(args.output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        fmt = formats[0]
        if fmt == "json":
            json_report.write(result, output_path)
        elif fmt == "markdown":
            markdown_report.write(result, output_path)
        elif fmt == "html":
            html_report.write(result, output_path)
        elif fmt == "sarif":
            sarif_report.write(result, output_path)
        console.print(f"Report written to [cyan]{output_path.resolve()}[/]")
        _print_summary(
            result,
            output_path.parent,
            output_path.parent,
            output_path.parent,
            args,
            print_next=False,
        )
    else:
        output_dir = Path(args.output_dir)
        run_dir, latest_dir = _setup_run_dirs(output_dir, target)
        _setup_logging(args.verbose, run_dir / "inspectra.log")
        _write_reports(result, run_dir, args.report_format, run_path=str(run_dir.resolve()))
        _mirror_latest(run_dir, latest_dir, args.report_format)
        _append_history(latest_dir.parent, latest_dir, target, result, args.report_format)
        _print_summary(result, run_dir, output_dir, latest_dir, args)

    baseline_summary: dict[str, int] | None = None
    if args.save_baseline:
        from inspectra.baseline import save_baseline

        baseline_findings: list[dict[str, object]] = [
            {
                "id": f.rule_id,
                "check": f.category,
                "severity": f.severity.value,
                "fingerprint": f.fingerprint,
            }
            for f in result.findings
        ]
        save_baseline(target.input, baseline_findings, Path(args.save_baseline))

    if args.baseline:
        from inspectra.baseline import classify_findings, load_baseline

        baseline_data = load_baseline(Path(args.baseline))
        finding_dicts: list[dict[str, object]] = [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "fingerprint": f.fingerprint,
            }
            for f in result.findings
        ]
        baseline_summary = classify_findings(finding_dicts, baseline_data)
        result._baseline_summary = baseline_summary
        for finding, fd in zip(result.findings, finding_dicts, strict=True):
            baseline_status = fd.get("_baseline_status")
            finding._baseline_status = baseline_status if isinstance(baseline_status, str) else None

    from inspectra.baseline import failing_severity

    if baseline_summary:
        new_highs = sum(
            1
            for f in result.findings
            if getattr(f, "_baseline_status", None) == "new"
            and failing_severity(args.fail_on, f.severity.value)
        )
        return 1 if new_highs > 0 else 0
    if args.fail_on == "none":
        return 0
    return (
        1 if any(failing_severity(args.fail_on, f.severity.value) for f in result.findings) else 0
    )


def _batch_command(args: argparse.Namespace) -> int:
    """Run the batch subcommand: sequential per-target scans plus a JSON summary."""
    formats = [f.strip().lower() for f in args.report_format.split(",") if f.strip()]
    valid_formats = {"markdown", "html", "json", "sarif"}
    for fmt in formats:
        if fmt not in valid_formats:
            build_parser().error(f"Invalid format {fmt!r}; choose from {sorted(valid_formats)}.")
    if not formats:
        formats = ["html"]

    if not _confirm_authorization(args.yes):
        console.print("[yellow]Batch cancelled: authorization not confirmed.[/]")
        return 2

    from inspectra.batch import parse_targets_file, run_batch
    from inspectra.models import ScanOptions

    try:
        target_lines = parse_targets_file(Path(args.targets_file))
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.no_redact:
        print("Warning: redaction disabled - evidence may contain secrets.", file=sys.stderr)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    _setup_logging(args.verbose, output_dir / "inspectra-batch.log")
    summary_path = Path(args.summary) if args.summary else output_dir / "batch-summary.json"

    options = ScanOptions(
        output_dir=args.output_dir,
        report_format=args.report_format,
        ports=args.ports,
        top_ports=args.top_ports,
        skip_ports=args.skip_ports,
        directories=args.directories,
        directory_wordlist=args.directory_wordlist,
        fail_on=args.fail_on,
        allow_private=args.allow_private,
        authorized=args.authorized,
        no_redact=args.no_redact,
        concurrency=args.concurrency,
        delay=args.delay,
        quiet=args.quiet,
        allow_insecure=args.allow_insecure,
        compliance=args.compliance,
    )

    def _progress(index: int, total: int, entry: dict[str, Any]) -> None:
        if args.quiet:
            return
        status = entry["status"]
        if status != "ok":
            detail = entry.get("error") or ""
            print(f"[{index}/{total}] {entry['target']} - {status} - {detail}".rstrip())
            return
        counts = entry["findings"]
        score = entry["posture_score"] if entry["posture_score"] is not None else 0.0
        print(
            f"[{index}/{total}] {entry['target']} - ok - {score:.1f}/100 {entry['grade']} - "
            f"{entry['total_findings']} findings ({counts['high']} high, "
            f"{counts['medium']} medium, {counts['low']} low, {counts['info']} info) - "
            f"{entry['duration_seconds']:.1f}s"
        )
        trend = entry.get("trend")
        if trend:
            delta = trend.get("delta")
            delta_text = f"{delta:+.1f}" if isinstance(delta, int | float) else "n/a"
            print(
                f"    Trend: {trend.get('previous_score')} -> {trend.get('current_score')} "
                f"({trend.get('direction')}, {delta_text})"
            )

    summary = run_batch(
        target_lines,
        options,
        output_dir,
        summary_path=summary_path,
        formats=formats,
        trend=args.trend,
        targets_file=str(args.targets_file),
        on_result=_progress,
    )
    print(
        f"Batch complete: {summary['ok']} scanned, {summary['blocked']} blocked, "
        f"{summary['invalid']} invalid, {summary['error']} error - "
        f"summary: {summary_path.resolve()}"
    )
    return int(summary["exit_code"])


def _confirm_authorization(yes: bool) -> bool:
    """Show the authorization gate on first use; ``--yes`` skips it."""
    if yes or _consent_on_file():
        return True
    console.print(Panel(CONSENT_BANNER, title="Authorization required", border_style="yellow"))
    answer = input("Do you agree to scan only authorized targets? [y/N] ").strip().lower()
    if answer in {"y", "yes"}:
        _save_consent()
        return True
    return False


def _consent_on_file() -> bool:
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return bool(data.get("authorized_use_agreed"))


def _save_consent() -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(
        json.dumps({"authorized_use_agreed": True, "version": __version__}),
        encoding="utf-8",
    )


def _setup_logging(verbose: bool, log_path: Path) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(level)
    file_handler.setFormatter(formatter)
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setLevel(logging.WARNING)
    stderr_handler.setFormatter(formatter)
    logging.basicConfig(level=level, handlers=[file_handler, stderr_handler])


def _write_reports(
    result: ScanResult, output_dir: Path, report_format: str, run_path: str | None = None
) -> None:
    """Write reports in all requested formats (comma-separated or repeated).

    JSON is always written; human-readable formats are written on request.
    """
    formats = [f.strip().lower() for f in report_format.split(",") if f.strip()]
    if not formats:
        formats = ["markdown"]
    json_report.write(result, output_dir / "report.json", run_path=run_path)
    if "markdown" in formats:
        markdown_report.write(result, output_dir / "report.md")
    if "html" in formats:
        html_report.write(result, output_dir / "report.html")
    if "sarif" in formats:
        sarif_report.write(result, output_dir / "report.sarif")


def _where_text(evidence: list[str], width: int = 40, location: str | None = None) -> str:
    """Return the location or first evidence line, bounded to width."""
    if location:
        return location[:width]
    text = evidence[0] if evidence else "-"
    if len(text) <= width:
        return text
    cut = text.rfind(" ", 0, width)
    if cut <= 0:
        return text[:width]
    return text[:cut]


def _title_text(title: str, width: int = 40) -> str:
    """Return a finding title truncated to width without splitting words or ellipsis."""
    if len(title) <= width:
        return title
    cut = title.rfind(" ", 0, width)
    if cut <= 0:
        return title[:width]
    return title[:cut]


def _print_summary(
    result: ScanResult,
    run_dir: Path,
    base_dir: Path,
    latest_dir: Path,
    args: argparse.Namespace,
    print_next: bool = True,
) -> None:
    """Print the scan summary panel, findings table, and Next: lines.

    Prints exactly once per scan. In --quiet mode prints counts only (no
    findings table, no Next: lines). Unless --no-findings, prints a compact
    findings list sorted by severity, respecting --findings-limit.
    """
    # Build summary using plain text (no Rich box drawing to avoid
    # Windows cp1252 encoding issues).
    score = result.posture_score if result.posture_score is not None else 0.0
    grade = result.grade or "F"
    grade_style = GRADE_STYLE.get(grade, "bold white")
    lines: list[str] = [
        f"Scan complete - {result.target.hostname}",
        f"Target: {result.target.hostname} - {result.target.base_url}",
        f"Posture: {score:.1f} / 100 - [{grade_style}]{grade}[/]",
    ]
    for severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        count = result.count_by_severity(severity)
        style = SEVERITY_STYLE.get(severity.value.upper(), "white")
        lines.append(f"{severity.value.upper()} findings: [{style}]{count}[/]")
    lines.append(f"Elapsed: {result.metadata.duration_seconds:.1f}s")
    lines.append(f"Checks run: {result.checks_run}")
    lines.append(f"Skipped: {', '.join(result.checks_skipped) or 'none'}")
    console.print("\n".join(lines))

    if args.quiet:
        console.print(f"Report path: [cyan]{run_dir.resolve()}[/]")
        return

    if args.no_findings:
        console.print(
            "[dim]Findings table suppressed by --no-findings. See the report file for details.[/]"
        )
        ordered: list = []
    else:
        ordered = sorted(
            result.findings,
            key=lambda f: (SEVERITY_ORDER[f.severity], f.rule_id, f.title),
        )
        if not ordered:
            console.print("[dim]No findings were recorded.[/]")
        else:
            console.print()
            # Build findings table as plain text to avoid Rich box drawing
            col_sev = 6
            col_rule = 8
            col_title = 42
            col_where = 34
            header = f"{'Sev':<{col_sev}}  {'Rule':<{col_rule}}  {'Title':<{col_title}}  Where"
            console.print(f"[bold]{header}[/]", soft_wrap=True)
            console.print(f"[bold]{'-' * len(header)}[/]", soft_wrap=True)
            limit = max(0, args.findings_limit)
            for finding in ordered[:limit]:
                style = SEVERITY_STYLE.get(finding.severity.value.upper(), "white")
                sev_text = f"[{style}]{finding.severity.value.upper():<{col_sev}}[/]"
                title_text = _title_text(finding.title, col_title - 2)
                where_text = _where_text(finding.evidence, col_where - 2, finding.location)
                row = (
                    f"{sev_text}  {finding.rule_id:<{col_rule}}  "
                    f"{title_text:<{col_title}}  {where_text}"
                )
                console.print(row, soft_wrap=True)
            if len(ordered) > limit:
                console.print(f"... and {len(ordered) - limit} more - see the report")

    # Top fixes
    top_fixes = [f for f in ordered if f.severity in (Severity.HIGH, Severity.MEDIUM)][:3]
    if top_fixes:
        console.print()
        console.print("[bold]Top fixes:[/]")
        for i, finding in enumerate(top_fixes, 1):
            console.print(f"  {i}. {finding.title}  ({finding.rule_id})")
            console.print(f"     {finding.recommendation}")

    # Next: lines
    if print_next:
        console.print()
        console.print("[bold]Next:[/]")
        console.print(f"  Open report:  [cyan]{run_dir.resolve()}[/]")
        if args.report_format == "html" or "html" in formats_from_args(args):
            console.print(f"  Open HTML:    [cyan]{run_dir.resolve() / 'report.html'}[/]")
        console.print(
            f"  Re-run JSON:  inspectra scan {result.target.input} --yes "
            f"--format json -o {run_dir.resolve() / 'report.json'}"
        )
        console.print(
            f"  Re-run SARIF: inspectra scan {result.target.input} --yes "
            f"--format sarif -o {run_dir.resolve() / 'report.sarif'}"
        )
        console.print(
            f"  History:      [cyan]{latest_dir.resolve()}[/] "
            f"(latest run) and [cyan]{base_dir.resolve()}[/] (all runs)"
        )


def formats_from_args(args: argparse.Namespace) -> list[str]:
    """Return the list of requested report formats from args."""
    return [f.strip().lower() for f in args.report_format.split(",") if f.strip()]


def _safe_target_name(target: Target) -> str:
    """Return a filesystem-safe target name for run directories."""
    name = target.input.replace("://", "_").replace(":", "_").replace("/", "_")
    return name[:60] if len(name) > 60 else name


def _setup_run_dirs(output_dir: Path, target: Target) -> tuple[Path, Path]:
    """Create a timestamped run directory and the latest/ mirror dir.

    Returns (run_dir, latest_dir).
    """
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = _safe_target_name(target)
    run_dir = output_dir / "runs" / f"{timestamp}_{safe}"
    run_dir.mkdir(parents=True, exist_ok=True)
    latest_dir = output_dir / "latest"
    latest_dir.mkdir(parents=True, exist_ok=True)
    return run_dir, latest_dir


def _mirror_latest(run_dir: Path, latest_dir: Path, report_format: str) -> None:
    """Copy this run's report files into latest/ so it always reflects the
    most recent scan."""
    import shutil

    # JSON is always written; mirror all report formats that exist.
    extensions = {"json": "json", "html": "html", "markdown": "md", "sarif": "sarif"}
    for extension in extensions.values():
        src = run_dir / f"report.{extension}"
        dst = latest_dir / f"report.{extension}"
        if src.exists():
            shutil.copy2(src, dst)


def _append_history(
    output_dir: Path,
    latest_dir: Path,
    target: Target,
    result: ScanResult,
    report_format: str,
) -> None:
    """Append a history entry to output_dir/history.jsonl."""
    from inspectra.history import append_history, history_entry

    append_history(output_dir, history_entry(target, result, report_format, latest_dir))
