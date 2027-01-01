"""Generate the committed sample report by scanning a local fixture server.

Run from the repo root with the project venv active:

    python scripts/generate_sample_report.py
"""

from __future__ import annotations

import logging
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from pytest_httpserver import HTTPServer  # noqa: E402

from inspectra.cli import main  # noqa: E402

INDEX_HTML = (
    b"<!doctype html><html><head><title>Welcome</title></head>"
    b"<body><h1>Welcome to the demo site</h1>"
    b"<p>This fixture site is used to generate Inspectra's sample report.</p>"
    b"</body></html>"
)
ROBOTS_TXT = (
    b"User-agent: *\nDisallow: /admin\nDisallow: /private\n"
    b"Sitemap: https://example.com/sitemap.xml\n"
)


def main_script() -> int:
    server = HTTPServer()
    server.start()
    server.expect_request("/").respond_with_data(
        INDEX_HTML,
        status=200,
        headers=[
            ("Content-Type", "text/html; charset=utf-8"),
            ("Server", "nginx/1.24.0"),
            ("X-Powered-By", "PHP/7.4.3"),
            ("Set-Cookie", "session=demo-session-value; Path=/"),
        ],
    )
    server.expect_request("/robots.txt").respond_with_data(
        ROBOTS_TXT, status=200, headers={"Content-Type": "text/plain"}
    )
    server.expect_request("/admin").respond_with_data(b"admin", status=200)
    server.expect_request("/private").respond_with_data(b"", status=403)
    server.expect_request("/login").respond_with_data(b"login", status=200)

    target = f"http://127.0.0.1:{server.port}"
    output_dir = REPO_ROOT / "examples" / "sample-report"
    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        run_root = Path(tmp) / "out"
        code = main(
            [
                "scan",
                target,
                "--yes",
                "--skip-ports",
                "--allow-private",
                "--authorized",
                "--fail-on",
                "none",
                "--format",
                "markdown,html,sarif",
                "--output-dir",
                str(run_root),
            ]
        )
        logging.shutdown()
        latest = run_root / "latest"
        for name in ("report.json", "report.md", "report.html", "report.sarif"):
            src = latest / name
            if src.exists():
                shutil.copy2(src, output_dir / name)
    server.stop()
    print(f"sample report written to {output_dir} (exit code {code})")
    return code


if __name__ == "__main__":
    raise SystemExit(main_script())
