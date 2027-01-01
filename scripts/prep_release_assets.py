"""Prepare release notes and assets for GitHub Releases from CHANGELOG + PyPI.

Run from the repo root:  python scripts/prep_release_assets.py
Outputs per-version notes and downloads wheels/sdists from PyPI into a temp dir.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/insp_releases")
PYPI = "https://pypi.org/pypi/inspectra-cli/{version}/json"


def changelog_section(text: str, version: str) -> str:
    pattern = re.compile(
        rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", re.MULTILINE | re.DOTALL
    )
    match = pattern.search(text)
    return match.group(0).strip() if match else f"Changes for {version}."


def main() -> int:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    versions = re.findall(r"^## \[([0-9.]+)\]", changelog, re.MULTILINE)
    OUT.mkdir(parents=True, exist_ok=True)
    for version in sorted(versions, key=lambda v: tuple(int(p) for p in v.split("."))):
        folder = OUT / f"v{version}"
        folder.mkdir(parents=True, exist_ok=True)
        section = changelog_section(changelog, version)
        header = (
            f"Inspectra v{version}\n\n"
            f"Install: `pip install inspectra-cli=={version}`\n\n"
            "PyPI: https://pypi.org/project/inspectra-cli/" + version + "/\n\n"
            f"{section}\n"
        )
        (folder / "notes.md").write_text(header, encoding="utf-8")
        try:
            with urllib.request.urlopen(PYPI.format(version=version), timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(f"v{version}: PyPI lookup failed: {exc}")
            continue
        files = data.get("urls", [])
        print(f"v{version}: {len(files)} PyPI files")
        for item in files:
            filename = item["filename"]
            destination = folder / filename
            if destination.exists():
                continue
            urllib.request.urlretrieve(item["url"], destination)  # noqa: S310
            print(f"  downloaded {filename}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
