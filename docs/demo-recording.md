# Demo recording guide

The live demo page (`demo/index.html` + `demo/server.py`) and the hosted
sample reports on https://shashu123456.github.io/Inspectra/ are refreshed to
v2.12.0. A 2–3 minute video and an asciinema/GIF recording were **not**
recorded by the coding agent: `asciinema` is not installed and recording the
desktop would need the owner's screen session. This page is the exact shot
list and command sequence so the recording takes one take.

## Preparation

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -U inspectra-cli==2.12.0   # Windows
# or: .venv/bin/python -m pip install -U inspectra-cli==2.12.0  # Linux/macOS
.venv/Scripts/python demo/server.py    # terminal 1: fixture target + demo UI on http://127.0.0.1:9000
```

Open http://127.0.0.1:9000/api/demo-page for the live demo page.

## Shot list (2–3 minutes, 1280×720 or 1920×1080)

1. **Install and version (15 s)**
   ```bash
   inspectra --version
   inspectra --list-checks
   ```
   Show the 12 built-in checks (`directories` is opt-in, 13 with it).
2. **Single scan and live summary (35 s)**
   ```bash
   inspectra scan http://127.0.0.1:9000 --yes --skip-ports --allow-private --authorized --format json,html,markdown,sarif --compliance asvs --output-dir demo-out
   ```
   Point out: posture score, rule IDs, cookie finding without cookie values,
   "Checks run: 12", Top fixes, and the report paths.
3. **Reports and compliance (30 s)**
   Open `demo-out/latest/report.html` in a browser; switch light/dark; show the
   ASVS compliance panel. Open `report.sarif` and mention SARIF 2.1.0 for code
   scanning.
4. **Baseline diff and CI gate (30 s)**
   ```bash
   inspectra scan http://127.0.0.1:9000 --yes --skip-ports --allow-private --authorized --save-baseline demo-out/baseline.json --fail-on none
   inspectra scan http://127.0.0.1:9000 --yes --skip-ports --allow-private --authorized --baseline demo-out/baseline.json --fail-on high
   echo "exit=$?"
   ```
   Explain: unchanged findings stay quiet; only new findings count for
   `--fail-on`.
5. **Batch mode and posture trend (30 s)**
   ```bash
   printf '# authorized fixtures\nhttp://127.0.0.1:9000\nhttp://127.0.0.1:9000\n' > demo-targets.txt
   inspectra batch demo-targets.txt --yes --skip-ports --allow-private --authorized --format json --trend --fail-on none --output-dir demo-batch
   inspectra batch demo-targets.txt --yes --skip-ports --allow-private --authorized --format json --trend --fail-on none --output-dir demo-batch
   ```
   Show the one-line-per-target summary, `Trend: ... (unchanged, +0.0)` and
   `demo-batch/batch-summary.json`.
6. **Close (10 s)**
   Show https://pypi.org/project/inspectra-cli/ and
   https://shashu123456.github.io/Inspectra/ and say: passive only, never
   exploits; only scan systems you own or are authorized to test.

## Recording commands (manual)

- **Asciinema (needs `pip install asciinema`):**
  ```bash
  asciinema rec inspectra-demo.cast
  # run shots 1, 2, 4 and 5, then exit
  asciinema upload inspectra-demo.cast
  ```
- **Video:** record the terminal/browser with Windows Game Bar (`Win+Alt+R`),
  OBS Studio, or `ffmpeg -f gdigrab -framerate 15 -i desktop demo.mp4` (records
  the whole desktop). Keep the video under 3 minutes and link it from the
  README/site.

Record only against the local fixture target (`127.0.0.1:9000`), so no
third-party system is scanned in the recording.
