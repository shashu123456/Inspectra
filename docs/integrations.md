# Inspectra integrations and distribution

Recipes for running Inspectra in CI, as a GitHub Action, in Docker, and with
pre-commit. All recipes are passive-only: they run `inspectra scan` or
`inspectra batch` against targets you own or are explicitly authorized to
test. Pin `inspectra-cli` to a version (for example `inspectra-cli==2.12.0`)
and pin third-party actions to commit SHAs in your own repositories.

## GitHub Actions

### Composite Action

`action.yml` at the repository root runs a scan with `--directories`, writes
SARIF and uploads it to GitHub Code Scanning. The workflow job needs:

```yaml
permissions:
  contents: read
  security-events: write
```

```yaml
name: Inspectra
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * 1"

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: shashu123456/Inspectra@v2.12.0
        with:
          target: https://example.com
          fail-on: high
```

Inputs: `target` (required), `fail-on` (`high`), `baseline` (path), `rules-dir`
(path), `allow-insecure` (`false`). The action always writes SARIF to
`inspectra.sarif` and uploads it with `github/codeql-action/upload-sarif`.

### CLI in any workflow

```yaml
- uses: actions/setup-python@v5
  with:
    python-version: "3.11"
- run: pip install inspectra-cli==2.12.0
- run: inspectra scan https://example.com --yes --skip-ports --format sarif -o inspectra.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: inspectra.sarif
```

### Batch job

```yaml
- run: |
    cat > targets.txt <<'EOF'
    https://app.example.com
    https://api.example.com
    EOF
    inspectra batch targets.txt --yes --skip-ports --format sarif --fail-on high --trend
- uses: actions/upload-artifact@v4
  with:
    name: inspectra-batch
    path: |
      inspectra-report/batch-summary.json
      inspectra-report/batch/
```

Invalid or blocked targets are listed in the summary and returned with exit
code 2. Exit code 1 means a scanned target has a finding at or above
`--fail-on`.

### Marketplace publication (manual step)

The action is usable by tag today (`shashu123456/Inspectra@v2.12.0`). Listing
it on the GitHub Actions Marketplace cannot be done with a repository push or
API call. To list it:

1. Open the repository release for `v2.12.0` (Releases → `v2.12.0` → Edit).
2. Tick **Publish this Action to the GitHub Marketplace**.
3. Accept the GitHub Marketplace Developer Agreement if prompted.
4. Pick a primary category and save the release.

This step requires the repository owner's GitHub UI session and has not been
performed by automation.

## GitLab CI

```yaml
inspectra:
  image: python:3.11-slim
  rules:
    - if: '$CI_PIPELINE_SOURCE == "schedule"'
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  variables:
    TARGET: "https://example.com"
  before_script:
    - pip install --quiet inspectra-cli==2.12.0
  script:
    - inspectra scan "$TARGET" --yes --skip-ports --format sarif,json -o inspectra-report.json --fail-on high
    - inspectra scan "$TARGET" --yes --skip-ports --format sarif -o inspectra.sarif --fail-on high
  artifacts:
    when: always
    paths:
      - inspectra-report.json
      - inspectra.sarif
```

For several targets, use `inspectra batch targets.txt --yes --skip-ports --format json --fail-on high --trend` and archive `inspectra-report/batch-summary.json` plus `inspectra-report/batch/`. The exit code fails the job. Only scan targets you are authorized to test from GitLab's network.

## Jenkins

```groovy
pipeline {
  agent { docker { image 'python:3.11-slim' } }
  stages {
    stage('Inspectra') {
      steps {
        sh 'pip install --quiet inspectra-cli==2.12.0'
        sh 'inspectra scan https://example.com --yes --skip-ports --format sarif -o inspectra.sarif --fail-on high'
      }
    }
  }
  post {
    always {
      archiveArtifacts artifacts: 'inspectra.sarif', allowEmptyArchive: true
      publishHTML(target: [
        reportDir: 'inspectra-report/latest',
        reportFiles: 'report.html',
        reportName: 'Inspectra report'
      ])
    }
  }
}
```

## pre-commit

The package ships an `inspectra-precommit` entry point and the repository has a
local hook definition in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: local
    hooks:
      - id: inspectra
        name: Inspectra security scan
        entry: inspectra-precommit
        language: python
        types: []
        pass_filenames: false
        always_run: true
        additional_dependencies: ["inspectra-cli>=2.12.0"]
```

The hook reads the `INSPECTRA_TARGET` environment variable; when it is unset
the hook prints a skip line and exits 0. When set, it runs a scan with
`--yes --skip-ports --allow-private --authorized --allow-insecure
--no-findings` and uses the scan exit code. Set `INSPECTRA_TARGET` to a target
you are authorized to test (for example your local fixture), otherwise it
skips.

## Docker

The `Dockerfile` builds a non-root image (`uid 10001`) with `nmap` installed
and the `inspectra` entry point:

```bash
docker build -t inspectra:local .
docker run --rm inspectra:local --version
# Linux only: reach a host-local fixture from inside the container
docker run --rm --network host -v "$PWD/out:/data/out" inspectra:local \
  scan http://127.0.0.1:9000 --yes --skip-ports --allow-private --authorized \
  --format json -o /data/out/report.json
```

The Docker workflow builds and pushes
`ghcr.io/shashu123456/inspectra` (`latest` and tag) for `linux/amd64` and
`linux/arm64` on tag pushes. Local daemon verification was not run in the
hardening pass because Docker Desktop was not running on the developer
machine; the workflow result is the recorded build/push evidence.

## Async engine and plugin system decisions

- **Async engine:** not implemented. A local 12-check fixture scan takes about
  2.5 seconds and per-host requests are rate limited by design (`--delay`
  0.2 s, max 2 in flight). There is no benchmark showing the thread pool is the
  bottleneck, and an asyncio rewrite would touch every check for little
  measured gain. Revisit only with timing data showing a real need.
- **Plugin system via entry points:** deferred to a future major version. The
  supported extension point today is `--rules-dir` with the documented check
  module contract (`docs/writing-a-check.md`). Entry-point plugins need a
  stable public API before they can be promised.
