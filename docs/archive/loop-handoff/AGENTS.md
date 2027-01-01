# Inspectra — agent rules

Inspectra is a passive, explainable security-assessment CLI (Python 3.10+, `src/inspectra`).
It never sends payloads and never exploits. Keep it that way.

## Layout (read only what you need)
- `src/inspectra/cli.py` -> `orchestrator.py` -> `checks/` -> `analysis/` -> `report/`
- `safety.py`, `network.py`, `redact.py` = scope/SSRF/redaction guards
- `docs/architecture.md`, `docs/accuracy.md`, `THREAT_MODEL.md` = design + proof

## Verify
- Tests: `python -m pytest -q`
- Lint: `python -m ruff check .`
- Types: `python -m mypy src`

## Rules
- Do ONLY the first unchecked task in `TASKS.md`. One task per run.
- Touch the fewest files possible. No drive-by refactors.
- Mark the task `[x]` in `TASKS.md` and add one line to `PROGRESS.md` when done.
- If a task cannot be finished, write `BLOCKED.md` with the reason and stop.
- Never commit, never push, never print secrets, never scan non-local hosts.
- Final reply: max 5 lines (what changed, verify result).
