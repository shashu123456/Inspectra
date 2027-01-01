# Tasks

Format: `- [ ] task` with a clear verifiable outcome. The runner always picks the first unchecked item.

- [ ] Write `INTERVIEW_NOTES.md`: a 1-page explanation of the scan lifecycle (authorize -> resolve/pin -> run checks -> build findings -> score -> report) with the real file path for each stage. Verify: file exists and names all 6 stages.
- [ ] Run `python -m pytest -q` and append the exact pass/fail count to `PROGRESS.md`. Verify: counts recorded; if tests fail, write `BLOCKED.md` instead of editing code.
