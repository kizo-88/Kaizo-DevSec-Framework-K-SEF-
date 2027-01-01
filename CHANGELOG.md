# Changelog

## 1.2.0

- `audit --json` prints the result as JSON.
- `audit --fail-under <n>` exits with code 1 when the score is below `n`, so the audit can gate CI.
- `--no-color` flag and `NO_COLOR` support.
- Fix: `init` and `rules` no longer overwrite existing files. Pass `--force` to overwrite.
- Fix: the `.env` check now needs a real `.env` rule in `.gitignore`. A line such as `.env.local` no longer counts.
- The audit logic moved into a pure `runAudit()` function with unit tests (`npm test`).
- CI runs the tests on Node 18, 20 and 22.
- The published package now contains only `bin/`, `README.md` and `LICENSE`.
