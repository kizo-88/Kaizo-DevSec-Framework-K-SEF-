# Contributing to K-SEF

Thanks for helping. The CLI (`bin/k-sef.js`) has no runtime dependencies and needs Node 18 or newer.

## Set up

```bash
git clone https://github.com/kizo-88/Kaizo-DevSec-Framework-K-SEF-.git
cd Kaizo-DevSec-Framework-K-SEF-
npm test
```

## Ways to help

- **Add an audit check.** Checks live in `runAudit()`. Each one either pushes to `passes` or deducts points and pushes an issue with a severity and a CWE id. Add a test in `test/audit.test.js` that proves both outcomes.
- **Improve a playbook.** The numbered folders hold the documentation. Keep entries short, give the CWE id, and show a fix someone can copy.
- **Report a false positive or a missed issue.** Open an issue with the smallest project layout that reproduces it.

## Pull requests

1. Branch from `main`.
2. Keep one change per pull request.
3. Run `npm test` and make sure it passes.
4. Describe what changed and why.

## Rules for the CLI

- No runtime dependencies.
- Never overwrite a user's file unless they pass `--force`.
- `audit --json` must print JSON and nothing else.
