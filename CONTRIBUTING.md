# Contributing to PkgSentry

Thanks for helping make package installs safer. Contributions of any size are welcome.

## Ways to help

- **Report a false positive.** A legitimate package was flagged? Open an issue with the package name, version and the PkgSentry output. These reports are the most useful way to improve the rules.
- **Report a missed detection.** Describe the technique and link to a public write-up. Please do **not** attach live malware.
- **Add or improve a rule.**
- **Improve the docs.**

## Development setup

```bash
git clone https://github.com/huzaifa-sigkill/pkgsentry.git
cd pkgsentry
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Adding a detection rule

1. Pick the right analyzer in `src/pkgsentry/analyzers/`:
   - `python_ast.py` for Python code (use the AST, not regex)
   - `npm.py` for `package.json` and JavaScript
   - `text_rules.py` for checks that apply to any language
2. Give the rule a clear ID (`PY-...`, `JS-...`, `NPM-...`) and choose a severity:
   - **CRITICAL** only for patterns that are almost never legitimate
   - **HIGH / MEDIUM** for strong / weak signals
   - **LOW** for context that should not affect the score
3. Add tests in `tests/`: at least one case that **should** fire and one similar legitimate case that **should not**.
4. Check for false positives by scanning a few popular real packages:
   ```bash
   pip download --no-deps --only-binary :all: requests django numpy -d /tmp/fp
   pkgsentry scan /tmp/fp/* --fail-on suspicious
   ```
5. Add the rule to the table in `README.md` and a line to `CHANGELOG.md`.

## Rules for test fixtures

Fixtures must be **inert**: payloads may only decode to harmless code such as `print('hello')`, and URLs must use reserved ranges or domains (`203.0.113.0/24`, `example.com`, `.invalid`). Never commit real malware or real credentials.

## Pull request checklist

- [ ] `pytest` passes
- [ ] New behaviour has tests
- [ ] No new runtime dependencies (the standard library only, by design)
- [ ] README rule table and CHANGELOG are updated
