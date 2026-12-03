# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-03

### Added
- `pkgsentry scan` for `.whl`, `.zip`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.tar` and directories.
- Hardened archive extraction (path traversal, absolute paths, links, size and member limits).
- Python AST rules with import-alias resolution, `.pth` rules, npm lifecycle and JavaScript rules,
  language-agnostic credential/exfiltration/entropy rules, and typosquat detection.
- Scoring with `no-strong-indicators`, `suspicious` and `likely-malicious` verdicts.
- Text, JSON and Markdown reports; `--fail-on` exit codes for CI.
- Demo sample generator and a 51-test pytest suite.
- Beginner guide: `docs/GETTING_STARTED.md`.

### Changed (during testing, before release)
- `pty.spawn` and `os.environ` copies no longer score on their own; they only count together with
  socket or network use, after a false-positive run against 155 installed packages.
- `...process.env` is no longer treated as an environment dump; JS hex-escape detection now uses density.
