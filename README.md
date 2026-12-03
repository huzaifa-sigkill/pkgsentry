<div align="center">

# 🛡️ PkgSentry

**Scan PyPI and npm packages for supply-chain malware *before* you install them.**

[![tests](https://github.com/huzaifa-sigkill/pkgsentry/actions/workflows/tests.yml/badge.svg)](https://github.com/huzaifa-sigkill/pkgsentry/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Quick start](#quick-start) · [Getting Started guide](docs/GETTING_STARTED.md) · [How it works](#technical-architecture) · [Rules](#rule-reference) · [Testing](#testing) · [Limitations](#limitations)

<img src="docs/assets/demo-scan.svg" alt="PkgSentry scanning a typosquatted package and a clean package" width="820">

</div>

PkgSentry is a command-line tool that unpacks a package archive (`.whl`, `.tar.gz`, `.tgz`, `.zip`) in a safe way, reads the code without ever running it, and reports the patterns that real supply-chain attacks rely on: install-time hooks, hidden `exec(base64...)` stages, credential harvesting, environment dumps, exfiltration endpoints and typosquatted names.

It has no third-party dependencies and works fully offline.

> 🚀 **New to this? Start with the [Getting Started guide](docs/GETTING_STARTED.md)**: a step-by-step walkthrough for beginners on Linux, macOS and Windows.

## Quick start

```bash
git clone https://github.com/huzaifa-sigkill/pkgsentry.git && cd pkgsentry
python3 -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install .

python examples/make_demo_samples.py                   # build harmless practice packages
pkgsentry scan examples/demo/*                         # see it catch them
```

---

## Problem statement

`pip install` and `npm install` can run code from the package author on your machine before you have used the package at all. In Python that happens through `setup.py` and `.pth` files; in npm, through `preinstall`/`install`/`postinstall` scripts. Attackers use this to steal what developer machines hold: SSH keys, `.npmrc` / `.pypirc` publish tokens, cloud credentials and CI secrets.

This is not a theoretical problem. 2026 alone saw self-spreading worms (Shai-Hulud variants, CanisterSprawl) that used stolen npm tokens to publish trojanised versions of their victims' packages, and some of them dropped `.pth` payloads into Python environments. Registries remove these packages quickly, but often only after people have already installed them.

PkgSentry gives you a quick, local second opinion on a package you are unsure about, without installing it.

## Key features

- **Never executes package code.** Python is analysed with the `ast` module; everything else is read as text.
- **Safe archive handling.** Rejects path traversal (`../`), absolute paths and Windows drive paths; skips symlinks, hard links and device files; caps member count and uncompressed size against archive bombs.
- **Alias-aware Python analysis.** `import base64 as b; exec(b.b64decode(...))`, `from zlib import decompress`, and `__import__('base64')` are all resolved to the real function.
- **Install-time context.** The same call is rated higher when it runs during installation (`setup.py`, `.pth`, or a JS file started by an npm lifecycle script).
- **Python, npm and language-agnostic rules.** 20+ rules (see the [rule reference](#rule-reference)).
- **Typosquat detection** against curated lists of popular PyPI and npm names, using PEP 503 normalisation and optimal-string-alignment distance (catches swaps like `reqeusts`).
- **Scoring and verdicts** designed to stay quiet on big legitimate packages (see [Testing](#testing)).
- **Text, JSON and Markdown reports**, and CI-friendly exit codes.

## Technical architecture

```
            ┌────────────┐     ┌──────────────┐     ┌─────────────────────────────┐
 archive ──►│ extractor  │────►│   scanner    │────►│ analyzers                   │
 or dir     │ (safe      │     │ detect eco-  │     │  python_ast  (AST rules)    │
            │  unpack)   │     │ system, name,│     │  npm         (manifest + JS)│
            └────────────┘     │ install-time │     │  text_rules  (any language) │
                               │ files        │     │  typosquat   (name check)   │
                               └──────┬───────┘     └──────────────┬──────────────┘
                                      │        list[Finding]        │
                                      ▼◄────────────────────────────┘
                               ┌──────────────┐     ┌──────────────┐
                               │ ScanResult   │────►│   report     │──► text / JSON / Markdown
                               │ score/verdict│     └──────────────┘
                               └──────────────┘
```

1. **`extractor.py`** unpacks the archive into a temporary directory with the safety checks above. Directories are scanned in place.
2. **`scanner.py`** decides whether the package is PyPI or npm (from `package.json`, `PKG-INFO`, `*.dist-info/METADATA`, `pyproject.toml` or `setup.py`), reads the package name, and works out which files run at install time.
3. **Analyzers** each return a list of `Finding` objects (rule ID, severity, file, line, evidence).
4. **`findings.py`** scores the result. INFO and LOW findings are shown for context but are not scored; each rule counts at most three times. Any CRITICAL finding, or a score of 18+, gives `likely-malicious`; a score of 7+ gives `suspicious`.

## Technologies used

- Python 3.10+ standard library only (`ast`, `tarfile`, `zipfile`, `re`, `argparse`, `importlib.resources`)
- `pytest` for the test suite
- GitHub Actions for CI (Python 3.10 – 3.13)

## Project structure

```
pkgsentry/
├── src/pkgsentry/
│   ├── cli.py              # argument parsing, exit codes
│   ├── scanner.py          # orchestration and ecosystem detection
│   ├── extractor.py        # safe archive unpacking
│   ├── findings.py         # Finding / ScanResult, scoring and verdicts
│   ├── report.py           # text, JSON and Markdown output
│   ├── analyzers/
│   │   ├── python_ast.py   # Python AST rules and .pth rules
│   │   ├── npm.py          # package.json lifecycle scripts and JS rules
│   │   ├── text_rules.py   # credential stores, exfil endpoints, encoded blobs
│   │   └── typosquat.py    # name similarity checks
│   └── data/               # popular package name lists
├── tests/                  # 51 pytest tests
├── docs/
│   ├── GETTING_STARTED.md  # beginner step-by-step guide
│   └── assets/             # README screenshot
├── examples/make_demo_samples.py
├── .github/workflows/tests.yml
├── pyproject.toml
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
└── LICENSE
```

## Installation

```bash
git clone https://github.com/huzaifa-sigkill/pkgsentry.git
cd pkgsentry
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install .
pkgsentry --version
```

For development (editable install plus pytest):

```bash
pip install -e ".[dev]"
```

## Configuration

PkgSentry needs no configuration file. The options that change its behaviour are all CLI flags:

| Flag | Default | Purpose |
|---|---|---|
| `-f, --format` | `text` | `text`, `json` or `markdown` |
| `-o, --output FILE` | stdout | write the report to a file |
| `--min-severity` | `low` | hide findings below `info` / `low` / `medium` / `high` / `critical` |
| `--fail-on` | `malicious` | exit with code 1 at `suspicious`, `malicious`, or `never` |
| `--popular-list FILE` | – | extra package names (one per line) to protect from typosquats, e.g. your company's internal packages |
| `--no-color` | – | plain output (also honours the `NO_COLOR` environment variable) |

## Usage

The safe workflow is: **download without installing, then scan.**

```bash
# PyPI wheel: --only-binary guarantees pip never builds (and never runs setup.py)
pip download --no-deps --only-binary :all: some-package -d ./inbox
pkgsentry scan ./inbox/some_package-1.0.0-py3-none-any.whl

# PyPI sdist: fetch the file directly instead of through pip (see warning below)
curl -sL "https://pypi.org/pypi/some-package/json" \
  | python3 -c "import json,sys; print([u['url'] for u in json.load(sys.stdin)['urls'] if u['packagetype']=='sdist'][0])" \
  | xargs curl -sLO
pkgsentry scan some-package-1.0.0.tar.gz

# npm: npm pack downloads the tarball without running lifecycle scripts
npm pack some-package
pkgsentry scan some-package-1.0.0.tgz

# Scan an already-unpacked directory
pkgsentry scan ./vendor/some-package/
```

> ⚠️ **Do not use `pip download` on an untrusted sdist.** To read an sdist's metadata, pip builds it, which runs its `setup.py`: exactly the code you are trying to inspect. Use `--only-binary :all:` for wheels, or download the sdist file directly as shown above.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | scan finished, nothing reached the `--fail-on` level |
| 1 | at least one target reached the `--fail-on` verdict |
| 2 | usage error, or a target could not be scanned |

## Practical examples

Generate the inert demo packages and scan them:

```bash
python examples/make_demo_samples.py
pkgsentry scan examples/demo/*
```

These are real results from that command:

| Demo package | What it imitates | Verdict |
|---|---|---|
| `reqeusts-2.31.0.tar.gz` | typosquat with an install hook, `exec(base64...)` and env exfiltration | likely-malicious (score 38) |
| `colors-js-1.0.0.tgz` | npm `postinstall` script that collects `.npmrc`, SSH and AWS credentials | likely-malicious (score 20) |
| `fastjson_helper-0.1-py3-none-any.whl` | `.pth` file that runs code on every Python start-up | likely-malicious (CRITICAL) |
| `tidy-utils-1.0.0.tar.gz` | an ordinary package | no-strong-indicators (score 0) |

Use it as a CI gate before adding a dependency:

```bash
pkgsentry scan new-dependency.tgz --fail-on suspicious -f markdown -o pkgsentry-report.md
```

Get machine-readable output:

```bash
pkgsentry scan package.whl -f json --min-severity medium | jq '.results[0].verdict'
```

## Rule reference

| Rule | Severity | What it detects |
|---|---|---|
| `PY-OBFUSCATED-EXEC` | CRITICAL | `exec`/`eval`/`compile` of base64, hex, zlib or marshal-decoded data |
| `PY-PTH-EXEC` | CRITICAL | `.pth` line that runs `exec`, `subprocess`, network or decode calls at start-up |
| `PY-REVERSE-SHELL` | CRITICAL | `socket` combined with `os.dup2` or `pty.spawn` |
| `JS-OBFUSCATED-EVAL` | CRITICAL | `eval` / `new Function` on `atob` or `Buffer.from(..., 'base64')` |
| `PY-INSTALL-PROCESS` | HIGH | process spawning inside `setup.py` |
| `PY-INSTALL-NETWORK` | HIGH | network calls inside `setup.py` |
| `PY-ENV-EXFIL` | HIGH | whole `os.environ` collected in a file that also makes network calls |
| `PY-DYNAMIC-EXEC` | HIGH / LOW | `exec`/`eval` on non-literal input (HIGH only in `setup.py`) |
| `PY-ENV-DUMP` | HIGH / LOW | whole `os.environ` collected (HIGH only at install time) |
| `NPM-LIFECYCLE-SHELL` | HIGH | install script uses `curl`, `wget`, `bash -c`, `node -e`, PowerShell... |
| `JS-CHILD-PROCESS` | HIGH / LOW | `child_process` loaded (HIGH in install-time scripts) |
| `JS-ENV-DUMP` | HIGH / MEDIUM / LOW | `JSON.stringify(process.env)` and similar |
| `CRED-HARVEST` | HIGH | one file references 3+ different credential stores |
| `EXFIL-ENDPOINT` | HIGH / MEDIUM | Discord/Telegram webhooks with embedded tokens; request-capture and tunnelling services |
| `PY-INSTALL-HOOK` | MEDIUM | custom setuptools `install`/`develop`/`egg_info` commands |
| `PY-PTH-IMPORT` | MEDIUM | `.pth` file with an import line |
| `PY-MARSHAL-LOAD` | MEDIUM | `marshal.loads` of raw bytecode |
| `NPM-LIFECYCLE` | MEDIUM / INFO | `preinstall`/`install`/`postinstall` scripts (INFO for `node-gyp rebuild` etc.) |
| `JS-OBFUSCATOR` | MEDIUM | `_0x` identifiers or dense hex escaping |
| `OBF-ENCODED-BLOB` | MEDIUM | long string literal with Shannon entropy ≥ 4.5 |
| `RAW-IP-URL` | MEDIUM | hard-coded URL to a public IP address |
| `TYPOSQUAT` | MEDIUM | name within 1–2 edits of a popular package, or only differing by separators |
| `CRED-PATH` | MEDIUM / LOW | a single credential store reference |

## Testing

```bash
pip install -e ".[dev]"
pytest -v
```

The suite has **51 tests** and passes on Python 3.10, 3.11, 3.12 and 3.13. It covers:

- every rule, including alias resolution and severity changes at install time;
- the extractor's defences: zip-slip, absolute and drive paths, tar and zip symlinks, archive-bomb and member-count limits, corrupt archives;
- end-to-end scans of generated sdists, wheels and `npm pack` tarballs;
- the CLI: exit codes, JSON/Markdown output, filters and error handling.

All "malicious" fixtures are generated at test time and are inert.

**False-positive check.** Beyond the unit tests, the scanner was run against:

- every package installed in the development environment (155 packages, including pip, setuptools, pytest, pygments, playwright and reportlab): 0 `likely-malicious`, 0 `suspicious`;
- real archives downloaded from the registries: `requests` and `flask` sdists, `django` and `numpy` wheels, and `lodash`, `express` and `axios` npm tarballs: all scored 0.

That run found two noisy rules (`pty.spawn` in a demo block, `os.environ.copy()` used for subprocesses), which were changed so they only score in combination with other signals.

## Limitations

- **Heuristic, not a verdict.** A clean result does not prove a package is safe, and a flagged package may be legitimate. Treat findings as leads to review.
- **Static only.** Payloads that are downloaded at runtime, assembled from many small pieces, or hidden in compiled extensions (`.so`, `.pyd`, `.node`) or binary files are out of reach.
- **No version diffing yet.** Many recent attacks are small changes to an otherwise trusted package. PkgSentry reviews one version at a time.
- **Typosquat lists are a curated sample** (~110 names per ecosystem), not full download rankings. Combosquats like `colors-js` are not detected.
- **TypeScript** is scanned with the JavaScript regex rules; there is no real JS/TS parser.

## Future improvements

- Compare two versions of a package and report only what changed
- Optional lookup of known-malicious packages in the [OSV](https://osv.dev) database
- A real JavaScript parser (e.g. via `esprima`) instead of regex rules
- Rules for Ruby gems and Rust crates
- SARIF output so findings show up in GitHub code scanning
- Larger typosquat lists generated from registry download statistics

## Security and ethical considerations

- PkgSentry is a **defensive** tool. It contains no malware and no exploit code. Test fixtures and demo samples contain only inert patterns: payloads decode to `print(...)`, and URLs and tokens are fake or use reserved documentation IP ranges.
- **Do not install the demo packages.** They are built for scanning only.
- The tool reads untrusted archives, so extraction is hardened (see [Key features](#key-features)), but you should still scan untrusted packages inside a VM or container.
- If PkgSentry flags a real package on PyPI or npm, report it to the registry (`security@pypi.org`, or "Report malware" on npmjs.com) instead of publishing details first.

## Contributing

Bug reports, false-positive reports and new detection rules are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
To report a security problem in PkgSentry itself, see [SECURITY.md](SECURITY.md).

## Disclaimer

PkgSentry is provided for defensive and educational use. It is a heuristic triage tool and does not guarantee that a package is safe or malicious. Always combine its output with your own review.

## License

MIT, see [LICENSE](LICENSE).
