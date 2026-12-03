# Getting Started with PkgSentry

A step-by-step guide for first-time users. No security background needed.

**Time needed:** about 10 minutes.

---

## Contents

1. [What PkgSentry does (in plain words)](#1-what-pkgsentry-does-in-plain-words)
2. [Before you start](#2-before-you-start)
3. [Install PkgSentry](#3-install-pkgsentry)
4. [Your first scan: the demo](#4-your-first-scan-the-demo)
5. [Scan a real package safely](#5-scan-a-real-package-safely)
6. [How to read the results](#6-how-to-read-the-results)
7. [What to do when a package is flagged](#7-what-to-do-when-a-package-is-flagged)
8. [Saving reports](#8-saving-reports)
9. [Everyday commands cheat sheet](#9-everyday-commands-cheat-sheet)
10. [How reliable is it?](#10-how-reliable-is-it)
11. [Troubleshooting](#11-troubleshooting)
12. [FAQ](#12-faq)

---

## 1. What PkgSentry does (in plain words)

When you run `pip install something` or `npm install something`, you download code written by a stranger, and **some of that code can run the moment it is installed**, before you ever use it. Attackers publish fake packages that steal passwords, SSH keys and access tokens this way. Many of them use names that look almost right, like `reqeusts` instead of `requests`.

PkgSentry works like an **airport X-ray for packages**: it looks inside a package **without installing or running it** and tells you whether it contains patterns that malware typically uses.

You give it a package file, and it gives you one of three answers:

| Verdict | Meaning |
|---|---|
| 🟢 `NO-STRONG-INDICATORS` | Nothing dangerous was found |
| 🟡 `SUSPICIOUS` | Some warning signs. Look closer before installing |
| 🔴 `LIKELY-MALICIOUS` | Strong signs of malware. **Do not install** |

---

## 2. Before you start

You need **Python 3.10 or newer**. Check by opening a terminal (Command Prompt or PowerShell on Windows) and typing:

```bash
python3 --version      # Linux / macOS
python --version       # Windows
```

You should see something like `Python 3.12.3`. If you get an error or a version below 3.10, install Python from [python.org/downloads](https://www.python.org/downloads/). On Windows, tick **"Add Python to PATH"** during installation.

**Optional:** to scan npm (JavaScript) packages, you also need Node.js from [nodejs.org](https://nodejs.org/). It is only used to download packages; PkgSentry itself is pure Python.

---

## 3. Install PkgSentry

### Step 3.1: Download the project

**Option A, with Git:**
```bash
git clone https://github.com/huzaifa-sigkill/pkgsentry.git
cd pkgsentry
```

**Option B, without Git:** on the GitHub page click the green **Code** button, then **Download ZIP**. Unzip it, then open a terminal inside the unzipped `pkgsentry` folder.

### Step 3.2: Create a virtual environment

A virtual environment is a private folder for this tool, so it doesn't mix with the rest of your system.

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows (Command Prompt):**
```bat
python -m venv .venv
.venv\Scripts\activate
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

When it works, your prompt starts with `(.venv)`.

> 💡 You need to run the `activate` line again every time you open a new terminal.

### Step 3.3: Install

```bash
pip install .
```

### Step 3.4: Check it works

```bash
pkgsentry --version
```

Expected output:
```
pkgsentry 0.1.0
```

✅ You're ready.

---

## 4. Your first scan: the demo

The project can build four **harmless** practice packages: three that imitate real attacks and one normal package.

```bash
python examples/make_demo_samples.py
pkgsentry scan examples/demo/*
```

> On Windows Command Prompt, `*` is not expanded for you. Use:
> `pkgsentry scan examples\demo\reqeusts-2.31.0.tar.gz examples\demo\tidy-utils-1.0.0.tar.gz`

You should see:

| Demo package | Imitates | Expected verdict |
|---|---|---|
| `reqeusts-2.31.0.tar.gz` | Fake "requests" that runs hidden code on install | 🔴 LIKELY-MALICIOUS |
| `colors-js-1.0.0.tgz` | npm package that collects SSH keys and tokens | 🔴 LIKELY-MALICIOUS |
| `fastjson_helper-0.1-...whl` | Package that runs code every time Python starts | 🔴 LIKELY-MALICIOUS |
| `tidy-utils-1.0.0.tar.gz` | A normal package | 🟢 NO-STRONG-INDICATORS |

> ⚠️ **Never install the demo packages.** They are for scanning practice only.

---

## 5. Scan a real package safely

**Golden rule: download first, scan second, install last.**

Create a folder to hold downloads:
```bash
mkdir inbox
```

### Python packages (PyPI)

```bash
pip download --no-deps --only-binary :all: PACKAGE-NAME -d inbox
pkgsentry scan inbox/*
```

Example:
```bash
pip download --no-deps --only-binary :all: flask -d inbox
pkgsentry scan inbox/*
```

> ⚠️ **Always keep `--only-binary :all:`.** Without it, pip may download a source package and **run its `setup.py`** to read its details. That is exactly the code you are trying to check.
>
> If you get `No matching distribution found`, the package has no wheel. Download the source file manually from the **"Download files"** tab on its pypi.org page, then scan that file.

### JavaScript packages (npm)

`npm pack` downloads a package **without running any of its scripts**:

```bash
cd inbox
npm pack PACKAGE-NAME
pkgsentry scan *.tgz
cd ..
```

### A folder you already have

```bash
pkgsentry scan path/to/some-package-folder
```

---

## 6. How to read the results

Here is a real result from the demo:

```
Target     : examples/demo/reqeusts-2.31.0.tar.gz     ← the file you scanned
Package    : reqeusts  [pypi]                          ← package name and type
Files read : 1                                         ← how many code files were checked
Risk score : 38                                        ← total of all warnings (higher = worse)
Verdict    : LIKELY-MALICIOUS                          ← the final answer

Findings:
  [CRITICAL] PY-OBFUSCATED-EXEC   reqeusts-2.31.0/setup.py:8
      exec() of decoded/decompressed data (hidden second stage)
      > exec(base64.b64decode('cHJpbnQoJ2RlbW8nKQ=='))
```

Each finding tells you:

| Part | Example | Meaning |
|---|---|---|
| Severity | `[CRITICAL]` | How serious it is |
| Rule | `PY-OBFUSCATED-EXEC` | Which check fired (see the rule table in the README) |
| Location | `setup.py:8` | The file and line number, so you can look at it yourself |
| Description | `exec() of decoded data` | What was found, in words |
| Evidence | `> exec(base64...)` | The actual code |

### Severity levels

| Level | Meaning |
|---|---|
| **CRITICAL** | Almost never seen in honest packages. One of these is enough for 🔴 |
| **HIGH** | A strong warning sign |
| **MEDIUM** | Unusual. Fine on its own, worrying in combination |
| **LOW / INFO** | Context only. Normal packages have these; they don't affect the score |

### How the verdict is decided

- Any **CRITICAL** finding, or a score of **18 or more**, gives 🔴 `LIKELY-MALICIOUS`
- A score of **7 to 17** gives 🟡 `SUSPICIOUS`
- A score **below 7** gives 🟢 `NO-STRONG-INDICATORS`

---

## 7. What to do when a package is flagged

**🔴 LIKELY-MALICIOUS**
1. Do **not** install it.
2. Double-check the name. Did you mean a more popular package with a similar name?
3. If you think it is real malware on PyPI or npm, report it: email `security@pypi.org`, or use **"Report malware"** on the package's npmjs.com page.

**🟡 SUSPICIOUS**
1. Open the files listed in the findings and read the flagged lines.
2. Ask: does this package have a good reason to do that? A database driver compiling C code at install is normal; a "color helper" reading your SSH keys is not.
3. Check the package's popularity, age and source repository.
4. When in doubt, pick a different package.

**🟢 NO-STRONG-INDICATORS**
Nothing obvious was found. Still prefer well-known packages and check that the name is spelled correctly.

---

## 8. Saving reports

```bash
# Readable report (opens nicely on GitHub or any Markdown viewer)
pkgsentry scan inbox/* -f markdown -o report.md

# Machine-readable report for scripts and other tools
pkgsentry scan inbox/* -f json -o report.json
```

---

## 9. Everyday commands cheat sheet

| I want to... | Command |
|---|---|
| Scan one file | `pkgsentry scan file.whl` |
| Scan several files | `pkgsentry scan a.tgz b.tar.gz c.whl` |
| See only serious findings | `pkgsentry scan file.whl --min-severity high` |
| See everything, including minor notes | `pkgsentry scan file.whl --min-severity info` |
| Save a report | `pkgsentry scan file.whl -f markdown -o report.md` |
| Fail a CI pipeline on any warning | `pkgsentry scan file.whl --fail-on suspicious` |
| Protect my own package names from typosquats | `pkgsentry scan file.whl --popular-list my-names.txt` |
| Turn off colours | `pkgsentry scan file.whl --no-color` |
| Show help | `pkgsentry scan --help` |

**Exit codes** (useful in scripts): `0` = OK, `1` = something reached the `--fail-on` level, `2` = error.

---

## 10. How reliable is it?

**What has been tested:**
- 51 automated tests (run them with `pip install -e ".[dev]"` and then `pytest`)
- 155 legitimate installed Python packages: none were wrongly flagged
- Real downloads of `requests`, `flask`, `django`, `numpy`, `lodash`, `express` and `axios`: all scored 0
- Demo packages imitating real 2026 attack techniques: all detected

**What it cannot do:**
- **It is a warning system, not a guarantee.** 🟢 means "nothing obvious", not "proven safe".
- It cannot see malware that is downloaded later at runtime, split into many small pieces, or hidden inside compiled files (`.so`, `.pyd`, `.node`).
- Its list of popular package names is a sample, so some fake names will not be recognised.
- It has been tested on realistic but harmless imitations, not on live malware samples.

Use it as a **first check**, together with common sense and the advice in section 7.

---

## 11. Troubleshooting

| Problem | Fix |
|---|---|
| `pkgsentry: command not found` / `not recognized` | Activate the virtual environment again (Step 3.2) |
| `python3: command not found` (Windows) | Use `python` instead of `python3` |
| `No module named venv` (Debian / Ubuntu / Kali) | `sudo apt install python3-venv` |
| `error: externally-managed-environment` | You're outside the virtual environment. Repeat Step 3.2 |
| PowerShell: `running scripts is disabled` | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use Command Prompt |
| `npm: command not found` | Install Node.js from nodejs.org (Linux: `sudo apt install npm`) |
| `No matching distribution found` with `--only-binary` | The package has no wheel; download the source file from pypi.org (see section 5) |
| `unsupported file type` | PkgSentry accepts `.whl`, `.zip`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.tar` or a folder |
| `path traversal in archive` / `absolute path in archive` | The archive tried to write outside its folder, which is itself a red flag. PkgSentry refused to open it |

---

## 12. FAQ

**Does PkgSentry need the internet?**
No. Scanning works fully offline. You only need the internet to download the packages you want to check.

**Can scanning a malicious package infect me?**
PkgSentry never runs the package's code. It only reads it. For extra safety with truly untrusted packages, scan inside a virtual machine.

**Does it upload my files anywhere?**
No. Everything stays on your computer.

**Can I scan packages already installed on my system?**
Yes, point it at the package folder, for example:
`pkgsentry scan .venv/lib/python3.12/site-packages/some_package`

**A package I trust was flagged as SUSPICIOUS. Is it a bug?**
Possibly a false positive. Read the findings to see why. If you believe a rule is wrong, please open an issue on GitHub with the package name and the output.

**Is it free?**
Yes, under the MIT license. You may use, modify and share it.

---

*PkgSentry is a defensive, educational tool. Use it to protect your own projects and systems.*
