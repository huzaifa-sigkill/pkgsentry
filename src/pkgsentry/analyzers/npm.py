"""Rules for npm packages: lifecycle scripts in package.json and JavaScript source."""

from __future__ import annotations

import json
import re
import shlex

from ..findings import Finding, Severity

# Scripts npm runs automatically on `npm install` of the package.
AUTO_RUN_SCRIPTS = ("preinstall", "install", "postinstall")

SHELL_DOWNLOADERS = re.compile(
    r"(?i)\b(curl|wget|Invoke-WebRequest|iwr|powershell|bash\s+-c|sh\s+-c|node\s+-e|base64\s+-d|nc\s|ncat\s)\b")

# Common, legitimate native-build steps that should not be flagged on their own.
BENIGN_SCRIPTS = re.compile(r"^(node-gyp(-build)?\s+rebuild|node-gyp-build|prebuild-install(\s|$)|husky(\s|$))")

JS_EVAL_DECODE = re.compile(
    r"(?:\beval\s*\(|new\s+Function\s*\()[^\n]{0,400}?(?:atob\s*\(|Buffer\.from\s*\([^)]{0,200}['\"](?:base64|hex)['\"])")
JS_CHILD_PROCESS = re.compile(r"""(?:require\s*\(\s*|from\s+|import\s*\(\s*)['"](?:node:)?child_process['"]""")
# Serialising/enumerating the whole environment. (`...process.env` is deliberately not
# matched: copying env into a child process is very common in legitimate tooling.)
JS_ENV_DUMP = re.compile(r"JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:keys|entries|values)\s*\(\s*process\.env\s*\)")
JS_NETWORK = re.compile(r"\bfetch\s*\(|\bhttps?\.(?:request|get)\s*\(|require\s*\(\s*['\"](?:node:)?(?:https?|net|dns)['\"]\s*\)")
JS_OBF_IDENT = re.compile(r"\b_0x[0-9a-fA-F]{4,}\b")
JS_HEX_ESCAPE = re.compile(r"\\x[0-9a-fA-F]{2}")

JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts")


def install_script_files(scripts: dict[str, str]) -> set[str]:
    """Return JS files that lifecycle scripts execute with ``node <file>``."""
    files: set[str] = set()
    for key in AUTO_RUN_SCRIPTS:
        cmd = scripts.get(key)
        if not isinstance(cmd, str):
            continue
        try:
            tokens = shlex.split(cmd)
        except ValueError:
            continue
        for i, tok in enumerate(tokens[:-1]):
            if tok == "node" and tokens[i + 1].endswith(JS_SUFFIXES):
                files.add(tokens[i + 1].lstrip("./"))
    return files


def scan_package_json(rel_path: str, text: str) -> tuple[list[Finding], dict, str | None]:
    """Return findings, the parsed manifest (or {}), and an optional error."""
    try:
        manifest = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], {}, f"{rel_path}: invalid JSON ({exc.msg})"
    if not isinstance(manifest, dict):
        return [], {}, f"{rel_path}: manifest is not a JSON object"

    findings: list[Finding] = []
    scripts = manifest.get("scripts") or {}
    if not isinstance(scripts, dict):
        scripts = {}
    for key in AUTO_RUN_SCRIPTS:
        cmd = scripts.get(key)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        evidence = f'"{key}": "{cmd[:80]}"'
        if SHELL_DOWNLOADERS.search(cmd):
            findings.append(Finding("NPM-LIFECYCLE-SHELL", Severity.HIGH,
                                    f"'{key}' script downloads or runs shell code during npm install",
                                    rel_path, None, evidence))
        elif BENIGN_SCRIPTS.match(cmd.strip()):
            findings.append(Finding("NPM-LIFECYCLE", Severity.INFO,
                                    f"'{key}' script runs a common native-build step", rel_path, None, evidence))
        else:
            findings.append(Finding("NPM-LIFECYCLE", Severity.MEDIUM,
                                    f"'{key}' script runs automatically on npm install", rel_path, None, evidence))
    return findings, manifest, None


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snip(text: str, m: re.Match[str]) -> str:
    s = text[m.start(): m.end()].replace("\n", " ")
    return s if len(s) <= 100 else s[:97] + "..."


def scan_js(rel_path: str, text: str, install_time: bool = False) -> list[Finding]:
    findings: list[Finding] = []

    for m in list(JS_EVAL_DECODE.finditer(text))[:3]:
        findings.append(Finding("JS-OBFUSCATED-EVAL", Severity.CRITICAL,
                                "eval/new Function on base64- or hex-decoded data",
                                rel_path, _line_of(text, m.start()), _snip(text, m)))

    m = JS_CHILD_PROCESS.search(text)
    if m:
        sev = Severity.HIGH if install_time else Severity.LOW
        findings.append(Finding("JS-CHILD-PROCESS", sev,
                                "Loads child_process" + (" in an install-time script" if install_time else ""),
                                rel_path, _line_of(text, m.start()), _snip(text, m)))

    m = JS_ENV_DUMP.search(text)
    if m:
        if install_time:
            sev, title = Severity.HIGH, "Enumerates the entire process.env in an install-time script"
        elif JS_NETWORK.search(text) and len(text) < 200_000:
            # Small file that both dumps env and talks to the network. Large bundles are
            # excluded because they contain unrelated code paths side by side.
            sev, title = Severity.MEDIUM, "Enumerates process.env in a file that also makes network calls"
        else:
            sev, title = Severity.LOW, "Enumerates the entire process.env"
        findings.append(Finding("JS-ENV-DUMP", sev, title, rel_path, _line_of(text, m.start()), _snip(text, m)))

    obf_idents = len(set(JS_OBF_IDENT.findall(text)))
    hex_escapes = len(JS_HEX_ESCAPE.findall(text))
    # Density matters: big legitimate bundles contain some escapes, obfuscator output is dense.
    hex_density = hex_escapes / max(len(text) / 1024, 1)
    if obf_idents >= 15 or (hex_escapes >= 300 and hex_density >= 20):
        findings.append(Finding("JS-OBFUSCATOR", Severity.MEDIUM,
                                "Output of a JavaScript obfuscator (_0x identifiers / heavy hex escaping)",
                                rel_path, None, f"{obf_idents} _0x identifiers, {hex_escapes} hex escapes"))
    return findings
