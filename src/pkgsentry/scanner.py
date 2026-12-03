"""Orchestrates a scan: unpack (if needed), detect the ecosystem, run the analyzers."""

from __future__ import annotations

import email.parser
import re
import tempfile
from pathlib import Path

from .analyzers import npm, python_ast, text_rules, typosquat
from .extractor import UnsafeArchiveError, extract, is_archive
from .findings import Finding, ScanResult

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 20_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox"}
TEXT_SUFFIXES = (".py", ".pyw", ".pth", ".js", ".mjs", ".cjs", ".ts", ".json", ".sh", ".bash",
                 ".ps1", ".bat", ".cmd", ".cfg", ".toml", ".ini", ".yml", ".yaml")


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None  # binary
    return raw.decode("utf-8", errors="replace")


def _iter_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file() and not p.is_symlink():
            files.append(p)
            if len(files) >= MAX_FILES:
                break
    return files


def _detect(root: Path, files: list[Path]) -> tuple[str, str | None, Path | None]:
    """Return (ecosystem, package name, npm manifest path)."""
    rels = {f.relative_to(root).as_posix(): f for f in files}
    # npm: package.json at the top level, or under package/ (npm pack layout).
    for candidate in ("package.json", "package/package.json"):
        if candidate in rels:
            return "npm", None, rels[candidate]
    shallow_pkg = [f for r, f in rels.items() if r.endswith("package.json") and r.count("/") <= 1]
    if shallow_pkg:
        return "npm", None, shallow_pkg[0]

    for rel, f in rels.items():
        if rel.count("/") <= 2 and (rel.endswith(".dist-info/METADATA") or rel.endswith("PKG-INFO")):
            text = _read_text(f) or ""
            msg = email.parser.Parser().parsestr(text, headersonly=True)
            return "pypi", msg.get("Name"), None
    for rel, f in rels.items():
        if rel.count("/") <= 1 and rel.endswith("pyproject.toml"):
            m = re.search(r'(?m)^\s*name\s*=\s*["\']([^"\']+)["\']', _read_text(f) or "")
            return "pypi", m.group(1) if m else None, None
    for rel in rels:
        if rel.count("/") <= 1 and rel.endswith("setup.py"):
            return "pypi", None, None
    return "unknown", None, None


def _name_from_filename(path: Path) -> str | None:
    name = path.name
    for suffix in (".tar.gz", ".tgz", ".zip", ".whl", ".tar.bz2", ".tar.xz", ".tar"):
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    # pkg-1.2.3 / pkg-1.2.3-py3-none-any
    m = re.match(r"^(.+?)-\d", name)
    return m.group(1) if m else (name or None)


def scan_directory(root: Path, display_target: str, popular_extra: Path | None = None,
                   archive_path: Path | None = None) -> ScanResult:
    files = _iter_files(root)
    ecosystem, pkg_name, manifest_path = _detect(root, files)
    result = ScanResult(target=display_target, ecosystem=ecosystem, package_name=pkg_name, files_scanned=0)

    install_js: set[str] = set()
    manifest_dir = root
    if manifest_path is not None:
        text = _read_text(manifest_path) or ""
        rel = manifest_path.relative_to(root).as_posix()
        found, manifest, err = npm.scan_package_json(rel, text)
        result.findings.extend(found)
        if err:
            result.errors.append(err)
        pkg_name = manifest.get("name") if isinstance(manifest.get("name"), str) else None
        result.package_name = pkg_name
        manifest_dir = manifest_path.parent
        scripts = manifest.get("scripts") if isinstance(manifest.get("scripts"), dict) else {}
        install_js = {(manifest_dir / f).resolve().as_posix() for f in npm.install_script_files(scripts)}

    if not result.package_name and archive_path is not None:
        result.package_name = _name_from_filename(archive_path)

    for f in files:
        rel = f.relative_to(root).as_posix()
        lower = rel.lower()
        if not lower.endswith(TEXT_SUFFIXES) and f.name != "setup.py":
            continue
        text = _read_text(f)
        if text is None:
            continue
        result.files_scanned += 1

        install_time = False
        if lower.endswith(".py"):
            install_time = f.name == "setup.py" and rel.count("/") <= 1
            found, err = python_ast.scan_python(rel, text, install_time=install_time)
            result.findings.extend(found)
            if err:
                result.errors.append(err)
        elif lower.endswith(".pth"):
            install_time = True
            result.findings.extend(python_ast.scan_pth(rel, text))
        elif lower.endswith(npm.JS_SUFFIXES):
            install_time = f.resolve().as_posix() in install_js
            result.findings.extend(npm.scan_js(rel, text, install_time=install_time))

        result.findings.extend(text_rules.scan_text(rel, text, install_time=install_time))

    if result.package_name and ecosystem in ("pypi", "npm"):
        popular = typosquat.load_popular(ecosystem, popular_extra)
        source = manifest_path.relative_to(root).as_posix() if manifest_path else "(package metadata)"
        result.findings.extend(typosquat.check_name(result.package_name, ecosystem, popular, source))

    result.findings = _dedupe(result.findings)
    return result


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def scan_path(target: Path, popular_extra: Path | None = None) -> ScanResult:
    """Scan a directory or a package archive. Never executes package code."""
    if not target.exists():
        raise FileNotFoundError(f"no such file or directory: {target}")
    if target.is_dir():
        return scan_directory(target, str(target), popular_extra)
    if not is_archive(target):
        raise ValueError(f"unsupported file type: {target.name} "
                         "(expected a directory, .whl, .zip, .tar.gz, .tgz, .tar.bz2, .tar.xz or .tar)")
    with tempfile.TemporaryDirectory(prefix="pkgsentry-") as tmp:
        dest = Path(tmp)
        notes = extract(target, dest)
        result = scan_directory(dest, str(target), popular_extra, archive_path=target)
        result.errors.extend(notes)
        return result


__all__ = ["scan_path", "scan_directory", "UnsafeArchiveError"]
