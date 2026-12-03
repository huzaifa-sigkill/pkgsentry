"""Command-line interface for PkgSentry."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .extractor import UnsafeArchiveError
from .findings import Severity, Verdict
from .report import render_json, render_markdown, render_text, use_color
from .scanner import scan_path

EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pkgsentry",
        description="Statically scan PyPI and npm packages for supply-chain malware indicators "
                    "before you install them. Package code is never executed.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan package archives or unpacked package directories")
    s.add_argument("targets", nargs="+", type=Path,
                   help="paths to .whl / .tar.gz / .tgz / .zip files or directories")
    s.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")
    s.add_argument("-o", "--output", type=Path, help="write the report to a file instead of stdout")
    s.add_argument("--min-severity", default="low",
                   help="hide findings below this level: info, low, medium, high, critical (default: low)")
    s.add_argument("--fail-on", choices=("suspicious", "malicious", "never"), default="malicious",
                   help="exit with code 1 when any target reaches this verdict (default: malicious)")
    s.add_argument("--popular-list", type=Path,
                   help="extra file of popular package names (one per line) for typosquat checks")
    s.add_argument("--no-color", action="store_true", help="disable coloured output")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        min_sev = Severity.from_name(args.min_severity)
    except ValueError as exc:
        print(f"pkgsentry: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.popular_list is not None and not args.popular_list.is_file():
        print(f"pkgsentry: error: popular list not found: {args.popular_list}", file=sys.stderr)
        return EXIT_ERROR

    results = []
    had_error = False
    for target in args.targets:
        try:
            results.append(scan_path(target, args.popular_list))
        except (FileNotFoundError, ValueError, UnsafeArchiveError, OSError) as exc:
            print(f"pkgsentry: error: {target}: {exc}", file=sys.stderr)
            had_error = True

    if not results:
        return EXIT_ERROR

    if args.format == "json":
        report = render_json(results, min_sev)
    elif args.format == "markdown":
        report = render_markdown(results, min_sev)
    else:
        color = not args.no_color and args.output is None and use_color()
        report = render_text(results, min_sev, color=color)

    if args.output:
        try:
            args.output.write_text(report + ("" if report.endswith("\n") else "\n"), encoding="utf-8")
        except OSError as exc:
            print(f"pkgsentry: error: cannot write report: {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(f"Report written to {args.output}")
    else:
        print(report)

    if args.fail_on != "never":
        threshold = Verdict.ORDER[Verdict.SUSPICIOUS if args.fail_on == "suspicious" else Verdict.MALICIOUS]
        if any(Verdict.ORDER[r.verdict] >= threshold for r in results):
            return EXIT_THRESHOLD
    return EXIT_ERROR if had_error else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
