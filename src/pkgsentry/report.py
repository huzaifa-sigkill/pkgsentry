"""Render scan results as text, JSON or Markdown."""

from __future__ import annotations

import json
import os
import sys

from .findings import ScanResult, Severity, Verdict

_COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_VERDICT_COLORS = {Verdict.MALICIOUS: "\033[1;31m", Verdict.SUSPICIOUS: "\033[1;33m", Verdict.CLEAN: "\033[1;32m"}
_RESET = "\033[0m"


def use_color(stream=sys.stdout) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ


def _visible(result: ScanResult, min_severity: Severity):
    return sorted((f for f in result.findings if f.severity >= min_severity),
                  key=lambda f: (-f.severity, f.file, f.line or 0))


def render_text(results: list[ScanResult], min_severity: Severity = Severity.LOW, color: bool = False) -> str:
    def c(code: str, s: str) -> str:
        return f"{code}{s}{_RESET}" if color else s

    out: list[str] = []
    for r in results:
        out.append("=" * 72)
        out.append(f"Target     : {r.target}")
        out.append(f"Package    : {r.package_name or '(unknown)'}  [{r.ecosystem}]")
        out.append(f"Files read : {r.files_scanned}")
        out.append(f"Risk score : {r.score}")
        out.append(f"Verdict    : {c(_VERDICT_COLORS[r.verdict], r.verdict.upper())}")
        visible = _visible(r, min_severity)
        if visible:
            out.append("")
            out.append("Findings:")
            for f in visible:
                loc = f"{f.file}:{f.line}" if f.line else f.file
                out.append(f"  {c(_COLORS[f.severity], f'[{f.severity.name:<8}]')} {f.rule_id:<20} {loc}")
                out.append(f"      {f.title}")
                if f.evidence:
                    out.append(f"      > {f.evidence}")
        else:
            out.append("\nNo findings at or above the selected severity.")
        hidden = len(r.findings) - len(visible)
        if hidden:
            out.append(f"\n({hidden} lower-severity finding(s) hidden; use --min-severity info to show all)")
        for e in r.errors:
            out.append(f"  note: {e}")
    out.append("=" * 72)
    out.append("PkgSentry is a heuristic triage tool. A clean result is not proof that a package is safe.")
    return "\n".join(out)


def render_json(results: list[ScanResult], min_severity: Severity = Severity.INFO) -> str:
    payload = []
    for r in results:
        d = r.to_dict()
        d["findings"] = [f.to_dict() for f in _visible(r, min_severity)]
        payload.append(d)
    return json.dumps({"tool": "pkgsentry", "results": payload}, indent=2)


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("`", "'")


def render_markdown(results: list[ScanResult], min_severity: Severity = Severity.LOW) -> str:
    out = ["# PkgSentry scan report", ""]
    for r in results:
        out += [f"## `{_md_escape(r.package_name or r.target)}`", "",
                f"- **Target:** `{_md_escape(r.target)}`",
                f"- **Ecosystem:** {r.ecosystem}",
                f"- **Files scanned:** {r.files_scanned}",
                f"- **Risk score:** {r.score}",
                f"- **Verdict:** **{r.verdict}**", ""]
        visible = _visible(r, min_severity)
        if visible:
            out += ["| Severity | Rule | Location | Description |", "|---|---|---|---|"]
            for f in visible:
                loc = f"{f.file}:{f.line}" if f.line else f.file
                out.append(f"| {f.severity.name} | `{f.rule_id}` | `{_md_escape(loc)}` | {_md_escape(f.title)} |")
        else:
            out.append("_No findings at or above the selected severity._")
        if r.errors:
            out += ["", "**Notes:**"] + [f"- {_md_escape(e)}" for e in r.errors]
        out.append("")
    out.append("> PkgSentry is a heuristic triage tool. A clean result is not proof that a package is safe.")
    return "\n".join(out) + "\n"
