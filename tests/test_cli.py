import json

from pkgsentry.cli import main

from conftest import BENIGN_SETUP, MALICIOUS_SETUP, make_targz


def _pkgs(tmp_path):
    bad = make_targz(tmp_path / "reqeusts-0.0.1.tar.gz", {"reqeusts-0.0.1/setup.py": MALICIOUS_SETUP})
    good = make_targz(tmp_path / "tidy-utils-1.0.0.tar.gz", {"tidy-utils-1.0.0/setup.py": BENIGN_SETUP})
    return bad, good


def test_exit_codes(tmp_path, capsys):
    bad, good = _pkgs(tmp_path)
    assert main(["scan", str(good)]) == 0
    assert main(["scan", str(bad)]) == 1
    assert main(["scan", str(bad), "--fail-on", "never"]) == 0
    out = capsys.readouterr().out
    assert "LIKELY-MALICIOUS" in out and "NO-STRONG-INDICATORS" in out


def test_json_output_is_valid(tmp_path, capsys):
    bad, good = _pkgs(tmp_path)
    main(["scan", str(bad), str(good), "-f", "json", "--fail-on", "never"])
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "pkgsentry"
    verdicts = {r["package_name"]: r["verdict"] for r in data["results"]}
    assert verdicts == {"reqeusts": "likely-malicious", "tidy-utils": "no-strong-indicators"}


def test_markdown_report_to_file(tmp_path):
    bad, _ = _pkgs(tmp_path)
    out = tmp_path / "report.md"
    assert main(["scan", str(bad), "-f", "markdown", "-o", str(out)]) == 1
    text = out.read_text()
    assert text.startswith("# PkgSentry scan report") and "PY-OBFUSCATED-EXEC" in text


def test_min_severity_filter(tmp_path, capsys):
    bad, _ = _pkgs(tmp_path)
    main(["scan", str(bad), "-f", "json", "--min-severity", "critical", "--fail-on", "never"])
    findings = json.loads(capsys.readouterr().out)["results"][0]["findings"]
    assert findings and all(f["severity"] == "critical" for f in findings)


def test_bad_arguments(tmp_path, capsys):
    _, good = _pkgs(tmp_path)
    assert main(["scan", str(good), "--min-severity", "loud"]) == 2
    assert main(["scan", str(tmp_path / "missing.tgz")]) == 2
    assert main(["scan", str(good), "--popular-list", str(tmp_path / "nope.txt")]) == 2
    err = capsys.readouterr().err
    assert "unknown severity" in err and "no such file" in err


def test_partial_failure_still_reports(tmp_path, capsys):
    _, good = _pkgs(tmp_path)
    code = main(["scan", str(good), str(tmp_path / "missing.tgz")])
    assert code == 2
    assert "tidy-utils" in capsys.readouterr().out
