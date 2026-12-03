from pkgsentry.analyzers.text_rules import scan_text, shannon_entropy
from pkgsentry.analyzers.typosquat import check_name, load_popular, normalize, osa_distance
from pkgsentry.findings import Severity

from conftest import STEALER_MODULE


def ids(findings):
    return {f.rule_id for f in findings}


def test_multiple_credential_stores_is_high():
    findings = scan_text("steal.py", STEALER_MODULE)
    harvest = [f for f in findings if f.rule_id == "CRED-HARVEST"]
    assert len(harvest) == 1 and harvest[0].severity == Severity.HIGH


def test_single_credential_mention_is_low():
    findings = scan_text("ssh.py", "KNOWN_HOSTS = '~/.ssh/known_hosts'\n")
    assert ids(findings) == {"CRED-PATH"} and findings[0].severity == Severity.LOW


def test_docs_are_skipped():
    assert scan_text("README.md", STEALER_MODULE) == []


def test_discord_webhook_with_token():
    findings = scan_text("x.js", STEALER_MODULE)
    assert any(f.rule_id == "EXFIL-ENDPOINT" and f.severity == Severity.HIGH for f in findings)
    # A bare domain mention (e.g. inside a Discord library) is not flagged.
    assert "EXFIL-ENDPOINT" not in ids(scan_text("lib.py", "BASE = 'https://discord.com/api/'\n"))


def test_raw_ip_only_flags_public_addresses():
    assert "RAW-IP-URL" in ids(scan_text("a.py", "u = 'http://198.51.100.7/x'"))
    for private in ("http://127.0.0.1:8000", "http://10.0.0.5/", "http://192.168.1.1", "http://172.20.0.1"):
        assert "RAW-IP-URL" not in ids(scan_text("a.py", f"u = '{private}'"))


def test_high_entropy_blob():
    import base64
    import os
    blob = base64.b64encode(os.urandom(300)).decode()
    assert "OBF-ENCODED-BLOB" in ids(scan_text("a.py", f"P = '{blob}'"))
    assert "OBF-ENCODED-BLOB" not in ids(scan_text("a.py", "P = '" + "A" * 400 + "'"))


def test_entropy_values():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert round(shannon_entropy("ab"), 3) == 1.0


def test_osa_distance():
    assert osa_distance("requests", "requests") == 0
    assert osa_distance("requests", "reqeusts") == 1  # transposition
    assert osa_distance("lodash", "lodahs") == 1
    assert osa_distance("flask", "flsk") == 1
    assert osa_distance("numpy", "scipy") >= 2


def test_normalize_pep503():
    assert normalize("Python_Dateutil", "pypi") == "python-dateutil"
    assert normalize("Python_Dateutil", "npm") == "python_dateutil"


def test_typosquat_detection():
    pypi = load_popular("pypi")
    npm = load_popular("npm")
    assert check_name("reqeusts", "pypi", pypi, "x")
    assert check_name("pythondateutil", "pypi", pypi, "x")
    assert check_name("lodahs", "npm", npm, "x")
    # exact names and unrelated names are fine
    assert check_name("requests", "pypi", pypi, "x") == []
    assert check_name("Requests", "pypi", pypi, "x") == []
    assert check_name("my-totally-unique-tool", "pypi", pypi, "x") == []
    assert check_name("anything", "unknown", pypi, "x") == []


def test_extra_popular_list(tmp_path):
    extra = tmp_path / "extra.txt"
    extra.write_text("# internal\nacme-billing\n")
    names = load_popular("pypi", extra)
    assert "acme-billing" in names
    assert check_name("acme-biling", "pypi", names, "x")
