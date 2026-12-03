"""Language-agnostic rules that run on any text file in a package.

These look for things that matter no matter which language the payload is
written in: references to credential stores, hard-coded exfiltration endpoints,
and long high-entropy blobs that usually mean an encoded second stage.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from ..findings import Finding, Severity

# Each entry: (category, compiled pattern). One file touching several different
# categories is a much stronger signal than a single mention (e.g. an SSH
# library legitimately mentions ~/.ssh/known_hosts).
CREDENTIAL_TARGETS: list[tuple[str, re.Pattern[str]]] = [
    ("ssh-keys", re.compile(r"\.ssh[/\\\\'\"]|id_rsa|id_ed25519")),
    ("npm-token", re.compile(r"\.npmrc\b")),
    ("pypi-token", re.compile(r"\.pypirc\b")),
    ("git-credentials", re.compile(r"\.git-credentials\b")),
    ("netrc", re.compile(r"\.netrc\b")),
    ("aws-credentials", re.compile(r"\.aws[/\\\\'\"]+credentials|AWS_SECRET_ACCESS_KEY")),
    ("docker-config", re.compile(r"\.docker[/\\\\'\"]+config\.json")),
    ("kube-config", re.compile(r"\.kube[/\\\\'\"]+config")),
    ("browser-data", re.compile(r"Login Data|Local State|Cookies\.sqlite|logins\.json")),
    ("crypto-wallet", re.compile(r"(?i)metamask|exodus[/\\\\]|electrum[/\\\\]wallets|wallet\.dat")),
    ("github-token", re.compile(r"GITHUB_TOKEN|ghp_[A-Za-z0-9]{8,}|\.config[/\\\\'\"]+gh[/\\\\'\"]+hosts\.yml")),
]

EXFIL_ENDPOINTS: list[tuple[str, Severity, re.Pattern[str]]] = [
    ("Discord webhook with embedded token", Severity.HIGH,
     re.compile(r"discord(?:app)?\.com/api/webhooks/\d{6,}/[\w-]{20,}")),
    ("Telegram bot API with embedded token", Severity.HIGH,
     re.compile(r"api\.telegram\.org/bot\d{6,}:[\w-]{25,}")),
    ("Request-capture / tunnelling service", Severity.MEDIUM,
     re.compile(r"(?i)\b(?:webhook\.site|[\w-]+\.m\.pipedream\.net|[\w-]+\.ngrok(?:-free)?\.(?:io|app)"
                r"|[\w-]+\.oast\.(?:fun|pro|live|site|online|me)|[\w-]+\.interact\.sh|burpcollaborator\.net"
                r"|requestbin\.(?:net|com))")),
    ("Raw paste download", Severity.MEDIUM,
     re.compile(r"(?i)pastebin\.com/raw/|paste\.ee/r/|transfer\.sh/")),
]

RAW_IP_URL = re.compile(r"https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?")
LONG_BLOB = re.compile(r"""['"`]([A-Za-z0-9+/=_\-]{160,})['"`]""")

# Files where prose legitimately mentions these strings.
DOC_SUFFIXES = (".md", ".rst", ".txt", ".html", ".htm")


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_public_ip(octets: tuple[int, ...]) -> bool:
    a, b = octets[0], octets[1]
    if any(o > 255 for o in octets):
        return False
    if a in (0, 10, 127) or a >= 224:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 169 and b == 254:
        return False
    return True


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet(text: str, start: int, end: int, width: int = 90) -> str:
    s = text[max(0, start - 20): min(len(text), end + 20)].replace("\n", " ").strip()
    return s if len(s) <= width else s[: width - 3] + "..."


def scan_text(rel_path: str, text: str, install_time: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    if rel_path.lower().endswith(DOC_SUFFIXES):
        return findings

    # --- credential targets -------------------------------------------------
    hits: dict[str, tuple[int, str]] = {}
    for category, pattern in CREDENTIAL_TARGETS:
        m = pattern.search(text)
        if m:
            hits[category] = (_line_of(text, m.start()), _snippet(text, m.start(), m.end()))
    if len(hits) >= 3:
        first_line = min(line for line, _ in hits.values())
        findings.append(Finding(
            "CRED-HARVEST", Severity.HIGH,
            f"References {len(hits)} different credential stores ({', '.join(sorted(hits))})",
            rel_path, first_line, "typical of credential-stealing payloads"))
    elif hits:
        sev = Severity.MEDIUM if install_time else Severity.LOW
        for category, (line, snip) in hits.items():
            findings.append(Finding(
                "CRED-PATH", sev, f"References credential store: {category}", rel_path, line, snip))

    # --- exfiltration endpoints ----------------------------------------------
    for title, sev, pattern in EXFIL_ENDPOINTS:
        for m in list(pattern.finditer(text))[:3]:
            findings.append(Finding(
                "EXFIL-ENDPOINT", sev, title, rel_path, _line_of(text, m.start()),
                _snippet(text, m.start(), m.end())))

    for m in list(RAW_IP_URL.finditer(text))[:3]:
        octets = tuple(int(g) for g in m.groups())
        if _is_public_ip(octets):
            findings.append(Finding(
                "RAW-IP-URL", Severity.MEDIUM, "Hard-coded URL pointing at a public IP address",
                rel_path, _line_of(text, m.start()), m.group(0)))

    # --- encoded blobs --------------------------------------------------------
    blob_count = 0
    for m in LONG_BLOB.finditer(text):
        blob = m.group(1)
        entropy = shannon_entropy(blob)
        if entropy >= 4.5:
            findings.append(Finding(
                "OBF-ENCODED-BLOB", Severity.MEDIUM,
                f"Long high-entropy string literal ({len(blob)} chars, entropy {entropy:.2f})",
                rel_path, _line_of(text, m.start()), blob[:40] + "..."))
            blob_count += 1
            if blob_count >= 3:
                break
    return findings
