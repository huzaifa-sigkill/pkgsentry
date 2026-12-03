"""Typosquatting check: is this package name suspiciously close to a popular one?"""

from __future__ import annotations

import re
from importlib import resources
from pathlib import Path

from ..findings import Finding, Severity


def normalize(name: str, ecosystem: str) -> str:
    name = name.strip().lower()
    if ecosystem == "pypi":
        # PEP 503 normalisation: runs of -, _ and . are equivalent.
        return re.sub(r"[-_.]+", "-", name)
    return name


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein + adjacent transposition)."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3  # we only care about distances <= 2
    prev2: list[int] | None = None
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def load_popular(ecosystem: str, extra_file: Path | None = None) -> set[str]:
    filename = "popular_pypi.txt" if ecosystem == "pypi" else "popular_npm.txt"
    text = resources.files("pkgsentry.data").joinpath(filename).read_text(encoding="utf-8")
    names = {line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")}
    if extra_file is not None:
        names |= {line.strip() for line in extra_file.read_text(encoding="utf-8").splitlines()
                  if line.strip() and not line.startswith("#")}
    return {normalize(n, ecosystem) for n in names}


def check_name(name: str, ecosystem: str, popular: set[str], source_file: str) -> list[Finding]:
    if ecosystem not in ("pypi", "npm") or not name:
        return []
    target = normalize(name, ecosystem)
    if target in popular:
        return []

    # Scoped npm packages (@scope/name): compare the bare name too.
    bare = target.split("/", 1)[1] if target.startswith("@") and "/" in target else target
    squashed = re.sub(r"[-_.]", "", bare)

    for pop in sorted(popular):
        pop_bare = pop.split("/", 1)[1] if pop.startswith("@") and "/" in pop else pop
        if bare == pop_bare:
            continue
        if squashed == re.sub(r"[-_.]", "", pop_bare) and len(squashed) >= 4:
            return [Finding("TYPOSQUAT", Severity.MEDIUM,
                            f"Name '{name}' only differs from popular package '{pop}' by separators",
                            source_file, None, f"{name} ~ {pop}")]
        limit = 2 if len(pop_bare) >= 9 else 1 if len(pop_bare) >= 4 else 0
        if limit and osa_distance(bare, pop_bare) <= limit:
            return [Finding("TYPOSQUAT", Severity.MEDIUM,
                            f"Name '{name}' is one or two edits away from popular package '{pop}'",
                            source_file, None, f"{name} ~ {pop}")]
    return []
