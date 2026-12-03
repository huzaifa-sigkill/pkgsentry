"""Static analysis of Python source using the ``ast`` module.

Working on the syntax tree instead of raw text lets us resolve import aliases
(``import base64 as b`` / ``from os import system``) so that renaming a module
does not hide a call from the rules. Nothing here imports or runs the code.
"""

from __future__ import annotations

import ast

from ..findings import Finding, Severity

EXEC_FUNCS = {"exec", "eval", "compile", "builtins.exec", "builtins.eval"}

DECODE_FUNCS = {
    "base64.b64decode", "base64.b32decode", "base64.b85decode", "base64.a85decode",
    "base64.urlsafe_b64decode", "base64.decodebytes", "codecs.decode", "zlib.decompress",
    "gzip.decompress", "bz2.decompress", "lzma.decompress", "marshal.loads",
    "binascii.unhexlify", "binascii.a2b_base64", "bytes.fromhex",
}

PROCESS_FUNCS = {
    "os.system", "os.popen", "os.execv", "os.execve", "os.execl", "os.execlp", "os.execvp",
    "os.spawnl", "os.spawnv", "os.startfile", "pty.spawn",
    "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
    "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput",
}

NETWORK_FUNCS = {
    "urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.request.Request",
    "urllib.urlopen", "urllib2.urlopen", "requests.get", "requests.post", "requests.put",
    "requests.request", "httpx.get", "httpx.post", "socket.socket", "socket.create_connection",
    "http.client.HTTPConnection", "http.client.HTTPSConnection",
}

INSTALL_COMMAND_BASES = {"install", "develop", "egg_info", "build_py", "sdist", "bdist_egg", "build_ext"}


class _Visitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, install_time: bool) -> None:
        self.rel_path = rel_path
        self.install_time = install_time
        self.aliases: dict[str, str] = {}
        self.findings: list[Finding] = []
        self.used_socket = False
        self.used_network = False
        self.used_dup2 = False
        self.dup2_line: int | None = None
        self.pty_line: int | None = None
        self.env_dump_line: int | None = None

    # ---- alias tracking ---------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            for a in node.names:
                self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        self.generic_visit(node)

    def resolve(self, node: ast.AST) -> str | None:
        """Turn ``b.b64decode`` into ``base64.b64decode`` using the alias table."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
        elif isinstance(node, ast.Call):
            # e.g. __import__("base64").b64decode
            inner = node.func
            if isinstance(inner, ast.Name) and inner.id == "__import__" and node.args \
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                parts.append(node.args[0].value)
            else:
                return None
        else:
            return None
        return ".".join(reversed(parts))

    def _add(self, rule: str, sev: Severity, title: str, node: ast.AST, evidence: str = "") -> None:
        if not evidence:
            try:
                evidence = ast.unparse(node)
            except Exception:  # pragma: no cover - unparse is very robust
                evidence = ""
            if len(evidence) > 100:
                evidence = evidence[:97] + "..."
        self.findings.append(Finding(rule, sev, title, self.rel_path, getattr(node, "lineno", None), evidence))

    def _contains_decode(self, node: ast.AST) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                name = self.resolve(sub.func)
                if name in DECODE_FUNCS:
                    return True
                if isinstance(sub.func, ast.Attribute) and sub.func.attr in {"decode", "fromhex"} \
                        and any(isinstance(x, ast.Call) and self.resolve(x.func) in DECODE_FUNCS
                                for x in ast.walk(sub.func.value)):
                    return True
        return False

    # ---- rules -------------------------------------------------------------
    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if self.install_time:
            for base in node.bases:
                name = self.resolve(base) or ""
                if name.split(".")[-1] in INSTALL_COMMAND_BASES:
                    self._add("PY-INSTALL-HOOK", Severity.MEDIUM,
                              f"Custom setuptools '{name.split('.')[-1]}' command runs code at install time",
                              node, f"class {node.name}({name})")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = self.resolve(node.func) or ""

        if name in EXEC_FUNCS and node.args:
            arg = node.args[0]
            if self._contains_decode(arg):
                self._add("PY-OBFUSCATED-EXEC", Severity.CRITICAL,
                          f"{name}() of decoded/decompressed data (hidden second stage)", node)
            elif not isinstance(arg, ast.Constant):
                sev = Severity.HIGH if self.install_time else Severity.LOW
                self._add("PY-DYNAMIC-EXEC", sev, f"{name}() called on a non-literal value", node)

        elif name == "marshal.loads":
            self._add("PY-MARSHAL-LOAD", Severity.MEDIUM,
                      "marshal.loads() deserialises raw bytecode (unusual; check what it loads)", node)

        elif name in PROCESS_FUNCS:
            if self.install_time:
                self._add("PY-INSTALL-PROCESS", Severity.HIGH,
                          f"Spawns a process at install time via {name}()", node)
            if name == "pty.spawn":
                self.pty_line = self.pty_line or node.lineno

        elif name in NETWORK_FUNCS:
            self.used_network = True
            if name.startswith("socket."):
                self.used_socket = True
            if self.install_time:
                self._add("PY-INSTALL-NETWORK", Severity.HIGH,
                          f"Makes a network call at install time via {name}()", node)

        elif name == "os.dup2":
            self.used_dup2 = True
            self.dup2_line = self.dup2_line or node.lineno

        elif name == "setup" or name.endswith(".setup"):
            for kw in node.keywords:
                if kw.arg == "cmdclass" and self.install_time:
                    self._add("PY-INSTALL-HOOK", Severity.MEDIUM,
                              "setup() overrides build/install commands via cmdclass", node,
                              "setup(..., cmdclass=...)")

        # Environment dumps: dict(os.environ), json.dumps(os.environ), os.environ.copy() ...
        # Copying the environment is common (e.g. to pass it to a subprocess), so on its own
        # this is LOW. It becomes HIGH at install time or when the same file talks to the network.
        dumped = any(self.resolve(arg) == "os.environ" for arg in node.args) or (
            isinstance(node.func, ast.Attribute) and node.func.attr in {"copy", "items", "values"}
            and self.resolve(node.func.value) == "os.environ")
        if dumped:
            self.env_dump_line = self.env_dump_line or node.lineno
            sev = Severity.HIGH if self.install_time else Severity.LOW
            self._add("PY-ENV-DUMP", sev, "Collects the entire os.environ", node)

        self.generic_visit(node)

    def finish(self) -> list[Finding]:
        if self.used_socket and self.used_dup2:
            self.findings.append(Finding(
                "PY-REVERSE-SHELL", Severity.CRITICAL,
                "socket + os.dup2 pattern (redirects stdin/stdout to a network socket)",
                self.rel_path, self.dup2_line, "os.dup2(sock.fileno(), ...)"))
        if self.used_socket and self.pty_line:
            self.findings.append(Finding(
                "PY-REVERSE-SHELL", Severity.CRITICAL,
                "socket + pty.spawn pattern (interactive shell over a network socket)",
                self.rel_path, self.pty_line, "pty.spawn(...) with an open socket"))
        if self.env_dump_line and self.used_network and not self.install_time:
            self.findings.append(Finding(
                "PY-ENV-EXFIL", Severity.HIGH,
                "Collects the whole environment and makes network calls in the same file",
                self.rel_path, self.env_dump_line, "os.environ + network call"))
        return self.findings


def scan_python(rel_path: str, source: str, install_time: bool = False) -> tuple[list[Finding], str | None]:
    """Return findings and an optional error message (e.g. syntax error)."""
    try:
        tree = ast.parse(source, filename=rel_path)
    except (SyntaxError, ValueError) as exc:
        return [], f"{rel_path}: could not parse as Python ({exc.__class__.__name__})"
    visitor = _Visitor(rel_path, install_time)
    visitor.visit(tree)
    return visitor.finish(), None


def scan_pth(rel_path: str, text: str) -> list[Finding]:
    """``.pth`` files in site-packages run any line starting with ``import`` at
    every interpreter start-up, which makes them a quiet persistence mechanism."""
    findings: list[Finding] = []
    dangerous = ("exec(", "eval(", "b64decode", "subprocess", "urllib", "socket", "os.system", "compile(")
    for i, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped.startswith(("import ", "import\t")):
            continue
        snippet = stripped if len(stripped) <= 100 else stripped[:97] + "..."
        if any(d in stripped for d in dangerous):
            findings.append(Finding("PY-PTH-EXEC", Severity.CRITICAL,
                                    ".pth file executes suspicious code on every Python start-up",
                                    rel_path, i, snippet))
        else:
            findings.append(Finding("PY-PTH-IMPORT", Severity.MEDIUM,
                                    ".pth file runs an import on every Python start-up",
                                    rel_path, i, snippet))
    return findings
