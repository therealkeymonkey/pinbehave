"""Capability diff: flag code that can now do something it couldn't before.

For every Python file changed since the base commit (new files included), list what each
function can do, such as open network connections, run programs, execute dynamic code, unpickle
data, load native code, read environment variables or delete files, and compare it with the base
version. A new capability is a finding until a human approves it:

    specguard approve capability app.client:fetch:network --reason "calls the billing API (#57)"

This reads the code, so a determined attacker can hide a capability (for example by building
names from strings). The behaviour diff adds a runtime check: changed functions run in a sandbox
that records network, process and file-system attempts, and a function that newly attempts one
is reported too. Treat this as a tripwire for careless or unexpected changes, not a proof.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .behavior import GitError, _git, is_test_file, module_name, resolve
from .report import ERROR, WARN, Finding, Report


@dataclass(frozen=True)
class Category:
    name: str
    level: str          # level for application code
    test_level: str     # level inside tests and conftest.py
    modules: tuple[str, ...] = ()   # importing or calling into these
    calls: tuple[str, ...] = ()     # exact dotted call names (after resolving imports)
    methods: tuple[str, ...] = ()   # attribute calls on any object, e.g. Path(...).unlink()
    why: str = ""


CATEGORIES = (
    Category("network", ERROR, ERROR,
             modules=("socket", "ssl", "urllib.request", "urllib3", "http.client", "requests", "httpx", "aiohttp",
                      "ftplib", "smtplib", "poplib", "imaplib", "telnetlib", "paramiko", "websocket", "websockets",
                      "xmlrpc.client", "grpc", "boto3", "botocore", "pycurl"),
             calls=("urllib.urlopen",),
             why="can send data off the machine"),
    Category("process", ERROR, WARN,
             modules=("subprocess", "pty", "pexpect", "sh", "plumbum", "multiprocessing"),
             calls=("os.system", "os.popen", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp",
                    "os.execv", "os.execve", "os.execl", "os.execle", "os.execlp", "os.execlpe", "os.execvp",
                    "os.execvpe", "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe", "os.spawnv",
                    "os.spawnve", "os.spawnvp", "os.spawnvpe", "os.startfile",
                    "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell",
                    "concurrent.futures.ProcessPoolExecutor"),
             why="can run other programs"),
    Category("dynamic code", ERROR, ERROR,
             modules=("runpy",),
             calls=("eval", "exec", "compile", "__import__", "importlib.import_module", "importlib.__import__",
                    "builtins.eval", "builtins.exec", "builtins.compile", "builtins.__import__"),
             why="can run code that isn't in the repository"),
    Category("unsafe deserialization", ERROR, ERROR,
             modules=("pickle", "cPickle", "_pickle", "marshal", "shelve", "dill", "cloudpickle", "jsonpickle"),
             calls=("yaml.unsafe_load", "yaml.full_load", "pandas.read_pickle", "numpy.load", "joblib.load"),
             why="can run code hidden in the data it loads"),
    Category("native code", ERROR, ERROR,
             modules=("ctypes", "cffi", "_ctypes"),
             why="can bypass Python's safety checks"),
    Category("environment", WARN, WARN,
             calls=("os.getenv", "os.putenv", "os.unsetenv", "os.environ", "os.environb"),
             why="can read secrets such as API keys"),
    Category("file deletion", WARN, WARN,
             calls=("os.remove", "os.unlink", "os.rmdir", "os.removedirs", "shutil.rmtree"),
             methods=("unlink", "rmdir", "rmtree"),
             why="can destroy data"),
)
_BY_NAME = {c.name: c for c in CATEGORIES}


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = _dotted(node.value)
        return f"{inner}.{node.attr}" if inner else None
    return None


class _Scanner(ast.NodeVisitor):
    """Collect (scope, category, detail) for one module."""

    def __init__(self, module: str = "") -> None:
        self.module = module  # dotted name of the file being scanned, for relative imports
        self.aliases: dict[str, str] = {}
        self.found: set[tuple[str, str, str]] = set()
        self.calls: dict[str, set[str]] = {}  # scope -> resolved names it calls (for propagation)
        self.scope: list[str] = []

    # imports -------------------------------------------------------
    def _here(self) -> str:
        return ".".join(self.scope) or "<module>"

    def _module_category(self, module: str) -> Category | None:
        for c in CATEGORIES:
            if any(module == m or module.startswith(m + ".") for m in c.modules):
                return c
        return None

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name
            else:  # `import os.path` binds `os`
                top = a.name.split(".")[0]
                self.aliases[top] = top
            c = self._module_category(a.name)
            if c:
                self.found.add((self._here(), c.name, f"import {a.name}"))

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        source = node.module or ""
        if node.level:  # resolve `from .net import send` against this module's package
            pkg = self.module.split(".")[:-node.level] if self.module else []
            if self.module and len(self.module.split(".")) < node.level:
                return
            source = ".".join([*pkg, *([node.module] if node.module else [])])
        if not source:
            return
        for a in node.names:
            full = f"{source}.{a.name}"
            self.aliases[a.asname or a.name] = full
            c = self._module_category(node.module) or self._module_category(full)
            if c is None:
                c = next((c for c in CATEGORIES if full in c.calls), None)
            if c:
                self.found.add((self._here(), c.name, f"from {source} import {a.name}"))

    # scopes --------------------------------------------------------
    def _scoped(self, node: ast.AST, name: str) -> None:
        self.scope.append(name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._scoped(node, node.name)

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._scoped(node, node.name)

    # uses ----------------------------------------------------------
    def _resolve(self, dotted: str) -> str:
        head, _, rest = dotted.partition(".")
        if head in self.aliases:
            return self.aliases[head] + ("." + rest if rest else "")
        return dotted

    def _classify(self, name: str, node: ast.AST) -> bool:
        here = self._here()
        if name.startswith(("os.environ.", "os.environb.")):
            name = name.split(".")[0] + "." + name.split(".")[1]
        for c in CATEGORIES:
            if name in c.calls or any(name.startswith(m + ".") for m in c.modules):
                self.found.add((here, c.name, name))
                return True
        if name in ("yaml.load", "torch.load") and isinstance(node, ast.Call):
            kws = {k.arg: k.value for k in node.keywords}
            loader = kws.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            loader_name = self._resolve(_dotted(loader) or "") if loader is not None else ""
            safe = (name == "yaml.load" and loader_name in SAFE_YAML_LOADERS) or \
                   (name == "torch.load" and isinstance(kws.get("weights_only"), ast.Constant)
                    and kws["weights_only"].value is True)
            if not safe:
                self.found.add((here, "unsafe deserialization", name))
                return True
        return False

    def visit_Assign(self, node: ast.Assign) -> None:
        # `run = eval` / `sh = os.system`: later calls through the new name resolve to the original
        value = _dotted(node.value)
        if value:
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.aliases[t.id] = self._resolve(value)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        # eval/exec passed around as values (map(eval, rows)) still run code
        if isinstance(node.ctx, ast.Load) and node.id in BARE_DYNAMIC and node.id not in self.aliases:
            self.found.add((self._here(), "dynamic code", node.id))

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = _dotted(func)
        if name:
            self.calls.setdefault(self._here(), set()).add(self._resolve(name))
        hit = bool(name) and self._classify(self._resolve(name), node)
        # getattr(os, "system") and friends
        if isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2 \
                and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
            target = _dotted(node.args[0])
            if target:
                hit = self._classify(f"{self._resolve(target)}.{node.args[1].value}", node) or hit
        if isinstance(func, ast.Attribute) and not hit:  # Path(...).unlink() and similar
            for c in CATEGORIES:
                if func.attr in c.methods:
                    self.found.add((self._here(), c.name, f".{func.attr}()"))
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:  # os.environ["KEY"]
        name = _dotted(node.value)
        if name:
            self._classify(self._resolve(name), node)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:  # os.environ.get(...), bare references
        name = _dotted(node)
        resolved = self._resolve(name) if name else ""
        if resolved.split(".")[:2] in (["os", "environ"], ["os", "environb"]):
            self.found.add((self._here(), "environment", ".".join(resolved.split(".")[:2])))
            return
        self.generic_visit(node)


SAFE_YAML_LOADERS = {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"}
BARE_DYNAMIC = {"eval", "exec", "__import__"}
Scan = dict[tuple[str, str], set[str]]
# module name -> {function: {category: details}} for project modules, so helpers are looked up once
Resolver = Callable[[str], "dict[str, dict[str, set[str]]] | None"]


def _direct(source: str, module: str) -> tuple[Scan, dict[str, set[str]], set[str]]:
    s = _Scanner(module)
    tree = ast.parse(source)
    s.visit(tree)
    out: Scan = {}
    for scope, cat, detail in s.found:
        out.setdefault((scope, cat), set()).add(detail)
    top = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    return out, s.calls, top


def scan(source: str, module: str = "", resolver: Resolver | None = None) -> Scan:
    """{(scope, category): {details}} for one module's source.

    Capabilities flow through calls: a function that calls a helper in the same module, or a
    function imported from another project module (via `resolver`), gets the helper's
    capabilities with a "via helper()" detail.
    """
    out, calls, top = _direct(source, module)
    own: dict[str, set[str]] = {}
    for (scope, cat) in out:
        own.setdefault(scope, set()).add(cat)
    # helpers in this module, transitively
    changed = True
    while changed:
        changed = False
        for scope, names in calls.items():
            for callee in names:
                if callee in top and callee != scope:
                    for cat in own.get(callee, set()) - own.get(scope, set()):
                        own.setdefault(scope, set()).add(cat)
                        out.setdefault((scope, cat), set()).add(f"via {callee}()")
                        changed = True
    # functions imported from other project modules
    if resolver:
        for scope, names in calls.items():
            for callee in names:
                mod, _, fn = callee.rpartition(".")
                if not mod or callee in top:
                    continue
                caps = resolver(mod)
                for cat in (caps or {}).get(fn) or {}:
                    out.setdefault((scope, cat), set()).add(f"via {callee}()")
    return out


def project_resolver(root: Path, depth: int = 2) -> Resolver:
    """Look up capabilities of functions in the project's own modules (current versions)."""
    cache: dict[str, dict[str, dict[str, set[str]]] | None] = {}

    def resolve_module(mod: str, level: int = 0) -> dict[str, dict[str, set[str]]] | None:
        if mod in cache:
            return cache[mod]
        cache[mod] = None  # guards against import cycles
        rel = mod.replace(".", "/")
        path = next((root / c for prefix in ("", "src/") for c in (f"{prefix}{rel}.py", f"{prefix}{rel}/__init__.py")
                     if (root / c).is_file()), None)
        if path is None:
            return None
        try:
            found = scan(path.read_text(), mod, (lambda m: resolve_module(m, level + 1)) if level < depth else None)
        except (OSError, SyntaxError, UnicodeDecodeError):
            return None
        table: dict[str, dict[str, set[str]]] = {}
        for (scope, cat), details in found.items():
            table.setdefault(scope, {})[cat] = details
        cache[mod] = table
        return table

    return resolve_module


def approval_name(module: str, scope: str, category: str) -> str:
    return f"{module}:{scope}:{category}"


def capabilities(root: Path, base: str = "HEAD") -> Report:
    from . import approvals
    report = Report(label="modules scanned")
    try:
        base_sha = resolve(root, base)
        diff = _git(root, "diff", "--name-status", "-M", base_sha, "--", "*.py")
        untracked = _git(root, "ls-files", "--others", "--exclude-standard", "--", "*.py")
    except GitError as e:
        report.findings.append(Finding(WARN, "<capabilities>", "setup",
                                       f"capability check skipped: {str(e).splitlines()[-1]}"))
        return report
    files: list[tuple[str | None, str]] = []  # (old path or None, new path)
    for line in diff.splitlines():
        parts = line.split("\t")
        st = parts[0][:1]
        if st == "D":
            continue
        files.append((parts[1] if st in ("M", "R") else None, parts[-1]))
    files += [(None, p) for p in untracked.splitlines() if p]
    approved = approvals.load(root, base_sha)
    resolver = project_resolver(root)

    for old_path, new_path in files:
        module = module_name(new_path)[0] or new_path
        try:
            new_src = (root / new_path).read_text()
            new = scan(new_src, module, resolver)
        except (OSError, UnicodeDecodeError):
            continue
        except SyntaxError as e:
            report.findings.append(Finding(WARN, new_path, "setup", f"capability scan skipped: syntax error "
                                                                     f"on line {e.lineno}"))
            continue
        old: dict[tuple[str, str], set[str]] = {}
        if old_path:
            try:
                # helpers in other modules are looked up in their current versions for both sides,
                # so only new calls to them count as gaining a capability
                old = scan(_git(root, "show", f"{base_sha}:{old_path}"), module_name(old_path)[0], resolver)
            except (GitError, SyntaxError):
                old = {}
        old_cats = {cat for (_s, cat) in old}
        report.specs_checked += 1
        in_tests = is_test_file(new_path)
        gained_in_functions = {cat for (scope, cat) in new if scope != "<module>" and (scope, cat) not in old}
        for (scope, cat), details in sorted(new.items()):
            gained = details - old.get((scope, cat), set())
            if not gained or (scope, cat) in old:
                continue  # this scope already had the capability
            if scope == "<module>" and cat in gained_in_functions and all(d.startswith(("import ", "from "))
                                                                           for d in gained):
                continue  # the import is reported through the function that uses it
            c = _BY_NAME[cat]
            level = c.test_level if in_tests else c.level
            name = approval_name(module, scope, cat)
            where = "module level" if scope == "<module>" else scope
            moved = " (the module already had it elsewhere)" if cat in old_cats else ""
            msg = f"{where} gained a new capability: {cat}, {c.why} ({', '.join(sorted(gained))}){moved}"
            reason = approved.get("capability", name)
            if reason is not None:
                report.findings.append(Finding(WARN, name, "capability", f"{msg} (approved: {reason})"))
                continue
            report.findings.append(Finding(
                level, name, "capability", msg, location=new_path,
                hint=("if the task didn't ask for this, remove it. If it is needed, say why and ask a human to run "
                      f"`specguard approve capability {name} --reason \"...\"`")))
    return report
