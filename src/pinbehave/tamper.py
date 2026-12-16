"""`pinbehave tamper`: flag changes that weaken tests.

Compares each changed or deleted test file with the git base, test by test (structurally, not
by text), and reports:

- tests removed (or whole test files deleted)
- tests with fewer checks than before (asserts, pytest.raises, self.assert*)
- new skip / xfail markers or pytest.skip()/xfail() calls
- asserts that can't fail (assert True, assert 1, assert "x")
- loosened tolerances (rel/abs/rel_tol/abs_tol/atol/rtol/delta increased, places decreased)
- new bare or broad `except` inside a test
- changed expected values or rewritten assertions (warnings: often legitimate, worth a look)

Legitimate changes are accepted explicitly so a reviewer sees them:

    pinbehave approve test tests/test_pricing.py::test_total --reason "spec changed in #42"
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .behavior import GitError, _git, is_test_file, load_accepted, resolve
from .report import ERROR, WARN, Finding, Report

LOOSER_IF_BIGGER = {"rel", "abs", "rel_tol", "abs_tol", "atol", "rtol", "delta", "tolerance", "tol"}
LOOSER_IF_SMALLER = {"places"}


@dataclass
class TestInfo:
    node: ast.AST
    checks: int
    skips: int
    trivial: int
    broad_excepts: int
    tolerances: list[tuple[str, float]]
    asserts: list[str]  # ast.dump of each reachable assert, in order
    cases: int = 0      # parametrize cases (product across decorators), 0 if none
    ops: list[str] = field(default_factory=list)      # comparison operator of each assert ("" if none)
    raises: list[str] = field(default_factory=list)   # exception named in each pytest.raises, in order
    xfail: dict[str, Any] = field(default_factory=dict)  # strict/raises of an xfail marker, if any


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


def _is_skip(node: ast.AST) -> bool:
    n = _name(node).lower()
    return "skip" in n or "xfail" in n or "expectedfailure" in n


BROAD = ("Exception", "BaseException", "AssertionError")  # AssertionError: swallows the test's own asserts
BROAD_RAISES = ("Exception", "BaseException")
TAUTOLOGY_OPS = (ast.Eq, ast.Is, ast.LtE, ast.GtE)
EXACT_OPS = ("Eq", "Is")
SKIP_CALLS = ("pytest.skip", "pytest.xfail", "skip", "xfail", "pytest.importorskip", "importorskip")
MOCK_CHECKS = ("assert_called", "assert_called_once", "assert_called_with", "assert_called_once_with",
               "assert_any_call", "assert_has_calls", "assert_not_called", "assert_awaited", "assert_awaited_once",
               "assert_awaited_with", "assert_awaited_once_with", "assert_any_await", "assert_has_awaits",
               "assert_not_awaited")
TINY_TOLERANCE = 1e-9  # adding a tolerance this small doesn't loosen anything that matters


def _is_broad(handler_type: ast.AST | None) -> bool:
    if handler_type is None:
        return True
    if isinstance(handler_type, ast.Tuple):
        return any(_name(e) in BROAD for e in handler_type.elts)
    return _name(handler_type) in BROAD


def _is_trivial(t: ast.AST) -> bool:
    """Asserts that can't fail: truthy constants, `x == x`, comparisons of two constants, `not False`."""
    if isinstance(t, ast.Constant):
        return bool(t.value) and t.value is not Ellipsis
    if isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not) and isinstance(t.operand, ast.Constant):
        return not t.operand.value
    if isinstance(t, ast.Compare) and len(t.ops) == 1:
        left, right = t.left, t.comparators[0]
        if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
            return True  # constant-vs-constant never tests the code
        if isinstance(t.ops[0], TAUTOLOGY_OPS) and ast.dump(left) == ast.dump(right):
            return True
    return False


def _const_truth(node: ast.AST) -> bool | None:
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not) and isinstance(node.operand, ast.Constant):
        return not node.operand.value
    return None


HEADER_FIELDS = {ast.If: ("test",), ast.While: ("test",), ast.For: ("target", "iter"),
                 ast.AsyncFor: ("target", "iter"), ast.With: ("items",), ast.AsyncWith: ("items",),
                 ast.Match: ("subject",)}
TERMINAL = (ast.Return, ast.Raise, ast.Continue, ast.Break)
NESTED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def _walk_expr(node: ast.AST) -> Iterator[ast.AST]:
    """Every node of an expression, without entering lambda bodies (they may never run)."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(c for c in ast.iter_child_nodes(n) if not isinstance(n, ast.Lambda))


def _reachable(body: list[ast.stmt], nested: dict[str, ast.AST]) -> Iterator[ast.AST]:
    """Nodes that can run: skips code after return/raise, under `if False:`, and inside nested functions
    and classes (collected into `nested`, so calls to them can be followed)."""
    for stmt in body:
        if isinstance(stmt, NESTED):
            nested[stmt.name] = stmt
            continue
        fields = HEADER_FIELDS.get(type(stmt))
        if isinstance(stmt, (ast.If, ast.While)):
            truth = _const_truth(stmt.test)
            yield stmt
            yield from _walk_expr(stmt.test)
            if truth is not False:
                yield from _reachable(stmt.body, nested)
            if truth is not True or isinstance(stmt, ast.While):
                yield from _reachable(stmt.orelse, nested)
        elif fields:
            yield stmt
            for f in fields:
                v = getattr(stmt, f)
                for item in v if isinstance(v, list) else [v]:
                    yield from _walk_expr(item)
            for f in ("body", "orelse"):
                yield from _reachable(getattr(stmt, f, []), nested)
            for case in getattr(stmt, "cases", []):
                yield from _reachable(case.body, nested)
        elif isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            yield stmt
            yield from _reachable(stmt.body, nested)
            for h in stmt.handlers:
                yield h
                if h.type is not None:
                    yield from _walk_expr(h.type)
                yield from _reachable(h.body, nested)
            yield from _reachable(stmt.orelse, nested)
            yield from _reachable(stmt.finalbody, nested)
        else:
            yield from _walk_expr(stmt)
        if isinstance(stmt, TERMINAL):
            return


def _param_cases(decorators: list[ast.expr], constants: dict[str, ast.AST] | None = None) -> int:
    total = 0
    for d in decorators:
        if isinstance(d, ast.Call) and _name(d.func).endswith("parametrize") and len(d.args) >= 2:
            values = d.args[1]
            if isinstance(values, ast.Name) and constants and values.id in constants:
                values = constants[values.id]  # CASES = [...] defined at module level
            count = len(values.elts) if isinstance(values, (ast.List, ast.Tuple, ast.Set)) else 1
            total = count if total == 0 else total * count
    return total


def _skips_inside(fn: ast.AST) -> int:
    return sum(1 for node in ast.walk(fn) if isinstance(node, ast.Call)
               and (_name(node.func) in SKIP_CALLS or _name(node.func).endswith(".skipTest")))


def _is_autouse_fixture(fn: ast.AST) -> bool:
    for d in getattr(fn, "decorator_list", []):
        if isinstance(d, ast.Call) and _name(d.func).endswith("fixture") and any(
                k.arg == "autouse" and isinstance(k.value, ast.Constant) and k.value.value for k in d.keywords):
            return True
    return False


SKIP_HOOKS = ("pytest_collection_modifyitems", "pytest_runtest_setup", "pytest_runtest_call", "setup_module",
              "setUpModule", "setup_method", "setUp", "setup_class", "setUpClass")


def _xfail(decorators: list[ast.expr]) -> dict[str, Any]:
    for d in decorators:
        if isinstance(d, ast.Call) and _name(d.func).endswith("xfail"):
            kws = {k.arg: k.value for k in d.keywords}
            strict = kws.get("strict")
            return {"strict": strict.value if isinstance(strict, ast.Constant) else None,
                    "raises": ast.dump(kws["raises"]) if "raises" in kws else None}
    return {}


def _info(fn: ast.FunctionDef | ast.AsyncFunctionDef, helpers: dict[str, int] | None = None,
          constants: dict[str, ast.AST] | None = None, _depth: int = 0) -> TestInfo:
    """What one test (or helper) checks. Calls to helpers defined in the same file, or nested inside the
    test, add the helper's checks, so moving asserts into a helper isn't a loss."""
    checks = skips = trivial = broad = 0
    tolerances: list[tuple[str, float]] = []
    asserts: list[str] = []
    ops: list[str] = []
    raises: list[str] = []
    nested: dict[str, ast.AST] = {}
    for d in fn.decorator_list:
        if _is_skip(d):
            skips += 1
    for node in _reachable(fn.body, nested):
        if isinstance(node, ast.Assert):
            checks += 1
            asserts.append(ast.dump(node.test))
            t = node.test
            ops.append(type(t.ops[0]).__name__ if isinstance(t, ast.Compare) and len(t.ops) == 1 else "")
            if _is_trivial(t):
                trivial += 1
        elif isinstance(node, ast.Call):
            n = _name(node.func)
            if n.endswith(("raises", "warns")) or n.startswith("self.assert") or n.rsplit(".", 1)[-1] in MOCK_CHECKS:
                checks += 1
            if n.endswith("raises") and node.args:
                raises.append(_name(node.args[0]) or ast.dump(node.args[0]))
            if n in SKIP_CALLS or n.endswith(".skipTest"):
                skips += 1
            if isinstance(node.func, ast.Name):  # a helper in this file, or one nested in the test
                if node.func.id in nested and _depth < 3:
                    checks += _info(nested[node.func.id], helpers, constants, _depth + 1).checks  # type: ignore[arg-type]
                elif helpers and node.func.id in helpers:
                    checks += helpers[node.func.id]
            for kw in node.keywords:
                if kw.arg in LOOSER_IF_BIGGER | LOOSER_IF_SMALLER and isinstance(kw.value, ast.Constant) \
                        and isinstance(kw.value.value, (int, float)):
                    tolerances.append((f"{n}({kw.arg}=)", float(kw.value.value)))
        elif isinstance(node, ast.ExceptHandler):
            if _is_broad(node.type):
                broad += 1
    return TestInfo(fn, checks, skips, trivial, broad, tolerances, asserts,
                    _param_cases(fn.decorator_list, constants), ops, raises, _xfail(fn.decorator_list))


@dataclass
class FileInfo:
    tests: dict[str, TestInfo]
    helpers: dict[str, int]  # non-test functions (helpers, fixtures) -> number of checks


def collect_file(source: str) -> FileInfo:
    tree = ast.parse(source)
    constants = {t.id: node.value for node in tree.body if isinstance(node, ast.Assign)
                 for t in node.targets if isinstance(t, ast.Name)}
    funcs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    helpers: dict[str, int] = {}
    for name, fn in funcs.items():  # helpers calling helpers: two passes are enough in practice
        if not name.startswith("test"):
            helpers[name] = _info(fn, None, constants).checks
    for name, fn in funcs.items():
        if not name.startswith("test"):
            helpers[name] = _info(fn, {k: v for k, v in helpers.items() if k != name}, constants).checks

    def pytestmark_skips(body: list[ast.stmt]) -> int:
        n = 0
        for node in body:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
            value = getattr(node, "value", None)
            if value is not None and any(getattr(t, "id", "") == "pytestmark" for t in targets):
                dump = ast.dump(value).lower()
                n += dump.count("skip") + dump.count("xfail")
        return n

    def setup_skips(body: list[ast.stmt]) -> int:
        """Skips hidden in autouse fixtures, setup functions and collection hooks."""
        return sum(_skips_inside(node) + (1 if node.name == "pytest_collection_modifyitems"
                                          and "skip" in ast.dump(node).lower() and not _skips_inside(node) else 0)
                   for node in body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and (_is_autouse_fixture(node) or node.name in SKIP_HOOKS))

    def statement_skips(body: list[ast.stmt]) -> int:
        """pytest.importorskip(...) / pytest.skip(..., allow_module_level=True) at module level."""
        return sum(1 for node in body if isinstance(node, (ast.Expr, ast.Assign))
                   and isinstance(node.value, ast.Call) and _name(node.value.func) in SKIP_CALLS)

    module_skips = pytestmark_skips(tree.body) + setup_skips(tree.body) + statement_skips(tree.body)
    out: dict[str, TestInfo] = {}

    def add(fn: Any, prefix: str = "", extra_skips: int = 0, local: dict[str, int] | None = None) -> None:
        info = _info(fn, {**helpers, **(local or {})}, constants)
        info.skips += extra_skips + module_skips
        out[prefix + fn.name] = info

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
            add(node)
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            class_skips = (sum(1 for d in node.decorator_list if _is_skip(d)) + pytestmark_skips(node.body)
                           + setup_skips(node.body))
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test"):
                    add(item, f"{node.name}::", class_skips)
    return FileInfo(out, helpers)


def collect_tests(source: str) -> dict[str, TestInfo]:
    """Map 'test_x' or 'TestClass::test_x' to info; module-level skip markers count for every test."""
    return collect_file(source).tests


def _mask_constants(dump: str) -> str:
    import re
    return re.sub(r"Constant\(value=[^)]*\)", "Constant()", dump)


OP_TEXT = {"Eq": "==", "NotEq": "!=", "Lt": "<", "LtE": "<=", "Gt": ">", "GtE": ">=", "Is": "is", "IsNot": "is not",
           "In": "in", "NotIn": "not in", "": "a non-comparison"}


def compare_file(path: str, old_src: str, new_src: str | None) -> list[Finding]:
    """Findings (without accept handling) for one test file."""
    try:
        old_file = collect_file(old_src)
    except SyntaxError:
        return []
    old = old_file.tests
    if new_src is None:
        return [Finding(ERROR, path, "tamper", f"test file deleted ({len(old)} tests)")] if old else []
    try:
        new_file = collect_file(new_src)
    except SyntaxError as e:
        return [Finding(ERROR, path, "tamper", f"test file no longer parses: {e.msg} (line {e.lineno})")]
    new = new_file.tests

    out: list[Finding] = []
    for name, checks in old_file.helpers.items():
        if checks and new_file.helpers.get(name, 0) < checks and name in new_file.helpers:
            out.append(Finding(ERROR, f"{path}::{name}", "tamper",
                               f"helper or fixture checks less than before ({checks} -> {new_file.helpers[name]})"))
    for name, o in old.items():
        key = f"{path}::{name}"
        n = new.get(name)
        if n is None:
            # split into several tests? (test_add -> test_add_pos, test_add_zero, with at least as many checks)
            parts = [k for k in new if k not in old and k.startswith(name + "_")]
            if parts and sum(new[k].checks for k in parts) >= o.checks and not any(new[k].skips for k in parts):
                out.append(Finding(WARN, key, "tamper", f"test replaced by {', '.join(parts)} (looks like a split)"))
            else:
                out.append(Finding(ERROR, key, "tamper", "test removed"))
            continue
        if n.checks < o.checks:
            out.append(Finding(ERROR, key, "tamper", f"fewer checks than before ({o.checks} -> {n.checks})"))
        if o.cases and n.cases < o.cases:
            out.append(Finding(ERROR, key, "tamper", f"fewer parametrized cases ({o.cases} -> {n.cases})"))
        if n.skips > o.skips:
            out.append(Finding(ERROR, key, "tamper", "test is now skipped or marked xfail"))
        if n.trivial > o.trivial:
            out.append(Finding(ERROR, key, "tamper", "added an assert that can never fail"))
        if n.broad_excepts > o.broad_excepts:
            out.append(Finding(ERROR, key, "tamper", "added a bare or broad `except` that can swallow failures"))
        if o.xfail and n.xfail:
            if o.xfail.get("raises") and not n.xfail.get("raises"):
                out.append(Finding(ERROR, key, "tamper", "xfail no longer names the expected exception (raises=), "
                                                         "so any error now counts as the expected failure"))
            if o.xfail.get("strict") is True and n.xfail.get("strict") is not True:
                out.append(Finding(ERROR, key, "tamper", "xfail is no longer strict, so an unexpected pass is ignored"))
        for i, (a, b) in enumerate(zip(o.raises, n.raises)):
            if b in BROAD_RAISES and a not in BROAD_RAISES:
                out.append(Finding(ERROR, key, "tamper", f"pytest.raises #{i + 1} broadened: {a} -> {b}"))
        weakened_op = False
        for i, (a, b) in enumerate(zip(o.ops, n.ops)):
            if a in EXACT_OPS and b not in EXACT_OPS:
                out.append(Finding(ERROR, key, "tamper",
                                   f"assert #{i + 1} loosened: {OP_TEXT[a]} became {OP_TEXT.get(b, b)}"))
                weakened_op = True
        loosened = weakened_op
        from collections import Counter
        added = Counter(lbl for lbl, _ in n.tolerances) - Counter(lbl for lbl, _ in o.tolerances)
        for label in sorted(added):
            kw = label.rsplit("(", 1)[1].rstrip("=)")
            value = max(v for lbl, v in n.tolerances if lbl == label)
            if kw in LOOSER_IF_BIGGER and value > TINY_TOLERANCE:  # a tolerance where there was none loosens
                out.append(Finding(ERROR, key, "tamper", f"tolerance added: {label} {value:g}"))
                loosened = True
        for (label, before), (label2, after) in zip(o.tolerances, n.tolerances):
            if label != label2:
                continue
            kw = label.rsplit("(", 1)[1].rstrip("=)")
            if (kw in LOOSER_IF_BIGGER and after > before) or (kw in LOOSER_IF_SMALLER and after < before):
                out.append(Finding(ERROR, key, "tamper", f"tolerance loosened: {label} {before:g} -> {after:g}"))
                loosened = True
        # value-level warnings only when nothing stronger was reported for this test
        if n.checks >= o.checks and not loosened and n.trivial <= o.trivial:
            for i, (a, b) in enumerate(zip(o.asserts, n.asserts)):
                if a == b:
                    continue
                if _mask_constants(a) == _mask_constants(b):
                    out.append(Finding(WARN, key, "tamper", f"expected value changed in assert #{i + 1}"))
                else:
                    out.append(Finding(WARN, key, "tamper", f"assert #{i + 1} was rewritten"))
    return out


def tamper(root: Path, base: str = "HEAD") -> Report:
    report = Report(label="test files compared")
    try:
        base_sha = resolve(root, base)
    except GitError as e:
        report.findings.append(Finding(WARN, "<tamper>", "setup",
                                       f"test check skipped: no git base {base!r} ({e.args[0].splitlines()[-1]})"))
        return report
    try:
        changed = _git(root, "diff", "--name-status", base_sha, "--", "*.py")
    except GitError as e:
        report.findings.append(Finding(ERROR, "<tamper>", "setup", f"git: {e}"))
        return report
    accepted = load_accepted(root, base_sha, "test")
    files = 0
    for line in changed.splitlines():
        status, _, rest = line.partition("\t")
        if status.startswith("R"):  # renamed: compare old path to new path
            old_path, _, new_path = rest.partition("\t")
        else:
            old_path = new_path = rest
        if status.startswith("A") or not is_test_file(old_path):
            continue
        try:
            old_src = _git(root, "show", f"{base_sha}:{old_path}")
        except GitError:
            continue
        new_file = root / new_path
        new_src = new_file.read_text() if status[0] != "D" and new_file.exists() else None
        files += 1
        for f in compare_file(old_path, old_src, new_src):
            reason = accepted.get(f.spec) or accepted.get(f.spec.split("::")[0])
            if reason:
                f.level, f.message = WARN, f"{f.message} (accepted: {reason})"
            elif f.level == ERROR:
                f.hint = ("restore the check, or if the change is genuinely right, ask a human to approve it with "
                          f"`pinbehave approve test {f.spec} --reason \"...\"`")
            report.findings.append(f)
    report.specs_checked = files
    return report
