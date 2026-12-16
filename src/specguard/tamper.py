"""`specguard tamper`: flag changes that weaken tests.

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

    specguard approve test tests/test_pricing.py::test_total --reason "spec changed in #42"
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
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
    asserts: list[str]  # ast.dump of each assert, in order
    cases: int = 0      # parametrize cases (product across decorators), 0 if none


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


BROAD = ("Exception", "BaseException")
TAUTOLOGY_OPS = (ast.Eq, ast.Is, ast.LtE, ast.GtE)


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


def _param_cases(decorators: list[ast.expr]) -> int:
    total = 0
    for d in decorators:
        if isinstance(d, ast.Call) and _name(d.func).endswith("parametrize") and len(d.args) >= 2:
            values = d.args[1]
            count = len(values.elts) if isinstance(values, (ast.List, ast.Tuple, ast.Set)) else 1
            total = count if total == 0 else total * count
    return total


def _skips_inside(fn: ast.AST) -> int:
    return sum(1 for node in ast.walk(fn) if isinstance(node, ast.Call)
               and (_name(node.func) in ("pytest.skip", "pytest.xfail", "skip", "xfail")
                    or _name(node.func).endswith(".skipTest")))


def _is_autouse_fixture(fn: ast.AST) -> bool:
    for d in getattr(fn, "decorator_list", []):
        if isinstance(d, ast.Call) and _name(d.func).endswith("fixture"):
            if any(k.arg == "autouse" and isinstance(k.value, ast.Constant) and k.value.value for k in d.keywords):
                return True
    return False


SKIP_HOOKS = ("pytest_collection_modifyitems", "pytest_runtest_setup", "pytest_runtest_call", "setup_module",
              "setUpModule", "setup_method", "setUp", "setup_class", "setUpClass")


def _info(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> TestInfo:
    checks = skips = trivial = broad = 0
    tolerances: list[tuple[str, float]] = []
    asserts: list[str] = []
    for d in fn.decorator_list:
        if _is_skip(d):
            skips += 1
    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            checks += 1
            asserts.append(ast.dump(node.test))
            if _is_trivial(node.test):
                trivial += 1
        elif isinstance(node, ast.Call):
            n = _name(node.func)
            if n.endswith(("raises", "warns")) or n.startswith("self.assert"):
                checks += 1
            if n in ("pytest.skip", "pytest.xfail", "skip", "xfail") or n.endswith(".skipTest"):
                skips += 1
            for kw in node.keywords:
                if kw.arg in LOOSER_IF_BIGGER | LOOSER_IF_SMALLER and isinstance(kw.value, ast.Constant) \
                        and isinstance(kw.value.value, (int, float)):
                    tolerances.append((f"{n}({kw.arg}=)", float(kw.value.value)))
        elif isinstance(node, ast.ExceptHandler):
            if _is_broad(node.type):
                broad += 1
    return TestInfo(fn, checks, skips, trivial, broad, tolerances, asserts, _param_cases(fn.decorator_list))


def collect_tests(source: str) -> dict[str, TestInfo]:
    """Map 'test_x' or 'TestClass::test_x' to info; module-level skip markers count for every test."""
    tree = ast.parse(source)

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

    module_skips = pytestmark_skips(tree.body) + setup_skips(tree.body)
    out: dict[str, TestInfo] = {}

    def add(fn: Any, prefix: str = "", extra_skips: int = 0) -> None:
        info = _info(fn)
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
    return out


def _mask_constants(dump: str) -> str:
    import re
    return re.sub(r"Constant\(value=[^)]*\)", "Constant()", dump)


def compare_file(path: str, old_src: str, new_src: str | None) -> list[Finding]:
    """Findings (without accept handling) for one test file."""
    try:
        old = collect_tests(old_src)
    except SyntaxError:
        return []
    if new_src is None:
        return [Finding(ERROR, path, "tamper", f"test file deleted ({len(old)} tests)")] if old else []
    try:
        new = collect_tests(new_src)
    except SyntaxError as e:
        return [Finding(ERROR, path, "tamper", f"test file no longer parses: {e.msg} (line {e.lineno})")]

    out: list[Finding] = []
    for name, o in old.items():
        key = f"{path}::{name}"
        n = new.get(name)
        if n is None:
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
        loosened = False
        from collections import Counter
        added = Counter(lbl for lbl, _ in n.tolerances) - Counter(lbl for lbl, _ in o.tolerances)
        for label in sorted(added):
            kw = label.rsplit("(", 1)[1].rstrip("=)")
            if kw in LOOSER_IF_BIGGER:  # a tolerance where there was none can only loosen the check
                out.append(Finding(ERROR, key, "tamper", f"tolerance added: {label}"))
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
                          f"`specguard approve test {f.spec} --reason \"...\"`")
            report.findings.append(f)
    report.specs_checked = files
    return report
