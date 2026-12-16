"""Spec changes: flag edits that weaken or remove a function's spec.

The spec is the part of the code the agent is told not to loosen, and every piece of it can be
loosened with one edit: drop an ``@ensures``, narrow ``@requires`` so the failing input is no longer
generated (this also narrows the behaviour diff's inputs), set ``examples=False``, or delete
``@spec``. Compared with the base commit, these are errors until a human approves them:

    pinbehave approve spec app.pricing.total --reason "discount rule changed in #63"

Adding a new ``@ensures`` or ``@prop`` (more checks) is fine. Changing only the intent text is fine.
"""

from __future__ import annotations

import ast
from pathlib import Path

from .behavior import GitError, _git, is_test_file, module_name, resolve
from .report import ERROR, WARN, Finding, Report

SPEC_PARTS = ("spec", "requires", "ensures", "prop")


def _deco_name(d: ast.expr) -> str:
    node = d.func if isinstance(d, ast.Call) else d
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def spec_parts(source: str) -> dict[str, dict[str, list[str]]]:
    """function -> {"spec": [...], "requires": [...], ...} as AST dumps (intent text ignored)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    out: dict[str, dict[str, list[str]]] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        parts: dict[str, list[str]] = {}
        for d in node.decorator_list:
            kind = _deco_name(d)
            if kind not in SPEC_PARTS:
                continue
            if kind == "spec" and isinstance(d, ast.Call):
                d = ast.Call(func=d.func, args=d.args, keywords=[k for k in d.keywords if k.arg != "intent"])
            parts.setdefault(kind, []).append(ast.dump(d))
        if parts:
            out[node.name] = parts
    return out


def compare(module: str, old_src: str, new_src: str | None) -> list[tuple[str, str]]:
    """(qualified name, message) for each weakened spec."""
    old, new = spec_parts(old_src), spec_parts(new_src) if new_src is not None else {}
    found: list[tuple[str, str]] = []
    for fn, o in old.items():
        qual = f"{module}.{fn}"
        n = new.get(fn)
        if n is None:
            found.append((qual, "spec removed (the function, or all its spec decorators, are gone)"))
            continue
        if "spec" in o and o["spec"] != n.get("spec"):
            found.append((qual, "@spec removed or its arguments changed (id or examples=)"))
        if o.get("requires", []) != n.get("requires", []):
            found.append((qual, ("@requires changed: it controls which inputs are checked, including the "
                                 "behaviour diff's, so narrowing it can hide a bug")))
        for kind in ("ensures", "prop"):
            lost = [x for x in o.get(kind, []) if x not in n.get(kind, [])]
            if lost:
                found.append((qual, f"{len(lost)} @{kind} removed or changed"))
    return found


def specdiff(root: Path, base: str = "HEAD") -> Report:
    from . import approvals
    report = Report(label="modules checked for spec changes")
    try:
        base_sha = resolve(root, base)
        diff = _git(root, "diff", "--name-status", "-M", base_sha, "--", "*.py")
    except GitError as e:
        report.findings.append(Finding(WARN, "<specs>", "setup", f"spec check skipped: {str(e).splitlines()[-1]}"))
        return report
    approved = approvals.load(root, base_sha)
    for line in diff.splitlines():
        parts = line.split("\t")
        status, old_path, new_path = parts[0][:1], parts[1], parts[-1]
        if status == "A" or is_test_file(old_path):
            continue
        try:
            old_src = _git(root, "show", f"{base_sha}:{old_path}")
        except GitError:
            continue
        new_file = root / new_path
        new_src = new_file.read_text(errors="ignore") if status != "D" and new_file.exists() else None
        report.specs_checked += 1
        for qual, msg in compare(module_name(old_path)[0], old_src, new_src):
            reason = approved.get("spec", qual)
            if reason is not None:
                report.findings.append(Finding(WARN, qual, "spec", f"{msg} (approved: {reason})"))
                continue
            report.findings.append(Finding(
                ERROR, qual, "spec", msg,
                hint=("specs are the rules the code is held to: restore it, or explain the change and ask a human "
                      f"to run `pinbehave approve spec {qual} --reason \"...\"`")))
    return report
