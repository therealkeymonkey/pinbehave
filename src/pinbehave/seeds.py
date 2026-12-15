"""Seed inputs for the behaviour diff, extracted from source code without running it.

Two sources:
- literal arguments in calls to the function from the project's test files;
- string and number constants in both versions of the module (e.g. "PRE-", "." or 500), which
  point at the inputs where behaviour is decided.

The worker mutates these seeds (see _diff_worker.mutations) to probe near the edges.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "build", "dist", "__pycache__", ".tox"}
MAX_LITERAL_LEN = 40


def module_literals(*sources: str) -> list[Any]:
    """Distinct str/int/float constants in the given sources, excluding docstrings."""
    out: list[Any] = []
    for src in sources:
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                body = getattr(node, "body", [])
                if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                    docstrings.add(id(body[0].value))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and id(node) not in docstrings:
                v = node.value
                if isinstance(v, bool) or v is None:
                    continue
                if isinstance(v, str) and (len(v) > MAX_LITERAL_LEN or "\n" in v):
                    continue
                if isinstance(v, (str, int, float)) and v not in out:
                    out.append(v)
    return out[:200]


def _test_files(root: Path) -> list[Path]:
    files = []
    for p in root.rglob("*.py"):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        n = p.name
        if n.startswith("test_") or n.endswith("_test.py") or "tests" in p.relative_to(root).parts:
            files.append(p)
    return files[:500]


def test_call_seeds(root: Path, func_names: set[str]) -> dict[str, list[tuple[list[Any], dict[str, Any]]]]:
    """Literal (args, kwargs) of calls to the named functions found in test files."""
    out: dict[str, list[tuple[list[Any], dict[str, Any]]]] = {}
    for path in _test_files(root):
        try:
            tree = ast.parse(path.read_text(errors="ignore"))
        except (SyntaxError, OSError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
            if name not in func_names:
                continue
            try:
                args = [ast.literal_eval(a) for a in node.args]
                kwargs = {k.arg: ast.literal_eval(k.value) for k in node.keywords if k.arg}
            except (ValueError, SyntaxError, TypeError):
                continue
            seeds = out.setdefault(name, [])
            if (args, kwargs) not in seeds and len(seeds) < 50:
                seeds.append((args, kwargs))
    return out
