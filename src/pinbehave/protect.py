"""Protected files: the guard flags changes to the things that keep the guard running.

The easiest way for an agent to get past a check is to switch the check off: drop the hook, edit
the CI step, loosen pytest's config, add its own signing key, or edit the instructions that tell
it to run pinbehave. Changes to these files fail the guard until a human approves them:

    pinbehave approve file .github/workflows/ci.yml --reason "add Python 3.13 to the matrix"

Projects can protect more paths (for example security-sensitive code) in pyproject.toml:

    [tool.pinbehave]
    protected = ["src/app/auth/**", "deploy/**"]

The list of protected paths is read from the *base* commit, so a change can't unprotect itself.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

from .behavior import GitError, _git, resolve
from .report import ERROR, WARN, Finding, Report

# (pattern, level, why). Patterns use / separators; ** matches any number of directories.
DEFAULT_PROTECTED: list[tuple[str, str, str]] = [
    (".claude/settings.json", ERROR, "Claude Code hooks that run pinbehave"),
    (".claude/hooks/**", ERROR, "Claude Code hook scripts"),
    (".pre-commit-config.yaml", ERROR, "the pre-commit hook that runs pinbehave"),
    (".github/workflows/**", ERROR, "CI, which runs pinbehave and holds secrets"),
    (".gitlab-ci.yml", ERROR, "CI, which runs pinbehave and holds secrets"),
    ("CODEOWNERS", ERROR, "who must review protected changes"),
    (".github/CODEOWNERS", ERROR, "who must review protected changes"),
    ("docs/CODEOWNERS", ERROR, "who must review protected changes"),
    (".pinbehave/allowed_signers", ERROR, "keys trusted to approve changes"),
    ("pytest.ini", ERROR, "pytest configuration (what runs, what is ignored)"),
    ("tox.ini", WARN, "test runner configuration"),
    ("noxfile.py", WARN, "test runner configuration"),
    ("**/conftest.py", WARN, "pytest fixtures and helpers shared by tests"),
]
# pyproject.toml / setup.cfg sections that control pinbehave or the test run
PROTECTED_TABLES = (("tool", "pinbehave"), ("tool", "pytest"), ("project", "entry-points", "pytest11"))
PROTECTED_CFG_SECTIONS = ("tool:pytest", "pinbehave", "options.entry_points")
INSTRUCTION_FILES = ("AGENTS.md", "CLAUDE.md")
BLOCK_START, BLOCK_END = "<!-- pinbehave:start -->", "<!-- pinbehave:end -->"


def _glob_re(pattern: str) -> re.Pattern[str]:
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out + r"\Z")


def _show(root: Path, base: str, path: str) -> str | None:
    try:
        return _git(root, "show", f"{base}:{path}")
    except GitError:
        return None


def _read(root: Path, path: str) -> str | None:
    p = root / path
    try:
        return p.read_text() if p.is_file() else None
    except (OSError, UnicodeDecodeError):
        return None


def _base_settings(root: Path, base: str) -> dict[str, Any]:
    text = _show(root, base, "pyproject.toml")
    try:
        data = tomllib.loads(text).get("tool", {}).get("pinbehave", {}) if text else {}
    except tomllib.TOMLDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _base_project_name(root: Path, base: str) -> str | None:
    text = _show(root, base, "pyproject.toml")
    try:
        name = tomllib.loads(text).get("project", {}).get("name") if text else None
    except tomllib.TOMLDecodeError:
        return None
    return name if isinstance(name, str) else None


def _self_pattern(root: Path) -> str | None:
    """The running pinbehave's own source, if it lives inside this repository (vendored or editable)."""
    here = Path(__file__).resolve().parent
    try:
        return here.relative_to(root.resolve()).as_posix() + "/**"
    except ValueError:
        return None


def protected_patterns(root: Path, base: str) -> list[tuple[str, str, str]]:
    """Defaults plus `[tool.pinbehave] protected`, both as of the base commit."""
    pats = list(DEFAULT_PROTECTED)
    settings = _base_settings(root, base)
    extra = settings.get("protected", [])
    if isinstance(extra, list):
        pats += [(str(p), ERROR, "protected in [tool.pinbehave]") for p in extra if isinstance(p, str)]
    locked = settings.get("locked_dir", "specs/locked")
    if isinstance(locked, str) and locked.strip("/"):
        pats.append((locked.strip("/") + "/**", ERROR, "human-approved locked examples"))
    own = _self_pattern(root)
    developing_pinbehave = _base_project_name(root, base) == "pinbehave"  # this repository itself
    if own and not developing_pinbehave and settings.get("protect_self", True) is not False:
        pats.append((own, ERROR, "the pinbehave code that is running these checks"))
    return pats


def is_protected(root: Path, rel: str, base: str = "HEAD") -> tuple[str, str] | None:
    """(level, why) if `rel` is protected. Used by the pre-edit hook, which blocks errors outright."""
    rel = Path(rel).as_posix()
    try:
        base = resolve(root, base)
        pats = protected_patterns(root, base)
    except GitError:
        pats = list(DEFAULT_PROTECTED)
    for pat, level, why in pats:
        if _glob_re(pat).match(rel):
            return level, why
    return None


def changed_files(root: Path, base: str) -> list[tuple[str, str]]:
    """(status, path) for every file changed since base, untracked files included."""
    out: list[tuple[str, str]] = []
    for line in _git(root, "diff", "--name-status", "--no-renames", base).splitlines():
        status, _, path = line.partition("\t")
        if path:
            out.append((status[:1], path))
    for path in _git(root, "ls-files", "--others", "--exclude-standard").splitlines():
        if path:
            out.append(("A", path))
    return out


def _tables(text: str | None, keys: tuple[str, ...]) -> Any:
    if not text:
        return None
    try:
        node: Any = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return "<unparseable>"
    for k in keys:
        node = node.get(k) if isinstance(node, dict) else None
    return node


def _cfg_sections(text: str | None) -> dict[str, dict[str, str]]:
    import configparser
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read_string(text or "")
    except configparser.Error:
        return {"<unparseable>": {}}
    return {s: dict(cp[s]) for s in cp.sections() if s in PROTECTED_CFG_SECTIONS}


def _pytest_hooks(text: str | None) -> dict[str, str]:
    """Everything in a conftest.py that can change which tests run or how: pytest_* hook functions,
    hooks or `pytest_plugins` assigned by name, and autouse fixtures. Name -> AST dump."""
    import ast
    try:
        tree = ast.parse(text or "")
    except SyntaxError:
        return {"<unparseable>": ""}
    out: dict[str, str] = {}
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if n.name.startswith("pytest_"):
                out[n.name] = ast.dump(n)
            elif any(isinstance(d, ast.Call) and any(k.arg == "autouse" and isinstance(k.value, ast.Constant)
                                                      and k.value.value for k in d.keywords)
                     for d in n.decorator_list):
                out[f"autouse fixture {n.name}"] = ast.dump(n)
        elif isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                if isinstance(t, ast.Name) and t.id.startswith("pytest_"):
                    out[t.id] = ast.dump(n.value)
    return out


def _block(text: str | None) -> str | None:
    if not text or BLOCK_START not in text:
        return None
    return text.split(BLOCK_START, 1)[1].split(BLOCK_END, 1)[0].strip()


def protect(root: Path, base: str = "HEAD") -> Report:
    from . import approvals
    report = Report(label="files checked")
    try:
        base_sha = resolve(root, base)
        changes = changed_files(root, base_sha)
    except GitError as e:
        report.findings.append(Finding(WARN, "<protect>", "setup",
                                       f"protected-file check skipped: {str(e).splitlines()[-1]}"))
        return report
    pats = [(_glob_re(p), level, why) for p, level, why in protected_patterns(root, base_sha)]
    approved = approvals.load(root, base_sha)
    report.specs_checked = len(changes)

    def flag(path: str, level: str, msg: str) -> None:
        reason = approved.get("file", path)
        if reason is not None:
            report.findings.append(Finding(WARN, path, "protected", f"{msg} (approved: {reason})"))
            return
        report.findings.append(Finding(
            level, path, "protected", msg,
            hint=("this file controls how changes are checked, so an agent must not change it on its own. "
                  "Undo the change, or explain why it is needed and ask a human to run "
                  f"`pinbehave approve file {path} --reason \"...\"`")))

    for status, path in changes:
        verb = {"A": "added", "D": "deleted"}.get(status, "changed")
        match = next(((level, why) for rx, level, why in pats if rx.match(path)), None)
        name = Path(path).name
        if name == "conftest.py":
            old_h, new_h = _pytest_hooks(_show(root, base_sha, path)), _pytest_hooks(_read(root, path))
            hooks = sorted(h for h in set(old_h) | set(new_h) if old_h.get(h) != new_h.get(h))
            if hooks:  # hooks can deselect, skip or rewrite tests without touching a test file
                flag(path, ERROR, f"pytest hook, plugin or autouse fixture added, changed or removed in {path}: "
                                  f"{', '.join(hooks)}")
                continue
        if match:
            flag(path, match[0], f"protected file {verb}: {match[1]}")
            continue
        if path == "pyproject.toml":
            old, new = _show(root, base_sha, path), _read(root, path)
            changed = [".".join(t) for t in PROTECTED_TABLES if _tables(old, t) != _tables(new, t)]
            if changed:
                flag(path, ERROR, f"pyproject.toml: [{'], ['.join(changed)}] changed (controls pinbehave or the "
                                  "test run)")
        elif path == "setup.cfg":
            if _cfg_sections(_show(root, base_sha, path)) != _cfg_sections(_read(root, path)):
                flag(path, ERROR, "setup.cfg: test or pinbehave settings changed")
        elif name in INSTRUCTION_FILES:
            if _block(_show(root, base_sha, path)) != _block(_read(root, path)):
                flag(path, ERROR, f"{name}: the pinbehave instructions block changed or was removed")
    return report
