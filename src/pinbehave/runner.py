"""Run every check for the registered specs and build a report."""

from __future__ import annotations

import importlib
import sys
import traceback
from pathlib import Path
from typing import Any, Iterable

from . import lockfile, registry
from .config import Config
from .contracts import ContractSignatureError, set_runtime_checks
from .degenerate import audit
from .examples import run_cases
from .fuzz import InputGenerationError, find_counterexample
from .report import ERROR, WARN, Finding, Report
from .registry import SpecEntry

SKIP_DIRS = {"tests", "test", "venv", ".venv", "build", "dist", "node_modules", "__pycache__", "site-packages"}


# ------------------------------------------------------------ discovery

def _module_name(file: Path, root: Path) -> str:
    rel = file.resolve().relative_to(root.resolve())
    parts = list(rel.with_suffix("").parts)
    if parts and parts[0] == "src":
        src = str(root / "src")
        if src not in sys.path:
            sys.path.insert(0, src)
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _py_files(path: Path) -> Iterable[Path]:
    if path.is_file():
        yield path
        return
    for f in sorted(path.rglob("*.py")):
        rel_parts = f.relative_to(path).parts
        if any(p in SKIP_DIRS or p.startswith(".") for p in rel_parts[:-1]):
            continue
        name = f.name
        if name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py":
            continue
        yield f


def default_targets(cfg: Config) -> list[str]:
    """[tool.pinbehave] modules, or the whole project when that list is empty."""
    return list(cfg.modules) or [str(cfg.root)]


def import_targets(cfg: Config, targets: Iterable[str]) -> list[Finding]:
    """Import modules (dotted names) or .py files/directories so their specs register.
    Files are only imported if they mention pinbehave, to avoid running scripts."""
    root = str(cfg.root)
    if root not in sys.path:
        sys.path.insert(0, root)
    problems: list[Finding] = []
    for t in targets:
        p = Path(t)
        if not p.is_absolute():
            p = Path.cwd() / p
        if p.exists():
            names = []
            for f in _py_files(p):
                try:
                    text = f.read_text(errors="ignore")
                except OSError:
                    continue
                if "pinbehave" in text or "@spec(" in text:
                    names.append(_module_name(f, cfg.root))
        else:
            names = [t]
        for name in names:
            try:
                importlib.import_module(name)
            except Exception as e:
                problems.append(Finding(ERROR, "<import>", "setup", f"could not import {name}: "
                                        f"{type(e).__name__}: {e}",
                                        hint=traceback.format_exc(limit=3).strip().splitlines()[-1]))
    return problems


# ------------------------------------------------------------ checks

def fuzz_findings(entry: SpecEntry, max_examples: int) -> list[Finding]:
    try:
        v = find_counterexample(entry, max_examples=max_examples)
    except (InputGenerationError, ContractSignatureError) as e:
        return [Finding(ERROR, entry.id, "setup", str(e), location=entry.location)]
    if v is None:
        return []
    if v.kind == "flaky":
        return [Finding(ERROR, entry.id, "flaky", v.error or "non-reproducible failure", location=entry.location)]
    f = Finding(ERROR, entry.id, v.kind, "", shrunk=True, location=entry.location)
    f.with_values(input=v.args)
    if v.kind == "exception":
        allowed = ", ".join(e.__name__ for e in entry.raises) or "none declared"
        f.message = f"raised {v.error} on an input that satisfies @requires"
        f.hint = (f"either fix the code, tighten @requires, or declare the exception with "
                  f"@spec(raises=...) (allowed now: {allowed})")
    elif v.kind == "ensures":
        f.message = f"@ensures failed: {v.contract.source}"
        f.with_values(got=v.result)
    else:
        f.message = f"@prop failed: {v.contract.source}"
        f.with_values(got=v.result)
    return [f]


def example_findings(entry: SpecEntry, cfg: Config) -> list[Finding]:
    path = lockfile.path_for(cfg.locked_path, entry.id)
    rel = _rel(path, cfg.root)
    if not path.exists():
        if not entry.examples_required:
            return []
        return [Finding(ERROR, entry.id, "lock", f"no locked examples at {rel}",
                        hint=(f"write a draft there with a few input/expected cases and \"sha256\": null, "
                              f"then ask a human to review and run `pinbehave lock {entry.id}`"))]
    try:
        lf = lockfile.load(path)
    except lockfile.LockFileError as e:
        return [Finding(ERROR, entry.id, "lock", str(e))]
    if lf.spec != entry.id:
        return [Finding(ERROR, entry.id, "lock", f"{rel} is for spec {lf.spec!r}, not {entry.id!r}")]

    status = lf.status
    if status == lockfile.TAMPERED:
        return [Finding(ERROR, entry.id, "lock",
                        f"{rel} changed after it was approved by {lf.approved_by}; its cases are not trusted",
                        hint=("do not edit locked examples. Restore the file (e.g. git checkout) or, if a "
                              "case is genuinely wrong, ask a human to fix it and re-run `pinbehave lock`"))]
    out: list[Finding] = []
    if status == lockfile.DRAFT:
        out.append(Finding(ERROR, entry.id, "lock", f"examples in {rel} are a draft awaiting human approval",
                           hint=f"ask a human to review the cases and run `pinbehave lock {entry.id}`"))
    for r in run_cases(entry.fn, lf.cases):
        if r.passed:
            continue
        case = r.case
        f = Finding(ERROR, entry.id, "example", f"example {r.index} failed", location=entry.location,
                    hint=case.get("note"))
        inp: Any = case.get("args", [])
        if case.get("kwargs"):
            inp = {"args": inp, "kwargs": case["kwargs"]}
        f.with_values(input=inp, expected=case.get("expected", f"raises {case.get('raises')}"))
        f.with_values(got=r.error if r.error else r.got)
        out.append(f)
    return out


def audit_findings(entry: SpecEntry, cfg: Config) -> list[Finding]:
    if not entry.checks:
        return [Finding(WARN, entry.id, "degenerate", "no @ensures or @prop: outputs are only checked by examples",
                        location=entry.location,
                        hint="add at least one property relating outputs to inputs")]
    cases = None
    path = lockfile.path_for(cfg.locked_path, entry.id)
    if path.exists():
        try:
            lf = lockfile.load(path)
            if lf.status != lockfile.TAMPERED:
                cases = lf.cases
        except lockfile.LockFileError:
            pass
    try:
        results = audit(entry, cases, max_examples=cfg.audit_examples)
    except (InputGenerationError, ContractSignatureError):
        return []  # already reported by the fuzz step
    out = []
    for r in results:
        if not r.passes_all_checks:
            continue
        if r.examples_passed is False:
            msg = (f"stand-in '{r.name}' satisfies every @ensures/@prop; only the locked examples rule it out")
        elif r.examples_passed is True:
            msg = (f"stand-in '{r.name}' satisfies every @ensures/@prop and every locked example: "
                   f"the spec does not rule out a trivial implementation")
        else:
            msg = f"stand-in '{r.name}' satisfies every @ensures/@prop: the properties are too weak"
        f = Finding(WARN, entry.id, "degenerate", msg, location=entry.location,
                    hint=(f"add a property that '{r.name}' would break, or list it in "
                          f"@spec(allow_degenerate=[...]) if it is genuinely correct"))
        f.with_values(got=r.satisfied)
        out.append(f)
    return out


def check_entry(entry: SpecEntry, cfg: Config, *, run_audit: bool = True) -> list[Finding]:
    findings = [*fuzz_findings(entry, cfg.max_examples), *example_findings(entry, cfg)]
    if run_audit:
        findings += audit_findings(entry, cfg)
    for f in findings:
        if f.location:
            path, _, line = f.location.rpartition(":")
            f.location = f"{_rel(Path(path), cfg.root)}:{line}"
    if findings:
        findings[0].intent = entry.intent  # once per spec keeps the report short
    return findings


def run(cfg: Config, targets: Iterable[str] | None = None, *, spec_ids: Iterable[str] | None = None,
        run_audit: bool = True) -> Report:
    set_runtime_checks(False)  # we evaluate contracts ourselves
    report = Report()
    targets = list(targets) if targets else default_targets(cfg)
    report.findings += import_targets(cfg, targets)
    wanted = set(spec_ids or [])
    entries = [e for e in registry.all_specs() if not wanted or e.id in wanted]
    if not entries and not wanted:
        report.findings.append(Finding(
            ERROR, "<project>", "setup", "no @spec functions found in "
            + ("the project" if targets == [str(cfg.root)] else ", ".join(targets)),
            hint=("add @spec to the functions with real logic, or list their modules under "
                  "[tool.pinbehave] modules in pyproject.toml")))
    for missing in sorted(wanted - {e.id for e in entries}):
        report.findings.append(Finding(ERROR, missing, "setup", "no spec registered with this id"))
    for entry in entries:
        report.findings += check_entry(entry, cfg, run_audit=run_audit)
    report.specs_checked = len(entries)
    return report


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)
