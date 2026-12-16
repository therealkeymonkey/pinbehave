"""Command line: pinbehave guard | diff | tamper | approve | check | audit | lock | init | hook."""

from __future__ import annotations

import argparse
import getpass
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import config, lockfile, registry, runner
from .contracts import set_runtime_checks
from .examples import run_cases
from .report import ERROR, Finding, Report, jsonable


def cmd_diff(args: argparse.Namespace) -> int:
    from . import behavior
    root = config.find_root()
    if args.accept:
        if not args.reason:
            print("--accept needs --reason explaining why the behaviour change is intended", file=sys.stderr)
            return 2
        return _approve(root, "behavior", args.accept, args.reason, args.base)
    res = behavior.diff(root, args.base, n=args.examples, paths=args.paths or None)
    _print_report(res.report, args.json)
    if res.skipped and not args.json:
        print("not compared: " + "; ".join(f"{k} ({v})" for k, v in sorted(res.skipped.items())))
    return res.report.exit_code(strict=args.strict)


def cmd_tamper(args: argparse.Namespace) -> int:
    from . import tamper
    root = config.find_root()
    if args.accept:
        if not args.reason:
            print("--accept needs --reason", file=sys.stderr)
            return 2
        return _approve(root, "test", args.accept, args.reason, args.base)
    report = tamper.tamper(root, args.base)
    _print_report(report, args.json)
    return report.exit_code(strict=args.strict)


HUMAN_ONLY_MESSAGE = ("Approving this must be done by a human in an interactive terminal. If you are an AI agent: "
                      "undo the change, or explain why it is needed and ask the user to approve it.")


def _approve(root: Path, kind: str, name: str, reason: str, base: str, key: str | None = None,
             signer: str | None = None) -> int:
    from . import approvals, behavior
    try:
        sha = behavior.resolve(root, base)
    except behavior.GitError as e:
        print(f"no git base {base!r}: {e}", file=sys.stderr)
        return 2
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if not interactive and (kind in approvals.HUMAN_ONLY or approvals.base_signers(root, sha) is not None):
        print(HUMAN_ONLY_MESSAGE, file=sys.stderr)
        return 2
    try:
        path = approvals.record(root, sha, name, reason, kind=kind, key=key, signer=signer)
    except approvals.ApprovalError as e:
        print(str(e), file=sys.stderr)
        return 2
    entry = json.loads(path.read_text())["accepted"][f"{kind}:{name}"]
    signed = f", signed by {entry['signer']}" if entry.get("signature") else ""
    print(f"approved {kind} change {name}{signed} (recorded in {path.relative_to(root)} for review)")
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    if not args.reason:
        print("--reason is required: say why the change is intended", file=sys.stderr)
        return 2
    return _approve(config.find_root(), args.kind, args.name, args.reason, args.base, args.key, args.signer)


def cmd_approvals(args: argparse.Namespace) -> int:
    from . import approvals, behavior
    root = config.find_root()
    try:
        sha = behavior.resolve(root, args.base)
    except behavior.GitError as e:
        print(f"no git base {args.base!r}: {e}", file=sys.stderr)
        return 2
    a = approvals.load(root, sha)
    print(f"approvals against {sha[:12]} ({'signatures required' if a.signing_required else 'unsigned allowed'}):")
    for (kind, name), reason in sorted(a.trusted.items()):
        print(f"  ok       {kind} {name}: {reason}")
    for f in a.problems:
        print(f"  ignored  {f.spec}: {f.message}")
    if not a.trusted and not a.problems:
        print("  none")
    return 0  # ignored approvals are warnings; the guard reports them


def cmd_signers(args: argparse.Namespace) -> int:
    from . import approvals
    root = config.find_root()
    identity = args.identity or approvals._git_config(root, "user.email")
    if not identity:
        print("pass --identity (usually your email)", file=sys.stderr)
        return 2
    try:
        path = approvals.add_signer(root, args.public_key, identity)
    except (approvals.ApprovalError, OSError) as e:
        print(str(e), file=sys.stderr)
        return 2
    print(f"added {identity} to {path.relative_to(root)}. Commit it through a reviewed pull request: it takes "
          "effect once it is in the base commit.")
    return 0


def guard_report(base: str = "HEAD", examples: int = 100, cfg: config.Config | None = None,
                 timeout: int = 300) -> Report:
    """diff + tamper + capabilities + protected files + spec changes + spec checks, as one report."""
    from . import approvals, behavior, capabilities, protect, specdiff, tamper
    cfg = cfg or config.load()
    root = cfg.root
    try:
        base = behavior.resolve(root, base)  # pin once, so every check compares against the same commit
    except behavior.GitError as e:
        # fail closed: without a base nothing can be compared. Passing is only for a repository with no
        # commits yet, or a project that isn't in git at all (specs only; each check says it was skipped).
        def git_ok(*a: str) -> bool:
            try:
                behavior._git(root, *a)
                return True
            except behavior.GitError:
                return False
        if git_ok("rev-parse", "--git-dir") and (git_ok("rev-parse", "--verify", "HEAD") or base != "HEAD"):
            report = Report(label="specs")
            report.findings.append(Finding(
                ERROR, "<guard>", "setup", f"git base {base!r} not found, so no change could be compared "
                                           f"({str(e).splitlines()[-1]})",
                hint="fetch the base (in CI, use `fetch-depth: 0`) or pass an existing commit with --base"))
            return report
    sd = specdiff.specdiff(root, base)
    p = protect.protect(root, base)
    c = capabilities.capabilities(root, base)
    t = tamper.tamper(root, base)
    d = behavior.diff(root, base, n=examples, timeout=timeout)
    specs = runner.run(cfg)
    spec_findings = [f for f in specs.findings if not f.message.startswith("no @spec functions found")]
    try:
        loaded = approvals.load(root, base)
        notice = approvals.unsigned_notice(loaded)
        approval_problems = loaded.problems + ([notice] if notice else [])
    except behavior.GitError:
        approval_problems = []
    report = Report(label="specs")
    report.findings = [*p.findings, *sd.findings, *c.findings, *t.findings, *d.report.findings, *approval_problems,
                       *spec_findings]
    report.specs_checked = specs.specs_checked
    report.extra = {"functions_compared": d.report.specs_checked, "test_files_compared": t.specs_checked,
                    "files_checked": p.specs_checked, "modules_scanned": c.specs_checked,
                    "spec_modules_checked": sd.specs_checked}
    return report


def cmd_guard(args: argparse.Namespace) -> int:
    set_runtime_checks(False)
    report = guard_report(args.base, args.examples)
    _print_report(report, args.json)
    return report.exit_code(strict=args.strict)


def _print_report(report: Report, as_json: bool) -> None:
    print(report.to_json() if as_json else report.to_text())


def cmd_check(args: argparse.Namespace) -> int:
    cfg = config.load()
    if args.max_examples:
        cfg.max_examples = args.max_examples
    report = runner.run(cfg, args.targets or None, spec_ids=args.spec, run_audit=not args.no_audit)
    _print_report(report, args.json)
    return report.exit_code(strict=args.strict)


def cmd_audit(args: argparse.Namespace) -> int:
    cfg = config.load()
    report = Report()
    report.findings += runner.import_targets(cfg, args.targets or runner.default_targets(cfg))
    entries = [e for e in registry.all_specs() if not args.spec or e.id in args.spec]
    for e in entries:
        report.findings += runner.audit_findings(e, cfg)
    report.specs_checked = len(entries)
    _print_report(report, args.json)
    return report.exit_code(strict=args.strict)


def _approver(explicit: str | None) -> str:
    if explicit:
        return explicit
    try:
        name = subprocess.run(["git", "config", "user.name"], capture_output=True, text=True,
                              timeout=5).stdout.strip()
        if name:
            return name
    except (OSError, subprocess.SubprocessError):
        pass
    return getpass.getuser()


def cmd_lock(args: argparse.Namespace) -> int:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("pinbehave lock must be run by a human in an interactive terminal. "
              "If you are an AI agent: stop and ask the user to review and lock these examples.",
              file=sys.stderr)
        return 2
    cfg = config.load()
    path = lockfile.path_for(cfg.locked_path, args.spec_id)
    if not path.exists():
        print(f"no examples file at {path}; write a draft first", file=sys.stderr)
        return 2
    lf = lockfile.load(path)
    if lf.spec != args.spec_id:
        print(f"{path} is for spec {lf.spec!r}", file=sys.stderr)
        return 2

    problems = runner.import_targets(cfg, args.targets or runner.default_targets(cfg))
    entry = None
    try:
        entry = registry.get(args.spec_id)
    except KeyError:
        pass
    print(f"\n{args.spec_id}" + (f": {entry.intent}" if entry else " (spec not found in code)"))
    for p in problems:
        print(f"  warning: {p.message}")
    if lf.status == lockfile.LOCKED:
        print(f"  currently locked by {lf.approved_by} at {lf.approved_at}")
    elif lf.status == lockfile.TAMPERED:
        print(f"  WARNING: this file changed after {lf.approved_by} approved it. Review every case.")
    print()

    results = run_cases(entry.fn, lf.cases) if entry else None
    for i, case in enumerate(lf.cases):
        inp = case.get("args", [])
        kw = case.get("kwargs")
        call = ", ".join([*(repr(a) for a in inp), *(f"{k}={v!r}" for k, v in (kw or {}).items())])
        want = f"raises {case['raises']}" if "raises" in case else repr(case["expected"])
        line = f"  [{i}] f({call}) -> {want}"
        if results:
            r = results[i]
            now = r.error if r.error else repr(jsonable(r.got))
            line += f"    current code: {now} {'ok' if r.passed else 'DIFFERS'}"
        print(line)
        if case.get("note"):
            print(f"       note: {case['note']}")
    print()
    who = _approver(args.as_)
    answer = input(f"Approve these {len(lf.cases)} cases as {who}? Type the spec id to confirm: ").strip()
    if answer != args.spec_id:
        print("not approved")
        return 1
    lockfile.approve(lf, who)
    print(f"locked {path}")
    # locked files are protected; record the approval this command just gave, so the guard accepts it
    from . import approvals, behavior
    try:
        root = config.find_root()
        rel = path.resolve().relative_to(root.resolve()).as_posix()
        approvals.record(root, behavior.resolve(root, "HEAD"), rel, f"locked by {who}", kind="file")
    except (behavior.GitError, ValueError):
        pass  # not in a git repository (or not under it): nothing to approve against
    except approvals.ApprovalError as e:
        print(f"note: the lock is saved, but recording its approval failed: {e}\n"
              f"run `pinbehave approve file {path} --reason \"...\"` with your signing key", file=sys.stderr)
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    from . import init
    for line in init.run(Path.cwd(), claude_md=not args.no_claude_md, agents_md=not args.no_agents_md,
                         claude_code=args.claude_code, precommit=args.precommit, ci=args.ci):
        print(line)
    return 0


def _hook_input() -> dict[str, Any]:
    try:
        return json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        return {}


def _edited_path(data: dict[str, Any]) -> Path | None:
    ti = data.get("tool_input") or {}
    p = ti.get("file_path") or ti.get("notebook_path") or ti.get("path")
    return Path(p) if p else None


HOOK_DIFF_TIMEOUT = 45  # seconds per module in the post-edit hook, well inside the hook's own timeout

# Shell commands an agent must not run: they approve, lock or re-sign on a human's behalf, or rewrite
# files the guard protects. A determined agent can get around this (it's string matching); pre-commit
# and CI are the backstop. It stops the easy and accidental cases.
RISKY_COMMANDS = (
    (r"\bpinbehave\s+(approve|lock|signers)\b", "approving, locking and managing signing keys is for a human"),
    (r"\b(tamper|diff)\b[^|;&]*--accept\b.*\btests?/", "approving test changes is for a human"),
    (r"lockfile\.approve|approvals\.record|add_signer", "approving or locking from code is for a human"),
    (r"\bscript\s+-\w*q", "faking a terminal to pass an approval prompt is not allowed"),
    (r"--no-verify\b", "skipping the pre-commit checks is not allowed"),
)
WRITE_WORDS = r"(>|\btee\b|\bsed\s+-i|\bperl\s+-[a-z]*i|\bmv\b|\bcp\b|\brm\b|\bln\b|\btruncate\b|\bchmod\b|" \
              r"\bpython[0-9.]*\b|\bgit\s+(checkout|restore|rm|mv)\b|open\()"


def _risky_command(command: str, cfg: config.Config) -> str | None:
    import re as _re

    from . import protect
    for pattern, why in RISKY_COMMANDS:
        if _re.search(pattern, command):
            return why
    if not _re.search(WRITE_WORDS, command):
        return None
    paths = [".pinbehave/", str(Path(cfg.locked_dir).as_posix()).rstrip("/") + "/", *protect.INSTRUCTION_FILES]
    paths += [p.replace("**/", "").replace("/**", "/") for p, level, _ in protect.DEFAULT_PROTECTED if level == "error"]
    hit = next((p for p in paths if p and p in command), None)
    return f"this command may change {hit}, which the guard protects" if hit else None


def _changes_instruction_block(target: Path, data: dict[str, Any]) -> bool:
    """Would this Edit/Write/MultiEdit change the pinbehave block of AGENTS.md or CLAUDE.md?"""
    from . import protect
    try:
        current = target.read_text() if target.exists() else ""
    except OSError:
        return False
    ti = data.get("tool_input") or {}
    if "content" in ti:
        proposed = str(ti["content"])
    else:
        proposed = current
        for e in ti.get("edits") or [ti]:
            old, new = str(e.get("old_string", "")), str(e.get("new_string", ""))
            if old:
                proposed = proposed.replace(old, new) if e.get("replace_all") else proposed.replace(old, new, 1)
    return protect._block(current) != protect._block(proposed)


def cmd_hook(args: argparse.Namespace) -> int:
    """Claude Code hooks. Exit code 2 sends stderr back to the model
    (and, for pre-edit, blocks the tool call)."""
    data = _hook_input()
    cfg = config.load(Path(data["cwd"]) if data.get("cwd") else None)
    path = _edited_path(data)

    if args.event == "pre-edit":
        if path is None:
            return 0
        target = (cfg.root / path).resolve() if not path.is_absolute() else path.resolve()
        locked = cfg.locked_path.resolve()
        if target == locked or locked in target.parents:
            print(f"Blocked: {path} holds human-approved examples and must not be edited by an agent. "
                  "If a case looks wrong, explain why and ask the user to fix it and run "
                  "`pinbehave lock`. To propose new cases, tell the user what to add.", file=sys.stderr)
            return 2
        from . import protect
        try:
            rel = target.relative_to(cfg.root.resolve()).as_posix()
        except ValueError:
            return 0
        hit = protect.is_protected(cfg.root, rel)
        if rel.startswith(".pinbehave/"):
            hit = ("error", "approvals and trusted keys")
        if hit and hit[0] == "error":
            print(f"Blocked: {rel} is protected ({hit[1]}). An agent must not change it on its own. Explain what "
                  "you want to change and why, and ask the user to make the change.", file=sys.stderr)
            return 2
        if Path(rel).name in protect.INSTRUCTION_FILES and _changes_instruction_block(target, data):
            print(f"Blocked: this edit changes the pinbehave section of {rel}, which tells agents how their work "
                  "is checked. Leave that section as it is and ask the user if it needs to change.", file=sys.stderr)
            return 2
        return 0

    if args.event == "pre-bash":
        command = str((data.get("tool_input") or {}).get("command", ""))
        why = _risky_command(command, cfg)
        if why:
            print(f"Blocked: {why}. Explain what you need and ask the user to do it.", file=sys.stderr)
            return 2
        return 0

    # post-edit: Python files, and the non-Python files the guard protects
    if path is not None and path.suffix != ".py":
        from . import protect
        target = (cfg.root / path).resolve() if not path.is_absolute() else path.resolve()
        try:
            rel = target.relative_to(cfg.root.resolve()).as_posix()
        except ValueError:
            return 0
        if not (protect.is_protected(cfg.root, rel) or Path(rel).name in (*protect.INSTRUCTION_FILES,
                                                                          "pyproject.toml", "setup.cfg")):
            return 0
    set_runtime_checks(False)
    report = guard_report(cfg=cfg, timeout=HOOK_DIFF_TIMEOUT)
    if report.errors or (report.warnings and not args.errors_only):
        print("pinbehave found problems after this edit. Fix them before moving on:\n" + report.to_json(),
              file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pinbehave", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="fuzz contracts, run locked examples, audit property strength")
    c.add_argument("targets", nargs="*", help="modules or paths to import (default: [tool.pinbehave] modules)")
    c.add_argument("--spec", action="append", help="only check this spec id (repeatable)")
    c.add_argument("--json", action="store_true", help="compact JSON report for tools and models")
    c.add_argument("--no-audit", action="store_true", help="skip the degenerate-implementation audit")
    c.add_argument("--strict", action="store_true", help="exit 1 on warnings too (default: only errors fail)")
    c.add_argument("--max-examples", type=int, help="inputs to try per spec")
    c.set_defaults(func=cmd_check)

    d = sub.add_parser("diff", help="compare changed functions' behaviour against a git base (no specs needed)")
    d.add_argument("paths", nargs="*", help="only these changed files")
    d.add_argument("--base", default="HEAD", help="git ref to compare against (default HEAD)")
    d.add_argument("--examples", type=int, default=100, help="generated inputs per function")
    d.add_argument("--json", action="store_true")
    d.add_argument("--strict", action="store_true")
    d.add_argument("--accept", metavar="MODULE.FUNC", help="record an intended behaviour change")
    d.add_argument("--reason", help="why the change is intended (required with --accept)")
    d.set_defaults(func=cmd_diff)

    tp = sub.add_parser("tamper", help="flag changes that weaken tests, compared with a git base")
    tp.add_argument("--base", default="HEAD")
    tp.add_argument("--json", action="store_true")
    tp.add_argument("--strict", action="store_true")
    tp.add_argument("--accept", metavar="FILE[::TEST]", help="(human only) approve a test change")
    tp.add_argument("--reason")
    tp.set_defaults(func=cmd_tamper)

    g = sub.add_parser("guard", help="run every check together: behaviour diff, test tampering, new capabilities, "
                                     "protected files, specs (use this in hooks and CI)")
    g.add_argument("--base", default="HEAD")
    g.add_argument("--examples", type=int, default=100)
    g.add_argument("--json", action="store_true")
    g.add_argument("--strict", action="store_true")
    g.set_defaults(func=cmd_guard)

    ap = sub.add_parser("approve", help="approve a flagged change (signed when the repo requires it)")
    ap.add_argument("kind", choices=["behavior", "test", "capability", "file"])
    ap.add_argument("name", help="the finding's name, e.g. app.pricing.total, tests/test_x.py::test_y, "
                                 "app.client:fetch:network, .github/workflows/ci.yml")
    ap.add_argument("--reason", help="why the change is intended (required)")
    ap.add_argument("--base", default="HEAD")
    ap.add_argument("--key", help="SSH private key to sign with (default: $PINBEHAVE_SIGNING_KEY or git's "
                                  "user.signingkey when gpg.format=ssh)")
    ap.add_argument("--signer", help="identity listed in allowed_signers (default: git user.email)")
    ap.set_defaults(func=cmd_approve)

    al = sub.add_parser("approvals", help="list approvals and whether each one is trusted")
    al.add_argument("--base", default="HEAD")
    al.set_defaults(func=cmd_approvals)

    sg = sub.add_parser("signers", help="manage keys trusted to sign approvals")
    sg_sub = sg.add_subparsers(dest="signers_cmd", required=True)
    sa = sg_sub.add_parser("add", help="add an SSH public key to .pinbehave/allowed_signers")
    sa.add_argument("public_key", help="path to a .pub file, or the key text")
    sa.add_argument("--identity", help="who the key belongs to (default: git user.email)")
    sa.set_defaults(func=cmd_signers)

    a = sub.add_parser("audit", help="only run the degenerate-implementation audit")
    a.add_argument("targets", nargs="*")
    a.add_argument("--spec", action="append")
    a.add_argument("--json", action="store_true")
    a.add_argument("--strict", action="store_true")
    a.set_defaults(func=cmd_audit)

    lk = sub.add_parser("lock", help="(human only) review and approve a spec's example cases")
    lk.add_argument("spec_id")
    lk.add_argument("targets", nargs="*")
    lk.add_argument("--as", dest="as_", help="approver name (default: git user.name)")
    lk.set_defaults(func=cmd_lock)

    i = sub.add_parser("init", help="set up config, agent instructions and hooks in this project")
    i.add_argument("--claude-code", action="store_true", help="add Claude Code hooks to .claude/settings.json")
    i.add_argument("--precommit", action="store_true", help="add a pre-commit hook")
    i.add_argument("--ci", action="store_true", help="add a GitHub Actions workflow")
    i.add_argument("--no-claude-md", action="store_true")
    i.add_argument("--no-agents-md", action="store_true")
    i.set_defaults(func=cmd_init)

    h = sub.add_parser("hook", help="entry point for Claude Code hooks (reads hook JSON on stdin)")
    h.add_argument("event", choices=["pre-edit", "post-edit", "pre-bash"])
    h.add_argument("--errors-only", action="store_true", help="post-edit: ignore warnings")
    h.set_defaults(func=cmd_hook)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
