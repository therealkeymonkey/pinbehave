"""`pinbehave diff`: catch behaviour changes nobody asked for.

For every Python file changed since a git base (default HEAD), run the base version and the
current version of each public function on the same generated inputs and report where they
differ. No specs are needed. Inputs come from type hints (or the function's @spec strategies,
if it has one); functions without enough type information are skipped and listed.

Intended changes are accepted explicitly, so a human sees them in review:

    pinbehave approve behavior app.pricing.total --reason "invoices now round half-up"
"""

from __future__ import annotations

import ast
import json
import math
import os
import pickle
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .report import ERROR, WARN, Finding, Report
from .seeds import module_literals, test_call_seeds

ACCEPT_FILE = ".pinbehave/accepted.json"
ENV_ALLOW = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "PYTHONPATH", "PYTHONHASHSEED", "VIRTUAL_ENV",
             "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")


class GitError(RuntimeError):
    pass


def _git(root: Path, *args: str, binary: bool = False) -> Any:
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, timeout=60)
    if r.returncode != 0:
        raise GitError(r.stderr.decode(errors="replace").strip() or f"git {' '.join(args)} failed")
    return r.stdout if binary else r.stdout.decode()


def resolve(root: Path, base: str) -> str:
    return _git(root, "rev-parse", "--verify", f"{base}^{{commit}}").strip()


def is_test_file(path: str) -> bool:
    parts = Path(path).parts
    name = parts[-1]
    return (name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"
            or any(p in ("tests", "test") for p in parts[:-1]))


@dataclass
class Change:
    status: str  # "M" modified, "R" renamed (and maybe modified), "D" deleted
    old: str     # path in the base commit
    new: str     # path now ("" when deleted)


def changed_modules(root: Path, base: str) -> list[Change]:
    """Non-test .py files that were modified, renamed or deleted since base."""
    out = _git(root, "diff", "--name-status", "-M", base, "--", "*.py")
    changes = []
    for line in out.splitlines():
        parts = line.split("\t")
        status = parts[0][:1]
        if status == "M" and len(parts) == 2:
            ch = Change("M", parts[1], parts[1])
        elif status == "R" and len(parts) == 3:
            ch = Change("R", parts[1], parts[2])
        elif status == "D" and len(parts) == 2:
            ch = Change("D", parts[1], "")
        else:
            continue  # added files have nothing to regress
        if is_test_file(ch.old) or (ch.new and is_test_file(ch.new)):
            continue
        if ch.new and not (root / ch.new).exists():
            continue
        changes.append(ch)
    return changes


MAX_DEPENDENTS = 40


def _project_imports(src: str, module: str, package: bool = False) -> set[str]:
    """Absolute names of modules imported by `src` (for `from a import b`, both `a` and `a.b`)."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return set()
    parts = module.split(".") if module else []
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            source = node.module or ""
            if node.level:
                drop = node.level - (1 if package else 0)
                if drop > len(parts):
                    continue
                source = ".".join([*parts[:len(parts) - drop], *([node.module] if node.module else [])])
            if source:
                out.add(source)
                out.update(f"{source}.{a.name}" for a in node.names)
    return out


def _module_source(root: Path, module: str) -> str | None:
    rel = module.replace(".", "/")
    for cand in (f"{rel}.py", f"{rel}/__init__.py", f"src/{rel}.py", f"src/{rel}/__init__.py"):
        p = root / cand
        if p.is_file():
            try:
                return p.read_text(errors="ignore")
            except OSError:
                return None
    return None


def dependents(root: Path, changed: list[Change]) -> list[Change]:
    """Unchanged, tracked modules that import a changed one: a helper changed elsewhere can change them."""
    names = {module_name(c.new or c.old)[0] for c in changed}
    seen = {c.new for c in changed} | {c.old for c in changed}
    out: list[Change] = []
    for rel in _git(root, "ls-files", "--", "*.py").splitlines():
        if rel in seen or is_test_file(rel) or not (root / rel).is_file():
            continue
        src = (root / rel).read_text(errors="ignore")
        if _project_imports(src, module_name(rel)[0], rel.endswith("__init__.py")) & names:
            out.append(Change("U", rel, rel))
            if len(out) >= MAX_DEPENDENTS:
                break
    return out


def module_name(rel: str) -> tuple[str, str]:
    """('app.pricing', 'src') for src/app/pricing.py; second item is the import root under the tree."""
    parts = list(Path(rel).with_suffix("").parts)
    prefix = ""
    if parts and parts[0] == "src":
        prefix, parts = "src", parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts), prefix


def extract_tree(root: Path, base: str, dest: Path) -> None:
    data = _git(root, "archive", "--format=tar", base, binary=True)
    tar_path = dest.parent / "base.tar"
    tar_path.write_bytes(data)
    with tarfile.open(tar_path) as tar:
        tar.extractall(dest, filter="data")
    tar_path.unlink()


def _worker(req: dict[str, Any], tmp: Path, timeout: int) -> dict[str, Any]:
    req_path, resp_path = tmp / f"req-{req['op']}.json", tmp / f"resp-{req['op']}.json"
    req_path.write_text(json.dumps(req))
    # allowlist, not blocklist: code under test never sees tokens or secrets from the environment
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    env.update(HOME=str(tmp), TMPDIR=str(tmp), TEMP=str(tmp), TMP=str(tmp), PYTHONDONTWRITEBYTECODE="1",
               PINBEHAVE_RUNTIME="0")
    try:
        r = subprocess.run([sys.executable, "-m", "pinbehave._diff_worker", str(req_path), str(resp_path)],
                           cwd=tmp, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return {"functions": {}, "import_error": f"timed out after {timeout}s"}
    if not resp_path.exists():
        tail = (r.stderr or r.stdout).strip().splitlines()[-3:]
        return {"functions": {}, "import_error": "worker crashed: " + " | ".join(tail)}
    return json.loads(resp_path.read_text())


def _num(c: Any) -> float | str | None:
    if isinstance(c, bool):
        return None
    if isinstance(c, int):
        return float(c)
    if isinstance(c, dict) and set(c) == {"float"}:
        return c["float"]
    return None


def same(a: Any, b: Any) -> bool:
    """Compare canonical values, allowing float rounding and treating 0 and 0.0 as equal."""
    x, y = _num(a), _num(b)
    if x is not None and y is not None:
        if isinstance(x, str) or isinstance(y, str):
            return x == y
        return math.isclose(x, y, rel_tol=1e-9, abs_tol=1e-12)
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    return a == b


def show(c: Any) -> Any:
    """Readable form of a canonical value for reports."""
    if isinstance(c, list):
        return [show(x) for x in c]
    if isinstance(c, dict):
        if "float" in c:
            return c["float"] if not isinstance(c["float"], str) else c["float"]
        if "tuple" in c:
            return [show(x) for x in c["tuple"]]
        if "set" in c:
            return [show(x) for x in c["set"]]
        if "dict" in c:
            return {json.dumps(show(k)) if not isinstance(show(k), str) else show(k): show(v)
                    for k, v in c["dict"]}
        if "bigint" in c:
            return c["bigint"]
        if "bytes" in c:
            return f"bytes:{c['bytes']}"
        if "repr" in c:
            return c["repr"]
        if "fields" in c:
            return {"<obj>": c["obj"], **(show(c["fields"]) or {})}
    return c


def _outcome(r: dict[str, Any]) -> Any:
    if "ok" in r:
        if "mutated" in r:
            return {"returns": show(r["ok"]), "arguments_after_call": show(r["mutated"])}
        return show(r["ok"])
    if "raise" in r:
        return f"raises {r['raise']}"
    if "timeout" in r:
        return "timed out"
    return f"blocked: {r.get('blocked')}"


def _same_outcome(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if "ok" in a and "ok" in b:
        return same(a["ok"], b["ok"]) and same(a.get("mutated"), b.get("mutated"))
    return a == b


def _top_level_names(src: str) -> set[str]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return set()
    return {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _function_defs(src: str) -> dict[str, ast.AST]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return {}
    return {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def _calls(node: ast.AST) -> set[str]:
    return {c.func.id for c in ast.walk(node) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)}


def _call_text(inputs: Any) -> str:
    args = show(inputs)
    if isinstance(args, dict):
        return "(" + ", ".join(f"{k}={v!r}" for k, v in args.items()) + ")"
    return repr(args)


def _diverse(idx: list[int], inputs: list[Any]) -> list[int]:
    """Pick differing examples that look unlike each other (different shapes of input)."""
    picked: list[int] = []
    shapes: set[str] = set()
    for k in idx:
        shape = "".join("a" if c.isalpha() else "9" if c.isdigit() else c for c in json.dumps(inputs[k]))[:60]
        if shape not in shapes:
            shapes.add(shape)
            picked.append(k)
        if len(picked) == 3:
            break
    return picked or idx[:3]


# ------------------------------------------------------------------ accepted changes

def load_accepted(root: Path, base_sha: str, kind: str = "behavior") -> dict[str, str]:
    """Trusted approvals of one kind (name -> reason). See approvals.py for signing and staleness rules."""
    from . import approvals
    return approvals.load(root, base_sha).of_kind(kind)


def accept(root: Path, base_sha: str, name: str, reason: str, *, kind: str | None = None,
           key: str | None = None, signer: str | None = None) -> Path:
    """Record an approval. Kept for compatibility; see approvals.record."""
    from . import approvals
    return approvals.record(root, base_sha, name, reason, kind=kind, key=key, signer=signer)


def _event_category(blocked: str) -> str:
    if blocked.startswith("write to"):
        return "file write"
    if blocked.startswith(("os.remove", "os.rmdir", "shutil.rmtree", "os.truncate")):
        return "file deletion"
    if blocked.startswith("socket"):
        return "network"
    if blocked.startswith(("subprocess", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "pty")):
        return "process"
    if blocked.startswith("sys.addaudithook"):
        return "audit hook"
    return "file system"


def _runtime_capability(mod: str, name: str, blocked: str, accepted: dict[str, str]) -> Finding:
    """The current version attempted a side effect (in the sandbox) that the base version never did."""
    cat = _event_category(blocked)
    approval = f"{mod}:{name}:{cat}"
    msg = f"at runtime, {name} now attempts {blocked}, which the base version never did ({cat})"
    if approval in accepted:
        return Finding(WARN, approval, "capability", f"{msg} (approved: {accepted[approval]})")
    return Finding(ERROR, approval, "capability", msg,
                   hint=("if the task didn't ask for this, remove it. If it is needed, say why and ask a human to run "
                         f"`pinbehave approve capability {approval} --reason \"...\"`"))


# ------------------------------------------------------------------ main entry

@dataclass
class DiffResult:
    report: Report = field(default_factory=Report)
    compared: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)


def diff(root: Path, base: str = "HEAD", *, n: int = 100, paths: list[str] | None = None,
         timeout: int = 300) -> DiffResult:
    """`base` may be any git ref; pass a resolved commit SHA to pin it (as `guard` does)."""
    res = DiffResult()
    res.report.label = "functions compared"
    try:
        base_sha = resolve(root, base)
    except GitError as e:
        res.report.findings.append(Finding(WARN, "<diff>", "setup",
                                           f"behaviour diff skipped: no git base {base!r} ({e.args[0].splitlines()[-1]})"))
        return res
    try:
        files = changed_modules(root, base_sha)
    except GitError as e:
        res.report.findings.append(Finding(ERROR, "<diff>", "setup", f"git: {e}"))
        return res
    if paths:
        wanted = {str(Path(p)) for p in paths}
        files = [f for f in files if f.new in wanted or f.old in wanted]
    accepted = load_accepted(root, base_sha)
    accepted_caps = load_accepted(root, base_sha, "capability")
    for ch in [f for f in files if f.status == "D"]:
        try:
            names = sorted(n_ for n_ in _top_level_names(_git(root, "show", f"{base_sha}:{ch.old}"))
                           if not n_.startswith("_"))
        except GitError:
            names = []
        if names:
            res.report.findings.append(Finding(
                WARN, module_name(ch.old)[0], "regression",
                f"module deleted; its public functions are gone ({', '.join(names)}); callers may break"))
    files = [f for f in files if f.status != "D"]
    if not files:
        return res
    try:
        files += dependents(root, files)
    except GitError:
        pass

    with tempfile.TemporaryDirectory(prefix="pinbehave-diff-") as t:
        tmp = Path(t)
        base_tree = tmp / "base"
        base_tree.mkdir()
        extract_tree(root, base_sha, base_tree)
        for ch in files:
            rel = ch.new
            mod, prefix = module_name(rel)
            old_mod, old_prefix = module_name(ch.old)
            work = tmp / f"{mod.replace('.', '_')}_{len(list(tmp.iterdir()))}"
            work.mkdir()
            cur_paths = [str(root / prefix) if prefix else str(root)]
            base_paths = [str(base_tree / old_prefix) if old_prefix else str(base_tree)]
            cur_src = (root / rel).read_text(errors="ignore")
            try:
                base_src = _git(root, "show", f"{base_sha}:{ch.old}")
            except GitError:
                base_src = ""
            if ch.status == "R":
                res.report.findings.append(Finding(
                    WARN, mod, "regression",
                    f"module renamed from {old_mod}; imports of the old name will break"))
            imported_srcs = [src for m in _project_imports(cur_src, mod, rel.endswith("__init__.py"))
                             for src in [_module_source(root, m)] if src]
            seeds = {"literals": module_literals(base_src, cur_src, *imported_srcs),  # thresholds may be imported
                     "calls": test_call_seeds(root, _top_level_names(cur_src))}
            (work / "seeds.pkl").write_bytes(pickle.dumps(seeds))
            base_params = {k: [a.arg for a in [*d.args.posonlyargs, *d.args.args, *d.args.kwonlyargs]]
                           for k, d in _function_defs(base_src).items()}
            sample = _worker({"op": "sample", "module": mod, "paths": cur_paths, "tmp": str(work), "n": n,
                              "inputs_out": str(work / "inputs.pkl"), "seeds_file": str(work / "seeds.pkl"),
                              "base_params": base_params}, work, timeout)
            if sample.get("import_error"):
                err = sample["import_error"]
                what = "comparison crashed" if err.startswith("worker crashed") else "could not import current version"
                res.report.findings.append(Finding(ERROR, mod, "setup", f"{what}: {err}"))
                continue
            replay = _worker({"op": "replay", "module": old_mod, "paths": base_paths, "tmp": str(work),
                              "inputs_file": str(work / "inputs.pkl")}, work, timeout)
            if replay.get("import_error"):
                # fail closed: nothing in this module was compared
                res.report.findings.append(Finding(
                    ERROR, mod, "setup", f"could not import base version, so nothing was compared: "
                                         f"{replay['import_error']}",
                    hint=("fix the environment so the base commit imports (e.g. install its dependencies), or "
                          f"if this is expected ask a human to run `pinbehave approve behavior {mod}.* --reason ...`")))
                if accepted.get(f"{mod}.*"):
                    res.report.findings[-1].level = WARN
                continue
            # functions whose type hints were removed: generate inputs from the base version's hints instead
            no_hints = [name for name, cur in sample["functions"].items()
                        if cur.get("status") == "skipped" and str(cur.get("reason", "")).startswith("cannot generate")
                        and name in replay.get("names", [])]
            if no_hints:
                b = _worker({"op": "sample", "module": old_mod, "paths": base_paths, "tmp": str(work), "n": n,
                             "inputs_out": str(work / "inputs_base.pkl"), "seeds_file": str(work / "seeds.pkl"),
                             "functions": no_hints}, work, timeout)
                c = _worker({"op": "replay", "module": mod, "paths": cur_paths, "tmp": str(work),
                             "inputs_file": str(work / "inputs_base.pkl"), "functions": no_hints}, work, timeout)
                for name in no_hints:
                    bs, cr = b.get("functions", {}).get(name, {}), c.get("functions", {}).get(name, {})
                    if bs.get("status") == "ok" and cr.get("status") == "ok":
                        sample["functions"][name] = {**cr, "inputs": bs["inputs"], "params": bs["params"],
                                                     "hints_from_base": True}
                        replay["functions"][name] = {**bs, "params": bs["params"]}
                        res.report.findings.append(Finding(
                            WARN, f"{mod}.{name}", "setup",
                            "type hints were removed; compared using the base version's hints"))
            old_defs, new_defs = _function_defs(base_src), _function_defs(cur_src)
            accepted_here = {q.rsplit(".", 1)[1] for q in accepted if q.rsplit(".", 1)[0] == mod}

            def changed_only_via(fname: str) -> list[str]:
                """Accepted functions this one calls, if its own code is unchanged."""
                o, nw = old_defs.get(fname), new_defs.get(fname)
                if o is None or nw is None or ast.dump(o) != ast.dump(nw):
                    return []
                return sorted(_calls(nw) & accepted_here)

            for gone in sorted(set(replay.get("names", [])) - set(sample["functions"])):
                res.report.findings.append(Finding(
                    WARN, f"{mod}.{gone}", "regression", "public function was removed; callers may break"))
            for name, cur in sample["functions"].items():
                qual = f"{mod}.{name}"
                if cur.get("blocked"):
                    old = replay["functions"].get(name, {})
                    if old.get("status") == "ok":
                        # side effects the current version attempts that the base never did, by category
                        old_cats = {_event_category(e) for o in old["outputs"] for e in o.get("events", [])}
                        new_events: dict[str, str] = {}
                        for o in cur.get("outputs", []):
                            for e in o.get("events", []):
                                new_events.setdefault(_event_category(e), e)
                        gained = {c: e for c, e in new_events.items() if c not in old_cats}
                        for cat, event in sorted(gained.items()):
                            res.report.findings.append(_runtime_capability(mod, name, event, accepted_caps))
                        if gained:
                            continue
                if cur["status"] != "ok":
                    reason = cur.get("reason", "skipped")
                    res.skipped[qual] = reason
                    # reported, so JSON and guard output never look clean when a function wasn't checked
                    res.report.findings.append(Finding(WARN, qual, "setup", f"not compared: {reason}"))
                    continue
                old = replay["functions"].get(name, {"status": "missing"})
                if old["status"] == "missing":
                    continue  # new function: nothing to regress
                if cur.get("shared_only"):
                    res.report.findings.append(Finding(
                        WARN, qual, "regression",
                        "new optional parameters; compared on the existing parameters with the new ones left at "
                        "their defaults"))
                if old["params"] != cur["params"]:
                    res.report.findings.append(Finding(
                        WARN, qual, "regression",
                        f"signature changed from ({', '.join(old['params'])}) to ({', '.join(cur['params'])}); "
                        "callers may break"))
                    continue
                if old.get("signature") and cur.get("signature") and old["signature"] != cur["signature"]:
                    res.report.findings.append(Finding(
                        WARN, qual, "regression",
                        "signature changed (parameter kinds or default values); callers relying on the old "
                        "defaults or calling style may break"))
                res.compared.append(qual)
                diffs = [i for i, (a, b) in enumerate(zip(old["outputs"], cur["outputs"]))
                         if not _same_outcome(a, b)]
                if not diffs:
                    continue
                diffs.sort(key=lambda k: len(json.dumps(cur["inputs"][k])))  # simplest examples first
                i = diffs[0]
                only_mutation = all("mutated" in cur["outputs"][k] and "mutated" not in old["outputs"][k]
                                    and same(cur["outputs"][k].get("ok"), old["outputs"][k].get("ok"))
                                    for k in diffs)
                what = ("now modifies its arguments in place" if only_mutation else "behaviour changed")
                more = "; ".join(f"{name}{_call_text(cur['inputs'][k])}: {_outcome(old['outputs'][k])!r} -> "
                                 f"{_outcome(cur['outputs'][k])!r}" for k in _diverse(diffs, cur["inputs"])[1:3])
                via = changed_only_via(name)
                if ch.status == "U":  # file unchanged: the change came from a module it imports
                    imported = _project_imports(cur_src, mod, rel.endswith("__init__.py"))
                    via = sorted(q for q in accepted if q.rsplit(".", 1)[0] in imported)
                    what += " (this file is unchanged; the change comes from a module it imports)"
                if qual in accepted:
                    f = Finding(WARN, qual, "regression",
                                f"{what} on {len(diffs)}/{len(cur['outputs'])} inputs (accepted: {accepted[qual]})",
                                hint=f"other examples: {more}" if more else None)
                elif via:
                    f = Finding(WARN, qual, "regression",
                                f"{what} on {len(diffs)}/{len(cur['outputs'])} inputs; its code is unchanged and it "
                                f"calls {', '.join(via)}, whose change was accepted",
                                hint=f"check these knock-on changes are wanted. Other examples: {more}" if more
                                else "check these knock-on changes are wanted")
                else:
                    f = Finding(ERROR, qual, "regression",
                                f"{what} on {len(diffs)}/{len(cur['outputs'])} generated inputs",
                                hint=(("other examples: " + more + ". ") if more else "")
                                + (f"If every one of these changes is intended, run `pinbehave approve behavior {qual} "
                                   f"--reason \"...\"` so a reviewer sees it; otherwise restore the old behaviour "
                                   f"for these inputs"))
                f.with_values(input=show(cur["inputs"][i]), expected=_outcome(old["outputs"][i]),
                              got=_outcome(cur["outputs"][i]))
                res.report.findings.append(f)
    res.report.specs_checked = len(res.compared)
    res.report.label = "functions compared"
    return res
