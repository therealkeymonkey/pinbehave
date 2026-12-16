"""Subprocess worker for `pinbehave diff`. Not a public API.

Runs one version of one module in a sandbox-ish process:
- an audit hook blocks writes outside a temp dir, deletes, renames, subprocesses and sockets;
- each call has a time limit;
- results go back as JSON-safe canonical values, never as pickles, so the parent never
  deserialises objects produced by the code under test.

    python -m pinbehave._diff_worker REQUEST.json RESPONSE.json
"""

from __future__ import annotations

import copy
import inspect
import itertools
import json
import math
import os
import pickle
import random
import re
import signal
import sys
from typing import Any, Callable

CALL_TIMEOUT = 2.0


class Blocked(Exception):
    pass


# Every blocked attempt during the current call, recorded outside the compared code so a
# try/except around the attempt can't hide it.
EVENTS: list[str] = []


def _block(desc: str) -> None:
    EVENTS.append(desc)
    raise Blocked(desc)


def install_sandbox(tmp: str) -> None:
    tmp = os.path.realpath(tmp)

    def inside(path: Any) -> bool:
        try:
            p = os.path.realpath(os.fsdecode(path))
        except Exception:
            return False
        return p == tmp or p.startswith(tmp + os.sep)

    write_flags = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC

    def hook(event: str, args: tuple[Any, ...]) -> None:
        if event == "open":
            path, mode, flags = (list(args) + [None, None, None])[:3]
            writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or \
                      (isinstance(flags, int) and flags & write_flags)
            if writing and path is not None and not isinstance(path, int) and not inside(path):
                _block(f"write to {path}")
        elif event in ("os.remove", "os.rmdir", "shutil.rmtree", "os.mkdir", "os.chmod", "os.chown",
                       "os.truncate", "os.utime", "os.setxattr", "os.removexattr", "os.chflags"):
            if not args or isinstance(args[0], int) or not inside(args[0]):
                _block(f"{event} {args[0] if args else ''}")
        elif event in ("os.rename", "os.replace", "shutil.move", "shutil.copyfile", "shutil.copytree",
                       "os.link", "os.symlink"):
            # every path involved must stay inside: a rename or link out of (or into) the temp dir
            # could otherwise overwrite or expose files elsewhere
            paths = [a for a in args[:2] if isinstance(a, (str, bytes, os.PathLike))]
            if len(paths) < 2 or not all(inside(a) for a in paths):
                _block(f"{event} {' -> '.join(map(str, args[:2]))}")
        elif event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn",
                       "os.fork", "os.forkpty", "pty.spawn"):
            _block(event)
        elif event in ("socket.connect", "socket.bind", "socket.sendto", "socket.getaddrinfo"):
            _block(event)
        elif event == "sys.addaudithook":
            # compared code installing its own audit hook could block the worker writing its results
            _block(event)

    sys.addaudithook(hook)


def canon(v: Any, depth: int = 0) -> Any:
    """JSON-safe, comparison-friendly form of a value."""
    if depth > 30:
        return {"repr": "<too deep>"}
    if v is None or isinstance(v, (bool, str)):
        return v
    if isinstance(v, int):
        return v if abs(v) < 2**53 else {"bigint": str(v)}
    if isinstance(v, float):
        if math.isnan(v):
            return {"float": "nan"}
        if math.isinf(v):
            return {"float": "inf" if v > 0 else "-inf"}
        return {"float": v}
    if isinstance(v, bytes):
        return {"bytes": v.hex()}
    if isinstance(v, tuple):
        return {"tuple": [canon(x, depth + 1) for x in v]}
    if isinstance(v, list):
        return [canon(x, depth + 1) for x in v]
    if isinstance(v, (set, frozenset)):
        items = [canon(x, depth + 1) for x in v]
        return {"set": sorted(items, key=lambda x: json.dumps(x, sort_keys=True))}
    if isinstance(v, dict):
        pairs = [[canon(k, depth + 1), canon(x, depth + 1)] for k, x in v.items()]
        return {"dict": sorted(pairs, key=lambda p: json.dumps(p[0], sort_keys=True))}
    name = f"{type(v).__module__}.{type(v).__qualname__}"
    if hasattr(v, "__dict__") and not callable(v):
        return {"obj": name, "fields": canon(dict(vars(v)), depth + 1)}
    try:
        text = repr(v)
    except Exception:
        text = "<unrepresentable>"
    return {"obj": name, "repr": text[:300]}


def _alarm(signum: int, frame: Any) -> None:
    raise TimeoutError("call took too long")


HAS_TIMER = hasattr(signal, "setitimer") and hasattr(signal, "SIGALRM")  # not on Windows


def invoke(fn: Callable[..., Any], args: dict[str, Any]) -> Any:
    """Call with positional-only parameters passed positionally; consume generators."""
    pos, kw = [], {}
    for p in inspect.signature(fn).parameters.values():
        if p.name not in args:
            continue
        if p.kind is p.POSITIONAL_ONLY:
            pos.append(args[p.name])
        else:
            kw[p.name] = args[p.name]
    result = fn(*pos, **kw)
    if inspect.isgenerator(result):
        result = {"<generator items>": list(itertools.islice(result, 1000))}
    return result


def _only_added_defaults(fn: Callable[..., Any], base: list[str]) -> bool:
    """True if fn keeps every base parameter and only adds parameters that have defaults."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    names = list(sig.parameters)
    if any(p not in names for p in base):
        return False
    return all(p.default is not inspect.Parameter.empty or p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD)
               for n, p in sig.parameters.items() if n not in base)


def run_all(fn: Callable[..., Any], inputs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Call fn on each input, stopping after the first call that times out (the rest would too)."""
    out: list[dict[str, Any]] = []
    for a in inputs:
        out.append(call(fn, a))
        if out[-1].get("timeout"):
            break
    return out


def call(fn: Callable[..., Any], args: dict[str, Any]) -> dict[str, Any]:
    if HAS_TIMER:
        signal.signal(signal.SIGALRM, _alarm)
        signal.setitimer(signal.ITIMER_REAL, CALL_TIMEOUT)
    EVENTS.clear()
    out: dict[str, Any]
    try:
        passed = copy.deepcopy(args)
        out = {"ok": canon(invoke(fn, passed))}
        after = canon(passed)
        if after != canon(args):
            out["mutated"] = after  # the function changed its arguments in place
    except Blocked as e:
        out = {"blocked": str(e)}
    except TimeoutError:
        out = {"timeout": True}
    except RecursionError:
        out = {"raise": "RecursionError"}
    except BaseException as e:  # noqa: BLE001 - sys.exit(), pytest.fail() and the like are outcomes too
        out = {"raise": type(e).__name__}
    finally:
        if HAS_TIMER:
            signal.setitimer(signal.ITIMER_REAL, 0)
    if EVENTS:  # attempted even if the code caught the error and carried on
        out["blocked"] = EVENTS[0]
        out["events"] = sorted(set(EVENTS))
        EVENTS.clear()
    return out


def public_functions(mod: Any) -> dict[str, Callable[..., Any]]:
    out = {}
    for name, obj in vars(mod).items():
        if name.startswith("_") or not inspect.isfunction(obj):
            continue
        if getattr(obj, "__module__", None) != mod.__name__:
            continue
        out[name] = getattr(obj, "__pinbehave_raw__", obj)
    return out


def params(fn: Callable[..., Any]) -> list[str]:
    return [p.name for p in inspect.signature(fn).parameters.values()
            if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def signature_key(fn: Callable[..., Any]) -> list[list[str]]:
    """Parameter names, kinds and defaults (not annotations): what callers depend on."""
    out = []
    for p in inspect.signature(fn).parameters.values():
        default = "" if p.default is p.empty else repr(p.default)[:80]
        out.append([p.name, p.kind.name, default])
    return out


# ------------------------------------------------------------------ seed mutations

def _str_mutations(s: str, literals: list[Any]) -> list[str]:
    out = [s.lower(), s.upper(), s.swapcase(), "", " " + s, s + " ", s + s,
           re.sub(r"(?<!\d)0(\d)", r"\1", s)]                    # drop leading zeros: 03 -> 3
    out += [s[:i] + s[i + 1:] for i in range(min(len(s), 10))]    # single deletions
    for lit in literals:
        if not isinstance(lit, str):
            continue
        out += [lit, lit.lower(), lit.upper(), lit + "1", lit + s]
        if len(lit) == 1 and not lit.isalnum():
            out += [s + lit + s, s + lit + "x"]                    # join with separators the code uses
    seen, uniq = {s}, []
    for m in out:
        if m not in seen:
            seen.add(m)
            uniq.append(m)
    return uniq


def _num_mutations(v: int | float, literals: list[Any]) -> list[Any]:
    if isinstance(v, int):
        out: list[Any] = [v + 1, v - 1, 0, -v, v * 2, v // 2]
        out += [x for lit in literals if isinstance(lit, int) and not isinstance(lit, bool)
                for x in (lit, lit - 1, lit + 1)]
    else:
        out = [v / 2, v / 4, v / 8, v + 0.005, -v, 0.0, v * 10, round(v, 1),  # halving gives exact halves
               math.nan, math.inf, -math.inf]  # guards for these are easy to drop by accident
        out += [float(lit) for lit in literals if isinstance(lit, (int, float)) and not isinstance(lit, bool)]
    return [x for i, x in enumerate(out) if x != v and x not in out[:i]]


def _mutations(v: Any, literals: list[Any], depth: int = 0) -> list[Any]:
    if isinstance(v, bool):
        return [not v]
    if isinstance(v, str):
        return _str_mutations(v, literals)
    if isinstance(v, (int, float)):
        return _num_mutations(v, literals)
    if depth > 1:
        return []
    if isinstance(v, (list, tuple)):
        kind = type(v)
        # tuples keep their length (they're often fixed-size, e.g. tuple[int, float]); lists may change
        out = [kind(v[::-1])] if kind is tuple else [kind(), kind(v[:1]), kind(v[::-1]), kind(list(v) + list(v[:1]))]
        for i, item in enumerate(v[:3]):
            for m in _mutations(item, literals, depth + 1)[:6]:
                out.append(kind(list(v[:i]) + [m] + list(v[i + 1:])))
        return out
    if isinstance(v, dict):
        out = [{}]
        for k in list(v)[:3]:
            for m in _mutations(k, literals, depth + 1)[:6]:
                out.append({**{kk: vv for kk, vv in v.items() if kk != k}, m: v[k]})
            for m in _mutations(v[k], literals, depth + 1)[:6]:
                out.append({**v, k: m})
        return out
    return []


def _strings(v: Any, acc: list[str], depth: int = 0) -> list[str]:
    if depth > 3:
        return acc
    if isinstance(v, str):
        if v not in acc:
            acc.append(v)
    elif isinstance(v, (list, tuple, set, frozenset)):
        for x in v:
            _strings(x, acc, depth + 1)
    elif isinstance(v, dict):
        for k, x in v.items():
            _strings(k, acc, depth + 1)
            _strings(x, acc, depth + 1)
    return acc


def _replace(v: Any, old: str, new: str) -> Any:
    if isinstance(v, str):
        return new if v == old else v
    if isinstance(v, (list, tuple)):
        return type(v)(_replace(x, old, new) for x in v)
    if isinstance(v, dict):
        return {_replace(k, old, new): _replace(x, old, new) for k, x in v.items()}
    return v


def seed_variants(seed: dict[str, Any], literals: list[Any]) -> list[dict[str, Any]]:
    """The seed, one-argument mutations, and consistent string substitutions across all arguments
    (so a dict key and the key being looked up change together)."""
    out = [seed]
    for name, val in seed.items():
        for m in _mutations(val, literals)[:25]:
            out.append({**seed, name: m})
    for s in _strings(seed, [])[:5]:
        for m in _str_mutations(s, literals)[:20]:
            out.append({k: _replace(v, s, m) for k, v in seed.items()})
    return out


def sample_inputs(fn: Callable[..., Any], wrapper: Callable[..., Any], n: int,
                  seeds: list[tuple[list[Any], dict[str, Any]]] | None = None,
                  literals: list[Any] | None = None, cap: int = 400) -> list[dict[str, Any]]:
    from hypothesis import HealthCheck, Phase, Verbosity, given, settings

    from pinbehave.contracts import holds
    from pinbehave.fuzz import input_strategy
    from pinbehave.registry import SpecEntry

    entry = getattr(wrapper, "__pinbehave_entry__", None) or SpecEntry(id="diff", intent="diff", fn=fn)
    strategy = input_strategy(entry)
    found: list[dict[str, Any]] = []

    @settings(max_examples=n, database=None, deadline=None, derandomize=True, phases=[Phase.generate],
              verbosity=Verbosity.quiet, suppress_health_check=list(HealthCheck))
    @given(strategy)
    def collect(args: dict[str, Any]) -> None:
        if all(holds(r.pred, args) for r in entry.requires):
            found.append(args)

    collect()

    literals = literals or []
    sig = inspect.signature(fn)
    seed_dicts: list[dict[str, Any]] = []
    for args, kwargs in seeds or []:
        try:
            bound = sig.bind(*args, **kwargs)
        except TypeError:
            continue
        seed_dicts.append(dict(bound.arguments))
    seed_dicts += found[:10]  # also mutate a few generated inputs, so literals reach every function
    extra: list[dict[str, Any]] = []
    seen = {repr(a) for a in found}
    for sd in seed_dicts:
        for v in seed_variants(sd, literals):
            r = repr(v)
            if r not in seen:
                seen.add(r)
                extra.append(v)
    rng = random.Random(0)
    rng.shuffle(extra)
    extra = [a for a in extra if all(holds(r.pred, a) for r in entry.requires)]
    return (extra[: max(0, cap - len(found))] + found)[:cap]


def main() -> int:
    req_path, resp_path = sys.argv[1], sys.argv[2]
    # compared code must not see (or overwrite) the worker's own arguments, or wait on stdin
    sys.argv = [sys.argv[0]]
    sys.stdin = open(os.devnull)
    req = json.loads(open(req_path).read())
    install_sandbox(req["tmp"])
    os.chdir(req["tmp"])
    for p in req["paths"]:
        sys.path.insert(0, p)
    resp: dict[str, Any] = {"functions": {}, "import_error": None}
    try:
        import importlib
        mod = importlib.import_module(req["module"])
    except BaseException as e:  # noqa: BLE001 - report anything, including SystemExit
        resp["import_error"] = f"{type(e).__name__}: {e}"
        open(resp_path, "w").write(json.dumps(resp))
        return 0

    wanted = req.get("functions")
    raw_wrappers = {name: obj for name, obj in vars(mod).items() if inspect.isfunction(obj)}
    if req["op"] == "sample":
        seeds: dict[str, Any] = {}
        if req.get("seeds_file"):
            with open(req["seeds_file"], "rb") as f:
                seeds = pickle.load(f)
        inputs_by_fn: dict[str, list[dict[str, Any]]] = {}
        base_params: dict[str, list[str]] = req.get("base_params") or {}
        for name, fn in public_functions(mod).items():
            if wanted and name not in wanted:
                continue
            info: dict[str, Any] = {"params": params(fn), "signature": signature_key(fn)}
            if inspect.iscoroutinefunction(fn) or inspect.isasyncgenfunction(fn):
                info.update(status="skipped", reason="async functions are not compared yet")
                resp["functions"][name] = info
                continue
            try:
                inputs = sample_inputs(fn, raw_wrappers[name], req["n"], seeds.get("calls", {}).get(name),
                                       seeds.get("literals"))
            except BaseException as e:  # noqa: BLE001 - building inputs can run arbitrary constructors
                info.update(status="skipped", reason=f"cannot generate inputs: {type(e).__name__}: {e}"[:300])
                resp["functions"][name] = info
                continue
            shared = base_params.get(name)
            if shared is not None and shared != info["params"] and _only_added_defaults(fn, shared):
                # new optional parameters: compare on the parameters both versions have, leaving the new
                # ones at their defaults (the old behaviour should be unchanged for old calls)
                seen_inputs: set[str] = set()
                trimmed = []
                for a in inputs:
                    t = {k: v for k, v in a.items() if k in shared}
                    if repr(t) not in seen_inputs:
                        seen_inputs.add(repr(t))
                        trimmed.append(t)
                inputs = trimmed
                info["params"] = list(shared)
                info["shared_only"] = True
            first = run_all(fn, inputs)
            if len(first) < len(inputs) or first[-1].get("timeout"):
                # a call hung: compare what ran (the base version replays the same inputs), skip the rest
                inputs = inputs[:len(first)]
                info.update(status="ok", outputs=first, inputs=[canon(a) for a in inputs])
                inputs_by_fn[name] = inputs
                resp["functions"][name] = info
                continue
            second = run_all(fn, inputs)
            for a, b in zip(first, second):  # a side effect attempted only on the second run still counts
                if b.get("events"):
                    a["events"] = sorted(set(a.get("events", [])) | set(b["events"]))
                    a.setdefault("blocked", b["blocked"])
            blocked = next((r["blocked"] for r in first if "blocked" in r), None)
            if blocked:
                # still replayed on the base version, so a side effect the base didn't have is reported
                info.update(status="skipped", reason=f"has side effects ({blocked})", blocked=blocked, outputs=first)
                inputs_by_fn[name] = inputs
            elif first != second:
                info.update(status="skipped", reason="output is not deterministic")
            else:
                info.update(status="ok", outputs=first, inputs=[canon(a) for a in inputs])
                inputs_by_fn[name] = inputs
            resp["functions"][name] = info
        picklable: dict[str, list[dict[str, Any]]] = {}
        for name, inputs in inputs_by_fn.items():  # inputs that can't be saved can't be replayed
            try:
                pickle.dumps(inputs)
                picklable[name] = inputs
            except Exception as e:  # noqa: BLE001
                resp["functions"][name] = {**resp["functions"][name], "status": "skipped",
                                           "reason": f"generated inputs can't be saved for replay: {type(e).__name__}"}
        with open(req["inputs_out"], "wb") as f:
            pickle.dump(picklable, f)
    else:  # replay
        with open(req["inputs_file"], "rb") as f:
            inputs_by_fn = pickle.load(f)
        funcs = public_functions(mod)
        resp["names"] = sorted(funcs)
        for name, inputs in inputs_by_fn.items():
            if wanted and name not in wanted:
                continue
            fn = funcs.get(name)
            if fn is None:
                resp["functions"][name] = {"status": "missing"}
                continue
            resp["functions"][name] = {"status": "ok", "params": params(fn), "signature": signature_key(fn),
                                       "outputs": run_all(fn, inputs)}
            outs = resp["functions"][name]["outputs"]
            outs += [{"timeout": True}] * (len(inputs) - len(outs))  # stopped after a hang
    open(resp_path, "w").write(json.dumps(resp))
    return 0


if __name__ == "__main__":
    sys.exit(main())
