"""Run locked example cases against an implementation."""

from __future__ import annotations

import copy
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import lockfile
from .registry import SpecEntry

_NOTHING = object()


@dataclass
class CaseResult:
    index: int
    case: dict[str, Any]
    passed: bool
    got: Any = _NOTHING
    error: str | None = None


def same(expected: Any, got: Any) -> bool:
    """Equality that tolerates float rounding and JSON's lack of tuples/sets."""
    if isinstance(expected, bool) or isinstance(got, bool):
        return isinstance(expected, bool) and isinstance(got, bool) and expected == got
    if isinstance(expected, (int, float)) and isinstance(got, (int, float)):
        return math.isclose(expected, got, rel_tol=1e-9, abs_tol=1e-9)
    if isinstance(expected, list) and isinstance(got, (list, tuple)):
        return len(expected) == len(got) and all(same(e, g) for e, g in zip(expected, got))
    if isinstance(expected, list) and isinstance(got, (set, frozenset)):
        try:
            return sorted(expected) == sorted(got)
        except TypeError:
            return False
    if isinstance(expected, dict) and isinstance(got, dict):
        g = {str(k): v for k, v in got.items()}
        return set(map(str, expected)) == set(g) and all(same(v, g[str(k)]) for k, v in expected.items())
    return expected == got


def run_case(impl: Callable[..., Any], index: int, case: dict[str, Any]) -> CaseResult:
    args = copy.deepcopy(case.get("args", []))
    kwargs = copy.deepcopy(case.get("kwargs", {}))
    try:
        got = impl(*args, **kwargs)
    except Exception as e:
        name = type(e).__name__
        if "raises" in case:
            return CaseResult(index, case, passed=(name == case["raises"]), error=f"{name}: {e}")
        return CaseResult(index, case, passed=False, error=f"{name}: {e}")
    if "raises" in case:
        return CaseResult(index, case, passed=False, got=got)
    return CaseResult(index, case, passed=same(case["expected"], got), got=got)


def run_cases(impl: Callable[..., Any], cases: list[dict[str, Any]]) -> list[CaseResult]:
    return [run_case(impl, i, c) for i, c in enumerate(cases)]


def load_for(entry: SpecEntry, locked_dir: Path) -> lockfile.LockFile | None:
    path = lockfile.path_for(locked_dir, entry.id)
    return lockfile.load(path) if path.exists() else None
